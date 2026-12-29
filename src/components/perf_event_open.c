// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Upper-bound the kernel image base by sampling kernel instruction pointers:
// the lowest sampled image address is >= _text, so it is a sound ceiling on the
// base (emitted as an interior sample; range_from_interior derives the bound)
//
// A sampled address may also belong to a module, a BPF program or an ftrace
// trampoline. Where those share the text window with the image, the address is
// emitted as a member of the window only, and shapes the likely range alone.
//
// Largely based on original code by lizzie:
// https://blog.lizzie.io/kaslr-and-perf.html
//
// Requires:
// - kernel.perf_event_paranoid < 2
//
// Leak primitive:
//   Data leaked:      kernel code virtual addresses (sampled instruction
//                     pointers)
//   Kernel subsystem: kernel/events — perf_event_open syscall
//   Data structure:   struct perf_event → sample IP (instruction pointer)
//   Address type:     virtual (kernel text, or a module's)
//   Method:           parsed (perf event sampling)
//   Status:           gated by design (perf_event_paranoid)
//   Access check:     perf_event_open() checks perf_event_paranoid; requires
//                     CAP_PERFMON or CAP_SYS_ADMIN
//   Source:
//   https://elixir.bootlin.com/linux/v6.12/source/kernel/events/core.c
//
// Mitigations:
//   kernel.perf_event_paranoid >= 2 (default on most distros) blocks
//   kernel-space sampling. Bypass requires CAP_PERFMON (v5.8+) or
//   CAP_SYS_ADMIN.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/perf_ring.h"
#include <errno.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Uses the perf_event_open() syscall to sample kernel instruction "
    "pointers during system calls. Each sample reports a raw kernel "
    "code address, and the lowest one in the kernel image is a sound upper "
    "bound on the image base. Where modules can share the image's address "
    "range, a sample may be a module's, so it feeds the speculative (likely) "
    "result only. "
    "On large-page architectures (KASLR alignment >= 2 MiB), flooring the "
    "lowest sample to the KASLR grid yields a speculative base guess: it "
    "hits the true base when the sampler caught the base slot, or sits one "
    "slot (2 MiB) high when it did not (the brief entry-text stub is "
    "sampled far less often than the kernel body), so the true base is "
    "that value or one slot below. This guess feeds the speculative "
    "(likely) result only, never the guaranteed range. Gated by "
    "kernel.perf_event_paranoid: values below 2 allow kernel profiling. "
    "Requires CAP_PERFMON (v5.8+) or CAP_SYS_ADMIN when paranoid >= 2.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:virtual\n"
           "source:live\n"
           "sysctl:perf_event_paranoid>=2\n"
           "bypass:CAP_PERFMON\n"
           "bypass:CAP_SYS_ADMIN\n");

/* Multi-page data ring: must be (1 + 2^n) pages. kasld_ring_copy() below
 * handles records that straddle the buffer end. */
#define DATA_PAGES 16

/* Target sample count and outer timeout. sample_period below is chosen so a
 * busy syscall child generates hundreds of samples per second, comfortably
 * under the kernel's perf_event_max_sample_rate throttle. */
#define TARGET_SAMPLES 100
#define POLL_MS_PER_ROUND 200
#define MAX_ROUNDS 50

/* What the ring has yielded so far. */
struct ip_acc {
  unsigned long lowest; /* lowest address in the text window; 0 = none yet */
  size_t samples;       /* every sample read, in the window or not */
};

/* Drain the ring, folding each sampled address into the accumulator. An address
 * outside the text window says nothing about the image, and is not allowed to
 * displace one inside it. */
static void drain_samples(struct perf_event_mmap_page *meta, const char *ring,
                          size_t ring_size, struct ip_acc *acc) {
  /* Volatile read of meta->data_head + explicit ACQUIRE fence, rather
   * than __atomic_load_n on the u64: on 32-bit arches the latter emits a
   * libatomic call (__atomic_load_8) that musl does not provide. The data
   * value is monotonic so a torn read on 32-bit is bounded — at worst it
   * read a value larger than the real head and the inner-loop bounds
   * checks reject the partial record. The volatile pointer matches the
   * struct field's exact type (__u64) so strict-aliasing rules hold. */
  uint64_t head = *(volatile __u64 *)&meta->data_head;
  __atomic_thread_fence(__ATOMIC_ACQUIRE);
  uint64_t tail = meta->data_tail;

  while (tail < head) {
    struct perf_event_header header;
    if (head - tail < sizeof(header))
      break;
    kasld_ring_copy(ring, ring_size, tail, &header, sizeof(header));
    if (header.size < sizeof(header) || header.size > 1024)
      break;
    if (head - tail < header.size)
      break;

    /* Record layout for sample_type=PERF_SAMPLE_IP:
     *   { struct perf_event_header header; u64 ip; } */
    if (header.type == PERF_RECORD_SAMPLE &&
        header.size >= sizeof(header) + 8) {
      uint64_t ip64;
      kasld_ring_copy(ring, ring_size, tail + sizeof(header), &ip64, 8);
      unsigned long ip = kasld_addr_fits(ip64) ? (unsigned long)ip64 : 0;
      if (ip != 0 && kasld_addr_is_kernel_text(ip) &&
          (acc->lowest == 0 || ip < acc->lowest))
        acc->lowest = ip;
      acc->samples++;
    }
    /* PERF_RECORD_THROTTLE / UNTHROTTLE / LOST and anything else: skip. */
    tail += header.size;
  }

  __atomic_thread_fence(__ATOMIC_RELEASE);
  *(volatile __u64 *)&meta->data_tail = tail;
}

static unsigned long get_kernel_addr_perf(int *exit_hint) {
  *exit_hint = 0;
  kasld_info("trying perf_event_open sampling ...");

  pid_t child = fork();
  if (child == -1) {
    kasld_errno("fork");
    return 0;
  }
  if (child == 0) {
    struct utsname self;
    while (1)
      kasld_uname(&self);
    _exit(0);
  }

  /* Attribute setup:
   *  - sample_period 10000 ticks of SW_TASK_CLOCK = roughly one sample per
   *    10 microseconds of task time. This stays well under the default
   *    perf_event_max_sample_rate (~100K/s); periods much smaller than this
   *    trip the throttle and the kernel emits PERF_RECORD_THROTTLE records
   *    in place of PERF_RECORD_SAMPLE.
   *  - precise_ip is unset because PEBS/IBS only applies to hardware events.
   *  - wakeup_events = 1 makes poll() return on every record. */
  struct perf_event_attr event;
  memset(&event, 0, sizeof(event));
  event.type = PERF_TYPE_SOFTWARE;
  event.config = PERF_COUNT_SW_TASK_CLOCK;
  event.size = sizeof(event);
  event.disabled = 1;
  event.exclude_user = 1;
  event.exclude_hv = 1;
  event.sample_type = PERF_SAMPLE_IP;
  event.sample_period = 10000;
  event.wakeup_events = 1;

  int fd = kasld_perf_event_open(&event, child, -1, -1, 0);
  if (fd < 0) {
    int e = errno;
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    errno = e;
    kasld_errno("perf_event_open");
    /* EACCES/EPERM = perf_event_paranoid or a seccomp ERRNO filter denied the
     * syscall — report it as an access denial, not a bare no-result. Any other
     * errno (perf not built, no PMU) is a genuine unavailability. */
    *exit_hint = (e == EACCES || e == EPERM) ? KASLD_EXIT_NOPERM
                                             : KASLD_EXIT_UNAVAILABLE;
    return 0;
  }

  long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) {
    close(fd);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    *exit_hint = KASLD_EXIT_UNAVAILABLE;
    return 0;
  }
  size_t ring_size = (size_t)page_size * DATA_PAGES;
  size_t map_size = (size_t)page_size + ring_size;

  void *base = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (base == MAP_FAILED) {
    kasld_errno("mmap");
    close(fd);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return 0;
  }

  if (ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
    kasld_errno("PERF_EVENT_IOC_ENABLE");
    munmap(base, map_size);
    close(fd);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return 0;
  }

  struct perf_event_mmap_page *meta = base;
  const char *ring = (const char *)base + page_size;

  struct ip_acc acc = {0, 0};
  struct pollfd pfd = {.fd = fd, .events = POLLIN};

  for (int round = 0; round < MAX_ROUNDS && acc.samples < TARGET_SAMPLES;
       round++) {
    if (poll(&pfd, 1, POLL_MS_PER_ROUND) <= 0)
      break;
    drain_samples(meta, ring, ring_size, &acc);
  }

  ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
  munmap(base, map_size);
  close(fd);
  kill(child, SIGKILL);
  waitpid(child, NULL, 0);

  return acc.lowest;
}

/* State the lowest sampled address, as what it is known to be.
 *
 * In the image, it is image_base + offset with offset >= 0 (the offset of
 * whatever function the syscall path happened to touch lowest), so it is a
 * sound upper bound on the base. It is emitted raw, as an interior sample;
 * range_from_interior derives the C_UPPER_BOUND on Q_VIRT_IMAGE_BASE.
 *
 * An address that may be a module's is no such bound: on several architectures
 * the modules sit below the image. */
static void state_lowest(unsigned long addr) {
  enum kasld_region region = kasld_addr_classify_code(addr);

  if (region == REGION_KERNEL_TEXT_BAND)
    kasld_found("lowest leaked kernel code address: 0x%lx (kernel or module)",
                addr);
  else
    kasld_found(
        "lowest leaked kernel-text address: 0x%lx (upper bound on base)", addr);
  kasld_result_sample(KASLD_TYPE_VIRT, region, addr, NULL, CONF_PARSED);

  kasld_perf_bracket_base(addr);
}

int main(void) {
  if (kasld_skip_live_probe("perf_event_open"))
    return 0;
  int exit_hint = 0;
  unsigned long addr = get_kernel_addr_perf(&exit_hint);
  if (!addr) {
    if (exit_hint == KASLD_EXIT_NOPERM)
      kasld_err("perf_event_open denied - perf_event_paranoid, seccomp, or LSM "
                "policy");
    else
      kasld_err("no kernel address found via perf_event_open");
    return exit_hint; /* 0 = no_result; else NOPERM/UNAVAILABLE */
  }

  state_lowest(addr);
  return 0;
}
