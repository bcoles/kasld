// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for proc_timer_list's hashed-pointer rejection (the proc_net_sock_ptr
// class). The component is #included with its main renamed, so
// classify_timer_base is in scope, and it is driven end-to-end over a staged
// KASLD_SYSROOT /proc/timer_list.
//
// The '.base:' field is the address of a per-CPU struct hrtimer_clock_base. A
// reader may be given a hashed id in its place, a random word. A real base is
// pointer-aligned; alignment is checked before the kernel-VAS floor, so an
// in-VAS hashed id is still caught, and a single misaligned '.base:' condemns
// the whole read.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int proc_timer_list_main(void);
#define main proc_timer_list_main
#include "../src/components/proc_timer_list.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[8192];

/* A timer base's address, as the direct map of this build would hold one. */
#define TIMER_ADDR ((unsigned long)PAGE_OFFSET + 0x1000040ul)

/* An aligned address inside the kernel's address space that lies in no window a
 * region is defined by. The other architectures have no such address. */
#if defined(__loongarch__) || defined(__mips64) ||                             \
    (defined(__riscv) && __riscv_xlen == 64)
#define UNPLACED_ADDR ((unsigned long)KERNEL_VIRT_VAS_START + 0x40ul)
#elif defined(__x86_64__) || defined(__powerpc64__) || defined(__riscv)
#define UNPLACED_ADDR ((unsigned long)KERNEL_VIRT_VAS_END - 0x3ful)
#endif

/* What a small aligned number is taken for. It lies below the kernel everywhere
 * but on s390, whose kernel addresses start at zero. Written out by
 * architecture, so that it is not the answer under test. */
#ifdef __s390x__
#define SMALL_NUMBER TB_CANDIDATE
#else
#define SMALL_NUMBER TB_SKIP
#endif

static void stage_timer_list(const char *text) {
  th_sysroot_write("/proc/timer_list", text);
}

static int run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_tl_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  int status = proc_timer_list_main();

  fflush(stdout);
  fflush(stderr);
  dup2(saved, 1);
  close(saved);
  dup2(saved_err, 2);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  lseek(fd, 0, SEEK_SET);
  ssize_t r = read(fd, cap, sizeof(cap) - 1);
  cap[r > 0 ? r : 0] = '\0';
  close(fd);
  unlink(tmpl);
  return status;
}

/* classify_timer_base: alignment decided BEFORE the kernel-VAS floor. */
static void test_classify_alignment_beats_vas(void) {
  TH_CHECK(classify_timer_base(0) == TB_SKIP);
  TH_CHECK(classify_timer_base(sizeof(void *)) == SMALL_NUMBER);
  TH_CHECK(classify_timer_base(TIMER_ADDR) == TB_CANDIDATE);
  /* Misaligned -> hashed, even INSIDE the kernel VAS (the 32-bit failure mode).
   */
  TH_CHECK(classify_timer_base(TIMER_ADDR + 5) == TB_HASHED);
}

/* End-to-end: an in-VAS MISALIGNED '.base:' condemns the read despite an
 * aligned sibling — no direct-map address emitted. */
static void test_hashed_batch_declines(void) {
  char fx[512];
  snprintf(fx, sizeof(fx),
           "cpu: 0\n clock 0:\n  .base:       %016lx\n"
           " clock 1:\n  .base:       %016lx\n",
           TIMER_ADDR + 5, /* misaligned -> hashed */
           TIMER_ADDR);    /* aligned sibling, but the read is condemned */
  stage_timer_list(fx);
  TH_CHECK(run_capture() == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(strstr(cap, "directmap") == NULL);
  /* Reported as a control seen to hold, which is what the hardening report
   * lists; a miss alone would leave the reason unsaid. */
  TH_CHECK(strstr(cap, "R cat=mitigation gate=pointer_hashing ") != NULL);
}

/* End-to-end: real (aligned, in-VAS) '.base:' values emit the first as an
 * interior sample, with a region that does NOT over-claim.
 *
 * The candidate test accepts any kernel VA, because the direct-map window is
 * empty wherever the linear map and the text window collide, so the region is a
 * range verdict and must come out as a band tag. Asserted as "some _band tag,
 * and no bare confident one" rather than by naming a region: which band it is
 * depends on the host's windows, and a substring test for "directmap" is
 * satisfied by "directmap_band" — which is how this assertion kept passing
 * after the region it was written to pin had changed underneath it. */
static void test_real_emits(void) {
  unsigned long v = TIMER_ADDR;
  char fx[512];
  snprintf(fx, sizeof(fx), "cpu: 0\n clock 0:\n  .base:       %016lx\n", v);
  stage_timer_list(fx);
  TH_CHECK(run_capture() == 0);
  char want[64];
  snprintf(want, sizeof(want), "sample=0x%lx", v);
  TH_CHECK(strstr(cap, want) != NULL);
  TH_CHECK(strstr(cap, "_band") != NULL);
  /* The wire field is "V <region> pos=..."; a confident tag would appear with a
   * trailing space, a band tag never does. */
  TH_CHECK(strstr(cap, "V directmap ") == NULL);
  TH_CHECK(strstr(cap, "V kernel_text ") == NULL);
  TH_CHECK(strstr(cap, "mitigation") == NULL);
}

#ifdef UNPLACED_ADDR
/* End-to-end: an address no region admits is reported as a read that settled
 * nothing, and is not stated. */
static void test_unplaced_states_nothing(void) {
  char fx[512];
  TH_CHECK(classify_timer_base(UNPLACED_ADDR) == TB_CANDIDATE);
  snprintf(fx, sizeof(fx), "cpu: 0\n clock 0:\n  .base:       %016lx\n",
           UNPLACED_ADDR);
  stage_timer_list(fx);
  run_capture();
  TH_CHECK(strstr(cap, "sample=") == NULL);
  TH_CHECK(strstr(cap, "inconclusive") != NULL);
}
#endif

int main(void) {
  th_sysroot_init("proc_timer_list");

  TEST_SUITE("test_proc_timer_list");
  BEGIN_CATEGORY("hashed-pointer rejection");
  RUN(test_classify_alignment_beats_vas);
  RUN(test_hashed_batch_declines);
  RUN(test_real_emits);
#ifdef UNPLACED_ADDR
  RUN(test_unplaced_states_nothing);
#endif
  return TEST_DONE();
}
