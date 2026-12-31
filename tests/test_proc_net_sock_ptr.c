// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for proc_net_sock_ptr's hashed-pointer rejection. The component is
// #included with its main renamed, so its static classify_sock_ptr() is in
// scope, and it is also driven end-to-end over a staged KASLD_SYSROOT
// /proc/net/unix.
//
// The behaviour under test: a real struct sock pointer is slab-aligned, a
// hashed %pK id is a random word. Alignment is checked before the kernel-VAS
// floor, so a hashed id that lands inside the (wide, on 32-bit) VAS is still
// recognised as hashed; and because hashing is all-or-nothing per boot, a
// single misaligned token condemns the whole read — no forged direct-map
// address is emitted.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int proc_net_sock_ptr_main(int argc, char **argv);
#define main proc_net_sock_ptr_main
#include "../src/components/proc_net_sock_ptr.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[8192];

/* A socket's address, as the direct map of this build would hold one. */
#define SOCK_ADDR ((unsigned long)PAGE_OFFSET + 0x1000040ul)

/* What a small aligned number is taken for. It lies below the kernel everywhere
 * but on s390, whose kernel addresses start at zero. Written out by
 * architecture, so that it is not the answer under test. */
#ifdef __s390x__
#define SMALL_NUMBER SOCK_PTR_CANDIDATE
#else
#define SMALL_NUMBER SOCK_PTR_SKIP
#endif

/* Write `text` as the sysroot's /proc/net/unix (the source the component reads
 * under KASLD_SYSROOT). /proc/net/netlink is left absent — the component scans
 * whichever source is present. */
static void stage_unix(const char *text) {
  th_sysroot_write("/proc/net/unix", text);
}

/* Run the component, capturing its stdout (the wire channel) into `cap`; stderr
 * diagnostics are silenced. */
static int run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_sock_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  char arg0[] = "proc_net_sock_ptr";
  char *argv[] = {arg0, NULL};
  int status = proc_net_sock_ptr_main(1, argv);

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

/* classify_sock_ptr: alignment is decided BEFORE the kernel-VAS floor. */
static void test_classify_alignment_beats_vas(void) {
  /* Zero and aligned-but-non-kernel are skipped. */
  TH_CHECK(classify_sock_ptr(0) == SOCK_PTR_SKIP);
  TH_CHECK(classify_sock_ptr(8) == SMALL_NUMBER);
  /* Aligned + in the kernel VAS -> a plausible sock pointer. */
  TH_CHECK(classify_sock_ptr(SOCK_ADDR) == SOCK_PTR_CANDIDATE);
  /* Misaligned -> hashed, even when the value sits INSIDE the kernel VAS (the
   * 32-bit failure mode, where a hashed id passes the wide VAS floor). */
  TH_CHECK(classify_sock_ptr(SOCK_ADDR + 5) == SOCK_PTR_HASHED);
  TH_CHECK(classify_sock_ptr(0x7a5476c5UL) == SOCK_PTR_HASHED); /* misaligned */
}

/* End-to-end: an in-VAS MISALIGNED (hashed) token condemns the whole read, even
 * though an aligned in-VAS sibling is present — no direct-map address emitted.
 */
static void test_hashed_batch_declines(void) {
  char fx[512];
  snprintf(fx, sizeof(fx),
           "Num       RefCount Protocol Flags    Type St Inode Path\n"
           "%016lx: 00000002 00000000 00010000 0001 01  1234 /run/a\n"
           "%016lx: 00000002 00000000 00010000 0001 01  1235 /run/b\n",
           SOCK_ADDR + 5, /* misaligned -> hashed */
           SOCK_ADDR);    /* aligned sibling, but the read is condemned */
  stage_unix(fx);
  TH_CHECK(run_capture() == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(strstr(cap, "directmap") == NULL); /* nothing forged */
  /* Reported as a control seen to hold, which is what the hardening report
   * lists; a miss alone would leave the reason unsaid. */
  TH_CHECK(strstr(cap, "R cat=mitigation gate=pointer_hashing ") != NULL);
}

/* End-to-end: real (aligned, in-VAS) pointers emit the lowest as a direct-map
 * interior sample. */
static void test_real_pointers_emit_lowest(void) {
  unsigned long lo = SOCK_ADDR, hi = SOCK_ADDR + 0x2000;
  char fx[512];
  snprintf(fx, sizeof(fx),
           "Num       RefCount Protocol Flags    Type St Inode Path\n"
           "%016lx: 00000002 00000000 00010000 0001 01  1234 /run/a\n"
           "%016lx: 00000002 00000000 00010000 0001 01  1235 /run/b\n",
           hi, lo);
  stage_unix(fx);
  TH_CHECK(run_capture() == 0);
  char want[64];
  snprintf(want, sizeof(want), "sample=0x%lx", lo);
  TH_CHECK(strstr(cap, "directmap") != NULL);
  TH_CHECK(strstr(cap, want) != NULL);
  TH_CHECK(strstr(cap, "mitigation") == NULL);
}

/* A kernel that prints 0 where the address was: the unix row pads it to eight
 * digits and the netlink row to none. Neither is an address or a hashed id, so
 * nothing is stated and no control is credited. */
static void test_constant_zero_states_nothing(void) {
  stage_unix("Num       RefCount Protocol Flags    Type St Inode Path\n"
             "00000000: 00000002 00000000 00010000 0001 01 1234 /run/a\n");
  th_sysroot_write(
      "/proc/net/netlink",
      "sk Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops\n"
      "0  0   1234       00000440 0        0        0     2        0\n");
  TH_CHECK(run_capture() == 0);
  TH_CHECK(cap[0] == '\0');
}

int main(void) {
  th_sysroot_init("proc_net_sock_ptr");

  TEST_SUITE("test_proc_net_sock_ptr");
  BEGIN_CATEGORY("hashed-pointer rejection");
  RUN(test_classify_alignment_beats_vas);
  RUN(test_hashed_batch_declines);
  RUN(test_real_pointers_emit_lowest);
  RUN(test_constant_zero_states_nothing);
  return TEST_DONE();
}
