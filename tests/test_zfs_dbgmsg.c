// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for zfs_dbgmsg. The component is #included with its main renamed, then
// driven over a staged KASLD_SYSROOT /proc/spl/kstat/zfs/dbgmsg.
//
// The log prints pointers among sizes, offsets, object ids and device paths, so
// the component has to decide for itself which values are kernel addresses.
// Where a kernel window covers most of the address space nearly any number
// passes for one, so the decision rests on how a pointer is printed. Both
// directions matter. Emitting a byte count as an address puts a fabricated
// observation on the wire; dropping a real pointer loses the leak.
//
// Addresses are built from the running architecture's own windows, and each
// value that must be refused is one those windows admit, so that only the rule
// under test keeps it off the wire.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int zfs_dbgmsg_main(int argc, char **argv);
#define main zfs_dbgmsg_main
#include "../src/components/zfs_dbgmsg.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define LOG "/proc/spl/kstat/zfs/dbgmsg"
#define PTR_DIGITS (2 * (int)sizeof(void *))

/* Heap addresses. Each has a letter in it on every architecture. */
#define ADDR ((unsigned long)PAGE_OFFSET + 0x2a000ul)
#define ADDR2 ((unsigned long)PAGE_OFFSET + 0x3c000ul)

/* `v` as the kernel prints a pointer. */
static const char *ptr(unsigned long v) {
  static char s[4][32];
  static int n;
  char *p = s[n++ % 4];
  snprintf(p, sizeof(s[0]), "%0*lx", PTR_DIGITS, v);
  return p;
}

/* Run the component over the log as staged. */
static int run_staged(void) {
  char a0[] = "zfs_dbgmsg";
  char *av[] = {a0, NULL};
  int rc;
  g_nseen = 0;
  TH_RUN_COMPONENT(rc, zfs_dbgmsg_main(1, av));
  return rc;
}

/* Run the component over a log holding one message. */
static void run_message(const char *message) {
  char log[1024];
  snprintf(log, sizeof(log),
           "timestamp    message \n1700000000   spa.c:123:f(): %s\n", message);
  th_sysroot_write(LOG, log);
  TH_CHECK(run_staged() == 0);
}

/* The wire line for one address. */
static const char *wire(unsigned long v) {
  static char s[2][128];
  static int n;
  char *p = s[n++ % 2];
  snprintf(p, sizeof(s[0]), "V %s pos=interior conf=parsed sample=0x%lx\n",
           kasld_region_wire(kasld_addr_classify(v)), v);
  return p;
}

/* --- recovery ------------------------------------------------------------ */

/* The current task leads each line, and the message carries pointers of its
 * own. */
static void test_every_pointer_on_a_line(void) {
  char log[512], want[256];
  snprintf(log, sizeof(log),
           "timestamp    message \n"
           "1700000000   %s vdev_raidz.c:7:r(): reconstruct_p(rm=%s x=1)\n",
           ptr(ADDR), ptr(ADDR2));
  th_sysroot_write(LOG, log);
  TH_CHECK(run_staged() == 0);
  snprintf(want, sizeof(want), "%s%s", wire(ADDR), wire(ADDR2));
  TH_CHECK(strcmp(th_cap, want) == 0);
}

/* The ways the messages introduce a pointer, and what follows one. */
static void test_every_place_a_pointer_is_printed(void) {
  static const char *const forms[] = {
      "slow zio[2]: zio=%s timestamp=12 delta=3",
      "zil (%s) is dirty, txg 12",
      "txg 12, spa tank, sm %s, reallocating object[34]",
      "i=3, hist=%s, hist=12, rt_hist=13",
      "condensing: txg 12, msp[3] %s, vdev id 0",
      "bad blkptr at %s: DVA[0]=0x1/0x2",
      "metaslab allocation failure: zio %s",
  };
  for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
    char message[256];
    const char *at = strstr(forms[i], "%s");
    snprintf(message, sizeof(message), "%.*s%s%s", (int)(at - forms[i]),
             forms[i], ptr(ADDR), at + 2);
    run_message(message);
    TH_CHECK(strcmp(th_cap, wire(ADDR)) == 0);
  }
}

/* A pointer can happen to have no letter in it. Its leading zeros tell it from
 * a decimal number, where the kernel's addresses are low enough to have any. */
static void test_pointer_of_digits_only(void) {
#if ULONG_MAX > 0xffffffffUL
  const unsigned long v = 0x82345600ul;
  char message[128];
  if (kasld_addr_classify(v) == REGION_UNKNOWN)
    return;
  snprintf(message, sizeof(message), "zio=%s", ptr(v));
  run_message(message);
  TH_CHECK(strcmp(th_cap, wire(v)) == 0);
#endif
}

/* The same pointer repeats on nearly every line — it is the current task. One
 * observation is the honest count; repeating it would weight the evidence by
 * how chatty the log is. */
static void test_repeated_pointer_is_emitted_once(void) {
  char log[768];
  snprintf(log, sizeof(log),
           "1700000000   %s a.c:1:a(): one\n"
           "1700000001   %s b.c:2:b(): two\n"
           "1700000002   %s c.c:3:c(): three\n",
           ptr(ADDR), ptr(ADDR), ptr(ADDR));
  th_sysroot_write(LOG, log);
  TH_CHECK(run_staged() == 0);
  TH_CHECK(strcmp(th_cap, wire(ADDR)) == 0);
}

/* A message can fill the kernel's 1 KiB buffer, and the timestamp is added to
 * that. A pointer at the end of one is read whole. */
static void test_pointer_at_the_end_of_a_long_line(void) {
  for (int at = 1000; at < 1040; at++) {
    char log[1200];
    int n = snprintf(log, sizeof(log), "1700000000   spa.c:1:f(): ");
    memset(log + n, 'z', (size_t)(at - n));
    snprintf(log + at, sizeof(log) - (size_t)at, " zio=%s\n", ptr(ADDR));
    th_sysroot_write(LOG, log);
    TH_CHECK(run_staged() == 0);
    TH_CHECK(strcmp(th_cap, wire(ADDR)) == 0);
  }
}

/* --- rejection ----------------------------------------------------------- */

static void test_other_widths_are_not_pointers(void) {
  char message[128];
  /* The same value with one digit too many. */
  snprintf(message, sizeof(message), "zio=0%s", ptr(ADDR));
  run_message(message);
  TH_CHECK(th_cap[0] == '\0');
  /* And with one too few. */
  snprintf(message, sizeof(message), "zio=%s", ptr(ADDR) + 1);
  run_message(message);
  TH_CHECK(th_cap[0] == '\0');
  /* A timestamp or a small count, which an architecture whose window starts at
   * zero would take for an address. */
  run_message("timestamp=1700000000 size=12345678901 off 1f000");
  TH_CHECK(th_cap[0] == '\0');
}

/* A decimal number with as many digits as a pointer. Read as hex, each of these
 * is in a kernel window on some architecture of its width. */
static void test_decimal_number_is_not_a_pointer(void) {
#if ULONG_MAX == 0xffffffffUL
  run_message("smp size 67108864, segments 81234567, hist=90000000");
#else
  run_message("smp size 9000000012345678, delta=1234567890123456");
#endif
  TH_CHECK(th_cap[0] == '\0');
}

/* A run that is part of something longer: a 0x-prefixed number, a device path,
 * a UUID, a word. */
static void test_part_of_a_longer_field_is_not_a_pointer(void) {
  static const char *const forms[][2] = {
      {"max offset=0x", ""},
      {"path=/dev/disk/by-id/", ""},
      {"path=/dev/nvme-eui.", ""},
      {"vdev '/dev/disk/by-partuuid/", "-1234'"},
      {"guid ", "-1234"},
      {"name ", "_tank"},
      {"name ", "xyz"},
      {"name tank", ""}};
  for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
    char message[256];
    snprintf(message, sizeof(message), "%s%s%s", forms[i][0], ptr(ADDR),
             forms[i][1]);
    run_message(message);
    TH_CHECK(th_cap[0] == '\0');
  }
}

/* A value outside every kernel window is not an address the component may
 * report, where there is one to be outside of. */
static void test_drops_a_non_kernel_value(void) {
  char message[128];
  snprintf(message, sizeof(message), "zio=%s", ptr(0));
  run_message(message);
  TH_CHECK(th_cap[0] == '\0');
  if ((unsigned long)KERNEL_VIRT_VAS_START <= 0xbad000ul)
    return;
  snprintf(message, sizeof(message), "zio=%s", ptr(0xbad000ul));
  run_message(message);
  TH_CHECK(th_cap[0] == '\0');
}

/* An empty log is a live ZFS with nothing recorded: the source is present and
 * the technique applied, so this is exit 0 with no result rather than a claim
 * that ZFS is absent. */
static void test_empty_log_emits_nothing(void) {
  th_sysroot_write(LOG, "");
  TH_CHECK(run_staged() == 0);
  TH_CHECK(th_cap[0] == '\0');
}

/* No file at all is ZFS not loaded — provably inapplicable, not a miss. */
static void test_absent_log_is_unavailable(void) {
  char full[TH_SYSROOT_MAX];
  th_sysroot_path(LOG, full, sizeof(full));
  unlink(full);
  TH_CHECK(run_staged() == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(th_cap[0] == '\0');
}

int main(void) {
  th_sysroot_init("zfs_dbgmsg");
  TEST_SUITE("zfs_dbgmsg");

  BEGIN_CATEGORY("Pointer recovery");
  RUN(test_every_pointer_on_a_line);
  RUN(test_every_place_a_pointer_is_printed);
  RUN(test_pointer_of_digits_only);
  RUN(test_repeated_pointer_is_emitted_once);
  RUN(test_pointer_at_the_end_of_a_long_line);

  BEGIN_CATEGORY("Rejection");
  RUN(test_other_widths_are_not_pointers);
  RUN(test_decimal_number_is_not_a_pointer);
  RUN(test_part_of_a_longer_field_is_not_a_pointer);
  RUN(test_drops_a_non_kernel_value);
  RUN(test_empty_log_emits_nothing);
  RUN(test_absent_log_is_unavailable);

  return TEST_DONE();
}
