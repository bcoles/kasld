// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for pin_cpu() and the paired pin_cpu_scoped()/unpin_cpu()
// (cpu.h).
//
// pin_cpu() pins the side-channel probes to a single CPU for stable timing. It
// must pin to an ALLOWED CPU: under a cgroup cpuset (or `taskset`) that
// excludes the caller's preferred CPU, the old code hardcoded the preference,
// silently failed the sched_setaffinity, and left the probe running across
// several CPUs. These tests drive it against a restricted affinity mask and
// check it lands on an allowed CPU.
//
// pin_cpu_scoped() adds the other half a caller that keeps running needs: the
// mask it found is handed back by unpin_cpu(), and a restricted mask is handed
// back as restricted rather than widened. Each test saves and restores the
// process affinity.
//
// The three facts read from /proc/cpuinfo are three-valued, because the file
// may not be readable and "could not tell" is not "no". The cases drive them
// over a staged sysroot, so what each state means is pinned by the fixture
// rather than by whatever the host this runs on happens to report -- which
// also makes the unknown state reachable at all. cpu.h is x86_64-only, so the
// suite is inert elsewhere.
// ---
// <bcoles@gmail.com>

#if defined(__x86_64__) || defined(__amd64__)

#define _GNU_SOURCE /* cpu.h uses sched_getaffinity / CPU_ISSET / CPU_SETSIZE  \
                     */
#include "include/cpu.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <sched.h>
#include <stdio.h>

/* CPUs the process is currently allowed on, ascending. Returns the count. */
static int allowed_cpus(int *list, int max) {
  cpu_set_t m;
  CPU_ZERO(&m);
  if (sched_getaffinity(0, sizeof(m), &m) != 0)
    return 0;
  int n = 0;
  for (int c = 0; c < CPU_SETSIZE && n < max; c++)
    if (CPU_ISSET(c, &m))
      list[n++] = c;
  return n;
}

/* Do two affinity masks hold exactly the same CPUs? Written out rather than
 * using CPU_EQUAL so the check does not depend on which libc provides it. */
static int masks_equal(const cpu_set_t *a, const cpu_set_t *b) {
  for (int c = 0; c < CPU_SETSIZE; c++)
    if (CPU_ISSET(c, a) != CPU_ISSET(c, b))
      return 0;
  return 1;
}

/* The single CPU the process is pinned to, or -1 if not pinned to exactly one.
 */
static int current_single_cpu(void) {
  cpu_set_t m;
  CPU_ZERO(&m);
  if (sched_getaffinity(0, sizeof(m), &m) != 0 || CPU_COUNT(&m) != 1)
    return -1;
  for (int c = 0; c < CPU_SETSIZE; c++)
    if (CPU_ISSET(c, &m))
      return c;
  return -1;
}

/* Preferred CPU is allowed -> keep it. */
static void test_pin_cpu_keeps_allowed_preference(void) {
  int cpus[64];
  int n = allowed_cpus(cpus, 64);
  if (n < 2)
    return; /* need a non-zero preferred CPU that exists */
  cpu_set_t orig;
  CPU_ZERO(&orig);
  sched_getaffinity(0, sizeof(orig), &orig);

  TH_CHECK(pin_cpu(cpus[1]) == cpus[1]);
  TH_CHECK(current_single_cpu() == cpus[1]);

  sched_setaffinity(0, sizeof(orig), &orig);
}

/* Preferred CPU excluded by the affinity mask -> fall back to the lowest
 * allowed CPU (the bug: the old code failed silently and stayed multi-CPU). */
static void test_pin_cpu_falls_back_when_pref_excluded(void) {
  int cpus[64];
  int n = allowed_cpus(cpus, 64);
  if (n < 2)
    return;
  cpu_set_t orig;
  CPU_ZERO(&orig);
  sched_getaffinity(0, sizeof(orig), &orig);

  /* Restrict to every allowed CPU except the first, then ask for the first. */
  cpu_set_t sub;
  CPU_ZERO(&sub);
  for (int i = 1; i < n; i++)
    CPU_SET(cpus[i], &sub);
  TH_CHECK(sched_setaffinity(0, sizeof(sub), &sub) == 0);

  TH_CHECK(pin_cpu(cpus[0]) == cpus[1]); /* excluded pref -> lowest allowed */
  TH_CHECK(current_single_cpu() == cpus[1]);

  sched_setaffinity(0, sizeof(orig), &orig);
}

/* A single-CPU mask -> pin to that CPU regardless of the preference. */
static void test_pin_cpu_single_cpu_mask(void) {
  int cpus[64];
  int n = allowed_cpus(cpus, 64);
  if (n < 1)
    return;
  cpu_set_t orig;
  CPU_ZERO(&orig);
  sched_getaffinity(0, sizeof(orig), &orig);

  int only = cpus[n - 1];
  cpu_set_t one;
  CPU_ZERO(&one);
  CPU_SET(only, &one);
  TH_CHECK(sched_setaffinity(0, sizeof(one), &one) == 0);

  TH_CHECK(pin_cpu(0) == only); /* 0 may be excluded; only one choice anyway */
  TH_CHECK(current_single_cpu() == only);

  sched_setaffinity(0, sizeof(orig), &orig);
}

/* The paired call hands the mask back: after unpin_cpu() the process is on
 * exactly the CPUs it was on before, whatever pin_cpu_scoped() narrowed it to.
 * A caller that keeps running after a timing scan depends on this; a component
 * that exits does not, which is why the plain pin_cpu() does not do it. */
static void test_pin_cpu_scoped_restores_mask(void) {
  cpu_set_t orig;
  CPU_ZERO(&orig);
  if (sched_getaffinity(0, sizeof(orig), &orig) != 0)
    return;

  struct cpu_pin pin;
  int cpu = pin_cpu_scoped(&pin);
  if (cpu >= 0) {
    TH_CHECK(current_single_cpu() == cpu);
    TH_CHECK(pin.restore == 1);
  }
  unpin_cpu(&pin);

  cpu_set_t now;
  CPU_ZERO(&now);
  TH_CHECK(sched_getaffinity(0, sizeof(now), &now) == 0);
  TH_CHECK(masks_equal(&now, &orig));
}

/* The mask handed back is the one that was in force, not the full machine: a
 * cpuset or `taskset` that restricted the caller must still be restricting it
 * afterwards. */
static void test_pin_cpu_scoped_restores_restricted_mask(void) {
  int cpus[64];
  int n = allowed_cpus(cpus, 64);
  if (n < 2)
    return;
  cpu_set_t orig;
  CPU_ZERO(&orig);
  sched_getaffinity(0, sizeof(orig), &orig);

  /* Restrict to every allowed CPU except the first. */
  cpu_set_t sub;
  CPU_ZERO(&sub);
  for (int i = 1; i < n; i++)
    CPU_SET(cpus[i], &sub);
  TH_CHECK(sched_setaffinity(0, sizeof(sub), &sub) == 0);

  struct cpu_pin pin;
  TH_CHECK(pin_cpu_scoped(&pin) != cpus[0]); /* excluded CPU is not a choice */
  unpin_cpu(&pin);

  cpu_set_t now;
  CPU_ZERO(&now);
  TH_CHECK(sched_getaffinity(0, sizeof(now), &now) == 0);
  TH_CHECK(masks_equal(&now, &sub));

  sched_setaffinity(0, sizeof(orig), &orig);
}

/* unpin_cpu() on a pin that did not take is inert: it must not write a mask it
 * never read, which is what a failed sched_getaffinity leaves it holding. */
static void test_unpin_cpu_without_pin_is_inert(void) {
  cpu_set_t orig;
  CPU_ZERO(&orig);
  if (sched_getaffinity(0, sizeof(orig), &orig) != 0)
    return;

  struct cpu_pin pin;
  CPU_ZERO(&pin.saved); /* a mask that would be wrong to install */
  pin.restore = 0;
  unpin_cpu(&pin);

  cpu_set_t now;
  CPU_ZERO(&now);
  TH_CHECK(sched_getaffinity(0, sizeof(now), &now) == 0);
  TH_CHECK(masks_equal(&now, &orig));
}

/* A cpuinfo whose flags line carries `extra`, plus a vendor line so the vendor
 * is answered from the fixture and not from the part this runs on. */
static void stage_cpuinfo_flags(const char *extra) {
  char buf[512];
  snprintf(buf, sizeof(buf),
           "processor\t: 0\n"
           "vendor_id\t: AuthenticAMD\n"
           "flags\t\t: fpu vme de pse tsc msr%s%s\n",
           *extra ? " " : "", extra);
  th_sysroot_write("/proc/cpuinfo", buf);
}

/* The kernel sets the "pti" flag when page-table isolation is in force. */
static void test_kpti_on_from_flags(void) {
  stage_cpuinfo_flags("pti");
  TH_CHECK(detect_kpti_state() == KPTI_ON);
}

static void test_kpti_off_from_flags(void) {
  stage_cpuinfo_flags("");
  TH_CHECK(detect_kpti_state() == KPTI_OFF);
}

/* The defect this replaced: an unreadable file returned the same value as a
 * flags line with no pti in it, so "could not tell" read as "KPTI is off" --
 * and the sites that decide on it could not tell the two apart. */
static void test_kpti_unknown_when_unreadable(void) {
  th_sysroot_rm("/proc/cpuinfo");
  TH_CHECK(detect_kpti_state() == KPTI_UNKNOWN);
}

/* A readable file with no flags line states nothing about KPTI either. */
static void test_kpti_unknown_without_flags_line(void) {
  th_sysroot_write("/proc/cpuinfo", "processor\t: 0\n");
  TH_CHECK(detect_kpti_state() == KPTI_UNKNOWN);
}

/* The kernel exports "la57" only when 5-level paging is actually in use. */
static void test_paging_l5_from_flags(void) {
  stage_cpuinfo_flags("la57");
  TH_CHECK(detect_paging_levels() == PAGING_L5);
}

static void test_paging_l4_from_flags(void) {
  stage_cpuinfo_flags("");
  TH_CHECK(detect_paging_levels() == PAGING_L4);
}

/* The depth selects which address space a probe walks, so an unreadable file
 * must not read as 4-level. */
static void test_paging_unknown_when_unreadable(void) {
  th_sysroot_rm("/proc/cpuinfo");
  TH_CHECK(detect_paging_levels() == PAGING_UNKNOWN);
}

/* A refused read is the target's policy and a missing file is how it was
 * built. Only the second is reachable here -- a test that cannot assume it is
 * unprivileged cannot stage a denial -- so this pins the half that is: a
 * missing file reports its absence rather than defaulting to the denial. */
static void test_cpuinfo_access_readable_then_absent(void) {
  stage_cpuinfo_flags("");
  TH_CHECK(detect_cpuinfo_access() == CPUINFO_READABLE);
  th_sysroot_rm("/proc/cpuinfo");
  TH_CHECK(detect_cpuinfo_access() == CPUINFO_ABSENT);
}

/* /proc/cpuinfo carries a "vmx flags" line on a VMX part, and it is not the
 * flags line: taking it for one would let an absent pti flag in it read as
 * "KPTI is off" on a file that never stated the real flags at all. */
static void test_vmx_flags_line_is_not_the_flags_line(void) {
  th_sysroot_write("/proc/cpuinfo", "processor\t: 0\n"
                                    "vmx flags\t: vnmi preemption_timer\n");
  TH_CHECK(detect_kpti_state() == KPTI_UNKNOWN);
  TH_CHECK(detect_paging_levels() == PAGING_UNKNOWN);
}

/* The real flags line still answers when a vmx flags line sits beside it. */
static void test_flags_line_found_beside_vmx_flags(void) {
  th_sysroot_write("/proc/cpuinfo", "processor\t: 0\n"
                                    "vmx flags\t: vnmi preemption_timer\n"
                                    "flags\t\t: fpu pti la57\n");
  TH_CHECK(detect_kpti_state() == KPTI_ON);
  TH_CHECK(detect_paging_levels() == PAGING_L5);
}

/* A flag is a whole word: one that merely begins with "pti" is not pti. */
static void test_flag_match_is_whole_word(void) {
  th_sysroot_write("/proc/cpuinfo", "processor\t: 0\n"
                                    "flags\t\t: fpu ptitest la57x\n");
  TH_CHECK(detect_kpti_state() == KPTI_OFF);
  TH_CHECK(detect_paging_levels() == PAGING_L4);
}

/* The vendor comes from the fixture, whatever part this runs on. */
static void test_vendor_from_staged_file(void) {
  stage_cpuinfo_flags("");
  TH_CHECK(detect_cpu_vendor() == CPU_VENDOR_AMD);
}

/* CPUID answers for the machine this process is executing on, so it is not an
 * answer about a captured tree. With the facts coming from a capture and the
 * file unreadable, the vendor stays unknown rather than borrowing this host's.
 * Staging a sysroot at all is what puts the run in that mode. */
static void test_vendor_unknown_under_capture(void) {
  th_sysroot_rm("/proc/cpuinfo");
  TH_CHECK(kasld_fact_source() == KASLD_FACTS_CAPTURE);
  TH_CHECK(detect_cpu_vendor() == CPU_VENDOR_UNKNOWN);
}

int main(void) {
  th_sysroot_init("cpu");
  TEST_SUITE("pin_cpu affinity");
  BEGIN_CATEGORY("cpuset-aware pinning");
  RUN(test_pin_cpu_keeps_allowed_preference);
  RUN(test_pin_cpu_falls_back_when_pref_excluded);
  RUN(test_pin_cpu_single_cpu_mask);
  BEGIN_CATEGORY("paired pin / restore");
  RUN(test_pin_cpu_scoped_restores_mask);
  RUN(test_pin_cpu_scoped_restores_restricted_mask);
  RUN(test_unpin_cpu_without_pin_is_inert);
  BEGIN_CATEGORY("cpuinfo-derived facts (staged)");
  RUN(test_kpti_on_from_flags);
  RUN(test_kpti_off_from_flags);
  RUN(test_kpti_unknown_when_unreadable);
  RUN(test_kpti_unknown_without_flags_line);
  RUN(test_paging_l5_from_flags);
  RUN(test_paging_l4_from_flags);
  RUN(test_paging_unknown_when_unreadable);
  RUN(test_cpuinfo_access_readable_then_absent);
  RUN(test_vmx_flags_line_is_not_the_flags_line);
  RUN(test_flags_line_found_beside_vmx_flags);
  RUN(test_flag_match_is_whole_word);
  RUN(test_vendor_from_staged_file);
  RUN(test_vendor_unknown_under_capture);
  return TEST_DONE();
}

#else /* cpu.h is x86_64-only */

#include "test_harness.h"

int main(void) {
  TEST_SUITE("cpu.h facts and pinning (x86_64 only - inert here)");
  return TEST_DONE();
}

#endif
