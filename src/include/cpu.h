// This file is part of KASLD - https://github.com/bcoles/kasld
//
// CPU detection and feature query primitives for x86_64.
//
// Shared by side-channel components that need CPU vendor identification,
// KPTI detection, CPU feature checks, and core pinning.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_CPU_H
#define KASLD_CPU_H

#if !defined(__x86_64__) && !defined(__amd64__)
#error "cpu.h: x86_64 only"
#endif

#include "include/kasld/sysroot.h"

#include <cpuid.h>
#include <errno.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * /proc/cpuinfo availability
 * =========================================================================
 */

/* Why /proc/cpuinfo cannot answer. The three facts below are read from that
 * one file, and a site that declines because a fact is unestablished must say
 * which of two different things happened: a refused read is the target's
 * policy, a missing file is how it was built, and reporting a denial as an
 * absence records a configuration as a build. open() reports both by failing,
 * so errno is what separates them (see kasld_exit_for_errno).
 *
 * The file is opened here rather than a reason being carried out of one of the
 * detectors, so the errno this reads belongs to this open and to nothing
 * in between. */
enum cpuinfo_access {
  CPUINFO_READABLE = 0,
  CPUINFO_ABSENT, /* not there to read */
  CPUINFO_DENIED, /* present, and access was refused */
};

__attribute__((unused)) static enum cpuinfo_access detect_cpuinfo_access(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (f) {
    fclose(f);
    return CPUINFO_READABLE;
  }
  return (errno == EACCES || errno == EPERM) ? CPUINFO_DENIED : CPUINFO_ABSENT;
}

/* One phrase naming why a fact from that file is unestablished, for a message
 * that has to say which of the three it was. A readable file that carries no
 * flags line is the third: it is present and permitted, and still states
 * nothing, so a message calling it unreadable would name the wrong cause. */
__attribute__((unused)) static const char *cpuinfo_access_phrase(void) {
  switch (detect_cpuinfo_access()) {
  case CPUINFO_DENIED:
    return "/proc/cpuinfo read refused";
  case CPUINFO_ABSENT:
    return "/proc/cpuinfo not readable";
  case CPUINFO_READABLE:
    break;
  }
  return "/proc/cpuinfo carries no flags line";
}

/* Does this line's field name -- the text before the colon, less trailing
 * whitespace -- equal `name`? /proc/cpuinfo carries a "vmx flags" line beside
 * the "flags" line, and a substring test accepts the first for the second.
 * Which line was seen decides whether an absent capability flag means the
 * capability is off or means nothing was read, so the wrong line is not a
 * cosmetic mismatch. */
__attribute__((unused)) static bool cpuinfo_field_is(const char *line,
                                                     const char *name) {
  const char *end = strchr(line, ':');
  size_t n = strlen(name);
  if (!end)
    return false;
  while (end > line && (end[-1] == ' ' || end[-1] == '\t'))
    end--;
  return (size_t)(end - line) == n && strncmp(line, name, n) == 0;
}

/* Is `flag` one of the whole words in a flags line? A plain substring test also
 * matches a longer flag that merely begins with it. */
__attribute__((unused)) static bool cpuinfo_has_flag(const char *line,
                                                     const char *flag) {
  size_t n = strlen(flag);
  const char *p = line;
  while ((p = strstr(p, flag)) != NULL) {
    char before = (p == line) ? ' ' : p[-1];
    char after = p[n];
    if ((before == ' ' || before == '\t' || before == ':') &&
        (after == ' ' || after == '\t' || after == '\n' || after == '\0'))
      return true;
    p += n;
  }
  return false;
}

/* =========================================================================
 * CPU vendor detection
 * =========================================================================
 */

#define CPU_VENDOR_UNKNOWN 0
#define CPU_VENDOR_AMD 1
#define CPU_VENDOR_INTEL 2

__attribute__((unused)) static bool is_intel_cpu(void) {
  unsigned int eax, ebx, ecx, edx;
  __asm__ volatile("cpuid"
                   : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                   : "a"(0)
                   :);
  /* "GenuineIntel" = EBX:EDX:ECX */
  return ebx == 0x756e6547 && edx == 0x49656e69 && ecx == 0x6c65746e;
}

__attribute__((unused)) static bool is_amd_cpu(void) {
  unsigned int eax, ebx, ecx, edx;
  __asm__ volatile("cpuid"
                   : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                   : "a"(0)
                   :);
  /* "AuthenticAMD": ebx="Auth", edx="enti", ecx="cAMD" */
  return ebx == 0x68747541 && edx == 0x69746e65 && ecx == 0x444d4163;
}

/* The vendor straight from CPUID, for a read that cannot reach
 * /proc/cpuinfo. CPUID is where the kernel's own vendor_id comes from, so the
 * two agree -- but only about the machine this process is executing on. Under
 * a capture the facts describe another system, and this part's answer is not
 * that system's, so there the vendor stays unknown. */
__attribute__((unused)) static int cpu_vendor_cpuid(void) {
  if (kasld_fact_source() != KASLD_FACTS_LIVE)
    return CPU_VENDOR_UNKNOWN;
  if (is_amd_cpu())
    return CPU_VENDOR_AMD;
  if (is_intel_cpu())
    return CPU_VENDOR_INTEL;
  return CPU_VENDOR_UNKNOWN;
}

__attribute__((unused)) static int detect_cpu_vendor(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (!f)
    return cpu_vendor_cpuid();

  char *line = NULL;
  size_t len = 0;
  int cpu = CPU_VENDOR_UNKNOWN;
  while (getline(&line, &len, f) != -1) {
    if (strstr(line, "vendor") == NULL)
      continue;
    if (strstr(line, "AuthenticAMD") != NULL) {
      cpu = CPU_VENDOR_AMD;
      break;
    }
    if (strstr(line, "GenuineIntel") != NULL) {
      cpu = CPU_VENDOR_INTEL;
      break;
    }
  }
  free(line);
  fclose(f);
  if (cpu == CPU_VENDOR_UNKNOWN)
    return cpu_vendor_cpuid();
  return cpu;
}

/* =========================================================================
 * KPTI detection
 * =========================================================================
 */

/* KPTI state. The three values are alternatives, not a yes/no with a failure
 * mode: UNKNOWN is the zero value, so a /proc/cpuinfo that could not be read
 * never reads as "KPTI off". The safe answer to UNKNOWN is not the same at
 * every call site -- a scan that cannot work under KPTI loses nothing by
 * running, while a technique that requires KPTI cannot be licensed by a state
 * nothing established -- so each caller states its own, and -Werror=switch is
 * what makes it answer. */
enum kpti_state {
  KPTI_UNKNOWN = 0,
  KPTI_OFF,
  KPTI_ON,
};

/* The "pti" flag is set by the kernel when page-table isolation is in force,
 * so a flags line that lacks it is a statement that KPTI is off. A readable
 * file with no flags line at all states nothing, and is reported as unknown
 * rather than as off. */
__attribute__((unused)) static enum kpti_state detect_kpti_state(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (!f)
    return KPTI_UNKNOWN;

  char *line = NULL;
  size_t len = 0;
  bool seen_flags = false;
  bool pti = false;
  while (getline(&line, &len, f) != -1) {
    if (!cpuinfo_field_is(line, "flags"))
      continue;
    seen_flags = true;
    if (cpuinfo_has_flag(line, "pti")) {
      pti = true;
      break;
    }
  }
  free(line);
  fclose(f);
  if (!seen_flags)
    return KPTI_UNKNOWN;
  return pti ? KPTI_ON : KPTI_OFF;
}

/* =========================================================================
 * Paging-level detection
 * =========================================================================
 */

/* Paging depth in force, which selects between the L4 and L5 kernel region
 * bases. One axis with a mandatory value: the depth decides which address
 * space a probe walks, so a caller that cannot establish it is scanning a
 * window whose meaning it does not know, and UNKNOWN as the zero value is what
 * stops that reading as 4-level. */
enum paging_levels {
  PAGING_UNKNOWN = 0,
  PAGING_L4,
  PAGING_L5,
};

/* The kernel exports the "la57" flag in /proc/cpuinfo only when it is actually
 * using 5-level paging (it clears the feature otherwise, even on capable CPUs),
 * so a flags line carrying it states the live VA layout. As with the KPTI
 * flag, a readable file with no flags line states nothing. */
__attribute__((unused)) static enum paging_levels detect_paging_levels(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (!f)
    return PAGING_UNKNOWN;

  char *line = NULL;
  size_t len = 0;
  bool seen_flags = false;
  bool la57 = false;
  while (getline(&line, &len, f) != -1) {
    if (!cpuinfo_field_is(line, "flags"))
      continue;
    seen_flags = true;
    if (cpuinfo_has_flag(line, "la57")) {
      la57 = true;
      break;
    }
  }
  free(line);
  fclose(f);
  if (!seen_flags)
    return PAGING_UNKNOWN;
  return la57 ? PAGING_L5 : PAGING_L4;
}

/* =========================================================================
 * CPU feature checks (CPUID)
 * =========================================================================
 */

__attribute__((unused)) static int has_rdtscp(void) {
  unsigned int eax, ebx, ecx, edx;
  __asm__ volatile("cpuid"
                   : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                   : "a"(0x80000001)
                   :);
  return (edx >> 27) & 1;
}

__attribute__((unused)) static int has_rtm(void) {
  unsigned int eax, ebx, ecx, edx;
  if (__get_cpuid_max(0, NULL) >= 7) {
    __cpuid_count(7, 0, eax, ebx, ecx, edx);
    return (ebx >> 11) & 1;
  }
  return 0;
}

/* =========================================================================
 * CPU pinning
 * =========================================================================
 */

/* Pin the calling thread to a single CPU for stable timing. `pref` is the
 * caller's preferred CPU; if it is not in the process's allowed affinity mask
 * — e.g. a cgroup cpuset or `taskset` excludes it — fall back to the lowest
 * allowed CPU. The old code hardcoded `pref` and ignored the failure, so under
 * such a cpuset the affinity was left unchanged and the probe ran across
 * several CPUs (noisy). Best-effort: on any error the affinity is left as-is.
 * Returns the CPU pinned to, or -1 (callers may note a -1 as "unpinned"). */
__attribute__((unused)) static int pin_cpu(int pref) {
  cpu_set_t allowed;
  CPU_ZERO(&allowed);
  if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
    return -1;

  int target = -1;
  if (pref >= 0 && pref < CPU_SETSIZE && CPU_ISSET(pref, &allowed)) {
    target = pref; /* preference is allowed — keep it */
  } else {
    for (int c = 0; c < CPU_SETSIZE; c++) {
      if (CPU_ISSET(c, &allowed)) {
        target = c; /* lowest allowed CPU */
        break;
      }
    }
  }
  if (target < 0)
    return -1;

  cpu_set_t one;
  CPU_ZERO(&one);
  CPU_SET(target, &one);
  if (sched_setaffinity(0, sizeof(one), &one) != 0)
    return -1;
  return target;
}

/* Pin the calling thread to the CPU it is already running on, so that no
 * migration is forced and no fixed core is assumed. sched_getcpu() always
 * reports a CPU within the allowed affinity mask; where it fails it returns -1
 * and pin_cpu() falls back to the lowest allowed CPU. Callers that need one
 * named core call pin_cpu() directly. Returns the CPU pinned to, or -1. */
__attribute__((unused)) static int pin_cpu_current(void) {
  return pin_cpu(sched_getcpu());
}

/* Paired narrow-and-restore around a timing measurement. pin_cpu() narrows the
 * affinity mask and leaves it narrowed, which is right for a component that
 * exits immediately afterwards and wrong for anything that keeps running: a
 * measurement that needs one core for its own duration must not decide where
 * the rest of the thread's work runs. pin_cpu_scoped() records the mask it
 * found before narrowing it and unpin_cpu() puts that mask back; `restore` is
 * set only when both the read and the pin succeeded, so a failed pin leaves the
 * mask untouched and unpin_cpu() does nothing. Returns the CPU pinned to, or
 * -1. */
struct cpu_pin {
  cpu_set_t saved;
  int restore;
};

__attribute__((unused)) static int pin_cpu_scoped(struct cpu_pin *p) {
  int cpu;

  p->restore = 0;
  CPU_ZERO(&p->saved);
  if (sched_getaffinity(0, sizeof(p->saved), &p->saved) != 0)
    return pin_cpu_current(); /* nothing to hand back: pin without a restore */

  cpu = pin_cpu_current();
  if (cpu >= 0)
    p->restore = 1;
  return cpu;
}

__attribute__((unused)) static void unpin_cpu(struct cpu_pin *p) {
  if (!p->restore)
    return;
  p->restore = 0;
  (void)sched_setaffinity(0, sizeof(p->saved), &p->saved);
}

#endif /* KASLD_CPU_H */
