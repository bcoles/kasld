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
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

__attribute__((unused)) static int detect_cpu_vendor(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (!f)
    return CPU_VENDOR_UNKNOWN;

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
  return cpu;
}

/* =========================================================================
 * KPTI detection
 * =========================================================================
 */

__attribute__((unused)) static bool detect_kpti(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (!f)
    return false;

  char *line = NULL;
  size_t len = 0;
  bool pti = false;
  while (getline(&line, &len, f) != -1) {
    if (strstr(line, "flags") == NULL)
      continue;
    if (strstr(line, " pti") != NULL) {
      pti = true;
      break;
    }
  }
  free(line);
  fclose(f);
  return pti;
}

/* =========================================================================
 * Paging-level detection
 * =========================================================================
 */

/* 5-level paging (LA57) active. The kernel exports the "la57" flag in
 * /proc/cpuinfo only when it is actually using 5-level paging (it clears the
 * feature otherwise, even on capable CPUs), so this reflects the live VA layout
 * — which selects between the L4 and L5 kernel region bases. */
__attribute__((unused)) static bool detect_la57(void) {
  FILE *f = kasld_fopen("/proc/cpuinfo", "r");
  if (!f)
    return false;

  char *line = NULL;
  size_t len = 0;
  bool la57 = false;
  while (getline(&line, &len, f) != -1) {
    if (strstr(line, "flags") == NULL)
      continue;
    if (strstr(line, " la57") != NULL) {
      la57 = true;
      break;
    }
  }
  free(line);
  fclose(f);
  return la57;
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
