// This file is part of KASLD - https://github.com/bcoles/kasld
//
// x86_64 active paging-level detection via an mmap boundary probe.
//
// PROBING-phase component. On x86_64 the user address space ends at ~1<<47
// under 4-level paging and ~1<<56 under 5-level (LA57); the kernel hands out
// addresses above the 47-bit default window only when the requested hint is
// itself above it. A one-page MAP_FIXED_NOREPLACE probe at 1<<48 therefore
// maps iff 5-level paging is ACTIVE — distinguishing it from a merely
// LA57-capable CPU that booted 4-level (where /proc/cpuinfo still reports 57).
//
// The result is published as SF_VIRT_ADDR_BITS = 48 or 57, a statement of the
// ACTIVE paging width (not the CPU capability). va_bits_from_scalar pins
// Q_VA_BITS from it, which unlocks the RANDOMIZE_MEMORY budget bounds on
// LA57-capable hardware that exposes no direct-map leak.
//
// A probe that is refused for a reason unrelated to the address says nothing
// about the paging level, and neither does one on a kernel that ignores
// NOREPLACE (pre-v4.17). kasld_below_task_size() tells these from the boundary,
// and the component then emits nothing rather than guess.
//
// Leak primitive: none — a paging-level detection via the mmap syscall.
// Unprivileged, no sysctl gate. x86_64 only.
// ---
// <bcoles@gmail.com>

#if !defined(__x86_64__) && !defined(__amd64__)
#error "Architecture is not supported"
#endif

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/task_size.h"
#include <stdio.h>

KASLD_EXPLAIN(
    "Probes mmap(MAP_FIXED_NOREPLACE) at 1<<48 on x86_64: it maps only when "
    "5-level paging is ACTIVE, distinguishing real LA57 from an LA57-capable "
    "CPU booted 4-level (where /proc/cpuinfo still shows 57). Publishes the "
    "active paging width. x86_64 only; unprivileged.");

KASLD_META("method:inferred\n"
           "phase:probing\n"
           "discloses:facts\n"
           "source:live\n");

int main(void) {
  if (kasld_skip_live_probe("x86_64 paging-level mmap"))
    return 0;

  /* 1<<48 is beyond the 4-level user window and inside the 5-level one. */
  unsigned long va_bits;
  switch (kasld_below_task_size(1UL << 48)) {
  case 1:
    va_bits = 57;
    break;
  case 0:
    va_bits = 48;
    break;
  default:
    kasld_info("mmap(1<<48) does not show the paging level; not inferring");
    return 0;
  }

  kasld_info("active paging level: %s (VA_BITS=%lu)",
             va_bits == 57 ? "5-level" : "4-level", va_bits);
  kasld_emit_scalar(SF_VIRT_ADDR_BITS, va_bits, CONF_INFERRED);
  return 0;
}
