// This file is part of KASLD - https://github.com/bcoles/kasld
//
// riscv64 SATP mode detection via mmap boundary probes, emitting the virtual
// address width and PAGE_OFFSET.
//
// PROBING-phase component. On riscv64
// TASK_SIZE = 1UL << (VA_BITS - 1), and the kernel rejects MAP_FIXED mappings
// at or above TASK_SIZE with ENOMEM. Two sequential probes distinguish all
// three supported SATP modes:
//
//   probe 1 at 1<<38 (SV39 boundary):
//     ENOMEM  -> SV39: PAGE_OFFSET depends on the kernel, which the probe does
//                 not identify, so the range of every base an SV39 kernel has
//                 used is emitted (listed in arch/riscv64.h).
//     success -> SV48 or SV57; continue to probe 2.
//   probe 2 at 1<<47 (SV48 boundary):
//     ENOMEM  -> SV48: PAGE_OFFSET = 0xffffaf8000000000 exactly.
//     success -> SV57: PAGE_OFFSET = 0xff60000000000000 exactly.
//
// PAGE_OFFSET is not randomized on riscv64, so the SV48/SV57 values are exact;
// the engine pins Q_PAGE_OFFSET to them (page_offset_from_landmark), and treats
// the SV39 range as a [lower, upper] bound. It is a PROBING component: the
// engine reads component results, and an active probe belongs behind the
// subprocess boundary.
//
// Leak primitive: virtual (kernel direct-map base) via the mmap syscall;
// unprivileged, no sysctl gate. riscv64 only.
//
// A probe that is refused for a reason unrelated to the address, or a kernel
// that ignores MAP_FIXED_NOREPLACE, says nothing about the mode.
// kasld_below_task_size() tells these from the boundary, and the component then
// emits nothing.
// ---
// <bcoles@gmail.com>

#if !(defined(__riscv) && __riscv_xlen == 64)
#error "Architecture is not supported"
#endif

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/task_size.h"
#include <stdio.h>

KASLD_EXPLAIN(
    "Probes mmap(MAP_FIXED) at 1<<38 then 1<<47 on riscv64 to detect "
    "the SATP mode: ENOMEM at 1<<38 means SV39 (PAGE_OFFSET window "
    "[0xffffffd600000000, 0xffffffff80000000]); ENOMEM at 1<<47 means "
    "SV48 (PAGE_OFFSET 0xffffaf8000000000); success at both means SV57 "
    "(PAGE_OFFSET 0xff60000000000000). PAGE_OFFSET is not randomized "
    "on riscv64, so SV48/SV57 are exact. riscv64 only; unprivileged.");

KASLD_META("method:inferred\n"
           "phase:probing\n"
           "discloses:virtual\n"
           "source:live\n");

#define RISCV_TASK_SIZE_SV39 (1UL << 38)
#define RISCV_TASK_SIZE_SV48 (1UL << 47)

int main(void) {
  if (kasld_skip_live_probe("VA_BITS mmap"))
    return 0;
  /* Live mmap boundary probe of the running VA space. */

  /* --- probe 1: SV39 boundary (1<<38) --- */
  switch (kasld_below_task_size(RISCV_TASK_SIZE_SV39)) {
  case 0:
    kasld_info("mmap(1<<38) rejected: SV39");
    kasld_emit_scalar(SF_VIRT_ADDR_BITS, 39, CONF_INFERRED);
    kasld_found("PAGE_OFFSET: [%#lx, %#lx]", RISCV_SV39_PAGE_OFFSET_MIN,
                RISCV_SV39_PAGE_OFFSET_MAX);
    kasld_result_range(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET,
                       RISCV_SV39_PAGE_OFFSET_MIN, RISCV_SV39_PAGE_OFFSET_MAX,
                       NULL, CONF_INFERRED);
    return 0;
  case 1:
    break;
  default:
    kasld_info("mmap(1<<38) does not show the SATP mode; not inferring");
    return 0;
  }

  /* --- probe 2: SV48 boundary (1<<47) --- */
  unsigned long virt_page_offset, va_bits;
  switch (kasld_below_task_size(RISCV_TASK_SIZE_SV48)) {
  case 0:
    va_bits = 48;
    virt_page_offset = RISCV_SV48_PAGE_OFFSET;
    kasld_info("mmap(1<<47) rejected: SV48");
    break;
  case 1:
    va_bits = 57;
    virt_page_offset = RISCV_SV57_PAGE_OFFSET;
    kasld_info("mmap(1<<47) accepted: SV57");
    break;
  default:
    kasld_info("mmap(1<<47) does not show the SATP mode; not inferring");
    return 0;
  }
  kasld_emit_scalar(SF_VIRT_ADDR_BITS, va_bits, CONF_INFERRED);
  kasld_found("PAGE_OFFSET: %#lx", virt_page_offset);
  kasld_result_base(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, virt_page_offset, NULL,
                    CONF_INFERRED);
  return 0;
}
