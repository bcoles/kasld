// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What this build knows of the address space before a run starts: the table
// that describes each region, and the constants the architecture fixes. Both
// are defined in src/region_info.c.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REGION_INFO_H
#define KASLD_REGION_INFO_H

#include "regions.h"
#include "vocabulary.h"

/* =========================================================================
 * Region info table
 *
 * Per-region: canonical section name (for render grouping), default base
 * alignment, and VAS-bound resolver. derive_vas != NULL means the region's
 * bounds are computed by it at each call; otherwise static_vas applies.
 *
 * derive_vas implementations must produce valid bounds for any module band,
 * including the compile-time one — never crash, never return inverted
 * ranges. Compiled per-arch via the arch header pattern.
 * ========================================================================= */
struct region_info {
  const char *wire_name;    /* token on the wire (also kasld_region_wire) */
  const char *section_name; /* render grouping; "" allowed */
  /* VAS resolution. derive_vas != NULL → use it; else use static_vas.
   * REGION_UNKNOWN: both zero/NULL — result_in_bounds short-circuits. */
  struct {
    unsigned long lo, hi;
  } static_vas;
  void (*derive_vas)(const struct kasld_module_band *, unsigned long *lo,
                     unsigned long *hi);
};

extern const struct region_info region_info[REGION__COUNT];

/* =========================================================================
 * Address-space constants: what this build of the architecture fixes before a
 * run starts. `layout` is const, so nothing learned during a run can be stored
 * in it; what the engine resolved is in the report model (report.h).
 * =========================================================================
 */
struct kasld_layout {
  unsigned long virt_kernel_vas_start;
  unsigned long virt_kernel_vas_end;
  unsigned long image_align;
  unsigned long virt_image_base_default;
};
extern const struct kasld_layout layout;

#endif /* KASLD_REGION_INFO_H */
