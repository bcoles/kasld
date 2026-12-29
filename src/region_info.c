// This file is part of KASLD - https://github.com/bcoles/kasld
//
// region_info[] — per-region wire name, render section, and VAS-bound
// resolver. Generated from the KASLD_REGION_LIST X-macro in
// kasld/vocabulary.h so the enum, wire table, and this descriptor table all
// stay in sync from a single source row. Also `layout`, the address-space
// constants of the architecture this binary was built for.
//
// Adding a region: edit the X-list in kasld/vocabulary.h. Don't add entries
// here. Per-region VAS rules live in the VAS_*_STATIC / VAS_*_DERIVE pairs
// below; if a region needs a brand-new VAS shape, add a new pair and a
// matching `kind` token to its X-list row.
// ---
// <bcoles@gmail.com>

#include "include/kasld/region_info.h"

/* What this build of the architecture fixes; see struct kasld_layout. */
const struct kasld_layout layout = {
    .virt_kernel_vas_start = KERNEL_VIRT_VAS_START,
    .virt_kernel_vas_end = KERNEL_VIRT_VAS_END,
    .image_align = IMAGE_ALIGN,
    .virt_image_base_default = KERNEL_VIRT_TEXT_DEFAULT,
};

/* =========================================================================
 * derive_vas implementations
 *
 * Contract: produce valid (lo <= hi) bounds for any module band, including the
 * compile-time one in force before the engine has resolved. Never crash.
 * ========================================================================= */

static void derive_vas_page_offset(const struct kasld_module_band *mods,
                                   unsigned long *lo, unsigned long *hi) {
  /* The widest plausible PAGE_OFFSET range, from the arch header. Never a
   * resolved window: a validation window has to be independent of the records
   * it validates, or inference over one record can reject another by moving the
   * bound above it in between. */
  (void)mods;
  *lo = (unsigned long)KERNEL_VIRT_VAS_START;
  *hi = (unsigned long)KERNEL_VIRT_VAS_END;
}

#if TEXT_TRACKS_DIRECTMAP
static void
derive_vas_module_region_coupled(const struct kasld_module_band *mods,
                                 unsigned long *lo, unsigned long *hi) {
  *lo = mods->lo;
  *hi = mods->hi;
}
#endif

/* =========================================================================
 * VAS-kind dispatch
 *
 * One pair per kind: VAS_<kind>_STATIC is the static_vas initializer,
 * VAS_<kind>_DERIVE is the derive_vas function pointer (NULL for regions
 * with no runtime derivation). The X-list row's `kind` token selects
 * which pair lands in the row's region_info entry via token-pasting.
 * ========================================================================= */

/* K_OPEN: any address admitted. Used for all DRAM-resident regions,
 * MMIO, and the kernel-image regions (which legitimately appear in both
 * phys and virt contexts). */
#define VAS_K_OPEN_STATIC {0, ULONG_MAX}
#define VAS_K_OPEN_DERIVE NULL

/* K_VIRT: virtual-only regions bounded by the architectural kernel VAS
 * window (DIRECTMAP / VMALLOC / VMEMMAP). Sub-VAS phys leaks are
 * rejected by result_in_bounds(). */
#define VAS_K_VIRT_STATIC {KERNEL_VIRT_VAS_START, KERNEL_VIRT_VAS_END}
#define VAS_K_VIRT_DERIVE NULL

/* K_PAGEOFFSET: PAGE_OFFSET itself, validated against the compile-time
 * KERNEL_VAS window to avoid the circular dependency with runtime
 * inference. (Bare `PAGE_OFFSET` as the kind token would collide with
 * the arch-header macro — see vocabulary.h note on the K_ prefix.) */
#define VAS_K_PAGEOFFSET_STATIC {0, 0}
#define VAS_K_PAGEOFFSET_DERIVE derive_vas_page_offset

/* K_MODULE: on coupled arches the range tracks the module band
 * (which shifts with PAGE_OFFSET); on decoupled arches the range is
 * fixed. */
#if TEXT_TRACKS_DIRECTMAP
#define VAS_K_MODULE_STATIC {0, 0}
#define VAS_K_MODULE_DERIVE derive_vas_module_region_coupled
#else
#define VAS_K_MODULE_STATIC {MODULES_START, MODULES_END}
#define VAS_K_MODULE_DERIVE NULL
#endif

/* Helpers: paste `kind` onto VAS_ and the suffix, then expand. The
 * K_ prefix on every kind token keeps `kind` from being pre-expanded
 * as an arch macro before the paste. */
#define VAS_STATIC(kind) VAS_##kind##_STATIC
#define VAS_DERIVE(kind) VAS_##kind##_DERIVE

/* =========================================================================
 * The table — generated from KASLD_REGION_LIST.
 * ========================================================================= */

const struct region_info region_info[REGION__COUNT] = {
    /* REGION_UNKNOWN — sentinel; result_in_bounds() short-circuits before
     * reading. Not in the X-list because it has no wire name and no VAS. */
    [REGION_UNKNOWN] =
        {
            .wire_name = "unknown",
            .section_name = "",
            .static_vas = {0, 0},
            .derive_vas = NULL,
        },

#define X(name, wire, sec, kind)                                               \
  [name] = {                                                                   \
      .wire_name = wire,                                                       \
      .section_name = sec,                                                     \
      .static_vas = VAS_STATIC(kind),                                          \
      .derive_vas = VAS_DERIVE(kind),                                          \
  },
    KASLD_REGION_LIST(X)
#undef X
};

/* Compile-time completeness check: REGION_UNKNOWN (hardcoded above) plus
 * one entry per KASLD_REGION_LIST element must total exactly REGION__COUNT.
 * Catches:
 *   - adding REGION_FOO to the enum without adding it to KASLD_REGION_LIST
 *     (count short),
 *   - adding to the list without bumping the enum (count long),
 *   - introducing a second hard-coded sentinel outside the X-loop. */
enum {
  kasld_region_list_count = 1 /* REGION_UNKNOWN, hardcoded above */
#define X(...) +1
  KASLD_REGION_LIST(X)
#undef X
};
/* Cast both sides to int so the comparison is between integers, not between
 * two distinct anonymous enum types (gcc's -Wenum-compare otherwise warns).
 * __extension__ silences -Wpedantic on the -std=c99 build path:
 * _Static_assert is a C11 keyword that gcc has supported as an extension
 * since well before then, but pedantic flags any post-C99 keyword. */
__extension__ _Static_assert(
    (int)kasld_region_list_count == (int)REGION__COUNT,
    "region_info[] must mention every kasld_region enumerator "
    "(plus REGION_UNKNOWN)");
