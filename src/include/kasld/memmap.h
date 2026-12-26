// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The address-space model: which regions the virtual and physical address
// spaces hold, where each may lie, what contains what, and which observations
// fall where. Built once from the report's resolved windows and the collected
// results; the map renderer draws it and works out nothing about the target
// itself.
//
// ---
// <bcoles@gmail.com>

#ifndef KASLD_MEMMAP_H
#define KASLD_MEMMAP_H

#include "internal.h"
#include "report.h"

/* Region identity, stable across ordering. Used to express containment: a
 * region names the region it lives INSIDE, not the slot that region happens to
 * occupy once the bands are ordered by address. VR_MODULES and VR_KERNEL_IMAGE
 * are always present, and each is also its region's index in `regions`. */
enum kasld_vregion_id {
  VR_NONE = -1,
  VR_MODULES = 0,
  VR_KERNEL_IMAGE,
  VR_DIRECTMAP,
  VR_VMALLOC,
  VR_VMEMMAP,
  VR_MEMORY,       /* the container the three regions above share */
  VR_UNATTRIBUTED, /* addresses in one of those three, which one unknown */
};

struct kasld_vregion {
  enum kasld_vregion_id id;
  /* The region whose span encloses this one, or VR_NONE for a top-level band.
   * The relation is one of spans, and three layouts have it:
   *   - kernel text is mapped THROUGH the direct map on TEXT_TRACKS_DIRECTMAP
   *     arches;
   *   - the span modules may occupy extends to both sides of the image where
   *     MODULES_ANCHOR is MOD_ANCHOR_BRACKETS_TEXT;
   *   - the direct map, vmalloc and vmemmap share one span in a fixed order
   *     where the architecture randomizes their bases together.
   * No stacking of disjoint bands can describe any of them. */
  enum kasld_vregion_id parent;

  unsigned long start, end;
  unsigned long leak_lo; /* 0 = no address observed in this region */
  unsigned long leak_hi; /* 0 = only one (or none) */

  /* What the engine resolved for the region's base, or NULL where it holds
   * nothing for it. Points into the report the model was built from. */
  const struct kasld_report_quantity *base;
  /* The engine resolved the region's base to one address. */
  int base_known;
  /* `start` is where the region begins at the lowest, and its extent is
   * unknown: `end` says nothing about the region's reach. */
  int base_only;
  /* `end` was COMPUTED rather than observed. */
  int extent_derived;
  /* Something proves the region is present in this span: an address observed
   * inside it, or a base the engine pinned. 0 = the span states where the
   * region MAY lie and nothing has been seen there. */
  int occupied;
  /* The span is one resolved address, and that address is the region's base.
   * Equal edges alone do not say so: a region drawn from one observed address
   * has them too. */
  int pinned;
};

/* One section of the kernel image at a known virtual address. */
struct kasld_image_part {
  enum kasld_region region; /* REGION_KERNEL_TEXT, _DATA or _BSS */
  unsigned long addr;
  unsigned long offset; /* from the image base */
  /* The address was worked out from the section's physical address rather than
   * observed. */
  int derived;
};

#define KASLD_VREGIONS_MAX 8
#define KASLD_IMAGE_PARTS_MAX 3

struct kasld_virt_map {
  /* Regions in the order a container lists its members. */
  struct kasld_vregion regions[KASLD_VREGIONS_MAX];
  int n_regions;
  /* Top-level bands, as indices into `regions`, ascending by address. */
  int bands[KASLD_VREGIONS_MAX];
  int n_bands;
  /* The image's sections, ascending, the base first. Empty unless the image
   * base is resolved and a section beyond it is located. */
  struct kasld_image_part parts[KASLD_IMAGE_PARTS_MAX];
  int n_parts;
  /* The ends of the kernel's half of the address space. */
  unsigned long floor, top;
  /* A member of the shared span has its base resolved, so not every boundary
   * in it is unknown. */
  int member_base_known;
};

/* One observed physical address. */
struct kasld_phys_point {
  unsigned long addr;
  enum kasld_region region;
  /* The name the source gave it, or NULL. Points into the results. */
  const char *name;
  /* What a consolidated entry stands for ("kernel", "ram_top"), in place of
   * region and name; NULL on an ordinary one. */
  const char *marker;
  /* A kernel-image region. The image window lists only these: an address that
   * merely lands in the window is not evidence about the image. */
  int is_text;
  /* A DRAM boundary. It is the edge of a band, and never listed inside one. */
  int is_dram_edge;
};

enum kasld_pband_kind {
  PB_ABOVE_DRAM,
  PB_DRAM,
  PB_DRAM_ABOVE_IMAGE,
  PB_IMAGE_WINDOW,
  PB_DRAM_BELOW_IMAGE,
  PB_BELOW_DRAM,
};

struct kasld_phys_band {
  enum kasld_pband_kind kind;
  unsigned long lo, hi;
  unsigned long footer; /* the band's bottom edge */
  /* 1 where the span is proven to be what it is named -- DRAM whose edges
   * something leaked, or an image window narrowed to one address -- 0 where it
   * is a partition of the column rather than an observed region. */
  int occupied;
};

/* above-DRAM + above-window + window + below-window + below-DRAM */
#define KASLD_PHYS_BANDS_MAX 5

struct kasld_phys_map {
  struct kasld_phys_point points[MAX_RESULTS]; /* descending by address */
  int n_points;
  struct kasld_phys_band bands[KASLD_PHYS_BANDS_MAX]; /* top to bottom */
  int n_bands;
  unsigned long top;   /* 0 = unknown */
  int top_is_estimate; /* from total memory, not from an observed edge */
};

struct kasld_memmap {
  struct kasld_virt_map virt;
  struct kasld_phys_map phys;
};

/* Build the model from the report's resolved windows and the collected results
 * and scalar facts. `rep` is required, as kasld_report_build() leaves it: it
 * carries both image bases, the direct map and the module region on every
 * architecture. */
void kasld_memmap_build(const struct kasld_report *rep,
                        struct kasld_memmap *out);

/* Whether the stretch from the top of band `pos` up to `above` is really
 * unclaimed. A band starting lower can reach into it or right through it, being
 * a window on where its region may be. Lists those bands in `out` as indices
 * into `regions`, topmost first, and returns how many. `*reach` is the highest
 * address below or at `above` that any of them covers. */
int kasld_virt_gap_claims(const struct kasld_virt_map *vm, int pos,
                          unsigned long above, int out[KASLD_VREGIONS_MAX],
                          unsigned long *reach);

/* Whether a band lists this point: interior, within its span, and -- where the
 * band is the image window -- a kernel-image region. */
int kasld_phys_band_holds(const struct kasld_phys_band *b,
                          const struct kasld_phys_point *p);

#endif /* KASLD_MEMMAP_H */
