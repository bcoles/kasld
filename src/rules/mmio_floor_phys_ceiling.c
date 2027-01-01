// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: physical text ceiling from the lowest MMIO window above DRAM.
//
// On a decoupled arch the kernel image must fit entirely in DRAM, so if the
// kernel sits below the first MMIO window above DRAM the whole image lies
// below that window, and its physical base sits at least an image beneath it:
//
//   phys_image_base <= (lowest MMIO lo above every known DRAM address)
//                      - image_size
//
// A window with DRAM on both sides, such as the PCI hole below 4 GiB on a
// machine with more memory than fits under it, bounds nothing.
//
// SOUNDNESS: this holds only when the observed DRAM map is COMPLETE up to that
// MMIO window. A partial map — e.g. a single NUMA/DRAM landmark plus an MMIO
// leak, without the high RAM bank that a PCI/MMIO hole remaps above 4 GiB — can
// hide DRAM above the window, and a kernel randomized into that high bank would
// sit above the ceiling. Map completeness cannot be proven from individual
// observations, so the bound is emitted at CONF_HEURISTIC: it shapes the LIKELY
// window only, never the guaranteed window. In the guaranteed window
// ram_map_phys_exclude still soundly excludes the MMIO band and
// phys_ceiling_from_memtotal supplies the ceiling (on every validated cell the
// memtotal ceiling is already tighter than this one, so nothing is lost).
//
// Reads leaked PHYS observations (DRAM landmarks + MMIO windows). Emits a
// C_UPPER_BOUND on Q_PHYS_IMAGE_BASE. Inert on coupled arches and when no
// DRAM/MMIO pair is observed.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <limits.h>
#include <string.h>

int rule_mmio_floor_phys_ceiling(const struct evidence_set *ev,
                                 const struct estimate *est,
                                 struct constraint *out, int out_max) {
  (void)est;
#if !TEXT_TRACKS_DIRECTMAP
  if (out_max < 1)
    return 0;

  /* The highest address known to be DRAM, whichever field of a record holds it:
   * an MMIO window counts as "above DRAM" only past it. */
  unsigned long dram_top = 0;
  int have_dram = 0;
  uint32_t dram_src = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS)
      continue;
    if (o->type != KASLD_TYPE_PHYS || !is_phys_dram_region(o->region))
      continue;
    const unsigned long top = HAS_HI(o) ? o->hi : obs_anchor(o);
    if (!have_dram || top > dram_top) {
      dram_top = top;
      have_dram = 1;
      dram_src = o->id;
    }
  }
  if (!have_dram)
    return 0;

  /* Lowest MMIO lo above dram_top. */
  unsigned long mmio_floor = ULONG_MAX;
  int have_mmio = 0;
  uint32_t mmio_src = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS)
      continue;
    if (o->type != KASLD_TYPE_PHYS || !is_mmio_region(o->region))
      continue;
    if (!HAS_LO(o) || o->lo <= dram_top)
      continue;
    if (!have_mmio || o->lo < mmio_floor) {
      mmio_floor = o->lo;
      have_mmio = 1;
      mmio_src = o->id;
    }
  }
  if (!have_mmio)
    return 0;

  /* Floored accessor: with no size observed this still subtracts
   * KASLD_MIN_IMAGE_SIZE, which sits well under any real image. */
  unsigned long min_image = evidence_image_size_min_or_floor(ev);
  unsigned long ceiling = kasld_image_ceiling_excl(mmio_floor, min_image);
  if (ceiling <= PHYS_MIN_ANY_CONFIG)
    return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_PHYS_IMAGE_BASE;
  c->op = C_UPPER_BOUND;
  c->value = ceiling;
  c->conf = CONF_HEURISTIC; /* likely-window only: needs a complete DRAM map */
  c->derived_from[0] = mmio_src;
  c->derived_from[1] = dram_src;
  c->lineage_count = 2;
  snprintf(c->origin, ORIGIN_LEN, "mmio_floor_phys_ceiling");
  return 1;
#else
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
