// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: x86_64 virt_page_offset from the lowest direct-map and RAM addresses.
//
// The direct map covers physical RAM starting at PAGE_OFFSET, so where the
// lowest direct-map address seen maps the lowest RAM seen, their difference is
// the randomized base:
//
//   virt_page_offset == min(DIRECTMAP virt) - min(PHYS RAM base)
//
// Nothing shows the two are the same page, so the result is a guess
// (CONF_HEURISTIC) and moves the likely window only. A component that holds
// both addresses of one object knows the base itself and states it, as a
// REGION_PAGE_OFFSET base (page_offset_from_landmark).
//
// Emits C_EQUALS on Q_PAGE_OFFSET when the candidate is PUD-aligned (1 GiB) and
// inside the current window. x86_64 only; inert without both addresses.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_randomize_memory_page_offset(const struct evidence_set *ev,
                                      const struct estimate *est,
                                      struct constraint *out, int out_max) {
#if defined(__x86_64__)
  if (out_max < 1)
    return 0;

  /* Only REGION_RAM phys bases (not initrd/reserved) and REGION_DIRECTMAP virt
   * leaks qualify. */
  const unsigned long pud_size = 1ul << 30;
  unsigned long vdmap_min = ULONG_MAX, pram_min = ULONG_MAX;
  uint32_t vsrc = 0, psrc = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS)
      continue;
    if (o->eff_type == KASLD_TYPE_VIRT && o->eff_region == REGION_DIRECTMAP) {
      unsigned long a = obs_anchor(o);
      if (a && a < vdmap_min) {
        vdmap_min = a;
        vsrc = o->id;
      }
    } else if (o->eff_type == KASLD_TYPE_PHYS && o->eff_region == REGION_RAM &&
               HAS_LO(o)) {
      if (o->lo < pram_min) {
        pram_min = o->lo;
        psrc = o->id;
      }
    }
  }
  if (vdmap_min == ULONG_MAX || pram_min == ULONG_MAX || vdmap_min <= pram_min)
    return 0;
  unsigned long candidate = vdmap_min - pram_min;
  if (candidate & (pud_size - 1))
    return 0;
  const struct estimate *po = &est[Q_PAGE_OFFSET];
  if (!quantity_admits(Q_PAGE_OFFSET, po, candidate))
    return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_PAGE_OFFSET;
  c->op = C_EQUALS;
  c->value = candidate;
  /* The lowest directmap SAMPLE need not map the lowest RAM base: it maps
   * whatever phys page that leak referenced, so candidate = page_offset +
   * (that page's phys - pram_min), which equals page_offset only when they
   * coincide. A PUD-aligned mispairing passes the filter and would pin wrong,
   * so it stays out of the guaranteed window. */
  c->conf = CONF_HEURISTIC;
  c->derived_from[0] = vsrc;
  c->derived_from[1] = psrc;
  c->lineage_count = 2;
  snprintf(c->origin, ORIGIN_LEN, "randomize_memory_page_offset");
  return 1;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
