// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: PAGE_OFFSET from landmark observations.
//
// A REGION_PAGE_OFFSET observation
// is a component's assertion of the directmap base / VAS origin itself —
// CONFIG_PAGE_OFFSET from proc_config, the EFI virt-minus-phys agreement from
// sysfs_efi_runtime_map, page_offset_base from proc_kcore, etc. Each such
// landmark pins the quantity exactly, so the rule emits a C_EQUALS on
// Q_PAGE_OFFSET per landmark. An address INSIDE the direct map is another
// region, and only bounds the base (directmap_page_offset_bounds).
//
// A component that has only a BOUND on the base states it on the constraint
// channel, which the anchor rules never read, so a floor does not reach this
// rule as a landmark in the first place. The x86_64 check below stays as a
// backstop for one that does: a floor pinned here would exclude the randomized
// base above it from the guaranteed window, and the cost of holding the net in
// place is nothing while nothing trips it.
//
// Conflict handling is structural, not bespoke: the greedy resolver applies
// the strongest-confidence C_EQUALS first (config `parsed` outranks a
// `heuristic` derivation); a contradicting landmark would invert the interval
// and is skipped and recorded as a conflict.
//
// A pure constraint over evidence: reads only the evidence set, no I/O.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

/* What a landmark states about the base, at the landmark's own confidence. */
static void pol_claim(struct constraint *c, const struct observation *o,
                      enum constraint_op op, unsigned long value) {
  memset(c, 0, sizeof(*c));
  c->q = Q_PAGE_OFFSET;
  c->op = op;
  c->value = value;
  c->conf = o->conf;
  c->derived_from[0] = o->id;
  c->lineage_count = 1;
  snprintf(c->origin, ORIGIN_LEN, "page_offset_from_landmark");
}

int rule_page_offset_from_landmark(const struct evidence_set *ev,
                                   const struct estimate *est,
                                   struct constraint *out, int out_max) {
  (void)est;
  int n = 0;
  for (int i = 0; i < ev->n_obs && n < out_max; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS)
      continue;
    if (o->type != KASLD_TYPE_VIRT || o->region != REGION_PAGE_OFFSET)
      continue;
    unsigned long val = obs_anchor(o);
    if (val == 0)
      continue;

    /* Two distinct edges are a window, not a base: the component knows which
     * values are possible, not which one the kernel uses. Each edge is a bound
     * of its own, so where only one slot is left the lower one alone is still
     * true. */
    if (HAS_LO(o) && HAS_HI(o) && o->lo != o->hi) {
      pol_claim(&out[n++], o, C_LOWER_BOUND, o->lo);
      if (n < out_max)
        pol_claim(&out[n++], o, C_UPPER_BOUND, o->hi);
      continue;
    }

#if defined(__x86_64__)
    /* Backstop, not the primary defence. The 4-level canonical floor is never a
     * directmap base on x86_64 -- RANDOMIZE_MEMORY places the base at or above
     * the compile-time value, itself above this floor -- so pinning a landmark
     * carrying it would exclude the truth however it arrived. The 5-level value
     * 0xff11000000000000 is no such floor: it is __PAGE_OFFSET_BASE_L5, where a
     * kernel that does not randomize its memory layout has the base. */
    if (val == 0xffff800000000000ul) {
      pol_claim(&out[n++], o, C_LOWER_BOUND, val);
      continue;
    }
#endif

    pol_claim(&out[n++], o, C_EQUALS, val);
  }
  return n;
}
