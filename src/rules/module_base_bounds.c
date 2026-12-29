// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: bound Q_MODULE_BASE — the lowest address the module allocator can hand
// out — from module observations and from the architecture's module band.
//
// Three independent sources, any of which may be absent:
//
//   PIN, from the kernel's own layout block: a POS_BASE observation of the
//   module region states where the region starts, so it fixes the quantity
//   outright rather than bounding it.
//
//   UPPER, from evidence: the allocator cannot have returned an address below
//   its own region, so the lowest observed module address is an upper bound on
//   the base. Holds on every architecture, needs no band, and is the bound that
//   makes the quantity worth resolving.
//
//   LOWER + UPPER, from the band: the region lies inside
//   [MODULES_START, MODULES_END], or one of the ranges in MODULES_PLACES where
//   the arch has several, so its base does too. A module's address says which
//   of several, and where the arch puts the region at the very start of a range
//   the band pins the base rather than bounding it. The band is only usable as
//   a BOUND where its edges hold under every configuration the arch models — a
//   stronger claim than admission needs, which is why it is gated on
//   MODULES_BAND_STRENGTH (see vocabulary.h). Where the band follows
//   PAGE_OFFSET it is derived from the RESOLVED value instead: the compile-time
//   macros describe the compile-time split only, and on a moved VMSPLIT they
//   name a place the modules are not.
//
// PROVENANCE: module ADDRESSES are read as REGION_MODULE only, never
// REGION_MODULE_BAND. A range-classified address is inside the band by
// construction, so bounding the base with it looks safe — but that safety is
// inherited from the band, and on an arch whose band spans most of the address
// space (arm64) it is worth nothing. Requiring structural provenance keeps the
// rule sound on its own terms rather than on a per-arch argument.
//
// The one exception is a POS_BASE observation OF THE REGION, which is not an
// address that might be a module but the region's own start — see the pin
// below. See the region note in vocabulary.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <limits.h>
#include <string.h>

/* A claim about Q_MODULE_BASE, complete but for its op. */
static struct constraint *mbb_claim(struct constraint *c, unsigned long value,
                                    enum kasld_confidence conf, uint32_t src) {
  memset(c, 0, sizeof(*c));
  c->q = Q_MODULE_BASE;
  c->value = value;
  c->conf = conf;
  if (src) {
    c->derived_from[0] = src;
    c->lineage_count = 1;
  }
  snprintf(c->origin, ORIGIN_LEN, "module_base_bounds");
  return c;
}

int rule_module_base_bounds(const struct evidence_set *ev,
                            const struct estimate *est, struct constraint *out,
                            int out_max) {
  int n = 0;
  /* Only the MODULES_RELATIVE_TO_PAGE_OFFSET band below reads the estimates.
   * The cast sits outside that conditional so it covers every arch, including
   * those whose branch never touches est. */
  (void)est;
  if (out_max < 1)
    return 0;

  /* --- The region base, stated outright ---------------------------------
   * A POS_BASE observation of the module REGION is not a module address at
   * all: it is the region's own start, which the kernel prints in its
   * mem_init() layout block ("modules : 0x..."). That is the most direct
   * possible answer to this quantity, so it pins rather than bounds.
   *
   * This is the one place REGION_MODULE_BAND is the RIGHT tag to read.
   * Elsewhere the weak tag means "assumed to be a module because it fell in
   * the band"; combined with POS_BASE it means "this IS where the band
   * starts", and only the landmark parser emits that pair -- every other
   * band emitter reports interior samples. */
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->type != KASLD_TYPE_VIRT || o->pos != POS_BASE)
      continue;
    if (o->region != REGION_MODULE_BAND)
      continue;
    unsigned long a = obs_anchor(o);
    if (!a)
      continue;
    if (n < out_max)
      mbb_claim(&out[n++], a, CONF_INFERRED, o->id)->op = C_LOWER_BOUND;
    if (n < out_max)
      mbb_claim(&out[n++], a, CONF_INFERRED, o->id)->op = C_UPPER_BOUND;
    break;
  }

  /* --- Upper bound from the lowest structurally-known module address ----- */
  unsigned long vmod_lo = ULONG_MAX;
  uint32_t lo_src = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS || o->type != KASLD_TYPE_VIRT)
      continue;
    if (o->region != REGION_MODULE)
      continue;
    unsigned long a = obs_anchor(o);
    if (a && a < vmod_lo) {
      vmod_lo = a;
      lo_src = o->id;
    }
  }
  if (vmod_lo != ULONG_MAX && n < out_max)
    mbb_claim(&out[n++], vmod_lo, CONF_INFERRED, lo_src)->op = C_UPPER_BOUND;

  /* --- Bounds from the architecture's module band ------------------------ */
#if MODULES_RELATIVE_TO_PAGE_OFFSET
  {
    /* Derived from the resolved PAGE_OFFSET, and only from a two-sided
     * estimate: an unresolved split leaves the band unknown, and guessing it
     * from the compile-time macros is exactly the error this branch exists to
     * avoid. Both accessors are monotone in PAGE_OFFSET, so the widest sound
     * band pairs the lowest floor with the highest ceiling. */
    const struct estimate *po = &est[Q_PAGE_OFFSET];
    unsigned long po_lo = 0, po_hi = 0;
    if (quantity_window(Q_PAGE_OFFSET, po, &po_lo, &po_hi) && po_lo) {
      unsigned long band_lo = (unsigned long)MODULES_START_FOR(po_lo);
      unsigned long band_hi = (unsigned long)MODULES_END_FOR(po_hi);
      /* Guard the wrap an extreme PAGE_OFFSET would produce rather than
       * emitting a floor at the wrong end of the address space. */
      if (kasld_module_band_floor_sane(po_lo, band_lo) && n < out_max)
        mbb_claim(&out[n++], band_lo, CONF_INFERRED, 0)->op = C_LOWER_BOUND;
      if (band_hi >= po_hi && n < out_max)
        mbb_claim(&out[n++], band_hi, CONF_INFERRED, 0)->op = C_UPPER_BOUND;
    }
  }
#elif MODULES_BAND_STRENGTH != MOD_BAND_ADMISSION
  {
    const unsigned long start = (unsigned long)MODULES_START;
    const int starts_there = MODULES_BAND_STRENGTH == MOD_BAND_PINNED;

    /* The range the region lies in: the one there is, or the one a module's
     * address names. Its first address is a floor either way. */
    unsigned long place = kasld_module_lowest();
    uint32_t src = 0;
    int known = 1;
#ifdef MODULES_PLACES
    enum kasld_confidence place_conf = CONF_UNKNOWN;
    known = evidence_module_place(ev, &place, &place_conf, &src);
#endif

    if (starts_there && known && place == start) {
      /* The floor is not a bound here, it IS the base: a fixed address the arch
       * places the region at, with nothing randomized or runtime-derived in
       * between. Pin rather than bracket. */
      if (n < out_max)
        mbb_claim(&out[n++], start, CONF_INFERRED, src)->op = C_EQUALS;
    } else {
      /* Every other range lies below the one that starts at its base. */
      if (n < out_max)
        mbb_claim(&out[n++], place, CONF_INFERRED, src)->op = C_LOWER_BOUND;
      if (n < out_max)
        mbb_claim(&out[n++], starts_there ? start : (unsigned long)MODULES_END,
                  CONF_INFERRED, 0)
            ->op = C_UPPER_BOUND;
      /* Nothing says which range. The arch's kernels normally use this one,
       * which is a convention and not evidence. */
      if (starts_there && vmod_lo == ULONG_MAX && n < out_max)
        mbb_claim(&out[n++], start, CONF_HEURISTIC, 0)->op = C_EQUALS;
    }
  }
#else
  /* band not usable as a bound on this arch */
#endif

  return n;
}
