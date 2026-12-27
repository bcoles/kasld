// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Estimate: the resolved value of a quantity — a pure, conflict-aware fold
// of its confidence-ordered constraint set, starting from the quantity's
// honest top.
//
// The estimate stores the headline value plus, for interval quantities, the
// id of the binding constraint on each edge (so per-edge confidence and
// lineage are recoverable without duplicating state). The full
// confidence-stratified bound is a query, not stored: estimate_resolve()
// with a higher `floor` re-folds only the more-trusted constraints.
//
// Conflicts (constraints rejected because they contradict a stronger,
// already-accepted set) are resolution output, not estimate state — they
// are returned in a side list each round.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_ESTIMATE_H
#define KASLD_ESTIMATE_H

#include "constraint.h"
#include "quantity.h"

#include <stdint.h>

/* One resolved quantity value. Representation per lattice:
 *  - LK_INTERVAL: [lo, hi]; lo_binding/hi_binding name the edge-setting
 *    constraints (0 = the top / no constraint bound this edge). Where a residue
 *    is known, a resolved estimate's edges are themselves candidates, and an
 *    edge moved to reach one names the least trusted constraint it rests on.
 *  - LK_MAXALIGN: lo holds the alignment proven from below and hi, when
 *    non-zero, the alignment proven from above -- so lo == hi is a granularity
 *    known exactly and hi == 0 is the ordinary "at least lo". Each binding
 *    names the constraint that set its edge, as on an interval. The two edges
 *    answer different questions: a rule reasoning about what the base must
 *    satisfy raises the floor, while one that read the kernel's own placement
 *    constant states the granularity and closes both.
 *  - LK_FINSET:   lo holds the live-candidate bitmask; hi unused;
 *    lo_binding names the last constraint that narrowed it. */
struct estimate {
  enum lattice_kind kind;
  unsigned long lo, hi;
  uint32_t lo_binding, hi_binding;
  /* Confidence of the constraint bound to each edge. The binding id makes this
   * recoverable for code that holds the constraint array (the engine), but a
   * RULE sees only `est` — so the per-edge confidence is materialized here too,
   * letting a cross-quantity rule cap a derived constraint at the trust of the
   * edge it rests on (confidence propagation). Set to CONF_PARSED at the honest
   * top (an arch axiom is certain) and to the binding constraint's conf by
   * estimate_meet. CONF_UNKNOWN only on a zero-initialized estimate; readers
   * treat that as the axiom default. */
  enum kasld_confidence lo_conf, hi_conf;
  /* Optional stride annotation for LK_INTERVAL: when stride != 0, the live
   * value satisfies (q % stride) == stride_offset in addition to lying in
   * [lo, hi]. Multiple C_STRIDE constraints fold via CRT in estimate_meet;
   * unsolvable systems push the estimate to bottom. Always 0 on
   * LK_MAXALIGN / LK_FINSET, whose `hi` (where they use it at all) carries an
   * alignment rather than an address. On a finite set a C_STRIDE still narrows
   * — it drops every candidate outside the residue class — but it does so
   * directly, leaving no annotation to carry afterwards. */
  unsigned long stride;
  unsigned long stride_offset;
  /* The least trusted C_STRIDE folded into the pair above, and its confidence.
   * An edge moved onto the residue class rests on the congruence as well as on
   * the bound, so it can be trusted no further than either. Meaningful only
   * while stride != 0. */
  uint32_t stride_binding;
  enum kasld_confidence stride_conf;
};

/* Result of resolving one quantity: the estimate plus the ids of the
 * constraints it overrules as contradictory. Those are the ones skipped because
 * an already-accepted constraint leaves them no room, and, where the exclusions
 * on an interval remove its last candidate, those exclusions. */
#ifndef ESTIMATE_MAX_CONFLICTS
#define ESTIMATE_MAX_CONFLICTS 32
#endif
/* Resolver per-quantity work cap. Bounds the gather buffer in
 * estimate_resolve and the hole / range buffers in quantity_ranges. None
 * of these bind on realistic deduped workloads (per-quantity constraint
 * counts stay in the dozens); the cap is a safety ceiling. */
#ifndef ESTIMATE_MAX_WORK
#define ESTIMATE_MAX_WORK 512
#endif

/* Saturation bits set by estimate_resolve when a fixed-size cap binds.
 * Engine carries these up into struct engine.saturation. */
enum estimate_saturation {
  ESTIMATE_SAT_WORK_FULL = 1u << 0, /* ESTIMATE_MAX_WORK gather truncated */
  ESTIMATE_SAT_CONFLICTS_FULL = 1u << 1, /* ESTIMATE_MAX_CONFLICTS overflowed */
};

struct resolve_result {
  struct estimate est;
  uint32_t conflicts[ESTIMATE_MAX_CONFLICTS];
  int n_conflicts;
  uint32_t saturation; /* enum estimate_saturation bits */
};

/* Meet a single constraint into an estimate (monotone narrowing). Updates
 * binding ids when an edge narrows. Caller checks estimate_is_bottom()
 * afterwards to decide whether to accept the meet. */
void estimate_meet(struct estimate *e, const struct quantity_def *qd,
                   const struct constraint *c);

/* True iff the estimate is lattice-bottom (unsatisfiable / empty). */
int estimate_is_bottom(const struct estimate *e, const struct quantity_def *qd);

/* If a finite-set (LK_FINSET) quantity's estimate has narrowed to exactly one
 * live candidate, write its value to *out and return 1. Returns 0 when the
 * quantity is not LK_FINSET, or zero / more than one candidate is still live.
 * Encapsulates the live-candidate bitmask so callers (e.g. rules reading a
 * resolved Q_VA_BITS) don't depend on the LK_FINSET representation. */
int estimate_finset_value(const struct quantity_def *qd,
                          const struct estimate *e, unsigned long *out);

/* ------------------------------------------------------------------------
 * Lattice-agnostic value access.
 *
 * `struct estimate` means different things per lattice — on LK_FINSET `lo` is
 * a live-candidate BITMASK and `hi` is unused — so reading `.lo` / `.hi`
 * directly only works if the caller already knows the quantity's lattice. That
 * coupling is what these exist to remove: a quantity may change lattice (or an
 * arch may compile it differently) without every consumer changing with it.
 *
 * `.lo_binding` and `.lo_conf` stay directly readable. They carry the same
 * meaning on every lattice — the constraint that last narrowed the estimate,
 * and its confidence — and no consumer reads the `hi_` pair, which LK_FINSET
 * never sets.
 * ------------------------------------------------------------------------ */

/* Narrowed to exactly one value? Writes it to *out (may be NULL) and returns 1.
 * An alignment (LK_MAXALIGN) pins only where a stated granularity has closed
 * its ceiling onto its floor; a floor alone is a bound, not a value. */
int quantity_pinned(enum kasld_quantity q, const struct estimate *e,
                    unsigned long *out);

/* The smallest window CONTAINING every value still admitted — for LK_FINSET
 * the lowest and highest live candidates, which is wider than the live set
 * itself. Use quantity_admits() to ask about one value; use this only for
 * arithmetic that genuinely wants edges. Returns 0 (leaving *lo / *hi
 * untouched) when nothing is admitted, which also covers the bottom estimate.
 * Either output may be NULL. */
int quantity_window(enum kasld_quantity q, const struct estimate *e,
                    unsigned long *lo, unsigned long *hi);

/* Is `v` still possible? Exact on LK_FINSET. On LK_INTERVAL it honours the
 * stride annotation but not interior C_EXCLUDE holes, which the lattice does
 * not carry — so it can answer "yes" for a value a hole has removed. That
 * direction is the sound one (it over-admits, never under-admits) and matches
 * what edge comparisons already did. */
int quantity_admits(enum kasld_quantity q, const struct estimate *e,
                    unsigned long v);

/* Has anything been proven about this quantity, or is it still at its honest
 * top? Replaces open-coded comparisons against a freshly built top. */
int quantity_narrowed(enum kasld_quantity q, const struct estimate *e);

/* Resolve quantity q over the constraints in cs[0..n_cs), considering only
 * those with conf >= floor. Greedy strongest-first (conf DESC, lineage_count
 * DESC, id ASC); a constraint that would force bottom is skipped and
 * recorded in out->conflicts. The result is always non-bottom and
 * deterministic. floor == CONF_BRUTE yields the headline (all real
 * constraints); a higher floor yields the trust-stratified bound.
 *
 * An interval holding a residue has its edges moved inward to the first and
 * last members of the class that no exclusion removes, so a window with one
 * candidate left resolves to a pin rather than to a range around it.
 *
 * Where the exclusions on an interval leave no candidate, with or without a
 * residue, the edges stay where the other constraints put them and the
 * exclusions are recorded in out->conflicts, whatever their priority. */
void estimate_resolve(enum kasld_quantity q, enum kasld_confidence floor,
                      const struct constraint *cs, int n_cs,
                      struct resolve_result *out);

/* Inclusive address sub-range. */
struct range {
  unsigned long lo, hi;
};

/* Interval-set value-access seam: yield the valid address sub-ranges of
 * quantity q's resolved estimate `e`, with interior `C_EXCLUDE` holes (from
 * cs) carved out. Writes up to out_max ranges, returns the count.
 *
 *  - LK_INTERVAL: one range [lo, hi], split by any interior excludes.
 *  - LK_FINSET:   one degenerate range [v, v] per live candidate.
 *  - LK_MAXALIGN: zero ranges (an alignment is not an address set).
 *
 * `floor` gates which excludes carve: a hole from a constraint with
 * conf < floor is ignored, exactly as estimate_resolve() gates the edge-setting
 * constraints. Pass the SAME floor `e` was resolved at, so the carved range set
 * is derived purely from >= floor evidence and stays consistent with the
 * estimate's edges — a sub-floor exclude cannot narrow the set below what the
 * estimate itself admits. floor == CONF_BRUTE carves every exclude (the
 * all-signals view). This is the structural guard that keeps the guaranteed
 * (floored) window's carved set from ever depending on a below-floor claim.
 *
 * This is the set-ready interface every consumer (slot/entropy counter,
 * renderer, range-reading rules) uses, so a future LK_INTERVAL_SET changes
 * only how ranges are produced, not the consumers. The single-interval
 * lattice still narrows; holes are carved here at read time. */
int quantity_ranges(enum kasld_quantity q, const struct estimate *e,
                    enum kasld_confidence floor, const struct constraint *cs,
                    int n_cs, struct range *out, int out_max);

/* Hole-aware count of aligned candidate positions for q's resolved estimate:
 * the sum over quantity_ranges() of the candidates in each closed range,
 * (hi - lo) / align + 1. The ranges are inclusive of both edges (see `struct
 * range` above), so the trailing + 1 counts the floor: a pinned quantity is one
 * candidate, not none. Each interior C_EXCLUDE hole at conf >= floor strictly
 * reduces the total. Returns 0 for align == 0 or a non-interval
 * lattice. `floor` has the same meaning and requirement as in quantity_ranges:
 * pass the floor `e` was resolved at. This is the terminal consumer over the
 * range iterator above — the basis for hole-aware slot/entropy reporting, and
 * the only place interior holes affect a headline number. */
unsigned long quantity_slots(enum kasld_quantity q, const struct estimate *e,
                             enum kasld_confidence floor,
                             const struct constraint *cs, int n_cs,
                             unsigned long align);

/* ------------------------------------------------------------------------
 * Two-window reporting helpers (pure; consumed where a run's report is put
 * together). They enforce, structurally, the invariants the dual-window
 * contract stamps — independent of rule monotonicity.
 * ------------------------------------------------------------------------ */

/* Clamp a "likely" window [l_lo, l_hi] into the "guaranteed" window
 * [g_lo, g_hi] so likely ⊆ guaranteed holds by construction at the boundary
 * (a non-monotone verdict could otherwise let the all-signals run report an
 * edge outside the sound window). Writes the clamped window to out_lo / out_hi
 * and returns 1, or returns 0 and writes nothing where the two are disjoint.
 * Whether the result says more than guaranteed does is a separate question,
 * which kasld_report_likely_is_tighter() answers. */
static inline int
kasld_clamp_likely_window(unsigned long l_lo, unsigned long l_hi,
                          unsigned long g_lo, unsigned long g_hi,
                          unsigned long *out_lo, unsigned long *out_hi) {
  unsigned long lo = l_lo < g_lo ? g_lo : l_lo;
  unsigned long hi = l_hi > g_hi ? g_hi : l_hi;
  if (lo > hi)
    return 0;
  *out_lo = lo;
  *out_hi = hi;
  return 1;
}

/* Reconcile a raw concrete-base pick (a verdict-blind results[] scan) with the
 * engine's curation-aware resolution, so the displayed headline base can never
 * be one the engine's verdicts rejected. Precedence:
 *   1. a sound (guaranteed) pin wins outright — it is authoritative;
 *   2. else a likely pin (curation-aware speculative base) wins;
 *   3. else keep `raw` only if it lies inside the likely window; a pick the
 *      engine pushed outside that window is suppressed (returns 0).
 * `have_likely` is 0 when no all-signals window was computed (then only the
 * guaranteed pin can override, and `raw` is otherwise kept as-is). A pin is a
 * non-zero singleton window (lo == hi != 0). */
static inline unsigned long
kasld_reconcile_concrete_base(unsigned long raw, unsigned long g_lo,
                              unsigned long g_hi, int have_likely,
                              unsigned long l_lo, unsigned long l_hi) {
  if (g_lo == g_hi && g_lo != 0)
    return g_lo; /* sound pin: authoritative */
  if (have_likely) {
    if (l_lo == l_hi && l_lo != 0)
      return l_lo; /* curation-aware speculative pin */
    if (raw && (raw < l_lo || raw > l_hi))
      return 0; /* raw pick the engine's verdicts excluded: don't surface it */
  }
  return raw;
}

#endif /* KASLD_ESTIMATE_H */
