// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Inference engine: the fixpoint loop that turns evidence into estimates.
//
//   repeat until no curation rule adds a verdict (or round cap):
//     run every curation rule over the evidence and apply its verdicts
//   repeat:
//     regenerate constraints by running every rule over (evidence, estimates)
//     resolve each quantity's estimate from the full constraint set
//   until no estimate changes (or pass cap)
//
// A rule is a pure function (evidence, current estimates) -> constraints. It
// mutates nothing. Constraints are append-only across passes (deduplicated on
// content), so the constraint set only grows and estimates narrow
// monotonically — cross-pass termination is structural, not dependent on
// rule discipline, and within a pass the greedy resolver guarantees a
// non-bottom result.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_ENGINE_H
#define KASLD_ENGINE_H

#include "estimate.h"
#include "evidence.h"
#include "quantity.h"

#ifndef ENGINE_MAX_CONSTRAINTS
#define ENGINE_MAX_CONSTRAINTS 1024
#endif
/* The ordinal a constraint id carries below its tag bit (constraint.h). */
__extension__ _Static_assert((unsigned long)ENGINE_MAX_CONSTRAINTS <
                                 KASLD_CONSTRAINT_ID_BIT,
                             "constraint ordinals overflow the id tag bit");
#ifndef ENGINE_MAX_PASSES
#define ENGINE_MAX_PASSES 8
#endif
#ifndef ENGINE_RULE_MAX_EMIT
#define ENGINE_RULE_MAX_EMIT 32
#endif
/* Rounds of curation allowed before the constraint rules run. A round either
 * adds a verdict or is the last, and V_INVALID is a latch, so the effective
 * evidence set shrinks monotonically and settles well inside this. Far above
 * anything a real evidence set reaches; the cap only bounds a pathological
 * cascade, and hitting it raises ENGINE_SAT_CURATION_UNSETTLED. */
#ifndef ENGINE_MAX_CURATION_ROUNDS
#define ENGINE_MAX_CURATION_ROUNDS 32
#endif

/* A rule reads evidence + current estimates, writes up to out_max
 * constraints to out[], returns the count. Pure: no mutation of inputs,
 * no global state. The engine assigns ids; rules leave constraint.id 0. */
typedef int (*rule_fn)(const struct evidence_set *ev,
                       const struct estimate *est, struct constraint *out,
                       int out_max);

/* A curation rule reads evidence and emits verdicts (V_INVALID) on
 * observations. It takes evidence only — NOT estimates — so curation is
 * fully determined by the immutable observations and fires before any
 * constraint rule consumes them; this is what keeps the append-only constraint
 * store from retaining a claim derived from a later-invalidated observation.
 * Pure: no mutation. The engine dedups verdicts and applies them via
 * evidence_resolve(), repeating until no rule adds one, before any constraint
 * rule runs. */
typedef int (*verdict_fn)(const struct evidence_set *ev, struct verdict *out,
                          int out_max);

/* Saturation flags. Set by the engine when a fixed-size cap is hit. None of
 * the caps bind on realistic deduped workloads, but a hit would silently
 * drop information that could otherwise have flowed; surfacing the bit under
 * --verbose keeps the dropped-info case observable. Per-source bits so the
 * verbose output can name which cap fired.
 *
 * The last two are the exception to "dropped information": an unapplied or
 * unsettled verdict leaves an observation the engine RULED INVALID inside the
 * set the constraint rules read, so the run can narrow on evidence it has
 * itself rejected. Those two mean the resolved estimates are not trustworthy,
 * not merely looser. */
enum engine_saturation {
  ENGINE_SAT_CONSTRAINTS_FULL = 1u << 0, /* ENGINE_MAX_CONSTRAINTS reached */
  ENGINE_SAT_RULE_EMIT_OVERFLOW = 1u
                                  << 1, /* rule wanted > ENGINE_RULE_MAX_EMIT */
  ENGINE_SAT_VRULE_EMIT_OVERFLOW =
      1u << 2, /* verdict rule wanted > ENGINE_RULE_MAX_EMIT */
  ENGINE_SAT_ESTIMATE_WORK_FULL = 1u
                                  << 3, /* ESTIMATE_MAX_WORK gather truncated */
  ENGINE_SAT_CONFLICTS_FULL = 1u << 4,  /* ESTIMATE_MAX_CONFLICTS overflow */
  ENGINE_SAT_VERDICTS_FULL = 1u << 5,   /* MAX_VERDICTS reached; a curation
                                           ruling was not applied */
  ENGINE_SAT_CURATION_UNSETTLED =
      1u << 6, /* curation still emitting at ENGINE_MAX_CURATION_ROUNDS */
};

struct engine {
  struct evidence_set ev;
  struct constraint constraints[ENGINE_MAX_CONSTRAINTS];
  int n_constraints;
  struct estimate est[Q__COUNT];
  int passes; /* diagnostic: passes taken to converge */
  /* Per-quantity ids of constraints the resolver overruled as contradictory
   * (each would leave the quantity no value). Diagnostic only — surfaced under
   * --verbose for explainability; the resolved estimates above are unaffected.
   */
  uint32_t conflicts[Q__COUNT][ESTIMATE_MAX_CONFLICTS];
  int n_conflicts[Q__COUNT];
  /* Bitmap of engine_saturation flags. Nothing reads it while resolving. What
   * a full store does to the estimates depends on the flag: see
   * enum engine_saturation. */
  uint32_t saturation;
};

/* Empty the evidence and the constraint store and reset estimates to tops. Add
 * the evidence after this and before a run. Another run may follow without a
 * second call: a run keeps the observations and coverings and re-derives the
 * rest. */
void engine_init(struct engine *e);

/* Run the curation (verdict) rules to fixpoint, then the constraint rules. The
 * verdicts settle once, before any constraint is emitted. Each pass after that
 * emits and dedups constraints, then resolves the estimates. Populates
 * e->est[], e->constraints[], and e->ev verdicts. */
void engine_run_full(struct engine *e, const rule_fn *rules, int n_rules,
                     const verdict_fn *vrules, int n_vrules);

/* As engine_run_full, but resolves at a confidence `floor`: observations below
 * `floor` are out of scope (rules never see them) and only constraints at/above
 * `floor` are admitted. floor == CONF_BRUTE is exactly engine_run_full. A
 * higher floor (e.g. CONF_INFERRED) yields a window derived purely from >=
 * floor inputs — sound by construction. The engine is floor-agnostic: it does
 * not name these windows; resolve.c chooses the floors and the policy
 * names. */
void engine_run_full_floored(struct engine *e, enum kasld_confidence floor,
                             const rule_fn *rules, int n_rules,
                             const verdict_fn *vrules, int n_vrules);

/* Convenience: constraint rules only, no curation. */
void engine_run(struct engine *e, const rule_fn *rules, int n_rules);

#endif /* KASLD_ENGINE_H */
