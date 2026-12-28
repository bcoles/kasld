// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the evidence implies. See include/kasld/resolve.h.
//
// The one place the engine is driven from: it turns the captured records into
// evidence, runs the rules over them once per resolution, and files what the
// engine set aside. The engine reads nothing but the evidence it is handed and
// writes nothing but itself, so both of those belong here.
// ---
// <bcoles@gmail.com>

#include "include/kasld/resolve.h"
#include "include/kasld/discover.h"
#include "include/kasld/engine.h"
#include "include/kasld/engine_rules.h"
#include "include/kasld/internal.h"
#include "include/kasld/regions.h"

#include <stdio.h>
#include <string.h>

/* Which of the collected evidence an engine resolution is built over. One axis
 * with a mandatory value rather than a flag, because the two are alternatives
 * and a third scope would be a value here rather than a second boolean. */
enum kasld_evidence_scope {
  EV_SCOPE_ALL,      /* everything the components produced */
  EV_SCOPE_NO_LEAKS, /* what describes the MACHINE, with every disclosure of a
                        kernel address withheld: scalar facts, RAM coverings and
                        direct constraints on the parameter quantities. What the
                        engine proves from this is the placement the machine
                        allowed, before anything leaked. */
};

/* Whether a quantity is a PARAMETER of the search rather than a location in it.
 * A bound on the address width or the slot alignment says what the machine is;
 * a bound on an image or region base says where the kernel landed, which is the
 * thing a leak discloses. */
static int quantity_is_parameter(enum kasld_quantity q) {
  return q == Q_VA_BITS || q == Q_VIRT_KASLR_ALIGN || q == Q_PHYS_KASLR_ALIGN;
}

/* -------------------------------------------------------------------------
 * The captured records, as evidence
 * -------------------------------------------------------------------------
 */

/* Arch-specific normalization of one copied result, at the ingestion boundary.
 * Keeps the generic copy loop free of per-arch `#if` blocks. */
static void bridge_normalize_arch(struct observation *o,
                                  const struct result *r) {
#if defined(__mips64) || defined(__mips64__)
  /* MIPS64 XKPHYS: a leaked VIRT address in the XKPHYS window is really a
   * direct physical mapping. Reclassify it to PHYS/RAM with the decoded
   * physical address before any rule sees it, so phys_virt_synth never pairs
   * it as a directmap VIRT leak. */
  if (o->type == KASLD_TYPE_VIRT && kasld_addr_is_xkphys(anchor_addr(r))) {
    o->type = KASLD_TYPE_PHYS;
    o->region = REGION_RAM;
    if (o->set_mask & LO_SET)
      o->lo = kasld_xkphys_to_phys(o->lo);
    if (o->set_mask & HI_SET)
      o->hi = kasld_xkphys_to_phys(o->hi);
    if (o->set_mask & SAMPLE_SET)
      o->sample = kasld_xkphys_to_phys(o->sample);
  }
#else
  (void)o;
  (void)r;
#endif
}

/* Resolve a name-keyed exclude list into a set of component slots, for the
 * counterfactual posture projection. Names that match no discovered component
 * are ignored. exclude may be NULL. */
static void origin_exclude_set(const char *const *exclude, int n_exclude,
                               struct origin_set *out) {
  memset(out, 0, sizeof(*out));
  if (!exclude)
    return;
  for (int i = 0; i < n_exclude; i++) {
    if (!exclude[i])
      continue;
    int slot = component_slot(exclude[i]);
    if (slot >= 0)
      origin_set_add(out, slot);
  }
}

/* The address records as they would be had the excluded components not run, and
 * how many. What the others filed is merged afresh: a merged record holds the
 * best of everyone who agreed on it, so what one of them brought cannot be
 * taken back out of it. */
static const struct result *results_without(const struct origin_set *excluded,
                                            int *n) {
  static struct result kept[MAX_RESULTS];
  if (origin_set_next(excluded, 0) < 0) {
    *n = num_results;
    return results;
  }
  int k = 0;
  for (int i = 0; i < num_filed_results; i++)
    if (!origin_set_has(excluded,
                        origin_set_next(&filed_results[i].origins, 0)))
      kept[k++] = filed_results[i];
  *n = merge_records(kept, k);
  return kept;
}

/* Build the engine's evidence set: a pure copy of what the components produced
 * — the collected address results into address observations, and the collected
 * scalar facts into scalar observations. Nothing is measured here; every fact
 * comes from a component (meminfo_facts, firmware_memmap, riscv64_no_seed,
 * mmap_riscv64_va_bits, ...). Nothing the components in `exclude` stated is in
 * it — the hardening advisor's "what if this leak were closed" projection; pass
 * NULL/0 for the full set. */
static void engine_build_evidence(struct evidence_set *ev,
                                  const char *const *exclude, int n_exclude,
                                  enum kasld_evidence_scope scope) {
  /* Every record below has a place, so what evidence_add() returns needs no
   * check. */
  __extension__ _Static_assert(
      MAX_OBSERVATIONS >= MAX_RESULTS + MAX_SCALAR_FACTS + MAX_CONSTRAINT_FACTS,
      "the evidence store must hold every captured "
      "record");
  __extension__ _Static_assert(MAX_COVERINGS >= MAX_RESULTS,
                               "the covering store must hold every captured "
                               "extent");

  struct origin_set excluded;
  origin_exclude_set(exclude, n_exclude, &excluded);

  int n_records;
  const struct result *records = results_without(&excluded, &n_records);
  for (int i = 0; i < n_records; i++) {
    const struct result *r = &records[i];
    /* The engine carries one representative origin per observation. Take the
     * lowest contributor slot: discovery order, so the choice is the same on
     * every run regardless of which component finished first. */
    int origin = origin_set_next(&r->origins, 0);

    /* Covering members (pos=extent) are routed to the engine's coverings[],
     * not obs[]: they are complete single-source maps that bypass the
     * cross-source merge (see struct covering and merge_records). They keep
     * their own single origin — the merge never touched them — which is
     * exactly what the map rules group on. */
    if (r->pos == POS_EXTENT) {
      struct covering cv;
      memset(&cv, 0, sizeof(cv));
      cv.type = r->type;
      cv.region = r->region;
      cv.lo = r->lo;
      cv.hi = r->hi;
      cv.conf = r->conf;
      snprintf(cv.origin, ORIGIN_LEN, "%s", kasld_origin_name(origin));
      evidence_add_covering(ev, &cv);
      continue;
    }

    /* The leak-free scope keeps addresses that describe the BOARD -- where its
     * DRAM is, where its device windows are -- and drops the rest. Dropping
     * every address instead would also discard the memory map, leaving the
     * physical base bounded by nothing but PHYS_ADDR_TOP and the window it
     * counts a reduction against an address width rather than the RAM the
     * kernel had to land in. */
    if (scope == EV_SCOPE_NO_LEAKS && !is_machine_describing_region(r->region))
      continue;

    struct observation o;
    memset(&o, 0, sizeof(o));
    o.value_kind = OBS_ADDRESS;
    o.type = r->type;
    o.region = r->region;
    o.lo = r->lo;
    o.hi = r->hi;
    o.sample = r->sample;
    o.base_align = r->base_align;
    o.set_mask = r->set_mask;
    o.pos = r->pos;
    o.conf = r->conf;
    snprintf(o.name, NAME_LEN, "%s", r->name);
    snprintf(o.origin, ORIGIN_LEN, "%s", kasld_origin_name(origin));

    bridge_normalize_arch(&o, r);
    evidence_add(ev, &o);
  }

  /* Scalar system facts collected from component `S` records. */
  for (int i = 0; i < num_scalar_facts; i++) {
    if (origin_set_has(&excluded, scalar_facts[i].origin))
      continue;
    struct observation o;
    memset(&o, 0, sizeof(o));
    o.value_kind = OBS_SCALAR;
    o.scalar_fact = scalar_facts[i].fact;
    o.scalar_value = scalar_facts[i].value;
    o.conf = scalar_facts[i].conf;
    snprintf(o.origin, ORIGIN_LEN, "%s",
             kasld_origin_name(scalar_facts[i].origin));
    evidence_add(ev, &o);
  }

  /* Direct constraints collected from component `C` records. */
  for (int i = 0; i < num_constraint_facts; i++) {
    if (origin_set_has(&excluded, constraint_facts[i].origin))
      continue;
    /* The direct-constraint channel carries both kinds: proc_cpuinfo states the
     * address width, perf_lbr_sampling bounds the image base from observed
     * branch targets. Only the second is a leak, and what separates them is the
     * quantity -- a bound on where something IS discloses placement, a bound on
     * what the machine IS does not. */
    if (scope == EV_SCOPE_NO_LEAKS &&
        !quantity_is_parameter(constraint_facts[i].q))
      continue;
    struct observation o;
    memset(&o, 0, sizeof(o));
    o.value_kind = OBS_CONSTRAINT;
    o.c_quantity = constraint_facts[i].q;
    o.c_op = constraint_facts[i].op;
    o.scalar_value = constraint_facts[i].value;
    o.conf = constraint_facts[i].conf;
    snprintf(o.origin, ORIGIN_LEN, "%s",
             kasld_origin_name(constraint_facts[i].origin));
    evidence_add(ev, &o);
  }
}

/* -------------------------------------------------------------------------
 * What the engine set aside, as discards
 * -------------------------------------------------------------------------
 */

/* Project the engine's own record of what it discarded into the ledger. The
 * engine is pure and cannot write a global, so it accumulates caps in
 * e->saturation and rulings in ev->verdicts, and this carries them across.
 *
 * Curation is recorded per RULE, not per observation: the question a reader has
 * is which curator removed evidence, and the verdict's origin answers it. That
 * is also the field the failing test names, so a live run and a failing build
 * point at the same place. */
static void discard_project_engine(const struct engine *e) {
  static const struct {
    unsigned int bit;
    const char *src;
  } caps[] = {
      {ENGINE_SAT_CONSTRAINTS_FULL, DSRC_CONSTRAINTS},
      {ENGINE_SAT_RULE_EMIT_OVERFLOW, DSRC_RULE_EMIT},
      {ENGINE_SAT_VRULE_EMIT_OVERFLOW, DSRC_VRULE_EMIT},
      {ENGINE_SAT_ESTIMATE_WORK_FULL, DSRC_ESTIMATE_WORK},
      {ENGINE_SAT_CONFLICTS_FULL, DSRC_CONFLICT_STORE},
      {ENGINE_SAT_VERDICTS_FULL, DSRC_VERDICTS},
      {ENGINE_SAT_CURATION_UNSETTLED, DSRC_CURATION_ROUNDS},
  };
  for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++)
    if (e->saturation & caps[i].bit)
      kasld_discard_record(DISCARD_CAPACITY, caps[i].src);

  /* One entry per observation a CURATOR removed, attributed to the rule that
   * removed it.
   *
   * An invalid observation is not enough on its own: resolve_evidence() also
   * clears the bit for everything below the run's confidence floor, and that is
   * the two-window design working, not evidence loss — the observation is out
   * of scope for the guaranteed answer and still shapes the likely one. Only a
   * verdict actually targeting the observation makes this a discard, so the
   * lookup is the test, not merely the attribution.
   *
   * Curators can agree: a direct-map address tagged as kernel text is both
   * outside text's VA band and an outlier from the text cluster, and draws a
   * ruling from each. The observation is lost once, so it is counted once, and
   * attributed to the first verdict found. The count is the number that has to
   * be right; the attribution names a rule that did rule on it, not necessarily
   * the only one. */
  for (int i = 0; i < e->ev.n_obs; i++) {
    if (e->ev.obs[i].valid)
      continue;
    for (int v = 0; v < e->ev.n_verdicts; v++)
      if (e->ev.verdicts[v].observation_id == e->ev.obs[i].id) {
        kasld_discard_record(DISCARD_CURATED, e->ev.verdicts[v].origin);
        break;
      }
  }

  /* Constraints the resolver refused. conflicts[] holds ids, so the emitting
   * rule comes from the constraint store. A conflict whose constraint has aged
   * out of the store is still counted, under an empty source, rather than
   * dropped: the ledger's job is that the discard is visible even when its
   * provenance is not. */
  for (int q = 0; q < Q__COUNT; q++)
    for (int c = 0; c < e->n_conflicts[q]; c++) {
      uint32_t id = e->conflicts[q][c];
      const char *by = NULL;
      for (int i = 0; i < e->n_constraints; i++)
        if (e->constraints[i].id == id) {
          by = e->constraints[i].origin;
          break;
        }
      kasld_discard_record(DISCARD_CONFLICT, by);
    }
}

/* -------------------------------------------------------------------------
 * The resolutions
 * -------------------------------------------------------------------------
 */

/* Run every rule over the evidence `e` holds, admitting what is at or above
 * `floor`. A run discards the curation of one before it, so an engine can be
 * taken from one floor to another over a single build of its evidence. */
static void resolve_at(struct engine *e, enum kasld_confidence floor) {
  int n_rules = 0, n_vrules = 0;
  const rule_fn *rules = engine_rules(&n_rules);
  const verdict_fn *vrules = engine_verdict_rules(&n_vrules);
  engine_run_full_floored(e, floor, rules, n_rules, vrules, n_vrules);
}

/* The resolution an engine holds, run at `floor`. */
static struct kasld_resolution_view engine_view(const struct engine *e,
                                                enum kasld_confidence floor) {
  return (struct kasld_resolution_view){
      .est = e->est,
      .cs = e->constraints,
      .n_cs = e->n_constraints,
      .floor = floor,
      .conflicts = e->conflicts,
      .n_conflicts = e->n_conflicts,
  };
}

/* A resolution kept once the engine that reached it has moved on to another:
 * the parts of the engine a view points at. */
struct kept_resolution {
  struct estimate est[Q__COUNT];
  struct constraint constraints[ENGINE_MAX_CONSTRAINTS];
  int n_constraints;
  int n_conflicts[Q__COUNT];
  uint32_t conflicts[Q__COUNT][ESTIMATE_MAX_CONFLICTS];
};

static void keep(struct kept_resolution *k, const struct engine *e) {
  memcpy(k->est, e->est, sizeof(k->est));
  k->n_constraints = e->n_constraints;
  memcpy(k->constraints, e->constraints,
         (size_t)e->n_constraints * sizeof(e->constraints[0]));
  memcpy(k->n_conflicts, e->n_conflicts, sizeof(k->n_conflicts));
  memcpy(k->conflicts, e->conflicts, sizeof(k->conflicts));
}

static struct kasld_resolution_view kept_view(const struct kept_resolution *k,
                                              enum kasld_confidence floor) {
  return (struct kasld_resolution_view){
      .est = k->est,
      .cs = k->constraints,
      .n_cs = k->n_constraints,
      .floor = floor,
      .conflicts = k->conflicts,
      .n_conflicts = k->n_conflicts,
  };
}

/* An engine is ~1.3 MiB, so each below is static rather than on the stack;
 * engine_init() resets one fully.
 *
 * Every resolution is pure rule evaluation over evidence already collected —
 * no component re-runs, no I/O — so three fixpoints cost little beside the
 * one-shot component execution that produced the evidence. Keep rules cheap: a
 * rule doing heavy per-pass work would pay that cost in each. */
void kasld_resolve_evidence(struct kasld_resolutions *out) {
  static struct engine primary;
  static struct kept_resolution likely;
  static struct engine leak_free;

  engine_init(&primary);
  engine_build_evidence(&primary.ev, NULL, 0, EV_SCOPE_ALL);

  /* Likely window: all signals. Kept aside before the guaranteed run below
   * overwrites what the engine holds. */
  resolve_at(&primary, CONF_BRUTE);
  keep(&likely, &primary);
  out->likely = kept_view(&likely, CONF_BRUTE);

  /* Guaranteed window (primary): the same evidence, resolved again at the
   * sound floor. The run discards the likely run's curation itself, so each
   * curates only from its own in-scope evidence. */
  resolve_at(&primary, KASLD_SOUND_FLOOR);
  out->guaranteed = engine_view(&primary, KASLD_SOUND_FLOOR);
  out->ev = &primary.ev;

  /* Leak-free resolution (third): the same rules over the same evidence with
   * every ADDRESS observation withheld, at the sound floor. Scalar facts stay
   * -- the paging width, the build's load address and alignment, how much RAM
   * is present -- so what the engine proves here is the placement the machine
   * allowed, before anything was leaked. Counted per quantity by the report
   * builder, which owns the grain.
   *
   * Withholding evidence can only remove constraints, never add them, so this
   * window contains the guaranteed one and the residual can never exceed it.
   * That is the property that makes it usable as a denominator without a
   * coherence test. */
  engine_init(&leak_free);
  engine_build_evidence(&leak_free.ev, NULL, 0, EV_SCOPE_NO_LEAKS);
  resolve_at(&leak_free, KASLD_SOUND_FLOOR);
  out->leak_free = engine_view(&leak_free, KASLD_SOUND_FLOOR);

  /* Project after the GUARANTEED run, and only that one. The likely run admits
   * every signal, so it curates and conflicts more freely by design; counting
   * both would present the all-signals view's discards as losses from the
   * answer this tool leads with. */
  discard_project_engine(&primary);
}

/* The entropy one resolution leaves on a base, or KASLD_POSTURE_BITS_UNKNOWN
 * where it admits no count. An image base is not counted on the page size. */
static int projected_bits(enum kasld_quantity q,
                          struct kasld_resolution_view v) {
  struct kasld_report_window w;
  kasld_report_window_of(&w, q, v, 0);
  return w.candidates > 0 ? w.bits : KASLD_POSTURE_BITS_UNKNOWN;
}

/* Counterfactual posture for the hardening advisor: re-resolve the guaranteed
 * window over the collected evidence minus the excluded components' leaks, and
 * report the residual entropy. The engine is its own, so the resolutions
 * kasld_resolve_evidence() handed out stand.
 *
 * Counted by the report model from this re-run's own estimates, so
 * kasld_project_posture(NULL, 0) reproduces the displayed current entropy, and
 * a re-run without the evidence for a coarse alignment is not counted on it. */
void kasld_project_posture(const char *const *exclude, int n_exclude,
                           struct projected_posture *out) {
  static struct engine without;
  memset(out, 0, sizeof(*out));
  /* Unknown until counted. An architecture with no physical-base model never
   * reaches the phys block below, and zero left there by the memset would
   * report a base pinned exactly on every such arch. */
  out->vbits = KASLD_POSTURE_BITS_UNKNOWN;
  out->pbits = KASLD_POSTURE_BITS_UNKNOWN;
  engine_init(&without);
  engine_build_evidence(&without.ev, exclude, n_exclude, EV_SCOPE_ALL);
  resolve_at(&without, KASLD_SOUND_FLOOR);
  const struct kasld_resolution_view v =
      engine_view(&without, KASLD_SOUND_FLOOR);
  out->available = 1;
  out->vbits = projected_bits(Q_VIRT_IMAGE_BASE, v);
#ifdef KERNEL_PHYS_DEFAULT
  out->pbits = projected_bits(Q_PHYS_IMAGE_BASE, v);
#endif
}
