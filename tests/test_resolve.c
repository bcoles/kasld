// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Resolving a run: the captured records as evidence, the three resolutions
// taken over them, what the engine set aside, and the posture that leaving a
// component out gives. The records are filled in by hand and the engine is the
// real one, with every rule it ships.
//
// src/resolve.c is #included, so what it keeps to itself is in scope. The
// engine and its rules are linked.
//
// No rule is named here. Whether one narrows what it should is test_engine's
// question; these ask which evidence a resolution was given and whether what
// came back is what it reached, so they hold whichever rules run.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "../src/capture.c"
#include "../src/discard.c"
#include "../src/discover.c"
#include "../src/meta.c"
#include "../src/progress.c"
#include "../src/runner.c"
#include "../src/self_exec.c"
#pragma GCC diagnostic pop
#include "../src/region_info.c"
#include "../src/report.c"
#include "../src/resolve.c"
#include "test_harness.h"
#include "test_orch_common.h"

#include <string.h>

/* Nothing captured, no component known, nothing discarded. */
static void reset_run(void) {
  reset_results();
  num_scalar_facts = 0;
  num_constraint_facts = 0;
  num_components = 0;
  kasld_discard_reset();
}

/* An address as a component files it, at the start of `region`. */
static struct result *push_address(enum kasld_addr_type type,
                                   enum kasld_region region, unsigned long lo,
                                   const char *by) {
  struct result *r = push_filed();
  r->type = type;
  r->region = region;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = lo;
  r->set_mask = LO_SET;
  if (by)
    add_origin(r, by);
  return r;
}

/* One range of a RAM map. */
static struct result *push_extent(unsigned long lo, unsigned long hi,
                                  const char *by) {
  struct result *r = push_address(KASLD_TYPE_PHYS, REGION_RAM, lo, by);
  r->pos = POS_EXTENT;
  r->hi = hi;
  r->set_mask = LO_SET | HI_SET;
  return r;
}

static void push_scalar(enum kasld_scalar_fact fact, unsigned long value,
                        const char *by) {
  scalar_facts[num_scalar_facts++] =
      (struct scalar_fact_record){.fact = fact,
                                  .value = value,
                                  .conf = CONF_DERIVED,
                                  .origin = test_origin(by)};
}

static void push_bound(enum kasld_quantity q, enum constraint_op op,
                       unsigned long value, enum kasld_confidence conf,
                       const char *by) {
  constraint_facts[num_constraint_facts++] =
      (struct constraint_fact_record){.q = q,
                                      .op = op,
                                      .value = value,
                                      .conf = conf,
                                      .origin = test_origin(by)};
}

/* The evidence the records give, less the components named. */
static const struct evidence_set *
evidence_without(const char *const *exclude, int n,
                 enum kasld_evidence_scope s) {
  static struct evidence_set ev;
  merge_results();
  evidence_init(&ev);
  engine_build_evidence(&ev, exclude, n, s);
  return &ev;
}
static const struct evidence_set *evidence_in(enum kasld_evidence_scope s) {
  return evidence_without(NULL, 0, s);
}

/* Whether component `name`, and no other, stated `o`. */
static int only_from(const struct observation *o, const char *name) {
  return origin_set_count(&o->origins) == 1 &&
         origin_set_has(&o->origins, component_slot(name));
}

/* =========================================================================
 * The captured records, as evidence
 * ========================================================================= */

/* Each kind of record reaches the store its rules read, with everything it
 * stated and the component that stated it. */
static void test_every_kind_of_record_becomes_evidence(void) {
  reset_run();
  struct result *r =
      push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_addr");
  r->pos = POS_INTERIOR;
  r->conf = CONF_HEURISTIC;
  r->hi = 0x3000ul;
  r->sample = 0x2000ul;
  r->base_align = 0x400ul;
  r->set_mask = LO_SET | HI_SET | SAMPLE_SET;
  snprintf(r->name, sizeof(r->name), "%s", "_text");
  push_extent(0x100000ul, 0x1fffffful, "c_map");
  push_scalar(SF_PAGE_SIZE, 4096, "c_scalar");
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, 0x5000ul, CONF_TIMING,
             "c_bound");

  const struct evidence_set *ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 3 && ev->n_coverings == 1);

  const struct observation *o = &ev->obs[0];
  TH_CHECK(o->value_kind == OBS_ADDRESS && o->type == KASLD_TYPE_VIRT);
  TH_CHECK(o->region == REGION_KERNEL_IMAGE && o->pos == POS_INTERIOR);
  TH_CHECK(o->lo == 0x1000ul && o->hi == 0x3000ul && o->sample == 0x2000ul);
  TH_CHECK(o->base_align == 0x400ul && o->set_mask == r->set_mask);
  TH_CHECK(o->conf == CONF_HEURISTIC);
  TH_CHECK(strcmp(o->name, "_text") == 0 && only_from(o, "c_addr"));

  o = &ev->obs[1];
  TH_CHECK(o->value_kind == OBS_SCALAR && o->scalar_fact == SF_PAGE_SIZE);
  TH_CHECK(o->scalar_value == 4096 && o->conf == CONF_DERIVED);
  TH_CHECK(only_from(o, "c_scalar"));

  o = &ev->obs[2];
  TH_CHECK(o->value_kind == OBS_CONSTRAINT);
  TH_CHECK(o->c_quantity == Q_VIRT_IMAGE_BASE && o->c_op == C_UPPER_BOUND);
  TH_CHECK(o->scalar_value == 0x5000ul && o->conf == CONF_TIMING);
  TH_CHECK(only_from(o, "c_bound"));

  const struct covering *cv = &ev->coverings[0];
  TH_CHECK(cv->type == KASLD_TYPE_PHYS && cv->region == REGION_RAM);
  TH_CHECK(cv->lo == 0x100000ul && cv->hi == 0x1fffffful);
  TH_CHECK(cv->conf == CONF_PARSED && cv->source == component_slot("c_map"));
}

/* A record several components agree on is evidence from every one of them. */
static void test_agreed_record_is_from_everyone_who_stated_it(void) {
  reset_run();
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_second");
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_first");
  const struct evidence_set *ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && origin_set_count(&ev->obs[0].origins) == 2);
  TH_CHECK(origin_set_has(&ev->obs[0].origins, component_slot("c_first")));
  TH_CHECK(origin_set_has(&ev->obs[0].origins, component_slot("c_second")));
}

/* The leak-free scope keeps what describes the machine -- where its memory and
 * its device windows are, how wide its addresses are -- and withholds whatever
 * says where the kernel is, on either channel. */
static void test_leak_free_scope_withholds_placement(void) {
  reset_run();
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_leak");
  push_address(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, 0x2000ul, "c_leak");
  push_address(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, 0x3000ul, "c_leak");
  push_address(KASLD_TYPE_PHYS, REGION_MMIO, 0x4000ul, "c_board");
  push_extent(0x100000ul, 0x1fffffful, "c_board");
  push_scalar(SF_PAGE_SIZE, 4096, "c_board");
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, 0x1000ul, CONF_PARSED, "c_leak");
  push_bound(Q_PHYS_IMAGE_BASE, C_LOWER_BOUND, 0x1000ul, CONF_PARSED, "c_leak");
  push_bound(Q_VA_BITS, C_LOWER_BOUND, 39, CONF_PARSED, "c_board");
  push_bound(Q_VIRT_KASLR_ALIGN, C_LOWER_BOUND, 4096, CONF_PARSED, "c_board");
  push_bound(Q_PHYS_KASLR_ALIGN, C_LOWER_BOUND, 4096, CONF_PARSED, "c_board");

  const struct evidence_set *ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 10 && ev->n_coverings == 1);

  ev = evidence_in(EV_SCOPE_NO_LEAKS);
  TH_CHECK(ev->n_obs == 5 && ev->n_coverings == 1);
  for (int i = 0; i < ev->n_obs; i++)
    TH_CHECK(only_from(&ev->obs[i], "c_board"));
}

/* Leaving a component out takes away what only it stated, on every channel. A
 * record another component also stated keeps its witness and stays. */
static void test_excluding_a_component_takes_what_only_it_stated(void) {
  static const char *const one[] = {"c_out"};
  static const char *const both[] = {"c_out", "c_in"};
  static const char *const unknown[] = {"c_never_seen", NULL};

  reset_run();
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_out");
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x2000ul, "c_out");
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x2000ul, "c_in");
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x3000ul, "c_in");
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x4000ul, NULL);
  push_extent(0x100000ul, 0x1fffffful, "c_out");
  push_extent(0x100000ul, 0x1fffffful, "c_in");
  push_scalar(SF_PAGE_SIZE, 4096, "c_out");
  push_scalar(SF_PAGE_SIZE, 4096, "c_in");
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, 0x1000ul, CONF_PARSED, "c_out");
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, 0x1000ul, CONF_PARSED, "c_in");

  const struct evidence_set *ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 8 && ev->n_coverings == 2);

  ev = evidence_without(one, 1, EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 5 && ev->n_coverings == 1);
  TH_CHECK(ev->obs[0].lo == 0x2000ul && ev->obs[1].lo == 0x3000ul &&
           ev->obs[2].lo == 0x4000ul);
  TH_CHECK(ev->obs[3].value_kind == OBS_SCALAR &&
           only_from(&ev->obs[3], "c_in"));
  TH_CHECK(ev->obs[4].value_kind == OBS_CONSTRAINT &&
           only_from(&ev->obs[4], "c_in"));
  TH_CHECK(ev->coverings[0].source == component_slot("c_in"));

  /* With every witness gone the shared record goes too. One no component is
   * credited with has none to lose. */
  ev = evidence_without(both, 2, EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && ev->n_coverings == 0);
  TH_CHECK(ev->obs[0].lo == 0x4000ul);

  /* A name no component has takes nothing. */
  ev = evidence_without(unknown, 2, EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 8 && ev->n_coverings == 2);
}

/* What components agree on is one record with the best of each. Leaving one of
 * them out takes its bounds and its confidence out of that record, and what the
 * others agree on is still one record. */
static void test_excluding_a_component_takes_its_share_of_a_record(void) {
  static const char *const strong[] = {"c_strong"};
  static const char *const weak[] = {"c_weak"};
  static const char *const top[] = {"c_top"};
  const struct evidence_set *ev;

  reset_run();
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_strong");
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_weak")->conf =
      CONF_TIMING;
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0x1000ul, "c_weaker")
      ->conf = CONF_BRUTE;
  ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && ev->obs[0].conf == CONF_PARSED);
  ev = evidence_without(strong, 1, EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && ev->obs[0].conf == CONF_TIMING);
  TH_CHECK(ev->obs[0].lo == 0x1000ul);
  TH_CHECK(origin_set_count(&ev->obs[0].origins) == 2);
  TH_CHECK(!origin_set_has(&ev->obs[0].origins, component_slot("c_strong")));
  ev = evidence_without(weak, 1, EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && ev->obs[0].conf == CONF_PARSED);

  reset_run();
  push_address(KASLD_TYPE_PHYS, REGION_RAM, 0x100000ul, "c_base");
  struct result *r = push_address(KASLD_TYPE_PHYS, REGION_RAM, 0, "c_top");
  r->pos = POS_TOP;
  r->hi = 0x3ffffffful;
  r->set_mask = HI_SET;
  ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && ev->obs[0].set_mask == (LO_SET | HI_SET));
  ev = evidence_without(top, 1, EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1 && ev->obs[0].set_mask == LO_SET);
  TH_CHECK(ev->obs[0].lo == 0x100000ul && ev->obs[0].hi == 0);

  /* Asking changes neither what was filed nor what the reports read. */
  TH_CHECK(num_filed_results == 2 && num_results == 1);
  TH_CHECK(results[0].set_mask == (LO_SET | HI_SET));
}

#if defined(__mips64) || defined(__mips64__)
/* An address in the uncached window is a physical one under another name, and
 * reaches the rules as that. */
static void test_xkphys_address_becomes_physical(void) {
  const unsigned long phys = 0x12340000ul;
  reset_run();
  struct result *r = push_address(KASLD_TYPE_VIRT, REGION_DIRECTMAP,
                                  0x9000000000000000ul | phys, "c_leak");
  r->sample = r->lo + 8;
  r->set_mask |= SAMPLE_SET;
  const struct evidence_set *ev = evidence_in(EV_SCOPE_ALL);
  TH_CHECK(ev->n_obs == 1);
  TH_CHECK(ev->obs[0].type == KASLD_TYPE_PHYS);
  TH_CHECK(ev->obs[0].region == REGION_RAM);
  TH_CHECK(ev->obs[0].lo == phys && ev->obs[0].sample == phys + 8);
}
#endif

/* =========================================================================
 * The resolutions
 * ========================================================================= */

/* The image base's window in a resolution. */
struct window {
  unsigned long lo, hi;
};
static struct window image_window(const struct kasld_resolution_view *v) {
  return (struct window){v->est[Q_VIRT_IMAGE_BASE].lo,
                         v->est[Q_VIRT_IMAGE_BASE].hi};
}
static int same_window(struct window a, struct window b) {
  return a.lo == b.lo && a.hi == b.hi;
}
static int within(struct window a, struct window b) {
  return a.lo >= b.lo && a.hi <= b.hi;
}

/* Where the image is with nothing observed: proven, and likely. The second can
 * be the narrower, since what a kernel usually does needs no observation. */
static struct window untouched, untouched_likely;

/* An address part way through that window which a base can have. A fraction
 * rather than an address, so the cases below are the same on every
 * architecture. */
static unsigned long part_way(unsigned int eighths) {
  const unsigned long step = 0x1000000ul;
  unsigned long at = untouched.lo + (untouched.hi - untouched.lo) / 8 * eighths;
  return at - at % step;
}

/* With nothing captured there is still an answer. No leak was withheld to reach
 * the leak-free one, so it is the guaranteed one. */
static void test_no_evidence_still_resolves(void) {
  struct kasld_resolutions res;

  reset_run();
  kasld_resolve_evidence(&res);
  TH_CHECK(res.ev && res.ev->n_obs == 0);
  TH_CHECK(res.guaranteed.floor == KASLD_SOUND_FLOOR);
  TH_CHECK(res.likely.floor == CONF_BRUTE);
  TH_CHECK(res.leak_free.floor == KASLD_SOUND_FLOOR);

  untouched = image_window(&res.guaranteed);
  untouched_likely = image_window(&res.likely);
  TH_CHECK(untouched.lo < untouched.hi);
  TH_CHECK(within(untouched_likely, untouched));
  TH_CHECK(same_window(image_window(&res.leak_free), untouched));
  TH_CHECK(kasld_discard_total() == 0);
}

/* A proven bound narrows what is guaranteed and what is likely. The window the
 * machine allowed, which a residual is measured against, is as it was. */
static void test_proven_leak_narrows_all_but_the_leak_free_window(void) {
  struct kasld_resolutions res;
  const unsigned long floor_at = part_way(2);

  reset_run();
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, floor_at, CONF_PARSED, "c_leak");
  kasld_resolve_evidence(&res);
  TH_CHECK(res.ev->n_obs == 1);
  TH_CHECK(floor_at > untouched.lo);
  TH_CHECK(image_window(&res.guaranteed).lo >= floor_at);
  TH_CHECK(image_window(&res.likely).lo >= floor_at);
  TH_CHECK(within(image_window(&res.guaranteed), untouched));
  TH_CHECK(same_window(image_window(&res.leak_free), untouched));
}

/* Evidence below the sound floor shapes the likely window alone, and the likely
 * resolution's constraints are kept with it: the run that follows it over the
 * same engine has no such bound. */
static void test_weak_signal_reaches_the_likely_window_only(void) {
  struct kasld_resolutions res;
  const unsigned long ceiling = part_way(6);
  int in_likely = 0;

  reset_run();
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, ceiling, CONF_HEURISTIC,
             "c_guess");
  kasld_resolve_evidence(&res);
  TH_CHECK(ceiling < untouched_likely.hi);
  TH_CHECK(same_window(image_window(&res.guaranteed), untouched));
  TH_CHECK(image_window(&res.likely).hi <= ceiling);

  for (int i = 0; i < res.likely.n_cs; i++)
    in_likely += res.likely.cs[i].q == Q_VIRT_IMAGE_BASE &&
                 res.likely.cs[i].op == C_UPPER_BOUND &&
                 res.likely.cs[i].value == ceiling;
  TH_CHECK(in_likely > 0);
  for (int i = 0; i < res.guaranteed.n_cs; i++)
    TH_CHECK(res.guaranteed.cs[i].q != Q_VIRT_IMAGE_BASE ||
             res.guaranteed.cs[i].value != ceiling);
}

/* A full store of direct bounds takes effect whole. The bound that matters is
 * the last one in, after as many looser ones as fit before it. */
static void test_every_captured_bound_takes_effect(void) {
  struct kasld_resolutions res;
  const unsigned long floor_at = part_way(2);

  reset_run();
  for (int i = 0; i < MAX_CONSTRAINT_FACTS - 1; i++)
    push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND,
               untouched.lo + 1 + (unsigned long)i, CONF_PARSED, "c_leak");
  kasld_resolve_evidence(&res);
  TH_CHECK(image_window(&res.guaranteed).lo < floor_at);

  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, floor_at, CONF_PARSED, "c_leak");
  TH_CHECK(num_constraint_facts == MAX_CONSTRAINT_FACTS);
  kasld_resolve_evidence(&res);
  TH_CHECK(image_window(&res.guaranteed).lo >= floor_at);
  TH_CHECK(image_window(&res.likely).lo >= floor_at);
  TH_CHECK(kasld_discard_total() == 0);
}

/* Each resolution carries its own refusals. A guess that contradicts a proven
 * bound is refused by the likely run, which is the only one that saw it, and is
 * no loss from the answer a report leads with. */
static void test_refusals_belong_to_the_run_that_made_them(void) {
  struct kasld_resolutions res;
  int found = 0;

  reset_run();
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, part_way(4), CONF_PARSED,
             "c_leak");
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, part_way(2), CONF_HEURISTIC,
             "c_guess");
  kasld_resolve_evidence(&res);
  TH_CHECK(res.guaranteed.n_conflicts[Q_VIRT_IMAGE_BASE] == 0);
  TH_CHECK(res.likely.n_conflicts[Q_VIRT_IMAGE_BASE] == 1);
  /* The id names a constraint the view holds. */
  for (int i = 0; i < res.likely.n_cs; i++)
    found += res.likely.cs[i].id == res.likely.conflicts[Q_VIRT_IMAGE_BASE][0];
  TH_CHECK(found == 1);
  TH_CHECK(kasld_discard_total() == 0);

  /* Two proven bounds that contradict each other lose the guaranteed run one of
   * them, and the ledger says so once. */
  constraint_facts[1].conf = CONF_PARSED;
  kasld_discard_reset();
  kasld_resolve_evidence(&res);
  TH_CHECK(res.guaranteed.n_conflicts[Q_VIRT_IMAGE_BASE] == 1);
  TH_CHECK(res.likely.n_conflicts[Q_VIRT_IMAGE_BASE] == 1);
  TH_CHECK(kasld_discard_total() == 1);
  const struct kasld_discard *d = kasld_discard_at(0);
  TH_CHECK(d && d->reason == DISCARD_CONFLICT);
}

/* A run answers from its own records and nothing an earlier one left. */
static void test_resolving_again_starts_afresh(void) {
  struct kasld_resolutions res;

  reset_run();
  kasld_resolve_evidence(&res);
  const int n_cs = res.leak_free.n_cs;
  push_bound(Q_VA_BITS, C_LOWER_BOUND, 1, CONF_PARSED, "c_board");
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, part_way(4), CONF_PARSED,
             "c_leak");
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, part_way(2), CONF_PARSED,
             "c_leak");
  kasld_resolve_evidence(&res);
  TH_CHECK(res.leak_free.n_cs > n_cs);
  reset_run();
  kasld_resolve_evidence(&res);
  TH_CHECK(same_window(image_window(&res.guaranteed), untouched));
  TH_CHECK(same_window(image_window(&res.likely), untouched_likely));
  TH_CHECK(same_window(image_window(&res.leak_free), untouched));
  TH_CHECK(res.leak_free.n_cs == n_cs);
  TH_CHECK(res.guaranteed.n_conflicts[Q_VIRT_IMAGE_BASE] == 0);
  TH_CHECK(res.likely.n_conflicts[Q_VIRT_IMAGE_BASE] == 0);
  TH_CHECK(res.ev->n_obs == 0 && kasld_discard_total() == 0);
}

/* =========================================================================
 * What the engine set aside
 * ========================================================================= */

/* discard_project_engine(): the engine records what it discarded in its own
 * state, and this carries it to the ledger. Every bug found in this function so
 * far was a MISCLASSIFICATION rather than a miscount, so the assertions are on
 * which reason and which source, not only on the total.
 *
 * Two of them are pinned here because both shipped in a draft and both would
 * have made the ledger lie in the reassuring direction -- reporting healthy
 * runs as lossy:
 *
 *   - An observation can be invalid because a verdict removed it, or because it
 *     sits below the run's confidence floor. Only the first is a discard. The
 *     second is the two-window design working, and counting it would report the
 *     floor gate itself as evidence loss on every floored run.
 *   - conflicts[] holds constraint IDS, not constraints, so the emitting rule
 *     comes from a lookup in the constraint store. Reading an origin off the id
 *     array yields garbage.
 */
static void test_discard_project_engine_classifies_correctly(void) {
  static struct engine e;
  memset(&e, 0, sizeof(e));
  kasld_discard_reset();

  /* Three observations, populated directly: the projection reads the set
   * rather than caring how it was filled. */
  const uint32_t curated_id = 11, floored_id = 22, kept_id = 33;
  const uint32_t ids[3] = {curated_id, floored_id, kept_id};
  for (int i = 0; i < 3; i++) {
    struct observation *o = &e.ev.obs[i];
    memset(o, 0, sizeof(*o));
    o->id = ids[i];
    o->value_kind = OBS_ADDRESS;
    o->type = o->eff_type = KASLD_TYPE_VIRT;
    o->region = o->eff_region = REGION_KERNEL_TEXT;
    o->pos = POS_BASE;
    o->set_mask = LO_SET;
    o->lo = 0x1000ul * (unsigned long)(i + 1);
    o->conf = (ids[i] == floored_id) ? CONF_HEURISTIC : CONF_PARSED;
    /* Only the survivor stays valid. The first was removed by the verdict
     * below; the second is invalid because it sits under the floor, which no
     * verdict targets. */
    o->valid = (ids[i] == kept_id);
  }
  e.ev.n_obs = 3;

  struct verdict *v = &e.ev.verdicts[0];
  memset(v, 0, sizeof(*v));
  v->observation_id = curated_id;
  v->kind = V_INVALID;
  snprintf(v->origin, ORIGIN_LEN, "%s", "text_cluster_filter");
  e.ev.n_verdicts = 1;

  /* One engine cap, and one rejected constraint whose origin must be resolved
   * through the constraint store rather than read off the id. */
  e.saturation = ENGINE_SAT_VERDICTS_FULL;
  e.constraints[0].id = 4242;
  snprintf(e.constraints[0].origin, ORIGIN_LEN, "%s", "some_bound_rule");
  e.n_constraints = 1;
  e.conflicts[Q_VIRT_IMAGE_BASE][0] = 4242;
  e.n_conflicts[Q_VIRT_IMAGE_BASE] = 1;

  discard_project_engine(&e);

  /* Exactly three: the curated observation, the cap, the conflict. The
   * floor-gated observation is NOT among them, and neither is the survivor. */
  TH_CHECK(kasld_discard_total() == 3);
  TH_CHECK(kasld_discard_count() == 3);

  int saw_curated = 0, saw_capacity = 0, saw_conflict = 0;
  for (int i = 0; i < kasld_discard_count(); i++) {
    const struct kasld_discard *d = kasld_discard_at(i);
    TH_CHECK(d);
    switch (d->reason) {
    case DISCARD_CURATED:
      /* Attributed to the rule that ruled, not to the observation. */
      TH_CHECK(strcmp(d->source, "text_cluster_filter") == 0);
      TH_CHECK(d->count == 1);
      saw_curated++;
      break;
    case DISCARD_CAPACITY:
      TH_CHECK(strcmp(d->source, DSRC_VERDICTS) == 0);
      saw_capacity++;
      break;
    case DISCARD_CONFLICT:
      /* Resolved through the store: the id 4242 names some_bound_rule. */
      TH_CHECK(strcmp(d->source, "some_bound_rule") == 0);
      saw_conflict++;
      break;
    default:
      TH_CHECK(0 && "projection produced a reason it cannot source");
    }
  }
  TH_CHECK(saw_curated == 1 && saw_capacity == 1 && saw_conflict == 1);

  kasld_discard_reset();
}

/* A conflict whose constraint is no longer in the store is still counted, under
 * an empty source. The ledger's job is that the discard is visible even when
 * its provenance is not -- dropping it would make the store's size decide how
 * much loss the run admits to. */
static void test_discard_project_engine_conflict_without_constraint(void) {
  static struct engine e;
  memset(&e, 0, sizeof(e));
  kasld_discard_reset();

  e.n_constraints = 0; /* the id below resolves to nothing */
  e.conflicts[Q_PAGE_OFFSET][0] = 999;
  e.n_conflicts[Q_PAGE_OFFSET] = 1;

  discard_project_engine(&e);

  TH_CHECK(kasld_discard_total() == 1);
  TH_CHECK(kasld_discard_count() == 1);
  const struct kasld_discard *d = kasld_discard_at(0);
  TH_CHECK(d && d->reason == DISCARD_CONFLICT);
  TH_CHECK(d->source[0] == '\0');

  kasld_discard_reset();
}

/* =========================================================================
 * The posture leaving a component out gives
 * ========================================================================= */

/* Leaving nobody out gives the entropy the report states, and leaving out the
 * component that narrowed the base gives back what it took. */
static void test_posture_gives_back_what_a_component_took(void) {
  static const char *const leaker[] = {"c_leak"};
  static const char *const other[] = {"c_other"};
  struct kasld_resolutions res;
  struct projected_posture all, without, same;
  struct kasld_report_window w;

  reset_run();
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, part_way(2), CONF_PARSED,
             "c_leak");
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, part_way(4), CONF_PARSED,
             "c_leak");
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, part_way(3), CONF_HEURISTIC,
             "c_other");
  kasld_resolve_evidence(&res);
  kasld_report_window_of(&w, Q_VIRT_IMAGE_BASE, res.guaranteed, 0);

  kasld_project_posture(NULL, 0, &all);
  TH_CHECK(all.available && all.vbits == w.bits);

  kasld_project_posture(leaker, 1, &without);
  TH_CHECK(without.available && without.vbits > all.vbits);

  /* Below the sound floor, so the guaranteed window never had it. */
  kasld_project_posture(other, 1, &same);
  TH_CHECK(same.vbits == all.vbits);
#ifdef KERNEL_PHYS_DEFAULT
  TH_CHECK(KASLD_POSTURE_BITS_KNOWN(all.pbits));
#else
  /* No physical base is modelled, which is not one pinned exactly. */
  TH_CHECK(!KASLD_POSTURE_BITS_KNOWN(all.pbits));
#endif
}

/* Closing a component gives what a run without it does, though another agrees
 * with what it found: a proven base is no longer proven once only a weaker
 * component states it. */
static void test_posture_is_that_of_a_run_without_the_component(void) {
  static const char *const strong[] = {"c_strong"};
  static const char *const weak[] = {"c_weak"};
  struct projected_posture all, closed, never_ran;

  reset_run();
  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, part_way(3), "c_weak")
      ->conf = CONF_TIMING;
  merge_results();
  kasld_project_posture(NULL, 0, &never_ran);

  push_address(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, part_way(3), "c_strong");
  merge_results();
  TH_CHECK(num_results == 1);
  kasld_project_posture(NULL, 0, &all);
  kasld_project_posture(strong, 1, &closed);
  TH_CHECK(all.vbits < closed.vbits);
  TH_CHECK(closed.vbits == never_ran.vbits && closed.pbits == never_ran.pbits);

  kasld_project_posture(weak, 1, &closed);
  TH_CHECK(closed.vbits == all.vbits && closed.pbits == all.pbits);
}

/* The report still reads the resolutions while the advisor asks about others,
 * and asking is not a run: what the engine refuses on the way is not filed a
 * second time. */
static void test_posture_leaves_the_resolutions_alone(void) {
  static const char *const other[] = {"c_other"};
  static struct estimate before[3][Q__COUNT];
  struct kasld_resolutions res;
  struct projected_posture p;

  reset_run();
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, part_way(4), CONF_PARSED,
             "c_leak");
  push_bound(Q_VIRT_IMAGE_BASE, C_UPPER_BOUND, part_way(2), CONF_PARSED,
             "c_leak");
  push_bound(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, part_way(5), CONF_PARSED,
             "c_other");
  kasld_resolve_evidence(&res);
  const struct kasld_resolution_view *const all[] = {
      &res.guaranteed, &res.likely, &res.leak_free};
  const int n_obs = res.ev->n_obs, n_cs = res.guaranteed.n_cs;
  const unsigned int discards = kasld_discard_total();
  TH_CHECK(discards > 0);
  for (int i = 0; i < 3; i++)
    memcpy(before[i], all[i]->est, sizeof(before[i]));

  kasld_project_posture(other, 1, &p);
  for (int i = 0; i < 3; i++)
    TH_CHECK(memcmp(before[i], all[i]->est, sizeof(before[i])) == 0);
  TH_CHECK(res.ev->n_obs == n_obs && res.guaranteed.n_cs == n_cs);
  TH_CHECK(kasld_discard_total() == discards);
}

int main(void) {
  TEST_SUITE("test_resolve");

  BEGIN_CATEGORY("the captured records, as evidence");
  RUN(test_every_kind_of_record_becomes_evidence);
  RUN(test_agreed_record_is_from_everyone_who_stated_it);
  RUN(test_leak_free_scope_withholds_placement);
  RUN(test_excluding_a_component_takes_what_only_it_stated);
  RUN(test_excluding_a_component_takes_its_share_of_a_record);
#if defined(__mips64) || defined(__mips64__)
  RUN(test_xkphys_address_becomes_physical);
#endif

  BEGIN_CATEGORY("the resolutions");
  /* First: the others place their bounds within the window it finds. */
  RUN(test_no_evidence_still_resolves);
  RUN(test_proven_leak_narrows_all_but_the_leak_free_window);
  RUN(test_weak_signal_reaches_the_likely_window_only);
  RUN(test_every_captured_bound_takes_effect);
  RUN(test_refusals_belong_to_the_run_that_made_them);
  RUN(test_resolving_again_starts_afresh);

  BEGIN_CATEGORY("what the engine set aside");
  RUN(test_discard_project_engine_classifies_correctly);
  RUN(test_discard_project_engine_conflict_without_constraint);

  BEGIN_CATEGORY("posture without a component");
  RUN(test_posture_gives_back_what_a_component_took);
  RUN(test_posture_is_that_of_a_run_without_the_component);
  RUN(test_posture_leaves_the_resolutions_alone);

  return TEST_DONE();
}
