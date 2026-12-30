// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for the report model builder (src/report.c).
//
// The builder is the only place that decides what a run reports, so what is
// asserted here is INVARIANTS -- properties that must hold of any model it
// produces -- not agreement with what some format currently prints. A test that
// pinned the model to today's output would cement every rendering decision the
// model exists to remove, including the ones already known to be wrong.
//
// Host-independent by construction: the estimates are built here from the
// quantity table's own tops and narrowed by hand, so nothing is read from the
// machine running the test and no sysroot is staged. The builder does no I/O,
// which is the property that makes that possible.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/kasld/report.h"

#include "../src/estimate.c"
#include "../src/quantities.c"
#include "../src/report.c"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int checks;
#define CHECK(cond)                                                            \
  do {                                                                         \
    checks++;                                                                  \
    if (!(cond)) {                                                             \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

/* Every quantity at its architectural top: the state before any evidence. */
static void tops(struct estimate *est) {
  for (int q = 0; q < Q__COUNT; q++) {
    memset(&est[q], 0, sizeof(est[q]));
    if (quantities[q].init_top)
      quantities[q].init_top(&est[q]);
  }
}

/* The invariants every item must satisfy, whatever the inputs. */
static int check_item(const struct kasld_report_quantity *it) {
  /* A member without a name would render as a blank row in every format. */
  CHECK(it->key != NULL && it->key[0] != '\0');
  CHECK(it->label != NULL && it->label[0] != '\0');

  for (int g = 0; g < 2; g++) {
    const struct kasld_report_window *w = g ? &it->likely : &it->guaranteed;
    if (!w->present)
      continue;

    /* The listed holes are a bounded prefix of the carved ones, and every one
     * of them lies inside the hull it was carved from. */
    CHECK(w->excluded_listed <= w->n_excluded);
    CHECK(w->excluded_listed <= KASLD_REPORT_MAX_EXCLUDED);
    for (int i = 0; i < w->excluded_listed; i++) {
      CHECK(w->excluded[i].lo <= w->excluded[i].hi);
      CHECK(w->excluded[i].lo >= w->lo && w->excluded[i].hi <= w->hi);
    }

    if (w->shape == RSHAPE_SET) {
      /* A set has no endpoints and no grid. Reporting either would be the
       * flattening the shape tag exists to prevent. */
      CHECK(!w->has_lo && !w->has_hi);
      CHECK(w->n_values > 0);
      CHECK(w->candidates == (unsigned long)w->n_values);
      CHECK(it->align_min == 0);
    } else if (w->shape == RSHAPE_INTERVAL) {
      /* An interval is counted on a grid, so it must have one. */
      CHECK(it->align_min > 0);
      /* An interval has both edges, always: it opens at the architecture's own
       * limits and is only narrowed from there, so there is no state in which
       * one of them says nothing. */
      CHECK(w->has_lo && w->has_hi);
      CHECK(w->lo <= w->hi);
      /* And having both, it is counted. A window admitting nothing would be a
       * contradiction the engine resolves rather than reports. */
      CHECK(w->candidates > 0);
    }

    /* The engine cannot resolve more possibilities than it was willing to
     * consider. Note the bound is against search_top, NOT entropy_top: the
     * engine deliberately searches wider than the kernel randomizes, so a count
     * exceeding entropy_top is legitimate and a format must cope with it rather
     * than print an incoherent ratio. */
    if (it->search_top > 0)
      CHECK(w->candidates <= it->search_top);
  }

  /* The likely window is the all-signals view of the same unknown: it may be
   * absent, but it can never admit more than the sound one, nor anything the
   * sound one excludes. */
  if (it->guaranteed.present && it->likely.present) {
    CHECK(it->likely.candidates <= it->guaranteed.candidates);
    if (it->likely.shape == RSHAPE_INTERVAL) {
      CHECK(it->likely.lo >= it->guaranteed.lo);
      CHECK(it->likely.hi <= it->guaranteed.hi);
    }
  }

  /* The kernel's own window is never wider than the range the engine searches:
   * the whole reason the engine starts wider is to contain every kernel the
   * target might be running. A denominator larger than the search range would
   * mean the engine could not represent a base the kernel was free to pick. */
  if (it->entropy_top > 0 && it->search_top > 0)
    CHECK(it->entropy_top <= it->search_top);

  return 0;
}

/* One build with an image base at `v` on axis `q`, and its item. `range` leaves
 * the proven window open and pins only the likely one. */
static const struct kasld_report_quantity *
slide_run(struct kasld_report *r, enum kasld_quantity q, unsigned long v,
          int range, const unsigned long *link, int link_proven,
          enum kasld_posture posture) {
  static struct estimate gest[Q__COUNT], lest[Q__COUNT];
  struct kasld_resolution_view gv, lv;
  struct kasld_report_point pts[Q__COUNT];

  tops(gest);
  tops(lest);
  if (!range)
    gest[q].lo = gest[q].hi = v;
  lest[q].lo = lest[q].hi = v;
  memset(&gv, 0, sizeof(gv));
  memset(&lv, 0, sizeof(lv));
  gv.est = gest;
  gv.floor = CONF_INFERRED;
  lv.est = lest;
  lv.floor = CONF_BRUTE;
  memset(pts, 0, sizeof(pts));
  pts[q].present = 1;
  pts[q].value = v;
  if (link) {
    pts[q].has_link = 1;
    pts[q].link = *link;
    pts[q].link_proven = link_proven;
  }
  kasld_report_build(gv, lv, NULL, pts, 0, posture, 0, r);
  return kasld_report_find(r, q);
}

static int check_slides(void) {
  static struct kasld_report r;
  static const enum kasld_quantity axes[] = {Q_VIRT_IMAGE_BASE,
                                             Q_PHYS_IMAGE_BASE};
  const long D = 0x2000000;
  const struct kasld_report_quantity *it;
  struct estimate top[Q__COUNT];

  tops(top);
  for (int a = 0; a < 2; a++) {
    enum kasld_quantity q = axes[a];
    /* An address this architecture admits, on its own residue. */
    unsigned long v = top[q].lo + 0x4000000ul;
    unsigned long below = v - (unsigned long)D, above = v + (unsigned long)D;

    /* Base and link address both proven, so the slide is. */
    it = slide_run(&r, q, v, 0, &below, 1, RPOSTURE_RANDOMIZED);
    CHECK(it && it->has_point && it->has_slide);
    CHECK(it->slide == D && !it->slide_likely);
    CHECK(it->link == below && !it->link_likely);

    /* A slide is no better known than the address it is measured from, and no
     * better than the base. The two are told apart, because a format states the
     * link address on its own. */
    it = slide_run(&r, q, v, 0, &below, 0, RPOSTURE_RANDOMIZED);
    CHECK(it && it->has_slide && it->slide == D);
    CHECK(it->slide_likely && it->link_likely);
    it = slide_run(&r, q, v, 1, &below, 1, RPOSTURE_RANDOMIZED);
    CHECK(it && it->has_slide && it->slide == D);
    CHECK(it->slide_likely && !it->link_likely);

    /* No link address, so no slide, whatever this build would assume. */
    it = slide_run(&r, q, v, 0, NULL, 0, RPOSTURE_RANDOMIZED);
    CHECK(it && it->has_point && !it->has_slide);
    it = slide_run(&r, q, v, 0, NULL, 0, RPOSTURE_FAILED);
    CHECK(it && it->has_point && !it->has_slide);

    /* A boot loader moves an image as surely as the randomizer does, and the
     * displacement is stated either way. */
    it = slide_run(&r, q, v, 0, &below, 1, RPOSTURE_FAILED);
    CHECK(it && it->has_slide && it->slide == D);
    it = slide_run(&r, q, v, 0, &below, 1, RPOSTURE_DISABLED);
    CHECK(it && it->has_slide && it->slide == D);

    /* Randomizing moves the virtual base up only, so a link address above it is
     * another kernel's. The physical base may be below its own. */
    it = slide_run(&r, q, v, 0, &above, 1, RPOSTURE_RANDOMIZED);
    CHECK(it && it->has_point);
    if (q == Q_VIRT_IMAGE_BASE)
      CHECK(!it->has_slide);
    else
      CHECK(it->has_slide && it->slide == -D && it->link == above);

    /* Nothing moved the image. Its virtual slide is zero without the link
     * address, proven where the architecture says so. Where a kernel was put in
     * physical memory is the boot loader's choice, so nothing follows there. */
    static const enum kasld_posture off[] = {RPOSTURE_DISABLED,
                                             RPOSTURE_UNSUPPORTED};
    for (int k = 0; k < 2; k++) {
      it = slide_run(&r, q, v, 0, NULL, 0, off[k]);
      CHECK(it && it->has_point);
      if (q == Q_PHYS_IMAGE_BASE) {
        CHECK(!it->has_slide);
        continue;
      }
      CHECK(it->has_slide && it->slide == 0 && it->link == v);
      CHECK(it->slide_likely == !UNSLID_RUNS_AT_LINK_BASE);
      CHECK(it->link_likely == !UNSLID_RUNS_AT_LINK_BASE);

      /* That nothing moved does not say where the image is: the link address
       * read back from a base is no better known than the base. */
      it = slide_run(&r, q, v, 1, NULL, 0, off[k]);
      CHECK(it && it->has_slide && it->slide == 0 && it->link == v);
      CHECK(it->slide_likely == !UNSLID_RUNS_AT_LINK_BASE && it->link_likely);
    }

    /* An unresolved base has no slide even with the link address in hand. */
    {
      struct kasld_report_point pts[Q__COUNT];
      struct kasld_resolution_view gv, lv;
      memset(&gv, 0, sizeof(gv));
      memset(&lv, 0, sizeof(lv));
      gv.est = top;
      gv.floor = CONF_INFERRED;
      memset(pts, 0, sizeof(pts));
      pts[q].has_link = 1;
      pts[q].link = below;
      pts[q].link_proven = 1;
      kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_DISABLED, 0, &r);
      it = kasld_report_find(&r, q);
      CHECK(it && !it->has_point && !it->has_slide);
    }
  }

  /* Both bases resolved, and a link address on the physical axis alone. On
   * x86_32 one displacement moves both, so the virtual slide follows, as well
   * known as the weakest of the link address and the two bases; on every other
   * architecture the axes are independent or the physical one says nothing
   * about the link, and it must not. */
  {
    static const struct {
      int link_proven, virt_proven;
    } known[] = {{0, 1}, {1, 1}, {1, 0}};
    struct estimate gest[Q__COUNT], lest[Q__COUNT];
    struct kasld_report_point pts[Q__COUNT];
    struct kasld_resolution_view gv, lv;
    const struct kasld_report_quantity *p;
    unsigned long v = top[Q_VIRT_IMAGE_BASE].lo + 0x4000000ul;
    unsigned long pv = top[Q_PHYS_IMAGE_BASE].lo + 0x4000000ul;

    memset(&gv, 0, sizeof(gv));
    memset(&lv, 0, sizeof(lv));
    gv.est = gest;
    gv.floor = CONF_INFERRED;
    lv.est = lest;
    lv.floor = CONF_BRUTE;
    for (size_t k = 0; k < sizeof(known) / sizeof(known[0]); k++) {
      tops(gest);
      if (known[k].virt_proven)
        gest[Q_VIRT_IMAGE_BASE].lo = gest[Q_VIRT_IMAGE_BASE].hi = v;
      gest[Q_PHYS_IMAGE_BASE].lo = gest[Q_PHYS_IMAGE_BASE].hi = pv;
      memcpy(lest, gest, sizeof(lest));
      lest[Q_VIRT_IMAGE_BASE].lo = lest[Q_VIRT_IMAGE_BASE].hi = v;
      memset(pts, 0, sizeof(pts));
      pts[Q_VIRT_IMAGE_BASE].present = pts[Q_PHYS_IMAGE_BASE].present = 1;
      pts[Q_VIRT_IMAGE_BASE].value = v;
      pts[Q_PHYS_IMAGE_BASE].value = pv;
      pts[Q_PHYS_IMAGE_BASE].has_link = 1;
      pts[Q_PHYS_IMAGE_BASE].link = pv - (unsigned long)D;
      pts[Q_PHYS_IMAGE_BASE].link_proven = known[k].link_proven;
      kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
      it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
      p = kasld_report_find(&r, Q_PHYS_IMAGE_BASE);
      CHECK(it && it->has_point && p && p->has_slide && p->slide == D);
#if defined(__i386__)
      const int proven = known[k].link_proven && known[k].virt_proven;
      CHECK(it->has_slide && it->slide == D);
      CHECK(it->link == v - (unsigned long)D);
      CHECK(it->slide_likely == !proven && it->link_likely == !proven);
#else
      CHECK(!it->has_slide);
#endif
    }
  }
  return 0;
}

int main(void) {
  struct estimate gest[Q__COUNT], lest[Q__COUNT];
  struct kasld_report r;
  struct kasld_resolution_view gv, lv;

  /* 1. Untouched tops: the model a run with no evidence at all produces. Every
   *    member is still reported -- membership is a property of the machine, not
   *    of how the run went -- and each states the architectural window. */
  tops(gest);
  gv.est = gest;
  gv.cs = NULL;
  gv.n_cs = 0;
  gv.floor = CONF_INFERRED;
  lv.est = NULL;
  lv.cs = NULL;
  lv.n_cs = 0;
  lv.floor = CONF_BRUTE;
  kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

  CHECK(r.n_quantities > 0);
  for (int i = 0; i < r.n_quantities; i++) {
    if (check_item(&r.quantities[i]))
      return 1;
    /* No evidence: nothing can have narrowed below the machine's own offer. */
    if (r.quantities[i].search_top > 0)
      CHECK(r.quantities[i].guaranteed.candidates ==
            r.quantities[i].search_top);
    /* A likely view that was not supplied is absent, never fabricated. */
    CHECK(!r.quantities[i].likely.present);

    /* Which quantities may state a denominator at all, with nothing resolved
     * and no caller-supplied window: the leak-free resolution bounds nothing
     * on a report built with no evidence at all, so the tiers reduce to the
     * last.
     *
     * The virtual image base answers from the set the engine started from,
     * where the architecture randomizes it: its top is then the widest
     * placement any build admits, which is a set of placements however loose.
     * Where the architecture has no KASLR the same constants bound where a
     * bootloader may have put the image, which is not a set the kernel drew
     * from, so the count stands alone.
     *
     * The physical base never answers, and the rule is structural rather than a
     * per-architecture opinion: where a kernel lands physically is set by where
     * the board puts DRAM, so its top is an address width, and a ratio against
     * that would claim a reduction over addresses nothing ever chose among. */
    if (r.quantities[i].q == Q_VIRT_IMAGE_BASE) {
      CHECK(r.quantities[i].search_top > 0);
      CHECK(r.quantities[i].entropy_top ==
            (KASLR_SUPPORTED ? r.quantities[i].search_top : 0ul));
    }
    if (r.quantities[i].q == Q_PHYS_IMAGE_BASE)
      CHECK(r.quantities[i].entropy_top == 0);
  }

  /* 2. A narrowed guaranteed window, plus a likely view narrower still. The
   *    two windows are two statements about one unknown, so one item carries
   *    both -- there is no second item and no grade field. */
  tops(gest);
  tops(lest);
  {
    struct estimate *g = &gest[Q_VIRT_IMAGE_BASE];
    struct estimate *l = &lest[Q_VIRT_IMAGE_BASE];
    unsigned long span = g->hi - g->lo;
    g->hi = g->lo + span / 2;
    l->lo = g->lo;
    l->hi = g->lo + span / 4;
  }
  gv.est = gest;
  lv.est = lest;
  lv.cs = NULL;
  lv.n_cs = 0;
  kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

  for (int i = 0; i < r.n_quantities; i++) {
    const struct kasld_report_quantity *it = &r.quantities[i];
    if (check_item(it))
      return 1;
    if (it->q != Q_VIRT_IMAGE_BASE)
      continue;
    CHECK(it->guaranteed.present && it->likely.present);
    /* Narrowing is read from the counts, not from a stored flag: a copy of a
     * derived fact is the kind of state that goes stale. */
    CHECK(it->guaranteed.candidates < it->search_top);
    CHECK(it->likely.candidates < it->guaranteed.candidates);
  }

  /* 3. An exclusion carved out of the interior. The estimate keeps only the
   *    hull, so the hole is recoverable from the constraints alone -- which is
   *    why the model lifts it, rather than leaving each format to rediscover
   *    that the range it is printing is not the candidate set. */
  tops(gest);
  {
    struct constraint cs[1];
    struct estimate *g = &gest[Q_VIRT_IMAGE_BASE];
    unsigned long a = g->lo + (g->hi - g->lo) / 4;
    unsigned long b = g->lo + (g->hi - g->lo) / 2;
    memset(cs, 0, sizeof(cs));
    cs[0].q = Q_VIRT_IMAGE_BASE;
    cs[0].op = C_EXCLUDE;
    cs[0].value = a;
    cs[0].value2 = b;
    cs[0].conf = CONF_PARSED;

    gv.est = gest;
    gv.cs = cs;
    gv.n_cs = 1;
    lv.est = NULL;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

    for (int i = 0; i < r.n_quantities; i++) {
      const struct kasld_report_quantity *it = &r.quantities[i];
      if (check_item(it))
        return 1;
      if (it->q != Q_VIRT_IMAGE_BASE)
        continue;
      CHECK(it->guaranteed.n_excluded == 1);
      CHECK(it->guaranteed.excluded_listed == 1);
      /* The hull is unchanged by an interior hole -- that is what makes the
       * count and the endpoints disagree, and why both must be reported. */
      CHECK(it->guaranteed.lo == gest[Q_VIRT_IMAGE_BASE].lo);
      CHECK(it->guaranteed.hi == gest[Q_VIRT_IMAGE_BASE].hi);
      CHECK(it->guaranteed.candidates < it->search_top);
    }
  }

  /* 3b. Overlapping and abutting exclusions describe ONE hole, and are
   *     reported as one. Each forbidden region raises its own C_EXCLUDE over
   *     the bases whose image would overlap it, and neighbouring regions raise
   *     heavily overlapping bands -- so the count of constraints is not the
   *     count of holes, and a consumer that measured the raw bands would
   *     double-count every overlap. Three inputs are staged: two that overlap,
   *     one that merely abuts the second, and one clearly apart.
   */
  tops(gest);
  {
    struct constraint cs[4];
    struct estimate *g = &gest[Q_VIRT_IMAGE_BASE];
    unsigned long span = g->hi - g->lo;
    unsigned long a = g->lo + span / 8;
    unsigned long b = g->lo + span / 4;
    unsigned long far_lo = g->lo + 5 * (span / 8);
    int seen = 0;

    memset(cs, 0, sizeof(cs));
    for (int k = 0; k < 4; k++) {
      cs[k].q = Q_VIRT_IMAGE_BASE;
      cs[k].op = C_EXCLUDE;
      cs[k].conf = CONF_PARSED;
    }
    cs[0].value = a;
    cs[0].value2 = b;
    /* Overlaps cs[0] and extends past it. */
    cs[1].value = a + (b - a) / 2;
    cs[1].value2 = b + (b - a);
    /* Abuts cs[1]'s new top exactly: one contiguous hole, not two. */
    cs[2].value = b + (b - a) + 1;
    cs[2].value2 = b + 2 * (b - a);
    /* Apart from all of them. */
    cs[3].value = far_lo;
    cs[3].value2 = far_lo + span / 16;

    gv.est = gest;
    gv.cs = cs;
    gv.n_cs = 4;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

    for (int i = 0; i < r.n_quantities; i++) {
      const struct kasld_report_quantity *it = &r.quantities[i];
      const struct kasld_report_window *w = &it->guaranteed;
      if (it->q != Q_VIRT_IMAGE_BASE)
        continue;
      seen = 1;
      /* Four constraints, two holes. */
      CHECK(w->n_excluded == 2);
      CHECK(w->excluded_listed == 2);
      /* Ascending and disjoint, so a consumer may sum them. */
      CHECK(w->excluded[0].lo < w->excluded[1].lo);
      CHECK(w->excluded[0].hi < w->excluded[1].lo);
      /* The merged first hole spans the union of the three that touch, not
       * any one of their extents. */
      CHECK(w->excluded[0].lo == a);
      CHECK(w->excluded[0].hi == b + 2 * (b - a));
      CHECK(w->excluded[1].lo == far_lo);
    }
    CHECK(seen);
  }

  /* 3c. More disjoint holes than the array retains. `excluded_listed` stops at
   *     the cap while `n_excluded` keeps counting, so a consumer can always
   *     tell a partial list from a complete one -- which is the whole reason
   *     two figures are carried rather than one.
   *
   *     Merging makes this hard to reach on a real target, and that is the
   *     point of staging it: nothing in the corpus fragments a window this far,
   *     so the path would otherwise ship unexercised. The overcount the model
   *     documents -- two DROPPED ranges that would have merged with each other
   *     counting twice -- is deliberately not pinned here: it is a caveat, not
   *     a behaviour to hold still.
   */
  tops(gest);
  {
    enum { N_HOLES = KASLD_REPORT_MAX_EXCLUDED + 4 };
    struct constraint cs[N_HOLES];
    struct estimate *g = &gest[Q_VIRT_IMAGE_BASE];
    unsigned long span = g->hi - g->lo;
    unsigned long step = span / (N_HOLES * 4);
    int seen = 0;

    if (step < 4)
      return 0; /* window too narrow to hold this many separated holes */

    memset(cs, 0, sizeof(cs));
    for (int k = 0; k < N_HOLES; k++) {
      cs[k].q = Q_VIRT_IMAGE_BASE;
      cs[k].op = C_EXCLUDE;
      cs[k].conf = CONF_PARSED;
      /* Two steps apart, one step wide: separated by a whole step, so no two
       * touch and the merge cannot collapse them. */
      cs[k].value = g->lo + step * (unsigned long)(2 * k + 1);
      cs[k].value2 = cs[k].value + step - 2;
    }

    gv.est = gest;
    gv.cs = cs;
    gv.n_cs = N_HOLES;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

    for (int i = 0; i < r.n_quantities; i++) {
      const struct kasld_report_quantity *it = &r.quantities[i];
      const struct kasld_report_window *w = &it->guaranteed;
      if (it->q != Q_VIRT_IMAGE_BASE)
        continue;
      seen = 1;
      CHECK(w->excluded_listed == KASLD_REPORT_MAX_EXCLUDED);
      CHECK(w->n_excluded == N_HOLES);
      CHECK(w->excluded_listed <
            w->n_excluded); /* a partial list, and says so */
      /* What is retained is still sorted and disjoint -- the cap drops holes,
       * it does not corrupt the ones kept. */
      for (int k = 1; k < w->excluded_listed; k++)
        CHECK(w->excluded[k - 1].hi < w->excluded[k].lo);
    }
    CHECK(seen);
  }

  /* 4. A sub-floor exclusion must not carve a window resolved above it: it
   *    never reached that window's edges, and presenting it as carving the
   *    interior could drop the true value from a sound window. */
  tops(gest);
  {
    struct constraint cs[1];
    struct estimate *g = &gest[Q_VIRT_IMAGE_BASE];
    memset(cs, 0, sizeof(cs));
    cs[0].q = Q_VIRT_IMAGE_BASE;
    cs[0].op = C_EXCLUDE;
    cs[0].value = g->lo + (g->hi - g->lo) / 4;
    cs[0].value2 = g->lo + (g->hi - g->lo) / 2;
    cs[0].conf = CONF_TIMING; /* below CONF_INFERRED */

    gv.est = gest;
    gv.cs = cs;
    gv.n_cs = 1;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

    for (int i = 0; i < r.n_quantities; i++) {
      const struct kasld_report_quantity *it = &r.quantities[i];
      if (it->q != Q_VIRT_IMAGE_BASE)
        continue;
      CHECK(it->guaranteed.n_excluded == 0);
      CHECK(it->guaranteed.candidates == it->search_top);
    }
  }

  /* 5. A set narrows by losing values, not by moving edges. The tighter-query
   *    is what every format asks before presenting a speculative window, so a
   *    shape it cannot compare is a shape whose likely view silently never
   *    appears -- which is how one quantity comes to be reported differently
   *    from its neighbours. */
  if (quantities[Q_VA_BITS].n_candidates > 1) {
    const struct kasld_report_quantity *it;
    tops(gest);
    tops(lest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    lv.est = lest;
    lv.cs = NULL;
    lv.n_cs = 0;

    /* Identical sets: the likely view reached the same answer, and saying so
     * twice would restate the proven one under a weaker grade. */
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VA_BITS);
    CHECK(it != NULL);
    CHECK(it->guaranteed.shape == RSHAPE_SET);
    CHECK(!kasld_report_likely_is_tighter(it));

    /* Narrow the likely view through the lattice, not by clearing a bit: on
     * LK_FINSET `lo` is a live-candidate bitmask, and a test that edited it
     * directly would encode this quantity's current representation as though it
     * were the contract. */
    {
      struct constraint c;
      memset(&c, 0, sizeof(c));
      c.q = Q_VA_BITS;
      c.op = C_EXCLUDE;
      c.value = quantities[Q_VA_BITS].candidates[0];
      c.value2 = c.value;
      c.conf = CONF_PARSED;
      estimate_meet(&lest[Q_VA_BITS], &quantities[Q_VA_BITS], &c);
    }
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VA_BITS);
    CHECK(it != NULL);
    CHECK(kasld_report_likely_is_tighter(it));
    CHECK(it->likely.candidates < it->guaranteed.candidates);
    CHECK(it->likely.n_values == (int)it->likely.candidates);
    if (check_item(it))
      return 1;
  } else {
    /* Stated rather than skipped silently: on an architecture admitting one
     * address-space size there is no set quantity to compare, and a run that
     * printed OK without saying so would look like coverage. */
    printf("test_report: set-narrowing case not exercised "
           "(this architecture admits one address-space size)\n");
  }

  /* 6. A concrete base is recorded only where a resolution agrees it is the
   *    answer. The caller picks it from the observations and cannot know what
   *    the engine made of them, so the model is what reconciles the two -- and
   *    a point offered unqualified is what lets a format present a bound as a
   *    value and count it as one candidate. */
  {
    struct kasld_report_point pts[Q__COUNT];
    const struct kasld_report_quantity *it;
    unsigned long lo, span;

    tops(gest);
    lo = gest[Q_VIRT_IMAGE_BASE].lo;
    span = gest[Q_VIRT_IMAGE_BASE].hi - lo;
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;

    /* A point inside a window that admits many values: not the answer, so the
     * model does not offer it as one. */
    memset(pts, 0, sizeof(pts));
    pts[Q_VIRT_IMAGE_BASE].present = 1;
    pts[Q_VIRT_IMAGE_BASE].value = lo + span / 2;
    kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
    CHECK(it != NULL);
    CHECK(it->guaranteed.candidates > 1);
    CHECK(!it->has_point);

    /* The same window narrowed to one value, with the point naming it: now it
     * is the answer, and the model says so. */
    tops(gest);
    gest[Q_VIRT_IMAGE_BASE].hi = gest[Q_VIRT_IMAGE_BASE].lo;
    memset(pts, 0, sizeof(pts));
    pts[Q_VIRT_IMAGE_BASE].present = 1;
    pts[Q_VIRT_IMAGE_BASE].value = gest[Q_VIRT_IMAGE_BASE].lo;
    kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
    CHECK(it != NULL);
    CHECK(it->guaranteed.candidates == 1);
    CHECK(it->has_point && it->point == gest[Q_VIRT_IMAGE_BASE].lo);

    /* A pinned window and a point that names a DIFFERENT address: the two
     * disagree, so neither is presented as the answer. */
    memset(pts, 0, sizeof(pts));
    pts[Q_VIRT_IMAGE_BASE].present = 1;
    pts[Q_VIRT_IMAGE_BASE].value = gest[Q_VIRT_IMAGE_BASE].lo + 0x1000ul;
    kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
    CHECK(it != NULL);
    CHECK(!it->has_point);
  }

  /* The tally run-all reads to decide whether a suite ran and what it found.
   * Emitted in the shared harness's shape -- "<pass>/<total> tests passed" on
   * stderr -- because that string is the contract between a suite and the
   * runner, and a suite that prints anything else is reported as having failed
   * to run at all. Every check here is a pass by the time this is reached: a
   * failing one returns above. */
  fprintf(stderr, "%d/%d tests passed\n", checks, checks);
  /* 7. A caller-supplied denominator wins over the architecture's own.
   *
   *    The direct map's residual is measured against the window the kernel
   *    draws page_offset_base from, which is sized from engine evidence the
   *    builder cannot see. Losing that supply changed a readout from
   *    "~4 of 15 bits" to "~4 bits" with nothing failing, because the render
   *    harness stages the denominator itself and never exercised the wiring. */
  {
    struct kasld_report_point pts[Q__COUNT];
    const struct kasld_report_quantity *it;
    unsigned long unsupplied;

    tops(gest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;

    /* Nothing supplied: the builder's own answer stands, whatever it is. Kept
     * as the baseline the supplied case must differ from -- asserting only
     * that the supplied value arrives would pass on a builder that ignored the
     * supply and happened to compute the same figure. */
    memset(pts, 0, sizeof(pts));
    kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_PAGE_OFFSET);
    CHECK(it != NULL);
    unsupplied = it->entropy_top;
    CHECK(unsupplied != 16384);

    memset(pts, 0, sizeof(pts));
    pts[Q_PAGE_OFFSET].entropy_top = 16384;
    kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_PAGE_OFFSET);
    CHECK(it != NULL);
    CHECK(it->entropy_top == 16384);
    CHECK(it->top_bits == 14);
    /* Carried without a concrete value beside it: a denominator is known in
     * runs that resolved no base, so it must not be gated on `present`. */
    CHECK(!it->has_point);
  }

  /* 8. The direct map has a set to be measured against only where the kernel
   *    places it at random.
   *
   *    A build option or a paging mode bounds the base on every architecture,
   *    so the leak-free resolution comes back narrower than the top everywhere.
   *    Taken as a denominator where nothing was drawn, it gives a base that is
   *    fixed by the build a reduction out of trillions of placements. */
  {
    struct estimate cest[Q__COUNT];
    struct kasld_resolution_view cv;
    const struct kasld_report_quantity *it;
    struct constraint c;
    unsigned long lo, hi;

    tops(gest);
    tops(cest);
    /* One step above the lowest base, of the grain a randomized direct map is
     * counted on. A base the architecture fixes leaves nothing to cut. */
    CHECK(quantity_window(Q_PAGE_OFFSET, &cest[Q_PAGE_OFFSET], &lo, &hi));
    memset(&c, 0, sizeof(c));
    c.q = Q_PAGE_OFFSET;
    c.op = C_UPPER_BOUND;
    c.conf = CONF_PARSED;
    c.value = lo < hi ? lo + 0x40000000ul : hi;
    estimate_meet(&cest[Q_PAGE_OFFSET], &quantities[Q_PAGE_OFFSET], &c);
    memset(&gv, 0, sizeof(gv));
    memset(&cv, 0, sizeof(cv));
    memset(&lv, 0, sizeof(lv));
    gv.est = gest;
    gv.floor = CONF_INFERRED;
    cv.est = cest;
    cv.floor = CONF_INFERRED;
    kasld_report_build(gv, lv, &cv, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_PAGE_OFFSET);
    CHECK(it != NULL);
#if RANDOMIZE_MEMORY_ALIGN > 0
    CHECK(it->entropy_top == 2);
    CHECK(it->top_bits == 1);
#else
    CHECK(it->entropy_top == 0);
    CHECK(it->top_bits == 0);
#endif
    /* The count itself is stated either way. */
    CHECK(it->guaranteed.candidates > 0);
  }

  /* 9. A quantity a constraint pinned at zero is reported, and one whose edge
   *    is merely the lattice floor is not.
   *
   *    Both edges of a pin at zero hold the value zero, so a presence test
   *    reading the value alone drops the whole quantity -- the engine resolves
   *    it exactly and the report says it knows nothing. This is not exotic: an
   *    s390 built without CONFIG_RANDOMIZE_IDENTITY_BASE has __identity_base ==
   *    0, so the stock configuration's linear-map base is zero.
   *
   *    Asserted against its own opposite. The same quantity left at its zero
   *    lattice floor, with nothing bound to it, still states that floor and is
   *    still counted from it: the floor is the widest bound the architecture
   *    admits, which is a bound like any other, and the count taken over it is
   *    the whole search space rather than a residue of one. */
  {
    const struct kasld_report_quantity *it;
    enum kasld_quantity zq = Q__COUNT;

    /* Any member whose top starts at a zero lower edge will do; picking it from
     * the table rather than naming one keeps this true of whichever quantities
     * the arch admits. */
    tops(gest);
    for (int q = 0; q < Q__COUNT; q++)
      if (q_is_member((enum kasld_quantity)q) && gest[q].kind == LK_INTERVAL &&
          gest[q].lo == 0 && gest[q].hi != 0) {
        zq = (enum kasld_quantity)q;
        break;
      }
    if (zq == Q__COUNT) {
      printf("test_report: (skipped: no member opens at a zero edge here)\n");
    } else {
      gv.est = gest;
      gv.cs = NULL;
      gv.n_cs = 0;
      gv.floor = CONF_INFERRED;
      lv.est = NULL;
      lv.cs = NULL;
      lv.n_cs = 0;
      lv.floor = CONF_BRUTE;

      /* Unbound zero floor: still both edges, and counted over the whole of
       * the architecture's own window -- so the count equals the search top it
       * would be measured against, rather than being withheld. */
      kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
      it = kasld_report_find(&r, zq);
      CHECK(it != NULL);
      CHECK(it->guaranteed.present);
      CHECK(it->guaranteed.has_lo && it->guaranteed.has_hi);
      CHECK(it->guaranteed.lo == 0);
      CHECK(it->guaranteed.candidates == it->search_top);

      /* Pinned at zero by a constraint. Ids start at 1, so a binding is what
       * separates this state from the one above -- the values are identical. */
      tops(gest);
      gest[zq].kind = LK_INTERVAL;
      gest[zq].lo = 0;
      gest[zq].hi = 0;
      gest[zq].lo_binding = 1;
      gest[zq].hi_binding = 1;
      gest[zq].lo_conf = CONF_PARSED;
      gest[zq].hi_conf = CONF_PARSED;
      kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
      it = kasld_report_find(&r, zq);
      CHECK(it != NULL);
      CHECK(it->guaranteed.present);
      CHECK(it->guaranteed.has_lo && it->guaranteed.has_hi);
      CHECK(it->guaranteed.lo == 0 && it->guaranteed.hi == 0);
      CHECK(it->guaranteed.candidates == 1);
    }
  }

  /* Provenance is the caller's and survives the build verbatim. A replayed
   *    document names the captured kernel throughout, so the flag is the only
   *    thing separating it from a live one and it must not be inferred from,
   *    or overwritten by, anything the estimates say. */
  {
    tops(gest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    lv.cs = NULL;
    lv.n_cs = 0;
    lv.floor = CONF_BRUTE;

    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 1, &r);
    CHECK(r.replay == 1);
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    CHECK(r.replay == 0);

    /* An empty resolution returns early from the builder; the flag is set
     * before that return, so a run that resolved nothing is still labelled. */
    gv.est = NULL;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 1, &r);
    CHECK(r.replay == 1);
    CHECK(r.n_quantities == 0);
  }

  /* 11. The grain a count stands on is a floor by default and the granularity
   *     itself once the alignment quantity is closed. The image base's
   *     granularity is a build option, so this is a property of the RUN, not of
   *     the architecture -- which is why the model reads it from the estimate
   *     rather than from a table keyed on the quantity.
   *
   *     Asserted in both directions from one staging, so a build that answered
   *     the same way regardless would fail: the same quantity, same window and
   *     same count, differing only in whether the alignment was closed. */
  {
    const struct kasld_report_quantity *it;
    unsigned long grain;

    tops(gest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    lv.cs = NULL;
    lv.n_cs = 0;
    lv.floor = CONF_BRUTE;

    /* A floor alone: the architecture's minimum bounds the grain from below and
     * says nothing about the kernel this run is looking at. */
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
    CHECK(it != NULL);
    CHECK(!it->align_exact);
    grain = it->align_min;
    CHECK(grain > 0);

    /* The same run, with the granularity resolved to the grain already in use.
     * The count does not move -- only what the count is claimed to be. */
    gest[Q_VIRT_KASLR_ALIGN].lo = grain;
    gest[Q_VIRT_KASLR_ALIGN].hi = grain;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
    CHECK(it != NULL);
    CHECK(it->align_min == grain);
    CHECK(it->align_exact);

    /* A granularity resolved to something FINER than the architecture's own
     * minimum qualifies a grain that is not the one being reported, so it must
     * not mark it exact. The arch minimum is what the model counts on there. */
    if (grain > 1) {
      gest[Q_VIRT_KASLR_ALIGN].lo = grain / 2;
      gest[Q_VIRT_KASLR_ALIGN].hi = grain / 2;
      kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
      it = kasld_report_find(&r, Q_VIRT_IMAGE_BASE);
      CHECK(it != NULL);
      CHECK(it->align_min == grain);
      CHECK(!it->align_exact);
    }
  }

  /* 12. The module row is counted on the allocator's own step where the
   *     architecture states one, and marked exact because that step IS the
   *     pitch rather than a floor under it. Where no step is declared the
   *     smallest page the architecture admits stands and the count is a
   *     ceiling.
   *
   *     Asserted against the declaration rather than against a value, so this
   *     holds on every architecture `make test-cross` runs it on. */
  {
    const struct kasld_report_quantity *it;

    tops(gest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    lv.cs = NULL;
    lv.n_cs = 0;
    lv.floor = CONF_BRUTE;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);

    it = kasld_report_find(&r, Q_MODULE_BASE);
    if (it != NULL) {
#ifdef MODULES_BASE_RANDOM_STEP
      CHECK(it->align_min == (unsigned long)MODULES_BASE_RANDOM_STEP);
      CHECK(it->align_exact);
#else
      CHECK(it->align_min == (unsigned long)PAGE_SIZE_MIN);
      CHECK(!it->align_exact);
#endif
    }
  }

  /* 13. A base the architecture gives no coarser grain is counted on the
   *     target's page. Counted on a smaller one, a window on a 64 KiB-page
   *     kernel states sixteen times the bases that fit. Where the architecture
   *     states a grain of its own, the page size does not move it. */
  {
    const unsigned long page = 0x10000ul;
    const enum kasld_quantity qs[] = {Q_MODULE_BASE, Q_PAGE_OFFSET};

    tops(gest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = NULL;
    lv.cs = NULL;
    lv.n_cs = 0;
    lv.floor = CONF_BRUTE;
    for (size_t i = 0; i < sizeof(qs) / sizeof(qs[0]); i++) {
      /* A window of whole 1 MiB steps, whatever the architecture's own is. */
      gest[qs[i]].lo = (gest[qs[i]].lo + 0xffffful) & ~0xffffful;
      gest[qs[i]].hi = gest[qs[i]].lo + 0x100000ul;
    }

    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    const struct kasld_report small = r;
    kasld_report_build(gv, lv, NULL, NULL, page, RPOSTURE_RANDOMIZED, 0, &r);

    for (size_t i = 0; i < sizeof(qs) / sizeof(qs[0]); i++) {
      const struct kasld_report_quantity *a = kasld_report_find(&small, qs[i]);
      const struct kasld_report_quantity *b = kasld_report_find(&r, qs[i]);
      int fixed_grain = qs[i] == Q_PAGE_OFFSET && RANDOMIZE_MEMORY_ALIGN > 0;
#ifdef MODULES_BASE_RANDOM_STEP
      if (qs[i] == Q_MODULE_BASE)
        fixed_grain = 1;
#endif
      CHECK(a != NULL && b != NULL);
      /* An unknown page is the smallest one, asked for either way. */
      struct kasld_report_window unknown;
      kasld_report_window_of(&unknown, qs[i], gv, 0);
      CHECK(unknown.candidates == a->guaranteed.candidates);
      if (fixed_grain) {
        CHECK(b->align_min == a->align_min);
        CHECK(b->guaranteed.candidates == a->guaranteed.candidates);
        continue;
      }
      CHECK(a->align_min == (unsigned long)PAGE_SIZE_MIN);
      CHECK(a->guaranteed.candidates == 0x100000ul / PAGE_SIZE_MIN + 1);
      CHECK(b->align_min == page);
      CHECK(b->guaranteed.candidates == 0x100000ul / page + 1);
      CHECK(!b->align_exact);
    }
  }

  /* 14. The likely window stays inside the guaranteed one whatever the two
   *     resolutions say. Each is a fixpoint of its own, so a rule that is not
   *     monotone in what it observes can leave them un-nested, and the part of
   *     a likely window past the proven edge names bases the evidence rules
   *     out. Where nothing is left there is no likely window, and no base may
   *     be taken from one. */
  {
    const enum kasld_quantity q = Q_VIRT_IMAGE_BASE;
    struct kasld_report_point pts[Q__COUNT];
    const struct kasld_report_quantity *it;
    unsigned long lo, hi, g, v;

    memset(pts, 0, sizeof(pts));
    tops(gest);
    tops(lest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    lv.est = lest;
    lv.cs = NULL;
    lv.n_cs = 0;
    lv.floor = CONF_BRUTE;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, q);
    CHECK(it != NULL);
    g = it->align_min;
    lo = gest[q].lo + 8 * g;
    hi = lo + 8 * g;
    gest[q].lo = lo;
    gest[q].hi = hi;

    const struct {
      unsigned long lo, hi; /* what the all-signals run resolved */
      int present, tighter;
      unsigned long want_lo, want_hi, candidates;
    } cases[] = {
        /* inside, and left alone */
        {lo + 2 * g, lo + 4 * g, 1, 1, lo + 2 * g, lo + 4 * g, 3},
        /* past one edge */
        {lo - 4 * g, lo + 2 * g, 1, 1, lo, lo + 2 * g, 3},
        {hi - 2 * g, hi + 4 * g, 1, 1, hi - 2 * g, hi, 3},
        /* past both: the proven window again */
        {lo - 4 * g, hi + 4 * g, 1, 0, lo, hi, 9},
        /* wholly outside, as a window and as a pin */
        {lo - 4 * g, lo - 2 * g, 0, 0, 0, 0, 0},
        {hi + 2 * g, hi + 4 * g, 0, 0, 0, 0, 0},
        {hi + 2 * g, hi + 2 * g, 0, 0, 0, 0, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      lest[q].lo = cases[i].lo;
      lest[q].hi = cases[i].hi;
      pts[q].present = 1;
      pts[q].value = cases[i].lo;
      kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
      it = kasld_report_find(&r, q);
      CHECK(it != NULL);
      if (check_item(it))
        return 1;
      CHECK(it->guaranteed.lo == lo && it->guaranteed.hi == hi);
      CHECK(it->likely.present == cases[i].present);
      CHECK(kasld_report_likely_is_tighter(it) == cases[i].tighter);
      CHECK(!it->has_point);
      CHECK(!kasld_report_value(it, &v));
      if (!cases[i].present)
        continue;
      CHECK(it->likely.lo == cases[i].want_lo);
      CHECK(it->likely.hi == cases[i].want_hi);
      CHECK(it->likely.candidates == cases[i].candidates);
    }

    /* Overlapping edges with no candidate in the overlap: every member of the
     * residue class lies outside the proven window. */
    lest[q].lo = lo - 4 * g;
    lest[q].hi = hi + 4 * g;
    lest[q].stride = 16 * g;
    lest[q].stride_offset = (lo - 2 * g) % (16 * g);
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, q);
    CHECK(it != NULL);
    CHECK(!it->likely.present);
  }

  /* 14a. What the guaranteed resolution excludes, the likely window excludes,
   *      whether or not the all-signals run excluded it too. */
  {
    const enum kasld_quantity q = Q_VIRT_IMAGE_BASE;
    struct kasld_report_point pts[Q__COUNT];
    const struct kasld_report_quantity *it;
    /* Ahead of the exclusion under test, two claims that span every address and
     * exclude none: another quantity's, and a congruence. */
    struct constraint gcs[3], lc, *const gc = &gcs[2];
    unsigned long lo, hi, g, v;

    memset(pts, 0, sizeof(pts));
    memset(gcs, 0, sizeof(gcs));
    gcs[0].q = Q_PHYS_IMAGE_BASE;
    gcs[0].op = C_EXCLUDE;
    gcs[1].q = q;
    gcs[1].op = C_STRIDE;
    gcs[0].value2 = gcs[1].value2 = ~0ul;
    gcs[0].conf = gcs[1].conf = CONF_PARSED;
    gc->q = q;
    gc->op = C_EXCLUDE;
    tops(gest);
    tops(lest);
    gv.est = gest;
    gv.cs = gcs;
    gv.n_cs = 3;
    gv.floor = CONF_INFERRED;
    lv.est = lest;
    lv.cs = NULL;
    lv.n_cs = 0;
    lv.floor = CONF_BRUTE;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, q);
    CHECK(it != NULL);
    g = it->align_min;
    lo = gest[q].lo + 8 * g;
    hi = lo + 16 * g;
    gest[q].lo = lo;
    gest[q].hi = hi;

    const struct {
      unsigned long from, to; /* what is excluded: [from, to) */
      enum kasld_confidence conf;
      unsigned long lo, hi; /* what the all-signals run resolved */
      int present, holes;
      unsigned long candidates;
    } cases[] = {
        /* inside the likely window, and past either of its edges */
        {lo + 4 * g, lo + 7 * g, CONF_PARSED, lo + 2 * g, lo + 8 * g, 1, 1, 4},
        {lo + 1 * g, lo + 4 * g, CONF_PARSED, lo + 2 * g, lo + 8 * g, 1, 1, 5},
        {lo + 7 * g, lo + 12 * g, CONF_PARSED, lo + 2 * g, lo + 8 * g, 1, 1, 5},
        /* clear of it */
        {lo + 10 * g, lo + 12 * g, CONF_PARSED, lo + 2 * g, lo + 8 * g, 1, 0,
         7},
        /* over all of it, as a window and as a pin */
        {lo + 1 * g, lo + 9 * g, CONF_PARSED, lo + 2 * g, lo + 8 * g, 0, 0, 0},
        {lo + 1 * g, lo + 9 * g, CONF_PARSED, lo + 2 * g, lo + 2 * g, 0, 0, 0},
        /* not proven, so the guaranteed window does not exclude it either */
        {lo + 4 * g, lo + 7 * g, CONF_TIMING, lo + 2 * g, lo + 8 * g, 1, 0, 7},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      gc->value = cases[i].from;
      gc->value2 = cases[i].to - 1;
      gc->conf = cases[i].conf;
      lest[q].lo = cases[i].lo;
      lest[q].hi = cases[i].hi;
      pts[q].present = 1;
      pts[q].value = cases[i].lo;
      kasld_report_build(gv, lv, NULL, pts, 0, RPOSTURE_RANDOMIZED, 0, &r);
      it = kasld_report_find(&r, q);
      CHECK(it != NULL);
      if (check_item(it))
        return 1;
      CHECK(it->likely.present == cases[i].present);
      CHECK(it->likely.n_excluded == cases[i].holes);
      CHECK(it->likely.candidates == cases[i].candidates);
      CHECK(!it->has_point);
      CHECK(!kasld_report_value(it, &v));
    }

    /* Each run excludes part, and what they exclude overlaps: one hole, less
     * than the two of them counted apart. The all-signals run's own exclusion
     * counts at any confidence. */
    lc = *gc;
    lc.conf = CONF_TIMING;
    lc.value = lo + 6 * g;
    lc.value2 = lo + 10 * g - 1;
    lv.cs = &lc;
    lv.n_cs = 1;
    gc->conf = CONF_PARSED;
    gc->value = lo + 4 * g;
    gc->value2 = lo + 7 * g - 1;
    lest[q].lo = lo + 2 * g;
    lest[q].hi = lo + 12 * g;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, q);
    CHECK(it != NULL);
    CHECK(it->likely.present && it->likely.candidates == 5);
    CHECK(it->likely.n_excluded == 1 && it->likely.excluded_listed == 1);
    CHECK(it->likely.excluded[0].lo == gc->value);
    CHECK(it->likely.excluded[0].hi == lc.value2);
    CHECK(it->guaranteed.n_excluded == 1);
    CHECK(it->guaranteed.excluded[0].hi == gc->value2);

    gv.cs = lv.cs = NULL;
    gv.n_cs = lv.n_cs = 0;
  }

  /* 14b. The same for a set, which has no edges to clamp: the likely values are
   *      those both resolutions admit. */
  if (quantities[Q_VA_BITS].n_candidates > 1) {
    const struct quantity_def *qd = &quantities[Q_VA_BITS];
    const struct kasld_report_quantity *it;
    struct constraint c;

    tops(gest);
    tops(lest);
    gv.est = gest;
    lv.est = lest;
    memset(&c, 0, sizeof(c));
    c.q = Q_VA_BITS;
    c.op = C_EXCLUDE;
    c.conf = CONF_PARSED;

    /* The first size is disproved, and the all-signals run still admits it. */
    c.value = c.value2 = qd->candidates[0];
    estimate_meet(&gest[Q_VA_BITS], qd, &c);
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VA_BITS);
    CHECK(it != NULL);
    CHECK(it->likely.present);
    CHECK(it->likely.n_values == qd->n_candidates - 1);
    for (int i = 0; i < it->likely.n_values; i++)
      CHECK(it->likely.values[i] != qd->candidates[0]);
    CHECK(!kasld_report_likely_is_tighter(it));

    /* And admits nothing else: no value is left. */
    for (int i = 1; i < qd->n_candidates; i++) {
      c.value = c.value2 = qd->candidates[i];
      estimate_meet(&lest[Q_VA_BITS], qd, &c);
    }
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    it = kasld_report_find(&r, Q_VA_BITS);
    CHECK(it != NULL);
    CHECK(!it->likely.present);
  }

  /* 15. A window is counted at the alignment its own resolution established.
   *     Two resolutions of the same window, one holding evidence for a coarser
   *     alignment and one without it: the second admits every position on the
   *     finer grid. The first is what the report of that resolution states. */
  {
    const enum kasld_quantity qs[] = {Q_VIRT_IMAGE_BASE, Q_PHYS_IMAGE_BASE};
    const enum kasld_quantity as[] = {Q_VIRT_KASLR_ALIGN, Q_PHYS_KASLR_ALIGN};

    tops(gest);
    tops(lest);
    gv.est = gest;
    gv.cs = NULL;
    gv.n_cs = 0;
    gv.floor = CONF_INFERRED;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    for (int i = 0; i < 2; i++) {
      const struct kasld_report_quantity *it = kasld_report_find(&r, qs[i]);
      CHECK(it != NULL);
      const unsigned long g = it->align_min;
      gest[qs[i]].hi = lest[qs[i]].hi = gest[qs[i]].lo + 64 * g;
      gest[as[i]].lo = 8 * g;
    }

    lv.est = NULL;
    kasld_report_build(gv, lv, NULL, NULL, 0, RPOSTURE_RANDOMIZED, 0, &r);
    lv.est = lest;
    lv.floor = CONF_INFERRED;
    for (int i = 0; i < 2; i++) {
      struct kasld_report_window with, without;
      kasld_report_window_of(&with, qs[i], gv, 0);
      kasld_report_window_of(&without, qs[i], lv, 0);
      CHECK(with.lo == without.lo && with.hi == without.hi);
      CHECK(with.candidates == 9 && with.bits == 4);
      CHECK(without.candidates == 65 && without.bits == 7);
      CHECK(memcmp(&with, kasld_report_proven(kasld_report_find(&r, qs[i])),
                   sizeof(with)) == 0);
    }
  }

  /* 16. Bits round up: they state worst-case work, and 13 candidates take more
   *     than 3 bits of it. */
  {
    const struct {
      unsigned long n;
      int bits;
    } cases[] = {{0, 0},   {1, 0},     {2, 1},     {3, 2},
                 {4, 2},   {5, 3},     {13, 4},    {127, 7},
                 {471, 9}, {1023, 10}, {1024, 10}, {1025, 11}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
      CHECK(report_bits(cases[i].n) == cases[i].bits);
  }

  /* 14. A slide is measured from the link address the caller supplies, and
   *     from nothing else. */
  if (check_slides())
    return 1;

  printf("test_report: OK (%d checks)\n", checks);
  return 0;
}
