// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the report states from the resolutions. See
// include/kasld/report_resolution.h.
//
// Each figure here takes both halves of a run: a record alone is blind to the
// rulings made on it, and a resolution alone does not say which address was
// actually seen. Nothing here runs the engine.
// ---
// <bcoles@gmail.com>

#include "include/kasld/report_resolution.h"
#include "include/kasld/capture.h"
#include "include/kasld/engine_rules.h"
#include "include/kasld/estimate.h"
#include "include/kasld/evidence.h"
#include "include/kasld/randomize_memory.h"
#include "include/kasld/regions.h"
#include "include/kasld/report_components.h"
#include "include/kasld/section_query.h"
#include "include/kasld/sysroot.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Where modules may lie
 * -------------------------------------------------------------------------
 */

/* The band of addresses modules may occupy, given what the engine resolved.
 *
 * MODULES_START/END is the widest range over every in-scope kernel, which is
 * what an address is checked against while components run. Where modules follow
 * the image or PAGE_OFFSET, resolving that anchor moves the band with it, and
 * where kernels have used several ranges, a base that can only lie in one of
 * them picks it. Elsewhere, and wherever neither is resolved far enough to say,
 * the static band stands. */
struct kasld_module_band
kasld_module_band_of(const struct kasld_resolutions *res) {
  struct kasld_module_band band = {MODULES_START, MODULES_END};
  const struct estimate *est = res->guaranteed.est;
  (void)est; /* unread where the band is fixed */

#ifdef MODULES_PLACES
  /* A kernel uses one of several ranges, and its base says which once every
   * value left for it is in the same one. Until then the band spans them. */
  {
    unsigned long blo = 0, bhi = 0;
    struct kasld_module_band at_lo = band, at_hi = band;
    if (quantity_window(Q_MODULE_BASE, &est[Q_MODULE_BASE], &blo, &bhi) &&
        kasld_module_place(blo, &at_lo.lo, &at_lo.hi) &&
        kasld_module_place(bhi, &at_hi.lo, &at_hi.hi) && at_lo.lo == at_hi.lo)
      band = at_lo;
  }
#endif

#if MODULES_MAY_TRACK_TEXT
  const struct estimate *vt = &est[Q_VIRT_IMAGE_BASE];
  /* Modules region shifts with kernel text on this arch (riscv64, s390).
   * MODULES_START/END is the wide validation range — useful to bound
   * observations, but misleading as the rendered/JSON modules location once the
   * engine has narrowed the text base. Project the band onto the resolved text
   * window so the memory map shows it in its actual neighborhood.
   *
   * Where the arch answers MOD_ANCHOR_RUNTIME the band shifts with text only
   * under one of the arrangements it admits, so the projection is adopted only
   * once that arrangement is established — drawing modules below the image on
   * a kernel that puts them at the top of the address space would place the
   * rendered band terabytes from where it is.
   *
   * The text base may be anywhere in its window, so the band is the union of
   * where modules sit for each base the window still holds:
   *   - low edge: the lowest base less MODULES_END_TO_TEXT_OFFSET, the furthest
   *     a module lies below the image. module_base_from_text derives the
   *     module base's floor from the same bound.
   *   - high edge: the highest base. Where MODULES_BELOW_TEXT_START is set
   *     (s390) the band ends IMAGE_BASE_OFFSET lower.
   *
   * Taking both edges from one end of the window would exclude every module on
   * a kernel whose base is at the other end. Gated on the text window being a
   * range, or resolved above the default -- the static band stays when the
   * engine has not narrowed text. */
  int modules_track_text = 1;
#if MODULES_ANCHOR_IS_RUNTIME
  {
    unsigned long avt_lo = 0, avt_hi = 0;
    (void)quantity_window(Q_VIRT_IMAGE_BASE, &est[Q_VIRT_IMAGE_BASE], &avt_lo,
                          &avt_hi);
    modules_track_text = kasld_module_anchor_proven(res->ev, avt_lo, avt_hi) ==
                         S390_LAYOUT_UNCOUPLED;
  }
#endif
  if (modules_track_text &&
      (vt->hi > vt->lo ||
       vt->lo > (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG)) {
    unsigned long band_end = vt->hi;
#if MODULES_BELOW_TEXT_START
    if (band_end > (unsigned long)IMAGE_BASE_OFFSET)
      band_end -= (unsigned long)IMAGE_BASE_OFFSET;
#endif
    unsigned long band_start =
        vt->lo > (unsigned long)MODULES_END_TO_TEXT_OFFSET
            ? vt->lo - (unsigned long)MODULES_END_TO_TEXT_OFFSET
            : 0ul;
    /* A projection is only worth adopting when it lands somewhere. When the
     * text window still reaches the bottom of the arch's kernel VAS the
     * subtraction above saturates and no floor is proven. Reject any
     * projection that collapses (inverted, empty, or anchored at 0) and keep
     * the static band instead; per the output contract an absent narrowing
     * says nothing was proven, which is exactly the state here. Stated as a
     * general well-formedness test, not an arch case: the same saturation is
     * reachable on any arch whose text floor sits at the VAS floor. */
    if (band_start && band_end > band_start) {
      band.lo = band_start;
      band.hi = band_end;
    }
  }
#endif

#if MODULES_RELATIVE_TO_PAGE_OFFSET
  /* Re-derive the module band once the engine has something to say about
   * PAGE_OFFSET. The arch defines the band as a delta from PAGE_OFFSET, so the
   * compile-time MODULES_START/END describe where the modules sit under the
   * COMPILE-TIME split only. On arm32 a runtime VMSPLIT of 0x80000000 leaves
   * them 1 GiB high -- the map drew the module band inside what the same map
   * labelled user space -- and, because region_info validates module addresses
   * against this band, every genuine module leak from such a kernel is
   * rejected. The band must follow the resolved PAGE_OFFSET.
   *
   * Uncertainty is inherited, not discarded. The engine's PAGE_OFFSET estimate
   * is a window; the derived band is that window's image, so:
   *   - pinned  (lo == hi): the band collapses to the exact placement;
   *   - a proven floor/window that EXCLUDES the compile-time PAGE_OFFSET: the
   *     split provably moved but the engine has not said where, so the band is
   *     the union over the whole window -- wider, correspondingly less precise,
   *     and still guaranteed to contain the real band. Drawing the
   *     compile-time band here would state a location that was just disproved.
   *   - a window that still admits the compile-time PAGE_OFFSET: nothing has
   *     been proven and nothing contradicted, so the band is left alone.
   * The derived union is never narrower than the truth, so it cannot silently
   * reject a real module leak -- the failure mode the union contract guards. */
  {
    const struct estimate *po = &est[Q_PAGE_OFFSET];
    unsigned long po_lo = 0, po_hi = 0, po_pin = 0;
    int have = quantity_window(Q_PAGE_OFFSET, po, &po_lo, &po_hi);
    int pinned = quantity_pinned(Q_PAGE_OFFSET, po, &po_pin) && po_pin != 0;
    /* Ask the estimate whether the compile-time split is still admitted rather
     * than comparing it against the window edges: on a lattice that can hold
     * gaps, an edge comparison still calls an excluded interior value
     * possible, and this test is what decides whether the band may move off
     * that split at all. */
    int default_excluded =
        !quantity_admits(Q_PAGE_OFFSET, po, (unsigned long)PAGE_OFFSET);
    if (have && po_lo && (pinned || default_excluded)) {
      unsigned long lo = MODULES_START_FOR(po_lo);
      unsigned long hi = MODULES_END_FOR(po_hi);
      unsigned long base_lo = 0;
      /* Reject a wrapped floor; do NOT clamp it to KERNEL_VIRT_VAS_START. On
       * every arch that carves the module band out of vmalloc the band
       * legitimately sits BELOW PAGE_OFFSET, and on those KERNEL_VIRT_VAS_START
       * *is* PAGE_OFFSET -- clamping there would discard the whole band and
       * reject every genuine module leak, the exact failure the union contract
       * above exists to prevent. Same wrap test that
       * rules/module_base_bounds.c applies to these edges. */
      if (kasld_module_band_floor_sane(po_lo, lo) && hi > lo) {
        band.lo = lo;
        band.hi = hi;
        /* No module lies below the region's base, so a higher floor on the base
         * is one on the band too. */
        if (quantity_window(Q_MODULE_BASE, &est[Q_MODULE_BASE], &base_lo,
                            NULL) &&
            base_lo > lo && base_lo < hi)
          band.lo = base_lo;
      }
    }
  }
#endif
  return band;
}

/* -------------------------------------------------------------------------
 * The bases an observation located
 * -------------------------------------------------------------------------
 */

/* The record best matching (type, region) among those that lie where their
 * region can be, given the module band.
 *
 * Preference: no-name first (canonical region anchor), then any name — within
 * each tier the highest-confidence record wins, ties broken by earliest record
 * index. NULL when no match. Safe before and after the merge. */
static const struct result *
select_anchor(enum kasld_addr_type type, enum kasld_region region,
              const struct kasld_module_band *modules) {
  const struct result *best_no_name = NULL;
  int best_no_name_w = -1;
  const struct result *best_named = NULL;
  int best_named_w = -1;

  for (int i = 0; i < num_results; i++) {
    const struct result *r = &results[i];
    if (r->type != type || r->region != region)
      continue;
    if (!result_in_bounds(r, modules))
      continue;
    int w = (int)r->conf;
    if (r->name[0] == '\0') {
      if (w > best_no_name_w) {
        best_no_name = r;
        best_no_name_w = w;
      }
    } else {
      if (w > best_named_w) {
        best_named = r;
        best_named_w = w;
      }
    }
  }
  return best_no_name ? best_no_name : best_named;
}

/* The reported text base is the IMAGE BASE (_text). A KERNEL_IMAGE anchor is
 * the image base directly; a KERNEL_TEXT anchor is _stext, normalized down by
 * the head gap the arch declares in STEXT_OFFSET (a no-op where that is 0).
 * Writes it to *out; returns 0 when no kernel-image/text base anchor exists.
 */
static int anchor_image_base(enum kasld_addr_type type,
                             const struct kasld_module_band *modules,
                             unsigned long *out) {
  const struct result *r = select_anchor(type, REGION_KERNEL_IMAGE, modules);
  int is_stext = 0;
  if (!r) {
    r = select_anchor(type, REGION_KERNEL_TEXT, modules);
    is_stext = 1;
  }
  if (!r)
    return 0;
  *out = kasld_image_base_from(anchor_addr(r), is_stext);
  return 1;
}

/* _stext, where it was OBSERVED. Zero otherwise. select_anchor() does not serve
 * here: it prefers an unnamed record, so an unnamed interior sample would stand
 * in for the base.
 *
 * Only an observation can establish it. The obvious derivation -- the image
 * base plus the architecture's head gap -- is unsound on every architecture
 * that has a gap at all, because the arch headers declare the gap as a RANGE
 * and STEXT_OFFSET is merely its nominal value: arm32 0..2 MiB, arm64
 * 64 KiB..2 MiB, mips 0..1 KiB, loongarch64 64 KiB upwards without a ceiling.
 * Adding the nominal figure states one address out of a span of candidates.
 * Where the gap is zero there is nothing to derive and _stext IS the image
 * base, which every format suppresses rather than print one address twice.
 *
 * The record is chosen by CONFIDENCE and must be in bounds. Taking the first
 * match in array order let a sub-floor timing guess stand in for a kallsyms
 * read, and skipping the bounds test let a stale address through -- neither is
 * visible at the point the value is printed, where it is just an address. */
static unsigned long
observed_stext_base(enum kasld_addr_type type,
                    const struct kasld_module_band *modules) {
  const struct result *best = NULL;
  int best_w = -1;
  for (int i = 0; i < num_results; i++) {
    const struct result *r = &results[i];
    int w;
    if (r->type != type || r->region != REGION_KERNEL_TEXT ||
        r->pos != POS_BASE || !HAS_LO(r) || !result_in_bounds(r, modules))
      continue;
    w = (int)r->conf;
    if (w > best_w) {
      best_w = w;
      best = r;
    }
  }
  return best ? best->lo : 0;
}

/* -------------------------------------------------------------------------
 * What the report is given for each quantity
 * -------------------------------------------------------------------------
 */

/* The image base (_text) on one axis: the one a component reported, reconciled
 * with the resolutions. Written to *out; returns 0 where none was located.
 *
 * The scan for a reported base reads the records and not the evidence, so it
 * is blind to the rulings made on them; reconciling keeps the headline base
 * from being one a ruling rejected. The engine's pinned singleton wins, and a
 * reported base outside the all-signals window is dropped. */
static int located_image_base(enum kasld_addr_type type,
                              const struct kasld_resolutions *res,
                              const struct kasld_module_band *modules,
                              unsigned long *out) {
  /* Stands in where no likely resolution exists; its edges are not read then.
   */
  static const struct estimate no_likely;
  const enum kasld_quantity q =
      type == KASLD_TYPE_PHYS ? Q_PHYS_IMAGE_BASE : Q_VIRT_IMAGE_BASE;
  const struct estimate *proven = &res->guaranteed.est[q];
  const struct estimate *likely =
      res->likely.est ? &res->likely.est[q] : &no_likely;

  unsigned long reported = 0;
  int have_reported = anchor_image_base(type, modules, &reported);

  return kasld_reconcile_concrete_base(have_reported, reported, proven->lo,
                                       proven->hi, res->likely.est != NULL,
                                       likely->lo, likely->hi, out);
}

/* One image base: where it was located, and the address the image was linked
 * at. */
static void set_image_base(enum kasld_addr_type type,
                           const struct kasld_resolutions *res,
                           const struct kasld_module_band *modules,
                           struct kasld_report_point *pts) {
  const enum kasld_quantity q =
      type == KASLD_TYPE_PHYS ? Q_PHYS_IMAGE_BASE : Q_VIRT_IMAGE_BASE;
  struct kasld_report_point *pt = &pts[q];
  enum kasld_confidence conf;

  pt->present = located_image_base(type, res, modules, &pt->value);
  if (pt->present)
    pt->stext = observed_stext_base(type, modules);
  pt->has_link = kasld_image_link_base(res->ev, q, pt->value, &pt->link, &conf);
  pt->link_proven = pt->has_link && conf >= KASLD_SOUND_FLOOR;
}

/* How many places the direct map and vmalloc had to begin with.
 *
 * The denominator is NOT Q_PAGE_OFFSET's honest top (an addressable range,
 * which would read as entropy the kernel never had) but the window
 * kernel_randomize_memory() actually draws page_offset_base from, counted at
 * the same PUD grain as the residual so the two are comparable.
 *
 * The budget window cannot be read back off the resolved estimate: the rule
 * that models it deliberately emits no page_offset lower bound (the x86_64
 * direct-map floor is held at the canonical half boundary so low static-layout
 * addresses are not rejected), so it is re-derived from the shared model here.
 *
 * Gated on the model's own confidence cap reaching the sound floor, not merely
 * on max_pfn being present: the whole window is sized from that observation,
 * and a heuristic one would put a sub-floor denominator under a
 * guaranteed-window numerator -- mixing trust levels in a single ratio. Left at
 * 0 (renderers show the bare residual) whenever the model is unavailable: off
 * x86_64, unresolved paging level, no max_pfn, or a sub-floor one. */
static void set_region_tops(const struct kasld_resolutions *res,
                            struct kasld_report_point *pts) {
  struct kasld_rm_budget b;
  struct estimate budget;

  if (!kasld_rm_budget_from_evidence(res->ev, res->guaranteed.est, &b) ||
      kasld_conf_min(CONF_INFERRED, b.pfn_conf) < KASLD_SOUND_FLOOR)
    return;

  /* Floored at the lowest base the level admits, not at the model's own low
   * edge. The model reports the window kernel_randomize_memory() draws from on
   * THIS layout, while Q_PAGE_OFFSET is floored one PGD entry lower so a kernel
   * that based the direct map before the PTI LDT remap took that slot is not
   * excluded. The residual therefore counts those placements, and a denominator
   * that did not would state a set 512 candidates smaller than the count it
   * divides. */
  memset(&budget, 0, sizeof(budget));
  budget.lo = b.lv.vaddr_min;
  budget.hi = b.hi;
  pts[Q_PAGE_OFFSET].entropy_top =
      quantity_slots(Q_PAGE_OFFSET, &budget, KASLD_SOUND_FLOOR, NULL, 0,
                     RANDOMIZE_MEMORY_ALIGN);

  /* vmalloc's own share of the same budget. Gated on the model having produced
   * a ceiling for it -- it withholds one where it would sit outside the region
   * group -- so a missing edge leaves the row with a bare count rather than a
   * denominator counted from nothing. */
  if (b.vmalloc_hi) {
    budget.lo = b.vmalloc_lo;
    budget.hi = b.vmalloc_hi;
    pts[Q_VMALLOC_BASE].entropy_top =
        quantity_slots(Q_VMALLOC_BASE, &budget, KASLD_SOUND_FLOOR, NULL, 0,
                       RANDOMIZE_MEMORY_ALIGN);
  }
}

/* The base the direct map slid away from, selected by the paging level the
 * engine resolved.
 *
 * Q_VA_BITS is read here rather than the budget model's b.lo, which is the same
 * address: the budget also declines when SF_PHYS_MAX_PFN is missing or below
 * the floor, and neither says anything about which level is in force. Taking
 * the level directly gives the sharper gate -- this base whenever the level is
 * known, the budget's denominator only when the whole model holds.
 *
 * This is the guaranteed resolution, so the level arrives at the sound floor
 * without asking, which is the right bar for a fact about the machine. Left
 * unstated where the level is unresolved; nothing downstream measures from a
 * default. */
static void set_unrandomized_direct_map(const struct kasld_resolutions *res,
                                        struct kasld_report_point *pts) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  unsigned long va_bits;
  struct kasld_rm_level level;

  if (estimate_finset_value(&quantities[Q_VA_BITS],
                            &res->guaranteed.est[Q_VA_BITS], &va_bits) &&
      kasld_rm_level_for(va_bits, &level)) {
    pts[Q_PAGE_OFFSET].has_unrandomized = 1;
    pts[Q_PAGE_OFFSET].unrandomized = level.vaddr_start;
  }
#else
  (void)res;
  (void)pts;
#endif
}

/* Whether something physical was located and the virtual image base was not, on
 * an architecture where the two are placed apart (x86_64, arm64, riscv64,
 * s390). A physical address says nothing of the virtual base there, and a
 * reader should not assume one follows from the other. */
static int located_only_physically(const struct kasld_report_point *pts,
                                   const struct kasld_module_band *modules) {
#if !TEXT_TRACKS_DIRECTMAP
  if (pts[Q_VIRT_IMAGE_BASE].present)
    return 0;
  if (pts[Q_PHYS_IMAGE_BASE].present)
    return 1;
  for (int i = 0; i < num_results; i++) {
    const struct result *r = &results[i];
    if (r->type == KASLD_TYPE_PHYS &&
        (r->region == REGION_RAM || r->region == REGION_DMA32) &&
        result_in_bounds(r, modules))
      return 1;
  }
#else
  (void)pts;
  (void)modules;
#endif
  return 0;
}

/* The points are supplied rather than derived by the model because they are not
 * engine facts: the headline base is picked by scanning the observations and
 * reconciled against the engine, which is this file's judgement. The link
 * address goes with each, because it is read from the evidence; the slide it
 * gives is the model's to measure. What the model records with each is HOW it
 * was witnessed, so a later consumer cannot present a point known only to lie
 * inside the region as the region's base. */
void kasld_report_resolution_build(const struct kasld_resolutions *res,
                                   const struct kasld_module_band *modules,
                                   struct kasld_report *report) {
  struct kasld_report_point pts[Q__COUNT];
  enum kasld_confidence page_conf;
  unsigned long page;

  memset(pts, 0, sizeof(pts));
  set_image_base(KASLD_TYPE_VIRT, res, modules, pts);
  set_image_base(KASLD_TYPE_PHYS, res, modules, pts);
  set_region_tops(res, pts);
  set_unrandomized_direct_map(res, pts);

  /* The page size sets the grain of guaranteed counts, so one below the sound
   * floor is not passed on: too large a page would count too few. */
  page = kasld_page_size_observed(res->ev, &page_conf, NULL);
  if (page_conf < KASLD_SOUND_FLOOR)
    page = 0;

  /* The leak-free resolution is absent where the caller ran none, which leaves
   * the denominator to the tiers report.c describes. */
  kasld_report_build(
      res->guaranteed, res->likely, res->leak_free.est ? &res->leak_free : NULL,
      pts, page,
      kasld_posture_of(scalar_facts, num_scalar_facts, KASLR_SUPPORTED),
      kasld_fact_source() == KASLD_FACTS_CAPTURE, report);
  report->phys_only = located_only_physically(pts, modules);
}
