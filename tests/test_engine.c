// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for the inference engine and every rule in src/rules/. Each rule
// is exercised in isolation over synthetic in-memory evidence; further tests
// cover the fixpoint loop's cross-quantity propagation (e.g. virt_page_offset
// -> vmalloc, which needs multiple passes) and the resolver's conflict
// handling. Arch-gated rule bodies run their active path under
// tests/test-cross.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine.h"
#include "include/kasld/meminfo.h"
#include "include/kasld/randomize_memory.h"
#include "include/kasld/regions.h"
#include "test_harness.h"
#include "test_po_access.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* Rule prototypes come from engine_rules.h, which declares every registered
 * rule through one macro; restating them here would be the same declaration
 * twice and would drift the moment a signature changed in one place only. */

/* Components a record can come from. What a rule may ask of them is whether two
 * are the same, so the numbers mean nothing; they lie in different words of the
 * set that holds them. */
enum { FROM_A = 3, FROM_B = 40, FROM_C = 77 };

static struct observation mk_obs(enum kasld_addr_type type,
                                 enum kasld_region region, unsigned long addr,
                                 uint32_t set_mask, enum kasld_position pos,
                                 enum kasld_confidence conf) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.type = type;
  o.region = region;
  if (set_mask & SAMPLE_SET)
    o.sample = addr;
  if (set_mask & LO_SET)
    o.lo = addr;
  o.set_mask = set_mask;
  o.pos = pos;
  o.conf = conf;
  return o;
}

/* ========================================================================
 * Pilot rule via the engine
 * ======================================================================== */
static void test_engine_interior_ceiling(void) {
  struct engine e;
  engine_init(&e);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long sample = top.lo + 0x1234000ul; /* inside the window */

  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, sample,
                                SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_range_from_interior};
  engine_run(&e, rules, 1);

  /* text base <= the interior sample (raw). range_from_interior deliberately
   * does NOT floor to alignment: the text base is _stext, which is not
   * alignment-aligned on sub-offset arches, so flooring would drop the ceiling
   * below the truth. The raw sample is always a sound upper bound. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == sample);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo); /* lower bound unchanged */
}

/* The band tag is kept out of the guaranteed window by NOT being an image
 * region: every rule that bounds the image base filters on this predicate, so
 * admitting the band here would re-open the hole in all of them at once. There
 * is one definition (regions.h) precisely so this assertion covers them all. */
static void test_region_band_is_not_image(void) {
  TH_CHECK(!is_kernel_image_region(REGION_KERNEL_TEXT_BAND));
  TH_CHECK(is_kernel_image_region(REGION_KERNEL_TEXT));
  TH_CHECK(is_kernel_image_region(REGION_KERNEL_IMAGE));
  TH_CHECK(is_kernel_image_region(REGION_KERNEL_DATA));
  TH_CHECK(is_kernel_image_region(REGION_KERNEL_BSS));
  /* The module split it mirrors, for the same reason. */
  TH_CHECK(!is_kernel_image_region(REGION_MODULE_BAND));
}

/* A REGION_KERNEL_TEXT_BAND sample bounds the base, but only below the sound
 * floor: the address is exact, its REGION is a range verdict, so the bound it
 * implies is a guess. The cap is applied where the constraint is built, so it
 * holds however the caller resolves. */
static void test_engine_interior_band_capped(void) {
  struct engine e;
  engine_init(&e);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long sample = top.lo + 0x1234000ul;

  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT_BAND,
                                sample, SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_range_from_interior};
  engine_run(&e, rules, 1);

  int seen = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_VIRT_IMAGE_BASE || c->op != C_UPPER_BOUND)
      continue;
    TH_CHECK(c->value == sample);
    /* CONF_PARSED went in; the band cap must bring it under the sound floor. */
    TH_CHECK(c->conf == CONF_HEURISTIC);
    seen++;
  }
  TH_CHECK(seen == 1);
}

/* A band sample lower than an image sample must not DISPLACE the image-derived
 * ceiling. The rule emits the minimum, so mixing the two classes into one
 * constraint would silently trade a bound the guaranteed window had earned for
 * a capped one it cannot use. Two constraints, one per provenance. */
static void test_engine_interior_band_does_not_displace_image(void) {
  struct engine e;
  engine_init(&e);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long image_sample = top.lo + 0x2000000ul;
  unsigned long band_sample =
      top.lo + 0x1000000ul; /* lower than the image one */

  struct observation oi =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, image_sample, SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  struct observation ob =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT_BAND, band_sample, SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &oi);
  evidence_add(&e.ev, &ob);

  const rule_fn rules[] = {rule_range_from_interior};
  engine_run(&e, rules, 1);

  int at_image = 0, at_band = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_VIRT_IMAGE_BASE || c->op != C_UPPER_BOUND)
      continue;
    if (c->value == image_sample && c->conf == CONF_PARSED)
      at_image++;
    if (c->value == band_sample && c->conf == CONF_HEURISTIC)
      at_band++;
  }
  TH_CHECK(at_image ==
           1); /* the sound ceiling survived the lower band sample */
  TH_CHECK(at_band == 1);
}

/* ========================================================================
 * image_base_grid_align: snap the resolved _text window to the KASLR grid
 * ======================================================================== */

/* Estimate array at its honest tops with Q_VIRT_IMAGE_BASE overridden to a real
 * [lo, hi] interval whose BOTH edges are genuine bounds (lo_binding/hi_binding
 * != 0), at confidence c. */
static void mk_est_virt_base(struct estimate est[Q__COUNT], unsigned long lo,
                             unsigned long hi, enum kasld_confidence c) {
  for (int q = 0; q < Q__COUNT; q++)
    quantities[q].init_top(&est[q]);
  est[Q_VIRT_IMAGE_BASE].kind = LK_INTERVAL;
  est[Q_VIRT_IMAGE_BASE].lo = lo;
  est[Q_VIRT_IMAGE_BASE].hi = hi;
  est[Q_VIRT_IMAGE_BASE].lo_binding = 1; /* a real floor */
  est[Q_VIRT_IMAGE_BASE].hi_binding = 1; /* a real ceiling */
  est[Q_VIRT_IMAGE_BASE].lo_conf = c;
  est[Q_VIRT_IMAGE_BASE].hi_conf = c;
}

/* Whether image-base bounds have any grid to round to: the KASLR granule where
 * _text's offset within it is fixed, or a finer one the arch states instead. */
#define KASLD_TEST_IMAGE_BASE_HAS_GRID                                         \
  (IMAGE_BASE_RESIDUE_FIXED || IMAGE_BASE_MIN_GRID > 1)

/* SOUNDNESS (self-edge review): snapping either edge lands on a grid point on
 * the _text side of the truth — the ceiling floors DOWN to >= _text, the floor
 * raises UP to <= _text — never crossing it. `lo_g`/`hi_g` carry the arch's
 * residue (kasld_floor/ceil_text_base preserve KERNEL_VIRT_TEXT_DEFAULT's
 * sub-alignment offset). Such points are on the page grid as well, so the same
 * expectations hold on mips, where that is the grid the rule snaps to. */
static void test_image_base_grid_align_sound(void) {
#if !KASLD_TEST_IMAGE_BASE_HAS_GRID
  /* Nothing is known of _text's low bits (arm32, ppc32, riscv): the rule is
   * inert — snapping a bound to an assumed grid could cross the true base. */
  struct estimate est_off[Q__COUNT];
  struct constraint out_off[4];
  struct estimate top_off;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top_off);
  mk_est_virt_base(est_off, top_off.lo + 7ul, top_off.lo + 0x3000007ul,
                   CONF_INFERRED);
  TH_CHECK(rule_image_base_grid_align(NULL, est_off, out_off, 4) == 0);
  return;
#else
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long lo_g =
      kasld_floor_text_base(top.lo + 0x1000000ul); /* grid pts */
  unsigned long hi_g = kasld_floor_text_base(top.lo + 0x3000000ul);
  TH_CHECK(lo_g < hi_g);

  struct estimate est[Q__COUNT];
  struct constraint out[4];
  int n, i, saw_lo, saw_hi;

  /* Ceiling edge only (lo already on grid): hi 7B above a grid _text floors
   * back to it, never below. */
  mk_est_virt_base(est, lo_g, hi_g + 7ul, CONF_INFERRED);
  n = rule_image_base_grid_align(NULL, est, out, 4);
  TH_CHECK(n == 1 && out[0].op == C_UPPER_BOUND);
  TH_CHECK(out[0].value == hi_g);         /* floored to the grid, >= _text */
  TH_CHECK(out[0].conf == CONF_INFERRED); /* carries the edge's confidence */

  /* Floor edge only (hi already on grid): lo 7B below a grid _text ceils up to
   * it, never above. */
  mk_est_virt_base(est, lo_g - 7ul, hi_g, CONF_INFERRED);
  n = rule_image_base_grid_align(NULL, est, out, 4);
  TH_CHECK(n == 1 && out[0].op == C_LOWER_BOUND);
  TH_CHECK(out[0].value == lo_g); /* ceiled to the grid, <= _text */
  TH_CHECK(out[0].conf == CONF_INFERRED);

  /* Both edges off-grid: snap to the candidate-exact window [lo_g, hi_g]. */
  mk_est_virt_base(est, lo_g - 7ul, hi_g + 7ul, CONF_INFERRED);
  n = rule_image_base_grid_align(NULL, est, out, 4);
  TH_CHECK(n == 2);
  saw_lo = saw_hi = 0;
  for (i = 0; i < n; i++) {
    if (out[i].op == C_LOWER_BOUND) {
      TH_CHECK(out[i].value == lo_g);
      saw_lo = 1;
    }
    if (out[i].op == C_UPPER_BOUND) {
      TH_CHECK(out[i].value == hi_g);
      saw_hi = 1;
    }
  }
  TH_CHECK(saw_lo && saw_hi);
#endif
}

/* SOUNDNESS: the snap must not exclude a base the ARCHITECTURE admits, as
 * distinct from one the default config produces.
 *
 * The grid the rule snaps to is IMAGE_ALIGN, which vocabulary.h defines as the
 * alignment _text is guaranteed to have. Guaranteed means over every config the
 * architecture admits, not the one it defaults to: where a kernel may be built
 * with a finer placement granularity, _text sits off the assumed grid and
 * raising a lower bound onto it can pass the true base.
 *
 * x86_32 is where the two diverge -- CONFIG_PHYSICAL_ALIGN is a range, not a
 * constant, and its floor is 0x2000 against a 0x200000 default, with KASLR
 * stepping its slot array by whichever the kernel was built with. The case is
 * built from that floor rather than from IMAGE_ALIGN, so the assertion is about
 * the architecture and not about whatever the constant currently says.
 *
 * Stated for x86_32 because that is the arch whose Kconfig range is established
 * here; the same question is open for the arches whose minimum has not been
 * read off their placement code. */
static void test_image_base_grid_align_admits_a_finely_aligned_base(void) {
#if defined(__i386__) && IMAGE_BASE_RESIDUE_FIXED
  /* arch/x86/Kconfig: PHYSICAL_ALIGN is `range 0x2000 0x1000000 if X86_32`. */
  const unsigned long kconfig_min = 0x2000ul;
  struct estimate top, est[Q__COUNT];
  struct constraint out[4];
  unsigned long truth, lo;
  int n, i;

  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  /* A base on the architecture's finest grid, deliberately off any coarser
   * one: one step above a grid point the rule would snap to. */
  truth = kasld_ceil_text_base(top.lo + 0x1000000ul) + kconfig_min;
  /* A sound lower bound just under it, off-grid so the rule engages. */
  lo = truth - kconfig_min / 2;
  mk_est_virt_base(est, lo, top.hi, CONF_INFERRED);
  n = rule_image_base_grid_align(NULL, est, out, 4);
  for (i = 0; i < n; i++)
    if (out[i].op == C_LOWER_BOUND)
      /* The floor may rise, but never past a base the architecture admits. */
      TH_CHECK(out[i].value <= truth);
#endif
}

/* SOUNDNESS (mips): the snap goes no further than the page, because a board may
 * link its image on any page of a 64 KiB step. The step stays what candidates
 * are counted on, and a coarser resolved one moves no edge. */
static void test_image_base_grid_align_stops_at_the_page_on_mips(void) {
#if defined(__mips__)
  const unsigned long base = (unsigned long)PAGE_OFFSET + 0x41000ul; /* ath25 */
  struct estimate est[Q__COUNT];
  struct constraint out[4];

  mk_est_virt_base(est, base - 7ul, base + 7ul, CONF_INFERRED);
  TH_CHECK(rule_image_base_grid_align(NULL, est, out, 4) == 2);
  TH_CHECK(out[0].value == base);
  TH_CHECK(out[1].value == base);

  mk_est_virt_base(est, base - 7ul, base + 0x5007ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = 0x100000ul;
  TH_CHECK(rule_image_base_resolved_grid_align(NULL, est, out, 4) == 0);

  TH_CHECK((unsigned long)KASLR_VIRT_ALIGN == 0x10000ul);
  TH_CHECK((unsigned long)KASLR_PHYS_ALIGN == 0x10000ul);
#endif
}

/* SOUNDNESS: every position the architecture can place _text at lies on the
 * grid its candidates are counted over.
 *
 * The count is `window / grain + 1`, so a grain coarser than the real spacing
 * reports fewer placements than a search has to cover -- understating what is
 * left to find, which is the same direction as claiming recovery that did not
 * happen. Where the snap rule is live a coarse grain is worse still, since it
 * moves the window itself; where it is inert this is the whole of the damage,
 * and it is damage worth a gate.
 *
 * arm32 is where two admissible positions are far enough apart to demonstrate
 * it. The architecture randomizes nothing, so the positions come from the
 * configs it admits: arch/arm/Makefile links _text at TEXT_OFFSET, one of
 * 0x8000, 0x108000, 0x208000 or 0x308000. Two of those differ by 0x100000, so
 * a grid that cannot divide that difference cannot hold both -- and the pair,
 * not the constant, is what this asserts against. */
static void test_image_align_spans_every_admissible_text_position(void) {
#if defined(__arm__) && !defined(__aarch64__)
  /* arch/arm/Makefile: textofs-y is 0x8000, with SoC overrides at 0x108000,
   * 0x208000 and 0x308000. */
  const unsigned long a = 0x8000ul, b = 0x108000ul;
  TH_CHECK((b - a) % (unsigned long)KASLR_VIRT_ALIGN == 0);
  /* And the ordinary position itself sits on the grid, which a 2 MiB grain
   * cannot manage for an offset of 0x8000. */
  TH_CHECK(a % (unsigned long)KASLR_VIRT_ALIGN == 0);
#endif
}

/* FUNCTIONAL end-to-end: with the raw interior-sample ceiling as the tightest
 * bound, the rule snaps the resolved ceiling down to the grid — except where
 * nothing is known of _text's low bits (arm32, riscv), where it leaves the raw
 * ceiling untouched (snapping would be unsound). */
static void test_image_base_grid_align_tightens(void) {
  struct engine e;
  engine_init(&e);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long grid = kasld_floor_text_base(top.lo + 0x2000000ul);
  unsigned long sample = grid + 1ul; /* off-grid interior sample */

  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, sample,
                                SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_range_from_interior,
                           rule_image_base_grid_align};
  engine_run(&e, rules, 2);

  TH_CHECK(grid < sample); /* the sample was off-grid */
#if KASLD_TEST_IMAGE_BASE_HAS_GRID
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == grid);   /* ceiling snapped down */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= top.lo); /* still sound, non-empty */
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == sample); /* inert: raw ceiling kept */
#endif
}

/* NO-OP: already-grid edges, and honest tops (binding == 0), emit nothing. */
static void test_image_base_grid_align_noop(void) {
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long lo_g = kasld_floor_text_base(top.lo + 0x1000000ul);
  unsigned long hi_g = kasld_floor_text_base(top.lo + 0x3000000ul);

  struct constraint out[4];
  struct estimate est[Q__COUNT];

  mk_est_virt_base(est, lo_g, hi_g, CONF_INFERRED); /* both already on grid */
  TH_CHECK(rule_image_base_grid_align(NULL, est, out, 4) == 0);

  mk_est_virt_base(est, lo_g - 7ul, hi_g + 7ul, CONF_INFERRED);
  est[Q_VIRT_IMAGE_BASE].lo_binding = 0; /* honest tops: no real bounds */
  est[Q_VIRT_IMAGE_BASE].hi_binding = 0;
  TH_CHECK(rule_image_base_grid_align(NULL, est, out, 4) == 0);
}

/* REGRESSION (arm64): the virtual _text base is aligned to IMAGE_ALIGN
 * (EFI_KIMG_ALIGN, 64 KiB), NOT the 2 MiB seed step — the EFI stub loads the
 * image at 64 KiB and the kernel grafts the physical low bits into the virtual
 * KASLR displacement, so _text can land off the 2 MiB grid. The base-window
 * snap (kasld_floor_text_base / image_base_grid_align) must therefore use
 * IMAGE_ALIGN; a real _text off the 2 MiB grid but on the 64 KiB grid must stay
 * inside the guaranteed window. Restoring KASLR_VIRT_ALIGN = 2 MiB would floor
 * the guaranteed ceiling below such a base (an unsound exclusion) — both
 * assertions here catch that. arm64 only; inert elsewhere (its granule already
 * == the seed step). Mirrors the live EFI + KASLR boot where _text sat at a
 * 0x110000 residue and the window contained it. */
static void test_arm64_text_base_off_2mib_stays_in_window(void) {
#if defined(__aarch64__)
  /* The fix in one line: the _text grid is the image alignment, finer than the
   * 2 MiB seed step that only governs the KASLR displacement's high bits. */
  TH_CHECK((unsigned long)KASLR_VIRT_ALIGN == (unsigned long)IMAGE_ALIGN);
  TH_CHECK((unsigned long)IMAGE_ALIGN < 0x200000ul);

  struct engine e;
  engine_init(&e);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);

  /* A real _text one IMAGE_ALIGN step above a 2 MiB grid point: 64 KiB-aligned
   * (a position the EFI graft can produce) but NOT 2 MiB-aligned. */
  unsigned long g2 = kasld_floor_text_base(top.lo + 0x4000000ul) & ~0x1ffffful;
  unsigned long true_text = g2 + (unsigned long)IMAGE_ALIGN;
  TH_CHECK((true_text & 0x1ffffful) != 0); /* off 2 MiB grid */
  TH_CHECK((true_text & ((unsigned long)IMAGE_ALIGN - 1)) ==
           0); /* on 64 KiB grid */
  TH_CHECK(true_text >= top.lo && true_text <= top.hi);

  /* One interior kernel-image leak just above _text (parsed => guaranteed). */
  unsigned long sample = true_text + 0x1000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, sample,
                                SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_range_from_interior,
                           rule_image_base_grid_align};
  engine_run(&e, rules, 2);

  /* Guaranteed window still contains the off-2 MiB _text. With a 2 MiB snap the
   * ceiling would floor to g2 < true_text and exclude it. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= true_text);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= true_text);
#endif
}

/* Recurrence guard (see arm64_text_base.c header): on the ONE resolved
 * PAGE_OFFSET shared with a pre-v5.4 layout — arm64_page_offset_for(47) =
 * 0xffff800000000000, which old VA48 and modern VA47 both produce —
 * arm64_text_base must emit NO image-base FLOOR, so the low old-VA48 _text
 * (v4.14: 0xffff000008080000) stays admitted; the CEILING may still narrow. Do
 * NOT relax this into a modern-layout floor for va==47. The complementary
 * test_arm64_text_base_modern_floor_when_unambiguous pins the other direction.
 */

static void test_arm64_text_base_admits_old_layout(void) {
  /* 64-bit addresses; the rule is arch-gated, so the whole body is aarch64-only
   * (trivially passes elsewhere) to keep the constants out of 32-bit builds. */
#if defined(__aarch64__)
  struct engine e;
  engine_init(&e);
  /* Pin PAGE_OFFSET to -(1<<47) = 0xffff800000000000 — the sole ambiguous
   * value: a pre-v5.4 VA48 boot's old linear map lands here, indistinguishable
   * from a modern VA47 kernel. The rule must not floor above the low old-VA48
   * image. */
  e.est[Q_PAGE_OFFSET].kind = LK_INTERVAL;
  po_set(&e.est[Q_PAGE_OFFSET], 0xffff800000000000ul, 0xffff800000000000ul);

  struct constraint out[4];
  int n = rule_arm64_text_base(&e.ev, e.est, out, 4);
  const unsigned long old_text = 0xffff000008080000ul;
  TH_CHECK(n >= 1); /* rule fired (PAGE_OFFSET resolved) */
  for (int i = 0; i < n; i++) {
    TH_CHECK(out[i].q == Q_VIRT_IMAGE_BASE);
    /* No lower bound at all for the ambiguous value; every upper bound admits
     * the old base. */
    if (out[i].op == C_LOWER_BOUND)
      TH_CHECK(out[i].value <= old_text);
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value >= old_text);
  }
#endif
}

/* Complement of the guard above: on an UNAMBIGUOUS resolved PAGE_OFFSET (here
 * VA48 = -(1<<48) = 0xffff000000000000, a value no pre-v5.4 layout produces —
 * old VA48's linear map is 0xffff800000000000, not this) the modern layout is
 * proven, so the tight modern floor _PAGE_END(48)+128M = 0xffff800008000000
 * MUST be emitted. This pins the modern-layout floor so a future widening of
 * the ambiguity gate does not silently discard it on unambiguous kernels. */
static void test_arm64_text_base_modern_floor_when_unambiguous(void) {
#if defined(__aarch64__)
  struct engine e;
  engine_init(&e);
  e.est[Q_PAGE_OFFSET].kind = LK_INTERVAL;
  po_set(&e.est[Q_PAGE_OFFSET], arm64_page_offset_for(48ul),
         arm64_page_offset_for(48ul));

  struct constraint out[4];
  int n = rule_arm64_text_base(&e.ev, e.est, out, 4);
  const unsigned long modern_floor = arm64_page_end_for(48ul) + 0x8000000ul;
  int saw_floor = 0;
  for (int i = 0; i < n; i++) {
    if (out[i].op == C_LOWER_BOUND) {
      TH_CHECK(out[i].value ==
               modern_floor); /* the tight modern floor, exactly */
      saw_floor = 1;
    }
  }
  TH_CHECK(
      saw_floor); /* a VA48 kernel is unambiguously modern — floor required */
#endif
}

/* ========================================================================
 * image_base_resolved_grid_align: snap the window to the RESOLVED (coarser)
 * KASLR grid — the step image_base_grid_align leaves to this rule.
 * ======================================================================== */

/* A coarser granule than the compile-time one, guaranteed to differ on every
 * arch (a whole power-of-two multiple keeps the residue arithmetic exact). */
#define RESOLVED_ALIGN_MULT 8ul

/* SOUNDNESS (self-edge review): with a coarser resolved granule, the ceiling
 * floors DOWN to a coarse-grid point >= _text and the floor raises UP to a
 * coarse-grid point <= _text — neither crosses the truth. A window straddling a
 * single coarse-grid point therefore collapses to that point, which IS the
 * base. Grid points carry KERNEL_VIRT_TEXT_DEFAULT's residue, so this exercises
 * the sub-offset arches under `make test-cross`. */
static void test_resolved_grid_align_sound(void) {
#if IMAGE_BASE_RESIDUE_FIXED
  unsigned long align = (unsigned long)KASLR_VIRT_ALIGN * RESOLVED_ALIGN_MULT;
  unsigned long def = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  /* Two adjacent coarse-grid points well inside the honest window. */
  unsigned long g0 = kasld_ceil_aligned_suboffset(top.lo + align, align, def);
  unsigned long g1 = g0 + align;
  TH_CHECK(g0 < g1);

  struct estimate est[Q__COUNT];
  struct constraint out[4];
  int n, i, saw_lo, saw_hi;

  /* Ceiling edge only: hi 7B above g1 floors back to g1, never below. */
  mk_est_virt_base(est, g0, g1 + 7ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = align;
  n = rule_image_base_resolved_grid_align(NULL, est, out, 4);
  TH_CHECK(n == 1 && out[0].op == C_UPPER_BOUND);
  TH_CHECK(out[0].value == g1);           /* floored to the coarse grid */
  TH_CHECK(out[0].conf == CONF_INFERRED); /* carries the edge's confidence */

  /* Floor edge only: lo 7B below g1 ceils up to it, never above. */
  mk_est_virt_base(est, g1 - 7ul, g1 + align, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = align;
  n = rule_image_base_resolved_grid_align(NULL, est, out, 4);
  TH_CHECK(n == 1 && out[0].op == C_LOWER_BOUND);
  TH_CHECK(out[0].value == g1);

  /* Straddling exactly one coarse-grid point (g1): both edges snap to g1 — the
   * window collapses to a single-address pin (the "~0 bits / 1 candidate" case
   * the coarse slot count already reports). */
  mk_est_virt_base(est, g0 + 7ul, g1 + 7ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = align;
  n = rule_image_base_resolved_grid_align(NULL, est, out, 4);
  TH_CHECK(n == 2);
  saw_lo = saw_hi = 0;
  for (i = 0; i < n; i++) {
    TH_CHECK(out[i].value == g1); /* both edges land on the lone grid point */
    TH_CHECK((out[i].value & (align - 1)) ==
             (def & (align - 1))); /* residue preserved */
    if (out[i].op == C_LOWER_BOUND)
      saw_lo = 1;
    if (out[i].op == C_UPPER_BOUND)
      saw_hi = 1;
  }
  TH_CHECK(saw_lo && saw_hi);
#endif
}

/* Where _text's offset within a slot is not fixed, no address in the window can
 * be ruled out by the grid: the rule emits nothing on either axis, however
 * coarse the resolved granule. */
static void test_resolved_grid_align_inert_without_residue(void) {
#if !IMAGE_BASE_RESIDUE_FIXED
  struct estimate est[Q__COUNT];
  struct constraint out[4];
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);

  mk_est_virt_base(est, top.lo + 7ul, top.lo + 0x3000007ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo =
      (unsigned long)KASLR_VIRT_ALIGN * RESOLVED_ALIGN_MULT;
  est[Q_PHYS_IMAGE_BASE].kind = LK_INTERVAL;
  est[Q_PHYS_IMAGE_BASE].lo += 7ul;
  est[Q_PHYS_IMAGE_BASE].hi -= 7ul;
  est[Q_PHYS_IMAGE_BASE].lo_binding = 1;
  est[Q_PHYS_IMAGE_BASE].hi_binding = 1;
  est[Q_PHYS_KASLR_ALIGN].lo =
      (unsigned long)KASLR_PHYS_ALIGN * RESOLVED_ALIGN_MULT;
  TH_CHECK(rule_image_base_resolved_grid_align(NULL, est, out, 4) == 0);
#endif
}

/* NO-OP guards: compile-time granule (nothing coarser to snap), a
 * candidate-free window (never fabricate a base), and honest tops. */
static void test_resolved_grid_align_noop(void) {
  unsigned long align = (unsigned long)KASLR_VIRT_ALIGN * RESOLVED_ALIGN_MULT;
  unsigned long def = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long g0 = kasld_ceil_aligned_suboffset(top.lo + align, align, def);

  struct estimate est[Q__COUNT];
  struct constraint out[4];

  /* Resolved granule == compile-time granule: image_base_grid_align's job. */
  mk_est_virt_base(est, g0 + 7ul, g0 + align + 7ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = (unsigned long)KASLR_VIRT_ALIGN;
  TH_CHECK(rule_image_base_resolved_grid_align(NULL, est, out, 4) == 0);

  /* Candidate-free window: (g0, g0+align) holds no coarse-grid point — emit
   * nothing rather than invert the window. */
  mk_est_virt_base(est, g0 + 1ul, g0 + align - 1ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = align;
  TH_CHECK(rule_image_base_resolved_grid_align(NULL, est, out, 4) == 0);

  /* Honest tops (binding == 0): no real bounds to sharpen. */
  mk_est_virt_base(est, g0 + 7ul, g0 + align + 7ul, CONF_INFERRED);
  est[Q_VIRT_KASLR_ALIGN].lo = align;
  est[Q_VIRT_IMAGE_BASE].lo_binding = 0;
  est[Q_VIRT_IMAGE_BASE].hi_binding = 0;
  TH_CHECK(rule_image_base_resolved_grid_align(NULL, est, out, 4) == 0);
}

#if !TEXT_TRACKS_DIRECTMAP && IMAGE_BASE_RESIDUE_FIXED
/* PHYSICAL axis (decoupled arches): residue 0, no sub-offset. A phys interior
 * leak plus a phys floor, with a coarse resolved phys align, collapses to a pin
 * the same way the virtual axis does — the symmetric completion of the virt
 * snap, mirroring ceiling_from_image_size's both-axis handling. */
static void test_resolved_grid_align_phys(void) {
  unsigned long align = (unsigned long)KASLR_PHYS_ALIGN * RESOLVED_ALIGN_MULT;

  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  unsigned long g0 = (top.lo + align) & ~(align - 1); /* a coarse grid point */
  unsigned long g1 = g0 + align;

  struct estimate est[Q__COUNT];
  struct constraint out[4];
  for (int q = 0; q < Q__COUNT; q++)
    quantities[q].init_top(&est[q]);
  est[Q_PHYS_IMAGE_BASE].kind = LK_INTERVAL;
  est[Q_PHYS_IMAGE_BASE].lo =
      g0 + 7ul; /* straddles exactly one grid point g1 */
  est[Q_PHYS_IMAGE_BASE].hi = g1 + 7ul;
  est[Q_PHYS_IMAGE_BASE].lo_binding = 1;
  est[Q_PHYS_IMAGE_BASE].hi_binding = 1;
  est[Q_PHYS_IMAGE_BASE].lo_conf = CONF_INFERRED;
  est[Q_PHYS_IMAGE_BASE].hi_conf = CONF_INFERRED;
  est[Q_PHYS_KASLR_ALIGN].lo = align;

  int n = rule_image_base_resolved_grid_align(NULL, est, out, 4);
  int saw_lo = 0, saw_hi = 0;
  for (int i = 0; i < n; i++) {
    if (out[i].q != Q_PHYS_IMAGE_BASE)
      continue;
    TH_CHECK(out[i].value == g1); /* both edges snap to the pin */
    TH_CHECK((out[i].value & (align - 1)) == 0); /* phys residue is 0 */
    if (out[i].op == C_LOWER_BOUND)
      saw_lo = 1;
    if (out[i].op == C_UPPER_BOUND)
      saw_hi = 1;
  }
  TH_CHECK(saw_lo && saw_hi); /* collapsed to a single-address pin */

  /* No-op at the compile-time granule. */
  est[Q_PHYS_KASLR_ALIGN].lo = (unsigned long)KASLR_PHYS_ALIGN;
  TH_CHECK(rule_image_base_resolved_grid_align(NULL, est, out, 4) == 0);
}
#endif

/* ========================================================================
 * Cross-quantity fixpoint: virt_page_offset -> vmalloc
 * ======================================================================== */
/* 64-bit-only: the synthetic vmalloc gap (1 TiB) and virt_page_offset values
 * exceed a 32-bit `unsigned long`. The cross-quantity fixpoint mechanism is
 * identical on every width; it is exercised here on 64-bit (host + 64-bit
 * cross). */
#if __SIZEOF_LONG__ >= 8
/* Synthetic, and deliberately small: a gap of 1 TiB overflows past the end
 * of the address space when added to a linear-map base that already sits
 * near it (mips64: 0xffffffff80000000), which makes the mock rule decline
 * and the fixture assert nothing. */
#define VMALLOC_GAP 0x100000ul

static int rule_pin_page_offset(const struct evidence_set *ev,
                                const struct estimate *est,
                                struct constraint *out, int out_max) {
  (void)est;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->region != REGION_PAGE_OFFSET || !HAS_LO(o))
      continue;
    if (out_max < 1)
      return 0;
    memset(&out[0], 0, sizeof(out[0]));
    out[0].q = Q_PAGE_OFFSET;
    out[0].op = C_EQUALS;
    out[0].value = o->lo;
    out[0].conf = o->conf;
    out[0].derived_from[0] = o->id;
    out[0].lineage_count = 1;
    snprintf(out[0].origin, ORIGIN_LEN, "pin_page_offset");
    return 1;
  }
  return 0;
}

/* Test helper: emit C_UPPER_BOUND on Q_PAGE_OFFSET from any REGION_PAGE_OFFSET
 * observation. Mirrors rule_pin_page_offset but narrows hi only, leaving lo
 * free — for tests that need a windowed (not pinned) Q_PAGE_OFFSET. */
static int rule_cap_page_offset(const struct evidence_set *ev,
                                const struct estimate *est,
                                struct constraint *out, int out_max) {
  (void)est;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->region != REGION_PAGE_OFFSET || !HAS_LO(o))
      continue;
    if (out_max < 1)
      return 0;
    memset(&out[0], 0, sizeof(out[0]));
    out[0].q = Q_PAGE_OFFSET;
    out[0].op = C_UPPER_BOUND;
    out[0].value = o->lo;
    out[0].conf = o->conf;
    out[0].derived_from[0] = o->id;
    out[0].lineage_count = 1;
    snprintf(out[0].origin, ORIGIN_LEN, "cap_page_offset");
    return 1;
  }
  return 0;
}

static int rule_vmalloc_from_po(const struct evidence_set *ev,
                                const struct estimate *est,
                                struct constraint *out, int out_max) {
  (void)ev;
  const struct estimate *po = &est[Q_PAGE_OFFSET];
  /* Fire only once virt_page_offset is pinned to a point. A mock rule, but it
   * reads the estimate the same way a real one must. */
  unsigned long po_pin;
  if (!quantity_pinned(Q_PAGE_OFFSET, po, &po_pin) || out_max < 1)
    return 0;
  if (po_pin > ULONG_MAX - VMALLOC_GAP)
    return 0;
  memset(&out[0], 0, sizeof(out[0]));
  out[0].q = Q_VMALLOC_BASE;
  out[0].op = C_LOWER_BOUND;
  out[0].value = po_pin + VMALLOC_GAP;
  out[0].conf = CONF_DERIVED;
  out[0].lineage_count = 0;
  snprintf(out[0].origin, ORIGIN_LEN, "vmalloc_from_po");
  return 1;
}

static void test_engine_cross_quantity_fixpoint(void) {
  struct engine e;
  engine_init(&e);

  /* An admissible base, not an invented one: where Q_PAGE_OFFSET is a finite
   * set, pinning to a non-candidate empties it rather than resolving it. */
  unsigned long po_val = po_admissible(0);

  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po_val,
                                LO_SET, POS_BASE, CONF_DERIVED);
  evidence_add(&e.ev, &o);

  /* Order rules so the consumer (vmalloc) is listed BEFORE the producer
   * (virt_page_offset) — proving the result comes from cross-pass propagation,
   * not intra-pass rule ordering. */
  const rule_fn rules[] = {rule_vmalloc_from_po, rule_pin_page_offset};
  engine_run(&e, rules, 2);

  /* virt_page_offset pinned. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_val &&
           po_hi(&e.est[Q_PAGE_OFFSET]) == po_val);
  /* vmalloc lower bound derived from the pinned virt_page_offset. */
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == po_val + VMALLOC_GAP);
  /* Required at least two passes: pin in pass 1, derive vmalloc in pass 2. */
  TH_CHECK(e.passes >= 2);
}
#endif /* __SIZEOF_LONG__ >= 8 (cross-quantity fixpoint) */

/* ========================================================================
 * Termination: convergence on stable input
 * ======================================================================== */
static void test_engine_converges_and_is_stable(void) {
  /* static: struct engine is ~1.3 MiB and this test stacks two; engine_init()
   * fully resets each before use, so reuse is safe. */
  static struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  struct observation o =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, top.lo + 0x800000ul,
             SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_range_from_interior};
  engine_run(&e, rules, 1);
  TH_CHECK(e.passes <= ENGINE_MAX_PASSES);

  /* A second run from scratch yields identical estimates (determinism). */
  static struct engine e2;
  engine_init(&e2);
  evidence_add(&e2.ev, &o);
  engine_run(&e2, rules, 1);
  TH_CHECK(e2.est[Q_VIRT_IMAGE_BASE].hi == e.est[Q_VIRT_IMAGE_BASE].hi);
  /* Re-emitted identical constraints do not grow the store unboundedly. */
  TH_CHECK(e.n_constraints <= 4);
}

/* Saturation flag is clean on a healthy run. */
static void test_engine_saturation_clean(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  struct observation o =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, top.lo + 0x800000ul,
             SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_range_from_interior};
  engine_run(&e, rules, 1);
  TH_CHECK(e.saturation == 0);
}

/* A test-local rule that emits ENGINE_RULE_MAX_EMIT fresh-valued
 * constraints per call (distinct origins + values, so dedup doesn't collapse
 * them). Each invocation advances a static counter, so registering this rule
 * pointer multiple times in one pass produces compounding emissions. */
static int sat_fresh_emit_counter = 0;
static int sat_fresh_emit_rule(const struct evidence_set *ev,
                               const struct estimate *est,
                               struct constraint *out, int out_max) {
  (void)ev;
  (void)est;
  int n = 0;
  while (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_UPPER_BOUND;
    c->value =
        0xffffffffc0000000ul - (unsigned long)sat_fresh_emit_counter * 0x100ul;
    c->conf = CONF_HEURISTIC;
    snprintf(c->origin, ORIGIN_LEN, "sat_fresh_%d", sat_fresh_emit_counter);
    sat_fresh_emit_counter++;
  }
  return n;
}

/* Force ENGINE_MAX_CONSTRAINTS by registering the fresh-emit rule enough
 * times in one pass that the cumulative emissions exceed
 * ENGINE_MAX_CONSTRAINTS. ENGINE_RULE_MAX_EMIT = 32, so
 * ceil(ENGINE_MAX_CONSTRAINTS / 32) + 1 registrations is enough. */
static void test_engine_saturation_constraints_full(void) {
  sat_fresh_emit_counter = 0;
  struct engine e;
  engine_init(&e);
  /* Constant-sized so the array is a regular automatic, not a VLA
   * (ENGINE_MAX_CONSTRAINTS and ENGINE_RULE_MAX_EMIT are #defines, but
   * an `int needed = expr; T arr[needed];` form is still a VLA per C99). */
  enum { needed = (ENGINE_MAX_CONSTRAINTS / ENGINE_RULE_MAX_EMIT) + 1 };
  rule_fn rules[needed];
  for (int i = 0; i < needed; i++)
    rules[i] = sat_fresh_emit_rule;
  engine_run(&e, rules, needed);
  TH_CHECK(e.saturation & ENGINE_SAT_CONSTRAINTS_FULL);
  TH_CHECK(e.n_constraints == ENGINE_MAX_CONSTRAINTS);
  /* Soundness under cap: the resolved estimate must be a valid (non-bottom)
   * range — the cap drops late-arriving constraints, it cannot corrupt
   * already-meet'd ones. */
  TH_CHECK(!estimate_is_bottom(&e.est[Q_VIRT_IMAGE_BASE],
                               &quantities[Q_VIRT_IMAGE_BASE]));
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= e.est[Q_VIRT_IMAGE_BASE].hi);
}

/* Force ESTIMATE_MAX_WORK by handing estimate_resolve more than
 * ESTIMATE_MAX_WORK in-scope constraints. The bit propagates from the
 * resolve_result into engine.saturation on the next resolve_all pass. */
static void test_engine_saturation_estimate_work_full(void) {
  /* Direct estimate_resolve test (bypasses the engine loop). */
  struct constraint many[ESTIMATE_MAX_WORK + 4];
  for (int i = 0; i < ESTIMATE_MAX_WORK + 4; i++) {
    memset(&many[i], 0, sizeof(many[i]));
    many[i].q = Q_VIRT_IMAGE_BASE;
    many[i].op = C_UPPER_BOUND;
    many[i].value = 0xffffffffc0000000ul - (unsigned long)i * 0x1000ul;
    many[i].conf = CONF_HEURISTIC;
    many[i].id = (uint32_t)(i + 1);
  }
  struct resolve_result r;
  estimate_resolve(Q_VIRT_IMAGE_BASE, CONF_BRUTE, many, ESTIMATE_MAX_WORK + 4,
                   &r);
  TH_CHECK(r.saturation & ESTIMATE_SAT_WORK_FULL);
  /* Soundness: even with the gather truncated, the resolved estimate is
   * a valid non-bottom interval. The resolver sorts by confidence /
   * lineage before the greedy meet (see estimate.c), so dropping items
   * past the cap can only widen — never corrupt — the resolved window. */
  TH_CHECK(!estimate_is_bottom(&r.est, &quantities[Q_VIRT_IMAGE_BASE]));
  TH_CHECK(r.est.lo <= r.est.hi);
}

/* The resolver tie-break must be capture-order-independent: two conflicting
 * C_EQUALS with equal confidence and lineage must resolve to the SAME estimate
 * regardless of their emission ids (which under parallel execution reflect
 * non-deterministic component capture order). Guards prio_before's intrinsic
 * value-then-op tie-break — with the old id-only tie-break the two orders below
 * resolve to different values. */
static void test_resolve_equal_conf_conflict_order_independent(void) {
  /* Q_VIRT_IMAGE_BASE rather than Q_PAGE_OFFSET: this is a test of the
   * RESOLVER's tie-break, so it wants a quantity whose window is wide on every
   * architecture, and both arbitrary values below have to be admissible for the
   * tie-break to be what decides between them. Q_PAGE_OFFSET's bracket holds a
   * single value wherever the architecture fixes the linear-map base. */
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long v_small = top.lo + 0x1000000ul;
  unsigned long v_large = top.lo + 0x2000000ul;

  struct constraint a, b;
  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  a.q = b.q = Q_VIRT_IMAGE_BASE;
  a.op = b.op = C_EQUALS;
  a.conf = b.conf = CONF_PARSED;
  a.lineage_count = b.lineage_count = 1;
  a.value = v_small;
  b.value = v_large;

  /* Order 1: smaller value emitted first (a.id < b.id). */
  a.id = 1;
  b.id = 2;
  struct constraint cs1[2] = {a, b};
  struct resolve_result r1;
  estimate_resolve(Q_VIRT_IMAGE_BASE, CONF_BRUTE, cs1, 2, &r1);

  /* Order 2: larger value emitted first (b.id < a.id) — the parallel-execution
   * flip the id tie-break was sensitive to. */
  a.id = 2;
  b.id = 1;
  struct constraint cs2[2] = {a, b};
  struct resolve_result r2;
  estimate_resolve(Q_VIRT_IMAGE_BASE, CONF_BRUTE, cs2, 2, &r2);

  /* Same resolved estimate either way; value-ASC tie-break picks the smaller.
   */
  TH_CHECK(r1.est.lo == r2.est.lo && r1.est.hi == r2.est.hi);
  TH_CHECK(r1.est.lo == v_small && r1.est.hi == v_small);
}

/* Confidence propagation: a resolved edge carries the conf of the constraint
 * that bound it (CONF_PARSED for an unbound axiom-top edge). This is the state
 * a cross-quantity rule reads to cap a derived constraint at its input's trust
 * (kasld_conf_min/kasld_edge_conf; the x86_64 memory-base rules). */
static void test_resolve_edge_conf_propagation(void) {
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(top.lo_conf == CONF_PARSED &&
           top.hi_conf == CONF_PARSED); /* axiom */

  struct constraint c;
  memset(&c, 0, sizeof(c));
  c.q = Q_VIRT_IMAGE_BASE;
  c.op = C_LOWER_BOUND;
  c.value = top.lo + 0x1000ul; /* above the top floor so it binds, below hi */
  c.conf = CONF_BRUTE;
  c.lineage_count = 1;
  c.id = 1;

  /* At the BRUTE floor the constraint is in scope, binds lo, and its confidence
   * rides onto the lo edge; the untouched hi keeps the axiom conf. */
  struct resolve_result r;
  estimate_resolve(Q_VIRT_IMAGE_BASE, CONF_BRUTE, &c, 1, &r);
  TH_CHECK(r.est.lo_binding == 1);
  TH_CHECK(r.est.lo_conf == CONF_BRUTE);
  TH_CHECK(r.est.hi_conf == CONF_PARSED);

  /* At a higher floor the sub-floor constraint is filtered out, so lo falls
   * back to the axiom top (unbound, CONF_PARSED) — a rule reading it sees an
   * axiom, not a phantom BRUTE edge. */
  struct resolve_result r2;
  estimate_resolve(Q_VIRT_IMAGE_BASE, CONF_INFERRED, &c, 1, &r2);
  TH_CHECK(r2.est.lo_binding == 0);
  TH_CHECK(r2.est.lo_conf == CONF_PARSED);
}

/* #2: likely is clamped INTO guaranteed at the report boundary, so the
 * likely ⊆ guaranteed invariant holds structurally — not merely "by
 * construction" assuming every rule is monotone in the observation set.
 * Whether what is left says more than guaranteed is not asked here. */
static void test_clamp_likely_window(void) {
  unsigned long lo = 0, hi = 0;
  /* Genuinely tighter on both sides -> reported unchanged. */
  TH_CHECK(kasld_clamp_likely_window(20, 80, 10, 100, &lo, &hi));
  TH_CHECK(lo == 20 && hi == 80);
  /* lo pokes below guaranteed -> clamped up to the guaranteed floor. */
  TH_CHECK(kasld_clamp_likely_window(5, 80, 10, 100, &lo, &hi));
  TH_CHECK(lo == 10 && hi == 80);
  /* hi pokes above guaranteed -> clamped down to the guaranteed ceiling. */
  TH_CHECK(kasld_clamp_likely_window(20, 200, 10, 100, &lo, &hi));
  TH_CHECK(lo == 20 && hi == 100);
  /* likely straddles guaranteed on both sides -> exactly guaranteed. */
  TH_CHECK(kasld_clamp_likely_window(5, 200, 10, 100, &lo, &hi));
  TH_CHECK(lo == 10 && hi == 100);
  /* Touching at one value is not disjoint: that value is left. */
  TH_CHECK(kasld_clamp_likely_window(100, 200, 10, 100, &lo, &hi));
  TH_CHECK(lo == 100 && hi == 100);
  /* Disjoint on either side -> dropped, and nothing is written. */
  lo = hi = 7;
  TH_CHECK(!kasld_clamp_likely_window(200, 300, 10, 100, &lo, &hi));
  TH_CHECK(!kasld_clamp_likely_window(1, 5, 10, 100, &lo, &hi));
  TH_CHECK(lo == 7 && hi == 7);
}

/* #3: the displayed concrete base is reconciled with the engine, so it can
 * never be a base the engine's verdicts rejected. */
static void test_reconcile_concrete_base(void) {
  static const struct {
    int have_raw;
    unsigned long raw, g_lo, g_hi;
    int have_likely;
    unsigned long l_lo, l_hi;
    int found;
    unsigned long base;
  } cases[] = {
      /* A sound (guaranteed) pin wins outright, even over a divergent raw pick.
       */
      {1, 0xdead, 0x1000, 0x1000, 1, 0x1000, 0x1000, 1, 0x1000},
      /* No sound pin, but likely pinned -> use the curation-aware likely pin.
       */
      {1, 0xdead, 0x1000, 0x9000, 1, 0x2000, 0x2000, 1, 0x2000},
      /* likely is a range and the raw pick lies inside -> kept (speculative
       * base). */
      {1, 0x3000, 0x1000, 0x9000, 1, 0x2000, 0x5000, 1, 0x3000},
      /* likely is a range and the raw pick is OUTSIDE it -> the engine excluded
       * it; suppress rather than surface a rejected base. */
      {1, 0x8000, 0x1000, 0x9000, 1, 0x2000, 0x5000, 0, 0},
      /* No likely window computed -> raw kept (only a sound pin could
       * override). */
      {1, 0x8000, 0x1000, 0x9000, 0, 0, 0, 1, 0x8000},
      /* No raw pick and no pin -> no base, which is not a base of 0. */
      {0, 0, 0, 0x9000, 1, 0, 0x5000, 0, 0},
      /* A base of 0, from each of the three. */
      {1, 0xdead, 0, 0, 1, 0, 0, 1, 0},
      {1, 0xdead, 0, 0x9000, 1, 0, 0, 1, 0},
      {1, 0, 0, 0x9000, 1, 0, 0x5000, 1, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    unsigned long base = 0xbad;
    TH_CHECK(kasld_reconcile_concrete_base(
                 cases[i].have_raw, cases[i].raw, cases[i].g_lo, cases[i].g_hi,
                 cases[i].have_likely, cases[i].l_lo, cases[i].l_hi,
                 &base) == cases[i].found);
    TH_CHECK(base == (cases[i].found ? cases[i].base : 0xbad));
  }
}

/* A test-local constraint rule that LIES about its emission count: it fills
 * the buffer with one valid harmless constraint and returns
 * ENGINE_RULE_MAX_EMIT + 1 — the engine should clamp the count to the cap
 * and set ENGINE_SAT_RULE_EMIT_OVERFLOW. The lie is the canonical way to
 * exercise the clamp from outside the engine: a rule that respects its buffer
 * can never return more than it was offered. */
static int sat_rule_lies_about_emit(const struct evidence_set *ev,
                                    const struct estimate *est,
                                    struct constraint *out, int out_max) {
  (void)ev;
  (void)est;
  if (out_max > 0) {
    memset(&out[0], 0, sizeof(out[0]));
    out[0].q = Q_VIRT_IMAGE_BASE;
    out[0].op = C_UPPER_BOUND;
    /* Vacuous upper bound (always-true on any address width). The test
     * asserts on the saturation flag, not on the resolved value, so any
     * non-bottom-forcing value works — and ULONG_MAX is width-portable
     * across 32-bit and 64-bit cross targets. */
    out[0].value = ULONG_MAX;
    out[0].conf = CONF_HEURISTIC;
    snprintf(out[0].origin, ORIGIN_LEN, "sat_lie");
  }
  return ENGINE_RULE_MAX_EMIT + 1; /* claim more than we filled */
}

static void test_engine_saturation_rule_emit_overflow(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {sat_rule_lies_about_emit};
  engine_run(&e, rules, 1);
  TH_CHECK(e.saturation & ENGINE_SAT_RULE_EMIT_OVERFLOW);
  /* Estimate remains sound: the one actually-filled constraint was
   * applied; everything else was clamped before reaching the store. */
  TH_CHECK(!estimate_is_bottom(&e.est[Q_VIRT_IMAGE_BASE],
                               &quantities[Q_VIRT_IMAGE_BASE]));
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= e.est[Q_VIRT_IMAGE_BASE].hi);
  TH_CHECK(e.n_constraints <= ENGINE_RULE_MAX_EMIT); /* clamp held */
}

/* A rule with more to say than it has room for, stopping where the buffer ends
 * as every rule does. */
static int want_exclusions;
static int emit_exclusions(const struct evidence_set *ev,
                           const struct estimate *est, struct constraint *out,
                           int out_max) {
  (void)ev;
  int n = 0;
  for (; n < want_exclusions && n < out_max; n++) {
    struct constraint *c = &out[n];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_EXCLUDE;
    c->value = est[Q_VIRT_IMAGE_BASE].lo + 0x10000ul * (unsigned long)(n + 1);
    c->value2 = c->value + 0xffful;
    c->conf = CONF_PARSED;
    snprintf(c->origin, ORIGIN_LEN, "emit_exclusions");
  }
  return n;
}

/* Claims a rule had no room for are reported, and a rule that exactly fills its
 * room has lost none. */
static void test_engine_reports_claims_a_rule_had_no_room_for(void) {
  static struct engine e;
  const rule_fn rules[] = {emit_exclusions};

  want_exclusions = ENGINE_RULE_MAX_EMIT;
  engine_init(&e);
  engine_run(&e, rules, 1);
  TH_CHECK(e.n_constraints == ENGINE_RULE_MAX_EMIT);
  TH_CHECK(!(e.saturation & ENGINE_SAT_RULE_EMIT_OVERFLOW));

  want_exclusions = ENGINE_RULE_MAX_EMIT + 8;
  engine_init(&e);
  engine_run(&e, rules, 1);
  TH_CHECK(e.n_constraints == ENGINE_RULE_MAX_EMIT);
  TH_CHECK(e.saturation & ENGINE_SAT_RULE_EMIT_OVERFLOW);
}

/* Verdict-rule sibling: lies about how many verdicts it produced. The
 * engine clamps and sets ENGINE_SAT_VRULE_EMIT_OVERFLOW. */
static int sat_vrule_lies_about_emit(const struct evidence_set *ev,
                                     struct verdict *out, int out_max) {
  (void)ev;
  if (out_max > 0) {
    memset(&out[0], 0, sizeof(out[0]));
    out[0].kind = V_INVALID;
    out[0].observation_id =
        0xffffffffu; /* stale id — verdict harmlessly ignored */
    snprintf(out[0].origin, ORIGIN_LEN, "sat_vlie");
  }
  return ENGINE_RULE_MAX_EMIT + 1; /* claim more than we filled */
}

static void test_engine_saturation_vrule_emit_overflow(void) {
  struct engine e;
  engine_init(&e);
  const verdict_fn vrules[] = {sat_vrule_lies_about_emit};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.saturation & ENGINE_SAT_VRULE_EMIT_OVERFLOW);
  /* All estimates remain at their honest tops (no constraint rules ran),
   * which is well-defined and non-bottom for every quantity. */
  for (int q = 0; q < Q__COUNT; q++)
    TH_CHECK(!estimate_is_bottom(&e.est[q], &quantities[q]));
}

/* Curation that keeps finding fresh rulings: invalidates every still-valid
 * observation it can see, up to the per-call emit cap. Curation runs to
 * fixpoint, so each round rules on the next batch until the verdict store is
 * full — the one saturation case that leaves an observation the engine ruled
 * invalid still readable by the constraint rules. */
static int sat_vrule_invalidates_all(const struct evidence_set *ev,
                                     struct verdict *out, int out_max) {
  int n = 0;
  for (int i = 0; i < ev->n_obs && n < out_max; i++) {
    if (!ev->obs[i].valid)
      continue;
    memset(&out[n], 0, sizeof(out[n]));
    out[n].kind = V_INVALID;
    out[n].observation_id = ev->obs[i].id;
    snprintf(out[n].origin, ORIGIN_LEN, "sat_vall");
    n++;
  }
  return n;
}

static void test_engine_saturation_verdicts_full(void) {
  static struct engine e; /* ~1.3 MiB: BSS, never the stack */
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  /* Comfortably more observations than the verdict store can hold rulings. */
  for (int i = 0; i < MAX_VERDICTS + 64; i++) {
    struct observation ob =
        mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, top.lo + 0x800000ul,
               SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
    evidence_add(&e.ev, &ob);
  }
  const verdict_fn vrules[] = {sat_vrule_invalidates_all};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.saturation & ENGINE_SAT_VERDICTS_FULL);
  /* Estimates stay well-defined; the bit reports that the run cannot be
   * trusted, it does not corrupt the lattice. */
  for (int q = 0; q < Q__COUNT; q++)
    TH_CHECK(!estimate_is_bottom(&e.est[q], &quantities[q]));
}

/* Curation that never settles: a fresh origin each call defeats the verdict
 * dedup, so every round looks like new information and the round cap is what
 * stops it. */
static int sat_vrule_never_settles(const struct evidence_set *ev,
                                   struct verdict *out, int out_max) {
  static int seq;
  (void)ev;
  if (out_max < 1)
    return 0;
  memset(&out[0], 0, sizeof(out[0]));
  out[0].kind = V_INVALID;
  out[0].observation_id = 0xffffffffu; /* stale id — harmlessly ignored */
  snprintf(out[0].origin, ORIGIN_LEN, "sat_vnew%d", seq++);
  return 1;
}

static void test_engine_saturation_curation_unsettled(void) {
  static struct engine e;
  engine_init(&e);
  const verdict_fn vrules[] = {sat_vrule_never_settles};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.saturation & ENGINE_SAT_CURATION_UNSETTLED);
  /* The round cap bounded it well inside the verdict store. */
  TH_CHECK(e.ev.n_verdicts <= ENGINE_MAX_CURATION_ROUNDS);
  TH_CHECK(!(e.saturation & ENGINE_SAT_VERDICTS_FULL));
}

/* Force ESTIMATE_MAX_CONFLICTS by feeding many contradictory low-confidence
 * constraints — each is rejected as bottom-forcing; once the conflict array
 * is full, ESTIMATE_SAT_CONFLICTS_FULL is set. */
static void test_engine_saturation_conflicts_full(void) {
  /* One high-priority lower bound + (ESTIMATE_MAX_CONFLICTS + 4) upper bounds
   * below it. Each upper bound forces bottom against the lower bound, gets
   * rejected; the conflict array fills at MAX_CONFLICTS and the rest set the
   * saturation flag.
   *
   * Bounds are derived from the quantity's own honest top so the test is
   * portable across every 32- and 64-bit arch (a hard-coded x86_64 layout
   * would truncate on 32-bit targets and miss the window). The saturation
   * logic is arch-neutral; only the values need to land inside the window. */
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  const unsigned long lb_val = top.lo + 0x10000ul;
  const unsigned long ub_base = top.lo + 0x1000ul; /* below lb_val */

  enum { N_CONFLICTING = ESTIMATE_MAX_CONFLICTS + 4 };
  struct constraint cs[1 + N_CONFLICTING];
  int n = 0;
  memset(&cs[n], 0, sizeof(cs[n]));
  cs[n].q = Q_VIRT_IMAGE_BASE;
  cs[n].op = C_LOWER_BOUND;
  cs[n].value = lb_val;
  cs[n].conf = CONF_PARSED; /* highest conf — accepted first */
  cs[n].id = (uint32_t)(n + 1);
  n++;
  for (int i = 0; i < N_CONFLICTING; i++) {
    memset(&cs[n], 0, sizeof(cs[n]));
    cs[n].q = Q_VIRT_IMAGE_BASE;
    cs[n].op = C_UPPER_BOUND;
    cs[n].value = ub_base - (unsigned long)i * 4ul; /* each below lb_val */
    cs[n].conf = CONF_HEURISTIC;
    cs[n].id = (uint32_t)(n + 1);
    n++;
  }
  struct resolve_result r;
  estimate_resolve(Q_VIRT_IMAGE_BASE, CONF_BRUTE, cs, n, &r);
  TH_CHECK(r.saturation & ESTIMATE_SAT_CONFLICTS_FULL);
  TH_CHECK(r.n_conflicts ==
           ESTIMATE_MAX_CONFLICTS); /* recorded up to the cap */
  /* Soundness: the lower bound was accepted; the conflicting upper bounds
   * were rejected; the resolved estimate carries the accepted lower bound
   * against the honest top. Must remain non-bottom with lo <= hi. */
  TH_CHECK(!estimate_is_bottom(&r.est, &quantities[Q_VIRT_IMAGE_BASE]));
  TH_CHECK(r.est.lo <= r.est.hi);
  TH_CHECK(r.est.lo >= lb_val);
}

/* ========================================================================
 * ceiling_from_image_size rule
 * ======================================================================== */

static struct observation mk_image_size(unsigned long bytes,
                                        enum kasld_confidence conf) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_SCALAR;
  o.scalar_fact = SF_IMAGE_SIZE_MIN;
  o.scalar_value = bytes;
  o.conf = conf;
  return o;
}

static unsigned long min_ul(unsigned long a, unsigned long b) {
  return a < b ? a : b;
}

static struct observation mk_scalar(enum kasld_scalar_fact fact,
                                    unsigned long value,
                                    enum kasld_confidence conf) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_SCALAR;
  o.scalar_fact = fact;
  o.scalar_value = value;
  o.conf = conf;
  return o;
}

static struct observation mk_constraint(enum kasld_quantity q,
                                        enum constraint_op op,
                                        unsigned long value,
                                        enum kasld_confidence conf) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_CONSTRAINT;
  o.c_quantity = q;
  o.c_op = op;
  o.scalar_value = value; /* OBS_CONSTRAINT reuses scalar_value as the bound */
  o.conf = conf;
  return o;
}

/* phys_ceiling_from_memtotal rule, decoupled arches only. */

/* MemTotal + an observed physical DRAM floor yield the aligned phys ceiling
 * phys_floor + MemTotal - 4MiB, matching the legacy plugin. */
static void test_phys_ceiling_from_memtotal(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  struct engine e;
  engine_init(&e);
  unsigned long mem = 0x40000000ul; /* 1 GiB */
  /* DRAM start relative to the arch's physical base (0 on x86_64, 2 GiB on
   * riscv64, ...), so the derived ceiling is a valid physical address on every
   * decoupled arch — not an x86_64-shaped literal. */
  unsigned long floor = (unsigned long)PHYS_OFFSET + 0x8000000ul;
  struct observation m = mk_scalar(SF_PHYS_MEMTOTAL, mem, CONF_PARSED);
  struct observation d = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, floor,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &m);
  evidence_add(&e.ev, &d);

  const rule_fn rules[] = {rule_phys_ceiling_from_memtotal};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  unsigned long ceiling = kasld_floor_phys_text_bound(
      floor + mem - KASLD_MIN_IMAGE_SIZE, (unsigned long)KASLR_PHYS_ALIGN);
  if (ceiling > (unsigned long)PHYS_MIN_ANY_CONFIG)
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
             min_ul(ceiling, top.hi)); /* fired */
  else
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
             top.hi); /* no better than the floor: inert */
#endif
}

/* When a REGION_RAM POS_TOP observation is available (proc_zoneinfo's
 * (start_pfn + spanned) emission), prefer the SPANNED DRAM extent over
 * MemTotal. On systems with large reserved regions inside DRAM, MemTotal
 * is substantially below the spanned extent and the kernel may sit
 * above the MemTotal-derived ceiling — the regression that arm64 EFI
 * hosts with >1 GiB of crashkernel/EFI-runtime reservations hit. */
static void test_phys_ceiling_prefers_dram_top_over_memtotal(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  struct engine e;
  engine_init(&e);
  const unsigned long P = (unsigned long)PHYS_OFFSET;
  /* Arm64-fixture-shaped numbers, scaled down so the spanned DRAM hi
   * stays under every decoupled arch's PHYS_PLAUSIBLE_MAX (the smallest
   * is riscv64 at PHYS_OFFSET + 4 GiB). Preserves the bug shape:
   * kernel sits above floor+memtotal but inside the spanned extent.
   *   memtotal      = 1.0 GiB (usable RAM)
   *   spanned DRAM  = 2.0 GiB (lots of reservations inside)
   *   actual kernel = 1.5 GiB above floor — would be rejected by
   *                   the MemTotal-only ceiling (floor + 1.0 GiB),
   *                   admitted by the dram_top ceiling (floor + 2.0 GiB).
   */
  const unsigned long memtotal = 0x40000000ul;          /* 1 GiB */
  const unsigned long floor = P + 0x40000000ul;         /* DRAM floor */
  const unsigned long top = floor + 0x80000000ul - 1ul; /* spanned DRAM hi */
  const unsigned long kernel_phys =
      floor + 0x60000000ul; /* above floor+memtotal */

  struct observation m = mk_scalar(SF_PHYS_MEMTOTAL, memtotal, CONF_PARSED);
  struct observation b = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, floor,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  /* mk_obs() does not populate o.hi; build the POS_TOP observation by
   * hand, matching the shape proc_zoneinfo emits (HI_SET only). */
  struct observation t;
  memset(&t, 0, sizeof(t));
  t.type = KASLD_TYPE_PHYS;
  t.region = REGION_RAM;
  t.hi = top;
  t.set_mask = HI_SET;
  t.pos = POS_TOP;
  t.conf = CONF_PARSED;
  evidence_add(&e.ev, &m);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &t);

  const rule_fn rules[] = {rule_phys_ceiling_from_memtotal};
  engine_run(&e, rules, 1);

  /* The dram_top-derived ceiling must admit kernel_phys; the MemTotal-
   * derived ceiling would have rejected it (floor + memtotal = floor +
   * 0x40000000 < kernel_phys = floor + 0x60000000). */
  TH_CHECK(kernel_phys <= e.est[Q_PHYS_IMAGE_BASE].hi);
#endif
}

/* Partial demotion: the MemTotal-contiguity FALLBACK is CONF_HEURISTIC, so it
 * caps the ceiling in the all-signals (likely) run but is out of scope at the
 * sound floor — a kernel above floor+MemTotal (reserved-region host) is not
 * excluded from the guaranteed window. */
static void test_phys_ceiling_memtotal_fallback_likely_only(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  struct engine e;
  engine_init(&e);
  unsigned long mem = 0x40000000ul; /* 1 GiB */
  unsigned long floor = (unsigned long)PHYS_OFFSET + 0x8000000ul;
  struct observation m = mk_scalar(SF_PHYS_MEMTOTAL, mem, CONF_PARSED);
  struct observation d = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, floor,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &m);
  evidence_add(&e.ev, &d);
  const rule_fn rules[] = {rule_phys_ceiling_from_memtotal};

  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  unsigned long ceiling = kasld_floor_phys_text_bound(
      floor + mem - KASLD_MIN_IMAGE_SIZE, (unsigned long)KASLR_PHYS_ALIGN);
  if (ceiling > (unsigned long)PHYS_MIN_ANY_CONFIG && ceiling < top.hi) {
    /* LIKELY: the convention fallback caps the ceiling. */
    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ceiling);
    /* GUARANTEED: below the sound floor, it does not cap. */
    e.ev.n_verdicts = 0;
    engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi);
  }
#endif
}

/* The SOUND dram_top path keeps observation confidence: its spanned-extent
 * ceiling binds even at the sound floor (it reaches the guaranteed window). */
static void test_phys_ceiling_dram_top_stays_guaranteed(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  struct engine e;
  engine_init(&e);
  const unsigned long P = (unsigned long)PHYS_OFFSET;
  const unsigned long floor = P + 0x40000000ul;
  const unsigned long top_dram = floor + 0x80000000ul - 1ul; /* spanned hi */
  struct observation b = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, floor,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation t;
  memset(&t, 0, sizeof(t));
  t.type = KASLD_TYPE_PHYS;
  t.region = REGION_RAM;
  t.hi = top_dram;
  t.set_mask = HI_SET;
  t.pos = POS_TOP;
  t.conf = CONF_PARSED;
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &t);
  const rule_fn rules[] = {rule_phys_ceiling_from_memtotal};

  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  unsigned long ceiling = kasld_floor_phys_text_bound(
      top_dram - KASLD_MIN_IMAGE_SIZE + 1ul, (unsigned long)KASLR_PHYS_ALIGN);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  if (ceiling > (unsigned long)PHYS_MIN_ANY_CONFIG && ceiling < top.hi)
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
             ceiling); /* sound: reaches guaranteed */
#endif
}

/* One observation of RAM up to and including `hi`, as proc_zoneinfo states it.
 */
static struct observation mk_ram_end(unsigned long hi) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.type = KASLD_TYPE_PHYS;
  o.region = REGION_RAM;
  o.hi = hi;
  o.set_mask = HI_SET;
  o.pos = POS_TOP;
  o.conf = CONF_PARSED;
  return o;
}

/* kasld_ram_top: a stated end of RAM is taken as it is. Without one the zones'
 * end answers, if the page size is known to turn it into an address. */
static void test_ram_top(void) {
  const unsigned long ps = (unsigned long)PAGE_SIZE_MAX;
  const unsigned long end_pfn = 0x2000ul;
  const struct observation pfn =
      mk_scalar(SF_PHYS_MAX_PFN, end_pfn, CONF_PARSED);
  const struct {
    struct observation obs[3];
    int n;
    unsigned long want;
    enum kasld_confidence conf;
    uint32_t src[2];
  } c[] = {
      {{pfn}, 1, 0, CONF_UNKNOWN, {0, 0}},
      {{mk_scalar(SF_PAGE_SIZE, ps, CONF_PARSED)}, 1, 0, CONF_UNKNOWN, {0, 0}},
      {{pfn, mk_scalar(SF_PAGE_SIZE, 3000ul, CONF_PARSED)},
       2,
       0,
       CONF_UNKNOWN,
       {0, 0}},
      {{pfn, mk_scalar(SF_PAGE_SIZE, ps, CONF_PARSED)},
       2,
       end_pfn * ps - 1,
       CONF_PARSED,
       {1, 2}},
      {{pfn, mk_scalar(SF_PAGE_SIZE, ps, CONF_HEURISTIC)},
       2,
       end_pfn * ps - 1,
       CONF_HEURISTIC,
       {1, 2}},
      /* More RAM than the word can address. */
      {{mk_scalar(SF_PHYS_MAX_PFN, ULONG_MAX / ps + 1, CONF_PARSED),
        mk_scalar(SF_PAGE_SIZE, ps, CONF_PARSED)},
       2,
       ULONG_MAX,
       CONF_PARSED,
       {1, 2}},
      /* A stated end wins, higher or lower. */
      {{pfn, mk_scalar(SF_PAGE_SIZE, ps, CONF_PARSED), mk_ram_end(0xfffful)},
       3,
       0xfffful,
       CONF_PARSED,
       {3, 0}},
  };
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
    static struct engine e;
    enum kasld_confidence conf = CONF_UNKNOWN;
    uint32_t src[2] = {9, 9};
    engine_init(&e);
    for (int k = 0; k < c[i].n; k++)
      evidence_add(&e.ev, &c[i].obs[k]);
    TH_CHECK(kasld_ram_top(&e.ev, &conf, src) == c[i].want);
    TH_CHECK(conf == c[i].conf);
    TH_CHECK(src[0] == c[i].src[0] && src[1] == c[i].src[1]);
  }

#if PAGE_SIZE_MIN != PAGE_SIZE_MAX
  /* Two sizes: the better known one, and neither where they are as good. */
  for (int tie = 0; tie < 2; tie++) {
    static struct engine e;
    enum kasld_confidence conf = CONF_UNKNOWN;
    uint32_t src[2];
    const struct observation small =
        mk_scalar(SF_PAGE_SIZE, (unsigned long)PAGE_SIZE_MIN,
                  tie ? CONF_PARSED : CONF_HEURISTIC);
    const struct observation big = mk_scalar(SF_PAGE_SIZE, ps, CONF_PARSED);
    engine_init(&e);
    evidence_add(&e.ev, &pfn);
    evidence_add(&e.ev, &small);
    evidence_add(&e.ev, &big);
    TH_CHECK(kasld_ram_top(&e.ev, &conf, src) == (tie ? 0 : end_pfn * ps - 1));
  }
#endif
}

/* The zones' end bounds the image as the same end stated outright does, and as
 * firmly as the page size is known. */
static void test_image_ceiling_from_the_zones(void) {
  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_phys_ceiling_from_memtotal,
                           rule_virt_ceiling_from_memtotal};
  const enum kasld_quantity q =
      TEXT_TRACKS_DIRECTMAP ? Q_VIRT_IMAGE_BASE : Q_PHYS_IMAGE_BASE;
  const unsigned long ps = (unsigned long)PAGE_SIZE_MAX;
  const unsigned long end = (unsigned long)PHYS_OFFSET + 0x10000000ul;
  struct estimate top;
  quantities[q].init_top(&top);

  enum { STATED, PROVEN_SIZE, LIKELY_SIZE, N };
  unsigned long hi[N];
  for (int i = 0; i < N; i++) {
    static struct engine e;
    engine_init(&e);
    struct observation f[] = {
        mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po_admissible(0), LO_SET,
               POS_BASE, CONF_PARSED),
        mk_scalar(SF_PHYS_MAX_PFN, end / ps, CONF_PARSED),
        mk_scalar(SF_PAGE_SIZE, ps,
                  i == LIKELY_SIZE ? CONF_HEURISTIC : CONF_PARSED),
    };
    if (i == STATED)
      f[1] = mk_ram_end(end - 1);
    for (size_t k = 0; k < sizeof(f) / sizeof(f[0]); k++)
      evidence_add(&e.ev, &f[k]);
    engine_run_full_floored(&e, CONF_INFERRED, rules, 3, NULL, 0);
    hi[i] = e.est[q].hi;
  }
  TH_CHECK(hi[PROVEN_SIZE] == hi[STATED]);
  TH_CHECK(hi[PROVEN_SIZE] < top.hi);
  TH_CHECK(hi[LIKELY_SIZE] == top.hi);
}

/* No DRAM observation: phys_floor falls back to PHYS_OFFSET and the ceiling
 * still resolves (proves the fallback path), except where the board alone
 * decides where RAM starts and the constant says nothing about it. */
static void test_phys_ceiling_no_dram_floor(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  struct engine e;
  engine_init(&e);
  unsigned long mem = 0x40000000ul;
  struct observation m = mk_scalar(SF_PHYS_MEMTOTAL, mem, CONF_PARSED);
  evidence_add(&e.ev, &m);

  const rule_fn rules[] = {rule_phys_ceiling_from_memtotal};
  engine_run(&e, rules, 1);

  unsigned long expect =
      kasld_floor_phys_text_bound(PHYS_OFFSET + mem - KASLD_MIN_IMAGE_SIZE,
                                  (unsigned long)KASLR_PHYS_ALIGN);
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_LOAD_ADDR
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  expect = top.hi;
#endif
  if (expect > PHYS_MIN_ANY_CONFIG)
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == expect);
#endif
}

/* A measured image size yields exactly the aligned ceiling
 * (WINDOW_MAX - size) rounded down to a slot — matching the legacy plugin. */
static void test_ceiling_from_image_size(void) {
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul; /* 16 MiB, well within the window */
  struct observation o = mk_image_size(ksize, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_ceiling_from_image_size};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  /* The ceiling is derived from the WIDE honest top (VIRT_TEXT_MAX_ANY_CONFIG),
   * not the raw 48-bit VIRT_TEXT_MAX_DEFAULT_CONFIG: on arm64 sub-48 VA_BITS
   * the true text base sits above the raw MAX, so a raw-MAX ceiling would
   * exclude it. The two are equal where the arch window already spans every
   * layout (x86_64), so this assertion is unchanged there and pins the arm64
   * fix. The rule floors through kasld_floor_virt_text_bound (residue-aware),
   * so match that. */
  unsigned long expect =
      min_ul(kasld_floor_virt_text_bound(VIRT_TEXT_MAX_ANY_CONFIG - ksize,
                                         KASLR_VIRT_ALIGN),
             top.hi);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi < top.hi); /* the rule actually fired */

#if !TEXT_TRACKS_DIRECTMAP
  /* The physical ceiling comes off PHYS_ADDR_TOP for the same reason: a ceiling
   * derived from PHYS_PLAUSIBLE_MAX would rest on where kernels are USUALLY
   * loaded, and this bound reaches the guaranteed window. The honest top is the
   * quantity's own, so the ceiling lands exactly one image below it. */
  struct estimate ptop;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  unsigned long pexpect =
      min_ul(kasld_floor_phys_text_bound(PHYS_ADDR_TOP - ksize,
                                         (unsigned long)KASLR_PHYS_ALIGN),
             ptop.hi);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == pexpect);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi < ptop.hi); /* the rule actually fired */
#endif
}

/* The exact init_size (larger than the under-estimate) yields a tighter, still
 * sound ceiling; ceiling_from_image_size takes the largest sound size. */
static void test_ceiling_prefers_exact_init_size(void) {
  struct engine e;
  engine_init(&e);
  unsigned long est_size = 0x1000000ul;  /* 16 MiB estimate (under) */
  unsigned long init_size = 0x3000000ul; /* 48 MiB exact (larger) */
  struct observation a = mk_scalar(SF_IMAGE_SIZE_MIN, est_size, CONF_PARSED);
  struct observation b = mk_scalar(SF_IMAGE_SIZE_MIN, init_size, CONF_PARSED);
  evidence_add(&e.ev, &a);
  evidence_add(&e.ev, &b);

  const rule_fn rules[] = {rule_ceiling_from_image_size};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long expect =
      min_ul(kasld_floor_virt_text_bound(VIRT_TEXT_MAX_ANY_CONFIG - init_size,
                                         KASLR_VIRT_ALIGN),
             top.hi);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect); /* exact init_size wins */
}

/* No image-size observation -> no ceiling constraint -> estimate stays at top.
 */
static void test_ceiling_no_evidence(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_ceiling_from_image_size};
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
}

/* An image larger than the whole window cannot constrain the base (soundness:
 * never emit a bound that would empty the range). */
static void test_ceiling_oversized_image(void) {
  struct engine e;
  engine_init(&e);
  struct observation o = mk_image_size(ULONG_MAX, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_ceiling_from_image_size};
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
}

/* dram_floor_bound rule: min phys DRAM -> a lower bound on the
 * kernel base (phys on decoupled arches, virt on coupled). */

/* A physical bound below the address a default build loads at still narrows the
 * window wherever the window starts lower than that: x86_64 admits a smaller
 * CONFIG_PHYSICAL_START, s390 loads near 0, and riscv64 loads into DRAM, which
 * some boards place below 0x80000000. */
static void test_phys_bounds_below_default_load_apply(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  const unsigned long grid = (unsigned long)KASLR_PHYS_ALIGN;
  const unsigned long mid =
      ((top.lo + (unsigned long)KERNEL_PHYS_DEFAULT) / 2) & ~(grid - 1);
  if (mid <= top.lo || mid >= (unsigned long)KERNEL_PHYS_DEFAULT)
    return; /* the window starts at the default load address */

  /* RAM that begins at mid. */
  struct engine e;
  engine_init(&e);
  struct observation lo =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, mid, LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &lo);
  const rule_fn floor_rule[] = {rule_dram_floor_bound};
  engine_run(&e, floor_rule, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == mid);

  /* RAM that ends where an image of the smallest size, loaded at mid, does. */
  engine_init(&e);
  struct observation hi =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, 0, HI_SET, POS_TOP, CONF_PARSED);
  hi.hi = mid + KASLD_MIN_IMAGE_SIZE - 1;
  evidence_add(&e.ev, &hi);
  const rule_fn top_rule[] = {rule_phys_ceiling_from_memtotal};
  engine_run(&e, top_rule, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == mid);

  /* An address inside the image. Those below 1 MiB are not taken for one. */
  if (mid >= 0x100000ul) {
    engine_init(&e);
    struct observation w = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, mid,
                                  SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
    w.sample = mid;
    evidence_add(&e.ev, &w);
    const rule_fn image_rule[] = {rule_kernel_image_phys_bound};
    engine_run(&e, image_rule, 1);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == mid);
  }
#endif
}

static void test_dram_floor_bound(void) {
  struct engine e;
  engine_init(&e);
  unsigned long floor = 0x40000000ul; /* DRAM starts at 1 GiB (QEMU virt) */
  struct observation d = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, floor,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &d);

  const rule_fn rules[] = {rule_dram_floor_bound};
  engine_run(&e, rules, 1);

#if PHYS_IMAGE_BASE_INDEPENDENT
  /* Physical floor: min DRAM rounded UP to a slot. */
  unsigned long expect =
      (floor + KASLR_PHYS_ALIGN - 1) & ~(KASLR_PHYS_ALIGN - 1);
  if (expect > PHYS_MIN_ANY_CONFIG) {
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == expect);
    struct estimate top;
    quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo >
             top.lo); /* the rule raised the floor */
  }
#else
  /* The other arches get no floor from this rule, and that is the
   * contract worth pinning: the floor a coupled text base does get follows from
   * the resolved linear-map base rather than from where DRAM begins, so
   * deriving it here would credit it to a DRAM witness that did not establish
   * it. Asserted as the rule's own answer.
   *
   * Deliberately NOT by re-deriving the untouched window from IMAGE_BASE_OFFSET
   * and the grain. Where the rule emits nothing the estimate is the honest top
   * by construction, so such a check compares the architecture against itself:
   * it passes for whatever the header currently says, and it moves whenever the
   * header moves. The previous form did exactly that, and its guard skipped the
   * comparison outright on any arch whose offset rounded away under the grain.
   */
  struct constraint probe[4];
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, probe, 4) == 0);
#endif

#if TEXT_TRACKS_DIRECTMAP
  /* The soundness property, which is about the estimate rather than the rule
   * and holds however the floor was arrived at: a LOWER bound on the text base
   * may never exceed the lowest text base the evidence still admits. This is
   * the failure the fixture exists for -- `pdram_lo - PHYS_OFFSET` is the
   * image's distance above the base only where the arch's PHYS_OFFSET is the
   * kernel's memstart, which on arm32 it is not (memstart is a runtime board
   * property; the header says 0), and adding it counted the DRAM base twice and
   * put the floor above the true text base on a 2G-split arm32 boot. */
  unsigned long po_lo = 0;
  quantity_window(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET], &po_lo, NULL);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <=
           po_lo + (unsigned long)IMAGE_BASE_OFFSET);
#endif
}

/* page_offset_text_floor: on a coupled arch the image sits inside the linear
 * map, so the LOWEST base the resolved window admits floors the text base. Pure
 * cross-quantity — no observation is needed, and none is supplied here. */
static void test_page_offset_text_floor(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_page_offset_text_floor};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
#if TEXT_TRACKS_DIRECTMAP
  unsigned long po_lo = 0;
  quantity_window(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET], &po_lo, NULL);
  unsigned long lowest_text = po_lo + (unsigned long)IMAGE_BASE_OFFSET;
  /* The property, not the arithmetic: a LOWER bound on the text base may never
   * exceed the lowest text base the evidence still admits. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= lowest_text);
  /* ...and it never widens the honest top. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= top.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi); /* floors only, no ceiling */
#else
  /* Decoupled: the image is randomised independently of the linear map and may
   * sit below it, so the rule must stay inert. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
#endif
}

/* The floor must never invert the interval: a lower bound is only emitted
 * when it stays below the resolved ceiling (engine guarantees non-bottom). */
static void test_dram_floor_no_dram(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_dram_floor_bound};
  engine_run(&e, rules, 1);
  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
           vtop.lo); /* no DRAM -> floor untouched */
}

/* dram_floor_bound MUST NOT treat a non-RAM dram-section observation
 * (initrd, vmcoreinfo, swiotlb, crashkernel, …) as a floor on the kernel
 * text. Those regions sit *inside* DRAM but say nothing about how far
 * below them DRAM extends; the kernel can legitimately be below. ppc64le
 * routinely loads text at phys 0 with the initrd at e.g. 0x2c90000 —
 * treating the initrd address as a phys-text floor excludes the truth.
 *
 * The test plants an initrd-only phys evidence set (no REGION_RAM
 * observation), runs dram_floor_bound in isolation, and asserts the
 * floor is NOT raised on either coupling axis. Widening the rule's
 * region filter back to is_phys_dram_region(...) would break this. */
static void test_dram_floor_ignores_non_ram_dram_regions(void) {
  struct engine e;
  engine_init(&e);
  /* High-address phys initrd — well above any plausible kernel-text floor.
   * If the rule incorrectly used this as a floor it would push
   * Q_PHYS_IMAGE_BASE.lo (decoupled) or Q_VIRT_IMAGE_BASE.lo (coupled) up to
   * around 0x40000000. */
  struct observation initrd =
      mk_obs(KASLD_TYPE_PHYS, REGION_INITRD, 0x40000000ul, LO_SET, POS_BASE,
             CONF_PARSED);
  evidence_add(&e.ev, &initrd);
  const rule_fn rules[] = {rule_dram_floor_bound};
  engine_run(&e, rules, 1);

  struct estimate vtop, ptop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  /* Both axes must remain at their honest tops — the rule emitted nothing. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == vtop.lo);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ptop.lo);
}

/* The lowest page any zone spans is a floor on the physical base by itself. The
 * smallest page size the architecture admits converts it, so the floor holds
 * whatever the page size is; an observed larger one gives a second floor that
 * is no more certain than the observation. */
static void test_dram_floor_from_lowest_zone(void) {
  const unsigned long ram = 0x40000000ul;
  const unsigned long pfn = ram / (unsigned long)PAGE_SIZE_MIN;
  struct observation z = mk_scalar(SF_PHYS_MIN_PFN, pfn, CONF_PARSED);
  struct constraint c[4];
  struct engine e;
  engine_init(&e);
  evidence_add(&e.ev, &z);
  const int n = rule_dram_floor_bound(&e.ev, e.est, c, 4);

#if PHYS_IMAGE_BASE_INDEPENDENT
  const rule_fn rules[] = {rule_dram_floor_bound};
  const unsigned long align = (unsigned long)KASLR_PHYS_ALIGN;
  TH_CHECK(n == 1);
  TH_CHECK(c[0].q == Q_PHYS_IMAGE_BASE && c[0].op == C_LOWER_BOUND);
  TH_CHECK(c[0].value == ((ram + align - 1) & ~(align - 1)));
  TH_CHECK(c[0].conf == CONF_PARSED);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == c[0].value);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 0) == 0);

  /* RAM stated to begin elsewhere: each source gives its own floor, and the
   * higher one bounds the window. */
  struct observation below = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, ram / 2,
                                    LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &below);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 4) == 2);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 1) == 1);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ((ram + align - 1) & ~(align - 1)));

  /* RAM that begins inside a slot: the first slot in it is the next one. */
  engine_init(&e);
  z = mk_scalar(SF_PHYS_MIN_PFN, pfn + 1, CONF_PARSED);
  evidence_add(&e.ev, &z);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 4) == 1);
  TH_CHECK(c[0].value == ((ram + align - 1) & ~(align - 1)) + align);

  /* Page 0 is an ordinary place for RAM to begin, and bounds nothing. */
  engine_init(&e);
  z = mk_scalar(SF_PHYS_MIN_PFN, 0, CONF_PARSED);
  evidence_add(&e.ev, &z);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 4) == 0);

  /* An address the word cannot hold, whose low part is an ordinary one, and an
   * address with no slot above it. */
  engine_init(&e);
  z = mk_scalar(SF_PHYS_MIN_PFN,
                ULONG_MAX / (unsigned long)PAGE_SIZE_MIN + 1 + pfn,
                CONF_PARSED);
  evidence_add(&e.ev, &z);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 4) == 0);
  engine_init(&e);
  z = mk_scalar(SF_PHYS_MIN_PFN, ULONG_MAX / (unsigned long)PAGE_SIZE_MIN,
                CONF_PARSED);
  evidence_add(&e.ev, &z);
  TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 4) == 0);

#if !PAGE_SIZE_KNOWN_AT_BUILD
  const enum kasld_confidence grades[] = {CONF_PARSED, CONF_HEURISTIC};
  const unsigned long ps = (unsigned long)PAGE_SIZE_MIN * 4;
  for (int i = 0; i < 2; i++) {
    engine_init(&e);
    z = mk_scalar(SF_PHYS_MIN_PFN, pfn, CONF_PARSED);
    struct observation p = mk_scalar(SF_PAGE_SIZE, ps, grades[i]);
    evidence_add(&e.ev, &z);
    evidence_add(&e.ev, &p);
    TH_CHECK(rule_dram_floor_bound(&e.ev, e.est, c, 4) == 2);
    TH_CHECK(c[0].value == ((ram + align - 1) & ~(align - 1)));
    TH_CHECK(c[0].conf == CONF_PARSED);
    TH_CHECK(c[1].value == ((pfn * ps + align - 1) & ~(align - 1)));
    TH_CHECK(c[1].conf == grades[i]);
    TH_CHECK(c[1].lineage_count == 2);
  }
#endif
#else
  /* The floor under a coupled text base is not where RAM begins. */
  TH_CHECK(n == 0);
#endif
}

/* page_offset_from_landmark rule. */

/* Pick a landmark inside Q_PAGE_OFFSET's window. A fixed +1 GiB overflowed
 * on arches where top.lo sits high in a 32-bit address space (ppc32:
 * 0xc0000000 + 0x40000000 wraps to 0). Scale by the actual window so the
 * landmark always lands strictly inside on every arch / width. */
static unsigned long po_window_bump(const struct estimate *top) {
  unsigned long window = po_hi(top) - po_lo(top);
  unsigned long bump = window / 4;
  if (bump > 0x40000000ul)
    bump = 0x40000000ul;
  if (bump < 0x10000ul)
    bump = 0x10000ul;
  return bump;
}

/* A single landmark pins Q_PAGE_OFFSET to its value. */
static void test_page_offset_pin(void) {
  struct engine e;
  engine_init(&e);
  unsigned long val = po_admissible(0);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, val,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_page_offset_from_landmark};
  engine_run(&e, rules, 1);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == val);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == val);
}

/* The base can be 0: an s390 kernel that does not randomize its identity
 * mapping has it there. */
static void test_page_offset_pin_at_zero(void) {
#if defined(__s390x__)
  struct engine e;
  engine_init(&e);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, 0, LO_SET,
                                POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_page_offset_from_landmark};
  engine_run(&e, rules, 1);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0);
#endif
}

/* Conflicting landmarks: the stronger-confidence one wins; the contradicting
 * weaker one is skipped (would invert the interval). */
static void test_page_offset_conflict(void) {
  struct engine e;
  engine_init(&e);
  /* Two bases the architecture admits. Where it admits only one there are no
   * conflicting landmarks to have, so the fixture reports that instead. */
  unsigned long strong = po_admissible(0);
  unsigned long weak = po_admissible(1);
  if (po_is_fixed())
    return;
  struct observation a = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, strong,
                                LO_SET, POS_BASE, CONF_PARSED);
  struct observation b = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, weak,
                                LO_SET, POS_BASE, CONF_HEURISTIC);
  evidence_add(&e.ev, &a);
  evidence_add(&e.ev, &b);

  const rule_fn rules[] = {rule_page_offset_from_landmark};
  engine_run(&e, rules, 1);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == strong); /* parsed beats heuristic */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == strong);
  /* The rejected weaker landmark is retained as a conflict for --verbose
   * explainability (render/diagnostics.c), not silently dropped. Both
   * `strong` and `weak` come from po_admissible(), which returns two DISTINCT
   * bases the architecture admits on every arch — so the contradiction fires
   * uniformly across widths and never degenerates into one value contradicting
   * itself. */
  TH_CHECK(e.n_conflicts[Q_PAGE_OFFSET] >= 1);
}

/* No landmark: virt_page_offset stays at its honest VAS-window top. */
static void test_page_offset_none(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_page_offset_from_landmark};
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
}

/* virt_ceiling_from_memtotal (coupled arches): cross-quantity rule. */

/* page_offset_from_landmark pins Q_PAGE_OFFSET, then (on a coupled arch)
 * virt_ceiling_from_memtotal reads that pinned value to bound Q_VIRT_IMAGE_BASE
 * — exercising cross-quantity dependency through the fixpoint loop. On a
 * decoupled arch (e.g. the x86_64 host) the coupled rule is inert. */
static void test_virt_ceiling_from_memtotal(void) {
  struct engine e;
  engine_init(&e);
  unsigned long mem = 0x40000000ul;
  struct observation m = mk_scalar(SF_PHYS_MEMTOTAL, mem, CONF_PARSED);
  evidence_add(&e.ev, &m);

  /* A landmark the architecture actually admits. The earlier form scaled an
   * offset off the window's floor, which cannot work where Q_PAGE_OFFSET is a
   * finite set: an arbitrary address inside the window is still not one of the
   * candidates, so the landmark would empty the estimate rather than pin it. */
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);
  struct observation d = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, PHYS_OFFSET,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &d);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_virt_ceiling_from_memtotal};
  engine_run(&e, rules, 2);

  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po); /* landmark pinned it */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po);

  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if !TEXT_TRACKS_DIRECTMAP
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
           vtop.hi); /* coupled rule inert here */
#else
  /* phys_floor == PHYS_OFFSET so the offset term is zero. */
  unsigned long expect = kasld_floor_virt_text_bound(
      po + mem - KASLD_MIN_IMAGE_SIZE + IMAGE_BASE_OFFSET, KASLR_VIRT_ALIGN);
  if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
#endif
}

/* The preferred path: a RAM extent, whose end is the address of the last byte.
 * The highest base that fits is one past that byte less the image size. */
static void test_virt_ceiling_from_ram_extent(void) {
  struct engine e;
  engine_init(&e);
  unsigned long dram_end = PHYS_OFFSET + 0x40000000ul; /* 1 GiB of RAM */
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);

  struct observation ram;
  memset(&ram, 0, sizeof(ram));
  ram.value_kind = OBS_ADDRESS;
  ram.type = KASLD_TYPE_PHYS;
  ram.region = REGION_RAM;
  ram.hi = dram_end - 1;
  ram.set_mask = HI_SET;
  ram.conf = CONF_PARSED;
  evidence_add(&e.ev, &ram);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_virt_ceiling_from_memtotal};
  engine_run(&e, rules, 2);

  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if !TEXT_TRACKS_DIRECTMAP
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi); /* inert on decoupled */
#else
  unsigned long expect = kasld_floor_virt_text_bound(
      ((dram_end - KASLD_MIN_IMAGE_SIZE) - PHYS_OFFSET) + po +
          IMAGE_BASE_OFFSET,
      KASLR_VIRT_ALIGN);
  if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
#endif
}

/* phys_bits_ceiling: CPU physical-address-width ceiling. */

static void test_phys_bits_ceiling(void) {
  /* Models a 46-bit physical-address width: `1UL << 46` is undefined on a
   * 32-bit `unsigned long`, and a 32-bit kernel never has a PA width that wide.
   * Runs on 64-bit (both the decoupled and the coupled mips64/ppc64/loongarch64
   * branches); skipped on 32-bit. */
#if __SIZEOF_LONG__ >= 8
  struct engine e;
  engine_init(&e);
  int bits = 46; /* common x86_64 guest PA width */
  struct observation o =
      mk_scalar(SF_PHYS_ADDR_BITS, (unsigned long)bits, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_phys_bits_ceiling};
  engine_run(&e, rules, 1);

#if !TEXT_TRACKS_DIRECTMAP
  unsigned long expect = kasld_floor_phys_text_bound(
      (1UL << bits) - KASLD_MIN_IMAGE_SIZE, (unsigned long)KASLR_PHYS_ALIGN);
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  if (expect > PHYS_MIN_ANY_CONFIG && expect < top.hi)
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == expect);
#else
  unsigned long expect = kasld_floor_virt_text_bound(
      PAGE_OFFSET + IMAGE_BASE_OFFSET + ((1UL << bits) - KASLD_MIN_IMAGE_SIZE) -
          PHYS_OFFSET,
      (unsigned long)KASLR_VIRT_ALIGN);
  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
#endif
#endif /* __SIZEOF_LONG__ >= 8 */
}

/* Field absent (other arches) -> no constraint. */
static void test_phys_bits_absent(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_phys_bits_ceiling};
  engine_run(&e, rules, 1);
  struct estimate ptop;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ptop.hi);
}

/* dram_ceiling (coupled): top-of-RAM ceiling, cross-quantity. */

static void test_dram_ceiling(void) {
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul;                   /* 16 MiB image */
  unsigned long dram_end = PHYS_OFFSET + 0x40000000ul; /* 1 GiB of RAM */
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);

  /* A base the architecture admits. Scaling an offset off the window floor
   * cannot work where the architecture fixes the linear-map base: the bracket
   * holds one value, so anything offset from it is outside the window and the
   * landmark below would fail to pin it. */
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);

  struct observation ram;
  memset(&ram, 0, sizeof(ram));
  ram.value_kind = OBS_ADDRESS;
  ram.type = KASLD_TYPE_PHYS;
  ram.region = REGION_RAM;
  ram.hi = dram_end - 1; /* the last byte of RAM */
  ram.set_mask = HI_SET;
  ram.conf = CONF_PARSED;
  evidence_add(&e.ev, &ram);

  const rule_fn rules[] = {rule_page_offset_from_landmark, rule_dram_ceiling};
  engine_run(&e, rules, 2);

  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if !TEXT_TRACKS_DIRECTMAP
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi); /* inert on decoupled */
#else
  unsigned long expect = kasld_floor_virt_text_bound(
      ((dram_end - ksize) - PHYS_OFFSET) + po + IMAGE_BASE_OFFSET,
      KASLR_VIRT_ALIGN);
  if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
#endif
}

/* Regression: dram_ceiling's phys->virt projection must not wrap on 32-bit
 * highmem. A DRAM top in highmem projects above the 32-bit address space, so
 * page_offset + phys_span overflows to a phantom-low ceiling that would exclude
 * the true (higher) text base. The rule must emit no such ceiling. Mirrors the
 * guard virt_ceiling_from_memtotal carries; a no-op on 64-bit / decoupled. */
static void test_dram_ceiling_no_highmem_wrap(void) {
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul;
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);

  struct estimate potop, vtop;
  quantities[Q_PAGE_OFFSET].init_top(&potop);
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  unsigned long po = po_hi(&potop); /* pin page_offset high in its window */
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);

  /* Choose a highmem DRAM top whose phys->virt projection wraps a 32-bit
   * unsigned long to a phantom ceiling `target` inside
   * (VIRT_TEXT_MIN_DEFAULT_CONFIG, vtop.hi): above the rule's low-ceiling
   * self-reject, below the honest top so a buggy cap would visibly lower it.
   * Unsigned arithmetic is well-defined; the values are unused on 64-bit /
   * decoupled builds. */
  unsigned long vmin = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;
  unsigned long target = vmin + (vtop.hi - vmin) / 2;
  unsigned long phys_span = target - po - (unsigned long)IMAGE_BASE_OFFSET;
  unsigned long dram_end = (unsigned long)PHYS_OFFSET + ksize + phys_span;
  struct observation ram;
  memset(&ram, 0, sizeof(ram));
  ram.value_kind = OBS_ADDRESS;
  ram.type = KASLD_TYPE_PHYS;
  ram.region = REGION_RAM;
  ram.hi = dram_end - 1;
  ram.set_mask = HI_SET;
  ram.conf = CONF_PARSED;
  evidence_add(&e.ev, &ram);

  const rule_fn rules[] = {rule_page_offset_from_landmark, rule_dram_ceiling};
  engine_run(&e, rules, 2);

#if TEXT_TRACKS_DIRECTMAP && __SIZEOF_LONG__ == 4
  /* Assert only when the construction genuinely wraps in-band (needs vmin < po,
   * i.e. a text-min floor below this split's page_offset — e.g. i686's
   * multi-VMSPLIT window; arches where vmin ~= po produce no in-band wrap and
   * skip). When it wraps, the rule must stay inert and leave the honest ceiling
   * untouched; pre-fix it capped it at the wrapped `target` < vtop.hi. */
  int wrapped = phys_span > ULONG_MAX - po - (unsigned long)IMAGE_BASE_OFFSET;
  if (wrapped && po_lo(&e.est[Q_PAGE_OFFSET]) == po_hi(&e.est[Q_PAGE_OFFSET]) &&
      po_lo(&e.est[Q_PAGE_OFFSET]) == po)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#else
  (void)e;
  (void)vtop;
#endif
}

/* coupling_validate: a curation/verdict rule. Exercises the engine's
 * verdict path (emit verdict -> evidence_resolve -> observation invalidated).
 */

static void test_coupling_validate(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  /* DIRECTMAP at/above VIRT_TEXT_PLAUSIBLE_MIN is misclassified -> invalidated.
   */
  struct observation bad = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP,
                                  VIRT_TEXT_PLAUSIBLE_MIN + 0x1000ul,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  uint32_t bid = evidence_add(&e.ev, &bad);
  /* A legitimate directmap address below VIRT_TEXT_PLAUSIBLE_MIN stays valid.
   */
  struct observation ok = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP,
                                 VIRT_TEXT_PLAUSIBLE_MIN - 0x1000000ul,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  uint32_t okid = evidence_add(&e.ev, &ok);

  const verdict_fn vrules[] = {rule_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);

  int saw_bad = 0, saw_ok = 0;
  for (int i = 0; i < e.ev.n_obs; i++) {
    if (e.ev.obs[i].id == bid) {
      TH_CHECK(e.ev.obs[i].valid == 0); /* curated out */
      saw_bad = 1;
    }
    if (e.ev.obs[i].id == okid) {
      TH_CHECK(e.ev.obs[i].valid == 1); /* untouched */
      saw_ok = 1;
    }
  }
  TH_CHECK(saw_bad && saw_ok);
#endif
}

/* text_cluster_filter: set-based curation — invalidate VIRT outliers
 * far from the cluster median, keep the cluster. */

static void test_text_cluster_filter(void) {
  /* Models a 64-bit kernel-text base with a 2 GiB-distant outlier; neither the
   * base nor base+2 GiB fits a 32-bit `unsigned long`. The cluster-curation
   * logic itself is width-independent and covered on 64-bit. */
#if __SIZEOF_LONG__ >= 8
  struct engine e;
  engine_init(&e);
  /* A tight cluster of 5 text leaks + 1 far outlier. */
  unsigned long base = 0xffffffff81000000ul;
  uint32_t cid[5], oid;
  for (int i = 0; i < 5; i++) {
    struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT,
                                  base + (unsigned long)i * 0x1000ul,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
    cid[i] = evidence_add(&e.ev, &o);
  }
  struct observation outlier =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, base + 0x80000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED); /* 2 GiB away */
  oid = evidence_add(&e.ev, &outlier);

  const verdict_fn vrules[] = {rule_text_cluster_filter};
  engine_run_full(&e, NULL, 0, vrules, 1);

  for (int i = 0; i < e.ev.n_obs; i++) {
    if (e.ev.obs[i].id == oid)
      TH_CHECK(e.ev.obs[i].valid == 0); /* outlier curated out */
    for (int k = 0; k < 5; k++)
      if (e.ev.obs[i].id == cid[k])
        TH_CHECK(e.ev.obs[i].valid == 1); /* cluster kept */
  }
#endif /* __SIZEOF_LONG__ >= 8 */
}

/* Regression: the text-cluster curator must NOT touch non-text virtual regions.
 * A direct-map leak legitimately sits terabytes below the kernel-text cluster;
 * before the region scope it was judged an "outlier" and invalidated once
 * enough text leaks formed a cluster, silently collapsing Q_PAGE_OFFSET. */
static void test_text_cluster_filter_spares_directmap(void) {
#if __SIZEOF_LONG__ >= 8
  struct engine e;
  engine_init(&e);
  unsigned long base = 0xffffffff81000000ul; /* kernel-text cluster */
  uint32_t cid[5], dmid;
  for (int i = 0; i < 5; i++) {
    struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT,
                                  base + (unsigned long)i * 0x1000ul,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
    cid[i] = evidence_add(&e.ev, &o);
  }
  /* A directmap leak ~116 TiB below the text median — a text-region outlier by
   * distance, but a correctly-tagged directmap observation. */
  struct observation dmap =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, 0xffff888000000000ul, LO_SET,
             POS_BASE, CONF_TIMING);
  dmid = evidence_add(&e.ev, &dmap);

  const verdict_fn vrules[] = {rule_text_cluster_filter};
  engine_run_full(&e, NULL, 0, vrules, 1);

  for (int i = 0; i < e.ev.n_obs; i++) {
    if (e.ev.obs[i].id == dmid)
      TH_CHECK(e.ev.obs[i].valid ==
               1); /* directmap exempt — not a text claim */
    for (int k = 0; k < 5; k++)
      if (e.ev.obs[i].id == cid[k])
        TH_CHECK(e.ev.obs[i].valid == 1); /* text cluster untouched */
  }
#endif /* __SIZEOF_LONG__ >= 8 */
}

/* initrd_phys_exclude: a C_EXCLUDE rule — carves the initrd
 * forbidden zone out of Q_PHYS_IMAGE_BASE's candidate set. */

static void test_initrd_phys_exclude(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul;                 /* 16 MiB image */
  unsigned long istart = PHYS_OFFSET + 0x10000000ul; /* initrd at +256 MiB */
  unsigned long iend = istart + 0x1000000ul;         /* 16 MiB initrd */
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);
  struct observation initrd;
  memset(&initrd, 0, sizeof(initrd));
  initrd.value_kind = OBS_ADDRESS;
  initrd.type = KASLD_TYPE_PHYS;
  initrd.region = REGION_INITRD;
  initrd.lo = istart;
  initrd.hi = iend;
  initrd.set_mask = LO_SET | HI_SET;
  initrd.conf = CONF_PARSED;
  evidence_add(&e.ev, &initrd);

  const rule_fn rules[] = {rule_initrd_phys_exclude};
  engine_run(&e, rules, 1);

  /* A C_EXCLUDE constraint on Q_PHYS_IMAGE_BASE was emitted, and both its
   * edges are tight. A base one below the band puts the image's last byte at
   * istart - 1, flush under the initrd but not inside it, so that base stays
   * legal; a base at iend puts the image's first byte on the initrd's last, so
   * the band must reach it. An edge off by one either forbids a placement the
   * kernel can make or admits one it cannot. */
  const struct constraint *hole = NULL;
  for (int i = 0; i < e.n_constraints; i++)
    if (e.constraints[i].q == Q_PHYS_IMAGE_BASE &&
        e.constraints[i].op == C_EXCLUDE)
      hole = &e.constraints[i];
  TH_CHECK(hole);
  TH_CHECK(hole->value == istart - ksize + 1);
  TH_CHECK(hole->value2 == iend);

  /* The hole is interior (edges unchanged) but removes candidate positions:
   * slots with the carved hole < slots over the bare interval. */
  const struct estimate *est = &e.est[Q_PHYS_IMAGE_BASE];
  unsigned long with =
      quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, e.constraints,
                     e.n_constraints, KASLR_PHYS_ALIGN);
  unsigned long bare = quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, NULL,
                                      0, KASLR_PHYS_ALIGN);
  TH_CHECK(with < bare);
#endif
}

/* cmdline_phys_exclude: the kernel placement code refuses to overlap the
 * bootloader cmdline buffer, so its phys range is a forbidden band in
 * Q_PHYS_IMAGE_BASE — same C_EXCLUDE mechanism as the initrd hole. */

static void test_cmdline_phys_exclude(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul;                 /* 16 MiB image */
  unsigned long cstart = PHYS_OFFSET + 0x10000000ul; /* cmdline at +256 MiB */
  unsigned long cend = cstart + 0x800ul - 1;         /* 2 KiB cmdline */
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);
  struct observation cmdline;
  memset(&cmdline, 0, sizeof(cmdline));
  cmdline.value_kind = OBS_ADDRESS;
  cmdline.type = KASLD_TYPE_PHYS;
  cmdline.region = REGION_CMDLINE;
  cmdline.lo = cstart;
  cmdline.hi = cend;
  cmdline.set_mask = LO_SET | HI_SET;
  cmdline.conf = CONF_PARSED;
  evidence_add(&e.ev, &cmdline);

  const rule_fn rules[] = {rule_cmdline_phys_exclude};
  engine_run(&e, rules, 1);

  int found = 0;
  for (int i = 0; i < e.n_constraints; i++)
    if (e.constraints[i].q == Q_PHYS_IMAGE_BASE &&
        e.constraints[i].op == C_EXCLUDE)
      found = 1;
  TH_CHECK(found);

  /* Interior hole: edges unchanged, hole-aware slot count strictly smaller. */
  const struct estimate *est = &e.est[Q_PHYS_IMAGE_BASE];
  unsigned long with =
      quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, e.constraints,
                     e.n_constraints, KASLR_PHYS_ALIGN);
  unsigned long bare = quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, NULL,
                                      0, KASLR_PHYS_ALIGN);
  TH_CHECK(with < bare);
#endif
}

/* phys_reservation_exclude: a leaked extent of a region the kernel image can't
 * occupy (crashkernel, MMIO, ...) carves a forbidden band out of the candidate
 * set; a plain-RAM extent of the same shape does NOT. */

__attribute__((unused)) static const struct constraint *
find_phys_exclude(const struct engine *e) {
  for (int i = 0; i < e->n_constraints; i++)
    if (e->constraints[i].q == Q_PHYS_IMAGE_BASE &&
        e->constraints[i].op == C_EXCLUDE)
      return &e->constraints[i];
  return NULL;
}

__attribute__((unused)) static int has_phys_exclude(const struct engine *e) {
  return find_phys_exclude(e) != NULL;
}

static void test_phys_reservation_exclude(void) {
#if !TEXT_TRACKS_DIRECTMAP
  const rule_fn rules[] = {rule_phys_reservation_exclude};
  unsigned long ksize = 0x1000000ul;                 /* 16 MiB image */
  unsigned long rstart = PHYS_OFFSET + 0x10000000ul; /* reserved at +256 MiB */
  unsigned long rend = rstart + 0x4000000ul;         /* 64 MiB */

  /* Positive: a crashkernel extent carves a hole; slot count drops.
   * static: struct engine is ~1.3 MiB and this test stacks two; engine_init()
   * fully resets each before use, so reuse is safe. */
  static struct engine e;
  engine_init(&e);
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);
  struct observation crash;
  memset(&crash, 0, sizeof(crash));
  crash.value_kind = OBS_ADDRESS;
  crash.type = KASLD_TYPE_PHYS;
  crash.region = REGION_CRASHKERNEL;
  crash.lo = rstart;
  crash.hi = rend;
  crash.set_mask = LO_SET | HI_SET;
  crash.conf = CONF_PARSED;
  evidence_add(&e.ev, &crash);
  engine_run(&e, rules, 1);
  /* Both edges tight, as the initrd band's are, except for the ends of the
   * image the kernel may have left free: a reservation can cover those. */
  const struct constraint *hole = find_phys_exclude(&e);
  TH_CHECK(hole);
  TH_CHECK(hole->value == rstart - (ksize - IMAGE_TAIL_UNRESERVED_MAX) + 1);
  TH_CHECK(hole->value2 == rend - IMAGE_HEAD_UNRESERVED_MAX);
  const struct estimate *est = &e.est[Q_PHYS_IMAGE_BASE];
  TH_CHECK(quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, e.constraints,
                          e.n_constraints, KASLR_PHYS_ALIGN) <
           quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, NULL, 0,
                          KASLR_PHYS_ALIGN));

  /* Negative: a DRAM carve-out emits no exclude. The address is DRAM, but it
   * was placed at a fixed address by the blob or handed out by a driver, so
   * nothing establishes the image avoided it -- a device-tree /reserved-memory
   * `reg` overlapping the image is merged silently by memblock_reserve(), and
   * a late allocation can sit in the __init pages free_initmem() released,
   * inside the very span this exclusion subtracts. Emitting a band here is
   * what carves the true base out of the guaranteed window. */
  static struct engine ec;
  engine_init(&ec);
  struct observation isc = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&ec.ev, &isc);
  struct observation carve = crash;
  carve.region = REGION_DRAM_CARVEOUT;
  evidence_add(&ec.ev, &carve);
  engine_run(&ec, rules, 1);
  TH_CHECK(!find_phys_exclude(&ec));
  /* Still a DRAM landmark, so it must remain usable to the DRAM bounds. */
  TH_CHECK(is_phys_dram_region(REGION_DRAM_CARVEOUT));

  /* Negative: a NON-forbidden region (plain RAM) emits no exclude — the image
   * CAN live in RAM. */
  static struct engine e2;
  engine_init(&e2);
  struct observation is2 = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e2.ev, &is2);
  struct observation ram = crash;
  ram.region = REGION_RAM;
  evidence_add(&e2.ev, &ram);
  engine_run(&e2, rules, 1);
  TH_CHECK(!has_phys_exclude(&e2));

  /* Bridge: the exact init_size, emitted as SF_IMAGE_SIZE_MIN, alone — with no
   * other size fact — still drives the exclusion via evidence_image_size_min().
   */
  static struct engine e3;
  engine_init(&e3);
  struct observation init = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e3.ev, &init);
  struct observation crash3 = crash;
  evidence_add(&e3.ev, &crash3);
  engine_run(&e3, rules, 1);
  TH_CHECK(has_phys_exclude(&e3));
#endif
}

#if !TEXT_TRACKS_DIRECTMAP
#define RESV_UNIT 0x100000ul
#define RESV_IMAGE (16 * RESV_UNIT)

/* Evidence holding an image size and no region yet. */
static void resv_init(struct evidence_set *ev) {
  evidence_init(ev);
  struct observation size =
      mk_scalar(SF_IMAGE_SIZE_MIN, RESV_IMAGE, CONF_PARSED);
  evidence_add(ev, &size);
}

static void resv_add(struct evidence_set *ev, enum kasld_region region,
                     unsigned long lo, unsigned long hi,
                     enum kasld_confidence conf) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_ADDRESS;
  o.type = KASLD_TYPE_PHYS;
  o.region = region;
  o.lo = lo;
  o.hi = hi;
  o.set_mask = LO_SET | HI_SET;
  o.conf = conf;
  evidence_add(ev, &o);
}

/* The bytes a region may cover at each end of an image. */
static void resv_ends(enum kasld_region region, unsigned long *head,
                      unsigned long *tail) {
  *head = *tail = 0;
  if (region == REGION_CRASHKERNEL || region == REGION_SWIOTLB ||
      region == REGION_RESERVED_MEM) {
    *head = IMAGE_HEAD_UNRESERVED_MAX;
    *tail = IMAGE_TAIL_UNRESERVED_MAX;
  }
}

/* Is `base` ruled out at `floor` by a region taken on its own? */
static int resv_forbids(const struct evidence_set *ev, unsigned long base,
                        enum kasld_confidence floor) {
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (o->value_kind != OBS_ADDRESS || o->conf < floor)
      continue;
    unsigned long head, tail;
    resv_ends(o->region, &head, &tail);
    const unsigned long first = base + head;
    const unsigned long last = base + RESV_IMAGE - tail - 1;
    if (first <= o->hi && last >= o->lo)
      return 1;
  }
  return 0;
}

static int resv_excludes(const struct constraint *cs, int n, unsigned long base,
                         enum kasld_confidence floor) {
  for (int i = 0; i < n; i++)
    if (cs[i].conf >= floor && base >= cs[i].value && base <= cs[i].value2)
      return 1;
  return 0;
}
#endif

/* Joining the bands of neighbouring regions forbids the bases each forbids
 * alone and no other, whatever part of them a confidence floor admits. */
static void test_phys_reservation_joined_bands_are_exact(void) {
#if !TEXT_TRACKS_DIRECTMAP
  static const enum kasld_confidence confs[] = {CONF_HEURISTIC, CONF_DERIVED,
                                                CONF_PARSED};
  static const enum kasld_region regions[] = {
      REGION_MMIO, REGION_PCI_MMIO, REGION_CRASHKERNEL, REGION_RESERVED_MEM};
  enum { MAX_REGIONS = 24, SPAN = 400 };
  static struct evidence_set ev;
  struct constraint out[MAX_REGIONS + 1];
  unsigned int seed = 1;
  int fewer = 0, several = 0;
#define DRAW(n)                                                                \
  (((seed = seed * 1103515245u + 12345u) >> 16) % (unsigned int)(n))

  for (int round = 0; round < 300; round++) {
    const int n_regions = 1 + (int)DRAW(MAX_REGIONS);
    resv_init(&ev);
    for (int i = 0; i < n_regions; i++) {
      const unsigned long lo = DRAW(SPAN) * RESV_UNIT;
      const unsigned long len = (1 + DRAW(8)) * RESV_UNIT;
      const enum kasld_region region = regions[DRAW(4)];
      resv_add(&ev, region, lo, lo + len - 1, confs[DRAW(3)]);
    }

    const int n =
        rule_phys_reservation_exclude(&ev, NULL, out, MAX_REGIONS + 1);
    TH_CHECK(n >= 1 && n <= n_regions);
    fewer += n < n_regions;
    several += n > 1;

    /* The answer can change only next to the end of a band. */
    for (int i = 0; i < ev.n_obs; i++) {
      const struct observation *o = &ev.obs[i];
      if (o->value_kind != OBS_ADDRESS)
        continue;
      unsigned long head, tail;
      resv_ends(o->region, &head, &tail);
      const unsigned long first = kasld_image_hole_lo(o->lo, RESV_IMAGE - tail);
      const unsigned long at[] = {first ? first - 1 : 0, first, o->hi - head,
                                  o->hi - head + 1};
      for (size_t a = 0; a < sizeof(at) / sizeof(at[0]); a++)
        for (size_t f = 0; f < sizeof(confs) / sizeof(confs[0]); f++)
          TH_CHECK(resv_excludes(out, n, at[a], confs[f]) ==
                   resv_forbids(&ev, at[a], confs[f]));
    }

    /* Most trusted first, then lowest first, and nothing left to join. */
    for (int i = 0; i < n; i++) {
      TH_CHECK(out[i].q == Q_PHYS_IMAGE_BASE && out[i].op == C_EXCLUDE &&
               out[i].value <= out[i].value2);
      if (i > 0)
        TH_CHECK(out[i - 1].conf > out[i].conf ||
                 (out[i - 1].conf == out[i].conf &&
                  out[i].value > out[i - 1].value2 + 1));
    }
  }
#undef DRAW
  TH_CHECK(fewer > 0 && several > 0);
#endif
}

/* A region allocated from free memory can cover the ends of the image that the
 * kernel left free, and no byte further in. One that is never RAM can cover
 * nothing. */
static void test_phys_reservation_image_ends(void) {
#if !TEXT_TRACKS_DIRECTMAP
  static const enum kasld_region regions[] = {
      REGION_CRASHKERNEL, REGION_SWIOTLB, REGION_RESERVED_MEM, REGION_MMIO};
  const unsigned long base = 64 * RESV_UNIT, end = base + RESV_IMAGE;
  static struct evidence_set ev;
  struct constraint out[1];

  for (size_t r = 0; r < sizeof(regions) / sizeof(regions[0]); r++) {
    const enum kasld_region region = regions[r];
    unsigned long head, tail;
    resv_ends(region, &head, &tail);
    for (unsigned long in = 0; in < 2; in++) {
      resv_init(&ev);
      resv_add(&ev, region, base - 8 * RESV_UNIT, base + head - 1 + in,
               CONF_PARSED);
      TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 1) == 1);
      TH_CHECK(resv_excludes(out, 1, base, CONF_PARSED) == (int)in);

      resv_init(&ev);
      resv_add(&ev, region, end - tail - in, end + 8 * RESV_UNIT, CONF_PARSED);
      TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 1) == 1);
      TH_CHECK(resv_excludes(out, 1, base, CONF_PARSED) == (int)in);
    }
  }

  /* A region below the head has no base to rule out, and an image no larger
   * than its free ends rules out none. */
  evidence_init(&ev);
  struct observation size = mk_scalar(
      SF_IMAGE_SIZE_MIN, IMAGE_HEAD_UNRESERVED_MAX + IMAGE_TAIL_UNRESERVED_MAX,
      CONF_PARSED);
  evidence_add(&ev, &size);
  resv_add(&ev, REGION_SWIOTLB, base, end, CONF_PARSED);
  TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 1) == 0);
#if IMAGE_HEAD_UNRESERVED_MAX
  resv_init(&ev);
  resv_add(&ev, REGION_SWIOTLB, 0, IMAGE_HEAD_UNRESERVED_MAX - 1, CONF_PARSED);
  TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 1) == 0);
#endif

#if defined(__aarch64__)
  /* Addresses from a UEFI boot of a 6.6 kernel: the bounce buffer ends 64 KiB
   * into the image. */
  resv_init(&ev);
  resv_add(&ev, REGION_SWIOTLB, 0x6e610000ul, 0x7260fffful, CONF_PARSED);
  TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 1) == 1);
  TH_CHECK(!resv_excludes(out, 1, 0x72600000ul, CONF_PARSED));
  TH_CHECK(resv_excludes(out, 1, 0x725f0000ul, CONF_PARSED));
#endif
#endif
}

/* Every device window of a machine that lists more than one rule may emit
 * takes effect, and one with too many far apart keeps the lowest. */
static void test_phys_reservation_many_regions(void) {
#if !TEXT_TRACKS_DIRECTMAP
  const rule_fn rules[] = {rule_phys_reservation_exclude};
  enum { MANY = 4 * ENGINE_RULE_MAX_EMIT };
  static struct engine e;

  /* Packed closer than an image: one band, up to the last window. */
  engine_init(&e);
  resv_init(&e.ev);
  for (int i = MANY - 1; i >= 0; i--) {
    const unsigned long lo = (unsigned long)(64 + 8 * i) * RESV_UNIT;
    resv_add(&e.ev, REGION_MMIO, lo, lo + 0xffful, CONF_PARSED);
  }
  engine_run(&e, rules, 1);
  TH_CHECK(e.saturation == 0);
  TH_CHECK(e.n_constraints == 1);
  TH_CHECK(e.constraints[0].value == 64 * RESV_UNIT - RESV_IMAGE + 1);
  TH_CHECK(e.constraints[0].value2 ==
           (unsigned long)(64 + 8 * (MANY - 1)) * RESV_UNIT + 0xffful);

  /* An image fits between any two: no band joins, and the engine says that some
   * were lost. Those kept are the lowest, below a weaker claim lower still. */
  engine_init(&e);
  resv_init(&e.ev);
  resv_add(&e.ev, REGION_MMIO, 20 * RESV_UNIT, 21 * RESV_UNIT - 1,
           CONF_HEURISTIC);
  for (int i = MANY - 1; i >= 0; i--) {
    const unsigned long lo = (unsigned long)(64 + 32 * i) * RESV_UNIT;
    resv_add(&e.ev, REGION_MMIO, lo, lo + RESV_UNIT - 1, CONF_PARSED);
  }
  engine_run(&e, rules, 1);
  TH_CHECK(e.saturation & ENGINE_SAT_RULE_EMIT_OVERFLOW);
  TH_CHECK(e.n_constraints == ENGINE_RULE_MAX_EMIT);
  for (int i = 0; i < e.n_constraints; i++)
    TH_CHECK(e.constraints[i].value2 ==
             (unsigned long)(64 + 32 * i + 1) * RESV_UNIT - 1);

  static struct evidence_set ev;
  struct constraint out[4];

  /* Bands that touch are joined, and bands with an address between are not. */
  for (unsigned long gap = 0; gap < 2; gap++) {
    const unsigned long lo = 64 * RESV_UNIT + RESV_IMAGE + gap;
    resv_init(&ev);
    resv_add(&ev, REGION_MMIO, 63 * RESV_UNIT, 64 * RESV_UNIT, CONF_PARSED);
    resv_add(&ev, REGION_MMIO, lo, lo + 0xffful, CONF_PARSED);
    TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 4) == (gap ? 2 : 1));
  }

  /* A region at either end of the address space. */
  resv_init(&ev);
  resv_add(&ev, REGION_MMIO, 0, 0xffful, CONF_PARSED);
  resv_add(&ev, REGION_MMIO, ULONG_MAX - 0xffful, ULONG_MAX, CONF_PARSED);
  resv_add(&ev, REGION_MMIO, ULONG_MAX - 0x1ffful, ULONG_MAX - 1, CONF_PARSED);
  TH_CHECK(rule_phys_reservation_exclude(&ev, NULL, out, 4) == 2);
  TH_CHECK(out[0].value == 0 && out[0].value2 == 0xffful);
  TH_CHECK(out[1].value == ULONG_MAX - 0x1ffful - RESV_IMAGE + 1 &&
           out[1].value2 == ULONG_MAX);
#endif
}

/* ram_map_phys_exclude: the non-RAM gaps in an authoritative complete System
 * RAM map are forbidden bands. Carves each whole map by itself; a partial leak,
 * or adjacent extents with no gap, emit nothing. */

__attribute__((unused)) static struct observation mk_ram(unsigned long lo,
                                                         unsigned long hi) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_ADDRESS;
  o.type = KASLD_TYPE_PHYS;
  o.region = REGION_RAM;
  o.lo = lo;
  o.hi = hi;
  o.set_mask = LO_SET | HI_SET;
  o.conf = CONF_PARSED;
  return o;
}

/* Add one extent of a complete RAM map (a covering). The map rules read
 * ev->coverings[], never obs[] — pos=extent is the wire contract that routes a
 * whole-map source here, bypassing the cross-source merge. */
static uint32_t add_ram_covering_conf(struct evidence_set *ev, unsigned long lo,
                                      unsigned long hi, int source,
                                      enum kasld_confidence conf) {
  struct covering c;
  memset(&c, 0, sizeof(c));
  c.type = KASLD_TYPE_PHYS;
  c.region = REGION_RAM;
  c.lo = lo;
  c.hi = hi;
  c.conf = conf;
  c.source = source;
  return evidence_add_covering(ev, &c);
}

__attribute__((unused)) static uint32_t
add_ram_covering(struct evidence_set *ev, unsigned long lo, unsigned long hi,
                 int source) {
  return add_ram_covering_conf(ev, lo, hi, source, CONF_PARSED);
}

/* A covering below the run's floor is out of scope for the GUARANTEED window,
 * the same as a below-floor observation. Before coverings carried the gate,
 * this rested on each consuming rule carrying the map's confidence into what it
 * emits and the constraint-level gate catching it downstream -- which works
 * only for a rule emitting constraints. The rule emitting verdicts has nowhere
 * to carry it to: verdicts are applied unconditionally.
 *
 * Both directions are asserted. Floored, the map must not carve; unfloored it
 * must, or the test would pass equally against a rule that had simply stopped
 * working. */
static void test_ram_map_covering_below_floor_is_gated(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  const rule_fn rules[] = {rule_ram_map_phys_exclude};
  unsigned long ksize = 0x1000000ul;
  unsigned long r1lo = PHYS_OFFSET + 0x1000000ul;
  unsigned long r1hi = PHYS_OFFSET + 0x10000000ul;
  unsigned long r2lo = PHYS_OFFSET + 0x12000000ul;
  unsigned long r2hi = PHYS_OFFSET + 0x40000000ul;

  /* One map, emitted at a confidence beneath the sound floor. */
  static struct engine e;
  engine_init(&e);
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);
  add_ram_covering_conf(&e.ev, r1lo, r1hi, FROM_A, CONF_HEURISTIC);
  add_ram_covering_conf(&e.ev, r2lo, r2hi, FROM_A, CONF_HEURISTIC);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(!has_phys_exclude(&e));

  /* The same map with every signal admitted does carve, so the assertion above
   * is the floor talking and not a broken fixture. */
  static struct engine e2;
  engine_init(&e2);
  struct observation is2 = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e2.ev, &is2);
  add_ram_covering_conf(&e2.ev, r1lo, r1hi, FROM_A, CONF_HEURISTIC);
  add_ram_covering_conf(&e2.ev, r2lo, r2hi, FROM_A, CONF_HEURISTIC);
  engine_run_full_floored(&e2, CONF_BRUTE, rules, 1, NULL, 0);
  TH_CHECK(has_phys_exclude(&e2));

  /* And a map at or above the floor still carves in the floored run, so the
   * gate is a floor test rather than a blanket refusal. */
  static struct engine e3;
  engine_init(&e3);
  struct observation is3 = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e3.ev, &is3);
  add_ram_covering_conf(&e3.ev, r1lo, r1hi, FROM_A, CONF_PARSED);
  add_ram_covering_conf(&e3.ev, r2lo, r2hi, FROM_A, CONF_PARSED);
  engine_run_full_floored(&e3, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(has_phys_exclude(&e3));
#endif
}

/* Every gap in a RAM map is carved, however many extents the map is split into
 * and whatever order they arrive in. The map here is a hundred extents of 8 MiB
 * and one far above them, each touching the next but for five holes. */
static void test_ram_map_gaps_found_in_a_fragmented_map(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  enum { EXTENTS = 100, GAPS = 5, RUN_LEN = EXTENTS / GAPS };
  const unsigned long size = 0x800000ul, hole = 0x2000000ul;
  const unsigned long image = 0x1000000ul;
  const unsigned long low = (unsigned long)PHYS_OFFSET + 0x4000000ul;
  const unsigned long run = RUN_LEN * size + hole;
  const rule_fn rules[] = {rule_ram_map_phys_exclude};
  static struct engine e;

  engine_init(&e);
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, image, CONF_PARSED);
  evidence_add(&e.ev, &is);
  for (unsigned long k = 0; k < EXTENTS; k++) {
    const unsigned long i = (k * 37) % EXTENTS; /* each once, scattered */
    const unsigned long lo = low + i * size + (i / RUN_LEN) * hole;
    add_ram_covering(&e.ev, lo, lo + size - 1, FROM_A);
  }
  add_ram_covering(&e.ev, low + GAPS * run, low + GAPS * run + size - 1,
                   FROM_A);
  engine_run(&e, rules, 1);

  TH_CHECK(e.n_constraints == GAPS);
  for (unsigned long g = 1; g <= GAPS; g++) {
    int found = 0;
    for (int i = 0; i < e.n_constraints; i++)
      if (e.constraints[i].op == C_EXCLUDE &&
          e.constraints[i].value == low + g * run - hole - image + 1 &&
          e.constraints[i].value2 == low + g * run - 1)
        found++;
    TH_CHECK(found == 1);
  }
#endif
}

static void test_ram_map_phys_exclude(void) {
#if PHYS_IMAGE_BASE_INDEPENDENT
  const rule_fn rules[] = {rule_ram_map_phys_exclude};
  unsigned long ksize = 0x1000000ul; /* 16 MiB image */
  /* Two RAM extents with a real non-RAM gap (256 MiB .. 288 MiB). */
  unsigned long r1lo = PHYS_OFFSET + 0x1000000ul;  /* +16 MiB  */
  unsigned long r1hi = PHYS_OFFSET + 0x10000000ul; /* +256 MiB */
  unsigned long r2lo = PHYS_OFFSET + 0x12000000ul; /* +288 MiB */
  unsigned long r2hi = PHYS_OFFSET + 0x40000000ul; /* +1 GiB   */

  /* Positive: gap carved, slot count drops. */
  /* struct engine is ~1.3 MiB (it embeds the full evidence_set), so these
   * per-scenario engines are static — five on the stack would overflow it.
   * engine_init() fully resets each before use, so reuse is safe. */
  static struct engine e;
  engine_init(&e);
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);
  add_ram_covering(&e.ev, r1lo, r1hi, FROM_A);
  add_ram_covering(&e.ev, r2lo, r2hi, FROM_A);
  engine_run(&e, rules, 1);
  TH_CHECK(has_phys_exclude(&e));
  const struct estimate *est = &e.est[Q_PHYS_IMAGE_BASE];
  TH_CHECK(quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, e.constraints,
                          e.n_constraints, KASLR_PHYS_ALIGN) <
           quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, NULL, 0,
                          KASLR_PHYS_ALIGN));

  /* Negative 1 (contract): the same two extents as ATOMIC RAM observations
   * (obs[], not coverings) carve nothing. A partial RAM leak emits atomic
   * bounds, never pos=extent, so the rule — which reads only ev->coverings[] —
   * ignores it: a "gap" between two partial extents could be unobserved RAM. */
  static struct engine e2;
  engine_init(&e2);
  struct observation is2 = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e2.ev, &is2);
  struct observation a2 = mk_ram(r1lo, r1hi);
  struct observation b2 = mk_ram(r2lo, r2hi);
  evidence_add(&e2.ev, &a2);
  evidence_add(&e2.ev, &b2);
  engine_run(&e2, rules, 1);
  TH_CHECK(!has_phys_exclude(&e2));

  /* Negative 2: adjacent extents (no gap) emit nothing. */
  static struct engine e3;
  engine_init(&e3);
  struct observation is3 = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e3.ev, &is3);
  add_ram_covering(&e3.ev, r1lo, r1hi, FROM_A);
  add_ram_covering(&e3.ev, r1hi + 1, r2hi, FROM_A);
  engine_run(&e3, rules, 1);
  TH_CHECK(!has_phys_exclude(&e3));

  /* Negative 3 (safety): a garbage ksize larger than all of RAM must not
   * over-exclude. Without the map-ceiling guard the size backoff underflows
   * (hole_lo -> 0) and a single high gap excludes all of low memory. */
  static struct engine e6;
  engine_init(&e6);
  struct observation is6 =
      mk_scalar(SF_IMAGE_SIZE_MIN, ULONG_MAX / 2, CONF_PARSED);
  evidence_add(&e6.ev, &is6);
  add_ram_covering(&e6.ev, r1lo, r1hi, FROM_A);
  add_ram_covering(&e6.ev, r2lo, r2hi, FROM_A);
  engine_run(&e6, rules, 1);
  TH_CHECK(!has_phys_exclude(&e6));

  /* Two maps from DIFFERENT sources, where an extent of one overlaps an extent
   * of the other. Merged by region they would lose extents to each other and
   * show a gap neither has; each map carves only its own. */
  static struct engine e7;
  engine_init(&e7);
  struct observation is7 = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e7.ev, &is7);
  /* A complete map with NO gap (adjacent extents). */
  add_ram_covering(&e7.ev, r1lo, r1hi, FROM_A);
  add_ram_covering(&e7.ev, r1hi + 1, r2hi, FROM_A);
  /* Another, overlapping the first one's low extent. */
  add_ram_covering(&e7.ev, r1lo, r1hi, FROM_B);
  add_ram_covering(&e7.ev, r1hi + 1, r2hi, FROM_B);
  engine_run(&e7, rules, 1);
  /* Neither complete map has a gap, so nothing is excluded — no false gap. */
  TH_CHECK(!has_phys_exclude(&e7));

  /* One map with a gap and one without: the second does not fill the first's. A
   * runtime-offlined block is RAM in the map taken at boot. */
  engine_init(&e7);
  evidence_add(&e7.ev, &is7);
  add_ram_covering(&e7.ev, r1lo, r1hi, FROM_A);
  add_ram_covering(&e7.ev, r2lo, r2hi, FROM_A);
  add_ram_covering(&e7.ev, r1lo, r2hi, FROM_B);
  engine_run(&e7, rules, 1);
  TH_CHECK(has_phys_exclude(&e7));
#endif
}

/* cmdline_mem_phys_ceiling: `mem=N` + SF_IMAGE_SIZE_MIN → C_UPPER_BOUND
 * on Q_PHYS_IMAGE_BASE at (mem - ksize), aligned down. Decoupled arches. The
 * likely window only: some kernels are placed by code that ignores `mem=`. */

static void test_cmdline_mem_phys_ceiling(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul; /* 16 MiB image */
  unsigned long mem = 0x40000000ul;  /* 1 GiB mem= cap */
  struct observation k = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  struct observation m = mk_scalar(SF_PHYS_CMDLINE_MEM, mem, CONF_PARSED);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &m);

  const rule_fn rules[] = {rule_cmdline_mem_phys_ceiling};
  engine_run(&e, rules, 1);

  unsigned long expect =
      kasld_floor_phys_text_bound(mem - ksize, (unsigned long)KASLR_PHYS_ALIGN);
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  if (expect > (unsigned long)PHYS_MIN_ANY_CONFIG)
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == min_ul(expect, top.hi));
  else
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi); /* below floor: inert */

  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi);
#endif
}

/* No mem= → no constraint emitted (rule is signal-gated). */
static void test_cmdline_mem_phys_ceiling_no_signal(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct engine e;
  engine_init(&e);
  struct observation k = mk_scalar(SF_IMAGE_SIZE_MIN, 0x1000000ul, CONF_PARSED);
  evidence_add(&e.ev, &k);

  const rule_fn rules[] = {rule_cmdline_mem_phys_ceiling};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi);
#endif
}

/* ------------------------------------------------------------------------
 * Isolated unit tests for arch-gated rules: each asserts the active behaviour
 * on its own arch and stays inert (emits no constraint) elsewhere, so it is
 * meaningfully exercised under make test-cross rather than only on the host.
 * ------------------------------------------------------------------------ */

/* cmdline_mem_virt_ceiling (coupled arches): `mem=N` + SF_IMAGE_SIZE_MIN + a
 * pinned Q_PAGE_OFFSET -> C_UPPER_BOUND on Q_VIRT_IMAGE_BASE at
 * floor(page_offset + mem - image_size + IMAGE_BASE_OFFSET, valign). */
static void test_cmdline_mem_virt_ceiling(void) {
  struct engine e;
  engine_init(&e);
  unsigned long po = po_admissible(0);
  unsigned long ksize = 0x1000000ul; /* 16 MiB image */
  unsigned long mem = 0x20000000ul;  /* 512 MiB mem= cap (> image) */

  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  struct observation m = mk_scalar(SF_PHYS_CMDLINE_MEM, mem, CONF_PARSED);
  struct observation k = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &pl);
  evidence_add(&e.ev, &m);
  evidence_add(&e.ev, &k);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_cmdline_mem_virt_ceiling};
  engine_run(&e, rules, 2);

  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if TEXT_TRACKS_DIRECTMAP
  /* Compute the bound from the page_offset actually pinned by the landmark, so
   * the check holds whatever value the coupled arch resolves it to. */
  if (po_lo(&e.est[Q_PAGE_OFFSET]) == po_hi(&e.est[Q_PAGE_OFFSET])) {
    struct estimate vatop;
    quantities[Q_VIRT_KASLR_ALIGN].init_top(&vatop);
    unsigned long valign = vatop.lo < (unsigned long)KASLR_VIRT_ALIGN
                               ? (unsigned long)KASLR_VIRT_ALIGN
                               : vatop.lo;
    unsigned long pin = po_lo(&e.est[Q_PAGE_OFFSET]);
    unsigned long expect = kasld_floor_virt_text_bound(
        pin + mem - ksize + (unsigned long)IMAGE_BASE_OFFSET, valign);
    if (expect > (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG &&
        expect < vtop.hi)
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
  }
  /* The likely window only, as for the physical ceiling. */
  engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
           vtop.hi); /* inert off coupled arches */
#endif
}

/* Regression: cmdline_mem_virt_ceiling's page_offset + (mem - ksize) projection
 * must not wrap on 32-bit. A `mem=` naming more RAM than the linear map covers
 * projects above the address space, wrapping to a phantom-low ceiling that
 * would exclude the true text base. The rule must emit no such ceiling. */
static void test_cmdline_mem_virt_ceiling_no_highmem_wrap(void) {
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul;
  struct estimate potop, vtop;
  quantities[Q_PAGE_OFFSET].init_top(&potop);
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  unsigned long po = po_hi(&potop);
  unsigned long vmin = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;
  unsigned long target = vmin + (vtop.hi - vmin) / 2;
  unsigned long span = target - po - (unsigned long)IMAGE_BASE_OFFSET;
  unsigned long mem = span + ksize;

  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  struct observation m = mk_scalar(SF_PHYS_CMDLINE_MEM, mem, CONF_PARSED);
  struct observation k = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &pl);
  evidence_add(&e.ev, &m);
  evidence_add(&e.ev, &k);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_cmdline_mem_virt_ceiling};
  engine_run(&e, rules, 2);

#if TEXT_TRACKS_DIRECTMAP && __SIZEOF_LONG__ == 4
  int wrapped = span > ULONG_MAX - po - (unsigned long)IMAGE_BASE_OFFSET;
  if (wrapped && po_lo(&e.est[Q_PAGE_OFFSET]) == po_hi(&e.est[Q_PAGE_OFFSET]) &&
      po_lo(&e.est[Q_PAGE_OFFSET]) == po)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#else
  (void)e;
  (void)vtop;
#endif
}

/* vmsplit_text_base (arm32, no KASLR): a virtual kernel-text witness snaps to
 * its 1 GiB VMSPLIT boundary, pinning Q_PAGE_OFFSET to that boundary and
 * FLOORING Q_VIRT_IMAGE_BASE at boundary + IMAGE_BASE_OFFSET (a lower bound,
 * not an exact pin — TEXT_OFFSET varies by config). */
static void test_vmsplit_text_base(void) {
  struct engine e;
  engine_init(&e);
  /* _text for a 2G/2G split: PAGE_OFFSET 0x80000000 (an arm32 VMSPLIT
   * candidate) + IMAGE_BASE_OFFSET. */
  unsigned long boundary = 0x80000000ul;
  unsigned long witness = boundary + (unsigned long)IMAGE_BASE_OFFSET;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, witness,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_vmsplit_text_base};
  engine_run(&e, rules, 1);
  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if PAGE_OFFSET_IS_FINITE && !PAGE_OFFSET_KNOWN_AT_BUILD && !KASLR_SUPPORTED
  /* BOUNDS, not a pin: the snapped boundary is the floor, and the ceiling is
   * the witness itself (PAGE_OFFSET <= V on a coupled arch), so a split the
   * candidate list omits is still admitted — the true base lies between the
   * floor below and the witness above. The ceiling checks against the injected
   * witness, the test's own input, not against the rule's arithmetic. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == boundary);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == witness);
  TH_CHECK(quantity_admits(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET], boundary));
  /* Lower bound at boundary + IMAGE_BASE_OFFSET; the top is not pinned. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
           boundary + (unsigned long)IMAGE_BASE_OFFSET);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#else
  struct estimate potop;
  quantities[Q_PAGE_OFFSET].init_top(&potop);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&potop)); /* inert off arm32 */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#endif
}

/* Soundness: a kernel built at a split the candidate list does NOT contain must
 * still be admitted. This is the reason the rule bounds rather than pins. The
 * witness snaps DOWN to the nearest listed boundary, and an equality there
 * would name a base 256 MiB below the truth and empty the estimate of the real
 * one — a guaranteed-window violation from a list that is merely incomplete,
 * which cannot be shown complete from inside this repo. */
static void test_vmsplit_text_base_unlisted_split_admitted(void) {
  struct engine e;
  engine_init(&e);
  /* 256 MiB above a listed arm32 boundary, and not itself one. */
  unsigned long real_po = 0x90000000ul;
  unsigned long witness = real_po + (unsigned long)IMAGE_BASE_OFFSET;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, witness,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_vmsplit_text_base};
  engine_run(&e, rules, 1);
#if PAGE_OFFSET_IS_FINITE && !PAGE_OFFSET_KNOWN_AT_BUILD && !KASLR_SUPPORTED
  /* The listed boundary below it is still the floor... */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) < real_po);
  /* ...and the truth survives, which C_EQUALS on the snap would not have
   * allowed. The ceiling is the witness, so it sits above the unlisted true
   * base (real_po < witness) and admits it. */
  TH_CHECK(quantity_admits(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET], real_po));
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == witness);
#else
  (void)real_po;
#endif
}

/* Regression: a kernel whose TEXT_OFFSET exceeds IMAGE_BASE_OFFSET (0x208000,
 * as on the Alpine arm32 kernels) must NOT be snapped down to PAGE_OFFSET +
 * 0x8000. vmsplit_text_base only floors (lower bound), so the resolved window
 * admits the real _text — alone it stays sound, and with
 * text_pin_from_observation the observed base pins it exactly (the bug pinned
 * 0x...08000 and excluded truth). */

static void test_vmsplit_text_base_nondefault_offset(void) {
  struct engine e;
  engine_init(&e);
  unsigned long boundary = 0x80000000ul;
  unsigned long real_text = boundary + 0x208000ul; /* TEXT_OFFSET = 0x208000 */
  /* KERNEL_IMAGE POS_BASE = the image base (_text), as kallsyms reports it. */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, real_text,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_vmsplit_text_base,
                           rule_text_pin_from_observation};
  engine_run(&e, rules, 2);
#if PAGE_OFFSET_IS_FINITE && !PAGE_OFFSET_KNOWN_AT_BUILD && !KASLR_SUPPORTED
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           boundary); /* PAGE_OFFSET still determined */
  /* The real _text is admitted and pinned — NOT excluded down to +0x8000. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= real_text &&
           real_text <= e.est[Q_VIRT_IMAGE_BASE].hi);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == real_text &&
           e.est[Q_VIRT_IMAGE_BASE].hi == real_text);
#else
  (void)boundary;
  (void)real_text;
#endif
}

/* constraint_passthrough: an OBS_CONSTRAINT is folded verbatim into the meet as
 * the named C_* on its quantity, at its own confidence — no translation. */

static void test_constraint_passthrough_emits_bound(void) {
  struct engine e;
  engine_init(&e);
  unsigned long bound = 0x1000000ul;
  struct observation o =
      mk_constraint(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, bound, CONF_HEURISTIC);
  evidence_add(&e.ev, &o);
  /* An exact (C_EQUALS) constraint is NOT carried on this channel: the
   * passthrough must drop it, so only the inequality bound survives. */
  struct observation eq = mk_constraint(Q_VIRT_IMAGE_BASE, C_EQUALS,
                                        bound + 0x400000ul, CONF_PARSED);
  evidence_add(&e.ev, &eq);
  const rule_fn rules[] = {rule_constraint_passthrough};
  engine_run(&e, rules, 1);

  int n = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_VIRT_IMAGE_BASE)
      continue;
    n++;
    TH_CHECK(c->op ==
             C_LOWER_BOUND); /* the C_EQUALS was dropped, not emitted */
    TH_CHECK(c->value == bound);
    TH_CHECK(c->conf == CONF_HEURISTIC);
  }
  TH_CHECK(n == 1);
}

/* Soundness: an OBS_CONSTRAINT carrying a value BELOW the true text base (the
 * perf floor shape) is never read as a located text address by the anchor
 * rules — it stays a bound. A real text witness pins the base; the below-base
 * bound coexists without becoming a spurious pin, and the estimate admits the
 * truth. This is the property the positional-address form failed to provide. */
static void test_constraint_invisible_to_text_anchor(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long real_text = 0xffffffff90000000ul;
  unsigned long below = real_text - 0x200000ul; /* one 2 MiB slot below _text */

  /* A sound text base witness (kallsyms-shaped). */
  struct observation t = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, real_text,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  /* The perf-shaped below-base lower bound, on the constraint channel. */
  struct observation c =
      mk_constraint(Q_VIRT_IMAGE_BASE, C_LOWER_BOUND, below, CONF_HEURISTIC);
  evidence_add(&e.ev, &t);
  evidence_add(&e.ev, &c);

  const rule_fn rules[] = {rule_constraint_passthrough,
                           rule_text_pin_from_observation};
  engine_run(&e, rules, 2);

  /* The text pin names real_text, and NO pin (C_EQUALS) ever names the
   * below-base value — the constraint did not masquerade as a text anchor. */
  int n_pin = 0, n_bound = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *cc = &e.constraints[i];
    if (cc->q != Q_VIRT_IMAGE_BASE)
      continue;
    if (cc->op == C_EQUALS) {
      n_pin++;
      TH_CHECK(cc->value == real_text);
      TH_CHECK(cc->value != below);
    } else if (cc->op == C_LOWER_BOUND) {
      n_bound++;
      TH_CHECK(cc->value == below);
    }
  }
  TH_CHECK(n_pin == 1);
  TH_CHECK(n_bound == 1);
  /* Truth is admitted (the pin holds; the sub-floor bound never excludes it).
   */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= real_text &&
           real_text <= e.est[Q_VIRT_IMAGE_BASE].hi);
#endif
}

/* Real completeness guard for the wire tables. The sizeof typedefs beside them
 * are tautological once the array has an explicit dimension and cannot see a
 * NULL interior initialiser, so completeness is enforced here: every quantity,
 * every constraint op, and every scalar fact must map to a non-NULL token that
 * round-trips. Adding a quantity, op, or scalar fact without a token fails
 * this. */
static void test_wire_tables_complete(void) {
  for (int q = 0; q < Q__COUNT; q++) {
    const char *w = kasld_quantity_wire((enum kasld_quantity)q);
    TH_CHECK(w != NULL);
    TH_CHECK(kasld_quantity_from_wire(w) == (enum kasld_quantity)q);
  }
  /* The op map is total over constraint_op (the channel carries only the
   * inequality subset, but the table itself is complete and must round-trip).
   */
  for (int op = C_LOWER_BOUND; op <= C_STRIDE; op++) {
    const char *w = kasld_constraint_op_wire((enum constraint_op)op);
    enum constraint_op back;
    TH_CHECK(w != NULL);
    TH_CHECK(kasld_constraint_op_from_wire(w, &back) &&
             back == (enum constraint_op)op);
  }
  /* The scalar-fact table in vocabulary.h, on the same terms. */
  for (int f = SF_NONE + 1; f < SF__COUNT; f++) {
    const char *w = kasld_scalar_fact_wire((enum kasld_scalar_fact)f);
    TH_CHECK(w != NULL);
    TH_CHECK(kasld_scalar_fact_from_wire(w) == (enum kasld_scalar_fact)f);
  }
}

/* An image based at 0 whose last byte sits just below a forbidden region does
 * not touch it, so no exclusion rule may forbid that base. Address 0 is where a
 * band clamped at the bottom of memory and one that starts at 1 differ. */
__attribute__((unused)) static void
check_flush_base_zero(rule_fn rule, enum kasld_region region) {
  const unsigned long ksize = 0x1000000ul;
  static struct engine e;
  engine_init(&e);
  struct observation is = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &is);
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_ADDRESS;
  o.type = KASLD_TYPE_PHYS;
  o.region = region;
  o.lo = ksize;
  o.hi = 2 * ksize - 1;
  o.set_mask = LO_SET | HI_SET;
  o.conf = CONF_PARSED;
  evidence_add(&e.ev, &o);
  engine_run(&e, &rule, 1);
  const struct constraint *hole = find_phys_exclude(&e);
  TH_CHECK(hole && hole->value == 1 && hole->value2 == 2 * ksize - 1);
}

static void test_phys_exclude_keeps_flush_base_zero(void) {
#if !TEXT_TRACKS_DIRECTMAP
  check_flush_base_zero(rule_initrd_phys_exclude, REGION_INITRD);
  check_flush_base_zero(rule_cmdline_phys_exclude, REGION_CMDLINE);
  check_flush_base_zero(rule_cmdline_memmap_phys_exclude,
                        REGION_CMDLINE_MEMMAP);
  check_flush_base_zero(rule_phys_reservation_exclude, REGION_MMIO);
#endif
#if PHYS_IMAGE_BASE_INDEPENDENT
  /* The same for a gap in the RAM map: the image fills the first extent. */
  const rule_fn map_rules[] = {rule_ram_map_phys_exclude};
  const unsigned long size = 0x1000000ul;
  static struct engine m;
  engine_init(&m);
  struct observation ms = mk_scalar(SF_IMAGE_SIZE_MIN, size, CONF_PARSED);
  evidence_add(&m.ev, &ms);
  add_ram_covering(&m.ev, 0, size - 1, FROM_A);
  add_ram_covering(&m.ev, 2 * size, 4 * size - 1, FROM_A);
  engine_run(&m, map_rules, 1);
  const struct constraint *gap = find_phys_exclude(&m);
  TH_CHECK(gap && gap->value == 1 && gap->value2 == 2 * size - 1);
#endif
}

/* cmdline_memmap_phys_exclude: each PHYS REGION_CMDLINE_MEMMAP extent
 * + SF_IMAGE_SIZE_MIN → C_EXCLUDE on Q_PHYS_IMAGE_BASE over the inclusive hole.
 * Iterates ALL reservations (up to engine cap). */

static void test_cmdline_memmap_phys_exclude(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct engine e;
  engine_init(&e);
  unsigned long ksize = 0x1000000ul;
  struct observation k = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
  evidence_add(&e.ev, &k);

  /* Two reservations: cmdline_memmap_phys_exclude should emit two excludes. */
  for (int i = 0; i < 2; i++) {
    unsigned long lo =
        PHYS_OFFSET + 0x10000000ul + (unsigned long)i * 0x4000000ul;
    unsigned long hi = lo + 0x1000000ul - 1; /* 16 MiB each */
    struct observation o;
    memset(&o, 0, sizeof(o));
    o.value_kind = OBS_ADDRESS;
    o.type = KASLD_TYPE_PHYS;
    o.region = REGION_CMDLINE_MEMMAP;
    o.lo = lo;
    o.hi = hi;
    o.set_mask = LO_SET | HI_SET;
    o.conf = CONF_PARSED;
    evidence_add(&e.ev, &o);
  }

  const rule_fn rules[] = {rule_cmdline_memmap_phys_exclude};
  engine_run(&e, rules, 1);

  /* At least two C_EXCLUDE constraints on Q_PHYS_IMAGE_BASE. */
  int n_excl = 0;
  for (int i = 0; i < e.n_constraints; i++)
    if (e.constraints[i].q == Q_PHYS_IMAGE_BASE &&
        e.constraints[i].op == C_EXCLUDE)
      n_excl++;
  TH_CHECK(n_excl >= 2);

  /* Interior holes: hole-aware slot count strictly lower than bare. */
  const struct estimate *est = &e.est[Q_PHYS_IMAGE_BASE];
  unsigned long with =
      quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, e.constraints,
                     e.n_constraints, KASLR_PHYS_ALIGN);
  unsigned long bare = quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_BRUTE, NULL,
                                      0, KASLR_PHYS_ALIGN);
  TH_CHECK(with < bare);
  /* The likely count only: some kernels are placed by code that does not look
   * at the reservations, so the guaranteed count keeps those bases. */
  TH_CHECK(quantity_slots(Q_PHYS_IMAGE_BASE, est, CONF_INFERRED, e.constraints,
                          e.n_constraints, KASLR_PHYS_ALIGN) == bare);
#endif
}

/* No SF_IMAGE_SIZE_MIN → no exclusion possible (rule needs both inputs). */
static void test_cmdline_memmap_no_image_size(void) {
#if !TEXT_TRACKS_DIRECTMAP
  struct engine e;
  engine_init(&e);
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_ADDRESS;
  o.type = KASLD_TYPE_PHYS;
  o.region = REGION_CMDLINE_MEMMAP;
  o.lo = PHYS_OFFSET + 0x10000000ul;
  o.hi = o.lo + 0x1000000ul - 1;
  o.set_mask = LO_SET | HI_SET;
  o.conf = CONF_PARSED;
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_cmdline_memmap_phys_exclude};
  engine_run(&e, rules, 1);

  int n_excl = 0;
  for (int i = 0; i < e.n_constraints; i++)
    if (e.constraints[i].op == C_EXCLUDE)
      n_excl++;
  TH_CHECK(n_excl == 0);
#endif
}

/* highmem_32bit_bound (coupled 32-bit) + ppc64_firmware_ceiling (ppc64):
 * batch of in-process parity ceilings. Active paths run when cross-built for
 * the relevant arch; inert (no-op) on the x86_64 host. */

static void test_highmem_32bit_bound(void) {
  struct engine e;
  engine_init(&e);
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);
  struct observation lm = mk_scalar(SF_PHYS_LOWMEM, 0x20000000ul, CONF_PARSED);
  evidence_add(&e.ev, &lm);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_highmem_32bit_bound};
  engine_run(&e, rules, 2);
  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if !TEXT_TRACKS_DIRECTMAP
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi); /* inert on decoupled */
#else
  if (sizeof(unsigned long) == 4) {
    unsigned long expect = kasld_floor_virt_text_bound(
        po + 0x20000000ul - KASLD_MIN_IMAGE_SIZE + IMAGE_BASE_OFFSET,
        KASLR_VIRT_ALIGN);
    if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
  } else {
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
             vtop.hi); /* inert on 64-bit coupled */
  }
#endif
}

static void test_ppc64_firmware_ceiling(void) {
  const unsigned long fw = 0x10000000ul; /* 256 MiB firmware base */
  const rule_fn rules[] = {rule_ppc64_firmware_ceiling};
  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);

#if defined(__powerpc64__)
  /* (1) No image-size fact: the rule subtracts the conservative shared floor
   * (KASLD_MIN_IMAGE_SIZE) via evidence_image_size_min_or_floor(). */
  {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_scalar(SF_PHYS_FW_RESERVED_BASE, fw, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rules, 1);
    unsigned long expect = kasld_floor_virt_text_bound(
        VIRT_TEXT_MIN_DEFAULT_CONFIG + fw - KASLD_MIN_IMAGE_SIZE,
        KASLR_VIRT_ALIGN);
    if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
  }

  /* (2) Image-size known: the rule uses the real (larger) size -> a tighter,
   * still-sound ceiling. This is the Phase-2 improvement over the old fixed
   * 16 MiB constant. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_scalar(SF_PHYS_FW_RESERVED_BASE, fw, CONF_PARSED);
    evidence_add(&e.ev, &o);
    const unsigned long ksize = 0x2000000ul; /* 32 MiB (> the 4 MiB floor) */
    struct observation s = mk_scalar(SF_IMAGE_SIZE_MIN, ksize, CONF_PARSED);
    evidence_add(&e.ev, &s);
    engine_run(&e, rules, 1);
    unsigned long expect = kasld_floor_virt_text_bound(
        VIRT_TEXT_MIN_DEFAULT_CONFIG + fw - ksize, KASLR_VIRT_ALIGN);
    if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
  }
#else
  struct engine e;
  engine_init(&e);
  struct observation o = mk_scalar(SF_PHYS_FW_RESERVED_BASE, fw, CONF_PARSED);
  evidence_add(&e.ev, &o);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi); /* inert off ppc64 */
#endif
}

/* x86_32_vmsplit_ceiling: cross-quantity ceiling = virt_page_offset + 512 MiB
 * less the image, which has to fit below the limit. No size is staged here, so
 * the conservative floor is what comes off. */

static void test_x86_32_vmsplit_ceiling(void) {
  struct engine e;
  engine_init(&e);
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_x86_32_vmsplit_ceiling};
  engine_run(&e, rules, 2);
  struct estimate vtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
#if defined(__i386__)
  unsigned long expect = po + (512UL * 1024 * 1024) - KASLD_MIN_IMAGE_SIZE;
  if (expect > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect < vtop.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi); /* inert off i386 */
#endif

  /* An observed image size comes off the limit, because the image has to fit
   * below it. Only an observed one does: the window is exactly
   * KERNEL_IMAGE_SIZE and the placement runs to its end, so a base can sit
   * nearer the top than the assumed floor and subtracting that floor would
   * cut below a reachable base. */
  engine_init(&e); /* reused: struct engine is MiB-sized and two blow the
                      frame limit, and this body is not behind an #ifdef */
  evidence_add(&e.ev, &pl);
  struct observation sz = mk_scalar(SF_IMAGE_SIZE_MIN, 0xa00000ul, CONF_PARSED);
  evidence_add(&e.ev, &sz);
  engine_run(&e, rules, 2);
#if defined(__i386__)
  unsigned long expect2 = po + (512UL * 1024 * 1024) - 0xa00000ul;
  if (expect2 > VIRT_TEXT_MIN_DEFAULT_CONFIG && expect2 < vtop.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect2);
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#endif
}

/* x86_64 RANDOMIZE_MEMORY region-base bounds (blind-spot quantities). The
 * vmalloc floor chains virt_page_offset + max_pfn -> Q_VMALLOC_BASE lower
 * bound; the vmemmap rule chains that -> Q_VMEMMAP_BASE lower bound and adds an
 * upper bound from max_pfn. Cross-quantity, multi-pass. x86_64 only; inert (no
 * constraint) elsewhere. */

/* 64-bit-only block: these model x86_64 RANDOMIZE_MEMORY (vmalloc/vmemmap) and
 * 64-bit VA-bits/paging layouts with addresses that do not fit a 32-bit
 * `unsigned long`. Guarded so the suite still builds + runs on 32-bit arches
 * (where it exercises the 32-bit-gated rules); the bodies are empty there and
 * pass trivially. Matches the test_xkphys_decode guard. */
#if __SIZEOF_LONG__ >= 8
static void test_x86_64_vmalloc_vmemmap_chain(void) {
  struct engine e;
  engine_init(&e);

  /* po_admissible(0) is the compile-time PAGE_OFFSET, which sits BELOW the L4
   * VAS floor (0xffff800000000000) -> 5-level paging (VMALLOC_SIZE_TB = 12800).
   * The assertions below derive the expected size from po, so they follow. */
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);
  unsigned long max_pfn = 0x100000ul; /* 1M pages = 4 GiB */
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &mp);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_x86_64_vmalloc_base_bound,
                           rule_x86_64_vmemmap_base_bound};
  engine_run(&e, rules, 3);

#if defined(__x86_64__)
  unsigned long one_tb = 1ul << 40;
  unsigned long pud = 1ul << 30;
  unsigned long page_bytes = max_pfn << 12;
  unsigned long memory_tb =
      (page_bytes + one_tb - 1) / one_tb + 0ul; /* min pad */
  unsigned long directmap_tb = memory_tb < 4096ul ? memory_tb : 4096ul;

  unsigned long vmalloc_lo = po + directmap_tb * one_tb + pud;
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == vmalloc_lo);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo_binding != 0);

  /* VMALLOC_SIZE_TB: L5 (12800) if virt_page_offset sits below the L4 VAS
   * floor, else L4 (32) — same test the rule applies. */
  unsigned long vmalloc_size_tb = (po < 0xffff800000000000ul) ? 12800ul : 32ul;
  unsigned long vmemmap_lo = vmalloc_lo + vmalloc_size_tb * one_tb + pud;
  TH_CHECK(e.est[Q_VMEMMAP_BASE].lo == vmemmap_lo);

  /* vmemmap_size = directmap_tb * 16 GiB, rounded up to TiB (>= 1). */
  unsigned long vmemmap_size_tb =
      (directmap_tb * (1ul << 34) + one_tb - 1) / one_tb;
  if (vmemmap_size_tb == 0)
    vmemmap_size_tb = 1;
  unsigned long vmemmap_hi = 0xfffffe0000000000ul - vmemmap_size_tb * one_tb;
  TH_CHECK(e.est[Q_VMEMMAP_BASE].hi == vmemmap_hi);

  /* vmalloc gets an UPPER bound back from vmemmap's ceiling:
   * virt_vmalloc_base <= vmemmap_hi - VMALLOC_SIZE_TB*1TiB - PUD_SIZE. */
  unsigned long vmalloc_hi = vmemmap_hi - vmalloc_size_tb * one_tb - pud;
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi == vmalloc_hi);
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi_binding != 0);
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi >
           e.est[Q_VMALLOC_BASE].lo); /* valid window */
#else
  struct estimate vmtop;
  quantities[Q_VMALLOC_BASE].init_top(&vmtop);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == vmtop.lo); /* inert off x86_64 */
  TH_CHECK(e.est[Q_VMEMMAP_BASE].lo == vmtop.lo);
#endif
}

/* No SF_PHYS_MAX_PFN -> the vmalloc floor emits nothing, so the vmemmap rule
 * (which needs a constrained vmalloc base) also stays at honest top. */
static void test_x86_64_vmalloc_no_max_pfn(void) {
  struct engine e;
  engine_init(&e);
  unsigned long po = po_admissible(0);
  struct observation pl = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &pl);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_x86_64_vmalloc_base_bound,
                           rule_x86_64_vmemmap_base_bound};
  engine_run(&e, rules, 3);

  struct estimate vmtop;
  quantities[Q_VMALLOC_BASE].init_top(&vmtop);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == vmtop.lo);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo_binding == 0);
  quantities[Q_VMEMMAP_BASE].init_top(&vmtop);
  TH_CHECK(e.est[Q_VMEMMAP_BASE].lo == vmtop.lo);
}

/* Regression: with page_offset UNRESOLVED (no landmark) Q_PAGE_OFFSET stays at
 * its floor (0xff00..., below X86_64_L4_VAS_START). The vmalloc UPPER bound
 * must NOT mis-read that floor as L5 paging — it must use the conservative L4
 * vmalloc size (32 TiB). Using L5 (12800 TiB) here would place the ceiling
 * ~12768 TiB below the true vmalloc base and exclude it on ordinary L4 systems.
 */
static void test_x86_64_vmalloc_upper_l4_when_po_unresolved(void) {
  struct engine e;
  engine_init(&e);
  unsigned long max_pfn = 0x100000ul; /* 1M pages = 4 GiB */
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &mp);

  const rule_fn rules[] = {rule_page_offset_from_landmark,
                           rule_x86_64_vmalloc_base_bound,
                           rule_x86_64_vmemmap_base_bound};
  engine_run(&e, rules, 3);

#if defined(__x86_64__)
  struct estimate potop;
  quantities[Q_PAGE_OFFSET].init_top(&potop);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&potop)); /* still floor */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) !=
           po_hi(&e.est[Q_PAGE_OFFSET])); /* unresolved */

  TH_CHECK(e.est[Q_VMALLOC_BASE].hi_binding != 0); /* the upper bound fired */
  unsigned long one_tb = 1ul << 40, pud = 1ul << 30;
  unsigned long vmemmap_hi = e.est[Q_VMEMMAP_BASE].hi;
  unsigned long expect_l4 = vmemmap_hi - 32ul * one_tb - pud;
  unsigned long would_be_l5 = vmemmap_hi - 12800ul * one_tb - pud;
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi == expect_l4);   /* sound L4 size */
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi != would_be_l5); /* not the L5 mis-pick */
#endif
}

/* x86_64_page_offset_from_vmalloc_vmemmap, backward chain): a leaked
 * VMALLOC virtual address bounds Q_PAGE_OFFSET from above by the directmap
 * size + PUD gap. */

__attribute__((unused)) static void test_x86_64_po_from_vmalloc(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long max_pfn = 0x100000ul; /* 4 GiB */
  evidence_add(&e.ev, &(struct observation){.value_kind = OBS_SCALAR,
                                            .scalar_fact = SF_PHYS_MAX_PFN,
                                            .scalar_value = max_pfn,
                                            .conf = CONF_PARSED,
                                            .valid = 1});

  /* directmap_size = (4 GiB rounded-to-1-TiB) + 0 TiB (min padding) = 1 TiB. */
  unsigned long one_tb = 1ul << 40;
  unsigned long pud = 1ul << 30;
  unsigned long directmap_size = 1ul * one_tb; /* 4 GiB->1 TiB + 0 padding */
  /* Pick a vmalloc witness that yields a non-trivial bound: base + 100 MiB. */
  unsigned long po_truth = 0xffff888000000000ul;
  unsigned long va_witness = po_truth + directmap_size + pud + 0x6400000ul;
  struct observation va = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, va_witness,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &va);

  const rule_fn rules[] = {rule_x86_64_page_offset_from_vmalloc_vmemmap};
  engine_run(&e, rules, 1);

  /* The upper bound on Q_PAGE_OFFSET should be ≤ va_witness - directmap_size -
   * PUD. */
  unsigned long expect = va_witness - directmap_size - pud;
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) <= expect);
  /* And it must still admit the truth. */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) >= po_truth);
#endif
}

/* VMEMMAP observation alone: tighter bound, additional vmalloc+pud subtraction.
 */
__attribute__((unused)) static void test_x86_64_po_from_vmemmap(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long max_pfn = 0x100000ul;
  evidence_add(&e.ev, &(struct observation){.value_kind = OBS_SCALAR,
                                            .scalar_fact = SF_PHYS_MAX_PFN,
                                            .scalar_value = max_pfn,
                                            .conf = CONF_PARSED,
                                            .valid = 1});

  unsigned long one_tb = 1ul << 40;
  unsigned long pud = 1ul << 30;
  unsigned long directmap_size = 1ul * one_tb; /* 4 GiB->1 TiB + 0 padding */
  unsigned long vmalloc_size = 32ul * one_tb;  /* L4 default */
  unsigned long po_truth = 0xffff888000000000ul;
  unsigned long mm_witness =
      po_truth + directmap_size + vmalloc_size + 2ul * pud + 0x6400000ul;
  struct observation mm = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, mm_witness,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &mm);

  const rule_fn rules[] = {rule_x86_64_page_offset_from_vmalloc_vmemmap};
  engine_run(&e, rules, 1);

  unsigned long expect = mm_witness - vmalloc_size - directmap_size - 2ul * pud;
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) <= expect);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) >= po_truth);
#endif
}

/* No SF_PHYS_MAX_PFN → no bound (the rule needs directmap_size). */
__attribute__((unused)) static void
test_x86_64_po_from_vmalloc_no_max_pfn(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long va_witness = 0xffffc90000000000ul;
  struct observation va = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, va_witness,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &va);

  const rule_fn rules[] = {rule_x86_64_page_offset_from_vmalloc_vmemmap};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
#endif
}

/* x86_64_page_offset_from_vmalloc_vmemmap reads est[Q_PAGE_OFFSET] to choose
 * the L4/L5 VMALLOC_SIZE that determines the upper bound it writes back on
 * Q_PAGE_OFFSET.
 * It commits to L5 (the larger subtraction, tighter bound) only when
 * Q_PAGE_OFFSET is pinned (lo==hi) below the L4 VAS floor. When it is, the L5
 * branch must fire and must never emit a bound below the pinned truth. The pin
 * dominates the resolved estimate, so the L5 selection is asserted on the
 * EMITTED constraint rather than the resolved interval. */
__attribute__((unused)) static void
test_x86_64_po_from_vmemmap_pinned_l5(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long max_pfn = 0x100000ul; /* 4 GiB -> directmap_size 1 TiB */
  evidence_add(&e.ev, &(struct observation){.value_kind = OBS_SCALAR,
                                            .scalar_fact = SF_PHYS_MAX_PFN,
                                            .scalar_value = max_pfn,
                                            .conf = CONF_PARSED,
                                            .valid = 1});

  unsigned long one_tb = 1ul << 40;
  unsigned long pud = 1ul << 30;
  unsigned long directmap_size = 1ul * one_tb; /* 4 GiB->1 TiB + 0 padding */
  unsigned long vmalloc_size_l5 = 12800ul * one_tb;

  /* Pin Q_PAGE_OFFSET (lo==hi) to an L5-territory base, below the L4 VAS floor
   * 0xffff800000000000. */
  unsigned long po_l5 = 0xff11000000000000ul;
  struct observation pin = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po_l5,
                                  LO_SET, POS_BASE, CONF_DERIVED);
  evidence_add(&e.ev, &pin);

  unsigned long slack = 0x6400000ul; /* 100 MiB */
  unsigned long mm_witness =
      po_l5 + directmap_size + vmalloc_size_l5 + 2ul * pud + slack;
  struct observation mm = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, mm_witness,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &mm);

  /* Pin runs alongside the consumer; the fixpoint pins Q_PAGE_OFFSET, then the
   * consumer re-runs seeing the L5-territory pin and switches to L5. */
  const rule_fn rules[] = {rule_x86_64_page_offset_from_vmalloc_vmemmap,
                           rule_pin_page_offset};
  engine_run(&e, rules, 2);

  /* L5 subtraction; equals po_l5 + slack. (The L4 value the rule emits on the
   * first, un-pinned pass is ~12768 TiB larger, so this value is uniquely L5.)
   */
  unsigned long expect_l5 =
      mm_witness - vmalloc_size_l5 - directmap_size - 2ul * pud;

  int found_l5 = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (strcmp(c->origin, "x86_64_page_offset_from_vmalloc_vmemmap") != 0 ||
        c->op != C_UPPER_BOUND)
      continue;
    TH_CHECK(c->value >=
             po_l5); /* over-narrowing guard: never below the truth */
    if (c->value == expect_l5)
      found_l5 = 1; /* the L5 branch fired */
  }
  TH_CHECK(found_l5);

  /* The pin dominates the resolved estimate. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_l5);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_l5);
#endif
}

/* The other half of the same self-edge gate: pinned lo==hi but in L4 territory
 * (at/above the L4 VAS floor). The `< X86_64_L4_VAS_START` condition must keep
 * the rule on L4 — committing to the tighter L5 subtraction here would push the
 * upper bound far below the truth. The soundness assertion (every emitted bound
 * >= the pinned truth) fails if the territory check is dropped and L5 is used.
 */
__attribute__((unused)) static void
test_x86_64_po_from_vmemmap_pinned_l4_keeps_l4(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long max_pfn = 0x100000ul;
  evidence_add(&e.ev, &(struct observation){.value_kind = OBS_SCALAR,
                                            .scalar_fact = SF_PHYS_MAX_PFN,
                                            .scalar_value = max_pfn,
                                            .conf = CONF_PARSED,
                                            .valid = 1});

  unsigned long one_tb = 1ul << 40;
  unsigned long pud = 1ul << 30;
  unsigned long directmap_size = 1ul * one_tb; /* 4 GiB->1 TiB + 0 padding */
  unsigned long vmalloc_size_l4 = 32ul * one_tb;

  /* Pin at the canonical L4 base: lo==hi, but ABOVE the L4 VAS floor. */
  unsigned long po_l4 = 0xffff888000000000ul;
  struct observation pin = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, po_l4,
                                  LO_SET, POS_BASE, CONF_DERIVED);
  evidence_add(&e.ev, &pin);

  unsigned long slack = 0x6400000ul;
  unsigned long mm_witness =
      po_l4 + directmap_size + vmalloc_size_l4 + 2ul * pud + slack;
  struct observation mm = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, mm_witness,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &mm);

  const rule_fn rules[] = {rule_x86_64_page_offset_from_vmalloc_vmemmap,
                           rule_pin_page_offset};
  engine_run(&e, rules, 2);

  unsigned long expect_l4 =
      mm_witness - vmalloc_size_l4 - directmap_size - 2ul * pud;

  int found_l4 = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (strcmp(c->origin, "x86_64_page_offset_from_vmalloc_vmemmap") != 0 ||
        c->op != C_UPPER_BOUND)
      continue;
    /* Over-narrowing guard: a wrongful L5 pick here lands ~12768 TiB below
     * po_l4, tripping this. */
    TH_CHECK(c->value >= po_l4);
    if (c->value == expect_l4)
      found_l4 = 1;
  }
  TH_CHECK(found_l4);

  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_l4);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_l4);
#endif
}

/* x86_64_vmalloc_vmemmap_invariant: a too-close vmalloc/vmemmap pair
 * → both observations invalidated. The required gap is VMALLOC_SIZE_TB·1TB
 * + PUD_SIZE = ≥33 TiB on L4. */

__attribute__((unused)) static void
test_x86_64_vmalloc_vmemmap_invariant_violation(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  /* L4 territory; gap of only 1 TiB — far below required 33 TiB. */
  unsigned long va = 0xffffc90000000000ul;
  unsigned long mm = va + (1ul << 40);
  struct observation o_va = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, va,
                                   LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation o_mm = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, mm,
                                   LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o_va);
  evidence_add(&e.ev, &o_mm);

  const verdict_fn vrules[] = {rule_x86_64_vmalloc_vmemmap_invariant};
  engine_run_full(&e, NULL, 0, vrules, 1);

  /* Both observations should be invalidated. */
  int va_valid = 1, mm_valid = 1;
  for (int i = 0; i < e.ev.n_obs; i++) {
    if (e.ev.obs[i].region == REGION_VMALLOC)
      va_valid = e.ev.obs[i].valid;
    else if (e.ev.obs[i].region == REGION_VMEMMAP)
      mm_valid = e.ev.obs[i].valid;
  }
  TH_CHECK(!va_valid);
  TH_CHECK(!mm_valid);
#endif
}

/* Compliant pair (vmemmap is 34 TiB above vmalloc) — neither invalidated. */
__attribute__((unused)) static void
test_x86_64_vmalloc_vmemmap_invariant_ok(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long va = 0xffffc90000000000ul;
  unsigned long mm = va + 34ul * (1ul << 40); /* 34 TiB above */
  struct observation o_va = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, va,
                                   LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation o_mm = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, mm,
                                   LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o_va);
  evidence_add(&e.ev, &o_mm);

  const verdict_fn vrules[] = {rule_x86_64_vmalloc_vmemmap_invariant};
  engine_run_full(&e, NULL, 0, vrules, 1);

  int va_valid = 1, mm_valid = 1;
  for (int i = 0; i < e.ev.n_obs; i++) {
    if (e.ev.obs[i].region == REGION_VMALLOC)
      va_valid = e.ev.obs[i].valid;
    else if (e.ev.obs[i].region == REGION_VMEMMAP)
      mm_valid = e.ev.obs[i].valid;
  }
  TH_CHECK(va_valid);
  TH_CHECK(mm_valid);
#endif
}

/* arm64_va_bits_from_vmemmap: a VIRT/VMEMMAP observation below the
 * VA_BITS=48 VMEMMAP_START floor (0xfffffdffc0000000) cannot lie in VA48's
 * vmemmap → pin Q_VA_BITS=52 + the matching PAGE_OFFSET ceiling. */

static void test_arm64_va_bits_from_vmemmap_pins_52(void) {
  struct engine e;
  engine_init(&e);
  /* Inside VA52's own vmemmap region and below the VA48 floor, which is what
   * makes it a VA52-only witness. The region is [0xffffc1ffc0000000,
   * 0xfffffdffc0000000) at the 64-byte struct page; an address in VA52's LINEAR
   * map is not a vmemmap witness, whichever side of the VA48 floor it falls
   * on. The below-floor edge is covered by its own test. */
  unsigned long v_mm = 0xffffd00000000000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_arm64_va_bits_from_vmemmap};
  engine_run(&e, rules, 1);

#if defined(__aarch64__)
  /* Q_VA_BITS pinned to 52. */
  int va_eq = 0;
  for (int i = 0; i < e.n_constraints; i++)
    if (e.constraints[i].q == Q_VA_BITS && e.constraints[i].op == C_EQUALS &&
        e.constraints[i].value == 52)
      va_eq = 1;
  TH_CHECK(va_eq);
  /* Q_PAGE_OFFSET ceiling at 0xfff0000000000000. */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0xfff0000000000000ul);
#else
  /* Inert off arm64. */
  (void)v_mm;
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
#endif
}

/* VMEMMAP observation at or above the VA48 floor: no discrimination. */
/* The lower edge, and the one the guard exists for. An address below VA52's own
 * vmemmap floor is not a vmemmap address under either layout: a pre-flip kernel
 * puts its vmemmap just under PAGE_OFFSET -- which is -(1 << (VA_BITS - 1))
 * there, nowhere near the -1 GiB the modern one hangs from -- so every pre-flip
 * vmemmap address sits below the VA48 floor without being evidence of VA52. A
 * rule testing only that upper edge called every pre-flip kernel VA52, which a
 * 4.14 boot showed it doing against a 48-bit kernel.
 *
 * The witness is the value that used to stand in the positive test above: it is
 * in VA52's linear map, not its vmemmap. Mirrors above_floor_inert, which makes
 * the same assertion for the other edge. */
static void test_arm64_va_bits_from_vmemmap_below_floor_inert(void) {
  struct engine e;
  engine_init(&e);
  /* Immediately below VMEMMAP_START(VA52) = 0xffffc1ffc0000000 at the 64-byte
   * struct page, so it tests the edge itself rather than a value far from it.
   * A real pre-flip vmemmap address sits much lower -- just under PAGE_OFFSET,
   * around 0xffff7e0000000000 on a 48-bit kernel -- and is caught by the same
   * comparison. */
  unsigned long v_mm = 0xffffc00000000000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_arm64_va_bits_from_vmemmap};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
  for (int i = 0; i < e.n_constraints; i++)
    TH_CHECK(e.constraints[i].q != Q_VA_BITS);
}

static void test_arm64_va_bits_from_vmemmap_above_floor_inert(void) {
  struct engine e;
  engine_init(&e);
  /* Inside VA48's vmemmap window — consistent with either mode. */
  unsigned long v_mm = 0xfffffe0000000000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_arm64_va_bits_from_vmemmap};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
  /* Q_VA_BITS: no constraint emitted. */
  for (int i = 0; i < e.n_constraints; i++)
    TH_CHECK(e.constraints[i].q != Q_VA_BITS);
}

/* Recurrence guard (see arm64_va_bits_from_vmemmap.c header): the VA52
 * discrimination is a likely-window HEURISTIC, so it must NEVER land in the
 * guaranteed band, where it would override a directly-observed directmap
 * PAGE_OFFSET. Do not raise its confidence back to parsed/inferred.
 *
 * The pre-v5.4 low-vmemmap layout was the reason given for the cap. It is no
 * longer a reason: that layout puts its vmemmap just under PAGE_OFFSET, far
 * below the region a VA52 kernel maps, and the rule now tests both edges and
 * declines an address outside it rather than reading it as VA52. The cap
 * stands on its own footing -- a vmemmap witness bounds the mode, it does not
 * observe it. */
static void test_arm64_va_bits_from_vmemmap_is_heuristic(void) {
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, 0xffffd00000000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  struct constraint out[4];
  int n = rule_arm64_va_bits_from_vmemmap(&e.ev, e.est, out, 4);
#if defined(__aarch64__)
  TH_CHECK(n >= 1);
  for (int i = 0; i < n; i++)
    TH_CHECK(out[i].conf <= CONF_HEURISTIC); /* never the guaranteed band */
#else
  TH_CHECK(n == 0);
#endif
}

/* arm64_va47_modern_floor: on the one ambiguous resolved PAGE_OFFSET
 * (arm64_page_offset_for(47) = 0xffff800000000000, shared by a modern VA47
 * kernel and the pre-v5.4 VA48 layout) a VMEMMAP observation ABOVE the linear-
 * map base proves the modern layout and recovers the tight VA47 floor
 * _PAGE_END(47)+128M. Without such a witness — or with a low old-layout vmemmap
 * — the rule is inert so arm64_text_base's honest floor is preserved. */

static void test_arm64_va47_modern_floor(void) {
#if defined(__aarch64__)
  const unsigned long ambiguous_po = arm64_page_offset_for(47ul);
  const unsigned long modern_floor =
      arm64_page_end_for(47ul) + 0x8000000ul; /* _PAGE_END(47) + 128M */
  struct engine e;
  struct constraint out[4];
  struct observation o;
  int n;

  /* Case 1: a VMEMMAP witness above the linear-map base → tight modern floor.
   */
  engine_init(&e);
  e.est[Q_PAGE_OFFSET].kind = LK_INTERVAL;
  po_set(&e.est[Q_PAGE_OFFSET], ambiguous_po, ambiguous_po);
  o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, 0xffffffe000000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  n = rule_arm64_va47_modern_floor(&e.ev, e.est, out, 4);
  TH_CHECK(n == 1);
  TH_CHECK(out[0].q == Q_VIRT_IMAGE_BASE && out[0].op == C_LOWER_BOUND);
  TH_CHECK(out[0].value == modern_floor);

  /* Case 2: no VMEMMAP observation → inert (honest floor preserved). */
  engine_init(&e);
  e.est[Q_PAGE_OFFSET].kind = LK_INTERVAL;
  po_set(&e.est[Q_PAGE_OFFSET], ambiguous_po, ambiguous_po);
  n = rule_arm64_va47_modern_floor(&e.ev, e.est, out, 4);
  TH_CHECK(n == 0);

  /* Case 3: the pre-v5.4 (v4.14) case — a VMEMMAP observation BELOW PAGE_OFFSET
   * is not a modern witness, so the rule must stay inert and leave the honest
   * floor in place. */
  engine_init(&e);
  e.est[Q_PAGE_OFFSET].kind = LK_INTERVAL;
  po_set(&e.est[Q_PAGE_OFFSET], ambiguous_po, ambiguous_po);
  o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, 0xffff7e0000000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  n = rule_arm64_va47_modern_floor(&e.ev, e.est, out, 4);
  TH_CHECK(n == 0);

  /* Case 4: a config that names the 52-bit option proves the layout as well,
   * and the floor is trusted no further than the config. */
  static const enum kasld_confidence given[] = {CONF_PARSED, CONF_HEURISTIC};
  static const enum kasld_confidence want[] = {CONF_INFERRED, CONF_HEURISTIC};
  for (int i = 0; i < 2; i++) {
    engine_init(&e);
    e.est[Q_PAGE_OFFSET].kind = LK_INTERVAL;
    po_set(&e.est[Q_PAGE_OFFSET], ambiguous_po, ambiguous_po);
    o = mk_scalar(SF_CONFIG_NAMES_VA_BITS_52, 1ul, given[i]);
    evidence_add(&e.ev, &o);
    n = rule_arm64_va47_modern_floor(&e.ev, e.est, out, 4);
    TH_CHECK(n == 1);
    TH_CHECK(out[0].value == modern_floor && out[0].conf == want[i]);
  }
#else
  /* Inert off arm64. */
  struct engine e;
  struct constraint out[4];
  engine_init(&e);
  TH_CHECK(rule_arm64_va47_modern_floor(&e.ev, e.est, out, 4) == 0);
#endif
}

/* s390_text_from_belows: a VIRT/VMALLOC observation pushes the text
 * base lower bound up by exactly MODULES_LEN (= SZ_2G) + 1. */

static void test_s390_text_from_vmalloc_lo_bound(void) {
  struct engine e;
  engine_init(&e);
  unsigned long v_va = 0x3FF0000000000ul; /* arbitrary VMALLOC address */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, v_va,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_s390_text_from_belows};
  engine_run(&e, rules, 1);

#if defined(__s390__) || defined(__s390x__)
  unsigned long expect = v_va + 0x80000000ul + 1ul;
  /* Q_VIRT_IMAGE_BASE lo is at least expect. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= expect);
#else
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
#endif
}

/* No VMALLOC observation → no constraint emitted. */
static void test_s390_text_from_vmalloc_no_obs(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_s390_text_from_belows};
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
}

/* s390_text_from_belows, the VMEMMAP rung of the below-text cascade:
 * a VIRT/VMEMMAP observation pushes Q_VIRT_IMAGE_BASE.lo up by at least
 * vmemmap_size + MODULES_LEN + 1, where vmemmap_size is derived from
 * SF_PHYS_MAX_PFN × 64 (upstream default struct page bytes). */
static void test_s390_text_from_vmemmap_with_max_pfn(void) {
  struct engine e;
  engine_init(&e);
  unsigned long v_mm = 0x3FE0000000000ul; /* arbitrary VMEMMAP address */
  unsigned long max_pfn = 0x100000ul;     /* 1 M pages → 64 MiB vmemmap */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation s = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &s);

  const rule_fn rules[] = {rule_s390_text_from_belows};
  engine_run(&e, rules, 1);

#if defined(__s390__) || defined(__s390x__)
  /* expect ≥ V_mm + vmemmap_size + MODULES_LEN + 1
   *        = V_mm + 64 MiB + 2 GiB + 1 */
  unsigned long expect = v_mm + (max_pfn * 64ul) + 0x80000000ul + 1ul;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= expect);
#else
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
#endif
}

/* The size is taken where it is plausible, with its confidence and id, and an
 * implausible one leaves nothing behind for a caller to cite. */
static void test_struct_page_bytes_observed(void) {
  static const struct {
    unsigned long stated, want;
  } sizes[] = {{1ul, 1ul},
               {64ul, 64ul},
               {1ul << 20, 1ul << 20},
               {(1ul << 20) + 1, 0},
               {ULONG_MAX, 0}};
  static struct engine e;
  enum kasld_confidence conf;
  uint32_t src;

  for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_STRUCT_PAGE_BYTES, sizes[i].stated, CONF_PARSED);
    uint32_t id = evidence_add(&e.ev, &o);
    conf = CONF_TIMING;
    src = 99;
    TH_CHECK(kasld_struct_page_bytes_observed(&e.ev, &conf, &src) ==
             sizes[i].want);
    TH_CHECK(conf == (sizes[i].want ? CONF_PARSED : CONF_UNKNOWN));
    TH_CHECK(src == (sizes[i].want ? id : 0));
    TH_CHECK(kasld_struct_page_bytes_observed(&e.ev, NULL, NULL) ==
             sizes[i].want);
  }

  engine_init(&e);
  conf = CONF_TIMING;
  src = 99;
  TH_CHECK(kasld_struct_page_bytes_observed(&e.ev, &conf, &src) == 0);
  TH_CHECK(conf == CONF_UNKNOWN && src == 0);
}

/* Each rule that uses the size answers differently when one is stated, so a
 * rule that stopped reading it fails here. An implausible size leaves the
 * answer there is without one. */
static void test_struct_page_bytes_changes_the_answer(void) {
  static const unsigned long implausible = (1ul << 20) + 1;
#if defined(__x86_64__)
  /* 64 TiB of RAM takes a 1 TiB vmemmap at 64 bytes a page and 2 TiB at 128,
   * and the base is at least that far below the CPU entry area, which is at
   * 0xfffffe0000000000. */
  static const struct {
    unsigned long stated, upper;
  } cases[] = {{0, 0xfffffd0000000000ul},
               {64ul, 0xfffffd0000000000ul},
               {128ul, 0xfffffc0000000000ul},
               {implausible, 0xfffffd0000000000ul}};
  static struct engine e;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    engine_init(&e);
    struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, 1ul << 34, CONF_PARSED);
    struct observation sp =
        mk_scalar(SF_STRUCT_PAGE_BYTES, cases[i].stated, CONF_PARSED);
    evidence_add(&e.ev, &pf);
    uint32_t id = cases[i].stated ? evidence_add(&e.ev, &sp) : 0;
    /* The rule waits for a known floor under the vmalloc area. */
    e.est[Q_VMALLOC_BASE].lo = 0xffffc90000000000ul;
    e.est[Q_VMALLOC_BASE].lo_binding = 1;
    e.est[Q_VMALLOC_BASE].lo_conf = CONF_INFERRED;
    struct constraint out[4];
    int n = rule_x86_64_vmemmap_base_bound(&e.ev, e.est, out, 4), found = 0;
    for (int k = 0; k < n; k++) {
      if (out[k].op != C_UPPER_BOUND)
        continue;
      found = 1;
      TH_CHECK(out[k].value == cases[i].upper);
      const int cited = id != 0 && cases[i].stated != implausible;
      TH_CHECK(out[k].lineage_count == 1 + cited);
      TH_CHECK(!cited || out[k].derived_from[1] == id);
    }
    TH_CHECK(found);
  }
#elif defined(__aarch64__)
  /* A 48-bit vmemmap starts at 0xfffffdffc0000000 with 64 bytes a page and at
   * 0xfffffbffc0000000 with 128, so an address between the two is evidence of
   * 52 bits only for the smaller size. */
  static const struct {
    unsigned long stated;
    int wide;
  } maps[] = {{0, 1}, {64ul, 1}, {128ul, 0}, {implausible, 1}};
  static struct engine e;
  for (size_t i = 0; i < sizeof(maps) / sizeof(maps[0]); i++) {
    engine_init(&e);
    struct observation mm =
        mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, 0xfffffc0000000000ul,
               LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
    struct observation sp =
        mk_scalar(SF_STRUCT_PAGE_BYTES, maps[i].stated, CONF_PARSED);
    evidence_add(&e.ev, &mm);
    uint32_t id = maps[i].stated ? evidence_add(&e.ev, &sp) : 0;
    struct constraint out[4];
    int n = rule_arm64_va_bits_from_vmemmap(&e.ev, e.est, out, 4);
    TH_CHECK((n > 0) == maps[i].wide);
    for (int k = 0; k < n; k++) {
      const int cited = id != 0 && maps[i].stated != implausible;
      TH_CHECK(out[k].lineage_count == 1 + cited);
      TH_CHECK(!cited || out[k].derived_from[1] == id);
    }
  }

  /* The newest layout at 48 bits, with 64 bytes a page. At 72 its vmemmap is
   * twice as big and the vmalloc area cannot have this size. */
  static const struct {
    unsigned long stated;
    int fits;
  } areas[] = {{0, 1}, {64ul, 1}, {72ul, 0}, {implausible, 1}};
  for (size_t i = 0; i < sizeof(areas) / sizeof(areas[0]); i++) {
    engine_init(&e);
    struct observation vt =
        mk_scalar(SF_VMALLOC_TOTAL, 135288315904ul * 1024ul, CONF_PARSED);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
    struct observation sp =
        mk_scalar(SF_STRUCT_PAGE_BYTES, areas[i].stated, CONF_PARSED);
    evidence_add(&e.ev, &vt);
    evidence_add(&e.ev, &ps);
    if (areas[i].stated)
      evidence_add(&e.ev, &sp);
    struct constraint out[4];
    int n = rule_arm64_va_bits_from_vmalloc(&e.ev, e.est, out, 4);
    TH_CHECK(n == areas[i].fits);
    TH_CHECK(n == 0 || out[0].value == 48ul);

    unsigned long base = 0;
    enum kasld_confidence conf = CONF_UNKNOWN;
    TH_CHECK(kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE,
                                   0xffffa25a03400000ul, &base,
                                   &conf) == areas[i].fits);
    TH_CHECK(base == (areas[i].fits ? 0xffff800080000000ul : 0));
  }
#elif defined(__s390x__)
  /* 3400 GiB of RAM needs 53 GiB of vmemmap at 64 bytes a page, which leaves
   * room below the 4 TiB limit of three levels, and 212 GiB at 256, which does
   * not. 256 is what the rule assumes when no size is stated. */
  static const struct {
    unsigned long stated;
    int three;
  } cases[] = {{0, 0}, {64ul, 1}, {256ul, 0}, {implausible, 0}};
  static struct engine e;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    engine_init(&e);
    struct observation facts[] = {
        mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED),
        mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED),
        mk_scalar(SF_PHYS_MAX_PFN, 3400ul << 18, CONF_PARSED),
        mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED),
        mk_scalar(SF_CMDLINE_VMALLOC, 0ul, CONF_PARSED),
        mk_scalar(SF_STRUCT_PAGE_BYTES, cases[i].stated, CONF_PARSED)};
    const size_t n_facts =
        sizeof(facts) / sizeof(facts[0]) - (cases[i].stated ? 0 : 1);
    for (size_t k = 0; k < n_facts; k++)
      evidence_add(&e.ev, &facts[k]);
    struct constraint out[4];
    int n = rule_s390_va_bits_from_config(&e.ev, e.est, out, 4);
    TH_CHECK(n == cases[i].three);
    TH_CHECK(n == 0 || (out[0].op == C_EQUALS && out[0].value == 42ul));
  }
#else
  (void)implausible;
  TH_CHECK(1);
#endif
}

/* SF_STRUCT_PAGE_BYTES, when present, replaces the 64-byte default: the VMEMMAP
 * rung's floor uses the exact vmemmap-per-frame size and is strictly tighter.
 */
static void test_s390_text_from_belows_uses_struct_page_fact(void) {
  struct engine e;
  engine_init(&e);
  unsigned long v_mm = 0x3FE0000000000ul;
  unsigned long max_pfn = 0x100000ul;
  unsigned long sp = 80ul; /* exact sizeof(struct page) from BTF, != 64 */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  struct observation sb = mk_scalar(SF_STRUCT_PAGE_BYTES, sp, CONF_PARSED);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &pf);
  evidence_add(&e.ev, &sb);

  const rule_fn rules[] = {rule_s390_text_from_belows};
  engine_run(&e, rules, 1);

#if defined(__s390__) || defined(__s390x__)
  unsigned long expect = v_mm + (max_pfn * sp) + 0x80000000ul + 1ul;
  unsigned long fallback = v_mm + (max_pfn * 64ul) + 0x80000000ul + 1ul;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= expect); /* uses the exact 80 bytes */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >
           fallback); /* tighter than the default */
#else
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
#endif
}

/* No SF_PHYS_MAX_PFN: rule still fires with vmemmap_size=0, giving the looser
 * (still sound) bound V_mm + MODULES_LEN + 1. */
static void test_s390_text_from_vmemmap_no_max_pfn(void) {
  struct engine e;
  engine_init(&e);
  unsigned long v_mm = 0x3FE0000000000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_s390_text_from_belows};
  engine_run(&e, rules, 1);
#if defined(__s390__) || defined(__s390x__)
  unsigned long expect = v_mm + 0x80000000ul + 1ul;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= expect);
#else
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
#endif
}

/* No VMEMMAP observation → no constraint. */
static void test_s390_text_from_vmemmap_no_obs(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_s390_text_from_belows};
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
}

/* s390_text_segment_mod: a PHYS/KERNEL_IMAGE observation pins
 * Q_VIRT_IMAGE_BASE's stride class to (phys mod 1 MiB). */

static void test_s390_text_segment_mod_fires(void) {
  struct engine e;
  engine_init(&e);
  unsigned long phys_anchor = 0x12340000ul; /* low 20 bits = 0x40000 */
  struct observation img =
      mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, phys_anchor,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &img);
  const rule_fn rules[] = {rule_s390_text_segment_mod};
  engine_run(&e, rules, 1);
#if defined(__s390__) || defined(__s390x__)
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0x100000ul);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride_offset ==
           (phys_anchor % 0x100000ul));
  TH_CHECK(!estimate_is_bottom(&e.est[Q_VIRT_IMAGE_BASE],
                               &quantities[Q_VIRT_IMAGE_BASE]));
#else
  /* Inert off s390 — the rule's #if guard returns 0 and the estimate's
   * stride stays at its top (= 0). */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
#endif
}

static void test_s390_text_segment_mod_no_anchor(void) {
  struct engine e;
  engine_init(&e);
  /* No PHYS/KERNEL_IMAGE observation — rule should not fire. */
  const rule_fn rules[] = {rule_s390_text_segment_mod};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
}

/* SOUNDNESS: a non-base PHYS kernel-image sample (interior, at an unknown
 * offset from _text) must NOT drive the residue — its low bits differ from the
 * true base's, so emitting a stride would exclude the true virt _text from the
 * residue class. The POS_BASE guard skips it. */
static void test_s390_text_segment_mod_interior_skipped(void) {
  struct engine e;
  engine_init(&e);
  /* Interior sample 0x4000 above a 1 MiB-aligned base: the residue (0x4000) is
   * itself IMAGE_ALIGN-aligned, so only the POS_BASE guard — not the grid
   * check — can reject this witness. */
  struct observation o =
      mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, 0x1004000ul, SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_s390_text_segment_mod};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0); /* skipped on every arch */
}

/* A POS_BASE anchor off the IMAGE_ALIGN (16 KiB) grid is a bad witness; the
 * rule skips it rather than emit a stride that would force bottom. */
static void test_s390_text_segment_mod_unaligned_skipped(void) {
  struct engine e;
  engine_init(&e);
  unsigned long bad = 0x1001000ul; /* 4 KiB-aligned, not 16 KiB */
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, bad,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_s390_text_segment_mod};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0); /* skipped on every arch */
}

/* arm64_text_residue_to_virt: a PHYS KERNEL_IMAGE base pins Q_VIRT_IMAGE_BASE's
 * stride class to (phys_text mod 2 MiB) — the arm64 virt/phys text coupling. */

static void test_arm64_text_residue_to_virt_image_base(void) {
  struct engine e;
  engine_init(&e);
  /* A real EFI placement: phys _text off the 2 MiB grid, on the 64 KiB grid. */
  unsigned long phys_text = 0xa2b10000ul; /* mod 2 MiB = 0x110000 */
  struct observation img =
      mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, phys_text,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &img);
  const rule_fn rules[] = {rule_arm64_text_residue_to_virt};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0x200000ul);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride_offset == (phys_text % 0x200000ul));
  /* SOUNDNESS: the residue class is non-empty (a virt base congruent to
   * phys_text mod 2 MiB exists), so the stride does not force bottom / exclude
   * the true coupling-consistent virt _text. */
  TH_CHECK(!estimate_is_bottom(&e.est[Q_VIRT_IMAGE_BASE],
                               &quantities[Q_VIRT_IMAGE_BASE]));
#else
  /* Inert off arm64. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
#endif
}

/* A KERNEL_TEXT witness is _stext, which is the image base plus the head gap.
 * Normalizing it back to the base means subtracting that gap, and on arm64 the
 * gap is a RANGE (64 KiB up to the 2 MiB segment alignment a kernel aligning
 * rodata to a section boundary produces), not one value. An error inside that
 * range is not absorbed by the 2 MiB modulus, so the residue class computed
 * from a guessed gap need not contain the truth. A residue is an equality on
 * the low bits and has no weaker form, so the witness is skipped: no stride.
 * The image-base witness above is what still yields one. */
static void test_arm64_text_residue_to_virt_stext_declined(void) {
  struct engine e;
  engine_init(&e);
  unsigned long phys_text = 0xa2b10000ul;           /* mod 2 MiB = 0x110000 */
  unsigned long phys_stext = phys_text + 0x10000ul; /* + a head gap */
  struct observation t = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, phys_stext,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &t);
  const rule_fn rules[] = {rule_arm64_text_residue_to_virt};
  engine_run(&e, rules, 1);
  (void)phys_text;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
}

/* A phys anchor NOT on the image-alignment (64 KiB) grid is a bad witness; the
 * rule skips it rather than emit a stride that (combined with the base align)
 * would leave no candidate and force bottom. */
static void test_arm64_text_residue_to_virt_unaligned_skipped(void) {
  struct engine e;
  engine_init(&e);
  unsigned long bad = 0xa2b11000ul; /* 4 KiB-aligned, not 64 KiB */
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, bad,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_arm64_text_residue_to_virt};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0); /* skipped on every arch */
}

static void test_arm64_text_residue_to_virt_no_anchor(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_arm64_text_residue_to_virt};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
}

/* arm64_text_residue_to_phys: a VIRT KERNEL_IMAGE base pins Q_PHYS_IMAGE_BASE's
 * stride class to (virt_text mod 2 MiB) — the reverse of
 * arm64_text_residue_to_virt and the arm64 mirror of s390_phys_segment_mod. */

static void test_arm64_text_residue_to_phys_image_base(void) {
  struct engine e;
  engine_init(&e);
  /* A real arm64 placement: virt _text off the 2 MiB grid, on the 64 KiB grid.
   */
  unsigned long virt_text = 0xffff9ea2fd110000ul; /* mod 2 MiB = 0x110000 */
  struct observation img =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, virt_text,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &img);
  const rule_fn rules[] = {rule_arm64_text_residue_to_phys};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0x200000ul);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride_offset == (virt_text % 0x200000ul));
  /* SOUNDNESS: the residue class is non-empty within the phys window, so the
   * stride does not force bottom / exclude the coupling-consistent phys _text.
   */
  TH_CHECK(!estimate_is_bottom(&e.est[Q_PHYS_IMAGE_BASE],
                               &quantities[Q_PHYS_IMAGE_BASE]));
#else
  /* Inert off arm64. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
#endif
}

/* The virt -> phys mirror of the _stext case above: the head gap is a range on
 * arm64, so an _stext witness cannot be normalized to the image base and the
 * rule emits no residue rather than one that may exclude the truth. */
static void test_arm64_text_residue_to_phys_stext_declined(void) {
  struct engine e;
  engine_init(&e);
  unsigned long virt_text = 0xffff9ea2fd110000ul;   /* mod 2 MiB = 0x110000 */
  unsigned long virt_stext = virt_text + 0x10000ul; /* + a head gap */
  struct observation t = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, virt_stext,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &t);
  const rule_fn rules[] = {rule_arm64_text_residue_to_phys};
  engine_run(&e, rules, 1);
  (void)virt_text;
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
}

/* A virt anchor NOT on the image-alignment (64 KiB) grid is a bad witness; the
 * rule skips it rather than emit a stride that would force bottom. */
static void test_arm64_text_residue_to_phys_unaligned_skipped(void) {
  struct engine e;
  engine_init(&e);
  unsigned long bad = 0xffff9ea2fd111000ul; /* 4 KiB-aligned, not 64 KiB */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, bad,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_arm64_text_residue_to_phys};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0); /* skipped on every arch */
}

static void test_arm64_text_residue_to_phys_no_anchor(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_arm64_text_residue_to_phys};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
}

/* s390_phys_segment_mod: a VIRT KERNEL_IMAGE base pins Q_PHYS_IMAGE_BASE's
 * stride class to (virt_text mod 1 MiB) — the reverse of s390_text_segment_mod.
 */

static void test_s390_phys_segment_mod_fires(void) {
  struct engine e;
  engine_init(&e);
  /* virt _text: 16 KiB-granular, off the 1 MiB grid (a real s390 placement). */
  unsigned long virt_text = 0x3fffe774000ul; /* mod 1 MiB = 0x74000 */
  struct observation img =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, virt_text,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &img);
  const rule_fn rules[] = {rule_s390_phys_segment_mod};
  engine_run(&e, rules, 1);
#if defined(__s390__) || defined(__s390x__)
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0x100000ul);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride_offset == (virt_text % 0x100000ul));
  /* SOUNDNESS: the residue class is non-empty within the phys window, so the
   * stride does not force bottom / exclude the coupling-consistent phys _text.
   */
  TH_CHECK(!estimate_is_bottom(&e.est[Q_PHYS_IMAGE_BASE],
                               &quantities[Q_PHYS_IMAGE_BASE]));
#else
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
#endif
}

/* A virt anchor not on the IMAGE_ALIGN (16 KiB) grid is a bad witness; skip it
 * rather than emit a stride that would leave no candidate and force bottom. */
static void test_s390_phys_segment_mod_unaligned_skipped(void) {
  struct engine e;
  engine_init(&e);
  unsigned long bad = 0x3fffe771000ul; /* 4 KiB-aligned, not 16 KiB */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, bad,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_s390_phys_segment_mod};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0); /* skipped on every arch */
}

static void test_s390_phys_segment_mod_no_anchor(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_s390_phys_segment_mod};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
}

/* s390_text_no_random: when SF_PHYS_KASLR_RANDOMIZATION_FAILED is present on
 * s390, the boot stub places the kernel image at low physical memory
 * (IMAGE_BASE_OFFSET on pre-v6.8, or ALIGN(mem_safe_offset, 1MiB) on v6.8+).
 * The rule emits a 256 MiB upper bound at CONF_HEURISTIC. */

static void test_s390_text_no_random_fires_with_signal(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  struct observation s =
      mk_scalar(SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  evidence_add(&e.ev, &s);

  const rule_fn rules[] = {rule_s390_text_no_random};
  engine_run(&e, rules, 1);
  /* Upper bound at 256 MiB; lower bound stays at the honest floor. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == 256ul * 1024ul * 1024ul);
#endif
}

/* Without the signal, the rule must not fire — guards against a
 * regression that emits the bound on every s390 run. */
static void test_s390_text_no_random_inert_without_signal(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  /* No SF_PHYS_KASLR_RANDOMIZATION_FAILED. */
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);

  const rule_fn rules[] = {rule_s390_text_no_random};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi);
#endif
}

/* The s390 no-PRNG empirical fixture (t_phys = 0xaa0000 = ~10.6 MiB):
 * with the new rule firing, the resolved window still admits the true
 * displaced text base. Regression guard tying the chosen constant to
 * the empirical case. */
static void test_s390_text_no_random_admits_empirical_phys(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  struct observation s =
      mk_scalar(SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  evidence_add(&e.ev, &s);

  const rule_fn rules[] = {rule_s390_text_no_random};
  engine_run(&e, rules, 1);
  const unsigned long empirical_phys = 0xaa0000ul;
  TH_CHECK(empirical_phys <= e.est[Q_PHYS_IMAGE_BASE].hi);
  TH_CHECK(empirical_phys >= e.est[Q_PHYS_IMAGE_BASE].lo);
#endif
}

/* s390_image_base_from_config: a parsed kernel config (CONFIG_S390=y) resolves
 * the s390 text layout via SF_VIRT_KERNEL_IMAGE_BASE without trusting version
 * numbers — a positive value (CONFIG_KERNEL_IMAGE_BASE) names the modern high
 * layout's KASLR-OFF base; 0 (knob absent) caps the base at the top of RAM for
 * the identity-mapped layout. */

/* Modern, KASLR live: the configured base is where the image sits when KASLR is
 * OFF, so on its own it licenses no narrowing. setup_kernel_memory_layout()'s
 * randomizing branch anchors the image at the TOP of the address space
 * (kernel_end = vmax - pos * THREAD_SIZE) over a range
 * [vmax - kaslr_len, vmax], kaslr_len = max(KASLR_LEN, vmax - vsize) — whose
 * floor lies below the configured base. The rule must stay inert. */
static void test_s390_image_base_from_config_no_floor_while_kaslr_live(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  const unsigned long cfg =
      0x3FFE0000000ul; /* CONFIG_KERNEL_IMAGE_BASE default */
  struct observation s = mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, cfg, CONF_PARSED);
  evidence_add(&e.ev, &s);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);

  const rule_fn rules[] = {rule_s390_image_base_from_config};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);

  /* The randomization range's HIGHEST possible floor is vmax - KASLR_LEN,
   * reached when the vmem estimate leaves less than KASLR_LEN (2 GiB) free; no
   * configuration places the floor above it. On 3-level paging vmax is
   * _REGION2_SIZE, putting that placement 1.5 GiB below the configured base —
   * so a floor at the configured base excludes it whatever the guest. */
  const unsigned long vmax_3level = 1ul << 42;   /* _REGION2_SIZE */
  const unsigned long kaslr_len_min = 1ul << 31; /* KASLR_LEN */
  const unsigned long highest_possible_floor = vmax_3level - kaslr_len_min;
  TH_CHECK(highest_possible_floor < cfg);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= highest_possible_floor &&
           highest_possible_floor <= e.est[Q_VIRT_IMAGE_BASE].hi);

  /* Measured: a 1 GiB 3-level guest prints "Randomization range:
   * 0x10180402000-0x40000000000", so the reachable floor tracks the vmem
   * estimate and drops further as memory shrinks. */
  const unsigned long observed_floor = 0x10180402000ul;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= observed_floor &&
           observed_floor <= e.est[Q_VIRT_IMAGE_BASE].hi);
#endif
}

/* Modern + KASLR off: s390 owns its no-KASLR base here (the generic
 * compile-time-default disabled-pin is opted out). With the layout resolved by
 * the PARSED config and the base confirmed non-sliding, the floor becomes an
 * exact pin — and at a parsed off-signal it is sound, reaching the guaranteed
 * window. */
static void test_s390_image_base_from_config_modern_pin_when_kaslr_off(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  const unsigned long cfg = 0x3FFE0000000ul;
  struct observation s = mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, cfg, CONF_PARSED);
  struct observation off = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  evidence_add(&e.ev, &s);
  evidence_add(&e.ev, &off);
  const rule_fn rules[] = {rule_s390_image_base_from_config};

  /* CONFIG_KERNEL_IMAGE_BASE is the LOAD address; _text sits IMAGE_BASE_OFFSET
   * into the image. The pin is therefore the sum, not the raw config value —
   * pinning the raw value put the truth one offset BELOW the window on a live
   * nokaslr boot. The expected value is the arch's own no-KASLR text base, so
   * asserting against KERNEL_VIRT_TEXT_DEFAULT states the property rather than
   * restating the arithmetic. */
  const unsigned long want = cfg + (unsigned long)IMAGE_BASE_OFFSET;
  TH_CHECK(want == (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);

  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == want);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == want);

  /* Sound floor: a PARSED off-signal keeps the pin in the guaranteed window. */
  e.ev.n_verdicts = 0;
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == want);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == want);
#endif
}

/* Identity-mapped: value 0 caps Q_VIRT_IMAGE_BASE at the top of spanned RAM
 * (max_pfn), far below the architectural vmax, while admitting the low
 * identity-mapped _text. */
static void test_s390_image_base_from_config_identity_ceiling(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  struct observation sel = mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0, CONF_PARSED);
  struct observation pfn =
      mk_scalar(SF_PHYS_MAX_PFN, 0x80000ul, CONF_PARSED); /* 2 GiB of RAM */
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 0x1000ul, CONF_PARSED);
  evidence_add(&e.ev, &sel);
  evidence_add(&e.ev, &pfn);
  evidence_add(&e.ev, &ps);

  const rule_fn rules[] = {rule_s390_image_base_from_config};
  engine_run(&e, rules, 1);
  const unsigned long ram_top = 0x80000ul * 0x1000ul;
  /* The top is one past the last RAM byte and the image has to fit below it,
   * so the cap comes down by the image size; with none observed that is the
   * conservative floor. Admitting the top itself is what costs a whole bit on
   * a window that is a power-of-two multiple of the grid. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == ram_top - KASLD_MIN_IMAGE_SIZE);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi < ram_top);
  /* The low identity-mapped _text still survives the tighter cap. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= 0x200ul &&
           0x200ul <= e.est[Q_VIRT_IMAGE_BASE].hi);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  TH_CHECK(ram_top <
           top.hi); /* genuinely tighter than the architectural vmax */

  /* An observed image size is larger than the assumed floor, so it subtracts
   * more; the cap tracks the evidence rather than the constant. */
  struct engine e2;
  engine_init(&e2);
  evidence_add(&e2.ev, &sel);
  evidence_add(&e2.ev, &pfn);
  evidence_add(&e2.ev, &ps);
  struct observation sz = mk_scalar(SF_IMAGE_SIZE_MIN, 0xa00000ul, CONF_PARSED);
  evidence_add(&e2.ev, &sz);
  engine_run(&e2, rules, 1);
  TH_CHECK(e2.est[Q_VIRT_IMAGE_BASE].hi == ram_top - 0xa00000ul);
  TH_CHECK(0x200ul <= e2.est[Q_VIRT_IMAGE_BASE].hi);
#endif
}

/* No selector fact (config unreadable) → inert; the window stays at the honest
 * top, preserving the sound historical-layout-spanning behaviour. */
static void test_s390_image_base_from_config_inert_without_fact(void) {
#if defined(__s390__) || defined(__s390x__)
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  const rule_fn rules[] = {rule_s390_image_base_from_config};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
#endif
}

/* The s390 layout-generation predicates, which four consumers read: both
 * module-band rules, the identity coupling and the layout renderer. Tested
 * directly because they are the whole of the arrangement decision, and a wrong
 * answer from any of them either derives a band from the wrong arrangement or
 * silently gives up a correct derivation.
 *
 * The degenerate-window case is the one that needs a test rather than a
 * reading: a caller holds a zero window exactly when the read meant to fill it
 * failed, and every module address is trivially at or above zero -- so without
 * the guard the predicate answers IDENTITY from the absence of a window. */
static void test_s390_layout_generation_predicates(void) {
#if defined(__s390__) || defined(__zarch__)
  const unsigned long vt_lo = 0x20000000000ul, vt_hi = 0x30000000000ul;

  /* No window: no witness, whichever side the address would fall on. */
  TH_CHECK(s390_layout_from_module_addr(0x3ff80000000ul, 0, 0) ==
           S390_LAYOUT_UNPROVEN);
  TH_CHECK(s390_layout_from_module_addr(1ul, 0, 0) == S390_LAYOUT_UNPROVEN);
  /* Inverted, and no address at all. */
  TH_CHECK(s390_layout_from_module_addr(0x25000000000ul, vt_hi, vt_lo) ==
           S390_LAYOUT_UNPROVEN);
  TH_CHECK(s390_layout_from_module_addr(0, vt_lo, vt_hi) ==
           S390_LAYOUT_UNPROVEN);

  /* Below every admissible image base: the band is against the image. */
  TH_CHECK(s390_layout_from_module_addr(vt_lo - 1ul, vt_lo, vt_hi) ==
           S390_LAYOUT_UNCOUPLED);
  /* At or above every admissible image base: the band is at the top. */
  TH_CHECK(s390_layout_from_module_addr(vt_hi, vt_lo, vt_hi) ==
           S390_LAYOUT_IDENTITY);
  TH_CHECK(s390_layout_from_module_addr(0x3ff80000000ul, vt_lo, vt_hi) ==
           S390_LAYOUT_IDENTITY);
  /* Inside the window: the window still spans it, so nothing is proven. */
  TH_CHECK(s390_layout_from_module_addr(vt_lo + 1ul, vt_lo, vt_hi) ==
           S390_LAYOUT_UNPROVEN);

  /* The config selector. Presence carries the identity answer; a value cannot.
   */
  TH_CHECK(s390_layout_from_config(0, 0) == S390_LAYOUT_UNPROVEN);
  TH_CHECK(s390_layout_from_config(0, 0x3FFE0000000ul) == S390_LAYOUT_UNPROVEN);
  TH_CHECK(s390_layout_from_config(1, 0) == S390_LAYOUT_IDENTITY);
  TH_CHECK(s390_layout_from_config(1, 0x3FFE0000000ul) ==
           S390_LAYOUT_UNCOUPLED);

  /* The image ceiling. No uncoupled kernel puts its image below 512 GiB; above
   * it both layouts are possible. */
  TH_CHECK(s390_layout_from_image_ceiling(0) == S390_LAYOUT_UNPROVEN);
  TH_CHECK(s390_layout_from_image_ceiling(0x12344000ul) ==
           S390_LAYOUT_IDENTITY);
  TH_CHECK(s390_layout_from_image_ceiling(0x7fffffc000ul) ==
           S390_LAYOUT_IDENTITY);
  TH_CHECK(s390_layout_from_image_ceiling(0x8000000000ul) ==
           S390_LAYOUT_UNPROVEN);
  TH_CHECK(s390_layout_from_image_ceiling(0x3ffe0100000ul) ==
           S390_LAYOUT_UNPROVEN);

  /* Combining. Any witness alone answers; agreement answers; disagreement
   * refuses rather than picking a side, which is what keeps a config
   * describing another kernel from overriding a measured address. A third
   * witness does not settle a disagreement between the other two. */
  const enum s390_layout_generation all[] = {
      S390_LAYOUT_UNPROVEN, S390_LAYOUT_IDENTITY, S390_LAYOUT_UNCOUPLED};
  for (int a = 0; a < 3; a++)
    for (int b = 0; b < 3; b++)
      for (int c = 0; c < 3; c++) {
        int identity = 0, uncoupled = 0;
        const int votes[] = {a, b, c};
        for (int k = 0; k < 3; k++) {
          identity += all[votes[k]] == S390_LAYOUT_IDENTITY;
          uncoupled += all[votes[k]] == S390_LAYOUT_UNCOUPLED;
        }
        enum s390_layout_generation want = S390_LAYOUT_UNPROVEN;
        if (identity && !uncoupled)
          want = S390_LAYOUT_IDENTITY;
        else if (uncoupled && !identity)
          want = S390_LAYOUT_UNCOUPLED;
        TH_CHECK(s390_layout_proven(all[a], all[b], all[c]) == want);
      }
#endif
}

/* s390_identity_coupling: on an identity-mapped kernel the two bases are one
 * number. The figures are a pre-v6.10 kernel's in a 1 GiB guest. */
#if defined(__s390x__)
static void identity_add_base_conf(struct engine *e, enum kasld_addr_type type,
                                   unsigned long addr,
                                   enum kasld_confidence conf) {
  struct observation o = mk_obs(type, REGION_KERNEL_IMAGE, addr,
                                LO_SET | SAMPLE_SET, POS_BASE, conf);
  evidence_add(&e->ev, &o);
}

static void identity_add_base(struct engine *e, enum kasld_addr_type type,
                              unsigned long addr) {
  identity_add_base_conf(e, type, addr, CONF_PARSED);
}

static void identity_run(struct engine *e, enum kasld_confidence floor) {
  const rule_fn rules[] = {rule_text_pin_from_observation,
                           rule_s390_image_base_from_config,
                           rule_s390_identity_coupling};
  engine_run_full_floored(e, floor, rules, 3, NULL, 0);
}

static int identity_untouched(const struct engine *e, enum kasld_quantity q) {
  struct estimate top;
  quantities[q].init_top(&top);
  return e->est[q].lo == top.lo && e->est[q].hi == top.hi;
}
#endif

/* A virtual base below 512 GiB shows the layout by itself, so it gives the
 * physical base with no config. */
static void test_s390_identity_coupling_virt_to_phys(void) {
#if defined(__s390x__)
  const unsigned long text = 0x12344000ul;
  struct engine e;
  engine_init(&e);
  identity_add_base(&e, KASLD_TYPE_VIRT, text);
  identity_run(&e, CONF_INFERRED);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == text);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == text);
  /* Below a direct observation, so that one of the physical base wins. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo_conf == CONF_DERIVED);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi_conf == CONF_DERIVED);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0);
#endif
}

/* A physical base does not show the layout: both kinds of kernel are loaded low
 * in RAM. A config without the image-base option does. */
static void test_s390_identity_coupling_phys_to_virt(void) {
#if defined(__s390x__)
  const unsigned long text = 0x12344000ul;
  for (int with_config = 0; with_config < 2; with_config++) {
    struct engine e;
    engine_init(&e);
    identity_add_base(&e, KASLD_TYPE_PHYS, text);
    if (with_config) {
      struct observation sel =
          mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0, CONF_PARSED);
      evidence_add(&e.ev, &sel);
    }
    identity_run(&e, CONF_INFERRED);
    if (with_config) {
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == text);
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == text);
      TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0);
    } else {
      TH_CHECK(identity_untouched(&e, Q_VIRT_IMAGE_BASE));
      TH_CHECK(identity_untouched(&e, Q_PAGE_OFFSET));
    }
  }
#endif
}

/* SOUNDNESS: an uncoupled kernel's bases are independent, so neither is copied,
 * with or without the config that says so. */
static void test_s390_identity_coupling_uncoupled_inert(void) {
#if defined(__s390x__)
  for (int with_config = 0; with_config < 2; with_config++) {
    struct engine e;
    engine_init(&e);
    identity_add_base(&e, KASLD_TYPE_VIRT, 0x3fffe4b4000ul);
    if (with_config) {
      struct observation sel =
          mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
      evidence_add(&e.ev, &sel);
    }
    identity_run(&e, CONF_INFERRED);
    TH_CHECK(identity_untouched(&e, Q_PHYS_IMAGE_BASE));
    TH_CHECK(identity_untouched(&e, Q_PAGE_OFFSET));
  }
#endif
}

/* SOUNDNESS: a config that contradicts the measured window refuses the rule. */
static void test_s390_identity_coupling_contradiction_refuses(void) {
#if defined(__s390x__)
  struct engine e;
  engine_init(&e);
  identity_add_base(&e, KASLD_TYPE_VIRT, 0x12344000ul);
  struct observation sel =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  evidence_add(&e.ev, &sel);
  identity_run(&e, CONF_INFERRED);
  TH_CHECK(identity_untouched(&e, Q_PHYS_IMAGE_BASE));
#endif
}

/* SOUNDNESS: a copy is trusted no further than what proved the layout. A config
 * that may belong to another kernel moves the likely window only. */
static void test_s390_identity_coupling_weak_licence(void) {
#if defined(__s390x__)
  const unsigned long text = 0x12344000ul;
  struct engine e;
  engine_init(&e);
  identity_add_base(&e, KASLD_TYPE_PHYS, text);
  struct observation sel =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0, CONF_HEURISTIC);
  evidence_add(&e.ev, &sel);
  identity_run(&e, CONF_BRUTE);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == text);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == text);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo_conf == CONF_HEURISTIC);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi_conf == CONF_HEURISTIC);
  identity_run(&e, CONF_INFERRED);
  TH_CHECK(identity_untouched(&e, Q_VIRT_IMAGE_BASE));
  TH_CHECK(identity_untouched(&e, Q_PAGE_OFFSET));
#endif
}

/* The same for the edge that is copied: a guessed base, with the layout proved
 * by a parsed config, moves the other base's likely window only. */
static void test_s390_identity_coupling_weak_edge(void) {
#if defined(__s390x__)
  const unsigned long text = 0x12344000ul;
  struct engine e;
  engine_init(&e);
  identity_add_base_conf(&e, KASLD_TYPE_VIRT, text, CONF_HEURISTIC);
  struct observation sel = mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0, CONF_PARSED);
  evidence_add(&e.ev, &sel);
  identity_run(&e, CONF_BRUTE);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == text);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == text);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo_conf == CONF_HEURISTIC);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi_conf == CONF_HEURISTIC);
  identity_run(&e, CONF_INFERRED);
  TH_CHECK(identity_untouched(&e, Q_PHYS_IMAGE_BASE));
#endif
}

/* SOUNDNESS (self-edge): the rule reads and bounds both bases. Whatever sound
 * windows it is handed, however tight against the truth and on whichever side,
 * no bound it emits excludes the truth. */
static void test_s390_identity_coupling_self_edge_sound(void) {
#if defined(__s390x__)
  const unsigned long text = 0x12344000ul;
  const unsigned long below[] = {0ul, 0x4000ul, 0x1000000ul, text};
  const unsigned long above[] = {0ul, 0x4000ul, 0x2000000ul, 0x100000000ul};
  int emitted = 0;
  for (int c = 0; c < 4 * 4 * 4 * 4; c++) {
    struct engine e;
    engine_init(&e);
    struct estimate *vt = &e.est[Q_VIRT_IMAGE_BASE];
    struct estimate *pt = &e.est[Q_PHYS_IMAGE_BASE];
    quantities[Q_VIRT_IMAGE_BASE].init_top(vt);
    quantities[Q_PHYS_IMAGE_BASE].init_top(pt);
    vt->lo = text - below[c & 3];
    vt->hi = text + above[(c >> 2) & 3];
    pt->lo = text - below[(c >> 4) & 3];
    pt->hi = text + above[(c >> 6) & 3];
    vt->lo_binding = vt->hi_binding = KASLD_CONSTRAINT_ID(1);
    pt->lo_binding = pt->hi_binding = KASLD_CONSTRAINT_ID(2);
    struct constraint out[8];
    int n = rule_s390_identity_coupling(&e.ev, e.est, out, 8);
    emitted += n;
    for (int i = 0; i < n; i++) {
      if (out[i].q == Q_PAGE_OFFSET)
        TH_CHECK(out[i].op == C_EQUALS && out[i].value == 0);
      else if (out[i].op == C_UPPER_BOUND)
        TH_CHECK(out[i].value >= text);
      else
        TH_CHECK(out[i].op == C_LOWER_BOUND && out[i].value <= text);
    }
  }
  TH_CHECK(emitted > 0);
#endif
}

/* The residue rules take their source base from a settled estimate as well as
 * from a leak: a value the evidence leaves no alternative to is a base however
 * it was reached. Each arch's figures are a base off the modulus, so a residue
 * of zero cannot pass by accident. */
#if defined(__s390x__)
#define RESIDUE_RULES rule_s390_phys_segment_mod, rule_s390_text_segment_mod
#define RESIDUE_VIRT 0x3fffe774000ul
#define RESIDUE_PHYS 0x12374000ul
#define RESIDUE_MODULUS 0x100000ul
#elif defined(__aarch64__)
#define RESIDUE_RULES                                                          \
  rule_arm64_text_residue_to_phys, rule_arm64_text_residue_to_virt
#define RESIDUE_VIRT 0xffff800080230000ul
#define RESIDUE_PHYS 0x40630000ul
#define RESIDUE_MODULUS 0x200000ul
#elif defined(__arm__)
#define RESIDUE_RULES rule_arm32_text_residue
#define RESIDUE_VIRT 0xc0208000ul
#define RESIDUE_PHYS 0x40208000ul
#define RESIDUE_MODULUS 0x200000ul
#endif

#ifdef RESIDUE_RULES
/* Bound `q` to [lo, hi], then run the arch's residue rules. */
static void residue_run(struct engine *e, enum kasld_quantity q,
                        unsigned long lo, unsigned long hi,
                        enum kasld_confidence hi_conf) {
  struct observation l = mk_constraint(q, C_LOWER_BOUND, lo, CONF_PARSED);
  struct observation h = mk_constraint(q, C_UPPER_BOUND, hi, hi_conf);
  evidence_add(&e->ev, &l);
  evidence_add(&e->ev, &h);
  const rule_fn rules[] = {rule_constraint_passthrough, RESIDUE_RULES};
  engine_run(e, rules, (int)(sizeof(rules) / sizeof(rules[0])));
}
#endif

static void test_text_residue_from_settled_base(void) {
#ifdef RESIDUE_RULES
  for (int from_virt = 0; from_virt < 2; from_virt++) {
    const enum kasld_quantity src =
        from_virt ? Q_VIRT_IMAGE_BASE : Q_PHYS_IMAGE_BASE;
    const enum kasld_quantity dst =
        from_virt ? Q_PHYS_IMAGE_BASE : Q_VIRT_IMAGE_BASE;
    const unsigned long base = from_virt ? RESIDUE_VIRT : RESIDUE_PHYS;
    const unsigned long residue = base % RESIDUE_MODULUS;

    struct engine e;
    engine_init(&e);
    residue_run(&e, src, base, base, CONF_PARSED);
    TH_CHECK(e.est[dst].stride == RESIDUE_MODULUS);
    TH_CHECK(e.est[dst].stride_offset == residue);
    TH_CHECK(e.est[dst].stride_conf == CONF_PARSED);

    /* One edge is a guess, and the residue is worth no more than that edge. */
    engine_init(&e);
    residue_run(&e, src, base, base, CONF_HEURISTIC);
    TH_CHECK(e.est[dst].stride == RESIDUE_MODULUS);
    TH_CHECK(e.est[dst].stride_conf == CONF_HEURISTIC);

    /* SOUNDNESS: a window with room for a second base is not a base. */
    engine_init(&e);
    residue_run(&e, src, base, base + (unsigned long)IMAGE_ALIGN, CONF_PARSED);
    TH_CHECK(e.est[dst].stride == 0);

    /* A leak less trusted than the settled value does not displace it. */
    engine_init(&e);
    struct observation weak =
        mk_obs(from_virt ? KASLD_TYPE_VIRT : KASLD_TYPE_PHYS,
               REGION_KERNEL_IMAGE, base + (unsigned long)IMAGE_ALIGN,
               LO_SET | SAMPLE_SET, POS_BASE, CONF_HEURISTIC);
    evidence_add(&e.ev, &weak);
    residue_run(&e, src, base, base, CONF_PARSED);
    TH_CHECK(e.est[dst].stride_offset == residue);
    TH_CHECK(e.est[dst].stride_conf == CONF_PARSED);
  }
#if defined(__aarch64__)
  /* RAM can begin at 0 and hold the image there: a residue of 0, from the
   * settled base and from a leak alike. */
  struct engine e;
  engine_init(&e);
  residue_run(&e, Q_PHYS_IMAGE_BASE, 0, 0, CONF_PARSED);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == RESIDUE_MODULUS);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride_offset == 0);
  engine_init(&e);
  struct observation leak = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, 0,
                                   LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &leak);
  const rule_fn rules[] = {RESIDUE_RULES};
  engine_run(&e, rules, (int)(sizeof(rules) / sizeof(rules[0])));
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == RESIDUE_MODULUS);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride_offset == 0);
#endif
#endif
}

/* s390_va_bits_from_config reproduces setup_kernel_memory_layout()'s choice of
 * ASCE limit from parsed config facts. It can only ever prove the 4-level
 * limit: that needs any one disjunct, while 3-level needs all three false
 * including a vsize estimate the rule does not compute. The two inert cases
 * below are therefore the soundness tests -- a spurious pin would exclude the
 * truth on a 3-level kernel, which is every stock s390 guest. */

/* The configured base puts the image end above _REGION2_SIZE, so the 3-level
 * limit cannot hold the image and the kernel takes the 4-level branch. */
static void test_s390_va_bits_from_config_base_forces_4level(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  /* The value tests/vm/build-kernel gives the -4level cell. */
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x7FFFE0000000ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 53ul);
#endif
}

/* CONFIG_KASAN forces the 4-level branch whatever the base is. */
static void test_s390_va_bits_from_config_kasan_forces_4level(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 1ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 53ul);
#endif
}

/* SOUNDNESS: the DEFAULT base sits exactly at _REGION2_SIZE -
 * KERNEL_IMAGE_SIZE, so __NO_KASLR_END_KERNEL equals the limit rather than
 * exceeding it and the kernel takes the 3-level branch. Without KASAN the rule
 * must leave both candidates live -- pinning 53 here would exclude the truth on
 * every stock s390 guest, which is the 3-level case. */
static void test_s390_va_bits_from_config_default_base_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  /* The boundary is exact: one byte higher does force 4-level. */
  struct engine e2;
  engine_init(&e2);
  struct observation b2 =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul + 1ul, CONF_PARSED);
  evidence_add(&e2.ev, &b2);
  engine_run(&e2, rules, 1);
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e2.est[Q_VA_BITS], &v));
  TH_CHECK(v == 53ul);
#endif
}

/* SOUNDNESS: a zero base is the knob's ABSENCE, the identity-mapped
 * generations. There an enabled KASAN leaves the level genuinely open -- that
 * code picks between the two limits by a condition of its own -- so the rule
 * must not pin 4-level from the flag the way it does on the modern layout. */
static void test_s390_va_bits_from_config_preuncoupled_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b = mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 1ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
#endif
}

/* The 3-level direction. It needs ALL THREE disjuncts false, so the inert
 * cases below carry the soundness: each removes one input the proof depends
 * on, and a pin appearing without it would assert 3-level on a kernel that
 * may well have chosen 4. */

/* A 1 GiB guest, default base, no KASAN, no `vmalloc=`: the vmem estimate
 * comes in far below the 3-level limit and the level is proven. */
static void test_s390_va_bits_from_config_small_guest_proves_3level(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, 0x40000ul, CONF_PARSED);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 0x1000ul, CONF_PARSED);
  struct observation vm = mk_scalar(SF_CMDLINE_VMALLOC, 0ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &pf);
  evidence_add(&e.ev, &ps);
  evidence_add(&e.ev, &vm);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 42ul);
#endif
}

/* The identity-mapped generations reach the 3-level conclusion through the
 * same estimate: it bounds their comparison term for term, so an estimate
 * below the limit proves their comparison is below it too. Same 1 GiB guest as
 * the modern case, with the knob absent instead of present. */
static void test_s390_va_bits_from_config_preuncoupled_proves_3level(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b = mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, 0x40000ul, CONF_PARSED);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 0x1000ul, CONF_PARSED);
  struct observation vm = mk_scalar(SF_CMDLINE_VMALLOC, 0ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &pf);
  evidence_add(&e.ev, &ps);
  evidence_add(&e.ev, &vm);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 42ul);
#endif
}

/* SOUNDNESS: the KASLR-off shortcut is modern-only. The size comparison is
 * conjoined with kaslr_enabled() in the modern form, so a KASLR-off signal
 * falsifies that disjunct outright and the estimate is not needed; the
 * identity-mapped comparison holds whatever KASLR is doing. With the signal
 * present and the estimate's inputs absent, the modern layout pins 42 and
 * these generations must stay inert. */
static void test_s390_va_bits_from_config_preuncoupled_kaslr_off_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  struct observation d = mk_scalar(SF_VIRT_KASLR_DISABLED, 1ul, CONF_PARSED);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  unsigned long v;

  /* The identity-mapped generations: inert. */
  struct engine e;
  engine_init(&e);
  struct observation b0 =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0ul, CONF_PARSED);
  evidence_add(&e.ev, &b0);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &d);
  engine_run(&e, rules, 1);
  v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));

  /* The same evidence on the modern layout DOES conclude, which is what makes
   * the inertness above a denial rather than a missing input. */
  struct engine e2;
  engine_init(&e2);
  struct observation b1 =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  evidence_add(&e2.ev, &b1);
  evidence_add(&e2.ev, &k);
  evidence_add(&e2.ev, &d);
  engine_run(&e2, rules, 1);
  v = 0;
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e2.est[Q_VA_BITS], &v));
  TH_CHECK(v == 42ul);
#endif
}

/* The estimate must be an UPPER bound on what the kernel computes, or the
 * comparison against _REGION2_SIZE is meaningless. A 1 GiB 3-level guest
 * printed "vmem size estimated: 0x10180402000"; the rule's bound has to sit at
 * or above it. Written as a literal because a bound checked against a value
 * derived the same way checks nothing. */
static void test_s390_va_bits_from_config_estimate_is_an_upper_bound(void) {
#if defined(__s390__) || defined(__zarch__)
  const unsigned long measured = 0x10180402000ul; /* recorded boot */
  unsigned long ident = 1ul * GB, page = 0x1000ul, sp = 256ul, vsize;
  unsigned long mappable = ident > (unsigned long)S390_MAX_DCSS_ADDR
                               ? ident
                               : (unsigned long)S390_MAX_DCSS_ADDR;
#define RU(x, a) (((x) + (a) - 1ul) & ~((a) - 1ul))
  vsize = RU(2ul * GB + mappable, S390_REGION3_SIZE);
  vsize += RU((ident / page) * sp, S390_REGION3_SIZE) + S390_REGION3_SIZE;
  vsize += S390_REGION3_SIZE;
  vsize += S390_MODULES_LEN + S390_KASLR_LEN + S390_MODULES_LEN * 2ul;
  vsize += (unsigned long)S390_VMALLOC_DEFAULT_SIZE;
#undef RU
  TH_CHECK(vsize >= measured);
  TH_CHECK(vsize <= (unsigned long)S390_ASCE_LIMIT_3LEVEL);
#endif
}

/* SOUNDNESS: no `vmalloc=` fact means the command line was never read, so the
 * term is unbounded above and the estimate proves nothing. */
static void test_s390_va_bits_from_config_no_vmalloc_fact_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, 0x40000ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &pf);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
#endif
}

/* SOUNDNESS: a `vmalloc=` large enough to carry the estimate past the limit
 * leaves the disjunct open, so the level stays unresolved. */
static void test_s390_va_bits_from_config_huge_vmalloc_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, 0x40000ul, CONF_PARSED);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 0x1000ul, CONF_PARSED);
  struct observation vm =
      mk_scalar(SF_CMDLINE_VMALLOC, 4ul * 1024ul * GB, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &pf);
  evidence_add(&e.ev, &ps);
  evidence_add(&e.ev, &vm);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
#endif
}

/* SOUNDNESS: without the KASAN fact the first disjunct is open whatever the
 * estimate says, so neither direction concludes. */
static void test_s390_va_bits_from_config_no_kasan_fact_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation pf = mk_scalar(SF_PHYS_MAX_PFN, 0x40000ul, CONF_PARSED);
  struct observation vm = mk_scalar(SF_CMDLINE_VMALLOC, 0ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &pf);
  evidence_add(&e.ev, &vm);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
#endif
}

/* KASLR off falsifies the third disjunct outright -- it is conjoined with
 * kaslr_enabled() -- so the level follows with no estimate and no memory
 * facts at all. */
static void test_s390_va_bits_from_config_kaslr_off_proves_3level(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  struct observation b =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 0ul, CONF_PARSED);
  struct observation off = mk_scalar(SF_VIRT_KASLR_DISABLED, 1ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &off);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 42ul);
#endif
}

/* s390_module_ceiling_from_va_bits turns the same resolved paging level into
 * the module-base ceiling. The point of this rule is that it needs no anchor
 * established: the module region is the top thing in the address space under
 * both arrangements s390 has carried, so its base is a whole MODULES_LEN below
 * the limit either way. On a vantage that cannot establish which arrangement
 * booted, module_base_from_text declines and this is the only bound left. */
static void test_s390_module_ceiling_from_va_bits(void) {
#if defined(__s390__) || defined(__zarch__)
  const unsigned long modules_len = 2ul * 1024 * 1024 * 1024;
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);

  const rule_fn rules[] = {rule_va_bits_from_scalar,
                           rule_s390_module_ceiling_from_va_bits};

  /* 3-level resolved: the ceiling drops from the architectural top to
   * _REGION2_SIZE - MODULES_LEN, and still admits the true base a 3-level
   * address-space-top kernel produces (vmax - MODULES_LEN exactly). */
  struct engine e;
  engine_init(&e);
  struct observation v = mk_scalar(SF_VIRT_ADDR_BITS, 42ul, CONF_PARSED);
  evidence_add(&e.ev, &v);
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_MODULE_BASE].hi == S390_ASCE_LIMIT_3LEVEL - modules_len);
  TH_CHECK(e.est[Q_MODULE_BASE].hi < top.hi);
  TH_CHECK(S390_ASCE_LIMIT_3LEVEL - modules_len <= e.est[Q_MODULE_BASE].hi);
  /* And the image-relative arrangement's base, which sits far lower. */
  TH_CHECK(0x21e133b0000ul <= e.est[Q_MODULE_BASE].hi);

  /* 4-level resolved: a near no-op that cannot exclude the high placements. */
  struct engine e2;
  engine_init(&e2);
  struct observation v2 = mk_scalar(SF_VIRT_ADDR_BITS, 53ul, CONF_PARSED);
  evidence_add(&e2.ev, &v2);
  engine_run(&e2, rules, 2);
  TH_CHECK(0x1be166ead68000ul <= e2.est[Q_MODULE_BASE].hi); /* recorded boot */

  /* Unresolved: inert, and the window stands at the top admitting both. */
  struct engine e3;
  engine_init(&e3);
  engine_run(&e3, rules, 2);
  TH_CHECK(e3.est[Q_MODULE_BASE].hi == top.hi);
#endif
}

/* s390_text_ceiling_from_va_bits turns a resolved paging level into the text
 * ceiling. The 3-level case is the one that matters: _REGION2_SIZE is 2048
 * times smaller than the architectural top, so the bound is worth 11 bits
 * there and nothing at 4-level. The limit itself is never a base -- the boot
 * code puts the image below it -- so the bound comes down by the image size,
 * which is the difference between 2^28 + 1 candidates and 2^28. */
static void test_s390_text_ceiling_from_va_bits(void) {
#if defined(__s390__) || defined(__zarch__)
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);

  /* 3-level resolved: the ceiling drops to _REGION2_SIZE, floored to the grid,
   * and is genuinely tighter than the honest top. */
  struct engine e;
  engine_init(&e);
  struct observation v = mk_scalar(SF_VIRT_ADDR_BITS, 42ul, CONF_PARSED);
  evidence_add(&e.ev, &v);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_va_bits_from_scalar,
                           rule_s390_text_ceiling_from_va_bits};
  engine_run(&e, rules, 3);
  unsigned long align = e.est[Q_VIRT_KASLR_ALIGN].lo;
  if (align < (unsigned long)KASLR_VIRT_ALIGN)
    align = (unsigned long)KASLR_VIRT_ALIGN;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
           kasld_floor_virt_text_bound(
               S390_ASCE_LIMIT_3LEVEL - KASLD_MIN_IMAGE_SIZE, align));
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi < top.hi);
  /* The limit is not itself a base. Admitting it is what cost the bit. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi < S390_ASCE_LIMIT_3LEVEL);
  /* Sound: a real 3-level base sits below the limit and survives. */
  TH_CHECK(0x3fffe4b4000ul <= e.est[Q_VIRT_IMAGE_BASE].hi);

  /* 4-level resolved: the bound is the architectural top, so it narrows
   * nothing and cannot exclude the high placements that level allows. */
  struct engine e2;
  engine_init(&e2);
  struct observation v2 = mk_scalar(SF_VIRT_ADDR_BITS, 53ul, CONF_PARSED);
  evidence_add(&e2.ev, &v2);
  engine_run(&e2, rules, 3);
  TH_CHECK(0x13a21d342d4000ul <=
           e2.est[Q_VIRT_IMAGE_BASE].hi); /* recorded boot */

  /* Unresolved: inert, and the window stands at the top admitting both. */
  struct engine e3;
  engine_init(&e3);
  engine_run(&e3, rules, 3);
  TH_CHECK(e3.est[Q_VIRT_IMAGE_BASE].hi == top.hi);

  /* An observed image size is larger than the assumed floor, so it subtracts
   * more; the bound tracks the evidence rather than the constant. A real base
   * still survives, which is what stops the subtraction from over-narrowing. */
  struct engine e4;
  engine_init(&e4);
  struct observation v4 = mk_scalar(SF_VIRT_ADDR_BITS, 42ul, CONF_PARSED);
  evidence_add(&e4.ev, &v4);
  struct observation sz =
      mk_scalar(SF_IMAGE_SIZE_MIN, 0x1b4c000ul, CONF_PARSED); /* 27.3 MiB */
  evidence_add(&e4.ev, &sz);
  engine_run(&e4, rules, 3);
  TH_CHECK(e4.est[Q_VIRT_IMAGE_BASE].hi <
           kasld_floor_virt_text_bound(
               S390_ASCE_LIMIT_3LEVEL - KASLD_MIN_IMAGE_SIZE, align));
  TH_CHECK(0x3fffe4b4000ul <= e4.est[Q_VIRT_IMAGE_BASE].hi);
#endif
}

/* No config at all: inert. */
static void test_s390_va_bits_from_config_no_config_inert(void) {
#if defined(__s390__) || defined(__zarch__)
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_s390_va_bits_from_config};
  engine_run(&e, rules, 1);
  unsigned long v = 0;
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
#endif
}

/* x86_64_phys_floor_from_dma_zone: the image is above 16 MiB where fewer pages
 * are missing below it than an image takes. 158 and 670 are the counts of one
 * kernel loaded above 16 MiB and at 14 MiB. */
static void test_x86_64_phys_floor_from_dma_zone(void) {
  static struct engine e;
  const rule_fn rules[] = {rule_x86_64_phys_floor_from_dma_zone,
                           rule_physical_start_lower_bound};
  struct constraint c[2];
#if defined(__x86_64__)
  const unsigned long limit = KASLD_MIN_IMAGE_SIZE / PAGE_SIZE_MIN;
  const struct {
    unsigned long pages;
    int bounds;
  } cases[] = {{0, 1},     {158, 1}, {limit - 1, 1},
               {limit, 0}, {670, 0}, {2226, 0}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    engine_init(&e);
    struct observation p =
        mk_scalar(SF_PHYS_DMA_UNMANAGED_PAGES, cases[i].pages, CONF_PARSED);
    evidence_add(&e.ev, &p);
    TH_CHECK(rule_x86_64_phys_floor_from_dma_zone(&e.ev, e.est, c, 2) ==
             cases[i].bounds);
    /* On an EFI boot no other source guarantees the floor. */
    struct observation efi = mk_scalar(SF_EFI_PRESENT, 1, CONF_PARSED);
    struct observation start =
        mk_scalar(SF_PHYSICAL_START, ZONE_DMA_END, CONF_PARSED);
    evidence_add(&e.ev, &efi);
    evidence_add(&e.ev, &start);
    engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo ==
             (cases[i].bounds ? ZONE_DMA_END : PHYS_MIN_ANY_CONFIG));
  }

  /* No more certain than an inference, so a base read below it stands. */
  engine_init(&e);
  struct observation p =
      mk_scalar(SF_PHYS_DMA_UNMANAGED_PAGES, 158, CONF_PARSED);
  evidence_add(&e.ev, &p);
  TH_CHECK(rule_x86_64_phys_floor_from_dma_zone(&e.ev, e.est, c, 2) == 1);
  TH_CHECK(c[0].conf == CONF_INFERRED);
  TH_CHECK(c[0].lineage_count == 1);
  TH_CHECK(rule_x86_64_phys_floor_from_dma_zone(&e.ev, e.est, c, 0) == 0);

  /* A weaker count gives a weaker bound. */
  engine_init(&e);
  p = mk_scalar(SF_PHYS_DMA_UNMANAGED_PAGES, 158, CONF_HEURISTIC);
  evidence_add(&e.ev, &p);
  TH_CHECK(rule_x86_64_phys_floor_from_dma_zone(&e.ev, e.est, c, 2) == 1);
  TH_CHECK(c[0].conf == CONF_HEURISTIC);
#else
  (void)rules;
  engine_init(&e);
  struct observation p =
      mk_scalar(SF_PHYS_DMA_UNMANAGED_PAGES, 158, CONF_PARSED);
  evidence_add(&e.ev, &p);
#endif

  /* No count is not a count of none. */
  engine_init(&e);
  TH_CHECK(rule_x86_64_phys_floor_from_dma_zone(&e.ev, e.est, c, 2) == 0);
}

/* physical_start_lower_bound (1.1 fix): when SF_PHYSICAL_START is learned,
 * push Q_VIRT_IMAGE_BASE.lo + Q_PHYS_IMAGE_BASE.lo to the precise floor, the
 * physical one at CONF_PARSED only off EFI; without the scalar, fall back to
 * compile-time VIRT_TEXT_MIN_DEFAULT_CONFIG at CONF_HEURISTIC (overridable by
 * any real evidence). */

__attribute__((unused)) static void
test_physical_start_lower_bound_learned(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long learned = 0x800000ul; /* 8 MiB; below the default 16 MiB */
  struct observation o = mk_scalar(SF_PHYSICAL_START, learned, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_physical_start_lower_bound};
  engine_run(&e, rules, 1);
  /* Q_VIRT_IMAGE_BASE.lo raised to VIRT_TEXT_PLAUSIBLE_MIN + learned. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
           (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + learned);
  /* Q_PHYS_IMAGE_BASE.lo raised to learned. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == learned);
#endif
}

/* The guaranteed physical floor needs the decompressor to have placed the
 * kernel, which is certain only of a boot that was not through EFI. An EFI
 * boot, and one whose kind is not known, keep it for the likely window and fall
 * back to the lowest base any build admits. The virtual floor holds for all
 * three. */
__attribute__((unused)) static void
test_physical_start_lower_bound_physical_floor_needs_no_efi(void) {
#if defined(__x86_64__)
  const unsigned long learned = 0x1000000ul;
  const rule_fn rules[] = {rule_physical_start_lower_bound};
  for (int kind = 0; kind < 3; kind++) { /* 0: not EFI, 1: EFI, 2: unknown */
    struct engine e;
    engine_init(&e);
    struct observation o = mk_scalar(SF_PHYSICAL_START, learned, CONF_PARSED);
    evidence_add(&e.ev, &o);
    if (kind < 2) {
      struct observation efi =
          mk_scalar(SF_EFI_PRESENT, (unsigned long)kind, CONF_PARSED);
      evidence_add(&e.ev, &efi);
    }
    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == learned);

    engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo ==
             (kind == 0 ? learned : (unsigned long)PHYS_MIN_ANY_CONFIG));
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
             (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + learned);
  }
#endif
}

/* The randomizer looks for a physical address from the smaller of 512 MiB and
 * the load address, so a kernel compiled for a higher one may still land at
 * 512 MiB. The physical floor stops there; the virtual one does not, because
 * the virtual search starts from the compiled address itself. */
__attribute__((unused)) static void
test_physical_start_lower_bound_caps_the_physical_floor(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long learned = 0x28000000ul; /* 640 MiB */
  struct observation o = mk_scalar(SF_PHYSICAL_START, learned, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_physical_start_lower_bound};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == 0x20000000ul);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
           (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + learned);
#endif
}

/* No SF_PHYSICAL_START → heuristic falls back to compile-time
 * VIRT_TEXT_MIN_DEFAULT_CONFIG (same value the pre-widening top had).
 * Default-config kernels keep their tight window. */
__attribute__((unused)) static void
test_physical_start_lower_bound_heuristic(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_physical_start_lower_bound};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
           (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == (unsigned long)KERNEL_PHYS_DEFAULT);
#endif
}

/* The heuristic floor is overridable: a real text leak BELOW
 * VIRT_TEXT_MIN_DEFAULT_CONFIG survives (compile-time floor is a heuristic, the
 * leak is parsed and wins via the resolver's confidence priority). */
__attribute__((unused)) static void
test_physical_start_lower_bound_leak_below_heuristic(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  /* Sample below the default VIRT_TEXT_MIN_DEFAULT_CONFIG — simulates a kernel
   * built with CONFIG_PHYSICAL_START < default. */
  unsigned long below = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG -
                        (unsigned long)KASLR_VIRT_ALIGN; /* one slot below */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, below,
                                SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_physical_start_lower_bound,
                           rule_range_from_interior};
  engine_run(&e, rules, 2);
  /* The CONF_PARSED leak upper bound (text ≤ below) must coexist with the
   * window — i.e. the resolved window admits `below`. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= below);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == below);
#endif
}

/* arm64_coupling_validate: VIRT observations whose tagged region
 * disagrees with the address band are invalidated. */

static void test_arm64_coupling_validate_module_outside_band(void) {
  struct engine e;
  engine_init(&e);
  /* Below the relocatable floor (VIRT_TEXT_MIN_ANY_CONFIG - a full bracket):
   * no text base is low enough for a module to reach here. Deliberately NOT a
   * text-adjacent address — on arm64 the module region moves with the kernel
   * image and sits within MODULES_BRACKET_TEXT of it, so text-adjacent is
   * exactly where modules DO live and must stay admissible. */
  struct observation bad =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, 0xfff8000000000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &bad);
  const verdict_fn vrules[] = {rule_arm64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
#if defined(__aarch64__)
  TH_CHECK(!e.ev.obs[0].valid);
#else
  (void)e; /* inert off arm64 */
#endif
}

/* Tag inside the module band: valid. */
static void test_arm64_coupling_validate_module_inside_band(void) {
  struct engine e;
  engine_init(&e);
  struct observation ok =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, 0xffff800040000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &ok);
  const verdict_fn vrules[] = {rule_arm64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid);
}

/* Regression: a KERNEL_TEXT observation inside the validation range
 * [VIRT_TEXT_PLAUSIBLE_MIN, VIRT_TEXT_PLAUSIBLE_MAX] but outside the narrower
 * KASLR window [VIRT_TEXT_MIN_DEFAULT_CONFIG, VIRT_TEXT_MAX_DEFAULT_CONFIG)
 * must NOT be invalidated. The rule's job is region-band misclassification, not
 * enforcement of one specific kernel version's KASLR formula — text leaks from
 * kernels whose kaslr_early.c produces slots outside the modelled window are
 * legitimate. */
static void
test_arm64_coupling_validate_text_in_validation_outside_kaslr(void) {
#if defined(__aarch64__)
  /* Construction: only exercise this gap if it exists on the host build
   * (validation range strictly wider than the KASLR window on the lower
   * edge). Pick an address one image-alignment above VIRT_TEXT_PLAUSIBLE_MIN —
   * if that lands below VIRT_TEXT_MIN_DEFAULT_CONFIG, it's in the
   * previously-rejected gap.
   */
  unsigned long a = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x10000ul;
  if (a >= (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG ||
      a > (unsigned long)VIRT_TEXT_PLAUSIBLE_MAX)
    return; /* no gap to test on this header */
  struct engine e;
  engine_init(&e);
  struct observation ok = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, a,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &ok);
  const verdict_fn vrules[] = {rule_arm64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid); /* must NOT be invalidated */
#endif
}

/* Regression: a KERNEL_TEXT observation outside even the validation range
 * IS still invalidated (the rule continues to catch genuinely misclassified
 * observations — we widened the band, not abolished it). */
static void test_arm64_coupling_validate_text_outside_validation(void) {
#if defined(__aarch64__)
  /* Pick an address below KERNEL_VIRT_VAS_START (arch-low end of kernel VAS) so
   * the rule's VIRT_TEXT_PLAUSIBLE_MIN floor strictly excludes it. */
  unsigned long below = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN - 0x1000ul;
  if (below >= (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN)
    return; /* underflow on this header, skip */
  struct engine e;
  engine_init(&e);
  struct observation bad = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, below,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &bad);
  const verdict_fn vrules[] = {rule_arm64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(!e.ev.obs[0].valid); /* still caught */
#endif
}

/* Regression for coupling_validate (x86_64): KERNEL_TEXT inside
 * [VIRT_TEXT_PLAUSIBLE_MIN, VIRT_TEXT_MIN_DEFAULT_CONFIG) must NOT be
 * invalidated. On x86_64 the gap is the 16 MiB between VIRT_TEXT_PLAUSIBLE_MIN
 * (=
 * __START_KERNEL_map) and VIRT_TEXT_MIN_DEFAULT_CONFIG (= __START_KERNEL_map +
 * PHYSICAL_START), which a kernel built with non-default CONFIG_PHYSICAL_START
 * legitimately populates. */
static void test_coupling_validate_text_in_validation_outside_kaslr(void) {
#if defined(__x86_64__)
  unsigned long a =
      (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x200000ul; /* +2 MiB */
  if (a >= (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG ||
      a > (unsigned long)VIRT_TEXT_PLAUSIBLE_MAX)
    return;
  struct engine e;
  engine_init(&e);
  struct observation ok = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, a,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &ok);
  const verdict_fn vrules[] = {rule_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid); /* must NOT be invalidated */
#endif
}

/* riscv64_coupling_validate: per-region VA-band verdict, sibling of
 * coupling_validate / arm64_coupling_validate. */

static void test_riscv64_coupling_validate_module_outside_band(void) {
#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  struct engine e;
  engine_init(&e);
  /* A clearly-non-module addr (low kernel VAS) tagged as MODULE: bad. */
  unsigned long bad_a = (unsigned long)KERNEL_VIRT_VAS_START + 0x1000ul;
  if (bad_a >= (unsigned long)MODULES_START)
    return; /* arch geometry edge */
  struct observation bad = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, bad_a,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &bad);
  const verdict_fn vrules[] = {rule_riscv64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(!e.ev.obs[0].valid);
#endif
}

static void test_riscv64_coupling_validate_text_inside_validation(void) {
#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  struct engine e;
  engine_init(&e);
  /* Modern KERNEL_LINK_ADDR + small slide — inside [VIRT_TEXT_PLAUSIBLE_MIN,
   * MAX].
   */
  unsigned long a = (unsigned long)VIRT_TEXT_PLAUSIBLE_MAX - 0x200000ul;
  struct observation ok = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, a,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &ok);
  const verdict_fn vrules[] = {rule_riscv64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid);
#endif
}

/* vmalloc and vmemmap are below PAGE_OFFSET, and the highest PAGE_OFFSET is
 * 0xffffffff80000000. Both regions of a kernel with that base are accepted, and
 * an address at the base is not. */
static void test_riscv64_coupling_validate_below_highest_base(void) {
#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  static const struct {
    enum kasld_region region;
    unsigned long addr;
    int valid;
  } k[] = {
      {REGION_VMEMMAP, 0xfffffffe40000000ul, 1},
      {REGION_VMALLOC, 0xffffffff40000000ul, 1},
      {REGION_VMALLOC, 0xffffffff7ffffffful, 1},
      {REGION_VMALLOC, 0xffffffff80000000ul, 0},
      {REGION_VMEMMAP, 0xffffffff80000000ul, 0},
  };
  const verdict_fn vrules[] = {rule_riscv64_coupling_validate};
  for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_obs(KASLD_TYPE_VIRT, k[i].region, k[i].addr,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run_full(&e, NULL, 0, vrules, 1);
    TH_CHECK(!!e.ev.obs[0].valid == k[i].valid);
  }
#endif
}

/* loongarch64_coupling_validate: per-region VA-band verdict, sibling of
 * the other coupling_validate rules. */

static void test_loongarch64_coupling_validate_directmap_in_xkprange(void) {
#if defined(__loongarch__) && __loongarch_grlen == 64
  struct engine e;
  engine_init(&e);
  /* A clearly-DMW directmap address: PAGE_OFFSET itself (XKPRANGE DMW1). */
  struct observation ok =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, (unsigned long)PAGE_OFFSET,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &ok);
  const verdict_fn vrules[] = {rule_loongarch64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid);
#endif
}

static void test_loongarch64_coupling_validate_directmap_in_xkvrange(void) {
#if defined(__loongarch__) && __loongarch_grlen == 64
  struct engine e;
  engine_init(&e);
  /* A clearly-XKVRANGE address (vmalloc/module territory) tagged as
   * DIRECTMAP: bad — DMW windows end at 0xa000_..., XKVRANGE starts at
   * 0xc000_... */
  struct observation bad =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, 0xffff000000000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &bad);
  const verdict_fn vrules[] = {rule_loongarch64_coupling_validate};
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(!e.ev.obs[0].valid);
#endif
}

/* riscv64_page_offset_from_vmalloc_vmemmap: VMALLOC observation
 * → virt_page_offset > V_va; VMEMMAP observation →
 * virt_page_offset > V_mm + VMALLOC_SIZE, the size being the smallest that the
 * top of the virt_page_offset window leaves possible. */

static void test_riscv64_po_from_vmalloc(void) {
  struct engine e;
  engine_init(&e);
  unsigned long v_va = 0xffffffd000000000ul; /* somewhere in vmalloc */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, v_va,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_riscv64_page_offset_from_vmalloc_vmemmap};
  engine_run(&e, rules, 1);

#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  /* Q_PAGE_OFFSET lower bound at v_va + 1. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) >= v_va + 1ul);
#else
  (void)v_va;
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
#endif
}

/* With nothing known about Q_PAGE_OFFSET the size is the 1 GiB of the kernels
 * whose base is highest. A larger one could put the bound above their base. */
static void test_riscv64_po_from_vmemmap_default_window(void) {
  struct engine e;
  engine_init(&e);
  unsigned long v_mm = 0xffffffc000000000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_riscv64_page_offset_from_vmalloc_vmemmap};
  engine_run(&e, rules, 1);

#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == v_mm + (1ul << 30) + 1ul);
#else
  (void)v_mm;
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
#endif
}

/* Every linear-map base there has been, with the vmalloc size its kernels give
 * it, against both ends of vmemmap and every top the window can have. The bound
 * never passes the true base. Where the top is the base itself, the last byte
 * of vmemmap gives the base exactly. */
static void test_riscv64_po_from_vmemmap_every_layout(void) {
#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  static const struct {
    unsigned long po, vmalloc_size, vmemmap_size;
  } k[] = {
      {0xffffffff80000000ul, 1ul << 30, 1ul << 32},
      {0xffffffe000000000ul, 1ul << 36, 1ul << 32},
      {0xffffffd800000000ul, 1ul << 36, 1ul << 32},
      {0xffffffd600000000ul, 1ul << 36, 1ul << 32},
      {0xffffaf8000000000ul, 1ul << 45, 1ul << 41},
      {0xff60000000000000ul, 1ul << 54, 1ul << 50},
  };
  const rule_fn rules[] = {rule_riscv64_page_offset_from_vmalloc_vmemmap,
                           rule_cap_page_offset};
  const size_t n = sizeof(k) / sizeof(k[0]);
  for (size_t i = 0; i < n; i++)
    for (size_t cap = 0; cap <= i; cap++)
      for (int last = 0; last < 2; last++) {
        const unsigned long end = k[i].po - k[i].vmalloc_size;
        const unsigned long v = last ? end - 1ul : end - k[i].vmemmap_size;
        struct engine e;
        engine_init(&e);
        struct observation c =
            mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, k[cap].po, LO_SET,
                   POS_BASE, CONF_INFERRED);
        evidence_add(&e.ev, &c);
        struct observation o =
            mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v, LO_SET | SAMPLE_SET,
                   POS_BASE, CONF_PARSED);
        evidence_add(&e.ev, &o);
        engine_run(&e, rules, 2);

        const struct estimate *po = &e.est[Q_PAGE_OFFSET];
        TH_CHECK(quantity_admits(Q_PAGE_OFFSET, po, k[i].po));
        TH_CHECK(po_lo(po) == v + k[cap].vmalloc_size + 1ul);
        /* A size chosen by the top is no more certain than the top. */
        if (cap)
          TH_CHECK(po->lo_conf == CONF_INFERRED);
        if (cap == i && last)
          TH_CHECK(po_lo(po) == k[i].po);
      }
#endif
}

/* VMEMMAP branch — Q_PAGE_OFFSET upper-bounded at the SV48 value rules out
 * SV39 (SV39's window is far above SV48's). The rule must therefore pick
 * SV48's VMALLOC_SIZE (32 TiB), not a smaller SV39 one. Uses the test-local cap
 * helper to set hi without pinning lo, so the derived C_LOWER_BOUND on
 * Q_PAGE_OFFSET is observable. */
static void test_riscv64_po_from_vmemmap_pinned_sv48(void) {
  struct engine e;
  engine_init(&e);

  unsigned long sv48_po = 0xffffaf8000000000ul;
  struct observation cap = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, sv48_po,
                                  LO_SET, POS_BASE, CONF_DERIVED);
  evidence_add(&e.ev, &cap);

  /* V_mm chosen so:
   *   - V_mm + SV48_SIZE + 1 ≤ sv48_po  (consistent with the upper bound)
   *   - V_mm + SV48_SIZE + 1 > po_lo(&top)   (visibly tightens the lower bound)
   * V_mm = sv48_po - SV48_SIZE - 0x10000000 puts V_mm just inside the SV48
   * vmemmap region. */
  unsigned long sv48_size = (unsigned long)(1ull << 45);
  unsigned long v_mm = sv48_po - sv48_size - 0x10000000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_VMEMMAP, v_mm,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  /* Cap runs alongside the consumer rule — fixpoint propagates the cap into
   * Q_PAGE_OFFSET, then the consumer re-runs with the narrowed window. */
  const rule_fn rules[] = {rule_riscv64_page_offset_from_vmalloc_vmemmap,
                           rule_cap_page_offset};
  engine_run(&e, rules, 2);

#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  /* An SV39 size would leave the bound near V_mm. The exact value shows which
   * size was picked. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == v_mm + sv48_size + 1ul);
  /* The cap upper-bounds Q_PAGE_OFFSET. */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == sv48_po);
#else
  (void)v_mm;
  (void)sv48_po;
  (void)sv48_size;
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  /* Non-riscv64: rule body inert; cap helper still fires for any arch since
   * it is test-local. After cap: po.lo == po_lo(&top) (cap only sets hi). The
   * sv48_po landmark is a riscv64-shaped address; on arches whose VAS sits
   * below it (e.g. s390x), the cap is redundant against the honest top —
   * assert hi <= sv48_po rather than equality. */
  if (po_is_fixed()) {
    /* One admissible base, and it is structural rather than observed. A cap
     * below it cannot lower an edge onto it — there is no edge — and cannot
     * remove it either: emptying the estimate is a contradiction, which the
     * engine records and skips rather than applying. So the base stands, and
     * THAT is the property worth asserting. A riscv64-shaped landmark must not
     * be able to displace an architectural constant. */
    TH_CHECK(
        quantity_admits(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET], po_lo(&top)));
  } else {
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
    if (sv48_po <= po_hi(&top))
      TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == sv48_po);
    else
      TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
  }
#endif
}

/* No observations: no constraint. */
static void test_riscv64_po_from_vmalloc_vmemmap_no_obs(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_riscv64_page_offset_from_vmalloc_vmemmap};
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
}
#endif /* __SIZEOF_LONG__ >= 8 (x86_64 vmalloc/vmemmap) */

/* arm32_text_low_bits: both bases end in 0x8000, known without a leak. Every
 * text offset in mainline's arch/arm/Makefile, and the vendor ones past them,
 * stays a candidate under every split. */
static void test_arm32_text_low_bits(void) {
  const rule_fn rules[] = {rule_arm32_text_low_bits};
  struct engine e;
  engine_init(&e);
  engine_run(&e, rules, 1);
#if defined(__arm__) && !defined(__aarch64__)
  static const unsigned long splits[] = PAGE_OFFSET_CANDIDATES;
  static const unsigned long offsets[] = {
      0x8000ul,   0x18000ul,  0x28000ul,   0x58000ul,   0x108000ul, 0x208000ul,
      0x308000ul, 0x608000ul, 0x1008000ul, 0x1208000ul, 0x2008000ul};
  for (size_t i = 0; i < sizeof(splits) / sizeof(splits[0]); i++)
    for (size_t k = 0; k < sizeof(offsets) / sizeof(offsets[0]); k++) {
      const unsigned long text = splits[i] + offsets[k];
      TH_CHECK(
          quantity_admits(Q_VIRT_IMAGE_BASE, &e.est[Q_VIRT_IMAGE_BASE], text));
      TH_CHECK(!quantity_admits(Q_VIRT_IMAGE_BASE, &e.est[Q_VIRT_IMAGE_BASE],
                                text + 0x8000ul));
      TH_CHECK(quantity_admits(Q_PHYS_IMAGE_BASE, &e.est[Q_PHYS_IMAGE_BASE],
                               0x40000000ul + offsets[k]));
    }
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
#endif
}

/* arm32_text_residue: an image base leaked on either side pins the other side's
 * stride class to its residue mod 2 MiB. The figures are a stock Debian
 * guest's, whose text offset is 0x208000. */
static void test_arm32_text_residue_image_base(void) {
  const unsigned long phys = 0x40208000ul, virt = 0xc0208000ul;
  const rule_fn rules[] = {rule_arm32_text_residue};
  for (int leak_virt = 0; leak_virt < 2; leak_virt++) {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_obs(leak_virt ? KASLD_TYPE_VIRT : KASLD_TYPE_PHYS,
                                  REGION_KERNEL_IMAGE, leak_virt ? virt : phys,
                                  LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rules, 1);
    int target = leak_virt ? Q_PHYS_IMAGE_BASE : Q_VIRT_IMAGE_BASE;
    int source = leak_virt ? Q_VIRT_IMAGE_BASE : Q_PHYS_IMAGE_BASE;
#if defined(__arm__) && !defined(__aarch64__)
    TH_CHECK(e.est[target].stride == 0x200000ul);
    TH_CHECK(e.est[target].stride_offset == 0x8000ul);
    TH_CHECK(!estimate_is_bottom(&e.est[target], &quantities[target]));
#else
    TH_CHECK(e.est[target].stride == 0); /* inert off arm32 */
#endif
    TH_CHECK(e.est[source].stride == 0);
  }
}

/* An _stext witness has no exact distance to the image base on arm32, so it
 * yields no residue in either direction. */
static void test_arm32_text_residue_stext_declined(void) {
  struct engine e;
  engine_init(&e);
  struct observation v =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, 0xc0300000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation p =
      mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, 0x40300000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &v);
  evidence_add(&e.ev, &p);
  const rule_fn rules[] = {rule_arm32_text_residue};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].stride == 0);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].stride == 0);
}

/* VA_BITS / paging-mode discrimination from DIRECTMAP leak ranges. Each rule
 * pins Q_VA_BITS (C_EQUALS) and tightens the Q_PAGE_OFFSET window to match
 * legacy. x86_64 (L4/L5) is active on the host; arm64 (VA48/VA52) is inert
 * here and exercised only when cross-built. */

/* Emit a single DIRECTMAP virtual leak at `addr`. */
__attribute__((unused)) static void add_directmap(struct engine *e,
                                                  unsigned long addr) {
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, addr,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e->ev, &o);
}

/* True if the finite-set estimate holds exactly the single candidate `value`.
 */
__attribute__((unused)) static int finset_is(const struct estimate *est,
                                             unsigned long value) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  unsigned long want = 0;
  for (int i = 0; i < qd->n_candidates; i++)
    if (qd->candidates[i] == value)
      want = 1ul << i;
  return want != 0 && est->lo == want;
}

/* va_bits_from_scalar is architecture-INDEPENDENT: it validates the observed
 * width against whatever set the arch header declares, so the contract to test
 * is that contract, not one architecture's flavour of it.
 *
 * A width the architecture admits pins the quantity. The width comes from the
 * arch's own candidate table rather than a literal, so this runs unchanged on
 * every architecture that declares one -- including any added later. */
static void test_va_bits_from_scalar_admits_a_declared_width(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  if (qd->n_candidates < 2)
    return; /* no set declared here; the rule is inert by design */

  unsigned long want = qd->candidates[0];
  struct engine e;
  engine_init(&e);
  struct observation o = mk_scalar(SF_VIRT_ADDR_BITS, want, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_va_bits_from_scalar};
  engine_run(&e, rules, 1);

  int found = 0;
  for (int i = 0; i < e.n_constraints; i++)
    if (e.constraints[i].q == Q_VA_BITS && e.constraints[i].op == C_EQUALS &&
        e.constraints[i].value == want)
      found = 1;
  TH_CHECK(found);
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], want));
}

/* A width the architecture does NOT admit yields no constraint at all. 63 is
 * not a candidate anywhere -- no architecture admits a 63-bit address space --
 * so a reading that nonsensical must fall through rather than reach the meet.
 * This is the half that keeps a parse slip or a hostile /proc from pinning. */
static void test_va_bits_from_scalar_rejects_an_undeclared_width(void) {
  struct engine e;
  engine_init(&e);
  struct observation o = mk_scalar(SF_VIRT_ADDR_BITS, 63, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_va_bits_from_scalar};
  engine_run(&e, rules, 1);

  for (int i = 0; i < e.n_constraints; i++)
    TH_CHECK(e.constraints[i].q != Q_VA_BITS);

  struct estimate top;
  quantities[Q_VA_BITS].init_top(&top);
  TH_CHECK(e.est[Q_VA_BITS].lo == top.lo); /* estimate untouched */
}

/* The VA_BITS candidate set carries the declared/undeclared distinction in its
 * VALUES, not in a flag beside them: an architecture that declares no set gets
 * a lone 0, and no address space is 0 bits wide, so nothing can read it as a
 * resolved width. That only holds while every DECLARED width is non-zero -- a
 * declared set containing 0 would make "the architecture pins one width"
 * indistinguishable from "nobody declared one", and the consumers that test
 * `va_bits == 0` for "no answer" would reject a real one.
 *
 * Runs on every architecture under the cross suite, which is where a new port
 * declaring a bad set would show up. */
static void test_va_bits_zero_is_reserved_for_undeclared(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];

  TH_CHECK(qd->n_candidates >= 1); /* an empty set is the lattice's bottom */
  if (qd->n_candidates == 1 && qd->candidates[0] == 0)
    return; /* the undeclared placeholder, which is the point of the rule */
  for (int i = 0; i < qd->n_candidates; i++)
    TH_CHECK(qd->candidates[i] != 0);
}

#if __SIZEOF_LONG__ >=                                                         \
    8 /* 64-bit-only: LA57 / arm64 VA-bits directmap layouts */
static void test_va_bits_la57_l5(void) {
  struct engine e;
  engine_init(&e);
  /* DIRECTMAP address below the L4 VAS floor -> L5 paging. */
  add_directmap(&e, 0xff11000000001000ul);
  const rule_fn rules[] = {rule_x86_64_la57_from_directmap};
  engine_run(&e, rules, 1);

#if defined(__x86_64__)
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], 57));
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_MIN_L5);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul - 1);
#else
  struct estimate po;
  quantities[Q_PAGE_OFFSET].init_top(&po);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&po)); /* inert off x86_64 */
#endif
}

static void test_va_bits_la57_l4(void) {
  struct engine e;
  engine_init(&e);
  /* DIRECTMAP at/above the L4 VAS floor -> L4 paging. */
  add_directmap(&e, 0xffff888000001000ul);
  const rule_fn rules[] = {rule_x86_64_la57_from_directmap};
  engine_run(&e, rules, 1);

#if defined(__x86_64__)
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], 48));
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_MIN_L4);
#else
  (void)e;
#endif
}

/* Contradictory leaks (both ranges) -> no constraint emitted. */
static void test_va_bits_la57_contradictory(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xff11000000001000ul); /* L5 range */
  add_directmap(&e, 0xffff888000001000ul); /* L4 range */
  const rule_fn rules[] = {rule_x86_64_la57_from_directmap};
  engine_run(&e, rules, 1);

  struct estimate vtop, po;
  quantities[Q_VA_BITS].init_top(&vtop);
  quantities[Q_PAGE_OFFSET].init_top(&po);
  TH_CHECK(e.est[Q_VA_BITS].lo == vtop.lo); /* all candidates still live */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&po)); /* window untouched */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&po));
}

/* arm64 VA_BITS rule: active under cross-build, inert (no change) on host. */
static void test_va_bits_arm64(void) {
  struct engine e;
  engine_init(&e);
  /* Address in [VA52_PO, VA48_PO) -> VA_BITS=52. */
  add_directmap(&e, 0xfff0000000001000ul);
  const rule_fn rules[] = {rule_arm64_va_bits_from_directmap};
  engine_run(&e, rules, 1);

#if defined(__aarch64__)
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], 52));
  /* VA52 pins the virt_page_offset ceiling to the window floor. */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0xfff0000000000000ul);
#else
  struct estimate po;
  quantities[Q_PAGE_OFFSET].init_top(&po);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&po)); /* inert off arm64 */
#endif
}

/* 47/48 disambiguation. The directmap value 0xffff800000000000 is shared by a
 * modern VA47 kernel and the pre-v5.4 VA48 layout, so the Q_VA_BITS=47 pin is
 * gated on a kernel-image observation ABOVE PAGE_OFFSET (proves modern). The
 * page_offset pin (0xffff800000000000, correct for both) is always emitted. */
static void test_va_bits_arm64_va47_modern_witness(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff800000000000ul); /* ambiguous VA47 / old-VA48 */
  struct observation img =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0xffffc00008000000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED); /* image above PO */
  evidence_add(&e.ev, &img);
  const rule_fn rules[] = {rule_arm64_va_bits_from_directmap};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], 47)); /* modern proven -> pinned */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul);
#else
  (void)e;
#endif
}

/* Pre-v5.4 (v4.14) case: kernel image BELOW PAGE_OFFSET does not prove modern,
 * so the va47 pin is withheld — Q_VA_BITS stays ambiguous, still admitting the
 * true 48 — while the page_offset pin is still emitted. Aborts if the gate is
 * reverted (the old code pinned 47, excluding 48). */
static void test_va_bits_arm64_va47_ambiguous_no_pin(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff800000000000ul);
  struct observation img =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, 0xffff000008080000ul,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED); /* v4.14 _text, low */
  evidence_add(&e.ev, &img);
  const rule_fn rules[] = {rule_arm64_va_bits_from_directmap};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  struct estimate vtop;
  quantities[Q_VA_BITS].init_top(&vtop);
  /* not collapsed to {47}; 48 still live */
  TH_CHECK(e.est[Q_VA_BITS].lo == vtop.lo);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           0xffff800000000000ul); /* page_offset pinned */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul);
#else
  (void)e;
#endif
}

/* Before v4.6 the image was at the start of the linear map, so an image address
 * above PAGE_OFFSET does not prove modern either: only one at or above the end
 * of the modern VA47 linear map does. */
static void test_va_bits_arm64_va47_image_in_linear_map(void) {
#if defined(__aarch64__)
  const struct {
    unsigned long image;
    int pins;
  } cases[] = {
      {0xffff800000080000ul, 0}, /* v4.4 VA48 _text, default TEXT_OFFSET */
      {0xffff8000001ff000ul, 0}, /* the largest randomized TEXT_OFFSET */
      {0xffff800002000000ul, 0}, /* an address inside that image */
      {0xffffc00008000000ul, 1}, /* the lowest modern VA47 _text */
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct engine e;
    engine_init(&e);
    add_directmap(&e, 0xffff800000000000ul);
    struct observation img =
        mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, cases[i].image,
               LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &img);
    const rule_fn rules[] = {rule_arm64_va_bits_from_directmap};
    engine_run(&e, rules, 1);

    struct estimate vtop;
    quantities[Q_VA_BITS].init_top(&vtop);
    if (cases[i].pins)
      TH_CHECK(finset_is(&e.est[Q_VA_BITS], 47));
    else
      TH_CHECK(e.est[Q_VA_BITS].lo == vtop.lo); /* 48 still admitted */
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul);
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul);
  }
#endif
}

/* No kernel-image witness -> va47 pin withheld, page_offset still emitted. */
static void test_va_bits_arm64_va47_no_witness(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff800000000000ul);
  const rule_fn rules[] = {rule_arm64_va_bits_from_directmap};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  struct estimate vtop;
  quantities[Q_VA_BITS].init_top(&vtop);
  TH_CHECK(e.est[Q_VA_BITS].lo == vtop.lo);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0xffff800000000000ul);
#else
  (void)e;
#endif
}

/* Unambiguous width (modern VA48 directmap) still pins regardless of image
 * position — the gate touches only the va47 bucket. */
static void test_va_bits_arm64_unambiguous_va48_pins(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff000000001000ul); /* modern VA48 linear map */
  const rule_fn rules[] = {rule_arm64_va_bits_from_directmap};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], 48));
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0xffff000000000000ul);
#else
  (void)e;
#endif
}

/* x86_64_randomize_memory_budget: the shared entropy budget confines all three
 * region bases to a band above vaddr_start, leak-free, from max_pfn + a
 * resolved paging level. A directmap leak resolves Q_VA_BITS=48 (L4). */

static void test_x86_64_randomize_memory_budget(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff888000001000ul); /* L4 range -> Q_VA_BITS=48 */
  unsigned long max_pfn = 0x100000ul;      /* 1M pages = 4 GiB */
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &mp);

  const rule_fn rules[] = {rule_x86_64_la57_from_directmap,
                           rule_x86_64_randomize_memory_budget};
  engine_run(&e, rules, 2);

#if defined(__x86_64__)
  const unsigned long one_tb = 1ul << 40, pud = 1ul << 30;
  const unsigned long vs = 0xffff888000000000ul, ve = 0xfffffe0000000000ul;
  const unsigned long span = ve - vs;
  unsigned long ram = max_pfn << 12;
  unsigned long dm_min = ((ram + one_tb - 1) / one_tb) * one_tb; /* 1 TiB */
  unsigned long vmalloc_sz = 32ul * one_tb;
  unsigned long dm_max = 64ul * one_tb;
  unsigned long remain_lo = span - dm_min - vmalloc_sz;

  /* page_offset: a budget ceiling no prior rule provided. The floor is left to
   * la57's canonical half boundary (this rule does not raise the directmap
   * floor). */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           PAGE_OFFSET_BASE_MIN_L4); /* from la57 */
  /* Ceilings are floored to the PUD grain (page_offset / vmalloc are
   * PUD-granular), dropping the ragged remain/3 remainder. */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == ((vs + remain_lo / 3) & ~(pud - 1)));
  /* vmalloc: floor + the leak-free budget ceiling (previously unbounded above
   * without a vmemmap witness). */
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == vs + dm_min);
  unsigned long va_hi =
      (vs + pud + (dm_max + 2ul * (span - vmalloc_sz)) / 3) & ~(pud - 1);
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi == va_hi);
  /* vmemmap: tighter floor. */
  TH_CHECK(e.est[Q_VMEMMAP_BASE].lo == vs + dm_min + vmalloc_sz);

  /* SOUNDNESS: the un-randomized default L4 region bases must fall inside every
   * emitted window (truth is never excluded). */
  TH_CHECK(0xffff888000000000ul >= po_lo(&e.est[Q_PAGE_OFFSET]) &&
           0xffff888000000000ul <= po_hi(&e.est[Q_PAGE_OFFSET]));
  TH_CHECK(0xffffc90000000000ul >= e.est[Q_VMALLOC_BASE].lo &&
           0xffffc90000000000ul <= e.est[Q_VMALLOC_BASE].hi);
  TH_CHECK(0xffffea0000000000ul >= e.est[Q_VMEMMAP_BASE].lo);
  /* And the window genuinely tightened vmalloc below the full VAS top. */
  struct estimate vmtop;
  quantities[Q_VMALLOC_BASE].init_top(&vmtop);
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi < vmtop.hi);
#else
  struct estimate t;
  quantities[Q_VMALLOC_BASE].init_top(&t);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == t.lo); /* inert off x86_64 */
#endif
}

/* arm64 resolves its VA width from VmallocTotal, which is the only route that
 * works on a capture: the mmap probe is a live probe and a staged sysroot
 * suppresses it, so a replayed kernel otherwise leaves Q_VA_BITS a six-member
 * set. The figures are the ones two real captures of the same distribution
 * kernel report -- both built CONFIG_ARM64_VA_BITS=52, one booted on hardware
 * with the large-VA extension and one without, which is the distinction the
 * config cannot make and this can. */
static void test_arm64_va_bits_from_vmalloc(void) {
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};
  unsigned long v = 0;

  /* Running 48-bit: VMALLOC_END - VMALLOC_START over a 4 KiB grain. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 0x7dff3f800000ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 48);
  }

  /* Running 52-bit: the same kernel on hardware that offers the wider VA. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 0x41ff3f800000ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 52);
  }

  /* A total from a layout era this does not model reproduces no combination,
   * and silence is what that has to produce: the width stays wherever the rest
   * of the engine left it rather than being pinned to a near miss. The value is
   * a real capture's, from the era whose vmalloc gap is SZ_256M. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 0x7bffe8000000ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rules, 1);
    for (int i = 0; i < e.n_constraints; i++)
      TH_CHECK(e.constraints[i].q != Q_VA_BITS);
  }
#else
  TH_CHECK(1);
#endif
}

/* The same inversion on riscv64 and x86_64. Both spans are pure functions of
 * the paging mode, so the models are short enough to state here: riscv64
 * reserves 2^(VA_BITS-3) and x86_64 (VMALLOC_SIZE_TB << 40) - 1, with the size
 * chosen at runtime by pgtable_l5_enabled().
 *
 * The figures are compared at kB because that is the resolution /proc/meminfo
 * publishes -- the kernel prints the span >> 10, so up to 1023 bytes are gone
 * before anything reads it, and a byte-exact test silently fails on a span that
 * is not 1024-aligned. x86_64's span is not. */
static void test_va_bits_from_vmalloc_siblings(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__riscv) && __riscv_xlen == 64
  const rule_fn rrules[] = {rule_riscv64_va_bits_from_vmalloc};
  /* sv39, sv48, sv57 as three real captures report them. */
  const struct {
    unsigned long total, want;
  } rcases[] = {{67108864ul * 1024ul, 39ul},
                {34359738368ul * 1024ul, 48ul},
                {17592186044416ul * 1024ul, 57ul},
                /* the era that reports one byte less, floored to one kB less */
                {67108863ul * 1024ul, 39ul}};
  for (size_t i = 0; i < sizeof(rcases) / sizeof(rcases[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, rcases[i].total, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rrules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == rcases[i].want);
  }
#endif
#if defined(__x86_64__)
  const rule_fn xrules[] = {rule_x86_64_va_bits_from_vmalloc};
  /* Four levels, as every captured x86_64 kernel reports it. The value is NOT
   * 1024-aligned, which is the case the kB comparison exists for. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 34359738367ul * 1024ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, xrules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 48);
  }
  /* Five levels: 12800 TiB rather than 32. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 13743895347199ul * 1024ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, xrules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 57);
  }
  /* A KMSAN build quarters the span and is not modelled, so nothing is said. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, (32ul << 40) / 4ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, xrules, 1);
    for (int i = 0; i < e.n_constraints; i++)
      TH_CHECK(e.constraints[i].q != Q_VA_BITS);
  }
#endif
  TH_CHECK(1);
}

/* The userspace width is not the kernel width, and the rule that maps one onto
 * the other has to keep them apart.
 *
 * A probe maps a page, so it measures TASK_SIZE. arm64 hands userspace 52 bits
 * while the kernel keeps 48 in one arrangement, so a probe reads 52 from a
 * kernel that is not using it, and pinning the width from that reading states
 * a guaranteed window around an address space the kernel never touches.
 *
 * The widths are written as the constants the Kconfig fixes them to, NOT
 * derived from positions in the candidate table. A test that derived them the
 * way the rule does could not detect the rule's assumption becoming false. */
#if defined(__aarch64__)
#define TH_SPLIT_USER_WIDTH 52ul
#define TH_SPLIT_KERNEL_WIDTH 48ul

/* A reading other than 52 is conclusive: no arrangement gives userspace a
 * width below 52 while the kernel keeps less. */
static void test_arm64_va_bits_user_width_below_split_pins(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  struct engine e;
  engine_init(&e);
  struct observation o = mk_scalar(SF_USER_VIRT_ADDR_BITS, 39ul, CONF_INFERRED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_arm64_va_bits_from_user_width};
  engine_run(&e, rules, 1);

  unsigned long v = 0;
  TH_CHECK(estimate_finset_value(qd, &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 39ul);
}

/* 52 on a 64K-page kernel is ambiguous: the split arrangement depends on that
 * page size, so both widths stay admissible and neither is pinned. */
static void test_arm64_va_bits_user_width_52_on_64k_leaves_pair(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_USER_VIRT_ADDR_BITS, TH_SPLIT_USER_WIDTH, CONF_INFERRED);
  evidence_add(&e.ev, &o);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 65536ul, CONF_PARSED);
  evidence_add(&e.ev, &ps);

  const rule_fn rules[] = {rule_arm64_va_bits_from_user_width};
  engine_run(&e, rules, 1);

  unsigned long v = 0;
  TH_CHECK(!estimate_finset_value(qd, &e.est[Q_VA_BITS], &v));
  /* Specifically NOT pinned to the userspace width -- the false pin this rule
   * exists to prevent -- and the kernel width of the split still admitted. */
  TH_CHECK(!finset_is(&e.est[Q_VA_BITS], TH_SPLIT_USER_WIDTH));
  TH_CHECK(
      quantity_admits(Q_VA_BITS, &e.est[Q_VA_BITS], TH_SPLIT_KERNEL_WIDTH));
  TH_CHECK(quantity_admits(Q_VA_BITS, &e.est[Q_VA_BITS], TH_SPLIT_USER_WIDTH));
  for (int i = 0; i < qd->n_candidates; i++)
    if (qd->candidates[i] < TH_SPLIT_KERNEL_WIDTH)
      TH_CHECK(
          !quantity_admits(Q_VA_BITS, &e.est[Q_VA_BITS], qd->candidates[i]));
}

/* 52 on a 4K-page kernel is conclusive: the split arrangement cannot be built
 * at that page size, so the width reached is the kernel's own. 16K likewise. */
static void test_arm64_va_bits_user_width_52_off_64k_pins(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  const unsigned long sizes[] = {4096ul, 16384ul};
  for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_USER_VIRT_ADDR_BITS, TH_SPLIT_USER_WIDTH, CONF_INFERRED);
    evidence_add(&e.ev, &o);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, sizes[i], CONF_PARSED);
    evidence_add(&e.ev, &ps);

    const rule_fn rules[] = {rule_arm64_va_bits_from_user_width};
    engine_run(&e, rules, 1);

    unsigned long v = 0;
    TH_CHECK(estimate_finset_value(qd, &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == TH_SPLIT_USER_WIDTH);
  }
}

/* A config that names the kernel's own 52-bit option is from a kernel without
 * the split one, so it settles a 52 at every page size. One that may belong to
 * another kernel settles it in the likely window only, and so does a page size
 * known no better. */
static void test_arm64_va_bits_user_width_52_config_pins(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  const struct {
    struct observation witness;
    int guaranteed;
  } c[] = {
      {mk_scalar(SF_CONFIG_NAMES_VA_BITS_52, 1ul, CONF_PARSED), 1},
      {mk_scalar(SF_CONFIG_NAMES_VA_BITS_52, 1ul, CONF_HEURISTIC), 0},
      {mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_HEURISTIC), 0},
  };
  const rule_fn rules[] = {rule_arm64_va_bits_from_user_width};
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_USER_VIRT_ADDR_BITS, TH_SPLIT_USER_WIDTH, CONF_INFERRED);
    evidence_add(&e.ev, &o);
    struct observation w = c[i].witness;
    evidence_add(&e.ev, &w);

    unsigned long v = 0;
    engine_run_full_floored(&e, CONF_BRUTE, rules, 1, NULL, 0);
    TH_CHECK(estimate_finset_value(qd, &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == TH_SPLIT_USER_WIDTH);

    engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
    TH_CHECK(
        quantity_admits(Q_VA_BITS, &e.est[Q_VA_BITS], TH_SPLIT_USER_WIDTH));
    TH_CHECK(quantity_admits(Q_VA_BITS, &e.est[Q_VA_BITS],
                             TH_SPLIT_KERNEL_WIDTH) == !c[i].guaranteed);
  }
}

/* An unobserved page size is NOT 64K by elimination. It leaves the split
 * admissible, which is the wide answer and the safe one. */
static void test_arm64_va_bits_user_width_52_unknown_page_size_is_wide(void) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_USER_VIRT_ADDR_BITS, TH_SPLIT_USER_WIDTH, CONF_INFERRED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_arm64_va_bits_from_user_width};
  engine_run(&e, rules, 1);

  unsigned long v = 0;
  TH_CHECK(!estimate_finset_value(qd, &e.est[Q_VA_BITS], &v));
  TH_CHECK(
      quantity_admits(Q_VA_BITS, &e.est[Q_VA_BITS], TH_SPLIT_KERNEL_WIDTH));
}

/* A width the architecture does not admit yields no constraint at all, rather
 * than one the meet has to discard. */
static void test_arm64_va_bits_user_width_rejects_inadmissible(void) {
  struct engine e;
  engine_init(&e);
  struct observation o = mk_scalar(SF_USER_VIRT_ADDR_BITS, 63ul, CONF_INFERRED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_arm64_va_bits_from_user_width};
  engine_run(&e, rules, 1);

  for (int i = 0; i < e.n_constraints; i++)
    TH_CHECK(e.constraints[i].q != Q_VA_BITS);
}
#else
static void test_arm64_va_bits_user_width_below_split_pins(void) {
  TH_CHECK(1);
}
static void test_arm64_va_bits_user_width_52_on_64k_leaves_pair(void) {
  TH_CHECK(1);
}
static void test_arm64_va_bits_user_width_52_off_64k_pins(void) { TH_CHECK(1); }
static void test_arm64_va_bits_user_width_52_config_pins(void) { TH_CHECK(1); }
static void test_arm64_va_bits_user_width_52_unknown_page_size_is_wide(void) {
  TH_CHECK(1);
}
static void test_arm64_va_bits_user_width_rejects_inadmissible(void) {
  TH_CHECK(1);
}
#endif

/* The two pre-flip vmalloc shapes, each against a figure measured on a booted
 * kernel of that arrangement rather than computed from the model under test.
 * Both compute PAGE_OFFSET - PUD_SIZE - VMEMMAP_SIZE - SZ_64K against a
 * VMALLOC_START above the region at VA_START, which is a different arrangement
 * from the modern one rather than different constants in the same one. They
 * differ only in that region: a module window alone, or a BPF window of equal
 * size below it.
 *
 * The widths asserted here are not taken from the inversion. Each boot reported
 * a kernel text address in the same log, and neither figure was derived from
 * the other.
 *
 * The 128 MiB boot ran without randomisation, placing _text at
 * 0xffff000008080000 -- VA_START + 128 MiB + TEXT_OFFSET, giving VA_START
 * 0xffff000000000000 and so a width of 48. It also settles the arrangement on
 * its own: with a BPF window below the module region the image would have
 * started 128 MiB higher.
 *
 * The 256 MiB boot was randomised, so its _text carries no fixed offset to
 * invert. It still discriminates, because 0xffff49238f880000 falls inside the
 * kernel half of a 48-bit layout and inside no other candidate width's, and
 * that kernel was configured for 48 besides.
 *
 * The struct-page case is why sizeof(struct page) is rounded rather than
 * required to be a power of two: STRUCT_PAGE_MAX_SHIFT is order_base_2 of it,
 * so 56 and 64 give the same shift and the same span. Requiring a power of two
 * made this shape inert on every machine whose struct page is not one. */
static void test_arm64_va_bits_from_vmalloc_preflip(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};
  const unsigned long observed = 133009506240ul * 1024ul;

  {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_scalar(SF_VMALLOC_TOTAL, observed, CONF_PARSED);
    evidence_add(&e.ev, &o);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, 65536ul, CONF_PARSED);
    evidence_add(&e.ev, &ps);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 48);
  }

  /* Same span, struct page stated as 56: the rounded shift is 6 either way. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_scalar(SF_VMALLOC_TOTAL, observed, CONF_PARSED);
    evidence_add(&e.ev, &o);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, 65536ul, CONF_PARSED);
    evidence_add(&e.ev, &ps);
    struct observation sp = mk_scalar(SF_STRUCT_PAGE_BYTES, 56ul, CONF_PARSED);
    evidence_add(&e.ev, &sp);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 48);
  }

  /* The module window with no BPF window below it, from a 4.14 boot at VA48 on
   * 4 KiB pages printing VmallocTotal 135290290112 kB. A second page size as
   * well as a second arrangement, so it exercises the PUD and vmemmap terms at
   * a different level count than the case above. Modelling only the 256 MiB
   * region left this kernel unanswered. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 135290290112ul * 1024ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
    evidence_add(&e.ev, &ps);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 48);
  }
#endif
  TH_CHECK(1);
}

/* The huge-page tell that supplies a page size to a REPLAYED capture.
 *
 * The direct reader cannot: it asks the running process, which describes the
 * analysing host, so it is a live probe and a staged tree correctly suppresses
 * it. A capture is also the only place the width inversion matters, since a
 * live run resolves the width from the mmap probe -- so without a second
 * source the page size is absent exactly where it is needed.
 *
 * The huge page is the PMD block here, 2^(2*PAGE_SHIFT - 3), giving three
 * distinct sizes for the three granules. Anything else -- a size that is not
 * a power of two, or one belonging to a huge page the architecture supports
 * without it being the PMD block -- must invert to nothing rather than to a
 * granule it does not imply. */
static void test_page_size_from_pmd_hugepage(void) {
  /* The three granules, as the kernel would report them. */
  TH_CHECK(kasld_page_size_from_pmd_hugepage(2ul << 20) == 4096ul);
  TH_CHECK(kasld_page_size_from_pmd_hugepage(32ul << 20) == 16384ul);
  TH_CHECK(kasld_page_size_from_pmd_hugepage(512ul << 20) == 65536ul);

  /* Other huge page sizes this architecture supports, none of which is the
   * PMD block: a contiguous-PTE huge page at a 4 KiB granule, and a PUD one.
   * Each must decline rather than name a granule. */
  TH_CHECK(kasld_page_size_from_pmd_hugepage(64ul << 10) == 0);
  TH_CHECK(kasld_page_size_from_pmd_hugepage(1ul << 30) == 0);
  TH_CHECK(kasld_page_size_from_pmd_hugepage(2ul << 10) == 0);

  /* Not a power of two, and zero. */
  TH_CHECK(kasld_page_size_from_pmd_hugepage(3ul << 20) == 0);
  TH_CHECK(kasld_page_size_from_pmd_hugepage(0) == 0);
}

/* Without a page size the post-flip figure does NOT resolve, and that is the
 * honest outcome rather than a defect: the same span belongs to a 48-bit
 * kernel at a 4 KiB granule and a 52-bit one at 64 KiB, and nothing in the
 * figure separates them.
 *
 * This is the shape a replayed capture has before the huge-page tell supplies
 * the granule, and it is asserted here so that a test which SUPPLIES the page
 * size cannot be mistaken for evidence that the replay path works. */
static void test_arm64_va_bits_from_vmalloc_needs_the_granule(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_VMALLOC_TOTAL, 133143592960ul * 1024ul, CONF_PARSED);
  evidence_add(&e.ev, &o);
  /* deliberately NO SF_PAGE_SIZE */
  engine_run(&e, rules, 1);
  TH_CHECK(
      !estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  for (int i = 0; i < e.n_constraints; i++)
    TH_CHECK(e.constraints[i].q != Q_VA_BITS);
#endif
  TH_CHECK(1);
}

/* The newest layout at a 39-bit width, from a PHYSICAL machine rather than an
 * emulated one.
 *
 * Every other figure these tests carry was measured under emulation, which
 * reproduces the layout faithfully but is the same code computing it. This one
 * was reported by a distribution kernel on real 39-bit arm64 silicon, and it
 * is the only combination of width, granule and layout era the boot cells do
 * not cover -- they reach 39 bits only on the older arrangement, and the
 * newest arrangement only at 48 bits and wider.
 *
 * The figure was PREDICTED from the shape before it was read, so it is a test
 * of the model rather than a number fitted to it. 39 is the only width that
 * reproduces it. */
static void test_arm64_va_bits_from_vmalloc_va39_hardware(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_VMALLOC_TOTAL, 261087232ul * 1024ul, CONF_PARSED);
  evidence_add(&e.ev, &o);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
  evidence_add(&e.ev, &ps);
  engine_run(&e, rules, 1);
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 39);
#endif
  TH_CHECK(1);
}

/* The newest layout at a 16 KiB granule, where VA_BITS_MIN is 47 and not 48.
 *
 * That granule reaches 48 bits only by adding a translation level it does not
 * otherwise need, so a kernel built wider than 48 bits places its module
 * region -- and therefore the whole vmalloc span -- a canonical bit away from
 * where 4 KiB and 64 KiB kernels place theirs. Treating the minimum as 48
 * everywhere reproduced no 16 KiB figure at all.
 *
 * The figure is from a boot of a kernel built CONFIG_ARM64_VA_BITS=52 on
 * 16 KiB pages, on a CPU that supports the wider address space, so the running
 * width is 52. Its own config is the ground truth, carried in the image. */
static void test_arm64_va_bits_from_vmalloc_16k_granule(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_VMALLOC_TOTAL, 51804889088ul * 1024ul, CONF_PARSED);
  evidence_add(&e.ev, &o);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 16384ul, CONF_PARSED);
  evidence_add(&e.ev, &ps);
  engine_run(&e, rules, 1);
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 52);
#endif
  TH_CHECK(1);
}

/* A kernel runs at the width it was built for, or at VA_BITS_MIN when the
 * hardware cannot support that -- never at some third width. The span does not
 * depend on the running width when the two agree, so admitting arbitrary
 * fallbacks would make every narrower width reproduce the same figure and the
 * rule would resolve nothing. This is the figure from a 4 KiB 48-bit boot,
 * which must still pin rather than go silent. */
static void test_arm64_va_bits_from_vmalloc_fallback_is_not_arbitrary(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_VMALLOC_TOTAL, 135288315904ul * 1024ul, CONF_PARSED);
  evidence_add(&e.ev, &o);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
  evidence_add(&e.ev, &ps);
  engine_run(&e, rules, 1);
  TH_CHECK(
      estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
  TH_CHECK(v == 48);
#endif
  TH_CHECK(1);
}

/* The post-flip shapes that precede the fixed vmemmap anchor, against figures
 * measured on booted kernels of those arrangements.
 *
 * These sit between the pre-flip image and the anchored one: the kernel half
 * and the linear map have already swapped, but the vmemmap is still placed at
 * a power-of-two boundary rather than pinned near the top, and vmalloc ends
 * SZ_256M below it. They also size the vmemmap by the ROUNDED struct-page
 * shift, where the anchored shape uses the exact size -- so one cannot be
 * reached from the other by changing a constant.
 *
 * Both figures come from boots whose width is confirmed from a second artefact
 * of the same log, not from this inversion: the 48-bit case reports
 * _text = 0xffff800008000000, which is _PAGE_END(48) + 128 MiB and therefore
 * states the module region directly, and the 39-bit case is a kernel whose
 * configured width is 39. */
static void test_arm64_va_bits_from_vmalloc_postflip_pow2(void) {
  unsigned long v = 0;
  (void)v;
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_arm64_va_bits_from_vmalloc};

  /* 48-bit, 4 KiB pages, a module region with no BPF window below it. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 133143592960ul * 1024ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
    evidence_add(&e.ev, &ps);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 48);
  }

  /* 39-bit, same arrangement: a width the pre-flip shapes cannot reproduce at
   * this span, so it exercises the post-flip geometry rather than riding on a
   * coincidence with an older one. */
  {
    struct engine e;
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_VMALLOC_TOTAL, 259653632ul * 1024ul, CONF_PARSED);
    evidence_add(&e.ev, &o);
    struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
    evidence_add(&e.ev, &ps);
    engine_run(&e, rules, 1);
    TH_CHECK(
        estimate_finset_value(&quantities[Q_VA_BITS], &e.est[Q_VA_BITS], &v));
    TH_CHECK(v == 39);
  }
#endif
  TH_CHECK(1);
}

/* The three vmalloc inversions must stay BELOW the sound floor.
 *
 * /proc/meminfo is container-fakeable, and no container-fakeable input may move
 * the guaranteed window. The perturbation sweep enforces that end to end, but
 * it can only test what the corpus holds: every captured x86_64 kernel resolves
 * its paging level soundly from elsewhere, so faking the figure there moves
 * nothing and the sweep passes whatever confidence this rule emits. The one
 * machine where it would matter -- an LA57-capable part booted with four levels
 * -- is not in the corpus. So the cap is asserted here directly, on the
 * constraint, where no coverage gap can hide it. */
static void test_va_bits_from_vmalloc_stays_below_the_floor(void) {
  const rule_fn rules[] = {
#if defined(__aarch64__)
      rule_arm64_va_bits_from_vmalloc,
#elif defined(__riscv) && __riscv_xlen == 64
      rule_riscv64_va_bits_from_vmalloc,
#elif defined(__x86_64__)
      rule_x86_64_va_bits_from_vmalloc,
#endif
      NULL};
  if (!rules[0]) {
    TH_CHECK(1); /* an architecture with no such rule */
    return;
  }

  /* A figure each architecture's own model reproduces, so the rule fires. */
#if defined(__aarch64__)
  const unsigned long total = 0x7dff3f800000ul;
#elif defined(__riscv) && __riscv_xlen == 64
  const unsigned long total = 67108864ul * 1024ul;
#elif defined(__x86_64__)
  const unsigned long total = 34359738367ul * 1024ul;
#else
  const unsigned long total = 0;
#endif

  struct engine e;
  engine_init(&e);
  struct observation o = mk_scalar(SF_VMALLOC_TOTAL, total, CONF_PARSED);
  evidence_add(&e.ev, &o);
  engine_run(&e, rules, 1);

  int seen = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    if (e.constraints[i].q != Q_VA_BITS)
      continue;
    if (strcmp(e.constraints[i].origin, "arm64_va_bits_from_vmalloc") != 0 &&
        strcmp(e.constraints[i].origin, "riscv64_va_bits_from_vmalloc") != 0 &&
        strcmp(e.constraints[i].origin, "x86_64_va_bits_from_vmalloc") != 0)
      continue;
    seen = 1;
    /* The whole point: strictly below the floor the guaranteed window reads.
     * Spelled CONF_INFERRED because the floor itself, CONF_INFERRED,
     * belongs to the report model, which a rule and its tests do without. */
    TH_CHECK((int)e.constraints[i].conf < (int)CONF_INFERRED);
  }
  /* The observation was chosen to fire, so silence here means the model and
   * the test have drifted apart and the assertion above tested nothing. */
  TH_CHECK(seen);
}

/* The budget model has a second consumer: the summary uses the SIZE of the
 * page_offset window as the denominator for the direct-map residual entropy
 * ("~4 of N bits"). It cannot read that window back off the resolved estimate
 * -- the rule deliberately emits no page_offset floor -- so both go through
 * kasld_rm_budget_from_evidence(). Assert the shared model agrees with what
 * the rule emitted, that it counts the candidates the denominator claims, and
 * that it carries the max_pfn confidence the summary's floor gate needs. */
static void test_x86_64_randomize_memory_budget_shared_window(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff888000001000ul); /* L4 range -> Q_VA_BITS=48 */
  /* 13 GiB of RAM: the worked example. Written as a page count so it fits a
   * 32-bit unsigned long on the cross targets (13 GiB in bytes does not). */
  unsigned long max_pfn = 3407872ul; /* 13 GiB / 4 KiB */
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &mp);

  const rule_fn rules[] = {rule_x86_64_la57_from_directmap,
                           rule_x86_64_randomize_memory_budget};
  engine_run(&e, rules, 2);

  struct kasld_rm_budget b;
  int got = kasld_rm_budget_from_evidence(&e.ev, e.est, &b);
#if defined(__x86_64__)
  TH_CHECK(got);
  /* One model, not two: the window's top IS the ceiling the rule emitted. */
  TH_CHECK(b.hi == po_hi(&e.est[Q_PAGE_OFFSET]));
  /* The floor is vaddr_start, which the rule does NOT emit -- the resolved
   * estimate sits lower (la57's canonical half boundary), which is exactly why
   * the denominator has to be re-derived rather than measured off it. */
  TH_CHECK(b.lo == 0xffff888000000000ul);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) < b.lo);
  /* PUD-granular candidates over the window: span 117.5 TiB, minus a 1 TiB
   * minimum direct map and the 32 TiB vmalloc hole, a third of what is left. */
  unsigned long pud = 1ul << 30;
  TH_CHECK((b.hi - b.lo) / pud + 1 == 28843);
  /* The SUMMARY counts from vaddr_min instead, one PGD entry lower, and that
   * difference is the whole point of carrying the field. Q_PAGE_OFFSET is
   * floored there so a kernel that based the direct map before the PTI LDT
   * remap took the slot is not excluded, so the residual spans those 512
   * placements; a denominator counted from the kernel's own vaddr_start would
   * sit below the count it divides. The baseline is an upper bound on the
   * window, and its slack is required to run this way. */
  TH_CHECK(b.lo - b.lv.vaddr_min == (1ul << 39)); /* one PGD entry, 512 GiB */
  TH_CHECK((b.hi - b.lv.vaddr_min) / pud + 1 == 29355);
  TH_CHECK(((b.hi - b.lv.vaddr_min) / pud + 1) - ((b.hi - b.lo) / pud + 1) ==
           512);
  /* The gate input: the confidence of the SF_PHYS_MAX_PFN observation the
   * whole window is sized from, carried out verbatim so a caller can hold the
   * denominator to a floor. */
  TH_CHECK(b.pfn_conf == CONF_PARSED);
  TH_CHECK(kasld_conf_min(CONF_INFERRED, b.pfn_conf) == CONF_INFERRED);
#else
  TH_CHECK(!got); /* RANDOMIZE_MEMORY is x86_64-only */
#endif
}

/* A max_pfn below the sound floor sizes a sub-floor window. The model still
 * evaluates -- the rule caps its constraints at that confidence -- but the
 * cap no longer reaches CONF_INFERRED, which is what stops the summary
 * presenting the window as a denominator under a guaranteed-window numerator.
 */
static void test_x86_64_randomize_memory_budget_subfloor_pfn(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff888000001000ul);
  struct observation mp =
      mk_scalar(SF_PHYS_MAX_PFN, 0x340000ul, CONF_HEURISTIC);
  evidence_add(&e.ev, &mp);
  const rule_fn rules[] = {rule_x86_64_la57_from_directmap,
                           rule_x86_64_randomize_memory_budget};
  engine_run(&e, rules, 2); /* resolves the paging level */

  struct kasld_rm_budget b;
  int got = kasld_rm_budget_from_evidence(&e.ev, e.est, &b);
#if defined(__x86_64__)
  TH_CHECK(got);
  TH_CHECK(b.pfn_conf == CONF_HEURISTIC);
  TH_CHECK(kasld_conf_min(CONF_INFERRED, b.pfn_conf) == CONF_HEURISTIC);
#else
  TH_CHECK(!got);
#endif
}

/* Paging level resolved but no SF_PHYS_MAX_PFN: every budget bound needs the
 * directmap size, so the rule emits nothing and vmalloc/vmemmap stay at top. */
static void test_x86_64_randomize_memory_budget_no_max_pfn(void) {
  struct engine e;
  engine_init(&e);
  add_directmap(&e, 0xffff888000001000ul); /* resolves Q_VA_BITS=48 */
  const rule_fn rules[] = {rule_x86_64_la57_from_directmap,
                           rule_x86_64_randomize_memory_budget};
  engine_run(&e, rules, 2);
#if defined(__x86_64__)
  struct estimate t;
  quantities[Q_VMALLOC_BASE].init_top(&t);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == t.lo); /* no size -> no bound */
  TH_CHECK(e.est[Q_VMALLOC_BASE].hi == t.hi);
#endif
}

/* Unresolved paging level: the rule emits nothing (never guesses a floor an L5
 * system would violate). Arch-independent. */
static void test_x86_64_randomize_memory_budget_inert(void) {
  struct engine e;
  engine_init(&e);
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, 0x100000ul, CONF_PARSED);
  evidence_add(&e.ev, &mp);
  const rule_fn rules[] = {rule_x86_64_randomize_memory_budget};
  engine_run(&e, rules, 1);
  struct estimate t;
  quantities[Q_PAGE_OFFSET].init_top(&t);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&t));
  quantities[Q_VMALLOC_BASE].init_top(&t);
  /* Plain .lo, not po_lo(): `t` is a Q_VMALLOC_BASE estimate now, and that
   * quantity's lattice does not vary by arch. po_lo() would decode it as
   * Q_PAGE_OFFSET's, reading a candidate bitmask as an address. */
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == t.lo);
}

/* arm64_page_offset_from_va_bits: a resolved Q_VA_BITS narrows the linear-map
 * virtual base with no directmap/vmemmap leak present. A width alone does not
 * say which VA layout is in force, so at the sound floor it admits BOTH the
 * flipped base -(1<<VA_BITS) and the older -(1<<(VA_BITS-1)). VA_BITS=52
 * postdates the flip as a KERNEL width and pins -- but only once the page size
 * rules out the pre-flip configuration that gave userspace 52 bits over a
 * 48-bit kernel, which is what the probe would otherwise report as 52. */

/* Narrow a FINSET estimate to the single candidate `value`. */
static void resolve_finset(struct estimate *e, unsigned long value) {
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  e->kind = LK_FINSET;
  e->lo = 0;
  e->hi = 0;
  for (int i = 0; i < qd->n_candidates; i++)
    if (qd->candidates[i] == value)
      e->lo = 1ul << i;
}

/* Do the `n` constraints at `conf` or better leave exactly the values in `v`,
 * lowest first? Looks at each value, and at the addresses around it and
 * half-way to the next. */
__attribute__((unused)) static int
leaves_only(const struct constraint *c, int n, enum kasld_confidence conf,
            const unsigned long *v, int n_v) {
  for (int i = 0; i < n_v; i++) {
    const unsigned long next = i + 1 < n_v ? v[i + 1] : ULONG_MAX;
    const unsigned long at[] = {v[i], v[i] - 1, v[i] + 1,
                                v[i] + (next - v[i]) / 2};
    for (size_t a = 0; a < sizeof(at) / sizeof(at[0]); a++) {
      int admitted = 1;
      for (int k = 0; k < n; k++)
        if (c[k].conf >= conf &&
            ((c[k].op == C_LOWER_BOUND && at[a] < c[k].value) ||
             (c[k].op == C_UPPER_BOUND && at[a] > c[k].value) ||
             (c[k].op == C_EQUALS && at[a] != c[k].value) ||
             (c[k].op == C_EXCLUDE && at[a] >= c[k].value &&
              at[a] <= c[k].value2)))
          admitted = 0;
      if (admitted != (a == 0))
        return 0;
    }
  }
  return 1;
}

/* kasld_emit_one_of: a list of values becomes a floor, a ceiling and the gaps
 * between them. */
static void test_emit_one_of(void) {
  const unsigned long v[] = {0x1000ul, 0x5000ul, 0x5001ul, 0x90000000ul};
  struct constraint out[8];
  /* Neighbours with nothing between them have no gap to state. */
  const int counts[] = {0, 2, 3, 3, 4};
  for (int n_v = 0; n_v <= 4; n_v++) {
    const int n = kasld_emit_one_of(out, 8, Q_PAGE_OFFSET, v, n_v,
                                    CONF_INFERRED, 7, "one_of");
    TH_CHECK(n == counts[n_v]);
    for (int i = 0; i < n; i++) {
      TH_CHECK(out[i].q == Q_PAGE_OFFSET && out[i].conf == CONF_INFERRED);
      TH_CHECK(out[i].lineage_count == 1 && out[i].derived_from[0] == 7);
      TH_CHECK(strcmp(out[i].origin, "one_of") == 0);
      for (int k = 0; k < n_v; k++) /* no value is ever ruled out */
        TH_CHECK(out[i].op == C_LOWER_BOUND ? v[k] >= out[i].value
                 : out[i].op == C_UPPER_BOUND
                     ? v[k] <= out[i].value
                     : v[k] < out[i].value || v[k] > out[i].value2);
    }
  }
  TH_CHECK(leaves_only(out, 2, CONF_INFERRED, v, 1) == 0);
  TH_CHECK(kasld_emit_one_of(out, 8, Q_PAGE_OFFSET, v, 2, CONF_INFERRED, 0,
                             "one_of") == 3);
  TH_CHECK(leaves_only(out, 3, CONF_INFERRED, v, 2));
  TH_CHECK(out[0].lineage_count == 0);
  /* Short of room, the bounds come first. */
  TH_CHECK(kasld_emit_one_of(out, 2, Q_PAGE_OFFSET, v, 4, CONF_INFERRED, 0,
                             "one_of") == 2);
  TH_CHECK(out[0].value == v[0] && out[1].value == v[3]);
  TH_CHECK(kasld_emit_one_of(out, 1, Q_PAGE_OFFSET, v, 4, CONF_INFERRED, 0,
                             "one_of") == 0);
}

static void test_arm64_page_offset_from_va_bits(void) {
  struct engine e;
  engine_init(&e);
  struct constraint out[16];

  /* No width known: the base of every width in either layout, and no more. */
  int top = rule_arm64_page_offset_from_va_bits(&e.ev, e.est, out, 16);
#if defined(__aarch64__)
  const unsigned long every[] = {0xfff0000000000000ul, 0xffff000000000000ul,
                                 0xffff800000000000ul, 0xffffc00000000000ul,
                                 0xfffffc0000000000ul, 0xfffffe0000000000ul,
                                 0xffffff8000000000ul, 0xffffffc000000000ul,
                                 0xfffffff000000000ul, 0xfffffff800000000ul};
  TH_CHECK(top == 11);
  TH_CHECK(leaves_only(out, top, CONF_INFERRED, every, 10));
#else
  TH_CHECK(top == 0);
#endif

  /* Resolve Q_VA_BITS by a leak-free path (no directmap observation). */
  resolve_finset(&e.est[Q_VA_BITS], 48);
  int n = rule_arm64_page_offset_from_va_bits(&e.ev, e.est, out, 8);
#if defined(__aarch64__)
  unsigned long po = -(1ul << 48);     /* flipped layout   */
  unsigned long po_old = -(1ul << 47); /* older layout     */
  TH_CHECK(n >= 2);
  /* The sound-floor emissions must ADMIT both bases: floor at or below the
   * lower, ceiling at or above the upper. A pin at either one is the defect
   * this test exists to catch. */
  for (int i = 0; i < n; i++) {
    if (out[i].conf < CONF_INFERRED)
      continue;
    TH_CHECK(out[i].q == Q_PAGE_OFFSET);
    if (out[i].op == C_LOWER_BOUND)
      TH_CHECK(out[i].value <= po);
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value >= po_old);
    if (out[i].op == C_EXCLUDE) /* the span between them, never an edge */
      TH_CHECK(out[i].value > po && out[i].value2 < po_old);
  }

  /* VA_BITS=52 has no older-layout counterpart as a KERNEL width, but the
   * probe measures the USER address space, and pre-flip a 64K-page kernel
   * could hand userspace 52 bits while keeping 48 for itself
   * (CONFIG_ARM64_USER_VA_BITS_52). So the width pins only once the page size
   * rules that configuration out, and an UNOBSERVED page size does not. */
  unsigned long po52 = -(1ul << 52);
  unsigned long po_user52 = -(1ul << 47); /* the pre-flip kernel's own base */

  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 52);
  n = rule_arm64_page_offset_from_va_bits(&e.ev, e.est, out, 8);
  TH_CHECK(n >= 2);
  for (int i = 0; i < n; i++) {
    if (out[i].conf < CONF_INFERRED)
      continue;
    if (out[i].op == C_LOWER_BOUND)
      TH_CHECK(out[i].value <= po52);
    /* The edge that matters: the pre-flip base sits ABOVE the modern one, so a
     * ceiling short of it puts the truth outside the guaranteed window. */
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value >= po_user52);
    if (out[i].op == C_EXCLUDE)
      TH_CHECK(out[i].value > po52 && out[i].value2 < po_user52);
  }

  /* 64K pages: the pre-flip user-52 configuration is buildable, so the pair
   * stands and the window must still reach the pre-flip base. */
  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 52);
  {
    struct observation ps64 = mk_scalar(SF_PAGE_SIZE, 65536ul, CONF_PARSED);
    evidence_add(&e.ev, &ps64);
  }
  n = rule_arm64_page_offset_from_va_bits(&e.ev, e.est, out, 8);
  TH_CHECK(n >= 2);
  for (int i = 0; i < n; i++) {
    if (out[i].conf < CONF_INFERRED)
      continue;
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value >= po_user52);
  }

  /* 4K pages: ARM64_USER_VA_BITS_52 depends on ARM64_64K_PAGES, so it cannot
   * have produced this measurement and the width does pin. */
  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 52);
  {
    struct observation ps4 = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
    evidence_add(&e.ev, &ps4);
  }
  n = rule_arm64_page_offset_from_va_bits(&e.ev, e.est, out, 8);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++)
    TH_CHECK(out[i].value == po52 && out[i].conf == CONF_INFERRED);

  /* A config that names the kernel's own 52-bit option settles the layout at
   * every width, the 64K-page user-52 case included. */
  for (int i = 0; i < quantities[Q_VA_BITS].n_candidates; i++) {
    const unsigned long va = quantities[Q_VA_BITS].candidates[i];
    engine_init(&e);
    resolve_finset(&e.est[Q_VA_BITS], va);
    struct observation named =
        mk_scalar(SF_CONFIG_NAMES_VA_BITS_52, 1ul, CONF_PARSED);
    evidence_add(&e.ev, &named);
    n = rule_arm64_page_offset_from_va_bits(&e.ev, e.est, out, 4);
    TH_CHECK(n == 2);
    for (int k = 0; k < n; k++)
      TH_CHECK(out[k].value == -(1ul << va) && out[k].conf == CONF_INFERRED);
  }

  /* SOUNDNESS: one that may belong to another kernel gives the likely base and
   * leaves both in the guaranteed window. */
  const rule_fn rules[] = {rule_arm64_va_bits_from_user_width,
                           rule_arm64_page_offset_from_va_bits};
  engine_init(&e);
  struct observation width =
      mk_scalar(SF_USER_VIRT_ADDR_BITS, 48ul, CONF_INFERRED);
  struct observation weak =
      mk_scalar(SF_CONFIG_NAMES_VA_BITS_52, 1ul, CONF_HEURISTIC);
  evidence_add(&e.ev, &width);
  evidence_add(&e.ev, &weak);
  engine_run_full_floored(&e, CONF_BRUTE, rules, 2, NULL, 0);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == -(1ul << 48));
  engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == -(1ul << 48));
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == -(1ul << 47));
#else
  TH_CHECK(n == 0); /* inert off arm64 */
#endif
}

/* The leak-free case the union path exists for: the width resolves but
 * PAGE_OFFSET does not, because a width admits both linear-map bases. The rule
 * must then emit the two layouts' image bands as a union rather than declining,
 * and the union must admit BOTH -- in particular the low pre-flip image, which
 * is the base a modern-only band would exclude.
 *
 * Keyed on the width, so the PAGE_OFFSET ambiguity that forces the pinned path
 * to withhold a floor does not arise: a pre-flip VA48 kernel reports VA_BITS 48
 * (TASK_SIZE is 1 << VA_BITS under both layouts) and gets the VA48 union.
 *
 * The union is one contiguous band. The bands would be disjoint without a KASAN
 * shadow, but the shadow is not observable and so must be admitted, and doing
 * so closes the gap at every width. */
static void test_arm64_text_band_union_admits_both_layouts(void) {
#if defined(__aarch64__)
  struct engine e;
  struct constraint out[5];

  /* VA_BITS=48, PAGE_OFFSET left unresolved (honest top, two candidates). */
  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 48);
  int n = rule_arm64_text_base(&e.ev, e.est, out, 5);
  TH_CHECK(n >= 2);

  /* The pre-flip no-KASLR base, which every aarch64-mainline-4.19 boot sits at
   * or above, and the modern band's own floor. Both must survive. */
  const unsigned long preflip_text = 0xffff000008080000ul;
  const unsigned long modern_text = 0xffff800008000000ul;
  for (int i = 0; i < n; i++) {
    TH_CHECK(out[i].q == Q_VIRT_IMAGE_BASE);
    if (out[i].op == C_LOWER_BOUND)
      TH_CHECK(out[i].value <= preflip_text);
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value >= modern_text);
    /* No hole: admitting the KASAN shadow puts the pre-flip ceiling 128 MiB
     * above the modern floor at every width, so the bands always meet and
     * carving between them would cut live addresses out of both. */
    TH_CHECK(out[i].op != C_EXCLUDE);
  }
  TH_CHECK(n == 2);

  /* VA48 is the widest layout pair, and its union IS the architectural honest
   * top -- nothing is stripped there, which is why the narrowing is asserted at
   * a narrower width instead. */
  TH_CHECK(out[0].op == C_LOWER_BOUND);
  TH_CHECK(out[0].value == (unsigned long)VIRT_TEXT_MIN_ANY_CONFIG);

  /* VA39 -- the Android configuration -- is where the union actually narrows:
   * both edges move inside the honest top. */
  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 39);
  n = rule_arm64_text_base(&e.ev, e.est, out, 5);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++) {
    if (out[i].op == C_LOWER_BOUND)
      TH_CHECK(out[i].value > (unsigned long)VIRT_TEXT_MIN_ANY_CONFIG);
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value < (unsigned long)VIRT_TEXT_MAX_ANY_CONFIG);
  }

  /* No-KASLR: neither layout slides, so the ceiling drops the slide term. The
   * pre-flip no-KASLR base must stay admitted -- it is the lowest of the two --
   * and the ceiling must still cover a modern kernel that took the 2 GiB module
   * region, which is where seven of the harness's ten nokaslr boots land. */
  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 48);
  {
    struct observation d = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
    evidence_add(&e.ev, &d);
  }
  n = rule_arm64_text_base(&e.ev, e.est, out, 5);
  /* floor, slid ceiling, un-slid cap, and the gap in two parts */
  TH_CHECK(n == 5);
  {
    const unsigned long unslid = 0xffff800080000000ul; /* _PAGE_END(48) + 2G */
    unsigned long cap = ~0ul;
    for (int i = 0; i < n; i++) {
      if (out[i].op == C_LOWER_BOUND)
        TH_CHECK(out[i].value <= preflip_text);
      if (out[i].op == C_UPPER_BOUND && out[i].value < cap)
        cap = out[i].value;
    }
    /* The binding ceiling is the un-slid one plus the physical-placement
     * residue, and it is INCLUSIVE of a kernel sitting exactly on it. A
     * no-seed base is KIMAGE_VADDR only where the image was loaded 2 MiB
     * aligned; the displacement's low bits are copied from the physical
     * address, so a kernel loaded finer sits above the un-slid edge. */
    TH_CHECK(cap == unslid + ARM64_PHYS_GRAFT_MAX);
    TH_CHECK(cap > preflip_text);
    /* The exclusion the residue exists to prevent. A bootloader ignoring the
     * 2 MiB requirement of the boot protocol is warned about and relocated
     * ANYWAY (arch/arm64/kernel/setup.c), so the highest base the residue can
     * produce is a base the kernel really runs at. Asserted against the
     * un-slid edge as well, so the check fails if the term is dropped rather
     * than passing on any sufficiently wide cap. */
    const unsigned long grafted = unslid + ARM64_PHYS_GRAFT_MAX - 64ul * 1024;
    TH_CHECK(grafted > unslid);
    TH_CHECK(grafted <= cap);
    /* And the gap between the two un-slid bands is carved, over neither of
     * them: the pre-flip no-KASLR base and the modern band's floor both
     * survive. So does every base a pre-v4.6 kernel can have, which is in the
     * gap: up to 2 MiB above the linear map's start. Those 2 MiB are all the
     * two holes leave between them. */
    const unsigned long linear_lo = 0xffff800000000000ul;
    int holes = 0;
    unsigned long first_hi = 0, second_lo = 0;
    for (int i = 0; i < n; i++)
      if (out[i].op == C_EXCLUDE) {
        holes++;
        TH_CHECK(out[i].value > preflip_text);
        TH_CHECK(out[i].value2 < modern_text);
        if (out[i].value2 < linear_lo)
          first_hi = out[i].value2;
        else
          second_lo = out[i].value;
      }
    TH_CHECK(holes == 2);
    TH_CHECK(first_hi == linear_lo - 1ul);
    TH_CHECK(second_lo == linear_lo + ARM64_PREFLIP_TEXT_OFFSET_MAX);
  }

  /* The KASAN shadow is admitted unless a fact rules it out, and the fact's
   * ABSENCE is not a zero. Three states, because only the middle one may carve
   * the wider hole: the pre-flip image is VA_START + KASAN_SHADOW_SIZE + 256M,
   * and a shadow that is really there puts a real base above the narrow
   * ceiling. */
  {
    const unsigned long vstart = 0xffff000000000000ul; /* VA_START(48) */
    const unsigned long no_shadow = vstart + 256ul * 1024 * 1024;
    unsigned long hole_absent = 0, hole_off = 0, hole_on = 0;

    for (int state = 0; state < 3; state++) {
      engine_init(&e);
      resolve_finset(&e.est[Q_VA_BITS], 48);
      {
        struct observation d =
            mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
        evidence_add(&e.ev, &d);
      }
      if (state != 0) {
        struct observation k =
            mk_scalar(SF_KASAN_ENABLED, state == 1 ? 0 : 1, CONF_PARSED);
        evidence_add(&e.ev, &k);
      }
      n = rule_arm64_text_base(&e.ev, e.est, out, 5);
      for (int i = 0; i < n; i++)
        /* The lower of the two holes: the upper one starts above the pre-v4.6
         * image and does not depend on the shadow. */
        if (out[i].op == C_EXCLUDE && out[i].value < 0xffff800000000000ul) {
          if (state == 0)
            hole_absent = out[i].value;
          else if (state == 1)
            hole_off = out[i].value;
          else
            hole_on = out[i].value;
          /* Whatever the state, the hole never reaches the pre-flip base a
           * shadow-free kernel occupies, nor the modern band. */
          TH_CHECK(out[i].value > preflip_text);
          TH_CHECK(out[i].value2 < modern_text);
        }
    }
    /* KASAN proven off: the hole starts above the shadow-free image REGION plus
     * the largest TEXT_OFFSET -- because pre-flip _text sits that far above
     * KIMAGE_VADDR -- plus the physical-placement residue, which the boot code
     * grafts on whatever the layout. A hole starting at the region base would
     * swallow every v5.0..v5.3 kernel, which carries the BPF region and a
     * non-zero default TEXT_OFFSET of 0x80000; a hole omitting the residue
     * would swallow one the bootloader placed off the MIN_KIMG_ALIGN grid. */
    const unsigned long preflip_v50_text = no_shadow + 0x80000ul;
    TH_CHECK(hole_off == no_shadow + ARM64_PREFLIP_TEXT_OFFSET_MAX +
                             ARM64_PHYS_GRAFT_MAX + 1ul);
    TH_CHECK(hole_off > preflip_v50_text);
    /* ... including that kernel displaced by the largest residue. */
    TH_CHECK(hole_off > preflip_v50_text + ARM64_PHYS_GRAFT_MAX);
    TH_CHECK(hole_absent > hole_off);
    TH_CHECK(hole_on > hole_off);
    /* An unread config gives exactly what a KASAN kernel gives -- absence is
     * not a negative. */
    TH_CHECK(hole_absent == hole_on);
  }

  /* The randomization-failed signal carries the SAME ceiling as the opt-out.
   * On this architecture the only way the boot stub applies no random offset
   * is that kaslr_early_init found neither an FDT seed nor RNDR, so either
   * signal leaves the image within the physical residue of the un-slid edge.
   * Asserted as equal to the opt-out's cap rather than merely present, so a
   * later divergence between the two shows up here instead of silently
   * widening or narrowing one of them. */
  {
    unsigned long cap_disabled = ~0ul, cap_failed = ~0ul;
    for (int which = 0; which < 2; which++) {
      engine_init(&e);
      resolve_finset(&e.est[Q_VA_BITS], 48);
      {
        struct observation d =
            mk_scalar(which == 0 ? SF_VIRT_KASLR_DISABLED
                                 : SF_VIRT_KASLR_RANDOMIZATION_FAILED,
                      1, CONF_PARSED);
        evidence_add(&e.ev, &d);
      }
      n = rule_arm64_text_base(&e.ev, e.est, out, 5);
      unsigned long *slot = (which == 0) ? &cap_disabled : &cap_failed;
      for (int i = 0; i < n; i++)
        if (out[i].op == C_UPPER_BOUND && out[i].value < *slot)
          *slot = out[i].value;
    }
    TH_CHECK(cap_disabled != ~0ul); /* the opt-out really does cap */
    TH_CHECK(cap_failed == cap_disabled);
  }

  /* Unresolved width as well -> nothing, rather than a band over a guess. */
  engine_init(&e);
  TH_CHECK(rule_arm64_text_base(&e.ev, e.est, out, 5) == 0);
#endif
}

#if defined(__riscv) && __riscv_xlen == 64
/* The direct-map window with one upper bound on it, resolved as a run would. */
static struct estimate page_offset_below(unsigned long hi,
                                         enum kasld_confidence conf) {
  struct constraint c;
  memset(&c, 0, sizeof(c));
  c.q = Q_PAGE_OFFSET;
  c.op = C_UPPER_BOUND;
  c.value = hi;
  c.conf = conf;
  c.id = 77;
  struct resolve_result r;
  estimate_resolve(Q_PAGE_OFFSET, CONF_BRUTE, &c, 1, &r);
  return r.est;
}
#endif

/* riscv64_va_bits_from_cpuinfo: sv48 in /proc/cpuinfo is the running mode only
 * on a kernel whose linear-map base is known to be a boot-time one. */
static void test_riscv64_va_bits_from_cpuinfo(void) {
  struct engine e;
  struct constraint out[4];
#if defined(__riscv) && __riscv_xlen == 64
  const struct {
    unsigned long po_hi;
    enum kasld_confidence edge, line;
    enum kasld_confidence said; /* CONF_UNKNOWN: nothing is stated */
  } cases[] = {
      {0xffffffd800000000ul, CONF_PARSED, CONF_PARSED, CONF_INFERRED},
      {0xffffffd800000000ul, CONF_INFERRED, CONF_PARSED, CONF_INFERRED},
      /* No more trusted than what shows the kernel, or than the line. */
      {0xffffffd800000000ul, CONF_HEURISTIC, CONF_PARSED, CONF_HEURISTIC},
      {0xffffffd800000000ul, CONF_PARSED, CONF_HEURISTIC, CONF_HEURISTIC},
      /* The older kernels' lower base is still possible. */
      {0xffffffe000000000ul, CONF_PARSED, CONF_PARSED, CONF_UNKNOWN},
      {(unsigned long)PAGE_OFFSET_MAX, CONF_PARSED, CONF_PARSED, CONF_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    engine_init(&e);
    struct observation o =
        mk_scalar(SF_CPU_VIRT_ADDR_BITS, 48ul, cases[i].line);
    evidence_add(&e.ev, &o);
    e.est[Q_PAGE_OFFSET] = page_offset_below(cases[i].po_hi, cases[i].edge);
    int n = rule_riscv64_va_bits_from_cpuinfo(&e.ev, e.est, out, 4);
    TH_CHECK(n == (cases[i].said != CONF_UNKNOWN));
    if (n != 1)
      continue;
    TH_CHECK(out[0].q == Q_VA_BITS && out[0].op == C_EQUALS);
    TH_CHECK(out[0].value == 48ul);
    TH_CHECK(out[0].conf == cases[i].said);
    TH_CHECK(out[0].lineage_count == 2 && out[0].derived_from[1] == 77);
    TH_CHECK(rule_riscv64_va_bits_from_cpuinfo(&e.ev, e.est, out, 0) == 0);
  }

  /* No line: a boot-time base alone names no mode. */
  engine_init(&e);
  e.est[Q_PAGE_OFFSET] = page_offset_below(0xffffffd800000000ul, CONF_PARSED);
  TH_CHECK(rule_riscv64_va_bits_from_cpuinfo(&e.ev, e.est, out, 4) == 0);
#endif
  engine_init(&e);
  TH_CHECK(rule_riscv64_va_bits_from_cpuinfo(&e.ev, e.est, out, 4) == 0);
}

/* The failure this rule's two-candidate emission prevents, end to end at the
 * sound floor: an older-layout kernel whose width probes as 48 must not have
 * its linear-map base pinned to the flipped value, because every rule that
 * reads a resolved PAGE_OFFSET as proof of the layout then floors the image
 * base half an address space above the truth. */
static void test_arm64_page_offset_admits_preflip_base(void) {
#if defined(__aarch64__)
  struct engine e;
  engine_init(&e);
  resolve_finset(&e.est[Q_VA_BITS], 48);
  const rule_fn rules[] = {rule_arm64_page_offset_from_va_bits,
                           rule_arm64_text_base};
  engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);

  /* The older layout's base for this width stays admitted... */
  TH_CHECK(quantity_admits(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET],
                           0xffff800000000000ul));
  /* ...and so does a v4.14-style image base, which the flipped floor excludes.
   */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= 0xffff000008080000ul);
#endif
}

/* x86_64_page_offset_floor_from_va_bits: a resolved level raises the directmap
 * floor to that level's canonical value (tightening the loose L5 floor
 * proc_cpuinfo emits on an LA57-capable part booted 4-level). */

static void test_x86_64_page_offset_floor_from_va_bits(void) {
  struct engine e;
  engine_init(&e);
  struct constraint out[2];

  /* Unresolved Q_VA_BITS -> inert. */
  TH_CHECK(rule_x86_64_page_offset_floor_from_va_bits(&e.ev, e.est, out, 2) ==
           0);

  /* L4 resolved -> the L4 floor, tighter than the L5 one it replaces. */
  resolve_finset(&e.est[Q_VA_BITS], 48);
  int n = rule_x86_64_page_offset_floor_from_va_bits(&e.ev, e.est, out, 2);
#if defined(__x86_64__)
  TH_CHECK(n == 1);
  TH_CHECK(out[0].q == Q_PAGE_OFFSET && out[0].op == C_LOWER_BOUND &&
           out[0].value == PAGE_OFFSET_BASE_MIN_L4);
  /* The floor is the lowest base the level admits, one PGD entry below this
   * layout's base: raising it to __PAGE_OFFSET_BASE_L4 would drop a kernel
   * that based the direct map where the PTI LDT remap now sits. */
  TH_CHECK(PAGE_OFFSET_BASE_MIN_L4 < PAGE_OFFSET_BASE_L4);
  TH_CHECK(PAGE_OFFSET_BASE_MIN_L5 < PAGE_OFFSET_BASE_L5);
#else
  TH_CHECK(n == 0); /* inert off x86_64 */
#endif
}

/* va_bits_from_scalar + arm64_page_offset_from_va_bits chain: the mmap
 * probe's active-width scalar resolves Q_VA_BITS, which derives PAGE_OFFSET —
 * the leak-free path that replaces the direct page_offset landmark. */

static void test_va_bits_pin_chains_to_arm64_page_offset(void) {
  struct engine e;
  engine_init(&e);
  struct observation s = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_INFERRED);
  evidence_add(&e.ev, &s);
  const rule_fn rules[] = {rule_va_bits_from_scalar,
                           rule_arm64_page_offset_from_va_bits};
  engine_run(&e, rules, 2);
#if defined(__aarch64__)
  TH_CHECK(finset_is(&e.est[Q_VA_BITS], 48)); /* width pinned */
  /* The width narrows the base to the two layouts' candidates, not to one:
   * -(1<<48) flipped, -(1<<47) older. engine_run is unfloored, so the
   * below-floor modern C_EQUALS also applies and closes the window onto the
   * flipped value -- which is the likely-window answer, not the guaranteed
   * one (test_arm64_page_offset_admits_preflip_base pins that side). */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == 0xffff000000000000ul);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) <= 0xffff800000000000ul);
#else
  /* va_bits_from_scalar is architecture-independent, and 48 is admissible
   * wherever a set is declared, so the WIDTH may well pin here. What belongs to
   * arm64 alone is the chaining below it: arm64_page_offset_from_va_bits stays
   * inert, so the base is untouched. */
  struct estimate t;
  quantities[Q_PAGE_OFFSET].init_top(&t);
  TH_CHECK(e.est[Q_PAGE_OFFSET].lo == t.lo);
  TH_CHECK(e.est[Q_PAGE_OFFSET].hi == t.hi);
#endif
}
#endif /* __SIZEOF_LONG__ >= 8 (la57 / arm64 va_bits) */

/* KASLR alignment quantities (LK_MAXALIGN). The arch-default baseline pins the
 * minimum granularity; boot_params (x86) and THREAD_SIZE (s390) raise it from
 * config evidence. */

static void test_kaslr_align_arch_default(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_kaslr_align_arch_default};
  engine_run(&e, rules, 1);
  /* Baseline equals the arch KASLR_VIRT_ALIGN floor. */
  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo == (unsigned long)KASLR_VIRT_ALIGN);
#if defined(KERNEL_PHYS_DEFAULT)
  TH_CHECK(e.est[Q_PHYS_KASLR_ALIGN].lo == (unsigned long)KASLR_PHYS_ALIGN);
#endif
}

static void test_boot_params_kaslr_align(void) {
  struct engine e;
  engine_init(&e);
  unsigned long big = 16ul * 1024 * 1024; /* 16 MiB > 2 MiB default */
  struct observation a = mk_scalar(SF_PHYS_KERNEL_ALIGN, big, CONF_PARSED);
  evidence_add(&e.ev, &a);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_boot_params_kaslr_align};
  engine_run(&e, rules, 2);
#if defined(__x86_64__) || defined(__i386__)
  /* Both x86_64 (boot_params live) and x86_32 (CONFIG_PHYSICAL_ALIGN from
   * /boot/config via the same SF_PHYS_KERNEL_ALIGN scalar) get the same
   * treatment — physical and virtual offsets are locked on both. */
  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo == big);
  TH_CHECK(e.est[Q_PHYS_KASLR_ALIGN].lo == big);
  /* The parsed constant IS the slot granularity, so it closes the alignment
   * rather than merely raising its floor: a count over the resulting grain is
   * the size of the set the kernel drew from, not a ceiling over it. */
  {
    unsigned long pitch = 0;
    TH_CHECK(quantity_pinned(Q_VIRT_KASLR_ALIGN, &e.est[Q_VIRT_KASLR_ALIGN],
                             &pitch) &&
             pitch == big);
    TH_CHECK(quantity_pinned(Q_PHYS_KASLR_ALIGN, &e.est[Q_PHYS_KASLR_ALIGN],
                             &pitch) &&
             pitch == big);
  }
#else
  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo ==
           (unsigned long)KASLR_VIRT_ALIGN); /* inert */
#endif
}

/* The module base where the allocator drew no random offset.
 *
 * execmem_arch_setup() takes its offset only when kaslr_enabled(); otherwise
 * the range starts at MODULES_VADDR exactly. Which MODULES_VADDR depends on
 * CONFIG_RANDOMIZE_BASE, which a KASLR-off run has not established -- so the
 * coarser of the two placements is a ceiling and the rule states that much.
 *
 * Asserted in both directions: an off-signal caps the base, and its absence
 * leaves the base alone. The second arm is what keeps this from passing on a
 * rule that caps unconditionally, which would put a ceiling under a randomized
 * kernel's module region. */
static void test_module_base_no_kaslr_ceiling(void) {
#if defined(MODULES_BASE_RANDOMIZED)
  struct engine e;
  struct constraint out[2];

  /* No signal: silent. */
  engine_init(&e);
  TH_CHECK(rule_module_base_no_kaslr_ceiling(&e.ev, e.est, out, 2) == 0);

  /* KASLR off: a ceiling at the randomized placement, no tighter. */
  engine_init(&e);
  struct observation d = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  evidence_add(&e.ev, &d);
  TH_CHECK(rule_module_base_no_kaslr_ceiling(&e.ev, e.est, out, 2) == 1);
  TH_CHECK(out[0].q == Q_MODULE_BASE);
  TH_CHECK(out[0].op == C_UPPER_BOUND);
  TH_CHECK(out[0].value == (unsigned long)MODULES_BASE_RANDOMIZED);
  TH_CHECK(out[0].conf == CONF_PARSED); /* no stronger than its signal */

  /* A sub-floor signal carries its own confidence through, so an unkeyed
   * config shapes the likely window and not the guaranteed one. */
  engine_init(&e);
  struct observation h = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_HEURISTIC);
  evidence_add(&e.ev, &h);
  TH_CHECK(rule_module_base_no_kaslr_ceiling(&e.ev, e.est, out, 2) == 1);
  TH_CHECK(out[0].conf == CONF_HEURISTIC);

  /* The flag the kernel itself reads says the same of the module base, with
   * nothing said about the image. */
  engine_init(&e);
  struct observation f = mk_scalar(SF_KASLR_FLAG_CLEAR, 1, CONF_PARSED);
  evidence_add(&e.ev, &f);
  TH_CHECK(rule_module_base_no_kaslr_ceiling(&e.ev, e.est, out, 2) == 1);
  TH_CHECK(out[0].value == (unsigned long)MODULES_BASE_RANDOMIZED);
  TH_CHECK(out[0].conf == CONF_PARSED);
#endif
}

/* A clear KASLR flag speaks for the regions the kernel places, not for the
 * image: an EFI stub can randomize the image and leave the flag clear. No rule
 * may bound either image base from it. */
static void test_kaslr_flag_clear_leaves_the_image_alone(void) {
  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin,
                           rule_phys_kaslr_disabled_pin};
  static struct engine with, without;
  engine_init(&with);
  engine_init(&without);
  struct observation f = mk_scalar(SF_KASLR_FLAG_CLEAR, 1, CONF_PARSED);
  evidence_add(&with.ev, &f);
  engine_run(&with, rules, 2);
  engine_run(&without, rules, 2);
  TH_CHECK(with.est[Q_VIRT_IMAGE_BASE].lo == without.est[Q_VIRT_IMAGE_BASE].lo);
  TH_CHECK(with.est[Q_VIRT_IMAGE_BASE].hi == without.est[Q_VIRT_IMAGE_BASE].hi);
  TH_CHECK(with.est[Q_PHYS_IMAGE_BASE].lo == without.est[Q_PHYS_IMAGE_BASE].lo);
  TH_CHECK(with.est[Q_PHYS_IMAGE_BASE].hi == without.est[Q_PHYS_IMAGE_BASE].hi);
}

/* The execmem window is licensed by the boot stub's own record of having
 * randomized, not only by a resolved base that moved -- which is what lets it
 * speak on a run that resolved no base at all.
 *
 * The two licences are not equally strong and the confidence says so. The flag
 * IS CONFIG_RANDOMIZE_BASE observed, so it carries the window to the guaranteed
 * answer. A displaced image only suggests that option, because the default it
 * is displaced from is a default BUILD's and the knob that moves it is
 * independent: a kernel with a non-default CONFIG_PHYSICAL_START and KASLR off
 * reads as moved while its module region sits 512 MiB lower, at the
 * RANDOMIZE_BASE=n placement. That path must stay below the sound floor. */
static void test_module_base_execmem_window_from_kaslr_flag(void) {
#if defined(MODULES_BASE_RANDOMIZED) && defined(MODULES_BASE_RANDOM_SPAN)
  struct engine e;
  struct constraint out[4];

  /* Nothing resolved and no flag: the placement is unknown, so silent. */
  engine_init(&e);
  TH_CHECK(rule_module_base_execmem_window(&e.ev, e.est, out, 4) == 0);

  /* The flag alone, with no base resolved, is enough. */
  engine_init(&e);
  struct observation r = mk_scalar(SF_KASLR_RANDOMIZED, 1, CONF_PARSED);
  evidence_add(&e.ev, &r);
  int n = rule_module_base_execmem_window(&e.ev, e.est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++) {
    TH_CHECK(out[i].q == Q_MODULE_BASE);
    TH_CHECK(out[i].conf == CONF_INFERRED);
    if (out[i].op == C_LOWER_BOUND)
      TH_CHECK(out[i].value == (unsigned long)MODULES_BASE_RANDOMIZED);
    if (out[i].op == C_UPPER_BOUND)
      TH_CHECK(out[i].value == (unsigned long)MODULES_BASE_RANDOMIZED +
                                   (unsigned long)MODULES_BASE_RANDOM_SPAN);
  }

  /* A displaced image and no flag: the same window, one tier down. */
  engine_init(&e);
  struct observation t =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE,
             (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x2000000ul, LO_SET,
             POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &t);
  const rule_fn pin[] = {rule_text_pin_from_observation};
  engine_run(&e, pin, 1);
  n = rule_module_base_execmem_window(&e.ev, e.est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++)
    TH_CHECK(out[i].conf == CONF_HEURISTIC);

  /* Both, which is what a readable dmesg gives: the flag wins and the window
   * is guaranteed again. */
  evidence_add(&e.ev, &r);
  n = rule_module_base_execmem_window(&e.ev, e.est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++)
    TH_CHECK(out[i].conf == CONF_INFERRED);

  /* The kernel config answers the same question directly, and on a vantage
   * that can read it but not dmesg. The option is what the window rests on, so
   * a keyed config licenses it at the sound floor with no base resolved. */
  engine_init(&e);
  struct observation ci = mk_scalar(SF_KASLR_COMPILED_IN, 1, CONF_PARSED);
  uint32_t ci_id = evidence_add(&e.ev, &ci);
  n = rule_module_base_execmem_window(&e.ev, e.est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++) {
    TH_CHECK(out[i].conf == CONF_INFERRED);
    /* Attributed: three things can license this window, so the output has to
     * say which one did. */
    TH_CHECK(out[i].lineage_count == 1 && out[i].derived_from[0] == ci_id);
  }

  /* An UNKEYED /boot/config is not bound to the running kernel, so boot_config
   * demotes its facts. The window must follow the evidence down rather than
   * re-asserting the sound floor on its own -- a stale config naming a =y
   * kernel would otherwise carve the true module base out of the guaranteed
   * answer on a =n one. */
  engine_init(&e);
  struct observation cu = mk_scalar(SF_KASLR_COMPILED_IN, 1, CONF_HEURISTIC);
  evidence_add(&e.ev, &cu);
  n = rule_module_base_execmem_window(&e.ev, e.est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++)
    TH_CHECK(out[i].conf == CONF_HEURISTIC);
#endif
}

/* s390's granularity is THREAD_SIZE, and the config settles which one.
 *
 * Both facts are required: a config that could not be read states neither, and
 * assuming the ordinary case would put a guess where the arch baseline already
 * has a sound floor. Asserted across all three outcomes so no single answer can
 * be accidental. */
static void test_s390_thread_size_align(void) {
#if defined(__s390x__) || defined(__s390__)
  struct engine e;
  struct constraint out[4];
  unsigned long pitch = 0;

  /* Neither fact: silent, and the baseline's floor stands. */
  engine_init(&e);
  TH_CHECK(rule_s390_thread_size_align(&e.ev, e.est, out, 4) == 0);

  /* One fact alone is still not an answer. */
  engine_init(&e);
  struct observation k0 = mk_scalar(SF_KASAN_ENABLED, 0, CONF_PARSED);
  evidence_add(&e.ev, &k0);
  TH_CHECK(rule_s390_thread_size_align(&e.ev, e.est, out, 4) == 0);

  /* Both clear: the ordinary 16 KiB, stated as the value. */
  struct observation m0 = mk_scalar(SF_KMSAN_ENABLED, 0, CONF_PARSED);
  evidence_add(&e.ev, &m0);
  int n = rule_s390_thread_size_align(&e.ev, e.est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++) {
    TH_CHECK(out[i].op == C_EQUALS && out[i].value == 0x4000ul);
    TH_CHECK(out[i].q == Q_VIRT_KASLR_ALIGN || out[i].q == Q_PHYS_KASLR_ALIGN);
  }

  /* Instrumented stacks: four times coarser, and it reaches the estimate. */
  engine_init(&e);
  struct observation k1 = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  struct observation m1 = mk_scalar(SF_KMSAN_ENABLED, 0, CONF_PARSED);
  evidence_add(&e.ev, &k1);
  evidence_add(&e.ev, &m1);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_s390_thread_size_align};
  engine_run(&e, rules, 2);
  TH_CHECK(
      quantity_pinned(Q_VIRT_KASLR_ALIGN, &e.est[Q_VIRT_KASLR_ALIGN], &pitch) &&
      pitch == 0x10000ul);
#endif
}

/* The granularity read off a resolved physical base alone.
 *
 * x86 places the kernel on a CONFIG_PHYSICAL_ALIGN grid whatever
 * CONFIG_PHYSICAL_START is, so the granularity divides the base and the largest
 * power of two dividing it is a ceiling. Where that meets the architecture's
 * minimum from above, the two fix the granularity between them -- which is what
 * a vantage with no boot_params, config or image has to work with.
 *
 * Both outcomes are asserted from the same fixture shape, so a build that
 * answered the same way regardless would fail: a base whose lowest set bit IS
 * the minimum pins, and one lying on a coarser grid leaves the granularity open
 * between the two and states nothing. */
static void test_kaslr_align_from_phys_base(void) {
#if defined(__x86_64__) || defined(__i386__)
  const unsigned long floor = (unsigned long)KASLR_PHYS_ALIGN;
  struct estimate est[Q__COUNT];
  struct constraint out[4];
  int q, n;

  /* Pinned one granule above the floor: lowest set bit == the floor. */
  for (q = 0; q < Q__COUNT; q++)
    quantities[q].init_top(&est[q]);
  est[Q_PHYS_IMAGE_BASE].kind = LK_INTERVAL;
  est[Q_PHYS_IMAGE_BASE].lo = est[Q_PHYS_IMAGE_BASE].hi = floor * 3;
  est[Q_PHYS_IMAGE_BASE].lo_binding = est[Q_PHYS_IMAGE_BASE].hi_binding = 1;
  est[Q_PHYS_IMAGE_BASE].lo_conf = est[Q_PHYS_IMAGE_BASE].hi_conf = CONF_PARSED;
  n = rule_kaslr_align_from_phys_base(NULL, est, out, 4);
  TH_CHECK(n == 2);
  for (int i = 0; i < n; i++) {
    TH_CHECK(out[i].op == C_EQUALS && out[i].value == floor);
    TH_CHECK(out[i].conf == CONF_PARSED); /* no more trusted than the base */
    TH_CHECK(out[i].q == Q_VIRT_KASLR_ALIGN || out[i].q == Q_PHYS_KASLR_ALIGN);
  }

  /* A base on a grid twice as coarse: the granularity is genuinely open between
   * the floor and that ceiling, so nothing is stated. */
  est[Q_PHYS_IMAGE_BASE].lo = est[Q_PHYS_IMAGE_BASE].hi = floor * 4;
  TH_CHECK(rule_kaslr_align_from_phys_base(NULL, est, out, 4) == 0);

  /* An unpinned base states nothing either: a window has no lowest set bit. */
  for (q = 0; q < Q__COUNT; q++)
    quantities[q].init_top(&est[q]);
  TH_CHECK(rule_kaslr_align_from_phys_base(NULL, est, out, 4) == 0);
#endif
}

/* The pin reaches the engine and makes the reported grain exact, which is the
 * whole point of deriving it -- a count over a granularity the run proved is
 * the size of the set the kernel drew from rather than a ceiling over it. */
static void test_kaslr_align_from_phys_base_pins_the_grain(void) {
#if defined(__x86_64__) || defined(__i386__)
  struct engine e;
  unsigned long pitch = 0;
  engine_init(&e);
  struct observation p = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE,
                                (unsigned long)KASLR_PHYS_ALIGN * 3, LO_SET,
                                POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &p);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_text_pin_from_observation,
                           rule_kaslr_align_from_phys_base};
  engine_run(&e, rules, 3);
  TH_CHECK(
      quantity_pinned(Q_PHYS_KASLR_ALIGN, &e.est[Q_PHYS_KASLR_ALIGN], &pitch));
  TH_CHECK(pitch == (unsigned long)KASLR_PHYS_ALIGN);
#endif
}

/* A sub-default alignment is dominated by the arch baseline (max-align). */
static void test_boot_params_kaslr_align_subdefault(void) {
  struct engine e;
  engine_init(&e);
  struct observation a = mk_scalar(SF_PHYS_KERNEL_ALIGN, 4096ul, CONF_PARSED);
  evidence_add(&e.ev, &a);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_boot_params_kaslr_align};
  engine_run(&e, rules, 2);
  /* max-align never drops below the baseline. */
  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo == (unsigned long)KASLR_VIRT_ALIGN);
  /* And the reading is not treated as the granularity: the Kconfig range starts
   * at the architecture's minimum, so a value beneath it describes no kernel
   * this architecture builds. Left unstated rather than contradicting the
   * baseline -- which of the two the resolver would then discard is not a
   * question worth having.
   *
   * Asserted only where the rule under test is live. Elsewhere it emits
   * nothing, so an unpinned alignment would be saying something about
   * kaslr_align_arch_default's own declaration rather than about this rule --
   * and on an architecture that fixes its granularity that statement is simply
   * false. */
#if defined(__x86_64__) || defined(__i386__)
  TH_CHECK(
      !quantity_pinned(Q_VIRT_KASLR_ALIGN, &e.est[Q_VIRT_KASLR_ALIGN], NULL));
  TH_CHECK(
      !quantity_pinned(Q_PHYS_KASLR_ALIGN, &e.est[Q_PHYS_KASLR_ALIGN], NULL));
#endif
}

/* A reading that no kernel can have been built with is not the granularity:
 * one that is no power of two, and one above what the option admits. */
static void test_boot_params_kaslr_align_refuses_a_bad_value(void) {
  static const unsigned long bad[] = {0x300000ul, 0x2000000ul};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    struct evidence_set ev;
    struct constraint out[4];
    evidence_init(&ev);
    struct observation a = mk_scalar(SF_PHYS_KERNEL_ALIGN, bad[i], CONF_PARSED);
    evidence_add(&ev, &a);
    TH_CHECK(rule_boot_params_kaslr_align(&ev, NULL, out, 4) == 0);
  }
}

/* The baseline states the value it is entitled to and no more.
 *
 * Where the architecture's placement code steps by a constant,
 * KASLR_ALIGN_FIXED says so and the baseline IS the granularity, on both axes
 * -- the arch is the source, so no evidence is needed and every run can state
 * it. Where a build can choose a coarser step the same constant is only a
 * floor, and a run with no source for the real value must report a grain it can
 * merely bound.
 *
 * Both arms are asserted from one fixture so that neither answer can be
 * accidental, and the arm taken is the architecture's own declaration rather
 * than a list of arch names kept in step by hand. Under `make test-cross` this
 * runs on every supported architecture, so each one is held to what it
 * declares. */
static void test_kaslr_align_arch_default_matches_its_declaration(void) {
  struct engine e;
  unsigned long pitch = 0;
  engine_init(&e);
  const rule_fn rules[] = {rule_kaslr_align_arch_default};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo == (unsigned long)KASLR_VIRT_ALIGN);
  TH_CHECK(e.est[Q_PHYS_KASLR_ALIGN].lo == (unsigned long)KASLR_PHYS_ALIGN);
#if KASLR_ALIGN_FIXED
  TH_CHECK(
      quantity_pinned(Q_VIRT_KASLR_ALIGN, &e.est[Q_VIRT_KASLR_ALIGN], &pitch) &&
      pitch == (unsigned long)KASLR_VIRT_ALIGN);
  TH_CHECK(
      quantity_pinned(Q_PHYS_KASLR_ALIGN, &e.est[Q_PHYS_KASLR_ALIGN], &pitch) &&
      pitch == (unsigned long)KASLR_PHYS_ALIGN);
#else
  (void)pitch;
  TH_CHECK(
      !quantity_pinned(Q_VIRT_KASLR_ALIGN, &e.est[Q_VIRT_KASLR_ALIGN], NULL));
  TH_CHECK(
      !quantity_pinned(Q_PHYS_KASLR_ALIGN, &e.est[Q_PHYS_KASLR_ALIGN], NULL));
#endif
}

/* ceiling_from_image_size aligns the ceiling to the RESOLVED
 * Q_VIRT_KASLR_ALIGN: when boot_params raises the alignment to a coarser
 * CONFIG_PHYSICAL_ALIGN, the ceiling snaps to that boundary, tighter than the
 * compile-time KASLR_VIRT_ALIGN would give. Cross-quantity + multi-pass. */
static void test_ceiling_uses_resolved_align(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long init_size = 0x1ae7000ul; /* ~27 MiB (as in the fixture) */
  unsigned long kalign = 0x1000000ul;    /* 16 MiB CONFIG_PHYSICAL_ALIGN */
  struct observation a = mk_scalar(SF_IMAGE_SIZE_MIN, init_size, CONF_PARSED);
  struct observation b = mk_scalar(SF_PHYS_KERNEL_ALIGN, kalign, CONF_PARSED);
  evidence_add(&e.ev, &a);
  evidence_add(&e.ev, &b);

  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_boot_params_kaslr_align,
                           rule_ceiling_from_image_size};
  engine_run(&e, rules, 3);

  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long expect = min_ul(
      (VIRT_TEXT_MAX_DEFAULT_CONFIG - init_size) & ~(kalign - 1), top.hi);
  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo == kalign);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
           expect); /* snapped to 16 MiB, not 2 MiB */
  /* And strictly tighter than the compile-time-align ceiling would be. */
  TH_CHECK(expect <= ((VIRT_TEXT_MAX_DEFAULT_CONFIG - init_size) &
                      ~((unsigned long)KASLR_VIRT_ALIGN - 1)));
#endif
}

/* FUNCTIONAL end-to-end (x86_64): the reported Alpine case. An interior kernel
 * leak 8 KiB into _text (no pos=base anchor) gives the upper bound; an exact
 * image size gives a floor one 2 MiB slot below the base. With
 * CONFIG_PHYSICAL_ALIGN parsed to 16 MiB, the only 16 MiB grid position left in
 * the bracket is the base — image_base_resolved_grid_align collapses the window
 * to that pin, where the compile-time-granule image_base_grid_align could not.
 */
static void test_resolved_grid_align_pins_x86_64(void) {
#if defined(__x86_64__)
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long kalign = 0x1000000ul; /* 16 MiB CONFIG_PHYSICAL_ALIGN */
  unsigned long base = kasld_ceil_aligned_suboffset(
      top.lo + 0x10000000ul, kalign, (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
  unsigned long sample = base + 0x2000ul; /* interior leak 8 KiB into _text */
  /* Exact size so the floor (sample - size) lands 2 MiB below the base: inside
   * the same 16 MiB slot, so the lone 16 MiB candidate in the bracket is base.
   */
  unsigned long ksize = 0x2000ul + 0x200000ul;

  struct engine e;
  engine_init(&e);
  struct observation leak = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, sample,
                                   SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  struct observation sz = mk_scalar(SF_IMAGE_SIZE_MAX, ksize, CONF_PARSED);
  struct observation al = mk_scalar(SF_PHYS_KERNEL_ALIGN, kalign, CONF_PARSED);
  evidence_add(&e.ev, &leak);
  evidence_add(&e.ev, &sz);
  evidence_add(&e.ev, &al);

  const rule_fn rules[] = {
      rule_kaslr_align_arch_default, rule_boot_params_kaslr_align,
      rule_range_from_interior,      rule_image_floor_from_init_size,
      rule_image_base_grid_align,    rule_image_base_resolved_grid_align};
  engine_run(&e, rules, (int)(sizeof(rules) / sizeof(rules[0])));

  TH_CHECK(e.est[Q_VIRT_KASLR_ALIGN].lo == kalign);
  /* Collapsed to the single 16 MiB candidate — a pin at the true base. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == base);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == base);
#endif
}

/* page_offset_invariant_pin: on arches where PAGE_OFFSET is architecturally
 * invariant (mips, ppc64) it pins Q_PAGE_OFFSET to PAGE_OFFSET; inert (honest
 * window kept) elsewhere. */

static void test_page_offset_invariant_pin(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_page_offset_invariant_pin};
  engine_run(&e, rules, 1);

  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
#if PAGE_OFFSET_INVARIANT
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == (unsigned long)PAGE_OFFSET);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) ==
           (unsigned long)PAGE_OFFSET); /* pinned */
#else
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           po_lo(&top)); /* honest window kept */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
#endif
}

/* page_offset_from_config: on VMSPLIT arches (PAGE_OFFSET_FROM_CONFIG) it pins
 * Q_PAGE_OFFSET to the parsed CONFIG_PAGE_OFFSET; inert elsewhere. */

static void test_page_offset_from_config(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  /* A base the arch is actually built at, so the pinned value is a real
   * placement on every arch this rule fires on: po_admissible(0) is the
   * compile-time PAGE_OFFSET (arm32/x86_32's top VMSPLIT candidate, ppc32's
   * default), not the bracket's arbitrary low edge po_lo(&top) would give on
   * ppc32. Admitted by the window either way, so the pin still succeeds. */
  unsigned long cfg = po_admissible(0);
  struct observation o =
      mk_scalar(SF_VIRT_CONFIG_PAGE_OFFSET, cfg, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_page_offset_from_config};
  engine_run(&e, rules, 1);

#if PAGE_OFFSET_FROM_CONFIG
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == cfg);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) ==
           cfg); /* pinned to the config value */

  /* SOUNDNESS: a config that may belong to another kernel shapes the likely
   * window only. */
  engine_init(&e);
  o = mk_scalar(SF_VIRT_CONFIG_PAGE_OFFSET, cfg, CONF_HEURISTIC);
  evidence_add(&e.ev, &o);
  engine_run_full_floored(&e, CONF_BRUTE, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == cfg);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == cfg);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
#else
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           po_lo(&top)); /* inert: honest window kept */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
#endif
}

/* LOAD_PHYSICAL_ADDR is CONFIG_PHYSICAL_START rounded up to the alignment, so
 * it needs both, and it is known no better than the weaker of them. */
static void test_load_physical_addr(void) {
  static const struct {
    unsigned long start, align, want;
  } cases[] = {
      {0x1000000ul, 0x200000ul, 0x1000000ul},  /* as written */
      {0x1100000ul, 0x1000000ul, 0x2000000ul}, /* rounded up */
      {0x1000000ul, 0, 0},                     /* no alignment */
      {0, 0x200000ul, 0},                      /* no address */
      {0x1000000ul, 0x300000ul, 0},            /* not a power of two */
      {~0ul - 0xffful, 0x200000ul, 0},         /* rounding up would wrap */
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    static struct engine e;
    engine_init(&e);
    struct observation s =
        mk_scalar(SF_PHYSICAL_START, cases[i].start, CONF_PARSED);
    struct observation a =
        mk_scalar(SF_PHYS_KERNEL_ALIGN, cases[i].align, CONF_HEURISTIC);
    if (cases[i].start)
      evidence_add(&e.ev, &s);
    if (cases[i].align)
      evidence_add(&e.ev, &a);
    enum kasld_confidence conf = CONF_PARSED;
    TH_CHECK(kasld_load_physical_addr(&e.ev, &conf, NULL, NULL) ==
             cases[i].want);
    TH_CHECK(conf == (cases[i].want ? CONF_HEURISTIC : CONF_UNKNOWN));
  }
}

/* Where each architecture's kernels are linked. The addresses are written out
 * rather than taken from the header under test: they are what a symbol table
 * from such a kernel states for _text. */
static void test_image_link_base(void) {
  static struct engine e;
  unsigned long v = 1, p = 1;
  enum kasld_confidence vc = CONF_PARSED, pc = CONF_PARSED;

  /* No evidence. Only a constant answers, and a value this build assumes is
   * never one. */
  engine_init(&e);
  int hv = kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, 0, &v, &vc);
  int hp = kasld_image_link_base(&e.ev, Q_PHYS_IMAGE_BASE, 0, &p, &pc);
#if defined(__s390x__)
  TH_CHECK(hv && v == 0x100000ul && vc == CONF_PARSED);
  TH_CHECK(hp && p == 0x100000ul && pc == CONF_PARSED);
#elif defined(__loongarch__)
  TH_CHECK(hv && v == 0x9000000000200000ul && vc == CONF_PARSED);
  TH_CHECK(hp && p == 0x200000ul && pc == CONF_PARSED);
#elif defined(__riscv) && __riscv_xlen == 64
  TH_CHECK(hv && v == 0xffffffff80002000ul && vc == CONF_PARSED);
  TH_CHECK(!hp && p == 0 && pc == CONF_UNKNOWN);
#else
  TH_CHECK(!hv && v == 0 && vc == CONF_UNKNOWN);
  TH_CHECK(!hp && p == 0 && pc == CONF_UNKNOWN);
#endif

#if defined(__x86_64__) || defined(__i386__)
  /* Built for 32 MiB rather than the usual 16. */
  struct observation s = mk_scalar(SF_PHYSICAL_START, 0x2000000ul, CONF_PARSED);
  struct observation a =
      mk_scalar(SF_PHYS_KERNEL_ALIGN, 0x200000ul, CONF_PARSED);
  evidence_add(&e.ev, &s);
  evidence_add(&e.ev, &a);
  hv = kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, 0, &v, &vc);
  hp = kasld_image_link_base(&e.ev, Q_PHYS_IMAGE_BASE, 0, &p, &pc);
  TH_CHECK(hp && p == 0x2000000ul && pc == CONF_PARSED);
#if defined(__x86_64__)
  TH_CHECK(hv && v == 0xffffffff82000000ul && vc == CONF_PARSED);
#else
  /* PAGE_OFFSET is the target's and is not known here. */
  TH_CHECK(!hv && v == 0 && vc == CONF_UNKNOWN);
#endif
#endif

#if IMAGE_LINK_BASE == LINK_BASE_VARIES
  /* The build is stated. The physical axis follows where the direct map is the
   * same in every kernel: the mips segments, and ppc64. */
  unsigned long linked = (unsigned long)PAGE_OFFSET + 0x100000ul;
  struct observation l = mk_scalar(SF_VIRT_LINK_BASE, linked, CONF_HEURISTIC);
  evidence_add(&e.ev, &l);
  hv = kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, 0, &v, &vc);
  hp = kasld_image_link_base(&e.ev, Q_PHYS_IMAGE_BASE, 0, &p, &pc);
  TH_CHECK(hv && v == linked && vc == CONF_HEURISTIC);
#if defined(__mips__) || defined(__powerpc64__)
  TH_CHECK(hp && p == 0x100000ul && pc == CONF_HEURISTIC);
#else
  TH_CHECK(!hp && p == 0 && pc == CONF_UNKNOWN);
#endif

  /* A better source outranks one read before it, and one as good that says the
   * same changes nothing. One as good that differs leaves no answer, and nor
   * does the lesser source speak up for either. */
  struct observation b =
      mk_scalar(SF_VIRT_LINK_BASE, linked + 0x200000ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  hv = kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, 0, &v, &vc);
  TH_CHECK(hv && v == linked + 0x200000ul && vc == CONF_PARSED);
  evidence_add(&e.ev, &b);
  hv = kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, 0, &v, &vc);
  TH_CHECK(hv && v == linked + 0x200000ul && vc == CONF_PARSED);
  b = mk_scalar(SF_VIRT_LINK_BASE, linked + 0x400000ul, CONF_PARSED);
  evidence_add(&e.ev, &b);
  hv = kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, 0, &v, &vc);
  hp = kasld_image_link_base(&e.ev, Q_PHYS_IMAGE_BASE, 0, &p, &pc);
  TH_CHECK(!hv && v == 0 && vc == CONF_UNKNOWN);
  TH_CHECK(!hp && p == 0 && pc == CONF_UNKNOWN);
#endif
}

/* arm64 links the image where the vmalloc area starts, and the size of that
 * area says which layout the kernel has. The sizes are what booted kernels
 * print, and the link addresses are what their symbol tables state for _text.
 * Nothing here may exceed CONF_HEURISTIC: a container can state any size. */
static void test_image_link_base_from_vmalloc(void) {
#if defined(__aarch64__)
  static struct engine e;
  const long none = -1;
  static const struct {
    unsigned long kb, page;
    long text_offset;
    unsigned long base, want;
  } cases[] = {
      /* The newest layout, at 48 bits and at 52 on hardware that has them. */
      {135288315904ul, 4096, -1, 0xffffa25a03400000ul, 0xffff800080000000ul},
      {70863806464ul, 4096, -1, 0xffffa25a03400000ul, 0xffff800080000000ul},
      /* A 128 MiB module window below the area, at 48 bits and at 39. */
      {133143592960ul, 4096, -1, 0xffffa25a03400000ul, 0xffff800008000000ul},
      {259653632ul, 4096, -1, 0xffffffd003400000ul, 0xffffffc008000000ul},
      /* Before the halves of the address space changed places, the image was
       * linked TEXT_OFFSET above the start. The header outranks the default. */
      {135290290112ul, 4096, -1, 0xffff2ab608c80000ul, 0xffff000008080000ul},
      {135290290112ul, 4096, 0, 0xffff2ab608c80000ul, 0xffff000008000000ul},
      {135290290112ul, 4096, 0x5000, 0xffff2ab608c80000ul,
       0xffff000008005000ul},
      /* The same size again just after they did. The base says which half, and
       * in the upper one kernels were built both with the offset and without,
       * so it has to be stated. */
      {133009506240ul, 65536, -1, 0xffff2ab608c80000ul, 0xffff000010080000ul},
      {133009506240ul, 65536, -1, 0xffffa25a03400000ul, 0},
      {133009506240ul, 65536, 0, 0xffffa25a03400000ul, 0xffff800010000000ul},
      {133009506240ul, 65536, 0x80000, 0xffffa25a03480000ul,
       0xffff800010080000ul},
      /* Two layouts that agree on the size and both hold the base. */
      {33128384ul, 16384, -1, 0xfffffff08e88f000ul, 0},
      /* No base, a base in no layout's area, one below the link address, and a
       * size nothing modelled has. */
      {135288315904ul, 4096, -1, 0, 0},
      {135288315904ul, 4096, -1, 0xffff2ab608c80000ul, 0},
      {135290290112ul, 4096, 0x80000, 0xffff000008040000ul, 0},
      {135288315905ul, 4096, -1, 0xffffa25a03400000ul, 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    unsigned long v = 1, p = 1;
    enum kasld_confidence vc = CONF_PARSED, pc = CONF_PARSED;
    engine_init(&e);
    struct observation s =
        mk_scalar(SF_VMALLOC_TOTAL, cases[i].kb * 1024ul, CONF_PARSED);
    struct observation g = mk_scalar(SF_PAGE_SIZE, cases[i].page, CONF_PARSED);
    evidence_add(&e.ev, &s);
    evidence_add(&e.ev, &g);
    if (cases[i].text_offset != none) {
      struct observation o = mk_scalar(
          SF_TEXT_OFFSET, (unsigned long)cases[i].text_offset, CONF_PARSED);
      evidence_add(&e.ev, &o);
    }
    int hv =
        kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE, cases[i].base, &v, &vc);
    TH_CHECK(hv == (cases[i].want != 0) && v == cases[i].want);
    TH_CHECK(vc == (hv ? CONF_HEURISTIC : CONF_UNKNOWN));
    /* Nothing defines a physical link address. */
    TH_CHECK(!kasld_image_link_base(&e.ev, Q_PHYS_IMAGE_BASE, 0x40200000ul, &p,
                                    &pc));
    TH_CHECK(p == 0 && pc == CONF_UNKNOWN);
  }

  /* No better known than the weaker of the size and the stated offset. */
  for (int weak = 0; weak < 2; weak++) {
    unsigned long v = 0;
    enum kasld_confidence vc = CONF_PARSED;
    engine_init(&e);
    struct observation s = mk_scalar(SF_VMALLOC_TOTAL, 135288315904ul * 1024ul,
                                     weak ? CONF_PARSED : CONF_BRUTE);
    struct observation o =
        mk_scalar(SF_TEXT_OFFSET, 0, weak ? CONF_BRUTE : CONF_PARSED);
    evidence_add(&e.ev, &s);
    evidence_add(&e.ev, &o);
    TH_CHECK(kasld_image_link_base(&e.ev, Q_VIRT_IMAGE_BASE,
                                   0xffffa25a03400000ul, &v, &vc));
    TH_CHECK(vc == CONF_BRUTE);
  }
#endif
  TH_CHECK(1);
}

/* virt_kaslr_disabled_pin: SF_VIRT_KASLR_DISABLED + the arch's compile-time
 * default text base pins Q_VIRT_IMAGE_BASE on arches where
 * KASLR_DISABLED_PINS_VIRT_TEXT==1 (x86_64, loongarch64, ppc64); inert
 * elsewhere (arm64/riscv64/s390 own their layout-dependent no-KASLR base in a
 * bespoke rule). The window-containment check guards against a computed default
 * outside the honest top. */

static void test_virt_kaslr_disabled_pin(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long def = arch_default_text_base();

  struct observation sig = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  evidence_add(&e.ev, &sig);

  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin};
  engine_run(&e, rules, 1);

#if defined(__powerpc64__)
  /* The kernel moves itself to the start of RAM unless a loader tells it to
   * stay, so that is the likely base and no more than that. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == 0xc000000000000000ul);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == 0xc000000000000000ul);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
  engine_run(&e, rules, 1);
#endif
#if KASLR_DISABLED_PINS_VIRT_TEXT
  /* Pinned to the per-arch default if it lies in the honest window. */
  if (def >= top.lo && def <= top.hi) {
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == def);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == def);
    /* No parsed CONFIG_PHYSICAL_START here, so the pinned value is the assumed
     * standard-config default — a guess, emitted at CONF_HEURISTIC (likely
     * window only), so it never excludes a non-default build's true base from
     * the guaranteed window. */
    int found = 0;
    for (int i = 0; i < e.n_constraints; i++) {
      const struct constraint *c = &e.constraints[i];
      if (c->q == Q_VIRT_IMAGE_BASE && c->op == C_EQUALS && c->value == def) {
        found = 1;
        TH_CHECK(c->conf == CONF_HEURISTIC);
      }
    }
    TH_CHECK(found);
  } else {
    /* Window-containment backstop: a default we cannot place leaves the
     * window intact rather than pinning to a wrong value. */
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
  }
#else
  (void)def;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
           top.lo); /* inert on relocating arches */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
#endif
}

/* A kernel can have KASLR off and still not be at its default:
 * kexec_file_load() puts one wherever it finds room. The RANDOMIZATION_FAILED
 * fact of an axis says so, and stops the pin of that axis only. */
static void test_kaslr_disabled_pin_yields_to_a_chosen_address(void) {
  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin,
                           rule_phys_kaslr_disabled_pin};
  const struct {
    enum kasld_scalar_fact fact;
    enum kasld_quantity stopped, kept;
    int kept_pins;
  } axes[] = {
      {SF_VIRT_KASLR_RANDOMIZATION_FAILED, Q_VIRT_IMAGE_BASE, Q_PHYS_IMAGE_BASE,
       KASLR_DISABLED_PINS_PHYS},
      {SF_PHYS_KASLR_RANDOMIZATION_FAILED, Q_PHYS_IMAGE_BASE, Q_VIRT_IMAGE_BASE,
       KASLR_DISABLED_PINS_VIRT_TEXT},
  };

  for (size_t i = 0; i < sizeof(axes) / sizeof(axes[0]); i++) {
    static struct engine e;
    int stopped = 0, kept = 0;
    engine_init(&e);
    struct observation f[] = {mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED),
                              mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED),
                              mk_scalar(axes[i].fact, 1, CONF_PARSED)};
    for (size_t k = 0; k < sizeof(f) / sizeof(f[0]); k++)
      evidence_add(&e.ev, &f[k]);
    engine_run(&e, rules, 2);
    for (int k = 0; k < e.n_constraints; k++) {
      if (e.constraints[k].op != C_EQUALS)
        continue;
      stopped += e.constraints[k].q == axes[i].stopped;
      kept += e.constraints[k].q == axes[i].kept;
    }
    TH_CHECK(stopped == 0);
    TH_CHECK(kept == axes[i].kept_pins);
  }
}

/* With a parsed CONFIG_PHYSICAL_START AND CONFIG_PHYSICAL_ALIGN the no-KASLR
 * base is a FACT (VIRT_TEXT_PLAUSIBLE_MIN + ALIGN(ps, align)), so the pin uses
 * the LEARNED value at CONF_INFERRED (guaranteed window) — correct for a
 * NON-default build, where the assumed default would exclude the truth. Here ps
 * is already align-aligned, so the aligned base equals the raw sum. */
static void test_virt_kaslr_disabled_pin_learned(void) {
#if KASLR_DISABLED_PINS_VIRT_TEXT
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long ps = 0x400000ul;    /* 4 MiB: below the 16 MiB default */
  unsigned long align = 0x200000ul; /* 2 MiB — ps is a multiple */
  unsigned long learned_base = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + ps +
                               (unsigned long)IMAGE_BASE_OFFSET;
  if (learned_base < top.lo || learned_base > top.hi)
    return; /* arch window doesn't admit it; skip */
  struct observation sig = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation psf = mk_scalar(SF_PHYSICAL_START, ps, CONF_PARSED);
  struct observation alf = mk_scalar(SF_PHYS_KERNEL_ALIGN, align, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &psf);
  evidence_add(&e.ev, &alf);
  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  int found = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_VIRT_IMAGE_BASE && c->op == C_EQUALS) {
      found = 1;
      TH_CHECK(c->value ==
               learned_base); /* the LEARNED base, not the default */
      TH_CHECK(c->conf == CONF_INFERRED); /* a read fact -> guaranteed window */
    }
  }
  TH_CHECK(found);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == learned_base);
#else
  (void)0;
#endif
}

/* Regression (soundness): CONFIG_PHYSICAL_START need not be a multiple of
 * CONFIG_PHYSICAL_ALIGN — the kernel loads at LOAD_PHYSICAL_ADDR =
 * ALIGN(CONFIG_PHYSICAL_START, CONFIG_PHYSICAL_ALIGN), rounding UP. The exact
 * pin must use the ALIGNED value; pinning the raw value would sit BELOW the
 * true base and collapse the guaranteed window to a point that excludes it. */
static void test_virt_kaslr_disabled_pin_learned_unaligned(void) {
#if KASLR_DISABLED_PINS_VIRT_TEXT
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long align = 0x200000ul;   /* 2 MiB */
  unsigned long ps = 0x500000ul;      /* 5 MiB: NOT aligned */
  unsigned long aligned = 0x600000ul; /* ALIGN(5M,2M) = 6 MiB */
  unsigned long exact = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + aligned +
                        (unsigned long)IMAGE_BASE_OFFSET; /* the true base */
  unsigned long raw = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + ps +
                      (unsigned long)IMAGE_BASE_OFFSET; /* the buggy value */
  if (exact < top.lo || exact > top.hi)
    return; /* arch window doesn't admit it; skip */
  struct observation sig = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation psf = mk_scalar(SF_PHYSICAL_START, ps, CONF_PARSED);
  struct observation alf = mk_scalar(SF_PHYS_KERNEL_ALIGN, align, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &psf);
  evidence_add(&e.ev, &alf);
  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  int found = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_VIRT_IMAGE_BASE && c->op == C_EQUALS) {
      found = 1;
      TH_CHECK(c->value == exact); /* ALIGNED base (LOAD_PHYSICAL_ADDR) */
      TH_CHECK(c->value != raw);   /* NOT the raw un-aligned value */
      TH_CHECK(c->conf == CONF_INFERRED);
    }
  }
  TH_CHECK(found);
#else
  (void)0;
#endif
}

/* Without a parsed CONFIG_PHYSICAL_ALIGN the aligned base is unknown (the raw
 * value may round up), so the learned path emits NO exact guaranteed pin — only
 * the assumed default at CONF_HEURISTIC. The raw value still floors the window
 * via physical_start_lower_bound (tested separately). */
static void test_virt_kaslr_disabled_pin_learned_align_absent(void) {
#if KASLR_DISABLED_PINS_VIRT_TEXT
  struct engine e;
  engine_init(&e);
  unsigned long ps = 0x400000ul;
  unsigned long learned = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + ps +
                          (unsigned long)IMAGE_BASE_OFFSET;
  struct observation sig = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation psf = mk_scalar(SF_PHYSICAL_START, ps, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &psf); /* deliberately NO SF_PHYS_KERNEL_ALIGN */
  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_VIRT_IMAGE_BASE && c->op == C_EQUALS)
      /* No exact learned pin in the guaranteed window. */
      TH_CHECK(!(c->value == learned && (int)c->conf >= (int)CONF_INFERRED));
  }
#else
  (void)0;
#endif
}

/* No signal -> no pin (the rule is off-detection-gated, not always-fire).
 * A VIRT KERNEL_TEXT observation at the default address alone does not
 * satisfy the rule — only SF_VIRT_KASLR_DISABLED does. Regression guard
 * for the "scalar fact is the virt KASLR-off signal" contract. */
static void test_virt_kaslr_disabled_pin_no_signal_no_pin(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long def = top.lo;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, def,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
}

/* directmap_kaslr_disabled_pin: KASAN (or nokaslr) leaves page_offset / vmalloc
 * / vmemmap at their compile-time L4/L5 defaults; the level comes from
 * SF_VIRT_ADDR_BITS. x86_64 only. */

static void test_directmap_kaslr_disabled_pin(void) {
#if defined(__x86_64__)
  const rule_fn rules[] = {rule_directmap_kaslr_disabled_pin};
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);

  /* KASAN + 4-level (VA 48): all three bases pinned to the L4 defaults. */
  /* static: struct engine is ~1.3 MiB; five on the stack would overflow it.
   * engine_init() resets each before use. */
  static struct engine e;
  engine_init(&e);
  struct observation k = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  struct observation vb = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
  evidence_add(&e.ev, &k);
  evidence_add(&e.ev, &vb);
  engine_run(&e, rules, 1);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L4 &&
           po_hi(&e.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L4);
  TH_CHECK(e.est[Q_VMALLOC_BASE].lo == VMALLOC_BASE_L4 &&
           e.est[Q_VMALLOC_BASE].hi == VMALLOC_BASE_L4);
  TH_CHECK(e.est[Q_VMEMMAP_BASE].lo == VMEMMAP_BASE_L4 &&
           e.est[Q_VMEMMAP_BASE].hi == VMEMMAP_BASE_L4);

  /* The same 4-level case resolved at the SOUND FLOOR is a span, not a point.
   * The direct map has been based at two addresses across the kernels this
   * models — the current one and, before the PTI LDT remap took its own PGD
   * slot, one entry lower — and the disable signal does not say which. The
   * guaranteed answer therefore covers both; naming the current one exactly is
   * left to the likely window asserted above, where the heuristic pin lands. */
  static struct engine ef;
  engine_init(&ef);
  struct observation kf = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  struct observation vbf = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
  evidence_add(&ef.ev, &kf);
  evidence_add(&ef.ev, &vbf);
  engine_run_full_floored(&ef, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&ef.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_MIN_L4);
  TH_CHECK(po_hi(&ef.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L4);
  /* The span is what keeps a pre-remap kernel's true base inside it. */
  TH_CHECK(PAGE_OFFSET_BASE_MIN_L4 < PAGE_OFFSET_BASE_L4);
  /* vmalloc and vmemmap never moved, so they stay pinned even at the floor. */
  TH_CHECK(ef.est[Q_VMALLOC_BASE].lo == VMALLOC_BASE_L4 &&
           ef.est[Q_VMALLOC_BASE].hi == VMALLOC_BASE_L4);

  /* nokaslr + 5-level (VA 57): page_offset pinned to the L5 default. */
  static struct engine e2;
  engine_init(&e2);
  struct observation d = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation vb2 = mk_scalar(SF_VIRT_ADDR_BITS, 57, CONF_PARSED);
  evidence_add(&e2.ev, &d);
  evidence_add(&e2.ev, &vb2);
  engine_run(&e2, rules, 1);
  TH_CHECK(po_lo(&e2.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5 &&
           po_hi(&e2.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5);

  /* A clear KASLR flag alone + 5-level: the kernel left these bases where they
   * were linked, whether or not the image moved. */
  static struct engine eflag;
  engine_init(&eflag);
  struct observation fc = mk_scalar(SF_KASLR_FLAG_CLEAR, 1, CONF_PARSED);
  evidence_add(&eflag.ev, &fc);
  evidence_add(&eflag.ev, &vb2);
  engine_run(&eflag, rules, 1);
  TH_CHECK(po_lo(&eflag.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5 &&
           po_hi(&eflag.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5);
  TH_CHECK(eflag.est[Q_VMALLOC_BASE].lo == VMALLOC_BASE_L5 &&
           eflag.est[Q_VMALLOC_BASE].hi == VMALLOC_BASE_L5);

  /* Negative: VA width but no disable signal — no pin. */
  static struct engine e3;
  engine_init(&e3);
  struct observation vb3 = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
  evidence_add(&e3.ev, &vb3);
  engine_run(&e3, rules, 1);
  TH_CHECK(po_lo(&e3.est[Q_PAGE_OFFSET]) == po_lo(&top) &&
           po_hi(&e3.est[Q_PAGE_OFFSET]) == po_hi(&top));

  /* Negative: disable signal but no VA width — no pin (can't pick L4/L5). */
  static struct engine e4;
  engine_init(&e4);
  struct observation k4 = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  evidence_add(&e4.ev, &k4);
  engine_run(&e4, rules, 1);
  TH_CHECK(po_lo(&e4.est[Q_PAGE_OFFSET]) == po_lo(&top) &&
           po_hi(&e4.est[Q_PAGE_OFFSET]) == po_hi(&top));

  /* Fallback path: NO SF_VIRT_ADDR_BITS, but a directmap leak below the L4 VAS
   * floor resolves Q_VA_BITS=57 via la57_from_directmap; the pin then takes the
   * level from the estimate and still fires (here -> the L5 default). */
  static struct engine e5;
  engine_init(&e5);
  struct observation k5 = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  evidence_add(&e5.ev, &k5);
  struct observation dm =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, 0xff20000000000000ul,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e5.ev, &dm);
  const rule_fn rules_la57[] = {rule_x86_64_la57_from_directmap,
                                rule_directmap_kaslr_disabled_pin};
  engine_run(&e5, rules_la57, 2);
  TH_CHECK(po_lo(&e5.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5 &&
           po_hi(&e5.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5);

  /* Two sources state the same width, the more trusted first, as
   * order_scalar_facts() leaves them: the pins carry its confidence and id. */
  static struct engine e6;
  engine_init(&e6);
  struct observation k6 = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  struct observation cpu6 = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
  struct observation probe6 = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_INFERRED);
  evidence_add(&e6.ev, &k6);
  uint32_t cpu_id = evidence_add(&e6.ev, &cpu6);
  evidence_add(&e6.ev, &probe6);
  struct constraint pins[8];
  int n_pins = rule_directmap_kaslr_disabled_pin(&e6.ev, e6.est, pins, 8);
  int n_exact = 0;
  for (int i = 0; i < n_pins; i++) {
    TH_CHECK(pins[i].derived_from[1] == cpu_id);
    if (pins[i].q == Q_VMALLOC_BASE || pins[i].q == Q_VMEMMAP_BASE) {
      TH_CHECK(pins[i].op == C_EQUALS && pins[i].conf == CONF_PARSED);
      n_exact++;
    }
  }
  TH_CHECK(n_exact == 2);

  /* Two that differ: the more trusted one decides the level, and decides it
   * for Q_VA_BITS as well, so the bases and the width describe one kernel. */
  static struct engine e7;
  engine_init(&e7);
  struct observation k7 = mk_scalar(SF_KASAN_ENABLED, 1, CONF_PARSED);
  struct observation hi7 = mk_scalar(SF_VIRT_ADDR_BITS, 57, CONF_PARSED);
  struct observation lo7 = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_INFERRED);
  evidence_add(&e7.ev, &k7);
  evidence_add(&e7.ev, &hi7);
  evidence_add(&e7.ev, &lo7);
  const rule_fn rules_width[] = {rule_va_bits_from_scalar,
                                 rule_directmap_kaslr_disabled_pin};
  engine_run(&e7, rules_width, 2);
  unsigned long width = 0;
  TH_CHECK(estimate_finset_value(&quantities[Q_VA_BITS], &e7.est[Q_VA_BITS],
                                 &width) &&
           width == 57);
  TH_CHECK(po_lo(&e7.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5 &&
           po_hi(&e7.est[Q_PAGE_OFFSET]) == PAGE_OFFSET_BASE_L5);
  TH_CHECK(e7.est[Q_VMEMMAP_BASE].lo == VMEMMAP_BASE_L5 &&
           e7.est[Q_VMEMMAP_BASE].hi == VMEMMAP_BASE_L5);
#endif
}

/* SF_PHYS_KASLR_DISABLED pins Q_PHYS_IMAGE_BASE on arches whose compile-time
 * physical default is the address to expect under nokaslr
 * (KASLR_DISABLED_PINS_PHYS=1). Per-quantity window-containment applies
 * independently. */
static void test_phys_kaslr_disabled_pin(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);

  struct observation sig = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  evidence_add(&e.ev, &sig);

  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin};
  engine_run(&e, rules, 1);

#if KASLR_DISABLED_PINS_PHYS
  unsigned long def = arch_default_phys_text_base();
  if (def != 0 && def >= top_p.lo && def <= top_p.hi) {
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == def);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == def);
    /* No parsed CONFIG_PHYSICAL_START → assumed standard-config default, a
     * guess, emitted at CONF_HEURISTIC (likely window only) so a non-default
     * build's true base is not excluded from the guaranteed window. */
    int found = 0;
    for (int i = 0; i < e.n_constraints; i++) {
      const struct constraint *c = &e.constraints[i];
      if (c->q == Q_PHYS_IMAGE_BASE && c->op == C_EQUALS && c->value == def) {
        found = 1;
        TH_CHECK(c->conf == CONF_HEURISTIC);
      }
    }
    TH_CHECK(found);
  } else {
    /* Window-containment: a default outside the window leaves it intact. */
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == top_p.lo);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top_p.hi);
  }
#else
  /* Inert on arches where phys placement is bootloader/platform-determined
   * (arm64 memstart_addr, riscv64 DRAM_BASE, s390 __kaslr_offset_phys).
   * Even though SF_PHYS_KASLR_DISABLED is true, the rule refuses to pin
   * because arch_default_phys_text_base() doesn't model truth there. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == top_p.lo);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top_p.hi);
#endif
}

/* Regression (soundness): the phys base of a kernel that cannot be relocated is
 * LOAD_PHYSICAL_ADDR = ALIGN(CONFIG_PHYSICAL_START, CONFIG_PHYSICAL_ALIGN). An
 * un-aligned CONFIG_PHYSICAL_START must pin the ALIGNED value, not the raw one,
 * or the guaranteed window collapses below the true phys base. */
static void test_phys_kaslr_disabled_pin_learned_unaligned(void) {
#if KASLR_DISABLED_PINS_PHYS
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);
  unsigned long align = 0x200000ul;   /* 2 MiB */
  unsigned long ps = 0x500000ul;      /* 5 MiB: NOT aligned */
  unsigned long aligned = 0x600000ul; /* ALIGN(5M,2M) = LOAD_PHYSICAL_ADDR */
  if (aligned < top_p.lo || aligned > top_p.hi)
    return; /* window doesn't admit it; skip */
  struct observation sig = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation psf = mk_scalar(SF_PHYSICAL_START, ps, CONF_PARSED);
  struct observation alf = mk_scalar(SF_PHYS_KERNEL_ALIGN, align, CONF_PARSED);
  struct observation fixed =
      mk_scalar(SF_KERNEL_NONRELOCATABLE, 1, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &psf);
  evidence_add(&e.ev, &alf);
  evidence_add(&e.ev, &fixed);
  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  int found = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_PHYS_IMAGE_BASE && c->op == C_EQUALS) {
      found = 1;
      TH_CHECK(c->value == aligned); /* LOAD_PHYSICAL_ADDR, not raw ps */
      TH_CHECK(c->value != ps);
      TH_CHECK(c->conf == CONF_INFERRED);
      /* The signal, both constants, and what licenses the confidence. */
      TH_CHECK(c->lineage_count == 4);
    }
  }
  TH_CHECK(found);
#else
  (void)0;
#endif
}

/* With KASLR off, UEFI firmware and the x86 EFI stub put a relocatable kernel
 * wherever there is room, so no address is expected of it. One that cannot be
 * relocated still moves itself to LOAD_PHYSICAL_ADDR, and the loongarch64 stub
 * asks for the link address. */
static void test_phys_kaslr_disabled_pin_efi_boot(void) {
#if KASLR_DISABLED_PINS_PHYS
  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin};
  static struct engine e;
  for (int efi = 0; efi < 2; efi++)
    for (int fixed = 0; fixed < 2; fixed++)
      for (int known = 0; known < 2; known++) {
        engine_init(&e);
        struct observation o[] = {
            mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED),
            mk_scalar(SF_EFI_PRESENT, (unsigned long)efi, CONF_PARSED),
            mk_scalar(SF_KERNEL_NONRELOCATABLE, (unsigned long)fixed,
                      CONF_PARSED),
            mk_scalar(SF_PHYSICAL_START, 0x1000000ul, CONF_PARSED),
            mk_scalar(SF_PHYS_KERNEL_ALIGN, 0x200000ul, CONF_PARSED)};
        for (int i = 0; i < (known ? 5 : 3); i++)
          evidence_add(&e.ev, &o[i]);
        engine_run(&e, rules, 1);
#if defined(__x86_64__) || defined(__amd64__)
        TH_CHECK(e.n_constraints == (efi && !fixed ? 0 : 1));
#else
        TH_CHECK(e.n_constraints == 1);
#endif
      }
#endif
}

/* The same constants without SF_KERNEL_NONRELOCATABLE. With KASLR off a
 * relocatable kernel runs from the address its boot loader chose, so
 * LOAD_PHYSICAL_ADDR is where to expect it and not where it has to be. The pin
 * shapes the likely window alone, and a kernel that kexec put higher up stays
 * inside the guaranteed one. */
static void test_phys_kaslr_disabled_pin_relocatable_is_a_guess(void) {
#if KASLR_DISABLED_PINS_PHYS
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);
  unsigned long align = 0x200000ul;
  unsigned long ps = 0x1000000ul;
  unsigned long elsewhere = 0x40000000ul; /* 1 GiB: a loader's own choice */
  if (ps < top_p.lo || elsewhere > top_p.hi)
    return; /* window doesn't admit both; skip */
  struct observation sig = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation psf = mk_scalar(SF_PHYSICAL_START, ps, CONF_PARSED);
  struct observation alf = mk_scalar(SF_PHYS_KERNEL_ALIGN, align, CONF_PARSED);
  /* Not an EFI boot, so the floor is a guaranteed one. */
  struct observation efi = mk_scalar(SF_EFI_PRESENT, 0, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &psf);
  evidence_add(&e.ev, &alf);
  evidence_add(&e.ev, &efi);
  const rule_fn rules[] = {rule_physical_start_lower_bound,
                           rule_phys_kaslr_disabled_pin};
  engine_run(&e, rules, 2);
  int found = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_PHYS_IMAGE_BASE && c->op == C_EQUALS) {
      found = 1;
      TH_CHECK(c->value == ps);
      TH_CHECK(c->conf == CONF_HEURISTIC);
    }
  }
  TH_CHECK(found);
  /* Every window that reads the likely tier is a single address ... */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ps);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ps);
  /* ... and the guaranteed one keeps the floor and nothing else. */
  struct resolve_result sound;
  estimate_resolve(Q_PHYS_IMAGE_BASE, CONF_INFERRED, e.constraints,
                   e.n_constraints, &sound);
#if defined(__x86_64__)
  TH_CHECK(sound.est.lo == ps);
#else
  TH_CHECK(sound.est.lo <= ps); /* no rule states a floor here */
#endif
  TH_CHECK(sound.est.hi >= elsewhere);
#endif
}

/* The learned pin on a non-relocatable kernel, with the setup header reported
 * as synthesized. No decompressor ran on such a boot, and it is the
 * decompressor that moves the image to LOAD_PHYSICAL_ADDR, so the value is a
 * best guess rather than an entailment. The pin is kept -- it is still the
 * right guess -- but drops below the sound floor to CONF_HEURISTIC, which is
 * what keeps the GUARANTEED physical window at its honest top while the likely
 * one stays precise. */
static void test_phys_kaslr_disabled_pin_synthesized_header_is_a_guess(void) {
#if KASLR_DISABLED_PINS_PHYS
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);
  unsigned long align = 0x200000ul;
  unsigned long ps = 0x500000ul;
  unsigned long aligned = 0x600000ul;
  if (aligned < top_p.lo || aligned > top_p.hi)
    return;
  struct observation sig = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation psf = mk_scalar(SF_PHYSICAL_START, ps, CONF_PARSED);
  struct observation alf = mk_scalar(SF_PHYS_KERNEL_ALIGN, align, CONF_PARSED);
  struct observation syn =
      mk_scalar(SF_BOOT_HEADER_SYNTHESIZED, 1, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &psf);
  evidence_add(&e.ev, &alf);
  evidence_add(&e.ev, &syn);
  struct observation fixed =
      mk_scalar(SF_KERNEL_NONRELOCATABLE, 1, CONF_PARSED);
  evidence_add(&e.ev, &fixed);
  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  int found = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_PHYS_IMAGE_BASE && c->op == C_EQUALS) {
      found = 1;
      TH_CHECK(c->value == aligned);       /* the guess is unchanged ... */
      TH_CHECK(c->conf == CONF_HEURISTIC); /* ... its standing is not */
    }
  }
  TH_CHECK(found);
#else
  (void)0;
#endif
}

/* The signal alone, with no learned constants, is already a guess at the
 * compile-time default, so a synthesized header cannot lower it further. The
 * pin stays exactly where the un-gated case leaves it. */
static void
test_phys_kaslr_disabled_pin_synthesized_header_floor_is_stable(void) {
#if KASLR_DISABLED_PINS_PHYS
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);
  unsigned long def = arch_default_phys_text_base();
  if (def == 0 || def < top_p.lo || def > top_p.hi)
    return;
  struct observation sig = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation syn =
      mk_scalar(SF_BOOT_HEADER_SYNTHESIZED, 1, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  evidence_add(&e.ev, &syn);
  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin};
  engine_run(&e, rules, 1);
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_PHYS_IMAGE_BASE && c->op == C_EQUALS && c->value == def)
      TH_CHECK(c->conf == CONF_HEURISTIC);
  }
#else
  (void)0;
#endif
}

/* A real phys-text leak (parsed) outranks the disabled pin (the assumed
 * default, now emitted at CONF_INFERRED) by confidence, so the engine resolves
 * Q_PHYS_IMAGE_BASE to the leak — deterministically, regardless of capture
 * order. The disabled signal is captured FIRST so that, were the pin still at
 * the signal's parsed confidence, its C_EQUALS would win the resulting tie by
 * order and this would resolve to `def` — i.e. this guards the confidence cap.
 */
static void test_phys_kaslr_disabled_pin_defers_to_real_leak(void) {
#if KASLR_DISABLED_PINS_PHYS
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);
  unsigned long def = arch_default_phys_text_base();
  unsigned long real = def + 0x200000ul; /* one slot above the default */
  if (def == 0 || real > top_p.hi || real < top_p.lo)
    return; /* arch geometry doesn't support the synthesis cleanly */

  struct observation sig = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  struct observation leak = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, real,
                                   LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &leak);

  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin,
                           rule_text_pin_from_observation};
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == real); /* leak wins over the pin */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == real);
#endif
}

/* On arches where KASLR_DISABLED_PINS_PHYS=0 (arm64, riscv64, s390), the
 * phys pin rule is inert even when SF_PHYS_KASLR_DISABLED fires — phys
 * placement isn't predictable from compile-time data there. The virt
 * pin (a separate rule, separate fact) runs independently. */
static void test_phys_kaslr_disabled_pin_inert_on_decoupled(void) {
#if KASLR_DISABLED_PINS_VIRT_TEXT && !KASLR_DISABLED_PINS_PHYS
  struct engine e;
  engine_init(&e);
  struct estimate top_p;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top_p);

  /* Emit BOTH facts (matches every current emitter) and run only the phys
   * rule to isolate its behavior. */
  struct observation sigv = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  struct observation sigp = mk_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  evidence_add(&e.ev, &sigv);
  evidence_add(&e.ev, &sigp);

  const rule_fn rules[] = {rule_phys_kaslr_disabled_pin};
  engine_run(&e, rules, 1);

  /* Phys left wide — KASLR_DISABLED_PINS_PHYS=0 short-circuits the rule. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == top_p.lo);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top_p.hi);
#endif
}

/* --- Leak-derived phys rules (decoupled). Active on the x86_64 host; these
 * are dormant on the offline corpus (no leaks) and need live-host validation.
 */

/* Emit a PHYS address observation with an explicit [lo,hi] extent. */
static void add_phys_extent(struct engine *e, enum kasld_region region,
                            unsigned long lo, unsigned long hi) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_ADDRESS;
  o.type = KASLD_TYPE_PHYS;
  o.region = region;
  o.lo = lo;
  o.hi = hi;
  o.set_mask = LO_SET | HI_SET;
  o.pos = POS_BASE;
  o.conf = CONF_PARSED;
  evidence_add(&e->ev, &o);
}

static void test_mmio_floor_phys_ceiling(void) {
  struct engine e;
  engine_init(&e);
  /* The rule now emits at CONF_HEURISTIC (likely window only — the ceiling is
   * unsound under a partial DRAM map); engine_run() applies constraints to the
   * likely estimate, so the ceiling still narrows e.est here.
   * Anchor to PHYS_OFFSET (DRAM base) so the addresses are real physical RAM
   * on every arch (0 on x86_64, 2 GiB on riscv64) and the derived ceiling
   * lands inside the phys KASLR window rather than below it. */
  unsigned long P = (unsigned long)PHYS_OFFSET;
  add_phys_extent(&e, REGION_RAM, P + 0x40000000ul,
                  P + 0x7ffffffful); /* DRAM */
  add_phys_extent(&e, REGION_PCI_MMIO, P + 0x90000000ul,
                  P + 0x9fffffff); /* MMIO above */
  const rule_fn rules[] = {rule_mmio_floor_phys_ceiling};
  engine_run(&e, rules, 1);
#if !TEXT_TRACKS_DIRECTMAP
  /* The image has to fit below the MMIO window, so the ceiling sits an image
   * beneath it; with no size staged that is the conservative floor. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
           P + 0x90000000ul - KASLD_MIN_IMAGE_SIZE);
#else
  (void)e;
#endif
}

/* An MMIO window with DRAM above it lies in a hole, not past the end of DRAM,
 * and bounds nothing: whether the DRAM above is known from an extent's far edge
 * or from an address inside it. */
static void test_mmio_floor_below_dram(void) {
  struct engine e;
  unsigned long P = (unsigned long)PHYS_OFFSET;
  const rule_fn rules[] = {rule_mmio_floor_phys_ceiling};

  for (int sampled = 0; sampled <= 1; sampled++) {
    engine_init(&e);
    const unsigned long before = e.est[Q_PHYS_IMAGE_BASE].hi;
    add_phys_extent(&e, REGION_RAM, P + 0x1000000ul,
                    P + (sampled ? 0x2000000ul : 0x50000000ul));
    add_phys_extent(&e, REGION_PCI_MMIO, P + 0x30000000ul, P + 0x30fffffful);
    if (sampled) {
      struct observation o =
          mk_obs(KASLD_TYPE_PHYS, REGION_NUMA_NODE, P + 0x50000000ul,
                 SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
      evidence_add(&e.ev, &o);
    }
    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == before);
  }
}

static void test_phys_hole_filter(void) {
  struct engine e;
  engine_init(&e);
  /* Two DRAM extents with a hole; the honest-top ceiling sits above both.
   * PHYS_OFFSET-anchored (see test_mmio_floor_phys_ceiling). */
  unsigned long P = (unsigned long)PHYS_OFFSET;
  add_phys_extent(&e, REGION_RAM, P + 0x1000000ul, P + 0x2000000ul);
  add_phys_extent(&e, REGION_RAM, P + 0x3000000ul, P + 0x4000000ul);
  const rule_fn rules[] = {rule_phys_hole_filter};
  engine_run(&e, rules, 1);
#if !TEXT_TRACKS_DIRECTMAP
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
           P + 0x4000000ul); /* highest DRAM hi */
#else
  (void)e;
#endif
}

/* Regression: interior reservation sub-regions must NOT be treated as RAM
 * coverage. On a hardened host the complete System-RAM map can be absent
 * (/proc/iomem addresses restricted) while a dmesg crashkernel/initrd line
 * still leaks a reservation extent. Those extents sit WITHIN RAM without
 * defining its boundaries, so the real RAM between/above them is not a hole —
 * the rule must stay inert rather than cap the ceiling below a true base there.
 * Pre-fix it used is_phys_dram_region (which admits reservations) and snapped
 * the ceiling to the top of the highest reservation. */
static void test_phys_hole_filter_ignores_reservations(void) {
  struct engine e;
  engine_init(&e);
  unsigned long P = (unsigned long)PHYS_OFFSET;
  unsigned long ceiling_before = e.est[Q_PHYS_IMAGE_BASE].hi;
  /* Two reservation islands with a gap; NO REGION_RAM coverage present. */
  add_phys_extent(&e, REGION_INITRD, P + 0x1000000ul, P + 0x1100000ul);
  add_phys_extent(&e, REGION_CRASHKERNEL, P + 0x3000000ul, P + 0x4000000ul);
  const rule_fn rules[] = {rule_phys_hole_filter};
  engine_run(&e, rules, 1);
#if !TEXT_TRACKS_DIRECTMAP
  /* No coverage extent → rule inert → ceiling unchanged (a true base in the
   * real RAM above the reservations stays admissible). */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ceiling_before);
#else
  (void)e;
  (void)ceiling_before;
#endif
}

static void test_kernel_image_phys_bound(void) {
  struct engine e;
  engine_init(&e);
  unsigned long w = (unsigned long)PHYS_OFFSET +
                    0x10000000ul; /* leaked phys kernel-text witness */
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, w,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_kernel_image_phys_bound};
  engine_run(&e, rules, 1);
  /* phys base ≤ witness, aligned down to the phys KASLR slot. The rule
   * emits Q_PHYS_IMAGE_BASE on every arch now (the cross-side projection
   * lives in text_base_coupling_synth on coupled arches). */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi <= w);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi >= w - (unsigned long)KASLR_PHYS_ALIGN);
}

/* kernel_image_phys_bound's high-witness path: when the highest PHYS
 * kernel-image witness sits above KASLD_MAX_IMAGE_SIZE, the rule emits
 * a LOWER bound on Q_PHYS_IMAGE_BASE = hi - MAX + 1 (independent of arch
 * coupling — relies only on the image-size cap). The spread between
 * witnesses is kept well under MAX so both bounds coexist consistently. */
static void test_kernel_image_phys_bound_lower_from_high_witness(void) {
  struct engine e;
  engine_init(&e);
  unsigned long P = (unsigned long)PHYS_OFFSET;
  /* Spread = 80 MiB, well below the 256 MiB conflict cap. lo at 200 MiB,
   * hi at 280 MiB → pmin = 280 MiB - 256 MiB + 1 byte = P + 24 MiB + 1. */
  unsigned long lo_w = P + (200ul * 1024 * 1024);
  unsigned long hi_w = P + (280ul * 1024 * 1024);
  struct observation o_lo = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, lo_w,
                                   LO_SET, POS_BASE, CONF_PARSED);
  struct observation o_hi = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_BSS, hi_w,
                                   LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o_lo);
  evidence_add(&e.ev, &o_hi);
  const rule_fn rules[] = {rule_kernel_image_phys_bound};
  engine_run(&e, rules, 1);
  unsigned long expected_pmin_raw = hi_w - (256ul * 1024 * 1024) + 1;
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo >= expected_pmin_raw);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi <= lo_w);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo <= e.est[Q_PHYS_IMAGE_BASE].hi);
}

/* Regression: the lower bound's alignment round-up must be CONF_HEURISTIC
 * (overridable), with the alignment-free raw bound at CONF_INFERRED. A base
 * that is not palign-aligned (non-KASLR / finer-granularity loader) must not be
 * excluded at inferred confidence. The old code rounded up at CONF_INFERRED. */
static void test_kernel_image_phys_bound_lower_conf(void) {
  struct engine e;
  engine_init(&e);
  unsigned long P = (unsigned long)PHYS_OFFSET;
  unsigned long lo_w = P + (200ul * 1024 * 1024);
  unsigned long hi_w =
      P + (280ul * 1024 * 1024); /* raw pmin = P + 24 MiB + 1 */
  struct observation o_lo = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, lo_w,
                                   LO_SET, POS_BASE, CONF_PARSED);
  struct observation o_hi = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_BSS, hi_w,
                                   LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o_lo);
  evidence_add(&e.ev, &o_hi);
  const rule_fn rules[] = {rule_kernel_image_phys_bound};
  engine_run(&e, rules, 1);

  unsigned long raw = hi_w - (256ul * 1024 * 1024) + 1;
  int seen_inferred_raw = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_PHYS_IMAGE_BASE || c->op != C_LOWER_BOUND)
      continue;
    /* every INFERRED lower bound must be the alignment-free raw value — never a
     * rounded-up value (which the old code emitted at INFERRED). */
    if (c->conf == CONF_INFERRED) {
      TH_CHECK(c->value == raw);
      seen_inferred_raw = 1;
    }
  }
  TH_CHECK(seen_inferred_raw);
}

/* The page size the directmap bound will convert a PFN with, and whether the
 * test must supply it as evidence.
 *
 * Where the architecture admits exactly one size the rule uses the compile-time
 * constant and no observation is needed. Where it admits several the rule
 * requires SF_PAGE_SIZE and declines without it, so the tests below add one --
 * deliberately 64 KiB rather than 4 KiB, since a target whose pages are larger
 * than this build's constant is the case the gate exists for: the expected
 * reach is then sixteen times what the old compile-time multiply produced, and
 * an assertion written against the constant would fail here rather than
 * silently agreeing. */
#ifdef pfn_to_phys
#define DPO_TEST_PAGE_SIZE ((unsigned long)PAGE_SIZE_MIN)
#define DPO_ADD_PAGE_SIZE(e) ((void)0)
#else
#define DPO_TEST_PAGE_SIZE 65536ul
#define DPO_ADD_PAGE_SIZE(e)                                                   \
  do {                                                                         \
    struct observation ps_ =                                                   \
        mk_scalar(SF_PAGE_SIZE, DPO_TEST_PAGE_SIZE, CONF_PARSED);              \
    evidence_add(&(e).ev, &ps_);                                               \
  } while (0)
#endif

/* The lower bound a direct-map leak at `vd` supports when physical memory ends
 * at `span`, or the untouched floor where it supports none. The leaked page is
 * below `span`, and the map puts its anchor at PAGE_OFFSET, so the bound is
 * vd - (span - anchor). An anchor known only at runtime is at least 0, and one
 * displaced in either direction leaves nothing to subtract. */
__attribute__((unused)) static unsigned long
dpo_expected_floor(const struct estimate *top, unsigned long vd,
                   unsigned long span) {
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_UNKNOWABLE
  (void)vd;
  (void)span;
  return po_lo(top);
#elif LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  (void)top;
  return vd - (span - (unsigned long)PHYS_OFFSET);
#else
  (void)top;
  return vd - span;
#endif
}

static void test_image_size_text_data_gap(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long text = top.lo;
  unsigned long gap = 0x800000ul; /* 8 MiB text..data */
  struct observation t = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, text,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation d = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_DATA, text + gap,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &t);
  evidence_add(&e.ev, &d);
  const rule_fn rules[] = {rule_image_size_text_data_gap};
  engine_run(&e, rules, 1);
  unsigned long expect = kasld_floor_virt_text_bound(
      (unsigned long)VIRT_TEXT_MAX_ANY_CONFIG - gap, KASLR_VIRT_ALIGN);
  if (expect < top.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == expect);
}

/* A leak and an extent for the page-size tests, which fit either word size.
 * ppc32 needs them: it admits several page sizes and several bases. */
#if __SIZEOF_LONG__ >= 8
#define DPO_SPAN_PFNS 0x340000ul
#define DPO_SPAN_LEAK 0x11000000000ul
#else
#define DPO_SPAN_PFNS 0x2000ul
#define DPO_SPAN_LEAK 0x40000000ul
#endif

/* The page size the span is computed with is the TARGET kernel's, not this
 * build's. Converting a page-frame number with a smaller size understates the
 * direct-mapped extent, which shortens `reach` and lifts the lower bound —
 * past the true base, out of the guaranteed window. That is the failure the
 * PAGE_SIZE_KNOWN_AT_BUILD gate exists to prevent, so assert it directly:
 * place the truth where a 4 KiB multiply would exclude it, and require the
 * resolved window to contain it anyway.
 *
 * On an architecture that admits several page sizes the rule takes the size
 * from SF_PAGE_SIZE; withholding it must yield no lower bound at all rather
 * than one computed from a guess. */
static void test_directmap_page_offset_span_uses_target_page_size(void) {
  if (PAGE_OFFSET_IS_FINITE)
    return; /* the bound picks among fixed values there, not an address */

  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  const unsigned long max_pfn = DPO_SPAN_PFNS; /* frames, in TARGET pages */
  const unsigned long vd = po_lo(&top) + DPO_SPAN_LEAK;
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};

  /* Truth sits below where a 4 KiB multiply would put the bound, and inside
   * the extent the real page size gives. Only correct conversion contains it.
   */
  const unsigned long truth =
      dpo_expected_floor(&top, vd, max_pfn * DPO_TEST_PAGE_SIZE) + 1;

  struct engine e;
  engine_init(&e);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &mp);
  DPO_ADD_PAGE_SIZE(e);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) <= truth);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) >= truth);

#ifndef pfn_to_phys
  /* No page size observed: the span is unknown, so no lower bound may be
   * emitted. The window keeps its honest top rather than a guessed floor. */
  struct engine e2;
  engine_init(&e2);
  struct observation o2 = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation mp2 = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e2.ev, &o2);
  evidence_add(&e2.ev, &mp2);
  engine_run_full_floored(&e2, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&e2.est[Q_PAGE_OFFSET]) == po_lo(&top));
  TH_CHECK(po_lo(&e2.est[Q_PAGE_OFFSET]) <= truth);
#endif
}

/* The span rests on three facts — the directmap witness, max_pfn, and (where
 * the architecture admits several page sizes) the observed page size. The
 * emitted bound may therefore be no stronger than the weakest of them: a page
 * size seen below the sound floor must not carry a bound into the guaranteed
 * window. Inert where the page size is an architectural constant, since then
 * there is no third fact to be weak. */
static void test_directmap_page_offset_span_conf_follows_page_size(void) {
#ifndef pfn_to_phys
  if (PAGE_OFFSET_IS_FINITE)
    return; /* the bound picks among fixed values there, not an address */
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  const unsigned long max_pfn = DPO_SPAN_PFNS;
  const unsigned long vd = po_lo(&top) + DPO_SPAN_LEAK;
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};

  struct engine e;
  engine_init(&e);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  struct observation ps =
      mk_scalar(SF_PAGE_SIZE, DPO_TEST_PAGE_SIZE, CONF_HEURISTIC);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &mp);
  evidence_add(&e.ev, &ps);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  /* Floored at CONF_INFERRED, a heuristic page size cannot contribute, so the
   * lower edge stays at the quantity's honest top. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));

  /* The same page size at CONF_PARSED does reach the guaranteed window, where
   * the anchor allows a bound at all. */
  struct engine e2;
  engine_init(&e2);
  struct observation o2 = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                 LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation mp2 = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  struct observation ps2 =
      mk_scalar(SF_PAGE_SIZE, DPO_TEST_PAGE_SIZE, CONF_PARSED);
  evidence_add(&e2.ev, &o2);
  evidence_add(&e2.ev, &mp2);
  evidence_add(&e2.ev, &ps2);
  engine_run_full_floored(&e2, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&e2.est[Q_PAGE_OFFSET]) ==
           dpo_expected_floor(&top, vd, max_pfn * DPO_TEST_PAGE_SIZE));
#endif
}

/* 64-bit-only: these model a randomized direct map with TiB-scale offsets and
 * >4 GiB of RAM — the 1 TiB leak offset and the 13 GiB span do not fit a 32-bit
 * `unsigned long`. Runs on all 64-bit arches; skipped on 32-bit (where the
 * direct-map base is fixed, not randomized). */
#if __SIZEOF_LONG__ >= 8
static void test_directmap_page_offset_bounds(void) {
  struct engine e;
  engine_init(&e);
  /* A direct-map leak that the base could plausibly sit at or below. Using an
   * admissible base keeps the resulting ceiling inside the window where the
   * architecture fixes the linear-map base — the bracket holds one value there,
   * and an upper bound below it would empty the estimate rather than narrow
   * it. */
  unsigned long vd = po_admissible(0);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};
  engine_run(&e, rules, 1);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) ==
           vd); /* virt_page_offset <= lowest directmap */
}

/* A REGION_DIRECTMAP_BAND witness bounds page_offset, but only below the sound
 * floor: the address is exact, its region rests on a window test that also
 * spans vmalloc and vmemmap, so what it implies about the linear-map base is a
 * guess. Asserted on the CONSTRAINT rather than the resolved estimate — a
 * constraint is emitted whether or not it narrows, so this does not depend on
 * whether the host arch admits more than one base. */
static void test_directmap_page_offset_band_capped(void) {
  struct engine e;
  engine_init(&e);
  unsigned long vd = po_admissible(0);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP_BAND, vd,
                                SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};
  engine_run(&e, rules, 1);

  int seen = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_PAGE_OFFSET || c->op != C_UPPER_BOUND)
      continue;
    /* CONF_PARSED went in; the band cap must bring it under the sound floor. */
    TH_CHECK(c->conf == CONF_HEURISTIC);
    seen++;
  }
  TH_CHECK(seen == 1);
}

/* A band witness LOWER than an established one must not displace it. The rule
 * bounds from the lowest witness, so merging the two classes into one minimum
 * would trade a bound the guaranteed window had earned for a capped one it
 * cannot use. One constraint per provenance. */
static void test_directmap_page_offset_band_does_not_displace(void) {
  struct engine e;
  engine_init(&e);
  unsigned long est_v = po_admissible(1);
  unsigned long band_v = po_admissible(0); /* lower than est_v */
  if (band_v >= est_v)
    return; /* arch admits a single base; nothing to order */

  struct observation oe = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, est_v,
                                 SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  struct observation ob = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP_BAND, band_v,
                                 SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &oe);
  evidence_add(&e.ev, &ob);
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};
  engine_run(&e, rules, 1);

  int at_est = 0, at_band = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_PAGE_OFFSET || c->op != C_UPPER_BOUND)
      continue;
    if (c->conf == CONF_INFERRED)
      at_est++;
    if (c->conf == CONF_HEURISTIC)
      at_band++;
  }
  TH_CHECK(at_est == 1); /* the sound bound survived the lower band witness */
  TH_CHECK(at_band == 1);
}

/* With SF_PHYS_MAX_PFN the directmap leak also yields a sound lower bound:
 * virt_page_offset >= V - (max_pfn*PAGE_SIZE - anchor). This is what
 * narrows the randomized direct-map base to ~RAM/1GiB candidates from a single
 * leak. Checked in the GUARANTEED window (floored at the sound floor) — the
 * quantity this bound belongs to; the speculative base edge lives below the
 * floor and is excluded here (see test_directmap_page_offset_base_likely_edge).
 */
static void test_directmap_page_offset_lower_bound_from_max_pfn(void) {
  /* Bounding the base from a direct-map leak only means something where the
   * base can move. On an architecture that admits exactly one, Q_PAGE_OFFSET is
   * resolved by its own honest top and no bound can narrow it further. */
  if (po_is_fixed())
    return;
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  unsigned long vd =
      po_lo(&top) + 0x11000000000ul; /* a directmap leak in-window */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  unsigned long max_pfn = 0x340000ul; /* ~13 GiB of direct-mapped RAM */
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &mp);
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};
  DPO_ADD_PAGE_SIZE(e);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  /* base <= leak, and base >= leak - directmap span where the map's anchor is
   * known from one side: no wider, no narrower. */
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == vd);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           dpo_expected_floor(&top, vd, max_pfn * DPO_TEST_PAGE_SIZE));
}

/* A POS_BASE directmap observation (prefetch_directmap's located left edge)
 * adds a speculative likely edge base - align: the LIKELY window (ungated)
 * brackets the base to one PUD slot, while the GUARANTEED window (floored)
 * keeps the full max_pfn span — the edge is capped below the sound floor, so it
 * cannot move the guaranteed bound. Models the real merged record (prefetch
 * base folded with a parsed interior sample), which presents as POS_BASE at
 * CONF_PARSED; the cap must still hold it below the floor. */
static void test_directmap_page_offset_base_likely_edge(void) {
  /* Bounding the base from a direct-map leak only means something where the
   * base can move. On an architecture that admits exactly one, Q_PAGE_OFFSET is
   * resolved by its own honest top and no bound can narrow it further. */
  if (po_is_fixed())
    return;
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  unsigned long vd =
      po_lo(&top) + 0x11000000000ul;  /* PUD-aligned base in-window */
  unsigned long max_pfn = 0x340000ul; /* ~13 GiB direct-mapped RAM */
  const unsigned long floor =
      dpo_expected_floor(&top, vd, max_pfn * DPO_TEST_PAGE_SIZE);
  const unsigned long align = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);

  /* LIKELY (ungated): the base edge narrows the lower bound to base - align
   * where the arch randomizes the direct map (align >= 2 MiB); elsewhere the
   * edge is inert and the max_pfn span stands. */
  struct engine e;
  engine_init(&e);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &mp);
  DPO_ADD_PAGE_SIZE(e);
  engine_run(&e, rules, 1);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == vd);
  if (align >= 2ul * 1024 * 1024)
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == vd - align);
  else
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == floor);

  /* GUARANTEED (floored at the sound floor): the below-floor edge is excluded,
   * so the window is the full max_pfn span regardless of arch — the edge can
   * never move it. */
  engine_init(&e);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &mp);
  DPO_ADD_PAGE_SIZE(e);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == vd);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == floor); /* unchanged by the edge */
}

/* virt_page_offset_base on x86_64 RANDOMIZE_MEMORY is PUD-aligned (1 GiB) by
 * the kernel's own KASLR placement (arch/x86/mm/kaslr.c uses round_up(...,
 * PUD_SIZE)). Bounds derived from a *non-aligned* directmap leak address
 * must therefore align DOWN on the upper edge and UP on the lower edge —
 * the unaligned raw values are provably non-bases. */
static void test_directmap_page_offset_bounds_pud_aligned(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  /* Leak deliberately NOT on a PUD boundary: po_lo(&top) + 1 TiB + 0x397b000
   * (a typical sub-PUD offset). Without the alignment fix the rule would
   * emit raw bounds with the same sub-PUD offset; with it the upper
   * aligns down to the nearest PUD and the lower aligns up. */
  const unsigned long pud = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  const unsigned long sub_pud_offset = 0x397b000ul; /* < PUD_SIZE */
  unsigned long vd = po_lo(&top) + (1ul << 40) + sub_pud_offset;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, vd,
                                LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  unsigned long max_pfn = 0x340000ul; /* ~13 GiB direct-mapped RAM */
  struct observation mp = mk_scalar(SF_PHYS_MAX_PFN, max_pfn, CONF_PARSED);
  evidence_add(&e.ev, &o);
  evidence_add(&e.ev, &mp);
  const rule_fn rules[] = {rule_directmap_page_offset_bounds};
  /* Guaranteed window: the sound aligned bounds, without the below-floor base
   * edge (which would narrow the lower edge past the max_pfn span). */
  DPO_ADD_PAGE_SIZE(e);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  /* Upper aligned DOWN: low PUD bits cleared. */
  TH_CHECK((po_hi(&e.est[Q_PAGE_OFFSET]) & (pud - 1)) == 0);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) <= vd);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) >= vd - sub_pud_offset);
  /* Lower aligned UP: low PUD bits cleared, AND no less restrictive than raw.
   */
  TH_CHECK((po_lo(&e.est[Q_PAGE_OFFSET]) & (pud - 1)) == 0);
  unsigned long reach =
      max_pfn * DPO_TEST_PAGE_SIZE - (unsigned long)PHYS_OFFSET;
  unsigned long raw_lower = vd - reach;
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) >= raw_lower);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) <= raw_lower + (pud - 1));
#else
  /* Arches without RANDOMIZE_MEMORY_ALIGN — no-op. */
#endif
}
#endif /* __SIZEOF_LONG__ >= 8 (randomized direct-map bounds) */

/* ram_map_image_conflict: a kernel-image address outside System RAM is not one.
 * Every whole map counts, whoever stated it, and each is judged by itself. On
 * the architectures whose maps can leave out the kernel nothing is dropped.
 * Addresses stay inside 32 bits so the literals fit every target width. */
static void test_ram_map_image_conflict(void) {
#if defined(__x86_64__) || defined(__i386__)
  const int rules_here = 1;
#else
  const int rules_here = 0;
#endif
  /* Which extents each of two maps has, of three lying apart. */
  static const unsigned long extent[][2] = {
      {0x01000000ul, 0x3ffffffful},
      {0x50000000ul, 0x5ffffffful},
      {0x70000000ul, 0x7ffffffful},
  };
  enum { LOW = 1, MID = 2, HIGH = 4 };
  static const struct {
    int map_a, map_b;
    unsigned long addr;
    enum kasld_region region;
    int stands;
  } cases[] = {
      {LOW | HIGH, 0, 0x01000000ul, REGION_KERNEL_TEXT, 1},  /* first byte */
      {LOW | HIGH, 0, 0x3ffffffful, REGION_KERNEL_TEXT, 1},  /* last byte */
      {LOW | HIGH, 0, 0x40000000ul, REGION_KERNEL_TEXT, 0},  /* in the gap */
      {LOW | HIGH, 0, 0x40000000ul, REGION_KERNEL_DATA, 0},  /* any part of */
      {LOW | HIGH, 0, 0x40000000ul, REGION_KERNEL_IMAGE, 0}, /* the image */
      {LOW | HIGH, 0, 0x40000000ul, REGION_RAM, 1},          /* not of it */
      {LOW | HIGH, 0, 0x90000000ul, REGION_KERNEL_TEXT, 0},  /* above it all */
      {0, LOW | HIGH, 0x40000000ul, REGION_KERNEL_TEXT, 0},  /* other source */
      {LOW, LOW | MID, 0x50000000ul, REGION_KERNEL_TEXT, 0}, /* one dissents */
      {LOW | MID, LOW, 0x50000000ul, REGION_KERNEL_TEXT, 0}, /* or the other */
      {LOW | MID, MID | HIGH, 0x50000000ul, REGION_KERNEL_TEXT, 1}, /* both */
      {0, 0, 0x40000000ul, REGION_KERNEL_TEXT, 1},                  /* no map */
  };
  const verdict_fn vrules[] = {rule_ram_map_image_conflict};

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    static struct engine e;
    engine_init(&e);
    for (int x = 0; x < 3; x++) {
      if (cases[i].map_a & (1 << x))
        add_ram_covering(&e.ev, extent[x][0], extent[x][1], FROM_A);
      if (cases[i].map_b & (1 << x))
        add_ram_covering(&e.ev, extent[x][0], extent[x][1], FROM_B);
    }
    struct observation o =
        mk_obs(KASLD_TYPE_PHYS, cases[i].region, cases[i].addr, SAMPLE_SET,
               POS_INTERIOR, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run_full(&e, NULL, 0, vrules, 1);
    TH_CHECK(e.ev.obs[0].valid == (cases[i].stands || !rules_here));
  }

  /* A map beneath the run's floor rules on nothing in it. */
  static struct engine e;
  engine_init(&e);
  add_ram_covering_conf(&e.ev, extent[0][0], extent[0][1], FROM_A,
                        CONF_HEURISTIC);
  struct observation o =
      mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, 0x40000000ul, SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  engine_run_full_floored(&e, CONF_INFERRED, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid == 1);
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.obs[0].valid == !rules_here);
}

/* kaslr_randomized_conflict: the boot stub's record that it randomized the
 * kernel overrules a claim that KASLR is off, so nothing pins the default base.
 *
 * Arch-general: the rule compares two facts and reads no address. The base is
 * checked only where a disabled fact pins one, which is also what makes the
 * last case a control -- without the record the same evidence does pin. */
static void test_kaslr_randomized_conflict(void) {
  static const struct {
    enum kasld_confidence ran; /* CONF_UNKNOWN: no record */
    unsigned long ran_value;
    enum kasld_confidence off;
    int stands; /* whether the disabled facts survive */
  } cases[] = {
      {CONF_PARSED, 1, CONF_PARSED, 0},    {CONF_PARSED, 1, CONF_HEURISTIC, 0},
      {CONF_HEURISTIC, 1, CONF_PARSED, 1}, /* less trusted than the claim */
      {CONF_PARSED, 0, CONF_PARSED, 1},    /* states nothing */
      {CONF_UNKNOWN, 0, CONF_PARSED, 1},
  };
  const rule_fn rules[] = {rule_virt_kaslr_disabled_pin,
                           rule_phys_kaslr_disabled_pin};
  const verdict_fn vrules[] = {rule_kaslr_randomized_conflict};

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    static struct engine e;
    engine_init(&e);
    struct observation virt =
        mk_scalar(SF_VIRT_KASLR_DISABLED, 1, cases[i].off);
    struct observation phys =
        mk_scalar(SF_PHYS_KASLR_DISABLED, 1, cases[i].off);
    struct observation ps =
        mk_scalar(SF_PHYSICAL_START, 0x1000000ul, CONF_PARSED);
    struct observation al =
        mk_scalar(SF_PHYS_KERNEL_ALIGN, 0x200000ul, CONF_PARSED);
    uint32_t virt_id = evidence_add(&e.ev, &virt);
    uint32_t phys_id = evidence_add(&e.ev, &phys);
    uint32_t ps_id = evidence_add(&e.ev, &ps);
    evidence_add(&e.ev, &al);
    if (cases[i].ran != CONF_UNKNOWN) {
      struct observation ran =
          mk_scalar(SF_KASLR_RANDOMIZED, cases[i].ran_value, cases[i].ran);
      evidence_add(&e.ev, &ran);
    }

    engine_run_full(&e, rules, 2, vrules, 1);

    for (int o = 0; o < e.ev.n_obs; o++) {
      if (e.ev.obs[o].id == virt_id || e.ev.obs[o].id == phys_id)
        TH_CHECK(e.ev.obs[o].valid == cases[i].stands);
      if (e.ev.obs[o].id == ps_id)
        TH_CHECK(e.ev.obs[o].valid == 1); /* says nothing about KASLR */
    }

    int pins = 0;
    for (int c = 0; c < e.n_constraints; c++)
      pins += e.constraints[c].op == C_EQUALS &&
              e.constraints[c].q == Q_VIRT_IMAGE_BASE;
    if (!cases[i].stands)
      TH_CHECK(pins == 0);
#if defined(__x86_64__)
    else
      TH_CHECK(pins == 1);
#endif
  }
}

/* A record beneath the run's floor rules on nothing: the guaranteed run is
 * decided by what is in scope for it. */
static void test_kaslr_randomized_conflict_below_floor_is_gated(void) {
  const verdict_fn vrules[] = {rule_kaslr_randomized_conflict};
  static struct engine e;
  engine_init(&e);
  struct observation ran = mk_scalar(SF_KASLR_RANDOMIZED, 1, CONF_HEURISTIC);
  struct observation off = mk_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_HEURISTIC);
  evidence_add(&e.ev, &ran);
  evidence_add(&e.ev, &off);
  engine_run_full_floored(&e, CONF_INFERRED, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.n_verdicts == 0);
  engine_run_full(&e, NULL, 0, vrules, 1);
  TH_CHECK(e.ev.n_verdicts == 1); /* in scope: the ruling lands */
}

/* ram_map_nonram_conflict: a region whose claim IS "not System RAM" is dropped
 * when a RAM map places it inside System RAM.
 *
 * Arch-general, unlike ram_map_image_conflict: coverings come from the x86 E820
 * views, device-tree /memory nodes and hotplug blocks alike, so the rule runs
 * everywhere and the test does too. Addresses stay inside 32 bits so the
 * literals are valid on every target width. */
static void test_ram_map_nonram_conflict(void) {
  struct engine e;
  engine_init(&e);
  /* A two-extent System RAM map with a device hole at [0xc0000000, 0xdfffffff]
   * between them — the shape of every x86 machine's PCI hole. */
  add_ram_covering(&e.ev, 0x1000000ul, 0xbffffffful, FROM_A);
  add_ram_covering(&e.ev, 0xe0000000ul, 0xfffffffful, FROM_A);

  /* In the hole: a real device window, kept. */
  struct observation hole = mk_obs(KASLD_TYPE_PHYS, REGION_PCI_MMIO,
                                   0xc8000000ul, LO_SET, POS_BASE, CONF_PARSED);
  hole.hi = 0xc8fffffful;
  hole.set_mask |= HI_SET;
  uint32_t hole_id = evidence_add(&e.ev, &hole);

  /* Inside a RAM extent: contradicted, dropped. Without this the band
   * [lo - image_size + 1, hi] would be excluded from real RAM. */
  struct observation inram = mk_obs(KASLD_TYPE_PHYS, REGION_MMIO, 0x40000000ul,
                                    LO_SET, POS_BASE, CONF_PARSED);
  inram.hi = 0x40fffffful;
  inram.set_mask |= HI_SET;
  uint32_t inram_id = evidence_add(&e.ev, &inram);

  /* Inside a RAM extent, but forbidden for the OTHER reason: a reservation
   * carved out of RAM belongs there, and must survive. This is the assertion
   * the reason axis exists for. */
  struct observation resv = mk_obs(KASLD_TYPE_PHYS, REGION_CRASHKERNEL,
                                   0x50000000ul, LO_SET, POS_BASE, CONF_PARSED);
  resv.hi = 0x50fffffful;
  resv.set_mask |= HI_SET;
  uint32_t resv_id = evidence_add(&e.ev, &resv);

  const verdict_fn vrules[] = {rule_ram_map_nonram_conflict};
  engine_run_full(&e, NULL, 0, vrules, 1);

  for (int i = 0; i < e.ev.n_obs; i++) {
    if (e.ev.obs[i].id == hole_id)
      TH_CHECK(e.ev.obs[i].valid == 1); /* in a map gap: a real window */
    if (e.ev.obs[i].id == inram_id)
      TH_CHECK(e.ev.obs[i].valid == 0); /* contradicted by the map */
    if (e.ev.obs[i].id == resv_id)
      TH_CHECK(e.ev.obs[i].valid == 1); /* reserved FROM ram: expected there */
  }
}

/* Address 0 is tested like any other: a device claimed there is dropped where
 * RAM begins at 0, and kept where RAM begins above it. */
static void test_ram_map_nonram_conflict_at_zero(void) {
  const verdict_fn vrules[] = {rule_ram_map_nonram_conflict};
  const unsigned long ram_lo[] = {0, 0x40000000ul};
  for (size_t i = 0; i < 2; i++) {
    struct engine e;
    engine_init(&e);
    add_ram_covering(&e.ev, ram_lo[i], 0xbffffffful, FROM_A);
    struct observation o =
        mk_obs(KASLD_TYPE_PHYS, REGION_MMIO, 0, LO_SET, POS_BASE, CONF_PARSED);
    o.hi = 0x3fffffful;
    o.set_mask |= HI_SET;
    uint32_t id = evidence_add(&e.ev, &o);
    engine_run_full(&e, NULL, 0, vrules, 1);
    for (int j = 0; j < e.ev.n_obs; j++)
      if (e.ev.obs[j].id == id)
        TH_CHECK(e.ev.obs[j].valid == (ram_lo[i] != 0));
  }
}

/* Inert without a map. The contradiction needs a RAM extent to test against,
 * and an observation must never be dropped for want of evidence. */
static void test_ram_map_nonram_conflict_no_map(void) {
  struct engine e;
  engine_init(&e);
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_MMIO, 0x40000000ul,
                                LO_SET, POS_BASE, CONF_PARSED);
  o.hi = 0x40fffffful;
  o.set_mask |= HI_SET;
  uint32_t id = evidence_add(&e.ev, &o);

  const verdict_fn vrules[] = {rule_ram_map_nonram_conflict};
  engine_run_full(&e, NULL, 0, vrules, 1);

  for (int i = 0; i < e.ev.n_obs; i++)
    if (e.ev.obs[i].id == id)
      TH_CHECK(e.ev.obs[i].valid == 1);
}

/* A map beneath the run's floor is out of scope for the guaranteed window, and
 * a verdict has nowhere to carry a confidence to — so the gate has to be on the
 * input. Both directions, or the test would pass against a rule that had simply
 * stopped working. */
static void test_ram_map_nonram_conflict_below_floor_is_gated(void) {
  const verdict_fn vrules[] = {rule_ram_map_nonram_conflict};

  static struct engine e;
  engine_init(&e);
  add_ram_covering_conf(&e.ev, 0x1000000ul, 0xbffffffful, FROM_B,
                        CONF_HEURISTIC);
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_MMIO, 0x40000000ul,
                                LO_SET, POS_BASE, CONF_PARSED);
  o.hi = 0x40fffffful;
  o.set_mask |= HI_SET;
  uint32_t id = evidence_add(&e.ev, &o);
  engine_run_full_floored(&e, CONF_INFERRED, NULL, 0, vrules, 1);
  for (int i = 0; i < e.ev.n_obs; i++)
    if (e.ev.obs[i].id == id)
      TH_CHECK(e.ev.obs[i].valid == 1); /* below-floor map: no ruling */

  static struct engine e2;
  engine_init(&e2);
  add_ram_covering_conf(&e2.ev, 0x1000000ul, 0xbffffffful, FROM_B,
                        CONF_HEURISTIC);
  struct observation o2 = mk_obs(KASLD_TYPE_PHYS, REGION_MMIO, 0x40000000ul,
                                 LO_SET, POS_BASE, CONF_PARSED);
  o2.hi = 0x40fffffful;
  o2.set_mask |= HI_SET;
  uint32_t id2 = evidence_add(&e2.ev, &o2);
  engine_run_full(&e2, NULL, 0, vrules, 1);
  for (int i = 0; i < e2.ev.n_obs; i++)
    if (e2.ev.obs[i].id == id2)
      TH_CHECK(e2.ev.obs[i].valid == 0); /* unfloored: the ruling lands */
}

/* randomize_memory_page_offset: lowest direct-map address - lowest RAM base. */
__attribute__((unused)) static void test_randomize_memory_page_offset(void) {
  /* x86_64-only rule; the PUD-aligned base literal exceeds a 32-bit long. */
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  unsigned long po = 0xff11000000000000ul; /* PUD-aligned, in x86_64 window */
  unsigned long pram = 0x100000ul;
  struct observation d = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, po + pram,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  struct observation r;
  memset(&r, 0, sizeof(r));
  r.value_kind = OBS_ADDRESS;
  r.type = KASLD_TYPE_PHYS;
  r.region = REGION_RAM;
  r.lo = pram;
  r.set_mask = LO_SET;
  r.pos = POS_BASE;
  r.conf = CONF_PARSED;
  evidence_add(&e.ev, &d);
  evidence_add(&e.ev, &r);
  const rule_fn rules[] = {rule_randomize_memory_page_offset};
  engine_run(&e, rules, 1);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) ==
           po); /* reconstructed exact base, pinned */

  /* The lowest directmap sample need not map the lowest RAM base, so the pin is
   * emitted BELOW the sound floor:
   * it shapes the likely window (asserted above, resolved at CONF_BRUTE) but
   * never the guaranteed one. */
  struct constraint pc[2];
  int pk = rule_randomize_memory_page_offset(&e.ev, e.est, pc, 2);
  TH_CHECK(pk == 1 && pc[0].op == C_EQUALS && pc[0].conf == CONF_HEURISTIC);
#endif /* __x86_64__ */
}

/* phys_virt_synth: the directmap + DRAM leaks of one component reconstruct
 * virt_page_offset = virt - phys + PHYS_OFFSET, pinned when components agree.
 */

/* The rule needs the physical address the linear map anchors at; the
 * architecture's LINEAR_MAP_ANCHOR says where that comes from, and two of the
 * four answers leave nothing to read. Gate on the axis rather than on an arch
 * list, so a header changing its answer moves the tests with it. The declining
 * arches are covered by test_phys_virt_synth_declines_without_anchor below. */
#define PVS_HAS_ANCHOR                                                         \
  (LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET ||                               \
   LINEAR_MAP_ANCHOR == LM_ANCHOR_DRAM_BASE)

/* The decline is the soundness property where the lowest observed RAM base is
 * NOT the linear map's anchor. On arm64 (LM_ANCHOR_UNKNOWABLE) the kernel
 * displaces memstart_addr from it by up to gigabytes, in either direction; on
 * arm32 and riscv32 (LM_ANCHOR_LOAD_ADDR) it follows where the image was
 * loaded. A candidate built from the DRAM base would put the window past the
 * truth rather than merely make it wide. Feed the rule the exact evidence shape
 * that fires elsewhere and assert nothing comes back. */
static void test_phys_virt_synth_declines_without_anchor(void) {
#if !PVS_HAS_ANCHOR
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);

  const unsigned long base = 0x40000000ul; /* a plausible observed DRAM base */
  unsigned long po = po_admissible(0);
  unsigned long delta = 0x4000000ul;
  unsigned long p = base + delta;
  unsigned long v = po + delta;

  struct observation vo =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, v, LO_SET | SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  origin_set_add(&vo.origins, FROM_A);
  evidence_add(&e.ev, &vo);

  struct observation pl;
  memset(&pl, 0, sizeof(pl));
  pl.value_kind = OBS_ADDRESS;
  pl.type = KASLD_TYPE_PHYS;
  pl.region = REGION_RAM;
  pl.lo = p;
  pl.set_mask = LO_SET;
  pl.pos = POS_INTERIOR;
  pl.conf = CONF_PARSED;
  origin_set_add(&pl.origins, FROM_A);
  evidence_add(&e.ev, &pl);

  /* And the DRAM base itself, so the anchor scan would have found one. */
  struct observation db;
  memset(&db, 0, sizeof(db));
  db.value_kind = OBS_ADDRESS;
  db.type = KASLD_TYPE_PHYS;
  db.region = REGION_RAM;
  db.lo = base;
  db.set_mask = LO_SET;
  db.pos = POS_BASE;
  db.conf = CONF_PARSED;
  origin_set_add(&db.origins, FROM_C);
  evidence_add(&e.ev, &db);

  struct constraint out[4];
  TH_CHECK(rule_phys_virt_synth(&e.ev, e.est, out, 4) == 0);
#endif
}

static void test_phys_virt_synth(void) {
#if PVS_HAS_ANCHOR
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  /* Reconstruct virt_page_offset from a same-origin (directmap VA, phys) pair.
   * The linear map anchors at the DRAM base: __va(p) = po + (p - base). The
   * rule reads that base from the lowest phys RAM POS_BASE where the
   * compile-time PHYS_OFFSET is a runtime-patched placeholder (ppc32),
   * or from PHYS_OFFSET itself where that is exact (x86_64). Anchor the
   * evidence on `base` so a build that reads the wrong anchor lands the
   * candidate off `po` and the pin fails. */
/* The anchor the rule will use, chosen by the same axis the rule reads. Keying
 * this on PHYS_OFFSET_EXACT instead is a subtly different question and gets it
 * wrong on i686 and s390, whose anchor IS the compile-time PHYS_OFFSET while
 * that constant is not certified exact for them. */
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  const unsigned long base = (unsigned long)PHYS_OFFSET;
#else
  const unsigned long base = 0x40000000ul; /* a runtime-patched DRAM base */
#endif
  unsigned long po = po_admissible(0);
  unsigned long delta = 0x4000000ul;
  unsigned long p = base + delta; /* interior phys leak */
  unsigned long v = po + delta;   /* its direct-map VA: po + (p - base) */
  struct observation vo =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, v, LO_SET | SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  origin_set_add(&vo.origins, FROM_A);
  struct observation pl; /* the paired phys leak (interior, same origin) */
  memset(&pl, 0, sizeof(pl));
  pl.value_kind = OBS_ADDRESS;
  pl.type = KASLD_TYPE_PHYS;
  pl.region = REGION_RAM;
  pl.lo = p;
  pl.set_mask = LO_SET;
  pl.pos = POS_INTERIOR;
  pl.conf = CONF_PARSED;
  origin_set_add(&pl.origins, FROM_A);
  struct observation db; /* the DRAM base -- the linear-map anchor */
  memset(&db, 0, sizeof(db));
  db.value_kind = OBS_ADDRESS;
  db.type = KASLD_TYPE_PHYS;
  db.region = REGION_RAM;
  db.lo = base;
  db.set_mask = LO_SET;
  db.pos = POS_BASE;
  db.conf = CONF_PARSED;
  origin_set_add(&db.origins, FROM_C);
  evidence_add(&e.ev, &vo);
  evidence_add(&e.ev, &pl);
  evidence_add(&e.ev, &db);
  const rule_fn rules[] = {rule_phys_virt_synth};
  engine_run(&e, rules, 1);
  if (po >= po_lo(&top) && po <= po_hi(&top)) {
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po);
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po);
  }
#endif
}

/* Corroboration gate: one component's min(directmap)/min(phys) pairing is not
 * provably the same physical page, so one agreeing candidate stays below the
 * sound floor (CONF_HEURISTIC, likely-only). Two pairs of separate addresses
 * converging on the same value corroborate it into the guaranteed window
 * (CONF_DERIVED).
 *
 * A record names every component that stated it. Agreement therefore never
 * takes a pair away from a component, and a pair several components agree on is
 * still one pair. */
static void test_phys_virt_synth_corroboration(void) {
#if PVS_HAS_ANCHOR
  /* Bounding the base from a direct-map leak only means something where the
   * base can move. On an architecture that admits exactly one, Q_PAGE_OFFSET is
   * resolved by its own honest top and no bound can narrow it further. */
  if (po_is_fixed())
    return;
  const unsigned long pmd = 2ul * 1024 * 1024;
  /* An ADMISSIBLE base, not one computed from the window edges. The rule
   * discards any candidate quantity_admits() rejects, so on a finite-set arch a
   * base arrived at by arithmetic is thrown away before it can corroborate
   * anything and the test sees k == 0 — which is the rule working, not
   * failing. */
  unsigned long po = po_admissible(0);
  if (po == 0 || (po & (pmd - 1)) != 0)
    return; /* no PMD-aligned base to place here; nothing to corroborate */
  /* Anchor the pairs on the DRAM base (a runtime-patched placeholder where
   * PHYS_OFFSET is not exact); a separate POS_BASE observation carries it. */
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  const unsigned long base = (unsigned long)PHYS_OFFSET;
#else
  const unsigned long base = 0x40000000ul;
#endif
  /* Two pages, and who stated the direct-map and the DRAM address of each. */
  enum { A = 1, B = 2, C = 4 };
  static const int slot[] = {FROM_A, FROM_B, FROM_C};
  static const struct {
    int virt1, phys1, virt2, phys2;
    enum kasld_confidence conf; /* CONF_UNKNOWN: no candidate */
  } cases[] = {
      {A, A, 0, 0, CONF_HEURISTIC},         /* one pair */
      {A, B, 0, 0, CONF_UNKNOWN},           /* two halves, no pair */
      {A, A, B, B, CONF_DERIVED},           /* two pairs */
      {A | B, B, 0, 0, CONF_HEURISTIC},     /* a half agreed on is still B's */
      {A, A | B, 0, 0, CONF_HEURISTIC},     /* and still A's */
      {A | B, A | B, 0, 0, CONF_HEURISTIC}, /* one pair, seen by two */
      {A | B, B, C, C, CONF_DERIVED},       /* agreement costs no proof */
      {A | B | C, A | B | C, C, C, CONF_HEURISTIC}, /* C's lowest is page 1 */
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    static struct engine e;
    engine_init(&e);
    const int by[] = {cases[i].virt1, cases[i].phys1, cases[i].virt2,
                      cases[i].phys2};
    for (int half = 0; half < 4; half++) {
      if (!by[half])
        continue;
      const unsigned long page = half < 2 ? 0x4000000ul : 0x8000000ul;
      struct observation o =
          half % 2 == 0 ? mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, po + page,
                                 LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED)
                        : mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base + page,
                                 LO_SET, POS_INTERIOR, CONF_PARSED);
      for (int s = 0; s < 3; s++)
        if (by[half] & (1 << s))
          origin_set_add(&o.origins, slot[s]);
      evidence_add(&e.ev, &o);
    }
    struct observation db = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base, LO_SET,
                                   POS_BASE, CONF_PARSED); /* the anchor */
    evidence_add(&e.ev, &db);
    struct constraint out[3];
    int k = rule_phys_virt_synth(&e.ev, e.est, out, 3);
    TH_CHECK((k >= 1) == (cases[i].conf != CONF_UNKNOWN));
    for (int c = 0; c < k; c++)
      TH_CHECK(out[c].conf == cases[i].conf && out[c].value == po);
  }

  /* Two components share the direct-map address and differ in the DRAM one: the
   * same page, filed under two regions. One sighting of the first, so one. */
  static struct engine e;
  engine_init(&e);
  struct observation v =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, po + 0x4000000ul,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&v.origins, FROM_A);
  origin_set_add(&v.origins, FROM_B);
  evidence_add(&e.ev, &v);
  static const enum kasld_region filed[] = {REGION_RAM, REGION_INITRD};
  for (int i = 0; i < 2; i++) {
    struct observation p = mk_obs(KASLD_TYPE_PHYS, filed[i], base + 0x4000000ul,
                                  LO_SET, POS_INTERIOR, CONF_PARSED);
    origin_set_add(&p.origins, slot[i]);
    evidence_add(&e.ev, &p);
  }
  struct observation db =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base, LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &db);
  struct constraint out[3];
  int k = rule_phys_virt_synth(&e.ev, e.est, out, 3);
  TH_CHECK(k >= 1);
  for (int c = 0; c < k; c++)
    TH_CHECK(out[c].conf == CONF_HEURISTIC && out[c].value == po);
#endif
}

/* Every component's pair is weighed, however many have one. */
static void test_phys_virt_synth_weighs_every_component(void) {
#if PVS_HAS_ANCHOR
  if (po_is_fixed())
    return;
  const unsigned long pmd = 2ul * 1024 * 1024;
  unsigned long po = po_admissible(0);
  if (po == 0 || (po & (pmd - 1)) != 0)
    return;
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  const unsigned long base = (unsigned long)PHYS_OFFSET;
#else
  const unsigned long base = 0x40000000ul;
#endif
  static struct engine e;
  engine_init(&e);
  struct observation db =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base, LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &db);
  /* Forty whose halves lie a page out of step, then two that agree. */
  for (int s = 0; s < 42; s++) {
    const unsigned long page = 0x4000000ul + (unsigned long)s * pmd;
    const unsigned long off = s < 40 ? 0x1000ul : 0;
    struct observation v =
        mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, po + page + off,
               LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
    struct observation p = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base + page,
                                  LO_SET, POS_INTERIOR, CONF_PARSED);
    origin_set_add(&v.origins, s);
    origin_set_add(&p.origins, s);
    evidence_add(&e.ev, &v);
    evidence_add(&e.ev, &p);
  }
  struct constraint out[3];
  int k = rule_phys_virt_synth(&e.ev, e.est, out, 3);
  TH_CHECK(k >= 1);
  for (int c = 0; c < k; c++)
    TH_CHECK(out[c].conf == CONF_DERIVED && out[c].value == po);
#endif
}

/* L5 mis-select guard: with page_offset UNRESOLVED (a windowed floor below the
 * L4 VAS, as the honest floor is), the lower bound must use the L4 vmalloc
 * size, not L5 — committing the larger L5 size on an L4 box would push the
 * lower bound above the true vmemmap base. Only a RESOLVED page_offset below
 * the L4 VAS commits L5. Mirrors x86_64_vmalloc_base_bound's guard. */
__attribute__((unused)) static void
test_x86_64_vmemmap_base_bound_unresolved_po_keeps_l4(void) {
#if defined(__x86_64__)
  struct engine e;
  engine_init(&e);
  const unsigned long one_tb = 1ul << 40;
  unsigned long vmalloc_lo = 0xffffc90000000000ul;
  e.est[Q_VMALLOC_BASE].lo = vmalloc_lo;
  e.est[Q_VMALLOC_BASE].lo_binding = 1;
  e.est[Q_VMALLOC_BASE].lo_conf = CONF_INFERRED;
  /* Unresolved page_offset: floor below the L4 VAS, but lo != hi. */
  po_set(&e.est[Q_PAGE_OFFSET], 0xff00000000000000ul, 0xffffc00000000000ul);
  struct constraint out[4];
  int k = rule_x86_64_vmemmap_base_bound(&e.ev, e.est, out, 4);
  int found = 0;
  for (int i = 0; i < k; i++)
    if (out[i].op == C_LOWER_BOUND) {
      found = 1;
      /* L4 (32 TiB) not L5 (12800 TiB): the bound sits just above vmalloc, far
       * below the delta an L5 mis-select would produce. */
      TH_CHECK(out[i].value > vmalloc_lo);
      TH_CHECK(out[i].value - vmalloc_lo < 100ul * one_tb);
    }
  TH_CHECK(found);
#endif
}

/* A directmap virt leak and a phys leak that are NOT the same physical page
 * (different objects from the same origin — e.g. a generic directmap register
 * value vs. a CR3/BSS leak) produce a v-p that is not large-page aligned, so it
 * cannot be the real virt_page_offset base. The rule must reject it rather than
 * pin virt_page_offset to a bogus value. Regression test for the alignment
 * guard. */
static void test_phys_virt_synth_rejects_misaligned_pair(void) {
#if PVS_HAS_ANCHOR
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  /* v - p = (po_floor + 0x101000) - 0x100000 = po_floor + 0x1000 — page
   * aligned but NOT PMD (2 MiB) aligned: a provably-impossible base. Anchor to
   * the arch's (large-page-aligned) virt_page_offset floor so the test is
   * portable across widths — the alignment guard is width-independent. */
  unsigned long po_floor = po_lo(&top);
  unsigned long p = (unsigned long)PHYS_OFFSET + 0x100000ul;
  unsigned long v = po_floor + 0x101000ul;
  struct observation vo =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, v, LO_SET | SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  origin_set_add(&vo.origins, FROM_A);
  struct observation po_obs;
  memset(&po_obs, 0, sizeof(po_obs));
  po_obs.value_kind = OBS_ADDRESS;
  po_obs.type = KASLD_TYPE_PHYS;
  po_obs.region = REGION_RAM;
  po_obs.lo = p;
  po_obs.set_mask = LO_SET;
  po_obs.pos = POS_BASE;
  po_obs.conf = CONF_PARSED;
  origin_set_add(&po_obs.origins, FROM_A);
  evidence_add(&e.ev, &vo);
  evidence_add(&e.ev, &po_obs);
  const rule_fn rules[] = {rule_phys_virt_synth};
  engine_run(&e, rules, 1);
  /* Estimate must be untouched — no pin to the misaligned candidate. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
#endif
}

/* Two origins whose candidates agree within one KASLR alignment slot but are
 * not identical (a 2 MiB-spread, both PMD-aligned, the lower one at-least-as
 * aligned). On a fixed-PAGE_OFFSET arch the rule must PIN to the
 * cleanest/lowest candidate (virt_page_offset is a single architectural
 * constant — the spread is pairing noise); on x86_64 (randomized base) it
 * reports the [lo, hi] window. Exercised per-arch under tests/test-cross, which
 * is where the fixed-arch pin path actually runs. */
static void test_phys_virt_synth_spread_within_align(void) {
#if PVS_HAS_ANCHOR
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);

  const unsigned long pmd = 2ul * 1024 * 1024;
  /* Window-scaled bump, aligned to at least 2*pmd so po_true has strictly
   * higher trailing-zero count than po_alt = po_true + pmd — the rule picks
   * the most-aligned candidate via trailing_zeros_ul, and this test asserts
   * po_true wins. Lands strictly inside the floor..top window on every
   * arch / address width. */
  /* An ADMISSIBLE base: the rule drops any candidate quantity_admits() rejects,
   * and on a finite set a base computed from the window edges is not one. Index
   * 1 rather than 0 so po_alt has room below the window ceiling where the arch
   * offers a second value; where it does not, po_alt is simply inadmissible and
   * the rule sees one candidate, which is the branch asserted below. */
#ifdef DRAM_ANCHORED_PAGE_OFFSETS
  unsigned long po_true = 0xffffffd600000000ul; /* one the rule accepts */
#else
  unsigned long po_true = po_admissible(1);
#endif
  unsigned long po_alt = po_true + pmd; /* +2 MiB: less aligned */
  if (po_true == 0 || (po_true & ((2 * pmd) - 1)) != 0)
    return; /* no 2*PMD-aligned base here: nothing to rank */
  /* Anchor the pairs on the DRAM base (see test_phys_virt_synth): the phys leak
   * is interior, a separate POS_BASE observation carries the anchor. */
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  const unsigned long base = (unsigned long)PHYS_OFFSET;
#else
  const unsigned long base = 0x40000000ul;
#endif
  unsigned long delta = 0x4000000ul;
  unsigned long p = base + delta; /* interior phys leak */

  /* Origin A reconstructs po_true; origin B reconstructs po_alt. */
  struct observation va =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, po_true + delta,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&va.origins, FROM_A);
  struct observation pa =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, p, LO_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&pa.origins, FROM_A);
  struct observation vb =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, po_alt + delta,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&vb.origins, FROM_B);
  struct observation pb =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, p, LO_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&pb.origins, FROM_B);
  struct observation db =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base, LO_SET, POS_BASE, CONF_PARSED);
  origin_set_add(&db.origins, FROM_C);
  evidence_add(&e.ev, &va);
  evidence_add(&e.ev, &pa);
  evidence_add(&e.ev, &vb);
  evidence_add(&e.ev, &pb);
  evidence_add(&e.ev, &db);

  const rule_fn rules[] = {rule_phys_virt_synth};
  engine_run(&e, rules, 1);

  /* The rule's agreement tolerance is max(resolved virt_kaslr_align,
   * KASLR_VIRT_ALIGN); Q_VIRT_KASLR_ALIGN is unset in this isolated run, so it
   * is KASLR_VIRT_ALIGN. */
  unsigned long align = (unsigned long)KASLR_VIRT_ALIGN;
  if (po_alt <= po_hi(&top) && pmd <= align) {
#if PAGE_OFFSET_FIXED
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
             po_true); /* pinned to cleanest/lowest */
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_true);
#elif defined(DRAM_ANCHORED_PAGE_OFFSETS)
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_true); /* po_alt is no base */
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_true);
#else
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_true); /* proven window */
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_alt);
#endif
  } else {
    /* spread exceeds the arch's align (or out of window): rule bails, untouched
     */
    TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top));
  }
#endif
}

/* Soundness guard for the PAGE_OFFSET_FIXED == DIRECTMAP_STATIC unification: on
 * a runtime-variable direct-map arch (x86_64/arm64/riscv64/s390) the true base
 * may be only PMD-aligned while a MISPAIRED candidate one slot up is more
 * aligned. The old "fixed everything but x86_64" pin snapped to the cleaner
 * (higher) candidate and EXCLUDED the true lower base; the window branch must
 * contain it. Inert (no assertion) on a static-direct-map arch, where the
 * cleaner candidate is provably the constant base and pinning is sound, and on
 * riscv64, where the rule accepts only the bases a kernel uses. */
static void test_phys_virt_synth_decoupled_window_contains_lower_truth(void) {
#if PVS_HAS_ANCHOR
#if !PAGE_OFFSET_FIXED && !defined(DRAM_ANCHORED_PAGE_OFFSETS)
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);

  const unsigned long pmd = 2ul * 1024 * 1024;
  unsigned long align = (unsigned long)KASLR_VIRT_ALIGN;
  /* base2 = a 2*PMD boundary strictly inside the window. */
  unsigned long base2 =
      (po_lo(&top) + po_window_bump(&top) + (2 * pmd - 1)) & ~((2 * pmd) - 1);
  unsigned long truth =
      base2 + pmd; /* PMD-aligned, odd multiple: LESS aligned */
  unsigned long mispair =
      base2 + 2 * pmd; /* 2*PMD-aligned: MORE aligned, +1 slot */
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  const unsigned long base = (unsigned long)PHYS_OFFSET;
#else
  const unsigned long base = 0x40000000ul;
#endif
  unsigned long delta = 0x4000000ul;
  unsigned long p = base + delta;

  if (pmd > align ||
      mispair > po_hi(&top)) /* arch window/align can't host it: skip */
    return;

  /* origin A reconstructs the true (lower, less-aligned) base; origin B a
   * cleaner mispair one slot above. A separate POS_BASE carries the anchor. */
  struct observation va =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, truth + delta,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&va.origins, FROM_A);
  struct observation pa =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, p, LO_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&pa.origins, FROM_A);
  struct observation vb =
      mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, mispair + delta,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&vb.origins, FROM_B);
  struct observation pb =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, p, LO_SET, POS_INTERIOR, CONF_PARSED);
  origin_set_add(&pb.origins, FROM_B);
  struct observation db =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, base, LO_SET, POS_BASE, CONF_PARSED);
  origin_set_add(&db.origins, FROM_C);
  evidence_add(&e.ev, &va);
  evidence_add(&e.ev, &pa);
  evidence_add(&e.ev, &vb);
  evidence_add(&e.ev, &pb);
  evidence_add(&e.ev, &db);

  const rule_fn rules[] = {rule_phys_virt_synth};
  engine_run(&e, rules, 1);

  /* The proven window spans both candidates; the lower (true) base is its
   * floor, NOT excluded by a snap up to the cleaner mispair. */
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == truth);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == mispair);
#endif
#endif
}

/* MIPS64 XKPHYS decode (applied at the observation boundary on mips64): an
 * address with bits [63:62] == 0b10 is a direct physical mapping; bits [58:0]
 * are the physical address. A normal kernel VA (bits 11) must NOT match. */
static void test_xkphys_decode(void) {
#if __SIZEOF_LONG__ >= 8
  /* XKPHYS is a 64-bit address-space concept (mips64); `unsigned long` on a
   * 32-bit arch can't represent these literals (they'd truncate), and the
   * decode is mips64-gated in the product, so this only runs where long is
   * 64-bit. */
  /* XKPHYS, CCA=0: 0x9000... */
  TH_CHECK(kasld_addr_is_xkphys(0x9000000012345678ul));
  TH_CHECK(kasld_xkphys_to_phys(0x9000000012345678ul) == 0x12345678ul);
  /* XKPHYS, CCA=3 (cached): 0xb800... — CCA bits must be stripped too. */
  TH_CHECK(kasld_addr_is_xkphys(0xb800000000abc000ul));
  TH_CHECK(kasld_xkphys_to_phys(0xb800000000abc000ul) == 0xabc000ul);
  /* CKSEG/normal kernel VA (bits [63:62] == 0b11) is NOT XKPHYS. */
  TH_CHECK(!kasld_addr_is_xkphys(0xffffffff80000000ul));
  /* User/low address (bits 00) is not XKPHYS. */
  TH_CHECK(!kasld_addr_is_xkphys(0x0000000012345000ul));
#endif /* __SIZEOF_LONG__ >= 8 */
}

/* ========================================================================
 * Arch-gated rules: dedicated coverage. On the host (wrong arch) each is inert
 * (estimate stays at its honest top); the active assertion executes when this
 * test is compiled for the rule's arch (see `make test-cross`). Completes the
 * per-rule matrix so every rule has a named test.
 * ======================================================================== */

/* arm64: SF_PAGE_SIZE + a directmap leak -> Q_PAGE_OFFSET upper bound, snapped
 * down to the MEMSTART alignment (1 GiB for 4 KiB pages). */
__attribute__((unused)) static void test_arm64_memstart_align(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  unsigned long v =
      po_lo(&top) + 0x40123000ul; /* a directmap addr above the floor */
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096ul, CONF_PARSED);
  struct observation d = mk_obs(KASLD_TYPE_VIRT, REGION_DIRECTMAP, v,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &ps);
  evidence_add(&e.ev, &d);
  const rule_fn rules[] = {rule_arm64_memstart_align};
  engine_run(&e, rules, 1);
#if defined(__aarch64__)
  unsigned long expect = v & ~((1024ul * 1024 * 1024) - 1);
  if (expect > po_lo(&top) && expect < po_hi(&top))
    TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == expect);
#else
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == po_hi(&top) &&
           po_lo(&e.est[Q_PAGE_OFFSET]) == po_lo(&top));
#endif
}

/* mips/loongarch: VIRT text + data leaks -> Q_VIRT_IMAGE_BASE lower bound at
 * VIRT_TEXT_MIN_DEFAULT_CONFIG + (max_data - min_text). */
static void test_min_offset_from_image_size(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long gap = 0x100000ul;
  struct observation t = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, 0x100000ul,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  struct observation d =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_DATA, 0x100000ul + gap,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &t);
  evidence_add(&e.ev, &d);
  const rule_fn rules[] = {rule_min_offset_from_image_size};
  engine_run(&e, rules, 1);
#if defined(__mips__) || defined(__loongarch__)
  unsigned long expect = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG + gap;
  if (expect > top.lo && expect <= top.hi)
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == expect);
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
#endif
}

/* image_floor_from_init_size: a high in-image VIRT leak + SF_IMAGE_SIZE_MAX
 * floors Q_VIRT_IMAGE_BASE at (leak - init_size), the lower-bound complement to
 * the interior upper bound. Arch-independent (fires wherever SF_IMAGE_SIZE_MAX
 * exists). Prototype declared earlier (shared with the resolved-grid test).
 */
static void test_image_floor_from_init_size(void) {
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  const unsigned long init_size = 0x2000000ul; /* 32 MiB */
  const rule_fn rules[] = {rule_image_floor_from_init_size};

  /* (1) A high in-image leak floors the base at leak - init_size. */
  {
    unsigned long leak = top.lo + 0x6000000ul; /* 96 MiB into the window */
    if (leak <= top.hi) {
      struct engine e;
      engine_init(&e);
      struct observation s =
          mk_scalar(SF_IMAGE_SIZE_MAX, init_size, CONF_PARSED);
      struct observation a =
          mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, leak, LO_SET | SAMPLE_SET,
                 POS_INTERIOR, CONF_PARSED);
      evidence_add(&e.ev, &s);
      evidence_add(&e.ev, &a);
      engine_run(&e, rules, 1);
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == leak - init_size);
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <
               leak); /* floor below the witness */
    }
  }
  /* (2) No SF_IMAGE_SIZE_MAX -> inert (SF_IMAGE_SIZE_MIN is deliberately NOT
   * used). */
  {
    struct engine e;
    engine_init(&e);
    struct observation a =
        mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, top.lo + 0x6000000ul,
               LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
    evidence_add(&e.ev, &a);
    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  }
  /* (3) Self-consistency guard: a high outlier inconsistent with the low
   * witness (a_max - a_min > init_size) is dropped — no unsound floor. */
  {
    unsigned long a_min = top.lo + 0x1000ul;
    unsigned long a_max = a_min + init_size + 0x100000ul;
    if (a_max <= top.hi) {
      struct engine e;
      engine_init(&e);
      struct observation s =
          mk_scalar(SF_IMAGE_SIZE_MAX, init_size, CONF_PARSED);
      struct observation lo_obs =
          mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, a_min,
                 LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
      struct observation hi_obs =
          mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, a_max,
                 LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
      evidence_add(&e.ev, &s);
      evidence_add(&e.ev, &lo_obs);
      evidence_add(&e.ev, &hi_obs);
      engine_run(&e, rules, 1);
      TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
    }
  }
}

/* MODULES_MAY_TRACK_TEXT (riscv64/s390): a VIRT module leak bounds the text
 * base. The exact value is arch-specific (two cases); assert the monotone
 * invariant — the rule narrows within the window and never widens. */
static void test_module_text_bound(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long vmod = top.lo + 0x100000ul;
  struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, vmod,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  /* The arrangement witness, so the derivation runs on every arch the
   * predicate admits. On one whose anchor is a boot-time property the rules
   * decline until it is established, and without this the case below would
   * assert inertness there and stop testing the relation. Inside the gate
   * because the value is a 64-bit address: the predicate admits only 64-bit
   * arches, and outside it the literal is unrepresentable on a 32-bit one. */
#if MODULES_MAY_TRACK_TEXT
  struct observation wit =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  evidence_add(&e.ev, &wit);
#endif
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bound};
  engine_run(&e, rules, 2);
#if MODULES_MAY_TRACK_TEXT
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi <=
               top.hi); /* narrowed-or-equal, never wider */
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi == top.hi); /* inert */
#endif
}

/* module_text_bracket: on a MODULES_BRACKET_TEXT arch every module allocation
 * shares a W-wide window with the kernel image, so one structurally-known
 * module address (REGION_MODULE) brackets the image base to +/-W. The property
 * under test is soundness first: the narrowed window must still contain a text
 * base consistent with the observation. Inert where the axis is 0. */
static void test_module_text_bracket_contains_truth(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long truth = kasld_ceil_text_base(top.lo + 0x4000000ul);
  /* A module allocated 256 MiB above the image — inside any bracket width. */
  unsigned long vmod = truth + 0x10000000ul;
  struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, vmod,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bracket};
  engine_run(&e, rules, 2);
#if MODULES_BRACKET_TEXT > 0
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= truth);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= truth);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi - e.est[Q_VIRT_IMAGE_BASE].lo <
           top.hi - top.lo); /* and it did narrow */
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi == top.hi); /* inert */
#endif
}

/* The provenance guard, and the reason the rule exists in its own file rather
 * than as a third case in module_text_bound: REGION_MODULE_BAND means "fell
 * inside the module band", and on a bracketing arch that band is a wide union
 * of VA layouts overlapping other regions (on arm64, a VA_BITS=48 direct map).
 * Bracketing off such an address would carry the text window to the wrong
 * region entirely, so the weaker tag must not narrow — on ANY arch. */
static void test_module_text_bracket_ignores_range_classified(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long vmod =
      kasld_ceil_text_base(top.lo + 0x4000000ul) + 0x10000000ul;
  struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE_BAND, vmod,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bracket};
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
}

/* End-to-end proof of the bracket against real data: the addresses are from
 * tests/fixtures/arm64/debian-13-6.12.94_deb13-arm64, a KASLR kernel whose
 * module region sits ~1.18 GiB below _text and ~128 TiB above the static
 * module band. Using fixture addresses pins the model to a shipped kernel
 * rather than to a synthetic address chosen to satisfy it. */
static void test_module_text_bracket_real_arm64_witness(void) {
#if MODULES_BRACKET_TEXT > 0 && defined(__aarch64__)
  const unsigned long text = 0xffff97c219a00000ul;
  const unsigned long module = 0xffff97c1ce36f000ul;

  /* The validation union must admit it before any rule can see it. */
  TH_CHECK(kasld_addr_is_module_band(module));
  /* And the pair must satisfy the relation the bracket claims. */
  TH_CHECK(text - module < (unsigned long)MODULES_BRACKET_TEXT);

  struct engine e;
  engine_init(&e);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, module,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bracket};
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= text); /* contains the truth */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= text);
  /* and is no wider than the two-sided bracket: ~16 bits at a 64 KiB granule
   * in place of the ~35 bits of the unnarrowed window. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi - e.est[Q_VIRT_IMAGE_BASE].lo <=
           2ul * (unsigned long)MODULES_BRACKET_TEXT);
#endif
}

/* The bracket width belongs to the modern VA layout. With PAGE_OFFSET left at
 * its top every layout is still admitted, so the relation is unproven and the
 * bounds must stay BELOW the sound floor: free to shape the likely window,
 * barred from the guaranteed one. */
static void test_module_text_bracket_unproven_layout_is_below_floor(void) {
#if MODULES_BRACKET_TEXT > 0 && defined(__aarch64__)
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, 0xffff97c1ce36f000ul,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  struct constraint out[4];
  int n = rule_module_text_bracket(&e.ev, e.est, out, 4);
  TH_CHECK(n >= 1); /* it still speaks -- just not at the floor */
  for (int i = 0; i < n; i++)
    TH_CHECK((int)out[i].conf < (int)CONF_INFERRED);
#endif
}

/* ...and with a resolved PAGE_OFFSET the module sits above, the old layout is
 * excluded and the same bounds reach the sound floor. Staged as the pair to the
 * test above so the gate is shown to move in both directions rather than being
 * uniformly closed. */
static void test_module_text_bracket_proven_layout_reaches_floor(void) {
#if MODULES_BRACKET_TEXT > 0 && defined(__aarch64__)
  struct engine e;
  engine_init(&e);
  struct observation o =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, 0xffff97c1ce36f000ul,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  po_set(&e.est[Q_PAGE_OFFSET], arm64_page_offset_for(48ul),
         arm64_page_offset_for(48ul));

  struct constraint out[4];
  int n = rule_module_text_bracket(&e.ev, e.est, out, 4);
  TH_CHECK(n >= 1);
  for (int i = 0; i < n; i++)
    TH_CHECK(out[i].conf == CONF_INFERRED);
#endif
}

/* The failure the gate exists to prevent, run end to end at the sound floor.
 *
 * On the pre-flip layout the module region was randomized across the vmalloc
 * span with no relation to the image, so a module can sit arbitrarily far above
 * _text. Applying the bracket width there raises the image floor past the true
 * base and carves it out of the GUARANTEED window. Truth must survive a floored
 * run; the likely window is free to guess. */
static void test_module_text_bracket_old_layout_truth_survives_floor(void) {
#if MODULES_BRACKET_TEXT > 0 && defined(__aarch64__)
  /* v4.14 VA48: image low, at VA_START(48) + module region + head gap. */
  const unsigned long old_text = 0xffff000008080000ul;
  /* A module the old allocator placed high in vmalloc -- far more than a
   * bracket width above the image. */
  const unsigned long far_module = 0xffff7e0000000000ul;
  TH_CHECK(far_module - old_text > (unsigned long)MODULES_BRACKET_TEXT);

  struct engine e;
  engine_init(&e);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, far_module,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);

  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bracket};
  engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= old_text);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= old_text);
#endif
}

/* module_base_from_text_bracket: the converse direction. A resolved image base
 * floors the module base a bracket width below it, which is the edge the
 * compile-time union never moves. Proven layout, so it reaches the floor. */
static void test_module_base_from_text_bracket_floors_at_bracket(void) {
#if MODULES_BRACKET_TEXT > 0 && defined(__aarch64__)
  const unsigned long text = 0xffffffd915200000ul;
  struct engine e;
  engine_init(&e);
  po_set(&e.est[Q_PAGE_OFFSET], arm64_page_offset_for(39ul),
         arm64_page_offset_for(39ul));
  e.est[Q_VIRT_IMAGE_BASE].lo = text;
  e.est[Q_VIRT_IMAGE_BASE].hi = text;
  e.est[Q_VIRT_IMAGE_BASE].lo_binding = 0;
  e.est[Q_VIRT_IMAGE_BASE].hi_binding = 0;

  struct constraint out[4];
  int n = rule_module_base_from_text_bracket(&e.ev, e.est, out, 4);
  TH_CHECK(n == 1);
  TH_CHECK(out[0].q == Q_MODULE_BASE && out[0].op == C_LOWER_BOUND);
  TH_CHECK(out[0].conf == CONF_INFERRED);
  TH_CHECK(out[0].value == text - (unsigned long)MODULES_BRACKET_TEXT);
  /* Sound: the floor never rises above a base the allocator could return. The
   * lowest such base is a full bracket below the image. */
  TH_CHECK(out[0].value <= text);
  /* And it improves on the compile-time union, which is what it is for. */
  TH_CHECK(out[0].value > (unsigned long)MODULES_START);
#endif
}

/* Same rule, layout unproven: the floor is still offered, below the sound
 * floor, so a capture that never resolved PAGE_OFFSET keeps the precision in
 * the likely window without moving the guaranteed one. */
static void test_module_base_from_text_bracket_unproven_is_below_floor(void) {
#if MODULES_BRACKET_TEXT > 0 && defined(__aarch64__)
  struct engine e;
  engine_init(&e);
  e.est[Q_VIRT_IMAGE_BASE].lo = 0xffffffd915200000ul;
  e.est[Q_VIRT_IMAGE_BASE].hi = 0xffffffd915200000ul;

  struct constraint out[4];
  int n = rule_module_base_from_text_bracket(&e.ev, e.est, out, 4);
  TH_CHECK(n == 1);
  TH_CHECK((int)out[0].conf < (int)CONF_INFERRED);
#endif
}

/* The module region starts inside the kernel's half of the address space, so
 * the widest width still possible floors it, whichever layout booted. */
#if defined(__aarch64__)
/* Leaves 36 and 42 bits possible. */
static int rule_va_bits_36_or_42(const struct evidence_set *ev,
                                 const struct estimate *est,
                                 struct constraint *out, int out_max) {
  static const unsigned long widths[] = VA_BITS_CANDIDATES;
  int n = 0;
  (void)ev;
  (void)est;
  for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
    if (widths[i] == 36 || widths[i] == 42 || n >= out_max)
      continue;
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VA_BITS;
    c->op = C_EXCLUDE;
    c->value = c->value2 = widths[i];
    c->conf = CONF_PARSED;
    snprintf(c->origin, ORIGIN_LEN, "va_bits_36_or_42");
  }
  return n;
}
#endif

static void test_arm64_module_floor_from_va_bits(void) {
#if defined(__aarch64__)
  const rule_fn rules[] = {rule_va_bits_from_scalar,
                           rule_arm64_module_floor_from_va_bits};
  static const unsigned long widths[] = VA_BITS_CANDIDATES;
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);

  for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
    const unsigned long w = widths[i];
    const unsigned long start = arm64_page_offset_for(w);
    /* A 52-bit kernel places the region for 48 bits. */
    const unsigned long half = arm64_page_offset_for((w == 52 ? 48 : w) - 1);
    static struct engine e;
    engine_init(&e);
    struct observation v = mk_scalar(SF_VIRT_ADDR_BITS, w, CONF_PARSED);
    evidence_add(&e.ev, &v);
    engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);
    const unsigned long lo = e.est[Q_MODULE_BASE].lo;
    /* Below the band's own floor it has nothing to add. */
    TH_CHECK(lo == (start > (unsigned long)MODULES_START ? start : top.lo));
    /* Every place kernels have started it: 64 MiB below the linear map, at
     * the bottom of the half, and at its middle. */
    TH_CHECK(lo <= half - 0x4000000ul);
    TH_CHECK(w == 52 || lo <= start);
    TH_CHECK(lo <= half);

    /* A width that is only likely leaves the guaranteed floor alone. */
    engine_init(&e);
    v.conf = CONF_HEURISTIC;
    evidence_add(&e.ev, &v);
    engine_run_full_floored(&e, CONF_INFERRED, rules, 2, NULL, 0);
    TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo);
    engine_run(&e, rules, 2);
    TH_CHECK(e.est[Q_MODULE_BASE].lo == lo);
    for (int k = 0; k < e.n_constraints; k++)
      TH_CHECK(e.constraints[k].q != Q_MODULE_BASE ||
               e.constraints[k].conf == CONF_HEURISTIC);
  }

  /* Two widths left: the wider one decides. */
  const rule_fn two[] = {rule_va_bits_36_or_42,
                         rule_arm64_module_floor_from_va_bits};
  static struct engine e;
  engine_init(&e);
  engine_run_full_floored(&e, CONF_INFERRED, two, 2, NULL, 0);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == arm64_page_offset_for(42ul));

  /* No width known: nothing to say. */
  engine_init(&e);
  engine_run(&e, &rules[1], 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo);
#endif
}

/* module_text_bound must not take a range-classified address. This rule moves
 * Q_VIRT_IMAGE_BASE at the sound floor, and on BOTH arches it runs on the
 * module band contains the whole kernel-text range — so a kernel address that
 * some component classified by range is indistinguishable from a module one.
 * On s390 that direction is unsound: modules sit below the image, so such an
 * address raises the lower bound above the true _text. Asserted against a run
 * with no observation at all, so it holds on every arch. */
static void test_module_text_bound_ignores_range_classified(void) {
  struct engine e;
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bound};
  engine_init(&e);
  engine_run(&e, rules, 2);
  unsigned long bare_lo = e.est[Q_VIRT_IMAGE_BASE].lo;
  unsigned long bare_hi = e.est[Q_VIRT_IMAGE_BASE].hi;

  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  struct observation m =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE_BAND, top.lo + 0x100000ul,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == bare_lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == bare_hi);
}

/* The lower bound, hoisted out of the upper-bound #if: on both
 * MODULES_MAY_TRACK_TEXT arches the module band ENDS at the image start, so a
 * module address floors the text base. Emitted on s390 (Case B) but discarded
 * on riscv64 (Case A) until the split. A module placed 64 MiB below a chosen
 * text base must raise the floor to at-or-below that base (contains the truth)
 * and strictly above the untouched floor (the bound fired). The riscv64 path
 * runs under tests/test-cross; the inert case is covered by
 * test_module_text_bound. */
static void test_module_text_bound_floor_from_high_edge(void) {
#if MODULES_MAY_TRACK_TEXT
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long truth = kasld_ceil_text_base(top.lo + 0x8000000ul);
  if (truth <= top.lo + 0x4000000ul)
    return; /* window too small to place a module below the base */
  unsigned long vmod = truth - 0x4000000ul; /* a module 64 MiB below _text */
  struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, vmod,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  /* The arrangement witness, so the derivation runs on every arch the
   * predicate admits. On one whose anchor is a boot-time property the rules
   * decline until it is established, and without this the case below would
   * assert inertness there and stop testing the relation. Needs no gate of its
   * own: this whole case is already inside one. */
  struct observation wit =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  evidence_add(&e.ev, &wit);
  const rule_fn rules[] = {rule_kaslr_align_arch_default,
                           rule_module_text_bound};
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= truth); /* contains the truth */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo > top.lo); /* floor rose: bound fired */
#endif
}

/* The kernel prints its own module-region start in the mem_init() layout block,
 * which the landmark parser emits as POS_BASE on the REGION. That is the region
 * itself, not an address that might be a module, so it pins the quantity. The
 * one place the weak tag is the correct thing to read. */
static void test_module_base_pinned_by_region_landmark(void) {
  struct engine e;
  engine_init(&e);
  unsigned long band_base = (unsigned long)MODULES_START + 0x200000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE_BAND, band_base,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_module_base_bounds};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == band_base);
  TH_CHECK(e.est[Q_MODULE_BASE].hi == band_base);
}

/* module_base_bounds. MODULES_START + 1 MiB is inside the module band on every
 * supported arch, so one address exercises the rule everywhere without a
 * per-arch table. */
#define MBB_TEST_ADDR ((unsigned long)MODULES_START + 0x100000ul)

/* The allocator cannot return an address below its own region, so the lowest
 * module address caps the base. Holds on every arch, with or without a usable
 * band. */
static void test_module_base_upper_from_observation(void) {
  struct engine e;
  engine_init(&e);
  struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, MBB_TEST_ADDR,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  const rule_fn rules[] = {rule_module_base_bounds};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].hi <= MBB_TEST_ADDR);
}

/* The provenance guard. A range-classified address is inside the band by
 * construction, which makes it look safe to bound with -- but that safety is
 * the band's, and the band is worth nothing where it spans most of the address
 * space. Compared against a run with no observation at all, so the assertion
 * holds on every arch whatever its band contributes. */
static void test_module_base_ignores_range_classified(void) {
  /* One engine, run twice: struct engine is large enough that two on the
   * stack exceed the frame budget. */
  struct engine e;
  const rule_fn rules[] = {rule_module_base_bounds};
  engine_init(&e);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  unsigned long bare_lo = e.est[Q_MODULE_BASE].lo;
  unsigned long bare_hi = e.est[Q_MODULE_BASE].hi;

  engine_init(&e);
  struct observation m =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE_BAND, MBB_TEST_ADDR,
             LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &m);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == bare_lo);
  TH_CHECK(e.est[Q_MODULE_BASE].hi == bare_hi);
}

/* Where the arch declares its band exact, both edges bound the base. Inert
 * elsewhere by design: an unverified band costs precision, never soundness. */
static void test_module_base_band_bounds(void) {
  struct engine e;
  engine_init(&e);
  const rule_fn rules[] = {rule_module_base_bounds};
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
#if MODULES_BAND_STRENGTH == MOD_BAND_PINNED && defined(MODULES_PLACES)
  /* The region starts at the floor of the highest range if it is there at all,
   * and nothing says it is. That it usually is makes it the likely answer. */
  TH_CHECK(e.est[Q_MODULE_BASE].lo == kasld_module_lowest());
  TH_CHECK(e.est[Q_MODULE_BASE].hi == (unsigned long)MODULES_START);
  engine_init(&e);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == (unsigned long)MODULES_START &&
           e.est[Q_MODULE_BASE].hi == (unsigned long)MODULES_START);
#elif MODULES_BAND_STRENGTH == MOD_BAND_PINNED
  /* Stronger than a bound: the arch places the region AT the floor, so the
   * quantity resolves to that one address rather than to the band. */
  TH_CHECK(e.est[Q_MODULE_BASE].lo == (unsigned long)MODULES_START &&
           e.est[Q_MODULE_BASE].hi == (unsigned long)MODULES_START);
#elif MODULES_BAND_STRENGTH == MOD_BAND_BOUNDS
  TH_CHECK(e.est[Q_MODULE_BASE].lo >= kasld_module_lowest());
  TH_CHECK(e.est[Q_MODULE_BASE].hi <= (unsigned long)MODULES_END);
#ifdef MODULES_PLACES
  /* Whichever range the kernel uses, its base is still possible. */
  static const unsigned long places[][2] = MODULES_PLACES;
  for (size_t i = 0; i < sizeof(places) / sizeof(places[0]); i++)
    TH_CHECK(e.est[Q_MODULE_BASE].lo <= places[i][0] &&
             places[i][0] <= e.est[Q_MODULE_BASE].hi);
#endif
#elif MODULES_RELATIVE_TO_PAGE_OFFSET
  /* Derived from the resolved PAGE_OFFSET, which with only this rule running is
   * still its honest top -- so the band is the widest the arch admits, and the
   * containment that matters is that it does not exclude the base the
   * compile-time split implies. */
  TH_CHECK(e.est[Q_MODULE_BASE].lo <= (unsigned long)MODULES_START);
  TH_CHECK(e.est[Q_MODULE_BASE].hi >= (unsigned long)MODULES_START);
#else
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo &&
           e.est[Q_MODULE_BASE].hi == top.hi);
#endif
}

/* Where the arch lists several ranges, a module's address names the one in use:
 * its first address is a floor, and the base itself where the arch puts the
 * region there. */
static void test_module_base_from_the_named_range(void) {
#ifdef MODULES_PLACES
  static const unsigned long places[][2] = MODULES_PLACES;
  const size_t n = sizeof(places) / sizeof(places[0]);
  const rule_fn rules[] = {rule_module_base_bounds};
  struct engine e;

  for (size_t i = 0; i < n; i++) {
    const unsigned long at = places[i][0] + 0x270000ul;
    const int exact = MODULES_BAND_STRENGTH == MOD_BAND_PINNED &&
                      places[i][0] == (unsigned long)MODULES_START;
    /* Both windows: a range the evidence rules out is not the likely one. */
    for (int likely = 0; likely < 2; likely++) {
      engine_init(&e);
      struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, at,
                                    SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
      evidence_add(&e.ev, &m);
      engine_run_full_floored(&e, likely ? CONF_BRUTE : CONF_INFERRED, rules, 1,
                              NULL, 0);
      TH_CHECK(e.est[Q_MODULE_BASE].lo == places[i][0]);
      TH_CHECK(e.est[Q_MODULE_BASE].hi == (exact ? places[i][0] : at));
      TH_CHECK(e.n_conflicts[Q_MODULE_BASE] == 0);
    }
  }

  /* Addresses in two ranges name neither, in whichever order they arrive. The
   * lowest of them still caps the base. */
  const unsigned long lo = places[0][0] + 0x1000ul;
  const unsigned long hi = places[n - 1][0] + 0x1000ul;
  for (int swap = 0; swap < 2; swap++) {
    for (int likely = 0; likely < 2; likely++) {
      engine_init(&e);
      for (int i = 0; i < 2; i++) {
        struct observation m =
            mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, i == swap ? lo : hi,
                   SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
        evidence_add(&e.ev, &m);
      }
      engine_run_full_floored(&e, likely ? CONF_BRUTE : CONF_INFERRED, rules, 1,
                              NULL, 0);
      TH_CHECK(e.est[Q_MODULE_BASE].lo == kasld_module_lowest());
      TH_CHECK(e.est[Q_MODULE_BASE].hi == lo);
      TH_CHECK(e.n_conflicts[Q_MODULE_BASE] == 0);
    }
  }
#endif
}

/* The allocator's own module-base window, and its gate. The named base is the
 * RANDOMIZE_BASE=y placement of MODULES_VADDR, so the rule may only speak once
 * evidence shows the image moved — which proves that option was set. With an
 * unresolved image base it must stay silent, since the module region could be
 * at the =n placement instead and the window would be in the wrong place. */
static void test_module_base_execmem_window(void) {
  struct engine e;
  const rule_fn rules[] = {rule_module_base_execmem_window};

  /* Unresolved image base: inert. */
  engine_init(&e);
  engine_run(&e, rules, 1);
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo &&
           e.est[Q_MODULE_BASE].hi == top.hi);

#if defined(MODULES_BASE_RANDOMIZED)
  /* Image pinned away from the compile-time default: the window applies. */
  engine_init(&e);
  struct observation t =
      mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE,
             (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x2000000ul, LO_SET,
             POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &t);
  const rule_fn pinned[] = {rule_text_pin_from_observation,
                            rule_module_base_execmem_window};
  engine_run(&e, pinned, 2);
  TH_CHECK(e.est[Q_MODULE_BASE].lo >= (unsigned long)MODULES_BASE_RANDOMIZED);
  TH_CHECK(e.est[Q_MODULE_BASE].hi <=
           (unsigned long)MODULES_BASE_RANDOMIZED +
               (unsigned long)MODULES_BASE_RANDOM_SPAN);
#endif
}

/* The inverse of module_text_bound: where the module region is placed relative
 * to the image, a resolved text base derives the module base. Without this the
 * quantity falls back to the raw validation band even with text pinned. */
static void test_module_base_from_text(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top, mtop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  quantities[Q_MODULE_BASE].init_top(&mtop);
  unsigned long floor = top.lo;
#if MODULES_ANCHOR_IS_RUNTIME
  /* The arrangement staged below comes with an image near the top of the
   * address space. One at the quantity's floor belongs to the other
   * arrangement, and the two together are a contradiction. */
  floor = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;
#endif
  unsigned long t = kasld_ceil_text_base(floor + 0x4000000ul);
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, t, LO_SET,
                                POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  /* The arrangement witness, so the derivation runs on every arch the
   * predicate admits. On one whose anchor is a boot-time property the rules
   * decline until it is established, and without this the case below would
   * assert inertness there and stop testing the relation. Inside the gate
   * because the value is a 64-bit address: the predicate admits only 64-bit
   * arches, and outside it the literal is unrepresentable on a 32-bit one. */
#if MODULES_MAY_TRACK_TEXT
  struct observation wit =
      mk_scalar(SF_VIRT_KERNEL_IMAGE_BASE, 0x3FFE0000000ul, CONF_PARSED);
  evidence_add(&e.ev, &wit);
#endif
  const rule_fn rules[] = {rule_text_pin_from_observation,
                           rule_module_base_from_text};
  engine_run(&e, rules, 2);
#if MODULES_MAY_TRACK_TEXT
  /* Narrowed from the band, and capped by the image base -- the region sits
   * below the image on every arch this applies to. */
  TH_CHECK(e.est[Q_MODULE_BASE].lo > mtop.lo ||
           e.est[Q_MODULE_BASE].hi < mtop.hi);
  TH_CHECK(e.est[Q_MODULE_BASE].hi <= t);
  TH_CHECK(e.est[Q_MODULE_BASE].lo <= e.est[Q_MODULE_BASE].hi);
#else
  TH_CHECK(e.est[Q_MODULE_BASE].lo == mtop.lo &&
           e.est[Q_MODULE_BASE].hi == mtop.hi);
#endif
}

/* Where the module region is placed by arithmetic on the VA width alone, a
 * resolved width and page size pin the quantity outright. The width must be the
 * hardware one: an mmap probe measures TASK_SIZE = 1 << min(cpu_vabits,
 * VA_BITS), and feeding a clamped width here would place the region a factor of
 * two too high per clamped bit.
 *
 * The expected addresses are written as literals rather than recomputed from
 * the rule's own expression, so a wrong shift or a wrong page term fails here
 * instead of agreeing with itself. On loongarch /proc/cpuinfo reports the VA
 * width as CPUCFG1.VALEN + 1 while vm_map_base shifts by VALEN, so a reported
 * 48 places the region at -(1 << 47); the 2-page term follows the kernel's page
 * size, not the analysing build's. */
static void test_loongarch64_module_base(void) {
  struct engine e;
  const rule_fn rules[] = {rule_loongarch64_module_base};
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);

#if defined(MODULES_BASE_LOONGARCH64_PCI_IOSIZE)
#if defined(__loongarch64) ||                                                  \
    (defined(__loongarch__) && __loongarch_grlen == 64)
  /* Reported width 48 -> vm_map_base = 0xffff800000000000, + 32 MiB PCI window
   * + 2 pages. Checked at all three page sizes loongarch admits. */
  const struct {
    unsigned long page_bytes;
    unsigned long want;
  } cases[] = {
      {4096ul, 0xffff800002002000ul},
      {16384ul, 0xffff800002008000ul},
      {65536ul, 0xffff800002020000ul},
  };
  for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    engine_init(&e);
    struct observation vb = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
    struct observation ps =
        mk_scalar(SF_PAGE_SIZE, cases[i].page_bytes, CONF_PARSED);
    evidence_add(&e.ev, &vb);
    evidence_add(&e.ev, &ps);
    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_MODULE_BASE].lo == cases[i].want &&
             e.est[Q_MODULE_BASE].hi == cases[i].want);
  }

  /* The page size is a required fact where the region depends on it: without
   * SF_PAGE_SIZE the rule declines rather than assuming the build's own. */
  engine_init(&e);
  struct observation vb_only = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
  evidence_add(&e.ev, &vb_only);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo &&
           e.est[Q_MODULE_BASE].hi == top.hi);
#else
#error                                                                         \
    "MODULES_BASE_LOONGARCH64_PCI_IOSIZE declared with no expected value here"
#endif
#else
  engine_init(&e);
  struct observation vb = mk_scalar(SF_VIRT_ADDR_BITS, 48, CONF_PARSED);
  evidence_add(&e.ev, &vb);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo &&
           e.est[Q_MODULE_BASE].hi == top.hi);
#endif
}

/* ppc64 has no MODULES_VADDR: modules come from vmalloc, whose base is a
 * constant selected by the MMU and the page size, and for the hash MMU and
 * Book3E by the kernel as well. A radix MMU pins the quantity and a hash MMU
 * bounds it. Every branch requires POSITIVE evidence -- Book3E is identified
 * only by printing no MMU line, which a restricted /proc mimics, so it must not
 * be inferred. */
static void test_module_base_ppc64_vmalloc(void) {
  struct engine e;
  const rule_fn rules[] = {rule_module_base_ppc64_vmalloc};
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);

  /* No MMU fact at all: silent, not a Book3E guess. */
  engine_init(&e);
  struct observation ps = mk_scalar(SF_PAGE_SIZE, 4096, CONF_PARSED);
  evidence_add(&e.ev, &ps);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo &&
           e.est[Q_MODULE_BASE].hi == top.hi);

#if defined(MODULES_BASE_PPC64_RADIX)
  /* Radix pins regardless of page size. */
  engine_init(&e);
  struct observation rx =
      mk_scalar(SF_PPC64_MMU_MODE, KASLD_PPC64_MMU_RADIX, CONF_PARSED);
  evidence_add(&e.ev, &rx);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == (unsigned long)MODULES_BASE_PPC64_RADIX &&
           e.est[Q_MODULE_BASE].hi == (unsigned long)MODULES_BASE_PPC64_RADIX);

  /* Hash bounds it by every base a hash kernel of that page size has used, and
   * by every base of either where the page size is not known. */
  const struct observation hs =
      mk_scalar(SF_PPC64_MMU_MODE, KASLD_PPC64_MMU_HASH, CONF_PARSED);
  static const struct {
    unsigned long page, lo;
  } hash[] = {
      {0, MODULES_BASE_PPC64_HASH_4K_16T},
      {4096, MODULES_BASE_PPC64_HASH_4K_16T},
      {65536, MODULES_BASE_PPC64_HASH_64K},
  };
  for (size_t i = 0; i < sizeof(hash) / sizeof(hash[0]); i++) {
    engine_init(&e);
    evidence_add(&e.ev, &hs);
    if (hash[i].page) {
      struct observation p = mk_scalar(SF_PAGE_SIZE, hash[i].page, CONF_PARSED);
      evidence_add(&e.ev, &p);
    }
    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_MODULE_BASE].lo == hash[i].lo);
    TH_CHECK(e.est[Q_MODULE_BASE].hi ==
             (unsigned long)MODULES_BASE_PPC64_HASH_OWN_REGION);
  }
#endif
}

/* Modules come from vmalloc on ppc64, so a source stating where vmalloc starts
 * states the module base, on a hash MMU as well, where the mode only bounds it.
 * An address somewhere in vmalloc states no start. */
static void test_module_base_ppc64_from_vmalloc_start(void) {
#ifdef MODULES_BASE_PPC64_RADIX
  static const unsigned long starts[] = {
      MODULES_BASE_PPC64_HASH_4K_16T, MODULES_BASE_PPC64_HASH_4K,
      MODULES_BASE_PPC64_HASH_64K, MODULES_BASE_PPC64_HASH_OWN_REGION};
  const rule_fn rules[] = {rule_module_base_ppc64_vmalloc,
                           rule_module_base_bounds};
  const struct observation hs =
      mk_scalar(SF_PPC64_MMU_MODE, KASLD_PPC64_MMU_HASH, CONF_PARSED);
  struct engine e;

  for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) {
    for (int with_mode = 0; with_mode < 2; with_mode++) {
      engine_init(&e);
      struct observation v = mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, starts[i],
                                    LO_SET, POS_BASE, CONF_PARSED);
      evidence_add(&e.ev, &v);
      if (with_mode)
        evidence_add(&e.ev, &hs);
      engine_run(&e, rules, 2);
      TH_CHECK(e.est[Q_MODULE_BASE].lo == starts[i]);
      TH_CHECK(e.est[Q_MODULE_BASE].hi == starts[i]);
      TH_CHECK(e.est[Q_MODULE_BASE].lo_conf == CONF_PARSED);
    }
  }

  engine_init(&e);
  struct observation in =
      mk_obs(KASLD_TYPE_VIRT, REGION_VMALLOC, starts[1] + 0x270000ul,
             SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &in);
  evidence_add(&e.ev, &hs);
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_MODULE_BASE].lo ==
           (unsigned long)MODULES_BASE_PPC64_HASH_4K_16T);
  TH_CHECK(e.est[Q_MODULE_BASE].hi ==
           (unsigned long)MODULES_BASE_PPC64_HASH_OWN_REGION);
#endif
}

/* The ranges ppc64 kernels have put modules in are disjoint, so a module's
 * address names the base, whatever else is known. */
static void test_module_base_ppc64_from_an_address(void) {
#ifdef MODULES_BASE_PPC64_RADIX
  static const unsigned long places[][2] = MODULES_PLACES;
  const rule_fn rules[] = {rule_module_base_ppc64_vmalloc};
  const struct observation hs =
      mk_scalar(SF_PPC64_MMU_MODE, KASLD_PPC64_MMU_HASH, CONF_PARSED);
  struct engine e;

  for (size_t i = 0; i < sizeof(places) / sizeof(places[0]); i++) {
    const unsigned long base = places[i][0], last = places[i][1];
    const unsigned long at[] = {base, base + 0x270000ul, last};
    for (size_t j = 0; j < sizeof(at) / sizeof(at[0]); j++) {
      engine_init(&e);
      struct observation m = mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, at[j],
                                    SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
      evidence_add(&e.ev, &m);
      if (j == 1)
        evidence_add(&e.ev, &hs);
      engine_run(&e, rules, 1);
      TH_CHECK(e.est[Q_MODULE_BASE].lo == base);
      TH_CHECK(e.est[Q_MODULE_BASE].hi == base);
    }
  }

  /* An address that only fell in a range may be the linear map's. */
  struct estimate top;
  quantities[Q_MODULE_BASE].init_top(&top);
  engine_init(&e);
  struct observation band =
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE_BAND, places[1][0] + 0x270000ul,
             SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &band);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo == top.lo);
  TH_CHECK(e.est[Q_MODULE_BASE].hi == top.hi);

  /* A kernel uses one range, so addresses in two settle nothing, and what the
   * MMU says still stands. */
  engine_init(&e);
  for (size_t i = 1; i < 3; i++) {
    struct observation m =
        mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, places[i][0] + 0x1000ul,
               SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
    evidence_add(&e.ev, &m);
  }
  evidence_add(&e.ev, &hs);
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_MODULE_BASE].lo ==
           (unsigned long)MODULES_BASE_PPC64_HASH_4K_16T);
  TH_CHECK(e.est[Q_MODULE_BASE].hi ==
           (unsigned long)MODULES_BASE_PPC64_HASH_OWN_REGION);
#endif
}

/* text_pin_from_observation (declared above): a POS_BASE VIRT/KERNEL_TEXT
 * observation pins Q_VIRT_IMAGE_BASE; a POS_BASE PHYS/KERNEL_TEXT observation
 * pins Q_PHYS_IMAGE_BASE. Arch-independent. */
static void test_text_pin_from_observation_virt(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long stext = top.lo + 0x2680000ul; /* inside the window */
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, stext,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_text_pin_from_observation};
  engine_run(&e, rules, 1);
  /* A KERNEL_TEXT witness is _stext, which determines the image base only where
   * the linker fixes the head gap. Where the sound edges differ -- arm32 aligns
   * _stext up to a section boundary, mips reserves its fill only under one
   * config -- the witness bounds the base instead, and asserting a pin here
   * would be asserting the very over-narrowing the range exists to stop.
   *
   * The edges are STEXT_OFFSET_MIN/_MAX. STEXT_OFFSET is the likely gap and has
   * no business bounding a guaranteed window; asserting against it here would
   * let a rule that read the estimate pass. */
  if (STEXT_GAP_EXACT) {
    unsigned long base = kasld_image_base_from(stext, 1);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == base);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == base);
  } else if (STEXT_GAP_BOUNDED) {
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo ==
             stext - (unsigned long)STEXT_OFFSET_MAX);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
             stext - (unsigned long)STEXT_OFFSET_MIN);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo < e.est[Q_VIRT_IMAGE_BASE].hi);
  } else {
    /* Unbounded: the witness gives the upper edge only, and the lower edge is
     * left where the quantity's own top put it. */
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi ==
             stext - (unsigned long)STEXT_OFFSET_MIN);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  }
}

static void test_text_pin_from_observation_phys(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  unsigned long ptext = top.lo + 0x2660000ul;
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, ptext,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_text_pin_from_observation};
  engine_run(&e, rules, 1);
  /* Same on the physical axis: a pin where the gap is exact, a bound where it
   * is a range. */
  if (STEXT_GAP_EXACT) {
    unsigned long pbase = kasld_image_base_from(ptext, 1);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == pbase);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == pbase);
  } else if (STEXT_GAP_BOUNDED) {
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo ==
             ptext - (unsigned long)STEXT_OFFSET_MAX);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
             ptext - (unsigned long)STEXT_OFFSET_MIN);
  } else {
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi ==
             ptext - (unsigned long)STEXT_OFFSET_MIN);
  }
}

static void test_text_pin_from_observation_kernel_image_region(void) {
  /* REGION_KERNEL_IMAGE qualifies just like REGION_KERNEL_TEXT. */
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long stext = top.lo + 0x800000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, stext,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_text_pin_from_observation};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == stext);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == stext);
}

static void test_text_pin_from_observation_pos_interior_inert(void) {
  /* POS_INTERIOR is not a base witness — rule must not pin. */
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  unsigned long sample = top.lo + 0x100000ul;
  struct observation o = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, sample,
                                LO_SET | SAMPLE_SET, POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_text_pin_from_observation};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo); /* unchanged */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
}

static void test_text_pin_from_observation_data_region_ignored(void) {
  /* REGION_KERNEL_DATA / KERNEL_BSS iomem entries are not text bases. */
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  unsigned long data_lo = top.lo + 0x3530000ul;
  struct observation o = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_DATA, data_lo,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &o);
  const rule_fn rules[] = {rule_text_pin_from_observation};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == top.lo); /* unchanged */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi);
}

static void test_text_pin_from_observation_no_obs_inert(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  const rule_fn rules[] = {rule_text_pin_from_observation};
  engine_run(&e, rules, 1);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == top.hi);
}

/* text_base_coupling_synth: on TEXT_TRACKS_DIRECTMAP arches with
 * Q_PAGE_OFFSET pinned, propagates each text-base side onto the other.
 * Inert on decoupled arches (asserts a no-op on the host build path), and on a
 * coupled one whose linear map is anchored at the image's own load address. */
#define COUPLING_PROJECTS                                                      \
  (TEXT_TRACKS_DIRECTMAP && PAGE_OFFSET_INVARIANT && PVS_HAS_ANCHOR)

/* rule_page_offset_invariant_pin prototype already declared above. */

static void test_text_base_coupling_synth_virt_to_phys(void) {
  /* Pin Q_VIRT_IMAGE_BASE via text_pin_from_observation, pin Q_PAGE_OFFSET
   * via page_offset_invariant_pin, and assert Q_PHYS_IMAGE_BASE is now
   * narrowed by the coupling. */
  struct engine e;
  engine_init(&e);
  struct estimate vtop, ptop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  /* Pick a vtext known to be inside the arch's KASLR window. */
  unsigned long vtext = vtop.lo + 0x2680000ul;
  struct observation v = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, vtext,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &v);
  /* The architectures whose linear map is anchored on the base of DRAM need one
   * observed. It is at PHYS_OFFSET so the assertions below hold on both kinds
   * of anchor. */
  struct observation dram =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, (unsigned long)PHYS_OFFSET,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &dram);
  const rule_fn rules[] = {rule_page_offset_invariant_pin,
                           rule_text_pin_from_observation,
                           rule_text_base_coupling_synth};
  engine_run(&e, rules, 3);
#if COUPLING_PROJECTS
  /* The physical window is the virtual one moved by the map's offset, whatever
   * width the witness left the virtual one. */
  const unsigned long delta =
      po_lo(&e.est[Q_PAGE_OFFSET]) - (unsigned long)PHYS_OFFSET;
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == e.est[Q_VIRT_IMAGE_BASE].lo - delta);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == e.est[Q_VIRT_IMAGE_BASE].hi - delta);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi < ptop.hi);
#else
  /* Inert on decoupled or non-invariant-PAGE_OFFSET arches, and where the
   * linear map is anchored at the image's own load address.
   * The host build is x86_64 (decoupled), so this is the actively-tested
   * branch. */
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ptop.lo);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ptop.hi);
#endif
}

static void test_text_base_coupling_synth_phys_to_virt(void) {
  struct engine e;
  engine_init(&e);
  struct estimate vtop, ptop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  unsigned long ptext = ptop.lo + 0x2660000ul;
  struct observation p = mk_obs(KASLD_TYPE_PHYS, REGION_KERNEL_TEXT, ptext,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &p);
  /* DRAM base for the coupling anchor; see the virt_to_phys test above. */
  struct observation dram =
      mk_obs(KASLD_TYPE_PHYS, REGION_RAM, (unsigned long)PHYS_OFFSET,
             LO_SET | SAMPLE_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &dram);
  const rule_fn rules[] = {rule_page_offset_invariant_pin,
                           rule_text_pin_from_observation,
                           rule_text_base_coupling_synth};
  engine_run(&e, rules, 3);
#if COUPLING_PROJECTS
  const unsigned long delta =
      po_lo(&e.est[Q_PAGE_OFFSET]) - (unsigned long)PHYS_OFFSET;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == e.est[Q_PHYS_IMAGE_BASE].lo + delta);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == e.est[Q_PHYS_IMAGE_BASE].hi + delta);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi < vtop.hi);
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == vtop.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
#endif
}

/* A _text known in one address space is known in the other, to the byte. Stated
 * with each kernel's own default addresses rather than the header's macros. */
static void test_text_base_coupling_synth_exact(void) {
#if defined(__powerpc64__) || defined(__loongarch64) ||                        \
    (defined(__loongarch__) && __loongarch_grlen == 64)
#if defined(__powerpc64__)
  /* Loaded at the bottom of memory: physical 0 is an answer, not an absence. */
  const unsigned long vtext = 0xc000000000000000ul, ptext = 0ul;
#else
  const unsigned long vtext = 0x9000000000200000ul, ptext = 0x200000ul;
#endif
  const rule_fn rules[] = {rule_page_offset_invariant_pin,
                           rule_text_pin_from_observation,
                           rule_text_base_coupling_synth};
  for (int from_virt = 0; from_virt <= 1; from_virt++) {
    struct engine e;
    engine_init(&e);
    struct observation o = mk_obs(
        from_virt ? KASLD_TYPE_VIRT : KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE,
        from_virt ? vtext : ptext, LO_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &o);
    engine_run(&e, rules, 3);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == vtext);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtext);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ptext);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ptext);
  }
#endif
}

static void test_text_base_coupling_synth_no_page_offset_pin_inert(void) {
  /* Without a pinned Q_PAGE_OFFSET the rule cannot project anything, even when
   * virt text is pinned. Not askable of an architecture that admits exactly one
   * base: there Q_PAGE_OFFSET is resolved by its own honest top, before any
   * rule runs, so "not pinned" is not a state the engine can be in. */
  if (po_is_fixed())
    return;
  struct engine e;
  engine_init(&e);
  struct estimate ptop;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  unsigned long vtext =
      (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG + 0x800000ul;
  struct observation v = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, vtext,
                                LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &v);
  /* Note: NOT including page_offset_invariant_pin. */
  const rule_fn rules[] = {rule_text_pin_from_observation,
                           rule_text_base_coupling_synth};
  engine_run(&e, rules, 2);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ptop.lo);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ptop.hi);
}

static void test_text_base_coupling_synth_no_obs_soundness(void) {
  /* With no observations the rule either declines, where the linear map's
   * anchor is an observed DRAM base, or projects one honest top onto the other,
   * where the anchor is a constant. Neither may resolve a quantity to bottom.
   */
  struct engine e;
  engine_init(&e);
  struct estimate vtop, ptop;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&vtop);
  quantities[Q_PHYS_IMAGE_BASE].init_top(&ptop);
  const rule_fn rules[] = {rule_page_offset_invariant_pin,
                           rule_text_base_coupling_synth};
  engine_run(&e, rules, 2);
  /* Either side is allowed to narrow (when coupled), but neither may go
   * bottom and the resulting range must remain valid (lo <= hi). */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= e.est[Q_VIRT_IMAGE_BASE].hi);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo <= e.est[Q_PHYS_IMAGE_BASE].hi);
#if !COUPLING_PROJECTS
  /* Where the rule does not project, estimates stay at their honest tops. */
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == vtop.lo);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi == vtop.hi);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == ptop.lo);
  TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == ptop.hi);
#endif
}

/* ppc32 (BookE model): SF_PHYS_MEMTOTAL above the KASLR-enable threshold caps
 * the text ceiling. Assert it narrowed (exact ceiling is arch-macro-derived).
 */
static void test_ppc32_phys_ceiling(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  struct observation m =
      mk_scalar(SF_PHYS_MEMTOTAL, 0x40000000ul, CONF_PARSED); /* 1 GiB */
  evidence_add(&e.ev, &m);
  const rule_fn rules[] = {rule_ppc32_phys_ceiling};
  engine_run(&e, rules, 1);
#if defined(__powerpc__) && !defined(__powerpc64__)
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo >= top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi <= top.hi); /* narrowed-or-equal */
  /* The ceiling is a PHYSICAL span carried into virtual space, so it must land
   * at or above the highest linear-map base the target could have — an
   * unrandomised kernel already sits there, and no ceiling below it can be
   * right. Deriving it from the architecture's text FLOOR instead satisfies
   * this only while the architecture admits a single base; the moment it admits
   * more, the ceiling drops by the width of the bracket and the guaranteed
   * window excludes the true text base. Inert as a discriminator today, since
   * ppc32's floor and its highest base coincide — it exists to bite whoever
   * widens that bracket. */
  unsigned long po_lo = 0, po_hi = 0;
  quantity_window(Q_PAGE_OFFSET, &e.est[Q_PAGE_OFFSET], &po_lo, &po_hi);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= po_hi);
#else
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo == top.lo &&
           e.est[Q_VIRT_IMAGE_BASE].hi == top.hi); /* inert */
#endif
}

/* REGRESSION (ppc32): the amount of RAM bounds the image base only by the image
 * having to fit in it. The 85xx randomizer's range is where the base usually
 * is, not where it must be: its retry can land above 512 MiB, and a relocatable
 * kernel on a machine too small to randomize still runs from wherever it was
 * loaded. Both must stay inside the guaranteed window, and the likely window
 * keeps the usual range. */
static void test_ppc32_ram_bounds_are_not_placement_limits(void) {
#if defined(__powerpc__) && !defined(__powerpc64__)
  static const struct {
    unsigned long ram, base_off, likely_off;
  } cases[] = {
      {0x40000000ul, 0x2c000000ul, 0x20000000ul}, /* 1 GiB, base at 704 MiB */
      {0x02000000ul, 0x00100000ul, 0ul},          /* 32 MiB, base at 1 MiB */
  };
  const rule_fn rules[] = {rule_ppc32_phys_ceiling};
  const unsigned long po = (unsigned long)PAGE_OFFSET;

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation pfn =
        mk_scalar(SF_PHYS_MAX_PFN, cases[i].ram / 0x1000ul, CONF_PARSED);
    struct observation page = mk_scalar(SF_PAGE_SIZE, 0x1000ul, CONF_PARSED);
    evidence_add(&e.ev, &pfn);
    evidence_add(&e.ev, &page);

    engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= po + cases[i].base_off);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi >= po + cases[i].base_off);
    /* The image still has to fit below the top of RAM. Compared as an offset:
     * 1 GiB above the linear-map base is past the end of the address space. */
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi - po < cases[i].ram);

    engine_run(&e, rules, 1);
    TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi <= po + cases[i].likely_off);
  }
#endif
}

/* arm64's VA_BITS constants must agree with each other. The probe walks
 * VA_BITS_CANDIDATES directly, so the ladder cannot drift from the set — but
 * the validator's pre-resolution ceiling is a separate constant, and it is only
 * meaningful if it names a width the architecture actually admits. A value
 * outside the set would draw the accepting band at a boundary no kernel has,
 * silently, and nothing else would notice. */
static void test_arm64_va_bits_constants_agree(void) {
#if defined(__aarch64__)
  static const unsigned long cands[] = VA_BITS_CANDIDATES;
  const int n = (int)(sizeof(cands) / sizeof(cands[0]));
  int found = 0, sorted = 1;
  for (int i = 0; i < n; i++) {
    if (cands[i] == (unsigned long)ARM64_VA_BITS_VALIDATE_MIN)
      found = 1;
    if (i && cands[i] <= cands[i - 1])
      sorted = 0;
  }
  TH_CHECK(found);  /* the validator ceiling names a real width */
  TH_CHECK(sorted); /* smallest first, no duplicates — the probe walks it in
                     * reverse and relies on that order */
  /* The knob is a filter, not a support boundary: it may sit above the smallest
   * candidate, and today it deliberately does. Assert the direction only. */
  TH_CHECK((unsigned long)ARM64_VA_BITS_VALIDATE_MIN >= cands[0]);
#endif
}

/* riscv64 non-EFI: a PHYS DRAM-base leak + EFI-absent pins the physical text
 * base to pdram_lo + RISCV_PHYS_LOAD_OFFSET + IMAGE_BASE_OFFSET — the OpenSBI
 * firmware placement (2 MiB) plus the .head.text length (0x2000), which lands
 * the pin at phys `_stext`. Omitting IMAGE_BASE_OFFSET would land it 0x2000
 * below the iomem "Kernel code" entry, excluding the true phys text base. */
__attribute__((unused)) static void test_riscv64_non_efi_phys_base(void) {
#if defined(KERNEL_PHYS_DEFAULT)
  static const unsigned long drams[] = {0ul, 0x40000000ul, 0x80000000ul};
  for (int i = 0; i < 3; i++) {
    struct engine e;
    engine_init(&e);
    struct estimate top;
    quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
    struct observation efi = mk_scalar(SF_EFI_PRESENT, 0ul, CONF_PARSED);
    struct observation ram = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, drams[i],
                                    LO_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &efi);
    evidence_add(&e.ev, &ram);
    const rule_fn rules[] = {rule_riscv64_non_efi_phys_base};
    engine_run(&e, rules, 1);
#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
    unsigned long expect = drams[i] + 0x202000ul;
    /* LIKELY (all signals): the OpenSBI-default convention pins the base. */
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == expect);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == expect);

    /* GUARANTEED (sound floor): the convention is CONF_HEURISTIC, below the
     * floor, so it does NOT pin — the quantity stays at its honest top (a
     * non-default firmware placement is not excluded). */
    engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
#endif
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].lo == top.lo);
    TH_CHECK(e.est[Q_PHYS_IMAGE_BASE].hi == top.hi); /* inert elsewhere */
  }
#endif
}

/* Test helper: LOWER-bound Q_PAGE_OFFSET from a REGION_PAGE_OFFSET base
 * observation (C_LOWER_BOUND). This mirrors how the real CONFIG_PAGE_OFFSET
 * landmark resolves (`pos=base` => lo only): the resolved estimate is
 * [value, top], lo == value but NOT pinned. The legacy branch of
 * rule_riscv64_text_base must fire on the lower bound, not a full pin — a
 * pin-only test masked a 128 GiB-high mispin on real hardware.
 * Guarded: its sole user (test_riscv64_text_base_legacy) is riscv64-only, so
 * elsewhere it would be an unused static. */
#if defined(__riscv) && __riscv_xlen == 64
static int rule_lobound_page_offset(const struct evidence_set *ev,
                                    const struct estimate *est,
                                    struct constraint *out, int out_max) {
  (void)est;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->region != REGION_PAGE_OFFSET || !HAS_LO(o))
      continue;
    if (out_max < 1)
      return 0;
    memset(&out[0], 0, sizeof(out[0]));
    out[0].q = Q_PAGE_OFFSET;
    out[0].op = C_LOWER_BOUND;
    out[0].value = o->lo;
    out[0].conf = o->conf;
    out[0].derived_from[0] = o->id;
    out[0].lineage_count = 1;
    snprintf(out[0].origin, ORIGIN_LEN, "lobound_page_offset");
    return 1;
  }
  return 0;
}
#endif

/* riscv64_text_base, LEGACY layout: PAGE_OFFSET resolved (as a LOWER bound, the
 * realistic CONFIG_PAGE_OFFSET shape) to the MAXPHYSMEM_128GB value => text in
 * the linear map. The rule emits a SOUND lower bound (PAGE_OFFSET + head) and
 * must NOT pin to the modern KERNEL_LINK default (the bug this fixes pinned
 * 128 GiB high). The resolved window contains a legacy _stext. */
__attribute__((unused)) static void test_riscv64_text_base_legacy(void) {
  /* Whole body guarded: the 64-bit PAGE_OFFSET literals overflow a 32-bit
   * unsigned long, and the rule is riscv64-only anyway. */
#if defined(__riscv) && __riscv_xlen == 64
  struct engine e;
  engine_init(&e);
  unsigned long legacy_po = (unsigned long)RISCV_LEGACY_PAGE_OFFSET;
  struct observation po = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, legacy_po,
                                 LO_SET, POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &po);
  /* KASLR-disabled signal MUST be present — it is on a legacy kernel, and it is
   * what the modern branch keys on. Without it the modern branch never runs and
   * the test can't catch the fixpoint-ordering bug (a premature modern C_EQUALS
   * emitted in the pass before PAGE_OFFSET resolves to legacy). */
  struct observation sig = mk_scalar(SF_VIRT_KASLR_DISABLED, 1ul, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  /* A leaked module-region address ~2 GiB below text — module_text_bound must
   * tighten the upper edge to a usable window. Its sanity floor must admit a
   * legacy-region bound (the WIDE min), or the window stays uselessly wide. */
  unsigned long vmod = legacy_po - 0x7f6de000ul; /* ~just under 2 GiB below */
  struct observation mod =
      /* REGION_MODULE: a real module leak, which is what proc_modules and
         sysfs_module_sections emit. module_text_bound requires structural
         provenance -- a range-classified address must not move a text base. */
      mk_obs(KASLD_TYPE_VIRT, REGION_MODULE, vmod, LO_SET | SAMPLE_SET,
             POS_INTERIOR, CONF_PARSED);
  evidence_add(&e.ev, &mod);
  const rule_fn rules[] = {rule_lobound_page_offset, rule_riscv64_text_base,
                           rule_module_text_bound};
  engine_run(&e, rules, 3);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) ==
           legacy_po); /* resolved to the legacy value */
  int floor_found = 0, modern_pin = 0;
  unsigned long want_floor = (unsigned long)RISCV_LEGACY_PAGE_OFFSET +
                             (unsigned long)IMAGE_BASE_OFFSET;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q != Q_VIRT_IMAGE_BASE)
      continue;
    if (c->op == C_LOWER_BOUND && c->value == want_floor)
      floor_found = 1;
    if (c->op == C_EQUALS &&
        c->value == (unsigned long)KERNEL_VIRT_TEXT_DEFAULT)
      modern_pin = 1;
  }
  TH_CHECK(floor_found); /* legacy floor emitted */
  TH_CHECK(!modern_pin); /* did NOT pin to the wrong modern default */
  /* The resolved window contains a legacy _stext (PAGE_OFFSET + load offset)
   * AND is tight: module_text_bound caps the upper edge near PAGE_OFFSET, not
   * at the far modern KASLR ceiling. */
  unsigned long legacy_truth = legacy_po + 0x229000ul;
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].lo <= legacy_truth &&
           legacy_truth <= e.est[Q_VIRT_IMAGE_BASE].hi);
  TH_CHECK(e.est[Q_VIRT_IMAGE_BASE].hi < legacy_po + 0x40000000ul); /* tight */
#endif
}

/* riscv64_text_base, MODERN layout: KASLR reported off and PAGE_OFFSET resolved
 * strictly below the legacy value => pin to the compile-time KERNEL_LINK
 * default (the contract the generic virt_kaslr_disabled_pin provided, now
 * scoped to the correct layout). The modern branch only fires once PAGE_OFFSET
 * is resolved below legacy, so the test must establish that (a modern sv39
 * PAGE_OFFSET). */
__attribute__((unused)) static void test_riscv64_text_base_modern(void) {
#if defined(__riscv) && __riscv_xlen == 64
  struct engine e;
  engine_init(&e);
  struct observation sig = mk_scalar(SF_VIRT_KASLR_DISABLED, 1ul, CONF_PARSED);
  evidence_add(&e.ev, &sig);
  /* Modern sv39 PAGE_OFFSET (0xffffffd8...) — upper-bounds Q_PAGE_OFFSET below
   * the legacy value, which is what the modern branch's ordering guard waits
   * for. cap_page_offset turns the REGION_PAGE_OFFSET landmark into the bound.
   */
  struct observation po =
      mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, 0xffffffd800000000ul, LO_SET,
             POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &po);
  const rule_fn rules[] = {rule_cap_page_offset, rule_riscv64_text_base};
  engine_run(&e, rules, 2);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) <
           (unsigned long)RISCV_LEGACY_PAGE_OFFSET);
  int pinned = 0;
  for (int i = 0; i < e.n_constraints; i++) {
    const struct constraint *c = &e.constraints[i];
    if (c->q == Q_VIRT_IMAGE_BASE && c->op == C_EQUALS &&
        c->value == (unsigned long)KERNEL_VIRT_TEXT_DEFAULT) {
      pinned = 1;
      /* The default is an assumed standard-config value, so even from a PARSED
       * disabled signal the pin is emitted at CONF_INFERRED — a real text leak
       * then outranks it by confidence. */
      TH_CHECK(c->conf == CONF_INFERRED);
    }
  }
  TH_CHECK(pinned); /* modern: pins to the compile-time default */
#endif
}

/* riscv64_text_base with nothing said about KASLR: a PAGE_OFFSET known to be
 * chosen at boot puts the text at KERNEL_LINK_ADDR or above. One that can still
 * be a compile-time value leaves the text where an older kernel has it. */
__attribute__((unused)) static void test_riscv64_text_base_floor(void) {
#if defined(__riscv) && __riscv_xlen == 64
  static const struct {
    unsigned long po_top;
    int floor;
  } k[] = {
      {0xff60000000000000ul, 1}, {0xffffaf8000000000ul, 1},
      {0xffffffd600000000ul, 1}, {0xffffffd800000000ul, 1},
      {0xffffffdffffffffful, 1}, {0xffffffe000000000ul, 0},
      {0xffffffff80000000ul, 0},
  };
  const rule_fn rules[] = {rule_cap_page_offset, rule_riscv64_text_base};
  struct estimate top;
  quantities[Q_VIRT_IMAGE_BASE].init_top(&top);
  for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation po = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET,
                                   k[i].po_top, LO_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &po);
    engine_run(&e, rules, 2);
    const struct estimate *vt = &e.est[Q_VIRT_IMAGE_BASE];
    TH_CHECK(vt->lo == (k[i].floor ? (unsigned long)KERNEL_LINK_ADDR : top.lo));
    TH_CHECK(vt->hi == top.hi);
    if (k[i].floor)
      TH_CHECK(vt->lo_conf == CONF_INFERRED);
  }
#endif
}

/* riscv64_text_base says no more than the PAGE_OFFSET edge that selected its
 * branch: evidence below the sound floor cannot come out of it above one. */
__attribute__((unused)) static void test_riscv64_text_base_confidence(void) {
#if defined(__riscv) && __riscv_xlen == 64
  static const struct {
    unsigned long po;
    int claims;
  } cases[] = {{0xffffffd800000000ul, 2}, {0xffffffe000000000ul, 1}};
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct engine e;
    engine_init(&e);
    struct observation sig =
        mk_scalar(SF_VIRT_KASLR_DISABLED, 1ul, CONF_PARSED);
    evidence_add(&e.ev, &sig);
    struct observation po =
        mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, cases[i].po, LO_SET,
               POS_BASE, CONF_HEURISTIC);
    evidence_add(&e.ev, &po);
    const rule_fn rules[] = {rule_page_offset_from_landmark};
    engine_run(&e, rules, 1);
    struct constraint out[2];
    TH_CHECK(rule_riscv64_text_base(&e.ev, e.est, out, 2) == cases[i].claims);
    TH_CHECK(out[0].op == C_LOWER_BOUND);
    TH_CHECK(cases[i].claims == 1 || out[1].op == C_EQUALS);
    for (int j = 0; j < cases[i].claims; j++)
      TH_CHECK(out[j].conf == CONF_HEURISTIC);
    /* With room for one claim, the bound is the one made. */
    TH_CHECK(rule_riscv64_text_base(&e.ev, e.est, out, 1) == 1);
    TH_CHECK(out[0].op == C_LOWER_BOUND);
  }
#endif
}

/* riscv64_page_offset_layout: what each piece of evidence says about the
 * direct-map base, and with what confidence. */
__attribute__((unused)) static void test_riscv64_page_offset_layout(void) {
  struct engine e;
  struct constraint out[16];
#if defined(__riscv) && __riscv_xlen == 64
  /* What the rule says of any riscv64 kernel, before the rest. */
  const int unknown = 7;
  const unsigned long top = 0xffffffd800000000ul;
  const struct {
    enum kasld_scalar_fact fact;
    unsigned long value;
    enum kasld_confidence conf;
    int n; /* constraints expected */
    enum constraint_op op;
    unsigned long bound; /* the last constraint's value */
    enum kasld_confidence said;
  } cases[] = {
      /* The kernel's own base, from the config, as trusted as the config is. */
      {SF_VIRT_CONFIG_PAGE_OFFSET, 0xffffffe000000000ul, CONF_PARSED, 1,
       C_EQUALS, 0xffffffe000000000ul, CONF_PARSED},
      {SF_VIRT_CONFIG_PAGE_OFFSET, 0xffffffff80000000ul, CONF_PARSED, 1,
       C_EQUALS, 0xffffffff80000000ul, CONF_PARSED},
      {SF_VIRT_CONFIG_PAGE_OFFSET, 0xffffffe000000000ul, CONF_HEURISTIC, 1,
       C_EQUALS, 0xffffffe000000000ul, CONF_HEURISTIC},
      /* The widest mode's base: the running one is above it. */
      {SF_VIRT_CONFIG_PAGE_OFFSET, 0xff60000000000000ul, CONF_PARSED, 2,
       C_UPPER_BOUND, top, CONF_PARSED},
      {SF_VIRT_CONFIG_PAGE_OFFSET, 0xffffaf8000000000ul, CONF_PARSED, 2,
       C_UPPER_BOUND, top, CONF_PARSED},
      /* A no-MMU kernel's physical address. */
      {SF_VIRT_CONFIG_PAGE_OFFSET, 0x80000000ul, CONF_PARSED, 0, C_EQUALS, 0,
       CONF_UNKNOWN},
      /* The option went after SV39 moved down, and no mode is above that. */
      {SF_CONFIG_NO_PAGE_OFFSET, 1ul, CONF_PARSED, 1, C_UPPER_BOUND,
       0xffffffd600000000ul, CONF_INFERRED},
      {SF_CONFIG_NO_PAGE_OFFSET, 1ul, CONF_HEURISTIC, 1, C_UPPER_BOUND,
       0xffffffd600000000ul, CONF_HEURISTIC},
      /* The slide needs the layout that chooses its base at boot. */
      {SF_KASLR_COMPILED_IN, 1ul, CONF_PARSED, 1, C_UPPER_BOUND, top,
       CONF_INFERRED},
      {SF_KASLR_COMPILED_IN, 1ul, CONF_HEURISTIC, 1, C_UPPER_BOUND, top,
       CONF_HEURISTIC},
      /* meminfo, as real systems print it, never above the sound floor. */
      {SF_VMALLOC_TOTAL, 67108863ul * 1024ul, CONF_PARSED, 1, C_EQUALS,
       0xffffffe000000000ul, CONF_HEURISTIC},
      {SF_VMALLOC_TOTAL, 1048575ul * 1024ul, CONF_PARSED, 1, C_EQUALS,
       0xffffffff80000000ul, CONF_HEURISTIC},
      {SF_VMALLOC_TOTAL, 67108864ul * 1024ul, CONF_PARSED, 1, C_UPPER_BOUND,
       top, CONF_HEURISTIC},
      {SF_VMALLOC_TOTAL, 34359738368ul * 1024ul, CONF_PARSED, 1, C_UPPER_BOUND,
       top, CONF_HEURISTIC},
      /* A total no layout produces. */
      {SF_VMALLOC_TOTAL, 67108862ul * 1024ul, CONF_PARSED, 0, C_EQUALS, 0,
       CONF_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    engine_init(&e);
    struct observation o =
        mk_scalar(cases[i].fact, cases[i].value, cases[i].conf);
    evidence_add(&e.ev, &o);
    int n = rule_riscv64_page_offset_layout(&e.ev, e.est, out, 16);
    TH_CHECK(n == unknown + cases[i].n);
    if (cases[i].n < 1)
      continue;
    TH_CHECK(out[n - 1].q == Q_PAGE_OFFSET);
    TH_CHECK(out[n - 1].op == cases[i].op);
    TH_CHECK(out[n - 1].value == cases[i].bound);
    TH_CHECK(out[n - 1].conf == cases[i].said);
    TH_CHECK(out[n - 1].lineage_count == 1);
    if (cases[i].n == 2) {
      TH_CHECK(out[n - 2].op == C_LOWER_BOUND);
      TH_CHECK(out[n - 2].value == cases[i].value);
      /* One slot takes the lower bound, never an exact value. */
      TH_CHECK(rule_riscv64_page_offset_layout(&e.ev, e.est, out, 1) == 1);
      TH_CHECK(out[0].op == C_LOWER_BOUND);
    }
    TH_CHECK(rule_riscv64_page_offset_layout(&e.ev, e.est, out, 0) == 0);
  }

  /* The paging mode: one base each for SV48 and SV57 and four for SV39, as
   * trusted as the width and never above inferred. */
  static const struct {
    unsigned long bits;
    int n_bases;
    unsigned long bases[4];
  } modes[] = {{48ul, 1, {0xffffaf8000000000ul}},
               {57ul, 1, {0xff60000000000000ul}},
               {39ul,
                4,
                {0xffffffd600000000ul, 0xffffffd800000000ul,
                 0xffffffe000000000ul, 0xffffffff80000000ul}}};
  for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++)
    for (int weak = 0; weak < 2; weak++) {
      engine_init(&e);
      resolve_finset(&e.est[Q_VA_BITS], modes[i].bits);
      e.est[Q_VA_BITS].lo_conf = weak ? CONF_HEURISTIC : CONF_PARSED;
      e.est[Q_VA_BITS].lo_binding = 55;
      const enum kasld_confidence said = weak ? CONF_HEURISTIC : CONF_INFERRED;
      const int n = rule_riscv64_page_offset_layout(&e.ev, e.est, out, 16);
      TH_CHECK(n == modes[i].n_bases + 1);
      TH_CHECK(leaves_only(out, n, said, modes[i].bases, modes[i].n_bases));
      for (int k = 0; k < n; k++) {
        TH_CHECK(out[k].q == Q_PAGE_OFFSET && out[k].conf == said);
        TH_CHECK(out[k].lineage_count == 1 && out[k].derived_from[0] == 55);
      }
      TH_CHECK(rule_riscv64_page_offset_layout(&e.ev, e.est, out, 0) == 0);
    }
  /* No width known: one of the six. */
  const unsigned long every[] = {0xff60000000000000ul, 0xffffaf8000000000ul,
                                 0xffffffd600000000ul, 0xffffffd800000000ul,
                                 0xffffffe000000000ul, 0xffffffff80000000ul};
  engine_init(&e);
  TH_CHECK(rule_riscv64_page_offset_layout(&e.ev, e.est, out, 16) == unknown);
  TH_CHECK(leaves_only(out, unknown, CONF_INFERRED, every, 6));
  /* A base that is not one of them, where the config states it. */
  const rule_fn rules[] = {rule_riscv64_page_offset_layout};
  const unsigned long unlisted = 0xffffffe800000000ul;
  engine_init(&e);
  struct observation o =
      mk_scalar(SF_VIRT_CONFIG_PAGE_OFFSET, unlisted, CONF_PARSED);
  evidence_add(&e.ev, &o);
  engine_run_full_floored(&e, CONF_INFERRED, rules, 1, NULL, 0);
  TH_CHECK(po_lo(&e.est[Q_PAGE_OFFSET]) == unlisted);
  TH_CHECK(po_hi(&e.est[Q_PAGE_OFFSET]) == unlisted);
#else
  engine_init(&e);
  TH_CHECK(rule_riscv64_page_offset_layout(&e.ev, e.est, out, 16) == 0);
#endif
}

/* rule_page_offset_from_landmark: cover the two branches the pin tests miss.
 * (1) A bounded landmark (lo != hi) is a WINDOW — emitted as LOWER + UPPER, so
 *     the resolved interval keeps [lo, hi] rather than pinning to the low edge
 *     (the riscv64 SV39 probe case). (2) On x86_64 the 4-level canonical floor
 *     is a LOWER bound, not an exact pin: no kernel has its base there. Any
 *     other base is one, the 5-level compile-time one included. */
static void test_page_offset_from_landmark_window(void) {
  struct engine e;
  engine_init(&e);
  struct estimate top;
  quantities[Q_PAGE_OFFSET].init_top(&top);
  struct constraint out[8];

  /* (1) A bounded landmark (lo != hi) is a window: the rule emits a LOWER +
   * UPPER pair, not a C_EQUALS pin on the low edge. Assert on the emitted
   * constraints directly, so the check is independent of the engine's
   * page-offset alignment (which rounds a resolved edge on coarser arches). */
  /* Offset from po_lo(&top) so the anchor is non-zero even on identity-map
   * arches where page_offset == 0 (s390): the rule skips a zero-valued
   * landmark. */
  unsigned long bump = po_window_bump(&top);
  unsigned long lo = po_lo(&top) + bump;
  unsigned long hi = po_lo(&top) + 2 * bump; /* distinct from lo */
  struct observation w = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, lo,
                                LO_SET | HI_SET, POS_BASE, CONF_PARSED);
  w.hi = hi;
  evidence_add(&e.ev, &w);
  int n = rule_page_offset_from_landmark(&e.ev, e.est, out, 8);
  TH_CHECK(n == 2);
  TH_CHECK(out[0].q == Q_PAGE_OFFSET && out[0].op == C_LOWER_BOUND &&
           out[0].value == lo);
  TH_CHECK(out[1].q == Q_PAGE_OFFSET && out[1].op == C_UPPER_BOUND &&
           out[1].value == hi);

  /* With one slot left the window keeps its lower bound. It never becomes a pin
   * on that edge. */
  n = rule_page_offset_from_landmark(&e.ev, e.est, out, 1);
  TH_CHECK(n == 1);
  TH_CHECK(out[0].op == C_LOWER_BOUND && out[0].value == lo);

#if defined(__x86_64__)
  /* (2) On x86_64 a landmark on the 4-level canonical floor is a LOWER bound,
   * not a pin: the real base is above it. */
  engine_init(&e);
  struct observation f =
      mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, 0xffff800000000000ul, LO_SET,
             POS_BASE, CONF_PARSED);
  evidence_add(&e.ev, &f);
  n = rule_page_offset_from_landmark(&e.ev, e.est, out, 8);
  TH_CHECK(n == 1);
  TH_CHECK(out[0].op == C_LOWER_BOUND && out[0].value == 0xffff800000000000ul);

  static const unsigned long exact[] = {
      0xff11000000000000ul, /* 5-level, memory layout not randomized */
      0xffff888000000000ul, /* 4-level, the same */
      0xffff8b6d00000000ul, /* randomized */
  };
  for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
    engine_init(&e);
    struct observation b = mk_obs(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, exact[i],
                                  LO_SET, POS_BASE, CONF_PARSED);
    evidence_add(&e.ev, &b);
    n = rule_page_offset_from_landmark(&e.ev, e.est, out, 8);
    TH_CHECK(n == 1);
    TH_CHECK(out[0].op == C_EQUALS && out[0].value == exact[i]);
    TH_CHECK(out[0].conf == CONF_PARSED);
  }
#endif
}

int main(void) {
  TEST_SUITE("test_engine");

  BEGIN_CATEGORY("Engine core (pilot, convergence, saturation)");
  RUN(test_engine_interior_ceiling);
  RUN(test_region_band_is_not_image);
  RUN(test_engine_interior_band_capped);
  RUN(test_engine_interior_band_does_not_displace_image);
  RUN(test_image_base_grid_align_sound);
  RUN(test_image_base_grid_align_admits_a_finely_aligned_base);
  RUN(test_module_base_no_kaslr_ceiling);
  RUN(test_kaslr_flag_clear_leaves_the_image_alone);
  RUN(test_module_base_execmem_window_from_kaslr_flag);
  RUN(test_image_base_grid_align_stops_at_the_page_on_mips);
  RUN(test_image_align_spans_every_admissible_text_position);
  RUN(test_image_base_grid_align_tightens);
  RUN(test_image_base_grid_align_noop);
  RUN(test_arm64_text_base_off_2mib_stays_in_window);
  RUN(test_arm64_text_base_admits_old_layout);
  RUN(test_arm64_text_base_modern_floor_when_unambiguous);
  RUN(test_resolved_grid_align_sound);
  RUN(test_resolved_grid_align_inert_without_residue);
  RUN(test_resolved_grid_align_noop);
#if !TEXT_TRACKS_DIRECTMAP && IMAGE_BASE_RESIDUE_FIXED
  RUN(test_resolved_grid_align_phys);
#endif
#if __SIZEOF_LONG__ >= 8
  RUN(test_engine_cross_quantity_fixpoint); /* 64-bit-only (see definition) */
#endif
  RUN(test_engine_converges_and_is_stable);
  RUN(test_engine_saturation_clean);
  RUN(test_engine_saturation_constraints_full);
  RUN(test_engine_saturation_rule_emit_overflow);
  RUN(test_engine_reports_claims_a_rule_had_no_room_for);
  RUN(test_engine_saturation_vrule_emit_overflow);
  RUN(test_engine_saturation_verdicts_full);
  RUN(test_engine_saturation_curation_unsettled);
  RUN(test_engine_saturation_estimate_work_full);
  RUN(test_resolve_equal_conf_conflict_order_independent);
  RUN(test_resolve_edge_conf_propagation);
  RUN(test_clamp_likely_window);
  RUN(test_reconcile_concrete_base);
  RUN(test_engine_saturation_conflicts_full);

  BEGIN_CATEGORY("Address helpers (XKPHYS / s390 paging)");
  RUN(test_xkphys_decode);

  BEGIN_CATEGORY("Image-size ceilings");
  RUN(test_ceiling_from_image_size);
  RUN(test_ceiling_prefers_exact_init_size);
  RUN(test_ceiling_no_evidence);
  RUN(test_ceiling_oversized_image);
  RUN(test_phys_ceiling_from_memtotal);
  RUN(test_ram_top);
  RUN(test_image_ceiling_from_the_zones);
  RUN(test_phys_ceiling_memtotal_fallback_likely_only);
  RUN(test_phys_ceiling_dram_top_stays_guaranteed);
  RUN(test_phys_ceiling_prefers_dram_top_over_memtotal);
  RUN(test_phys_ceiling_no_dram_floor);
  RUN(test_virt_ceiling_from_memtotal);
  RUN(test_virt_ceiling_from_ram_extent);
  RUN(test_phys_bits_ceiling);
  RUN(test_phys_bits_absent);
  RUN(test_image_size_text_data_gap);
  RUN(test_min_offset_from_image_size);
  RUN(test_image_floor_from_init_size);

  BEGIN_CATEGORY("DRAM bounds");
  RUN(test_dram_floor_bound);
  RUN(test_phys_bounds_below_default_load_apply);
  RUN(test_page_offset_text_floor);
  RUN(test_dram_floor_ignores_non_ram_dram_regions);
  RUN(test_dram_floor_no_dram);
  RUN(test_dram_floor_from_lowest_zone);
  RUN(test_dram_ceiling);
  RUN(test_dram_ceiling_no_highmem_wrap);
  RUN(test_mmio_floor_phys_ceiling);
  RUN(test_mmio_floor_below_dram);
  RUN(test_phys_hole_filter);
  RUN(test_phys_hole_filter_ignores_reservations);
  RUN(test_kernel_image_phys_bound);
  RUN(test_kernel_image_phys_bound_lower_from_high_witness);
  RUN(test_kernel_image_phys_bound_lower_conf);
  RUN(test_highmem_32bit_bound);
  RUN(test_ram_map_image_conflict);
  RUN(test_kaslr_randomized_conflict);
  RUN(test_kaslr_randomized_conflict_below_floor_is_gated);
  RUN(test_ram_map_nonram_conflict);
  RUN(test_ram_map_nonram_conflict_at_zero);
  RUN(test_ram_map_nonram_conflict_no_map);
  RUN(test_ram_map_nonram_conflict_below_floor_is_gated);

  BEGIN_CATEGORY("virt_page_offset rules");
  RUN(test_page_offset_pin);
  RUN(test_page_offset_pin_at_zero);
  RUN(test_page_offset_conflict);
  RUN(test_page_offset_none);
  RUN(test_page_offset_invariant_pin);
  RUN(test_page_offset_from_config);
  RUN(test_page_offset_from_landmark_window);
  RUN(test_directmap_page_offset_span_uses_target_page_size);
  RUN(test_directmap_page_offset_span_conf_follows_page_size);
#if __SIZEOF_LONG__ >= 8
  RUN(test_directmap_page_offset_bounds);
  RUN(test_directmap_page_offset_band_capped);
  RUN(test_directmap_page_offset_band_does_not_displace);
  RUN(test_directmap_page_offset_lower_bound_from_max_pfn);
  RUN(test_directmap_page_offset_base_likely_edge);
  RUN(test_directmap_page_offset_bounds_pud_aligned);
  RUN(test_randomize_memory_page_offset);
#endif

  BEGIN_CATEGORY("Coupling / cluster verdicts");
  RUN(test_coupling_validate);
  RUN(test_text_cluster_filter);
  RUN(test_text_cluster_filter_spares_directmap);
  /* The remaining coupling tests are defined inside the file-level
   * `#if __SIZEOF_LONG__ >= 8` block (line ~1412) — their bodies model
   * 64-bit-only kernel layouts (arm64 / loongarch / riscv64 VA, x86_64 KASLR
   * gaps). The function definitions vanish on 32-bit targets, so the RUN
   * sites need the matching gate to keep the build clean across i686 /
   * armv7 / mips / mips64 / powerpc-linux-musl. */
#if __SIZEOF_LONG__ >= 8
  RUN(test_coupling_validate_text_in_validation_outside_kaslr);
  RUN(test_arm64_coupling_validate_module_outside_band);
  RUN(test_arm64_coupling_validate_module_inside_band);
  RUN(test_arm64_coupling_validate_text_in_validation_outside_kaslr);
  RUN(test_arm64_coupling_validate_text_outside_validation);
  RUN(test_riscv64_coupling_validate_module_outside_band);
  RUN(test_riscv64_coupling_validate_text_inside_validation);
  RUN(test_riscv64_coupling_validate_below_highest_base);
  RUN(test_loongarch64_coupling_validate_directmap_in_xkprange);
  RUN(test_loongarch64_coupling_validate_directmap_in_xkvrange);
#endif

  BEGIN_CATEGORY("Cmdline rules (mem= / memmap= / initrd / nokaslr)");
  RUN(test_initrd_phys_exclude);
  RUN(test_phys_reservation_exclude);
  RUN(test_phys_reservation_image_ends);
  RUN(test_phys_reservation_joined_bands_are_exact);
  RUN(test_phys_reservation_many_regions);
  RUN(test_ram_map_phys_exclude);
  RUN(test_phys_exclude_keeps_flush_base_zero);
  RUN(test_ram_map_gaps_found_in_a_fragmented_map);
  RUN(test_ram_map_covering_below_floor_is_gated);
  RUN(test_cmdline_phys_exclude);
  RUN(test_cmdline_mem_phys_ceiling);
  RUN(test_cmdline_mem_phys_ceiling_no_signal);
  RUN(test_cmdline_mem_virt_ceiling);
  RUN(test_cmdline_mem_virt_ceiling_no_highmem_wrap);
  RUN(test_va_bits_from_scalar_admits_a_declared_width);
  RUN(test_va_bits_from_scalar_rejects_an_undeclared_width);
  RUN(test_vmsplit_text_base);
  RUN(test_vmsplit_text_base_unlisted_split_admitted);
  RUN(test_vmsplit_text_base_nondefault_offset);
  RUN(test_constraint_passthrough_emits_bound);
  RUN(test_constraint_invisible_to_text_anchor);
  RUN(test_wire_tables_complete);
  RUN(test_cmdline_memmap_phys_exclude);
  RUN(test_cmdline_memmap_no_image_size);
#if defined(__x86_64__)
#endif

  BEGIN_CATEGORY("KASLR alignment");
  RUN(test_kaslr_align_arch_default);
  RUN(test_boot_params_kaslr_align);
  RUN(test_boot_params_kaslr_align_subdefault);
  RUN(test_boot_params_kaslr_align_refuses_a_bad_value);
  RUN(test_s390_thread_size_align);
  RUN(test_kaslr_align_from_phys_base);
  RUN(test_kaslr_align_from_phys_base_pins_the_grain);
  RUN(test_kaslr_align_arch_default_matches_its_declaration);
  RUN(test_ceiling_uses_resolved_align);
  RUN(test_resolved_grid_align_pins_x86_64);

  BEGIN_CATEGORY("KASLR-off pin");
  RUN(test_load_physical_addr);
  RUN(test_image_link_base);
  RUN(test_image_link_base_from_vmalloc);
  RUN(test_virt_kaslr_disabled_pin);
  RUN(test_kaslr_disabled_pin_yields_to_a_chosen_address);
  RUN(test_virt_kaslr_disabled_pin_learned);
  RUN(test_virt_kaslr_disabled_pin_learned_unaligned);
  RUN(test_virt_kaslr_disabled_pin_learned_align_absent);
  RUN(test_virt_kaslr_disabled_pin_no_signal_no_pin);
  RUN(test_directmap_kaslr_disabled_pin);
  RUN(test_phys_kaslr_disabled_pin);
  RUN(test_phys_kaslr_disabled_pin_learned_unaligned);
  RUN(test_phys_kaslr_disabled_pin_relocatable_is_a_guess);
  RUN(test_phys_kaslr_disabled_pin_efi_boot);
  RUN(test_phys_kaslr_disabled_pin_synthesized_header_is_a_guess);
  RUN(test_phys_kaslr_disabled_pin_synthesized_header_floor_is_stable);
  RUN(test_phys_kaslr_disabled_pin_defers_to_real_leak);
  RUN(test_phys_kaslr_disabled_pin_inert_on_decoupled);
#if defined(__x86_64__)
  RUN(test_x86_64_phys_floor_from_dma_zone);
  RUN(test_physical_start_lower_bound_learned);
  RUN(test_physical_start_lower_bound_physical_floor_needs_no_efi);
  RUN(test_physical_start_lower_bound_caps_the_physical_floor);
  RUN(test_physical_start_lower_bound_heuristic);
  RUN(test_physical_start_lower_bound_leak_below_heuristic);
#endif

  BEGIN_CATEGORY("Module-relative text bounds");
  RUN(test_module_text_bound);
  RUN(test_module_text_bracket_contains_truth);
  RUN(test_module_text_bracket_ignores_range_classified);
  RUN(test_module_text_bracket_real_arm64_witness);
  RUN(test_module_text_bracket_unproven_layout_is_below_floor);
  RUN(test_module_text_bracket_proven_layout_reaches_floor);
  RUN(test_module_text_bracket_old_layout_truth_survives_floor);
  RUN(test_module_base_from_text_bracket_floors_at_bracket);
  RUN(test_module_base_from_text_bracket_unproven_is_below_floor);
  RUN(test_module_text_bound_ignores_range_classified);
  RUN(test_module_text_bound_floor_from_high_edge);
  RUN(test_module_base_pinned_by_region_landmark);
  RUN(test_module_base_upper_from_observation);
  RUN(test_module_base_ignores_range_classified);
  RUN(test_module_base_band_bounds);
  RUN(test_module_base_from_the_named_range);
  RUN(test_module_base_execmem_window);
  RUN(test_module_base_from_text);
  RUN(test_loongarch64_module_base);
  RUN(test_module_base_ppc64_vmalloc);
  RUN(test_module_base_ppc64_from_vmalloc_start);
  RUN(test_module_base_ppc64_from_an_address);

  BEGIN_CATEGORY("Text-base pin from observation");
  RUN(test_text_pin_from_observation_virt);
  RUN(test_text_pin_from_observation_phys);
  RUN(test_text_pin_from_observation_kernel_image_region);
  RUN(test_text_pin_from_observation_pos_interior_inert);
  RUN(test_text_pin_from_observation_data_region_ignored);
  RUN(test_text_pin_from_observation_no_obs_inert);

  BEGIN_CATEGORY("Text-base coupling synth (phys↔virt)");
  RUN(test_text_base_coupling_synth_virt_to_phys);
  RUN(test_text_base_coupling_synth_phys_to_virt);
  RUN(test_text_base_coupling_synth_exact);
  RUN(test_text_base_coupling_synth_no_page_offset_pin_inert);
  RUN(test_text_base_coupling_synth_no_obs_soundness);

  BEGIN_CATEGORY("phys_virt_synth");
  RUN(test_phys_virt_synth);
  RUN(test_phys_virt_synth_corroboration);
  RUN(test_phys_virt_synth_weighs_every_component);
  RUN(test_phys_virt_synth_rejects_misaligned_pair);
  RUN(test_phys_virt_synth_spread_within_align);
  RUN(test_phys_virt_synth_decoupled_window_contains_lower_truth);
  RUN(test_phys_virt_synth_declines_without_anchor);

  BEGIN_CATEGORY("x86_64-specific rules");
  RUN(test_x86_32_vmsplit_ceiling);
#if defined(__x86_64__)
#endif
#if __SIZEOF_LONG__ >= 8 /* 64-bit-only block (vmalloc/vmemmap + va_bits) */
  RUN(test_x86_64_vmalloc_vmemmap_chain);
  RUN(test_x86_64_vmalloc_no_max_pfn);
  RUN(test_x86_64_vmalloc_upper_l4_when_po_unresolved);
  RUN(test_x86_64_randomize_memory_budget);
  RUN(test_arm64_va_bits_from_vmalloc);
  RUN(test_arm64_va_bits_user_width_below_split_pins);
  RUN(test_arm64_va_bits_user_width_52_on_64k_leaves_pair);
  RUN(test_arm64_va_bits_user_width_52_off_64k_pins);
  RUN(test_arm64_va_bits_user_width_52_config_pins);
  RUN(test_arm64_va_bits_user_width_52_unknown_page_size_is_wide);
  RUN(test_arm64_va_bits_user_width_rejects_inadmissible);
  RUN(test_arm64_va_bits_from_vmalloc_preflip);
  RUN(test_arm64_va_bits_from_vmalloc_postflip_pow2);
  RUN(test_page_size_from_pmd_hugepage);
  RUN(test_arm64_va_bits_from_vmalloc_needs_the_granule);
  RUN(test_arm64_va_bits_from_vmalloc_va39_hardware);
  RUN(test_arm64_va_bits_from_vmalloc_16k_granule);
  RUN(test_arm64_va_bits_from_vmalloc_fallback_is_not_arbitrary);
  RUN(test_va_bits_from_vmalloc_siblings);
  RUN(test_va_bits_from_vmalloc_stays_below_the_floor);
  RUN(test_x86_64_randomize_memory_budget_shared_window);
  RUN(test_x86_64_randomize_memory_budget_subfloor_pfn);
  RUN(test_x86_64_randomize_memory_budget_no_max_pfn);
  RUN(test_x86_64_randomize_memory_budget_inert);
#if defined(__x86_64__)
  RUN(test_x86_64_po_from_vmalloc);
  RUN(test_x86_64_po_from_vmemmap);
  RUN(test_x86_64_po_from_vmalloc_no_max_pfn);
  RUN(test_x86_64_po_from_vmemmap_pinned_l5);
  RUN(test_x86_64_po_from_vmemmap_pinned_l4_keeps_l4);
  RUN(test_x86_64_vmemmap_base_bound_unresolved_po_keeps_l4);
  RUN(test_x86_64_vmalloc_vmemmap_invariant_violation);
  RUN(test_x86_64_vmalloc_vmemmap_invariant_ok);
#endif

  BEGIN_CATEGORY("arm64-specific rules");
  RUN(test_arm64_memstart_align);
  RUN(test_arm64_va_bits_from_vmemmap_pins_52);
  RUN(test_arm64_va_bits_from_vmemmap_is_heuristic);
  RUN(test_arm64_va_bits_from_vmemmap_below_floor_inert);
  RUN(test_arm64_va_bits_from_vmemmap_above_floor_inert);
  RUN(test_arm64_va47_modern_floor);
  RUN(test_va_bits_la57_l5);
  RUN(test_va_bits_la57_l4);
  RUN(test_va_bits_la57_contradictory);
  RUN(test_va_bits_arm64);
  RUN(test_va_bits_arm64_va47_modern_witness);
  RUN(test_va_bits_arm64_va47_ambiguous_no_pin);
  RUN(test_va_bits_arm64_va47_image_in_linear_map);
  RUN(test_va_bits_arm64_va47_no_witness);
  RUN(test_va_bits_arm64_unambiguous_va48_pins);
  RUN(test_emit_one_of);
  RUN(test_arm64_page_offset_from_va_bits);
  RUN(test_arm64_module_floor_from_va_bits);
  RUN(test_arm64_page_offset_admits_preflip_base);
  RUN(test_arm64_text_band_union_admits_both_layouts);
  RUN(test_riscv64_va_bits_from_cpuinfo);
  RUN(test_x86_64_page_offset_floor_from_va_bits);
  RUN(test_va_bits_pin_chains_to_arm64_page_offset);

  BEGIN_CATEGORY("riscv64-specific rules");
  RUN(test_riscv64_non_efi_phys_base);
  RUN(test_riscv64_text_base_legacy);
  RUN(test_riscv64_text_base_modern);
  RUN(test_riscv64_text_base_floor);
  RUN(test_riscv64_text_base_confidence);
  RUN(test_riscv64_page_offset_layout);
  RUN(test_riscv64_po_from_vmalloc);
  RUN(test_riscv64_po_from_vmemmap_default_window);
  RUN(test_riscv64_po_from_vmemmap_every_layout);
  RUN(test_riscv64_po_from_vmemmap_pinned_sv48);
  RUN(test_riscv64_po_from_vmalloc_vmemmap_no_obs);

  BEGIN_CATEGORY("s390-specific rules");
  RUN(test_s390_text_from_vmalloc_lo_bound);
  RUN(test_s390_text_from_vmalloc_no_obs);
  RUN(test_s390_text_from_vmemmap_with_max_pfn);
  RUN(test_struct_page_bytes_observed);
  RUN(test_struct_page_bytes_changes_the_answer);
  RUN(test_s390_text_from_belows_uses_struct_page_fact);
  RUN(test_s390_text_from_vmemmap_no_max_pfn);
  RUN(test_s390_text_from_vmemmap_no_obs);
  RUN(test_s390_text_segment_mod_fires);
  RUN(test_s390_text_segment_mod_no_anchor);
  RUN(test_s390_text_segment_mod_interior_skipped);
  RUN(test_s390_text_segment_mod_unaligned_skipped);
  RUN(test_arm64_text_residue_to_virt_image_base);
  RUN(test_arm64_text_residue_to_virt_stext_declined);
  RUN(test_arm64_text_residue_to_virt_unaligned_skipped);
  RUN(test_arm64_text_residue_to_virt_no_anchor);
  RUN(test_arm64_text_residue_to_phys_image_base);
  RUN(test_arm64_text_residue_to_phys_stext_declined);
  RUN(test_arm64_text_residue_to_phys_unaligned_skipped);
  RUN(test_arm64_text_residue_to_phys_no_anchor);
  RUN(test_s390_phys_segment_mod_fires);
  RUN(test_s390_phys_segment_mod_unaligned_skipped);
  RUN(test_s390_phys_segment_mod_no_anchor);
  RUN(test_s390_text_no_random_fires_with_signal);
  RUN(test_s390_text_no_random_inert_without_signal);
  RUN(test_s390_text_no_random_admits_empirical_phys);
  RUN(test_s390_image_base_from_config_no_floor_while_kaslr_live);
  RUN(test_s390_image_base_from_config_modern_pin_when_kaslr_off);
  RUN(test_s390_image_base_from_config_identity_ceiling);
  RUN(test_s390_image_base_from_config_inert_without_fact);
  RUN(test_s390_layout_generation_predicates);
  RUN(test_s390_identity_coupling_virt_to_phys);
  RUN(test_s390_identity_coupling_phys_to_virt);
  RUN(test_s390_identity_coupling_uncoupled_inert);
  RUN(test_s390_identity_coupling_contradiction_refuses);
  RUN(test_s390_identity_coupling_weak_licence);
  RUN(test_s390_identity_coupling_weak_edge);
  RUN(test_s390_identity_coupling_self_edge_sound);
  RUN(test_text_residue_from_settled_base);
  RUN(test_s390_va_bits_from_config_base_forces_4level);
  RUN(test_s390_va_bits_from_config_kasan_forces_4level);
  RUN(test_s390_va_bits_from_config_default_base_inert);
  RUN(test_s390_va_bits_from_config_preuncoupled_inert);
  RUN(test_s390_va_bits_from_config_preuncoupled_proves_3level);
  RUN(test_s390_va_bits_from_config_preuncoupled_kaslr_off_inert);
  RUN(test_s390_va_bits_from_config_no_config_inert);
  RUN(test_s390_module_ceiling_from_va_bits);
  RUN(test_s390_text_ceiling_from_va_bits);
  RUN(test_s390_va_bits_from_config_small_guest_proves_3level);
  RUN(test_s390_va_bits_from_config_estimate_is_an_upper_bound);
  RUN(test_s390_va_bits_from_config_no_vmalloc_fact_inert);
  RUN(test_s390_va_bits_from_config_huge_vmalloc_inert);
  RUN(test_s390_va_bits_from_config_no_kasan_fact_inert);
  RUN(test_s390_va_bits_from_config_kaslr_off_proves_3level);
#endif

  BEGIN_CATEGORY("arm32-specific rules");
  RUN(test_arm32_text_low_bits);
  RUN(test_arm32_text_residue_image_base);
  RUN(test_arm32_text_residue_stext_declined);

  BEGIN_CATEGORY("ppc-specific rules");
  RUN(test_ppc32_phys_ceiling);
  RUN(test_ppc32_ram_bounds_are_not_placement_limits);
  RUN(test_arm64_va_bits_constants_agree);
  RUN(test_va_bits_zero_is_reserved_for_undeclared);
  RUN(test_ppc64_firmware_ceiling);

  return TEST_DONE();
}
