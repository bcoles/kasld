// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: symmetric phys↔virt text-base coupling synthesizer.
//
// On TEXT_TRACKS_DIRECTMAP arches the kernel image is mapped at a fixed
// offset above its physical load, so:
//
//   virt_image_base = virt_page_offset + (phys_image_base - anchor)
//
// where the anchor is the physical address the linear map sends to
// virt_page_offset (LINEAR_MAP_ANCHOR in vocabulary.h).
//
// Reads the post-narrowing estimates and propagates each side's interval
// onto the other:
//
//   est[Q_VIRT_IMAGE_BASE]  → bounds on Q_PHYS_IMAGE_BASE
//   est[Q_PHYS_IMAGE_BASE]  → bounds on Q_VIRT_IMAGE_BASE
//
// This complements:
//   * text_pin_from_observation, which only fires when a direct text-base
//     witness exists on the target side.
//   * kernel_image_phys_bound, which projects raw phys observations onto
//     Q_VIRT_IMAGE_BASE but never the other direction, and reads raw
//     observations (not the post-narrowing estimate).
//
// Net effect: any narrowing of either text base — by an iomem/kallsyms
// pin, by image-size ceilings, by module-relative bounds, by DRAM bounds,
// or by upstream coupling — is now propagated symmetrically. The
// dominant win is on a coupled arch with only a virt leak (kallsyms but
// no iomem): Q_PHYS_IMAGE_BASE collapses from its honest top to the implied
// phys base.
//
// Soundness:
//   * Requires Q_PAGE_OFFSET narrowed to a single value. On
//     DIRECTMAP_STATIC arches this is provided by phys_virt_synth (from
//     paired directmap+DRAM leaks) or page_offset_invariant_pin (on the
//     architecturally-fixed subset). Without that pin nothing can project
//     symbols across the boundary.
//   * Both quantities are the address of _text, one as the kernel maps it and
//     one as it was loaded, so the relation is exact and the projection carries
//     no margin. Neither IMAGE_BASE_OFFSET (the gap below _text) nor
//     STEXT_OFFSET (the gap above it) enters into it.
//   * Emitted at the confidence of the EDGE it projects, capped at
//     CONF_DERIVED (below CONF_PARSED); any contradicting witness from a
//     direct observation wins the engine's conflict resolution rather than
//     being overridden by this synthesizer.
//
//     The guaranteed window does not depend on that: resolving at the sound
//     floor ignores the sub-floor constraints that could have moved the edge,
//     so the projection there is taken from an edge that stands on its own.
//     The tier matters for the all-signals store, which is read by confidence
//     elsewhere -- a bound stamped CONF_DERIVED while resting on a guess says
//     something about its own admissibility that is not true. ppc32 makes the
//     case concrete: ppc32_phys_ceiling models the BookE placement window at
//     CONF_HEURISTIC, correctly, because BookE and BookS cannot be told apart
//     at compile time, and on a BookS kernel placed past that window the
//     narrowing it produces is wrong about this target. Carrying the edge's
//     confidence keeps the projection no more believable than what it came
//     from. Same convention as image_base_grid_align, which carries the
//     confidence of the bound it sharpens.
//   * Bounds-only emission (no C_EQUALS) — the meet of the four bounds
//     pins the target when one side is itself pinned.
//
// Inert on decoupled arches (TEXT_TRACKS_DIRECTMAP=0): arm64, riscv64,
// s390, x86_64 carry independent phys/virt KASLR slides; the coupling
// here would be unsound for them. Inert on arm32 and riscv32 as well: their
// linear map starts where the image was loaded, so the virtual base is the same
// for every physical one.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <limits.h>
#include <string.h>

int rule_text_base_coupling_synth(const struct evidence_set *ev,
                                  const struct estimate *est,
                                  struct constraint *out, int out_max) {
#if TEXT_TRACKS_DIRECTMAP
  const struct estimate *po = &est[Q_PAGE_OFFSET];
  unsigned long virt_page_offset;
  if (!quantity_pinned(Q_PAGE_OFFSET, po, &virt_page_offset))
    return 0; /* virt_page_offset must be pinned for the projection to be sound
               */

  /* The delta between the two address spaces is virt_page_offset less the
   * linear map's anchor. An anchor off by any amount shifts all four bounds
   * below by that amount, and either sign carves out the truth: too low drops
   * the virt->phys ceiling and raises the phys->virt floor, too high does the
   * reverse to the other two.
   *
   * Where the anchor is a constant the projection needs no memory evidence.
   * Where the kernel took it from the base of DRAM (ppc32) it is read from
   * evidence, and the rule declines when none was observed. The remaining
   * exposure is there: an emitter reporting a bank the kernel did not take
   * would put the anchor low. Where the anchor is the load address the rule
   * always declines. */
  unsigned long anchor = 0;
  if (!evidence_linear_map_anchor(ev, &anchor) || anchor > virt_page_offset)
    return 0;

  const struct estimate *vt = &est[Q_VIRT_IMAGE_BASE];
  const struct estimate *pt = &est[Q_PHYS_IMAGE_BASE];
  /* A projection is worth what its source edge is worth, and never more than a
   * derivation. An untouched edge sits at the quantity's honest top and carries
   * no confidence of its own; projecting it says nothing, but the bound is
   * still trivially true, so the tier is simply capped rather than special
   * cased. */
#define COUPLING_CONF(edge_conf)                                               \
  ((edge_conf) < CONF_DERIVED ? (edge_conf) : CONF_DERIVED)
  /* virt_to_phys delta. Positive on every TEXT_TRACKS_DIRECTMAP arch (kernel
   * virt > kernel phys). */
  const unsigned long v_minus_p = virt_page_offset - anchor;

  int n = 0;

  /* virt → phys: phys ∈ [vt.lo - v_minus_p,  vt.hi - v_minus_p]. A physical
   * floor of 0 says nothing and is left out; a ceiling of 0 is the whole
   * answer on an architecture that loads the kernel there (ppc64). */
  if (vt->lo > v_minus_p && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PHYS_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = vt->lo - v_minus_p;
    c->conf = COUPLING_CONF(vt->lo_conf);
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "text_base_coupling_synth");
  }
  if (vt->hi >= v_minus_p && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PHYS_IMAGE_BASE;
    c->op = C_UPPER_BOUND;
    c->value = vt->hi - v_minus_p;
    c->conf = COUPLING_CONF(vt->hi_conf);
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "text_base_coupling_synth");
  }

  /* phys → virt: virt ∈ [pt.lo + v_minus_p,  pt.hi + v_minus_p]. A physical
   * edge that projects past the top of the address space gives no bound. */
  if (pt->lo <= ULONG_MAX - v_minus_p && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = pt->lo + v_minus_p;
    c->conf = COUPLING_CONF(pt->lo_conf);
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "text_base_coupling_synth");
  }
  if (pt->hi <= ULONG_MAX - v_minus_p && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_UPPER_BOUND;
    c->value = pt->hi + v_minus_p;
    c->conf = COUPLING_CONF(pt->hi_conf);
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "text_base_coupling_synth");
  }
#undef COUPLING_CONF
  return n;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
