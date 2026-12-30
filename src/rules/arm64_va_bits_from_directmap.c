// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: arm64 VA_BITS discrimination from DIRECTMAP leak addresses.
//
// On arm64 PAGE_OFFSET is
// -(1UL << VA_BITS) and is not randomized, so a leaked DIRECTMAP virtual
// address falls in exactly one VA_BITS config's linear map — the disjoint,
// ordered ranges [PAGE_OFFSET(va), _PAGE_END(va)) — which pins the paging
// configuration:
//
//   addr in [arm64_page_offset_for(va), arm64_page_end_for(va))  -> VA_BITS=va,
//       PAGE_OFFSET = arm64_page_offset_for(va) (exact, not randomized)
//   addr in a gap (vmalloc/vmemmap/modules, not the linear map) -> ignored
//   addresses implying two different VA_BITS                     ->
//   contradictory no DIRECTMAP leaks -> nothing
//
// Emits a C_EQUALS on Q_VA_BITS (the resolved width) plus the exact
// virt_page_offset (lower+upper bound). Pure: reads DIRECTMAP observations
// only, emits no constraint when the evidence is absent or contradictory.
// Explicit window-inversion guards are unnecessary — the engine's monotone meet
// skips any bound that would empty the interval.
//
// 47/48 AMBIGUITY. arm64_page_offset_for(47) = 0xffff800000000000 is produced
// by BOTH a modern 16K/3-level (VA47) kernel and the pre-v5.4 "unflipped" VA48
// layout (whose PAGE_OFFSET = -(1<<(VA_BITS-1)) collides with the modern
// -(1<<47)). So a directmap at that value cannot pin the hardware width alone.
// va=48 cannot be pinned instead: the engine derives virt_page_offset =
// arm64_page_offset_for(va) (the modern formula), and arm64_page_offset_for(48)
// = 0xffff000000000000 is the WRONG page_offset for a pre-v5.4 VA48 kernel (its
// real base is 0xffff800000000000). So the Q_VA_BITS pin for the va47 bucket is
// GATED on an independent proof of the modern layout — a kernel-image VIRT
// observation at or above _PAGE_END(47) = 0xffffc00000000000, where every
// modern VA47 image sits and no older VA48 one does. Before v5.4 the image was
// either below the linear map (v4.6 .. v5.3, e.g. v4.14 _text =
// 0xffff000008080000) or at its very start (v4.0 .. v4.5, e.g. v4.4 _text =
// 0xffff800000080000), so being above PAGE_OFFSET is not itself a proof.
// Without that proof Q_VA_BITS is left ambiguous — its finite set still admits
// both 47 and 48, so it contains the true width under either layout — while the
// page_offset pin (0xffff800000000000, correct for both) is emitted regardless.
//
// arm64 only; inert elsewhere (Q_VA_BITS candidates differ per arch).
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <string.h>

int rule_arm64_va_bits_from_directmap(const struct evidence_set *ev,
                                      const struct estimate *est,
                                      struct constraint *out, int out_max) {
  (void)est;
#if defined(__aarch64__)
  if (out_max < 1)
    return 0;

  static const unsigned long cands[] = VA_BITS_CANDIDATES;
  const int ncands = (int)(sizeof(cands) / sizeof(cands[0]));

  unsigned long resolved_va = 0; /* 0 = none classified yet */
  int contradictory = 0;
  enum kasld_confidence conf = CONF_PARSED;
  uint32_t src = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS)
      continue;
    if (o->type != KASLD_TYPE_VIRT || o->region != REGION_DIRECTMAP)
      continue;
    unsigned long a = obs_anchor(o);
    if (a == 0)
      continue;
    /* Classify a into the unique VA_BITS whose linear map contains it. */
    unsigned long va = 0;
    for (int k = 0; k < ncands; k++) {
      if (a >= arm64_page_offset_for(cands[k]) &&
          a < arm64_page_end_for(cands[k])) {
        va = cands[k];
        break;
      }
    }
    if (va == 0)
      continue; /* not in any linear map (a gap address) — ignore */
    if (resolved_va == 0)
      resolved_va = va;
    else if (resolved_va != va)
      contradictory = 1;
    if (o->conf < conf)
      conf = o->conf;
    if (!src)
      src = o->id;
  }

  if (resolved_va == 0 || contradictory)
    return 0;

  unsigned long po = arm64_page_offset_for(resolved_va);

  int n = 0;
  /* Q_VA_BITS = resolved width — but for the ambiguous va47 bucket, only when
   * the modern layout is proven by a kernel-image observation above the modern
   * linear map (see the 47/48 note above). Every other resolved width is
   * unambiguous. */
  int pin_va = 1;
  uint32_t layout_witness = 0;
  if (resolved_va == 47ul) {
    pin_va = 0;
    for (int i = 0; i < ev->n_obs; i++) {
      const struct observation *o = &ev->obs[i];
      if (!o->valid || o->value_kind != OBS_ADDRESS ||
          o->type != KASLD_TYPE_VIRT || !is_kernel_image_region(o->region))
        continue;
      /* The end of the modern linear map, not its base: a v4.0 .. v4.5 image
       * starts within 2 MiB of the base and so is above it too. */
      if (obs_anchor(o) >= arm64_page_end_for(resolved_va)) {
        pin_va = 1;
        layout_witness = o->id;
        break;
      }
    }
  }
  if (pin_va && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VA_BITS;
    c->op = C_EQUALS;
    c->value = resolved_va;
    c->conf = conf;
    c->derived_from[0] = src;
    c->lineage_count = src ? 1 : 0;
    if (layout_witness)
      c->derived_from[c->lineage_count++] = layout_witness;
    snprintf(c->origin, ORIGIN_LEN, "arm64_va_bits_from_directmap");
  }
  /* virt_page_offset is exact (not randomized): pin both edges. The lower edge
   * is a no-op for VA52 (its PAGE_OFFSET is the architectural VAS floor). */
  for (int e = 0; e < 2 && n < out_max; e++) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PAGE_OFFSET;
    c->op = e == 0 ? C_UPPER_BOUND : C_LOWER_BOUND;
    c->value = po;
    c->conf = conf;
    c->derived_from[0] = src;
    c->lineage_count = src ? 1 : 0;
    snprintf(c->origin, ORIGIN_LEN, "arm64_va_bits_from_directmap");
  }
  return n;
#else
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
