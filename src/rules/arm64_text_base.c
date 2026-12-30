// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: arm64 kernel-image-base window from a resolved PAGE_OFFSET, or from
// the resolved VA_BITS alone where the layout stays ambiguous.
//
// arm64 places the kernel image at KIMAGE_VADDR = _PAGE_END(VA_BITS_MIN) +
// module_region on the modern (v5.4+ "flipped") VA layout, VA_BITS_MIN =
// min(VA_BITS, 48); the KASLR slide sits on top. Once PAGE_OFFSET resolves to a
// single candidate (PAGE_OFFSET = -(1<<VA_BITS)), this rule narrows the
// (deliberately wide, union-over-all-VA_BITS) honest-top window to that band.
//
// LAYOUT AMBIGUITY — the FLOOR is gated on ONE specific resolved value; do not
// change this to "always a floor" or "never a floor". Both are wrong, and both
// have been tried:
//
//   Before v5.4 the kernel image sat LOW, at VA_START(VA_BITS)+module =
//   -(1<<VA_BITS)+module, one canonical bit BELOW the modern _PAGE_END base
//   (e.g. v4.14 VA48 _text = 0xffff000008080000), and before v4.6 at the start
//   of the linear map (e.g. v4.4 VA48 _text = 0xffff800000080000), which is
//   below the modern base as well. The pre-v5.4 linear map was
//   PAGE_OFFSET = -(1<<(VA_BITS-1)), so an old-VA_X directmap reads as modern
//   VA_(X-1) under the -(1<<VA_BITS) formula. Across the candidate set
//   {39,42,47,48,52} — pre-v5.4 supported only {39,42,47,48}, no LVA/52 — the
//   ONLY value shared between an old layout and a modern candidate is
//   old-VA48 == modern-VA47, both at arm64_page_offset_for(47) =
//   0xffff800000000000. Every OTHER old layout resolves to a non-candidate
//   linear-map base and never reaches this rule (its honest top stays wide).
//
//   Consequently:
//     * PAGE_OFFSET == 0xffff800000000000 (va == 47) is ambiguous (modern VA47
//       or pre-v5.4 VA48) — emit NO floor. The honest-top floor
//       VIRT_TEXT_MIN_ANY_CONFIG (the lowest KIMAGE across all layouts) already
//       bounds below and admits the low old-VA48 image. Forcing the modern
//       _PAGE_END(47)+128M floor here would exclude that image — unsound.
//     * ANY OTHER resolved PAGE_OFFSET (va in {39,42,48,52}) proves the modern
//       layout, so the tight modern floor _PAGE_END(VA_BITS_MIN)+128M is sound.
//       Dropping the gate to "never a floor" needlessly widens every modern
//       kernel's window down to the historical honest floor.
//   (A VA47 modern kernel — 16K/3-level — also lands on the ambiguous value and
//   keeps the wide floor; recovering it would need a separate modern-layout
//   proof, e.g. an observed text address >= _PAGE_END(48) or a vmemmap sample
//   above the directmap, neither reachable on the pre-v5.4 layout.)
//
// The CEILING is an upper bound the low old layout can never violate, so it is
// always narrowed. If KASLR is off, additionally cap the base at the largest
// KIMAGE_VADDR (upper bound). The module_region size (128M/256M/2G) is not
// runtime-discoverable, so the floor uses the smallest (128M, lowest base) and
// the ceiling the largest (2G).
//
// When PAGE_OFFSET does NOT resolve -- the leak-free case, because a width
// admits both linear-map bases and so leaves two candidates -- the band above
// cannot be chosen, but the pair of them can be emitted as a union. That path
// is keyed on the resolved WIDTH instead, which is unambiguous where a resolved
// PAGE_OFFSET is not, and is described at arm64_text_band_union below.
//
// All emissions are CONF_INFERRED, so a real text leak overrides them; when
// neither PAGE_OFFSET nor the width resolves, nothing is emitted.
//
// arm64 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/quantity.h"

#include <string.h>

#if defined(__aarch64__)

/* The one resolved VA_BITS shared with a pre-v5.4 layout (old VA48's linear map
 * is arm64_page_offset_for(47)); a floor is unsafe only for this value. */
#define ARM64_TEXT_AMBIGUOUS_VA 47ul

/* Widest plausible KASLR offset above KIMAGE_VADDR for VA_BITS_MIN, from the
 * v6.6 kaslr_early.c formula BIT(VA_BITS_MIN-3) + GENMASK(VA_BITS_MIN-3, 0)
 * (>= the v6.12 window). For VA_BITS_MIN=48 this is (1<<45)+(1<<46), so
 * KIMAGE_VADDR(48) + this == VIRT_TEXT_MAX_DEFAULT_CONFIG. */
/* The no-SLIDE signal, in either of the two forms that establish it.
 *
 * SF_VIRT_KASLR_DISABLED is an opt-out or a boot with no seed: with neither an
 * FDT seed nor RNDR, kaslr_early_init returned zero, leaving the displacement
 * as the physical-placement residue alone. SF_VIRT_KASLR_RANDOMIZATION_FAILED
 * is the weaker statement that the stub relocated but applied no random offset,
 * and on this architecture that could have no other mechanism. Both therefore
 * bound the base by the same un-slid ceiling plus ARM64_PHYS_GRAFT_MAX.
 *
 * Neither licenses a PIN: the residue is unknown within that span, which is
 * why this rule emits an upper bound and the generic pin-to-default rule is
 * opted out here. Taking the randomization-failed form as an opt-out WOULD be
 * unsound, since the image did move; it is sound as a ceiling because the
 * distance it could have moved is bounded. */
static uint32_t arm64_no_slide_signal(const struct evidence_set *ev,
                                      enum kasld_confidence *conf) {
  for (int i = 0; ev && i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR || o->scalar_value == 0)
      continue;
    if (o->scalar_fact == SF_VIRT_KASLR_DISABLED ||
        o->scalar_fact == SF_VIRT_KASLR_RANDOMIZATION_FAILED) {
      *conf = o->conf;
      return o->id;
    }
  }
  return 0;
}

static unsigned long arm64_kaslr_offset_max(unsigned long va_min) {
  return (1UL << (va_min - 3)) + (1UL << (va_min - 2));
}

/* The KASAN shadow that sat under the pre-flip image.
 *
 * The pre-flip image base is an exact value, not a range:
 * KIMAGE_VADDR = MODULES_END, MODULES_VADDR = BPF_JIT_REGION_END, and
 * BPF_JIT_REGION_START = VA_START + KASAN_SHADOW_SIZE, so the base is
 * VA_START + KASAN_SHADOW_SIZE + 256 MiB. What makes it a band is that the
 * shadow is a build option.
 *
 * Admitted at its LARGEST unless a fact says there is none.
 * arch/arm64/Makefile sets KASAN_SHADOW_SCALE_SHIFT to 3 for the generic mode
 * and 4 for software tags, in the pre-flip era and today alike, so 3 yields the
 * biggest shadow and therefore the highest image. It belongs in the CEILING,
 * where admitting a shadow that is not there only widens, and never in the
 * floor, where it would lift the bound past a kernel built without one.
 *
 * A read config collapses it exactly: arm64's memory.h defines
 * KASAN_SHADOW_SIZE as 0 under #else of #ifdef CONFIG_KASAN, so the fact
 * reading zero makes the term zero rather than merely smaller. The ABSENCE of
 * the fact is not a zero -- an unread config leaves the shadow free to be any
 * admissible size, which is the whole term. */
static unsigned long arm64_kasan_shadow_max(const struct evidence_set *ev,
                                            unsigned long va,
                                            enum kasld_confidence *conf,
                                            uint32_t *src) {
  enum kasld_confidence kc = CONF_UNKNOWN;
  uint32_t ks = 0;
  int have = 0;
  unsigned long v = 0;

  for (int i = 0; ev && i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR)
      continue;
    if (o->scalar_fact == SF_KASAN_ENABLED) {
      have = 1;
      v = o->scalar_value;
      kc = o->conf;
      ks = o->id;
      break;
    }
  }
  if (have && v == 0) {
    if (conf)
      *conf = kc;
    if (src)
      *src = ks;
    return 0;
  }
  if (conf)
    *conf = CONF_UNKNOWN;
  if (src)
    *src = 0;
  return 1UL << (va - 3);
}

/* The image-base band for each VA layout at a resolved width, as a union.
 *
 * Reached when PAGE_OFFSET has NOT resolved to one value, which leak-free is
 * the normal case: the width resolves from an mmap probe, but a width admits
 * both linear-map bases, so arm64_page_offset_from_va_bits leaves two
 * candidates and the pinned path above never runs. The image base was then left
 * at the honest top with nothing stripped.
 *
 * Keyed on the WIDTH rather than on PAGE_OFFSET, which is what makes a floor
 * safe here where the pinned path has to gate it. A resolved PAGE_OFFSET is
 * ambiguous at one value -- old-VA48 and modern-VA47 share a linear-map base --
 * but a width is not: TASK_SIZE is 1 << VA_BITS under both layouts, so a
 * pre-flip VA48 kernel reports 48 and gets the VA48 union, whose pre-flip band
 * covers its low image. Each band is anchored at the UN-SLID KIMAGE_VADDR, so
 * no minimum-offset formula is assumed and every no-KASLR base is inside by
 * construction.
 *
 *   modern:   _PAGE_END(VA_BITS_MIN) + module_region, slide up to
 *             arm64_kaslr_offset_max(VA_BITS_MIN)
 *   pre-flip: VA_START + 128 MiB (modules) at the floor; the ceiling adds the
 *             second 128 MiB region (BPF, absent on v4.x) and the KASAN shadow
 *
 * Before v4.6 the image had no region of its own: it was linked TEXT_OFFSET
 * above PAGE_OFFSET, inside the linear map. That base is within 2 MiB above
 * _PAGE_END(VA_BITS), so it lies between the other two and the union already
 * covers it; only the no-KASLR holes below have to step around it.
 *
 * The two always MEET, so the union is one band and no hole is carved. That is
 * arithmetic, not a coincidence of the widths: measured from VA_START, the
 * modern floor sits at 2^(va-1) + 128 MiB, and the pre-flip ceiling at
 * 256 MiB + 2^(va-3) (shadow) + 2^(va-3) + 2^(va-2) (slide) = 256 MiB +
 * 2^(va-1). The difference is 128 MiB at every width, so admitting the shadow
 * -- which is not observable, and so must be admitted -- closes any gap the
 * bands would otherwise have. */
static int arm64_text_band_union(const struct evidence_set *ev,
                                 const struct estimate *est,
                                 struct constraint *out, int out_max) {
  unsigned long va = 0;
  if (!estimate_finset_value(&quantities[Q_VA_BITS], &est[Q_VA_BITS], &va))
    return 0;
  /* Arithmetic guard, not a policy one: the band arithmetic shifts by va - 3,
   * so anything that would underflow is refused. Which widths are admissible is
   * the arch header's VA_BITS_CANDIDATES to say, and estimate_finset_value only
   * ever returns one of those -- naming the narrowest here as well would go
   * stale the moment a width is added. */
  if (va < 4ul || va >= sizeof(unsigned long) * 8)
    return 0;

  const unsigned long va_min = va < 48ul ? va : 48ul;
  const unsigned long m_lo =
      arm64_page_end_for(va_min) + ARM64_MODULE_REGION_SIZE_MIN;
  /* The un-slid ceilings are kept apart from the slid ones because the no-KASLR
   * cap below is exactly the slide term dropped. */
  const unsigned long m_hi_unslid =
      arm64_page_end_for(va_min) + ARM64_MODULE_REGION_SIZE;
  const unsigned long m_hi = m_hi_unslid + arm64_kaslr_offset_max(va_min);

  /* The pre-flip partner of a measured 52 is the 48-bit layout: pre-flip never
   * offered a 52-bit kernel VA, and the one configuration that showed userspace
   * 52 bits kept the kernel at 48. Same pairing as
   * arm64_page_offset_from_va_bits. */
  const unsigned long va_old = (va == 52ul) ? 48ul : va;
  const unsigned long vstart = arm64_page_offset_for(va_old);
  const unsigned long p_lo = vstart + ARM64_MODULE_REGION_SIZE_MIN;
  enum kasld_confidence shadow_conf = CONF_UNKNOWN;
  uint32_t shadow_src = 0;
  /* KIMAGE_VADDR is where the pre-flip image REGION starts; _text sits
   * TEXT_OFFSET above it, which the modern layout does not have. Omitting the
   * term puts the ceiling exactly on KIMAGE_VADDR and excludes every kernel
   * built with the default 0x80000 -- the whole v5.0..v5.3 window, where the
   * BPF region exists and TEXT_OFFSET had not yet been zeroed. */
  const unsigned long p_hi_unslid =
      vstart + 2ul * ARM64_MODULE_REGION_SIZE_MIN +
      arm64_kasan_shadow_max(ev, va_old, &shadow_conf, &shadow_src) +
      ARM64_PREFLIP_TEXT_OFFSET_MAX;
  const unsigned long p_hi = p_hi_unslid + arm64_kaslr_offset_max(va_old);

  const unsigned long lo = p_lo < m_lo ? p_lo : m_lo;
  const unsigned long hi = p_hi > m_hi ? p_hi : m_hi;
  const uint32_t src = est[Q_VA_BITS].lo_binding;

  int n = 0;
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = lo;
    c->conf = CONF_INFERRED;
    c->derived_from[0] = src;
    c->lineage_count = src ? 1 : 0;
    snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
  }
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_UPPER_BOUND;
    c->value = hi;
    c->conf = CONF_INFERRED;
    c->derived_from[0] = src;
    c->lineage_count = src ? 1 : 0;
    snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
  }

  /* No-KASLR: neither layout slides, so the ceiling is the slide term dropped
   * -- the higher of the two un-slid KIMAGE_VADDRs. Which of the two the kernel
   * used is still unknown, and so is its module-region size, so this stays an
   * upper bound rather than a pin; the union floor above already bounds below
   * and covers both layouts. Capped to the signal's confidence and to inferred,
   * so a real text leak still wins, and skipped where a leak has already raised
   * the floor past it. Same discipline as the pinned path's own cap. */
  {
    enum kasld_confidence sig_conf = CONF_UNKNOWN;
    const uint32_t sig_id = arm64_no_slide_signal(ev, &sig_conf);
    /* ARM64_PHYS_GRAFT_MAX: an un-slid base is not KIMAGE_VADDR exactly. The
     * displacement's low bits come from the image's physical load address, not
     * from the seed, so a no-seed kernel loaded finer than MIN_KIMG_ALIGN sits
     * above the un-slid edge. See the header for the two configurations that
     * load it finer; both run rather than refusing, so each band's top admits
     * the residue -- the graft predates both layouts, so it applies to the
     * pre-flip top as well as the modern one. */
    const unsigned long p_top = p_hi_unslid + ARM64_PHYS_GRAFT_MAX;
    const unsigned long m_top = m_hi_unslid + ARM64_PHYS_GRAFT_MAX;
    const unsigned long cap = m_top > p_top ? m_top : p_top;
    const enum kasld_confidence sig_cap =
        sig_conf < CONF_INFERRED ? sig_conf : CONF_INFERRED;
    if (sig_id != 0 && n < out_max && cap >= est[Q_VIRT_IMAGE_BASE].lo) {
      struct constraint *c = &out[n++];
      memset(c, 0, sizeof(*c));
      c->q = Q_VIRT_IMAGE_BASE;
      c->op = C_UPPER_BOUND;
      c->value = cap;
      c->conf = sig_cap;
      c->derived_from[0] = sig_id;
      c->lineage_count = 1;
      snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
    }
    /* And the spans between the un-slid bands, which is where the narrowing
     * actually is. With the slide admitted the bands meet and there is nothing
     * to carve; drop the slide and they separate -- each is at most the
     * module-region spread, a couple of GiB, while the distance between them is
     * most of the address space. Capping the ceiling alone leaves that distance
     * in the count and is worth under a bit; excluding it is worth ten.
     *
     * Sound because a no-KASLR base is one layout's link-time KIMAGE_VADDR
     * PLUS the physical-placement residue, and only one other base lies between
     * the two bands once each carries that term: the modern one is _PAGE_END +
     * module_region, the pre-flip one VA_START + its own regions, and neither
     * can land in the gap. The hole therefore opens above the GRAFTED pre-flip
     * top, not above the link-time one -- starting it a byte above
     * p_hi_unslid would exclude a pre-flip image the bootloader placed off the
     * MIN_KIMG_ALIGN grid. Carried at the signal's confidence like the cap
     * above, so a text leak still overrides it.
     *
     * The other base is the v4.0 .. v4.5 one, linked TEXT_OFFSET above
     * PAGE_OFFSET and never displaced from there: those kernels are not
     * relocatable, so the residue does not apply. The gap is therefore carved
     * as two holes, either side of the 2 MiB it can occupy. */
    const unsigned long linear_lo = arm64_page_offset_preflip_for(va_old);
    const struct {
      unsigned long lo, hi;
    } holes[] = {
        {p_top + 1ul, linear_lo - 1ul},
        {linear_lo + ARM64_PREFLIP_TEXT_OFFSET_MAX, m_lo - 1ul},
    };
    for (size_t h = 0; h < sizeof(holes) / sizeof(holes[0]); h++) {
      if (sig_id == 0 || n >= out_max || holes[h].lo > holes[h].hi)
        continue;
      struct constraint *c = &out[n++];
      memset(c, 0, sizeof(*c));
      c->q = Q_VIRT_IMAGE_BASE;
      c->op = C_EXCLUDE;
      c->value = holes[h].lo;
      c->value2 = holes[h].hi;
      /* Where a read config shrank the shadow, this hole reaches addresses a
       * KASAN kernel could occupy, so it is no better than the fact that ruled
       * one out. Where the shadow stands admitted the hole is the narrower one
       * and rests on the disabled marker alone. */
      c->conf = shadow_src ? kasld_conf_min(sig_cap, shadow_conf) : sig_cap;
      c->derived_from[0] = sig_id;
      c->lineage_count = 1;
      if (shadow_src && c->lineage_count < MAX_LINEAGE)
        c->derived_from[c->lineage_count++] = shadow_src;
      snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
    }
  }
  return n;
}

int rule_arm64_text_base(const struct evidence_set *ev,
                         const struct estimate *est, struct constraint *out,
                         int out_max) {
  if (out_max < 1)
    return 0;

  const struct estimate *po = &est[Q_PAGE_OFFSET];
  /* A resolved PAGE_OFFSET gives the tighter single band below. Without one --
   * the leak-free case, where the width resolves but the layout does not -- the
   * two layouts' bands are emitted as a union instead. */
  unsigned long po_pin;
  if (!quantity_pinned(Q_PAGE_OFFSET, po, &po_pin))
    return arm64_text_band_union(ev, est, out, out_max);

  /* Map the resolved PAGE_OFFSET back to its VA_BITS (PAGE_OFFSET = -(1<<va)).
   */
  static const unsigned long cands[] = VA_BITS_CANDIDATES;
  const int ncands = (int)(sizeof(cands) / sizeof(cands[0]));
  unsigned long va = 0;
  for (int k = 0; k < ncands; k++) {
    if (arm64_page_offset_for(cands[k]) == po_pin) {
      va = cands[k];
      break;
    }
  }
  if (va == 0)
    return 0; /* resolved PAGE_OFFSET is not a known candidate */

  unsigned long va_min = va < 48ul ? va : 48ul;
  unsigned long page_end = arm64_page_end_for(va_min);
  unsigned long kimg_lo = page_end + ARM64_MODULE_REGION_SIZE_MIN;
  unsigned long kimg_hi = page_end + ARM64_MODULE_REGION_SIZE;
  unsigned long ceiling = kimg_hi + arm64_kaslr_offset_max(va_min);

  int n = 0;

  /* FLOOR — only when the resolved PAGE_OFFSET proves the modern layout. The
   * ambiguous value (va == 47) is shared with the pre-v5.4 VA48 low image,
   * whose base is below this floor; leaving it at the honest top keeps that
   * sound. See the header for why this gate is neither "always" nor "never". */
  if (va != ARM64_TEXT_AMBIGUOUS_VA && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = kimg_lo;
    c->conf = CONF_INFERRED;
    c->derived_from[0] = po->lo_binding;
    c->lineage_count = po->lo_binding ? 1 : 0;
    snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
  }

  /* CEILING — an upper bound the low old layout cannot violate, so always safe
   * to narrow. Inferred; a real leak overrides. */
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_UPPER_BOUND;
    c->value = ceiling;
    c->conf = CONF_INFERRED;
    c->derived_from[0] = po->lo_binding;
    c->lineage_count = po->lo_binding ? 1 : 0;
    snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
  }

  /* No-KASLR: the base did not SLIDE, but it is not KIMAGE_VADDR(VA_BITS_MIN)
   * exactly either. The displacement's low bits below MIN_KIMG_ALIGN are copied
   * from the image's physical load address rather than drawn from the seed, so
   * a no-seed kernel loaded at a finer alignment sits that far above the
   * un-slid edge; ARM64_PHYS_GRAFT_MAX bounds it and the header names the
   * configurations that produce it. The module-region size is unknown, so cap
   * at the largest candidate plus that residue — UPPER bound only, sound for
   * the low old layout too. The floor (above, when unambiguous) already bounds
   * below. Capped to the disabled signal's confidence (and to inferred), so a
   * real text leak still wins. Skip if the cap falls below the current floor
   * (e.g. a real leak already raised it). */
  enum kasld_confidence sig_conf = CONF_UNKNOWN;
  const uint32_t sig_id = arm64_no_slide_signal(ev, &sig_conf);
  if (sig_id != 0 && n < out_max) {
    const struct estimate *vt = &est[Q_VIRT_IMAGE_BASE];
    const unsigned long nokaslr_cap = kimg_hi + ARM64_PHYS_GRAFT_MAX;
    if (nokaslr_cap >= vt->lo) {
      struct constraint *c = &out[n++];
      memset(c, 0, sizeof(*c));
      c->q = Q_VIRT_IMAGE_BASE;
      c->op = C_UPPER_BOUND;
      c->value = nokaslr_cap;
      c->conf = sig_conf < CONF_INFERRED ? sig_conf : CONF_INFERRED;
      c->derived_from[0] = sig_id;
      c->lineage_count = 1;
      snprintf(c->origin, ORIGIN_LEN, "arm64_text_base");
    }
  }
  return n;
}

#else

int rule_arm64_text_base(const struct evidence_set *ev,
                         const struct estimate *est, struct constraint *out,
                         int out_max) {
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
}

#endif
