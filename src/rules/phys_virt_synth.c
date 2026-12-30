// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: synthesize virt_page_offset from the directmap + DRAM leaks of one
// component.
//
// A component that leaks both a
// direct-map virtual address and a physical DRAM address pins the direct-map
// base: virt_page_offset = virt - phys + phys_base (the linear map's physical
// anchor — see the anchor note below). Taking each component's
// min(directmap virt) / min(phys DRAM), over every address it stated and
// whoever else stated the same one, yields one
// candidate per component; when all candidates agree within one KASLR alignment
// slot the result is trustworthy. On a static-direct-map arch
// (PAGE_OFFSET_FIXED
// == DIRECTMAP_STATIC: the linear-map base is a compile-time constant) the true
// base IS that single constant, so Q_PAGE_OFFSET pins to the cleanest (most
// large-page-aligned) candidate. Where the base is runtime-variable — x86_64
// (RANDOMIZE_MEMORY) and the decoupled arches whose base tracks RAM/firmware
// placement (arm64 memstart_addr, riscv64 kernel_map.page_offset, s390
// __identity_base) — the cleanest candidate is NOT guaranteed to be the base,
// so the window from the lowest candidate to the highest is stated instead.
//
// Anchor: phys_base is the physical address the kernel maps at page_offset, and
// where to read it is the architecture's LINEAR_MAP_ANCHOR answer
// (vocabulary.h). LM_ANCHOR_PHYS_OFFSET arches supply it as the compile-time
// constant; on LM_ANCHOR_DRAM_BASE arches the kernel sets it from the base of
// DRAM at boot, so it is read from evidence as the lowest phys RAM POS_BASE and
// the rule declines when none was observed. Where older kernels anchored
// elsewhere (riscv64), a candidate must also be one of
// DRAM_ANCHORED_PAGE_OFFSETS: the wrong anchor displaces it by the image's load
// offset, which is large-page aligned and so passes the alignment check. The
// other two answers get no derivation at all. On LM_ANCHOR_LOAD_ADDR arches
// (arm32, riscv32) the anchor follows the image's own physical load address,
// which RAM does not name. On LM_ANCHOR_UNKNOWABLE arches (arm64) it is
// displaced from DRAM by an amount nothing unprivileged recovers, so a
// candidate built from the DRAM base is not merely imprecise but wrong by up to
// gigabytes, in either direction.
//
// This is the mechanism that reconstructs the EXACT randomized virt_page_offset
// on a live x86_64 (RANDOMIZE_MEMORY) host from a directmap leak — far tighter
// than the directmap_page_offset_bounds window or the VAS-floor lower bound.
// Reads the resolved Q_PAGE_OFFSET window (candidates must fall inside) and
// Q_VIRT_KASLR_ALIGN (the agreement tolerance). Inert when no component
// stated both a VIRT directmap and a PHYS DRAM address.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <limits.h>
#include <string.h>

/* PAGE_OFFSET_FIXED (from vocabulary.h, defined as DIRECTMAP_STATIC): 1 on
 * every arch whose direct-map base is a compile-time constant, 0 where it is
 * runtime-variable (x86_64 RANDOMIZE_MEMORY; arm64/riscv64/s390
 * RAM-/firmware-shifted). On a fixed arch a within-align spread across
 * candidates is pairing noise, not uncertainty about a single true value, so
 * the cleanest candidate is the base; on a variable arch a mispaired candidate
 * can be cleaner than the true base, so only the spanning window is sound. */

/* Count of trailing zero bits = log2 of the largest power of two dividing v;
 * the cleanest (most large-page-aligned) candidate is the true direct-map base,
 * since a mispaired (v,p) only clears the 2 MiB PMD minimum, never the arch's
 * full PAGE_OFFSET alignment. */
static int trailing_zeros_ul(unsigned long v) {
  int n = 0;
  if (v == 0)
    return (int)(sizeof(v) * 8);
  while (!(v & 1ul)) {
    v >>= 1;
    n++;
  }
  return n;
}

/* Whether a kernel that takes its anchor from the base of DRAM can have `cand`
 * as its direct-map base. Always true where every kernel of the architecture
 * takes it from the same place. */
static int base_fits_anchor(unsigned long cand) {
#ifdef DRAM_ANCHORED_PAGE_OFFSETS
  static const unsigned long bases[] = DRAM_ANCHORED_PAGE_OFFSETS;
  for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++)
    if (cand == bases[i])
      return 1;
  return 0;
#else
  (void)cand;
  return 1;
#endif
}

/* The two addresses one component's candidate was built from. */
struct address_pair {
  uint32_t virt, phys;
};

/* The lowest address component `source` stated in the direct map, for a virtual
 * `type`, or in DRAM, for a physical one. NULL when it stated none. */
static const struct observation *lowest_stated(const struct evidence_set *ev,
                                               int source,
                                               enum kasld_addr_type type) {
  const struct observation *low = NULL;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS || o->type != type)
      continue;
    if (type == KASLD_TYPE_VIRT ? o->region != REGION_DIRECTMAP
                                : !is_phys_dram_region(o->region))
      continue;
    if (!origin_set_has(&o->origins, source))
      continue;
    if (!low || obs_anchor(o) < obs_anchor(low))
      low = o;
  }
  return low;
}

/* Whether two of the pairs were sighted apart. An address several components
 * agree on is one record, however many state it, so pairs that share one do not
 * bear each other out. */
static int corroborated(const struct address_pair *pairs, int n) {
  for (int i = 0; i < n; i++)
    for (int j = 0; j < i; j++)
      if (pairs[i].virt != pairs[j].virt && pairs[i].phys != pairs[j].phys)
        return 1;
  return 0;
}

int rule_phys_virt_synth(const struct evidence_set *ev,
                         const struct estimate *est, struct constraint *out,
                         int out_max) {
  if (out_max < 1)
    return 0;

  /* The anchor, from wherever this architecture keeps it. The rule declines
   * when it is not available rather than guessing, since the pairing delta is
   * then unknowable. There is no sound one-sided bound to fall back on.
   *
   * Residual exposure where the anchor is the observed RAM base: an emitter
   * reporting a bank the KERNEL did not take would put it below the real one,
   * and low is the dangerous direction, since the pin below is C_EQUALS. */
  unsigned long lm_base = 0;
  if (!evidence_linear_map_anchor(ev, &lm_base))
    return 0;

  /* Who stated a direct-map address: the components that can have a pair. */
  struct origin_set stated_virt;
  memset(&stated_virt, 0, sizeof(stated_virt));
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (o->valid && o->value_kind == OBS_ADDRESS &&
        o->type == KASLD_TYPE_VIRT && o->region == REGION_DIRECTMAP)
      origin_set_union(&stated_virt, &o->origins);
  }

  const struct estimate *po = &est[Q_PAGE_OFFSET];
  unsigned long cand_lo = ULONG_MAX, cand_hi = 0;
  unsigned long best = 0; /* most-aligned candidate (the true base) */
  int best_tz = -1;
  struct address_pair pairs[MAX_COMPONENTS]; /* behind each candidate */
  int n_pairs = 0;
  for (int s = origin_set_next(&stated_virt, 0); s >= 0;
       s = origin_set_next(&stated_virt, s + 1)) {
    const struct observation *virt = lowest_stated(ev, s, KASLD_TYPE_VIRT);
    const struct observation *phys = lowest_stated(ev, s, KASLD_TYPE_PHYS);
    if (!virt || !phys)
      continue;
    unsigned long v = obs_anchor(virt), p = obs_anchor(phys);
    if (p < lm_base) /* below the linear-map base: not a real directmap leak */
      continue;
    if (v < p)
      continue;
    unsigned long cand = v - p + lm_base;
    /* virt_page_offset (the direct-map base) is large-page aligned on every
     * supported arch — x86_64 RANDOMIZE_MEMORY aligns it to PUD_SIZE (1 GiB),
     * and every other arch's PAGE_OFFSET is at least PMD-aligned. A candidate
     * that isn't PMD-aligned is provably NOT the real base, which means the
     * paired (directmap virt, phys) leaks are NOT the same physical page — the
     * min/min pairing crossed two unrelated objects (e.g. a generic directmap
     * register value vs. a CR3/BSS leak). Discard it. */
    if (cand & ((2ul * 1024 * 1024) - 1))
      continue;
    if (!base_fits_anchor(cand))
      continue;
    if (!quantity_admits(Q_PAGE_OFFSET, po, cand))
      continue;
    pairs[n_pairs].virt = virt->id;
    pairs[n_pairs++].phys = phys->id;
    if (cand < cand_lo)
      cand_lo = cand;
    if (cand > cand_hi)
      cand_hi = cand;
    int tz = trailing_zeros_ul(cand);
    if (tz > best_tz || (tz == best_tz && cand < best)) {
      best_tz = tz;
      best = cand;
    }
  }
  if (cand_lo == ULONG_MAX)
    return 0;

  unsigned long align = est[Q_VIRT_KASLR_ALIGN].lo;
  if (align < (unsigned long)KASLR_VIRT_ALIGN)
    align = (unsigned long)KASLR_VIRT_ALIGN;
  if (cand_hi - cand_lo > align) /* candidates disagree -> a bad pair */
    return 0;

  /* One component's min(directmap)/min(phys) is not provably the same physical
   * page, so one agreeing candidate can be a PMD-aligned mispairing. Only two
   * pairs of separate addresses converging on the same value corroborate it
   * enough for the guaranteed window (CONF_DERIVED); a lone candidate is a
   * heuristic (CONF_HEURISTIC, likely-window only). */
  enum kasld_confidence synth_conf =
      corroborated(pairs, n_pairs) ? CONF_DERIVED : CONF_HEURISTIC;

  int n = 0;
#if PAGE_OFFSET_FIXED
  /* Fixed-PAGE_OFFSET arch: the true direct-map base is a single architectural
   * constant, so an agreeing-within-align spread is pairing noise. Pin to the
   * cleanest (most-aligned) candidate rather than reporting a window. (When the
   * candidates are identical this is the same point the window would collapse
   * to anyway; the win is only when they differ within one slot.) */
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PAGE_OFFSET;
    c->op = C_EQUALS;
    c->value = best;
    c->conf = synth_conf;
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "phys_virt_synth");
  }
#else
  /* Randomized PAGE_OFFSET (x86_64): report the proven window. cand_hi ==
   * cand_lo still pins virt_page_offset exactly via lower==upper. */
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PAGE_OFFSET;
    c->op = C_LOWER_BOUND;
    c->value = cand_lo;
    c->conf = synth_conf;
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "phys_virt_synth");
  }
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PAGE_OFFSET;
    c->op = C_UPPER_BOUND;
    c->value = cand_hi;
    c->conf = synth_conf;
    c->lineage_count = 0;
    snprintf(c->origin, ORIGIN_LEN, "phys_virt_synth");
  }
#endif
  return n;
}
