// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: resolve Q_MODULE_BASE on 64-bit PowerPC from a module's address, or
// from the live translation mode and the page size.
//
// ppc64 defines no MODULES_VADDR, so modules are allocated from vmalloc, and
// VMALLOC_START is one of several compile-time constants. Which one depends on
// how the kernel booted and, for the hash MMU and Book3E, on which kernel it is
// (see MODULES_PLACES in the ppc64 header).
//
// PIN, from a module's address. The ranges those constants open are disjoint,
// so an address known to be a module's lies in one of them, and that range's
// first address is the base. It needs no other fact and holds for every kernel.
//
// PIN, from a radix MMU: every kernel with one puts vmalloc at the same
// address, whatever the page size.
//
// BOUNDS, from a hash MMU: the mode and the page size leave more than one base,
// so the lowest and the highest of them bound the quantity.
//
// Both selectors are observable without privilege: the mode from
// /proc/cpuinfo's "MMU" line (SF_PPC64_MMU_MODE), the page size from sysconf
// (SF_PAGE_SIZE).
//
// PROVENANCE: addresses are read as REGION_MODULE only. An address that merely
// fell in one of the ranges may be the linear map's: on a machine with enough
// RAM it reaches the lower ones.
//
// POSITIVE EVIDENCE ONLY. Every branch requires a fact to be present and to
// match a value this rule understands; nothing is concluded from a fact being
// absent. That matters most for Book3E, which is distinguished only by printing
// no "MMU" line, and a restricted or unreadable /proc/cpuinfo is
// indistinguishable from that. The band bound from module_base_bounds remains
// in either case.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <string.h>

#if defined(MODULES_BASE_PPC64_RADIX)
/* A claim about Q_MODULE_BASE, complete but for its op. */
static struct constraint *mbp_claim(struct constraint *c, unsigned long value,
                                    enum kasld_confidence conf, uint32_t src) {
  memset(c, 0, sizeof(*c));
  c->q = Q_MODULE_BASE;
  c->value = value;
  c->conf = conf;
  if (src) {
    c->derived_from[0] = src;
    c->lineage_count = 1;
  }
  snprintf(c->origin, ORIGIN_LEN, "module_base_ppc64_vmalloc");
  return c;
}

/* The base of the range the module addresses lie in, with the best-attested
 * address to cite for it. Returns 0 when there is none, and when they lie in
 * more than one: a kernel uses one range, so some address is not what it was
 * reported to be, and there is no telling which. */
static int place_from_modules(const struct evidence_set *ev,
                              unsigned long *base, enum kasld_confidence *conf,
                              uint32_t *src) {
  int found = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->type != KASLD_TYPE_VIRT || o->region != REGION_MODULE)
      continue;
    unsigned long lo, hi;
    if (!kasld_module_place(obs_anchor(o), &lo, &hi))
      continue;
    if (found && lo != *base)
      return 0;
    if (!found || o->conf > *conf) {
      *base = lo;
      *conf = o->conf;
      *src = o->id;
    }
    found = 1;
  }
  return found;
}
#endif

int rule_module_base_ppc64_vmalloc(const struct evidence_set *ev,
                                   const struct estimate *est,
                                   struct constraint *out, int out_max) {
#if defined(MODULES_BASE_PPC64_RADIX)
  (void)est;
  int n = 0;
  if (out_max < 4)
    return 0;

  unsigned long base = 0;
  enum kasld_confidence conf = CONF_UNKNOWN;
  uint32_t src = 0;
  if (place_from_modules(ev, &base, &conf, &src))
    mbp_claim(&out[n++], base, conf, src)->op = C_EQUALS;

  unsigned long mode =
      kasld_scalar_fact_value(ev, SF_PPC64_MMU_MODE, &conf, &src);
  if (mode == KASLD_PPC64_MMU_RADIX)
    mbp_claim(&out[n++], (unsigned long)MODULES_BASE_PPC64_RADIX, conf, src)
        ->op = C_EQUALS;
  if (mode != KASLD_PPC64_MMU_HASH)
    return n; /* done, or no mode, or one this rule does not model */

  /* Every base a hash kernel has used, whatever its page size. */
  mbp_claim(&out[n++], (unsigned long)MODULES_BASE_PPC64_HASH_4K_16T, conf, src)
      ->op = C_LOWER_BOUND;
  mbp_claim(&out[n++], (unsigned long)MODULES_BASE_PPC64_HASH_OWN_REGION, conf,
            src)
      ->op = C_UPPER_BOUND;

  /* 64K pages rule out the lower ones. Two facts, so the bound is only as good
   * as the weaker of them. */
  enum kasld_confidence pconf = CONF_UNKNOWN;
  uint32_t psrc = 0;
  if (kasld_scalar_fact_value(ev, SF_PAGE_SIZE, &pconf, &psrc) == 65536ul)
    mbp_claim(&out[n++], (unsigned long)MODULES_BASE_PPC64_HASH_64K,
              kasld_conf_min(conf, pconf), psrc ? psrc : src)
        ->op = C_LOWER_BOUND;
  return n;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
