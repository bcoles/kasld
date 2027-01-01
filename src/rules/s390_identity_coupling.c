// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: s390 virtual and physical image base are one number on an
// identity-mapped kernel.
//
// Until the physical and virtual kernel address spaces were uncoupled, s390 ran
// the kernel at the address it was loaded at: __pa(x) and __va(x) are both x
// (arch/s390/include/asm/page.h), so
//
//     virt_text == phys_text
//
// and whatever bounds one base bounds the other. /proc/kallsyms gives the
// physical base without /proc/iomem, and a physical leak gives the virtual
// base, which otherwise keeps a window spanning both layouts. The direct map
// starts at 0 for the same reason.
//
// An uncoupled kernel places the two independently, sharing only the low 20
// bits (s390_text_segment_mod, s390_phys_segment_mod), so the layout is
// established first and nothing is emitted until it is. Two witnesses license
// the rule:
//
//   the virtual window    ending below S390_MAX_DCSS_ADDR. No uncoupled kernel
//                         places its image there; see
//                         s390_layout_from_image_ceiling().
//   the kernel config     read, and lacking CONFIG_KERNEL_IMAGE_BASE. This is
//                         what lets a physical leak reach the virtual base: a
//                         physical address does not tell the layouts apart.
//
// kasld_module_anchor_proven() gives the combined answer, so a module address
// or a config that contradicts the licence withdraws it.
//
// Soundness:
//   * Each emitted bound is a bound already held on an equal quantity, so it
//     excludes the true base only where that bound does.
//   * The rule reads and writes both bases. Every value it writes is read from
//     the other one, never computed from the one it bounds; that one's own
//     window is read only for the licence and to skip a bound that would say
//     nothing new. The licence holds for any window that contains the true
//     base, and further narrowing cannot withdraw it.
//   * Confidence is the least of the edge copied, the licence, and
//     CONF_DERIVED, so a direct observation of either base outranks the copy.
//
// s390 only; inert elsewhere and while the layout is unproven.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

#if defined(__s390x__) || defined(__zarch__)
/* What proves the layout, and how far it is trusted. */
struct licence {
  enum kasld_confidence conf;
  uint32_t id;
};

/* Fill everything but the quantity, which each call site names. */
static void copy_edge(struct constraint *c, enum constraint_op op,
                      unsigned long value, enum kasld_confidence edge_conf,
                      uint32_t edge_id, const struct licence *lic) {
  memset(c, 0, sizeof(*c));
  c->op = op;
  c->value = value;
  c->conf = kasld_conf_min(kasld_conf_min(edge_conf, lic->conf), CONF_DERIVED);
  c->derived_from[c->lineage_count++] = edge_id;
  if (lic->id != 0 && lic->id != edge_id)
    c->derived_from[c->lineage_count++] = lic->id;
  snprintf(c->origin, ORIGIN_LEN, "s390_identity_coupling");
}
#endif

int rule_s390_identity_coupling(const struct evidence_set *ev,
                                const struct estimate *est,
                                struct constraint *out, int out_max) {
#if defined(__s390x__) || defined(__zarch__)
  const struct estimate *vt = &est[Q_VIRT_IMAGE_BASE];
  const struct estimate *pt = &est[Q_PHYS_IMAGE_BASE];

  if (kasld_module_anchor_proven(ev, vt->lo, vt->hi) != S390_LAYOUT_IDENTITY)
    return 0;

  /* The more trusted of the two witnesses. The combined answer can also rest on
   * a module address alone; that takes an image above S390_MAX_DCSS_ADDR and no
   * readable config, and is declined. */
  struct licence lic = {CONF_UNKNOWN, 0};
  unsigned long sel = 0;
  enum kasld_confidence sel_conf = CONF_UNKNOWN;
  uint32_t sel_id = 0;
  if (kasld_scalar_fact_present(ev, SF_VIRT_KERNEL_IMAGE_BASE, &sel, &sel_conf,
                                &sel_id) &&
      s390_layout_from_config(1, sel) == S390_LAYOUT_IDENTITY) {
    lic.conf = sel_conf;
    lic.id = sel_id;
  }
  if (s390_layout_from_image_ceiling(vt->hi) == S390_LAYOUT_IDENTITY &&
      vt->hi_conf > lic.conf) {
    lic.conf = vt->hi_conf;
    lic.id = vt->hi_binding;
  }
  if (lic.conf == CONF_UNKNOWN)
    return 0;

  int n = 0;
  if (n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PAGE_OFFSET;
    c->op = C_EQUALS;
    c->value = 0;
    c->conf = kasld_conf_min(lic.conf, CONF_DERIVED);
    if (lic.id != 0)
      c->derived_from[c->lineage_count++] = lic.id;
    snprintf(c->origin, ORIGIN_LEN, "s390_identity_coupling");
  }

  /* An edge with no binding is the quantity's honest top and says nothing. */
  if (vt->hi_binding != 0 && vt->hi < pt->hi && n < out_max) {
    copy_edge(&out[n], C_UPPER_BOUND, vt->hi, vt->hi_conf, vt->hi_binding,
              &lic);
    out[n++].q = Q_PHYS_IMAGE_BASE;
  }
  if (vt->lo_binding != 0 && vt->lo > pt->lo && n < out_max) {
    copy_edge(&out[n], C_LOWER_BOUND, vt->lo, vt->lo_conf, vt->lo_binding,
              &lic);
    out[n++].q = Q_PHYS_IMAGE_BASE;
  }
  if (pt->hi_binding != 0 && pt->hi < vt->hi && n < out_max) {
    copy_edge(&out[n], C_UPPER_BOUND, pt->hi, pt->hi_conf, pt->hi_binding,
              &lic);
    out[n++].q = Q_VIRT_IMAGE_BASE;
  }
  if (pt->lo_binding != 0 && pt->lo > vt->lo && n < out_max) {
    copy_edge(&out[n], C_LOWER_BOUND, pt->lo, pt->lo_conf, pt->lo_binding,
              &lic);
    out[n++].q = Q_VIRT_IMAGE_BASE;
  }
  return n;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
