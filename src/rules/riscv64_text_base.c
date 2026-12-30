// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: riscv64 kernel text base from the kernel's layout.
//
// riscv64 has had two kernel-text layouts, split at "riscv: Move kernel mapping
// outside of linear mapping" (v5.13):
//
//   In the linear map, at PAGE_OFFSET + load_offset. PAGE_OFFSET is the
//     compile-time CONFIG_PAGE_OFFSET, one of two 64-bit values:
//       0xffffffe000000000  (MAXPHYSMEM_128GB, CMODEL_MEDANY)
//       0xffffffff80000000  (MAXPHYSMEM_2GB,   CMODEL_MEDLOW, no modules)
//   In a mapping of its own at KERNEL_LINK_ADDR, the top 2 GiB, independent of
//     PAGE_OFFSET.
//
// PAGE_OFFSET kept its two compile-time values until v5.17, where it became a
// runtime value strictly below both. So the resolved PAGE_OFFSET separates the
// layouts in one direction only. Below RISCV_LEGACY_PAGE_OFFSET, the lower of
// the two, the text is at KERNEL_LINK_ADDR plus the KASLR slide, which is never
// negative (arch/riscv/mm/init.c, setup_vm()). At or above it, the text may be
// in either place, and neither is below PAGE_OFFSET.
//
// A single compile-time default is wrong for one of the two layouts, so the
// generic virt_kaslr_disabled_pin is opted out for riscv64
// (KASLR_DISABLED_PINS_VIRT_TEXT 0) and this rule owns the no-KASLR text base:
//
//   * PAGE_OFFSET resolved at or above RISCV_LEGACY_PAGE_OFFSET: a lower bound
//     of PAGE_OFFSET + IMAGE_BASE_OFFSET, since _stext cannot precede the
//     image's own .head.text. The load offset is build- and firmware-specific,
//     so nothing exact follows; module_text_bound supplies the upper bound from
//     a leaked module address. Fires whether or not KASLR is reported off: no
//     kernel with such a PAGE_OFFSET has it.
//   * PAGE_OFFSET resolved below it: a lower bound of KERNEL_LINK_ADDR, with
//     KASLR on or off. When KASLR is reported off, Q_VIRT_IMAGE_BASE is
//     KERNEL_VIRT_TEXT_DEFAULT.
//
// The second bound is up to 126 GiB above the text of an older kernel, so it is
// sound only while nothing puts the PAGE_OFFSET of such a kernel below
// RISCV_LEGACY_PAGE_OFFSET. SV48 and SV57 do put it there, and no kernel that
// old runs them. SV39 does not say which kind is running.
//
// ASSUMPTION: a kernel with a runtime PAGE_OFFSET also maps its text at
// KERNEL_LINK_ADDR. The text moved first. A tree that carried the later change
// back without the earlier one would have its text below the bound.
//
// No claim is stronger than the PAGE_OFFSET edge that selected it, so each
// is capped at that edge's confidence. Weak evidence of the kind of kernel
// moves the likely window and leaves the guaranteed one spanning both.
//
// riscv64 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

#if defined(__riscv) && __riscv_xlen == 64

int rule_riscv64_text_base(const struct evidence_set *ev,
                           const struct estimate *est, struct constraint *out,
                           int out_max) {
  if (out_max < 1)
    return 0;

  const struct estimate *po = &est[Q_PAGE_OFFSET];

  /* A compile-time PAGE_OFFSET (both MAXPHYSMEM values land here). The bound
   * comes from the resolved value, so it tracks whichever of the two is
   * running. */
  unsigned long po_lo = 0, po_hi = 0;
  const int po_known = quantity_window(Q_PAGE_OFFSET, po, &po_lo, &po_hi);
  if (po_known && po_lo >= (unsigned long)RISCV_LEGACY_PAGE_OFFSET) {
    struct constraint *c = &out[0];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = po_lo + (unsigned long)IMAGE_BASE_OFFSET;
    c->conf = kasld_conf_min(CONF_INFERRED, kasld_edge_conf(po->lo_conf));
    c->derived_from[0] = po->lo_binding;
    c->lineage_count = po->lo_binding ? 1 : 0;
    snprintf(c->origin, ORIGIN_LEN, "riscv64_text_base");
    return 1;
  }

  /* A runtime PAGE_OFFSET: text at KERNEL_LINK_ADDR or above.
   *
   * The window's TOP has to be below the compile-time values. Q_PAGE_OFFSET
   * starts out spanning both kinds, and constraints accumulate across passes,
   * so a claim made before the window settles would outlive the pass that ruled
   * it out. */
  if (!(po_known && po_hi < (unsigned long)RISCV_LEGACY_PAGE_OFFSET))
    return 0;

  int n = 0;
  const enum kasld_confidence layout_conf =
      kasld_conf_min(CONF_INFERRED, kasld_edge_conf(po->hi_conf));
  struct constraint *floor = &out[n++];
  memset(floor, 0, sizeof(*floor));
  floor->q = Q_VIRT_IMAGE_BASE;
  floor->op = C_LOWER_BOUND;
  floor->value = (unsigned long)KERNEL_LINK_ADDR;
  floor->conf = layout_conf;
  floor->derived_from[0] = po->hi_binding;
  floor->lineage_count = po->hi_binding ? 1 : 0;
  snprintf(floor->origin, ORIGIN_LEN, "riscv64_text_base");

  uint32_t sig_id = 0;
  enum kasld_confidence sig_conf = CONF_UNKNOWN;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR)
      continue;
    if (o->scalar_fact == SF_VIRT_KASLR_DISABLED && o->scalar_value != 0) {
      sig_id = o->id;
      sig_conf = o->conf;
      break;
    }
  }
  if (sig_id == 0 || n >= out_max)
    return n;

  unsigned long v = arch_default_text_base();
  const struct estimate *vt = &est[Q_VIRT_IMAGE_BASE];
  if (v == 0 || v < vt->lo || v > vt->hi)
    return n; /* default doesn't model this build; keep the wider window. */

  struct constraint *c = &out[n++];
  memset(c, 0, sizeof(*c));
  c->q = Q_VIRT_IMAGE_BASE;
  c->op = C_EQUALS;
  c->value = v;
  /* Same as virt_kaslr_disabled_pin: the default is an assumed standard-config
   * value, so cap at inferred (never above the signal) and let a real text leak
   * outrank it by confidence. */
  c->conf = kasld_conf_min(sig_conf, layout_conf);
  c->derived_from[c->lineage_count++] = sig_id;
  if (po->hi_binding)
    c->derived_from[c->lineage_count++] = po->hi_binding;
  snprintf(c->origin, ORIGIN_LEN, "riscv64_text_base");
  return n;
}

#else

int rule_riscv64_text_base(const struct evidence_set *ev,
                           const struct estimate *est, struct constraint *out,
                           int out_max) {
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
}

#endif
