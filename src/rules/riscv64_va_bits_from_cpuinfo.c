// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: take /proc/cpuinfo's "mmu : sv48" as the running paging mode on a
// kernel that chooses its linear-map base at boot.
//
// Kernels from v5.17 on print the mode they run. Older ones run SV39 only and
// copy the line from the device tree, where it describes the CPU, so an SV39
// kernel on an SV48-capable CPU prints sv48 as well. proc_cpuinfo therefore
// states the width as what the CPU supports (SF_CPU_VIRT_ADDR_BITS), and it is
// the running one only where something else shows the newer kind of kernel.
//
// A linear-map base below RISCV_LEGACY_PAGE_OFFSET shows it. SV48 support made
// the base a boot-time choice (e8a62cc26ddf), and the next commit of the same
// series made the line report the mode chosen (73c7c8f68e72), both v5.17-rc1.
// riscv64_page_offset_layout says where that bound comes from. As confident as
// the bound, and never above CONF_INFERRED.
//
// ASSUMPTION: no tree carries the first change without the second.
//
// A live run does not depend on this: mmap_riscv64_va_bits measures the mode.
//
// arch/riscv/kernel/cpu.c; arch/riscv/mm/init.c
//
// riscv64 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_riscv64_va_bits_from_cpuinfo(const struct evidence_set *ev,
                                      const struct estimate *est,
                                      struct constraint *out, int out_max) {
#if defined(__riscv) && __riscv_xlen == 64
  if (out_max < 1)
    return 0;

  enum kasld_confidence conf = CONF_UNKNOWN;
  uint32_t src = 0;
  const unsigned long width =
      kasld_scalar_fact_value(ev, SF_CPU_VIRT_ADDR_BITS, &conf, &src);
  if (width == 0)
    return 0;

  /* The window's top, so that every base still possible is a boot-time one. */
  const struct estimate *po = &est[Q_PAGE_OFFSET];
  unsigned long po_lo = 0, po_hi = 0;
  if (!quantity_window(Q_PAGE_OFFSET, po, &po_lo, &po_hi) ||
      po_hi >= (unsigned long)RISCV_LEGACY_PAGE_OFFSET)
    return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_VA_BITS;
  c->op = C_EQUALS;
  c->value = width;
  c->conf = kasld_conf_min(kasld_conf_min(conf, CONF_INFERRED),
                           kasld_edge_conf(po->hi_conf));
  c->derived_from[c->lineage_count++] = src;
  if (po->hi_binding)
    c->derived_from[c->lineage_count++] = po->hi_binding;
  snprintf(c->origin, ORIGIN_LEN, "riscv64_va_bits_from_cpuinfo");
  return 1;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
