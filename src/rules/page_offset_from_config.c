// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: pin virt_page_offset from the kernel config.
//
// On x86_32, arm32 and ppc32 the user/kernel split (CONFIG_PAGE_OFFSET /
// VMSPLIT, or ppc32's free hex field) is a pure compile-time constant: the
// configured value IS the runtime virt_page_offset, with no boot-time override.
// So reading CONFIG_PAGE_OFFSET (bridged as SF_VIRT_CONFIG_PAGE_OFFSET) and
// pinning Q_PAGE_OFFSET to it is sound — unlike the compile-time DEFAULT, which
// only guesses the common split.
//
// s390 has no such option. From v6.11 its config says whether the identity
// mapping is moved at boot (CONFIG_RANDOMIZE_IDENTITY_BASE), and where it is
// not the base is 0. The same fact carries that, so a base of 0 is a value here
// and not an absence. v6.10 always moved the mapping and has no option to say
// so; its config states nothing.
//
// https://elixir.bootlin.com/linux/v6.12/source/arch/s390/boot/startup.c#L341
//
// Gated on PAGE_OFFSET_FROM_CONFIG, NOT a raw arch check: the macro encodes the
// soundness property "CONFIG_PAGE_OFFSET is authoritative here". It is
// deliberately 0 on riscv64 (CONFIG_PAGE_OFFSET reflects the built SATP mode
// but the kernel may boot a narrower one — a kernel built with SV57 may run as
// SV48 if the CPU does not support 5-level paging) and arm64 (VA_BITS), where
// only the runtime probe is sound.
//
// C_EQUALS at the confidence of the fact: a config that may belong to another
// kernel shapes the likely window only. The engine's monotone meet drops it if
// it would fall outside the current window. Once virt_page_offset pins, the
// coupled-arch cross-quantity ceilings (highmem_32bit_bound,
// virt_ceiling_from_memtotal, ...) fire on the next pass.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_page_offset_from_config(const struct evidence_set *ev,
                                 const struct estimate *est,
                                 struct constraint *out, int out_max) {
  (void)est;
#if PAGE_OFFSET_FROM_CONFIG
  if (out_max < 1)
    return 0;

  unsigned long po;
  enum kasld_confidence conf;
  uint32_t src;
  if (!kasld_scalar_fact_present(ev, SF_VIRT_CONFIG_PAGE_OFFSET, &po, &conf,
                                 &src))
    return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_PAGE_OFFSET;
  c->op = C_EQUALS;
  c->value = po;
  c->conf = conf;
  c->derived_from[0] = src;
  c->lineage_count = 1;
  snprintf(c->origin, ORIGIN_LEN, "page_offset_from_config");
  return 1;
#else
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
