// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: the low 16 bits of the arm32 image base.
//
// arm32 links _text at PAGE_OFFSET + TEXT_OFFSET, and the kernel does not build
// unless that address ends in 0x8000:
//
//     #if (KERNEL_RAM_VADDR & 0xffff) != 0x8000
//     #error KERNEL_RAM_VADDR must start at 0xXXXX8000
//
// The 32 KiB below _text hold the boot page tables, which is why. TEXT_OFFSET
// itself is not a closed list: arch/arm/Makefile gives one per platform, and
// vendor trees add their own, some from the kernel config. So the low bits are
// known, and nothing here bounds the rest.
//
// The physical base ends the same way. It is PHYS_OFFSET + TEXT_OFFSET, and RAM
// is mapped in sections of 1 MiB or more, so PHYS_OFFSET has no low bits to
// add.
//
// https://elixir.bootlin.com/linux/v6.12/source/arch/arm/kernel/head.S#L33
// https://elixir.bootlin.com/linux/v6.12/source/arch/arm/kernel/vmlinux.lds.S#L49
//
// IMAGE_ALIGN stays at 32 KiB, the largest power of two that divides the base.
// An execute-in-place kernel keeps its text in flash, outside the linear map,
// and is not modelled.
//
// arm32 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

#if defined(__arm__) && !defined(__aarch64__)
#define ARM32_TEXT_LOW_BITS 0x8000ul
#define ARM32_TEXT_STEP 0x10000ul

/* Fill everything but the quantity, which each call site names. */
static void set_step(struct constraint *c) {
  memset(c, 0, sizeof(*c));
  c->op = C_STRIDE;
  c->value = ARM32_TEXT_LOW_BITS;
  c->value2 = ARM32_TEXT_STEP;
  c->conf = CONF_PARSED; /* fixed by the architecture, so no lineage */
  snprintf(c->origin, ORIGIN_LEN, "arm32_text_low_bits");
}
#endif

int rule_arm32_text_low_bits(const struct evidence_set *ev,
                             const struct estimate *est, struct constraint *out,
                             int out_max) {
  (void)ev;
  (void)est;
#if defined(__arm__) && !defined(__aarch64__)
  int n = 0;
  if (n < out_max) {
    set_step(&out[n]);
    out[n++].q = Q_VIRT_IMAGE_BASE;
  }
  if (n < out_max) {
    set_step(&out[n]);
    out[n++].q = Q_PHYS_IMAGE_BASE;
  }
  return n;
#else
  (void)out;
  (void)out_max;
  return 0;
#endif
}
