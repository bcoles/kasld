// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: riscv64 linear-map base from the paging mode and the kind of kernel.
//
// Up to v5.16 PAGE_OFFSET is CONFIG_PAGE_OFFSET, 0xffffffe000000000 or
// 0xffffffff80000000. From v5.17 it is chosen at boot along with the paging
// mode, and no choice is above 0xffffffd800000000. SV48 came with that change
// and SV57 one release later. Each has had one base, and SV39 has had four, two
// from each kind of kernel.
//
// The base is therefore one of those used with a paging mode still possible,
// and no address between two of them. This is as trusted as the width is, and
// never above CONF_INFERRED. With a width of 48 or 57 it is the base itself.
//
// An SV39 kernel can be of either kind, and which one decides where its text
// can be (riscv64_text_base). Four things tell them apart, none of them a
// version number:
//
//   CONFIG_PAGE_OFFSET. A value at or above RISCV_LEGACY_PAGE_OFFSET is the
//     base itself. A lower one is the base of the widest paging mode, so the
//     running base is at or above it and at or below
//     RISCV_RUNTIME_PAGE_OFFSET_MAX.
//
//   A config without that option. It was removed in v6.15, after the SV39 base
//     moved down to RISCV_SV39_PAGE_OFFSET_MIN in v6.11, and no mode has had a
//     higher one since. With the mode known to be SV39 this is the base itself.
//
//   CONFIG_RANDOMIZE_BASE. The slide is applied to the image's own mapping in
//     setup_vm(), in kernels that already choose the base at boot.
//
//   VmallocTotal. The older kernels end vmalloc one byte below PAGE_OFFSET and
//     give it half of what lies above, so the total is -PAGE_OFFSET / 2 - 1 and
//     states the base. The newer ones end it at PAGE_OFFSET and give it
//     2^(VA_BITS - 3) bytes, a whole number of kB.
//
// The config carries its own confidence: a file bound to the running kernel is
// proof, a stray one is not. VmallocTotal is held at CONF_HEURISTIC because a
// container can substitute /proc/meminfo, so it shapes the likely window only.
//
// ASSUMPTION: a kernel with riscv64 KASLR also chooses its base at boot. KASLR
// came later than that change. A tree that carried KASLR back without it would
// have its base cut off by the upper bound. So would one that dropped the
// option and kept the SV39 base from before v6.11.
//
// ASSUMPTION: no kernel uses a base that is not listed. CONFIG_PAGE_OFFSET has
// no prompt, so another one takes a change to the source, and it has to be
// added here. A config that states it outranks the list.
//
// arch/riscv/Kconfig; arch/riscv/include/asm/pgtable.h; arch/riscv/mm/init.c
//
// riscv64 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/quantity.h"

#include <string.h>

#if defined(__riscv) && __riscv_xlen == 64
static int state(struct constraint *c, enum constraint_op op,
                 unsigned long value, enum kasld_confidence conf,
                 uint32_t src) {
  memset(c, 0, sizeof(*c));
  c->q = Q_PAGE_OFFSET;
  c->op = op;
  c->value = value;
  c->conf = conf;
  c->derived_from[0] = src;
  c->lineage_count = src ? 1 : 0;
  snprintf(c->origin, ORIGIN_LEN, "riscv64_page_offset_layout");
  return 1;
}

/* Every base a kernel has used and the width it ran with, lowest first. */
static const struct {
  unsigned long va_bits, base;
} used[] = {
    {57, RISCV_SV57_PAGE_OFFSET},     {48, RISCV_SV48_PAGE_OFFSET},
    {39, RISCV_SV39_PAGE_OFFSET_MIN}, {39, RISCV_RUNTIME_PAGE_OFFSET_MAX},
    {39, RISCV_LEGACY_PAGE_OFFSET},   {39, RISCV_SV39_PAGE_OFFSET_MAX},
};
#endif

int rule_riscv64_page_offset_layout(const struct evidence_set *ev,
                                    const struct estimate *est,
                                    struct constraint *out, int out_max) {
#if defined(__riscv) && __riscv_xlen == 64
  int n = 0;
  enum kasld_confidence conf = CONF_UNKNOWN;
  uint32_t src = 0;

  /* The bases of the widths still possible. */
  const struct estimate *va = &est[Q_VA_BITS];
  unsigned long bases[sizeof(used) / sizeof(used[0])];
  int n_bases = 0;
  for (size_t i = 0; i < sizeof(used) / sizeof(used[0]); i++)
    if (quantity_admits(Q_VA_BITS, va, used[i].va_bits))
      bases[n_bases++] = used[i].base;
  n += kasld_emit_one_of(
      out, out_max, Q_PAGE_OFFSET, bases, n_bases,
      kasld_conf_min(kasld_edge_conf(va->lo_conf), CONF_INFERRED),
      va->lo_binding, "riscv64_page_offset_layout");

  /* A no-MMU kernel's value is a physical address, which says nothing here. */
  const unsigned long config =
      kasld_scalar_fact_agreed(ev, SF_VIRT_CONFIG_PAGE_OFFSET, &conf, &src);
  if (config >= (unsigned long)RISCV_LEGACY_PAGE_OFFSET) {
    if (n < out_max)
      n += state(&out[n], C_EQUALS, config, conf, src);
  } else if (config >= (unsigned long)PAGE_OFFSET_MIN) {
    if (n < out_max)
      n += state(&out[n], C_LOWER_BOUND, config, conf, src);
    if (n < out_max)
      n += state(&out[n], C_UPPER_BOUND, RISCV_RUNTIME_PAGE_OFFSET_MAX, conf,
                 src);
  }

  if (kasld_scalar_fact_value(ev, SF_CONFIG_NO_PAGE_OFFSET, &conf, &src) &&
      n < out_max)
    n += state(&out[n], C_UPPER_BOUND, RISCV_SV39_PAGE_OFFSET_MIN,
               kasld_conf_min(conf, CONF_INFERRED), src);

  if (kasld_scalar_fact_value(ev, SF_KASLR_COMPILED_IN, &conf, &src) &&
      n < out_max)
    n += state(&out[n], C_UPPER_BOUND, RISCV_RUNTIME_PAGE_OFFSET_MAX,
               kasld_conf_min(conf, CONF_INFERRED), src);

  /* Compared at kB, the resolution /proc/meminfo publishes. */
  const unsigned long total =
      kasld_scalar_fact_value(ev, SF_VMALLOC_TOTAL, &conf, &src);
  if (total && n < out_max) {
    static const unsigned long fixed[] = {RISCV_LEGACY_PAGE_OFFSET,
                                          RISCV_SV39_PAGE_OFFSET_MAX};
    static const unsigned long widths[] = VA_BITS_CANDIDATES;
    conf = kasld_conf_min(conf, CONF_HEURISTIC);
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); i++)
      if (total >> 10 == ((0ul - fixed[i]) / 2 - 1) >> 10)
        return n + state(&out[n], C_EQUALS, fixed[i], conf, src);
    for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++)
      if (total >> 10 == (1ul << (widths[i] - 3)) >> 10)
        return n + state(&out[n], C_UPPER_BOUND, RISCV_RUNTIME_PAGE_OFFSET_MAX,
                         conf, src);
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
