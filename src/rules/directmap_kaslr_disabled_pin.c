// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: x86_64 direct-map KASLR-disabled pin (page_offset / vmalloc / vmemmap).
//
// arch/x86/mm/kaslr.c:kernel_randomize_memory() returns BEFORE touching any
// base when !kaslr_memory_enabled(), and
//
//   kaslr_memory_enabled() = kaslr_enabled() && !IS_ENABLED(CONFIG_KASAN)
//
// (identical in linux-6.6 … 7.0 and mainline). So page_offset_base /
// vmalloc_base / vmemmap_base keep their compile-time defaults whenever KASLR
// is off (SF_VIRT_KASLR_DISABLED) OR CONFIG_KASAN=y (SF_KASAN_ENABLED) — and on
// x86_64 __PAGE_OFFSET / VMALLOC_START / VMEMMAP_START ARE those variables
// unconditionally (page_64_types.h, pgtable_64_types.h), so the runtime base
// equals the constant. The non-obvious case is KASAN with
// CONFIG_RANDOMIZE_MEMORY=y: the config advertises a randomized direct map but
// KASAN overrides it at runtime — common on syzkaller / CTF / debug kernels.
//
// On a positive disable signal, pin all three bases to the paging-level default
// (L4 = VA 48, L5 = VA 57). The level comes from SF_VIRT_ADDR_BITS, whose
// contract is the ACTIVE width and not the CPU's advertised one. Two components
// publish it on x86_64 and neither can overstate the level: proc_cpuinfo emits
// only the width 48, where a 48-bit-virtual CPU cannot run 5-level paging and
// L4 is certain, and withholds 57 because that is capability alone;
// mmap_x86_64_va_bits probes a VA above the 4-level ceiling, which maps only
// where 5-level paging is live, and so states 48 or 57 from the running
// kernel. Both are leak-free, so the pin can fire without any direct-map leak.
// A resolved Q_VA_BITS is the fallback when neither spoke — e.g.
// x86_64_la57_from_directmap, from a directmap leak's top bits.
// CONFIG_RANDOMIZE_BASE is independent of the memory randomization, so kernel
// TEXT stays randomized; this pins only the direct-map side.
//
// Soundness:
//   * Fires only on a positive disable signal AND a resolved VA width.
//   * The width taken is the lowest published, so a component that stated the
//     CPU's advertised width could not raise the level to L5.
//   * The pinned values are exact, non-config-tunable kernel constants for the
//     resolved level — no window-containment read is needed, and an
//     out-of-window C_EQUALS is dropped by the engine's meet as a conflict.
//   * The only estimate read is est[Q_VA_BITS] (the level): cross-quantity, not
//     a self-edge on the bases written here, and acyclic — Q_VA_BITS derives
//     from the directmap observation, never from est[Q_PAGE_OFFSET].
//   * A higher-confidence real direct-map leak still wins via the resolver's
//     conflict handling.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_directmap_kaslr_disabled_pin(const struct evidence_set *ev,
                                      const struct estimate *est,
                                      struct constraint *out, int out_max) {
#if defined(__x86_64__) || defined(__amd64__)
  uint32_t sig_id = 0, va_id = 0;
  enum kasld_confidence sig_conf = CONF_UNKNOWN, va_conf = CONF_UNKNOWN;
  unsigned long va_bits = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR)
      continue;
    if ((o->scalar_fact == SF_KASAN_ENABLED ||
         o->scalar_fact == SF_VIRT_KASLR_DISABLED) &&
        o->scalar_value != 0) {
      if (sig_id == 0) {
        sig_id = o->id;
        sig_conf = o->conf;
      }
    } else if (o->scalar_fact == SF_VIRT_ADDR_BITS && o->scalar_value != 0) {
      /* The lowest published width, not whichever record comes last. Every
       * producer of this fact states the active width, so the published values
       * agree and the choice decides nothing today. A producer that published
       * the CPU's advertised width instead could only overstate the level, and
       * taking the minimum refuses to be raised by one: pinning the L5
       * constants on a 4-level kernel would place all three bases wrongly,
       * while the converse cannot arise from an advertised width. Equal values
       * keep the first, which is the most trusted. */
      if (va_bits == 0 || o->scalar_value < va_bits) {
        va_bits = o->scalar_value;
        va_id = o->id;
        va_conf = o->conf;
      }
    }
  }
  if (sig_id == 0)
    return 0;

  /* Paging level (L4 = VA 48 / L5 = VA 57): SF_VIRT_ADDR_BITS above, else a
   * resolved Q_VA_BITS — e.g. x86_64_la57_from_directmap pins it from a
   * directmap leak's top bits when no component published the width. Reading
   * est[Q_VA_BITS] is cross-quantity (not a self-edge on the bases this rule
   * writes) and acyclic — Q_VA_BITS derives from the directmap observation,
   * never from est[Q_PAGE_OFFSET]. */
  if (va_bits == 0)
    estimate_finset_value(&quantities[Q_VA_BITS], &est[Q_VA_BITS], &va_bits);
  if (va_bits == 0)
    return 0;

  /* Active paging level: 48-bit VA -> 4-level (L4), 57-bit -> 5-level (L5). */
  int l5;
  if (va_bits <= 48)
    l5 = 0;
  else if (va_bits <= 57)
    l5 = 1;
  else
    return 0; /* unexpected width — don't pin. */

  /* vmalloc and vmemmap have been based at the same address for as long as
   * their constants have existed, so the disable signal pins them outright.
   * page_offset has not: see below. */
  struct {
    enum kasld_quantity q;
    unsigned long value;
  } pins[2] = {
      {Q_VMALLOC_BASE, l5 ? VMALLOC_BASE_L5 : VMALLOC_BASE_L4},
      {Q_VMEMMAP_BASE, l5 ? VMEMMAP_BASE_L5 : VMEMMAP_BASE_L4},
  };

  /* When the level came from the cpuinfo scalar, corroborate with its
   * confidence + id; when it came from the already-resolved estimate there is
   * no observation to cite, so the pin rests on the disable signal alone. */
  enum kasld_confidence conf =
      va_id ? ((sig_conf < va_conf) ? sig_conf : va_conf) : sig_conf;
  int n = 0;

  /* Fill the fields every emission below shares. The op and value stay at each
   * call site: the confidence-floor guard finds collapsing constraints by
   * reading the source, so hiding `op = C_EQUALS` inside a helper would take
   * this rule out of its view. */
  struct constraint *c;
#define DKP_NEXT()                                                             \
  (n >= out_max                                                                \
       ? NULL                                                                  \
       : (c = &out[n++], memset(c, 0, sizeof(*c)),                             \
          c->derived_from[0] = sig_id, c->derived_from[1] = va_id,             \
          c->lineage_count = va_id ? 2 : 1,                                    \
          snprintf(c->origin, ORIGIN_LEN, "directmap_kaslr_disabled_pin"), c))

  for (int k = 0; k < 2; k++) {
    if (!DKP_NEXT())
      return n;
    c->q = pins[k].q;
    c->op = C_EQUALS;
    c->value = pins[k].value;
    c->conf = conf;
  }

  /* page_offset is the one base that has moved. A kernel from before the PTI
   * LDT remap was given its own PGD slot based the direct map one entry lower,
   * so with randomization off the base is one of TWO addresses, not one.
   *
   * At 4 levels the two sit 512 GiB apart, and a kernel built without KASLR is
   * ordinary — so the guaranteed claim is the span covering both, and the
   * current layout's value is offered as the likely answer below the sound
   * floor. That trades a 512-candidate window for not being confidently wrong
   * on every pre-remap build.
   *
   * At 5 levels they sit 256 TiB apart, and the older layout was replaced
   * before any CPU shipped that could run 5 levels, so the span would cost
   * 262144 candidates to cover a machine that exists only under emulation. The
   * pin stays exact there; PAGE_OFFSET_L5_ASSUMES_CURRENT_LAYOUT is where that
   * limit is recorded, and clearing it takes the same span as 4 levels. */
  if (l5) {
#if PAGE_OFFSET_L5_ASSUMES_CURRENT_LAYOUT
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_EQUALS;
    c->value = PAGE_OFFSET_BASE_L5;
    c->conf = conf;
#else
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_LOWER_BOUND;
    c->value = PAGE_OFFSET_BASE_MIN_L5;
    c->conf = conf;
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_UPPER_BOUND;
    c->value = PAGE_OFFSET_BASE_L5;
    c->conf = conf;
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_EQUALS;
    c->value = PAGE_OFFSET_BASE_L5;
    c->conf = kasld_conf_min(conf, CONF_HEURISTIC);
#endif
  } else {
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_LOWER_BOUND;
    c->value = PAGE_OFFSET_BASE_MIN_L4;
    c->conf = conf;
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_UPPER_BOUND;
    c->value = PAGE_OFFSET_BASE_L4;
    c->conf = conf;
    if (!DKP_NEXT())
      return n;
    c->q = Q_PAGE_OFFSET;
    c->op = C_EQUALS;
    c->value = PAGE_OFFSET_BASE_L4;
    c->conf = kasld_conf_min(conf, CONF_HEURISTIC);
  }
#undef DKP_NEXT

  return n;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
