// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: cmdline `memmap=` reservations as likely physical base exclusions.
//
// Each `memmap=size$start` / `size!start` / `size#start` reservation (emitted
// by cmdline_memmap as a PHYS REGION_CMDLINE_MEMMAP extent) marks an interval
// that the KASLR code in x86's decompressor refuses to overlap. An image placed
// by it cannot start in
//
//   [start - image_size + 1, start + size - 1]
//
// the same inclusive integer hole shape as initrd_phys_exclude /
// cmdline_phys_exclude. Emitted as C_EXCLUDE on Q_PHYS_IMAGE_BASE — interior
// holes do not move the headline lo/hi; they show up in the hole-aware slot
// count.
//
// CONF_HEURISTIC, so the likely window only: the reservation is applied by the
// running kernel, after the image has been placed, and not every kernel is
// placed by code that looks at it.
//   - The decompressor reads `memmap=` from v4.11 (f28442497b5c), and more than
//     the last option from v4.13 (d52e7d5a952c). It keeps four reservations and
//     ignores a further `memmap=` option.
//   - An EFI boot from v6.6 (a1b87d54f4e4) skips the decompressor, and the EFI
//     stub does not compare the slot it takes with the reservations. From
//     15aa8fb852f9 (v6.10) that is the lowest free slot instead of a random
//     one, which a reservation can still cover.
//   - With KASLR off the image stays where the boot loader put it.
// A kernel inside a reservation runs: e820_add_kernel_range() marks the memory
// it occupies as RAM again (arch/x86/kernel/setup.c).
// The initrd and cmdline-buffer exclusions differ in kind: that memory was in
// use when the image was placed.
//
// Unlike the single-interval exclusion rules (initrd / cmdline buffer), this
// rule iterates EVERY observed reservation, each an independent zone. The
// output array is bounded by ENGINE_RULE_MAX_EMIT; the engine reports a cmdline
// that produces more than it accepts.
//
// Reads PHYS REGION_CMDLINE_MEMMAP observations + SF_IMAGE_SIZE_MIN; emits
// nothing when either is absent. Decoupled arches only (x86_64).
//
// References:
// https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L118
// https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/libstub/x86-stub.c#L868
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_cmdline_memmap_phys_exclude(const struct evidence_set *ev,
                                     const struct estimate *est,
                                     struct constraint *out, int out_max) {
  (void)est;
#if TEXT_TRACKS_DIRECTMAP
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#else
  enum kasld_confidence kconf = CONF_UNKNOWN;
  uint32_t ksrc = 0;
  unsigned long ksize = evidence_image_size_min(ev, &kconf, &ksrc);
  if (ksize == 0)
    return 0;

  int n = 0;
  for (int i = 0; i < ev->n_obs && n < out_max; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->type != KASLD_TYPE_PHYS || o->region != REGION_CMDLINE_MEMMAP ||
        !HAS_LO(o) || !HAS_HI(o) || o->hi < o->lo)
      continue;

    unsigned long hole_lo = kasld_image_hole_lo(o->lo, ksize);
    unsigned long hole_hi = o->hi;
    if (hole_hi < hole_lo)
      continue;

    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PHYS_IMAGE_BASE;
    c->op = C_EXCLUDE;
    c->value = hole_lo;
    c->value2 = hole_hi;
    c->conf = kasld_conf_min(kasld_conf_min(kconf, o->conf), CONF_HEURISTIC);
    c->derived_from[0] = o->id;
    c->derived_from[1] = ksrc;
    c->lineage_count = 2;
    snprintf(c->origin, ORIGIN_LEN, "cmdline_memmap_phys_exclude");
  }
  return n;
#endif
}
