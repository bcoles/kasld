// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: s390 virt-phys segment-mod coupling.
//
// On s390 the kernel image is loaded into a _SEGMENT_SIZE (1 MiB) slot at the
// low 20 bits of __kaslr_offset, the address it is mapped at, so that it can be
// mapped with large pages (arch/s390/boot/startup.c). Neither base need be
// 1 MiB aligned, but the two agree in those bits, which means
//
//     text_virt ≡ phys_anchor    (mod _SEGMENT_SIZE = 1 MiB)
//
// for any phys leak that points at a kernel-image byte at the SAME offset
// from the segment boundary as text_virt. A PHYS/KERNEL_IMAGE *base* leak (e.g.
// the kernel image base parsed from a firmware reservation) gives that
// anchor directly; the rule emits one C_STRIDE on Q_VIRT_IMAGE_BASE collapsing
// log2(_SEGMENT_SIZE / KASLR_VIRT_ALIGN) = log2(1 MiB / 16 KiB) = 6 bits of
// residual entropy.
//
// The scan, POS_BASE / grid guards, and emission are the shared
// kasld_emit_text_residue skeleton (see engine_rules.h) — the residue is well
// defined only for the image base, so the source is a POS_BASE kernel-image /
// text observation, normalised to _text, or a Q_PHYS_IMAGE_BASE the evidence
// leaves one value. An off-IMAGE_ALIGN-grid residue is skipped rather than
// emitted.
//
// Inert while the s390 physical base is neither leaked (e.g. an unmasked
// /proc/iomem read) nor settled. s390 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

int rule_s390_text_segment_mod(const struct evidence_set *ev,
                               const struct estimate *est,
                               struct constraint *out, int out_max) {
#if defined(__s390__) || defined(__s390x__)
  /* PHYS kernel-image base → Q_VIRT_IMAGE_BASE residue (mod 1 MiB). */
  return kasld_emit_text_residue(ev, est, out, out_max, Q_PHYS_IMAGE_BASE,
                                 Q_VIRT_IMAGE_BASE, S390_SEGMENT_SIZE,
                                 "s390_text_segment_mod");
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
