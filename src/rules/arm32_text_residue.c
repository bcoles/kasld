// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: arm32 phys-virt text residue coupling.
//
// arm32 links _text at PAGE_OFFSET + TEXT_OFFSET, and computes PHYS_OFFSET at
// boot as __pa(_text) - TEXT_OFFSET. PHYS_OFFSET follows where the image was
// loaded and no observation names it (LINEAR_MAP_ANCHOR in vocabulary.h), so
// neither base gives the other outright. Both offsets are 2 MiB-aligned,
// though, so
//
//     virt_text ≡ phys_text    (mod 2 MiB)
//
// and an image-base leak on either side pins the other side's residue. With
// /proc/iomem readable and only _stext in /proc/kallsyms, that residue picks
// the text offset out of the 2 MiB window the _stext witness leaves.
//
// The alignment: PAGE_OFFSET is a VMSPLIT boundary. A kernel that patches
// PHYS_OFFSET at boot checks it and does not start otherwise
// (arch/arm/kernel/phys2virt.S, 2 MiB; head.S before v5.11, 16 MiB). Where it
// is a build constant instead (CONFIG_PHYS_OFFSET), every platform's value is a
// multiple of 2 MiB. An execute-in-place kernel keeps its text in flash,
// outside the linear map, and is not modelled.
//
// Soundness:
//   * Fires on a KERNEL_IMAGE *base* observation, or on an image base the
//     evidence leaves one value. A KERNEL_TEXT observation is _stext, whose
//     head gap is a range on arm32, so it has no exact residue and is skipped
//     (kasld_emit_text_residue).
//   * Each direction reads one base and constrains the other.
//   * Confidence inherits the source's: the observation's, or that of the less
//     trusted edge of the settled base.
//
// arm32 only. riscv32 is anchored the same way and would gain nothing: its
// virtual base has one value on every kernel.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#define ARM32_PHYS_OFFSET_ALIGN 0x200000ul

int rule_arm32_text_residue(const struct evidence_set *ev,
                            const struct estimate *est, struct constraint *out,
                            int out_max) {
#if defined(__arm__) && !defined(__aarch64__)
  int n = kasld_emit_text_residue(ev, est, out, out_max, Q_PHYS_IMAGE_BASE,
                                  Q_VIRT_IMAGE_BASE, ARM32_PHYS_OFFSET_ALIGN,
                                  "arm32_text_residue");
  n += kasld_emit_text_residue(ev, est, out + n, out_max - n, Q_VIRT_IMAGE_BASE,
                               Q_PHYS_IMAGE_BASE, ARM32_PHYS_OFFSET_ALIGN,
                               "arm32_text_residue");
  return n;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
