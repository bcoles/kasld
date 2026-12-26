// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: physical KASLR-disabled text pin.
//
// When a detector emits SF_PHYS_KASLR_DISABLED=1 (nokaslr cmdline,
// CONFIG_RANDOMIZE_BASE=n, riscv64 no FDT seed, hibernation override,
// !KASLR_SUPPORTED synth, or a future detector that proves only physical
// KASLR is off — e.g. EFI_RNG_PROTOCOL unavailable with virt KASLR intact
// via the DTB seed) the address to expect for the kernel's physical text base
// is LOAD_PHYSICAL_ADDR = ALIGN(CONFIG_PHYSICAL_START, CONFIG_PHYSICAL_ALIGN).
// Pin Q_PHYS_IMAGE_BASE to that value where BOTH SF_PHYSICAL_START and
// SF_PHYS_KERNEL_ALIGN are available, else to arch_default_phys_text_base().
//
// Per-arch enable:
//   KASLR_DISABLED_PINS_PHYS — 1 on arches whose compile-time physical default
//     is the address to expect under nokaslr (currently x86_64, loongarch64). 0
//     on arches where phys placement is bootloader / DT / memstart-
//     determined (arm64, riscv64, s390) or independently randomized. Even
//     when SF_PHYS_KASLR_DISABLED is true on those arches, no pin fires
//     because the address isn't predictable from compile-time data.
//
// Knowing LOAD_PHYSICAL_ADDR is not knowing where the kernel is. With KASLR off
// an x86 kernel built with CONFIG_RELOCATABLE runs from the address the boot
// loader chose and treats LOAD_PHYSICAL_ADDR as a minimum (arch/x86/Kconfig,
// RELOCATABLE). Loaders prefer that address and need not use it:
// kexec_file_load searches from the top of RAM down, and UEFI firmware loads an
// image wherever it has room. Only a kernel built WITHOUT the option moves
// itself there regardless. So the learned value reaches CONF_INFERRED only
// beside SF_KERNEL_NONRELOCATABLE, and is otherwise pinned at CONF_HEURISTIC
// (likely window only), as the assumed default always is; the guaranteed window
// keeps the lower bound physical_start_lower_bound states, which holds either
// way. A PVH boot of an uncompressed vmlinux is excluded even then, because the
// decompressor that does the moving never runs; SF_BOOT_HEADER_SYNTHESIZED
// identifies it. A real phys-text leak outranks the pin by confidence.
//
// Soundness backstops:
//   1. Fires only on a positive SF_PHYS_KASLR_DISABLED signal.
//   2. Window-containment check: the value must lie within the current honest
//      window — if not, it is dropped.
//   3. Confidence: a real phys-text leak overrides the pin, and a value the
//      kernel was free to leave only shapes the likely window.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <limits.h>
#include <string.h>

int rule_phys_kaslr_disabled_pin(const struct evidence_set *ev,
                                 const struct estimate *est,
                                 struct constraint *out, int out_max) {
#if !KASLR_DISABLED_PINS_PHYS
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#else
  /* LOAD_PHYSICAL_ADDR = ALIGN(CONFIG_PHYSICAL_START, CONFIG_PHYSICAL_ALIGN).
   * The raw parsed CONFIG_PHYSICAL_START is NOT that address when it is not
   * align-aligned (the kernel rounds it UP), so stating it needs the alignment
   * too. SF_PHYS_KERNEL_ALIGN supplies it (config read + independent
   * boot_params source). Without a parsed, power-of-two alignment the address
   * is unknown and the assumed default stands in for it
   * (physical_start_lower_bound still floors the window from the raw value). */
  enum kasld_confidence ps_conf = CONF_UNKNOWN;
  uint32_t ps_src = 0;
  unsigned long ps =
      kasld_scalar_fact_value(ev, SF_PHYSICAL_START, &ps_conf, &ps_src);
  enum kasld_confidence al_conf = CONF_UNKNOWN;
  uint32_t al_src = 0;
  unsigned long align =
      kasld_scalar_fact_value(ev, SF_PHYS_KERNEL_ALIGN, &al_conf, &al_src);
  unsigned long learned_base = 0;
  if (ps && align && (align & (align - 1)) == 0 &&
      ps <= ULONG_MAX - (align - 1))
    learned_base = (ps + align - 1) & ~(align - 1); /* LOAD_PHYSICAL_ADDR */

  /* Whether the kernel is entailed to BE there. Only a non-relocatable image
   * is, and only where its decompressor ran: a synthesized setup header says
   * the kernel was entered another way, at an address the loader picked. In
   * every other case the value is the best guess rather than an entailment, so
   * it is kept below the sound floor. The virtual pin has no such condition --
   * the link address holds wherever the image was loaded. */
  enum kasld_confidence fixed_conf = CONF_UNKNOWN;
  uint32_t fixed_src = 0;
  int entailed =
      kasld_scalar_fact_value(ev, SF_KERNEL_NONRELOCATABLE, &fixed_conf,
                              &fixed_src) != 0 &&
      !kasld_scalar_fact_value(ev, SF_BOOT_HEADER_SYNTHESIZED, NULL, NULL);
  enum kasld_confidence learned_ceiling = kasld_conf_min(
      kasld_conf_min(ps_conf, al_conf),
      entailed ? kasld_conf_min(CONF_INFERRED, fixed_conf) : CONF_HEURISTIC);

  int n = kasld_emit_kaslr_disabled_pin(
      ev, est, out, out_max, SF_PHYS_KASLR_DISABLED, Q_PHYS_IMAGE_BASE,
      learned_base, learned_ceiling, ps_src, al_src,
      arch_default_phys_text_base(), "phys_kaslr_disabled_pin");
  /* The fact that licensed the confidence is part of what the pin rests on. */
  if (n && learned_base && entailed && out[0].lineage_count < MAX_LINEAGE)
    out[0].derived_from[out[0].lineage_count++] = fixed_src;
  return n;
#endif
}
