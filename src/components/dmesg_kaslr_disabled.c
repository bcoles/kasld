// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Search kernel log for messages stating KASLR is disabled.
//
// Distinct kernel-side states surface through nearly identical "KASLR
// disabled" / "KASLR is disabled" dmesg lines. The semantics are different and
// the engine consumes them via different scalar facts:
//
// (1) Definitive opt-out — kernel sits at KERNEL_VIRT_TEXT_DEFAULT.
//     Triggers: user passed nokaslr (or kernel forced it off for an
//     orthogonal reason like hibernation resume on x86, the kexec_file
//     path on loongarch, etc.). The boot stub honoured the request and
//     skipped relocation entirely.
//     Wire fact: SF_VIRT_KASLR_DISABLED.
//     Engine effect: virt_/phys_kaslr_disabled_pin pins Q_VIRT_IMAGE_BASE (and
//     on coupled arches, Q_PHYS_IMAGE_BASE) to the arch's compile-time default.
//
//   x86/x86_64:
//     KASLR disabled: 'kaslr' not on cmdline (hibernation selected).
//     KASLR disabled: 'nokaslr' on cmdline.
//   ARM64:
//     KASLR disabled on command line
//   LoongArch:
//     KASLR is disabled.
//
// (2) No seed on arm64 — nothing to randomize with, on either axis.
//     The kernel stays at its link address plus the physical load address
//     modulo 2 MiB (MIN_KIMG_ALIGN), which is where an opt-out leaves an
//     arm64 kernel too. arm64_no_seed states the same from the device tree;
//     this line is the only witness where that cannot be read, as on an
//     ACPI boot.
//     Wire facts: SF_VIRT_KASLR_DISABLED +
//     SF_PHYS_KASLR_RANDOMIZATION_FAILED. The physical side is not
//     "disabled": the EFI stub asked for randomness and got none, and what
//     loaded the image chose where.
//     Engine effect: the un-slid ceiling of arm64_text_base. No rule pins
//     an arm64 base from it.
//
//   ARM64 (arch/arm64/kernel/kaslr.c):
//     KASLR disabled due to lack of seed
//     KASLR disabled due to FDT remapping failure  (older kernels; the
//       pi/kaslr_early.c rewrite dropped this path)
//
// (3) Randomization machinery failed on s390 — no random offset was applied.
//     From v6.10 the boot stub still relocates the kernel, to a
//     deterministic position that is NOT the link-time default; older
//     kernels stay at that default. The line does not say which applies, so
//     the engine MUST NOT pin to default from this signal.
//     Wire facts: SF_VIRT_KASLR_RANDOMIZATION_FAILED +
//     SF_PHYS_KASLR_RANDOMIZATION_FAILED. Both reasons fail both axes in
//     the kernel's own boot stub, so both facts are emitted.
//     Engine effect: hardening-report entropy downgrade (consumes
//     SF_VIRT, since the user-visible "0 entropy" claim is about
//     virt text), s390-specific phys_image_base inference (consumes
//     SF_PHYS).
//
//   S390 (arch/s390/boot/kaslr.c — boot stub):
//     KASLR disabled: CPU has no PRNG
//     KASLR disabled: not enough memory  (older kernels; removed in the
//       v6.4 decompressor-reservation rework)
//
// (4) EFI_RNG_PROTOCOL unavailable — PHYS-ONLY randomization failure.
//     The EFI stub couldn't get random bytes from EFI_RNG_PROTOCOL,
//     so phys placement falls back to the PE/COFF loader's choice
//     (firmware-determined per machine). VIRTUAL KASLR is independent
//     on EFI arm64 / riscv64 / loongarch64 — the DTB /chosen/kaslr-
//     seed (or arch RNG: riscv64 Zkr, arm64 RNDR) feeds the virt
//     offset separately and may have succeeded.
//     Wire fact: SF_PHYS_KASLR_RANDOMIZATION_FAILED alone.
//     Engine effect: none on these architectures. The hardening
//     posture does NOT downgrade (virt KASLR still has full entropy).
//
//   EFI stub (drivers/firmware/efi/libstub/kaslr.c):
//     EFI_RNG_PROTOCOL unavailable
//
// Introduced for ARM64 in kernel v5.5-rc1~22^2~11^9~1 on 2019-11-09:
// https://github.com/torvalds/linux/commit/294a9ddde6cdbf931a28b8c8c928d3f799b61cb5
//
// Detection component — does not leak an address.
//
// Requires:
// - kernel.dmesg_restrict = 0; or CAP_SYSLOG capabilities; or
//   readable /var/log/dmesg.
//
// References:
// https://elixir.bootlin.com/linux/v5.19.17/source/arch/arm64/kernel/kaslr.c#L197
// https://elixir.bootlin.com/linux/v5.19.17/source/arch/arm64/kernel/kaslr.c#L200
// https://elixir.bootlin.com/linux/v6.1.6/source/arch/arm64/kernel/kaslr.c#L45
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/s390/boot/kaslr.c#L35
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/s390/boot/kaslr.c#L201
// https://elixir.bootlin.com/linux/v6.8.5/source/arch/loongarch/kernel/relocate.c#L107
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/dmesg.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN("Searches dmesg for messages indicating KASLR was disabled or "
              "could not be enabled. Distinguishes four states: definitive "
              "opt-out (nokaslr / hibernation / arch override) where the "
              "kernel sits at the compile-time default text base; an arm64 "
              "boot with no entropy seed, where it sits where an opt-out "
              "leaves it; randomization failure on s390 (no PRNG, "
              "insufficient memory) where no random offset was applied and "
              "the position depends on the kernel; and EFI_RNG_"
              "PROTOCOL unavailable, where only PHYSICAL randomization "
              "failed (virt KASLR via DTB seed / arch RNG is independent "
              "and may have succeeded). Access is gated by dmesg_restrict.");

KASLD_META("method:detection\n"
           "phase:inference\n"
           "discloses:facts\n"
           "source:files\n"
           "sysctl:dmesg_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "fallback:/var/log/dmesg\n");

struct match_ctx {
  bool opt_out;     /* KASLR definitively off; kernel at link-time default. */
  bool no_seed;     /* arm64 had no seed: un-slid, as for an opt-out.       */
  bool rand_failed; /* KASLR was enabled, randomization did not run.        */
  bool efi_rng_unavailable; /* EFI stub couldn't get random bytes from        */
                            /* EFI_RNG_PROTOCOL — phys placement only,        */
                            /* virt KASLR independent via DTB seed/RNDR.      */
};

static int on_match(const char *line, void *ctx) {
  struct match_ctx *m = ctx;

  if (!strstr(line, "KASLR disabled") && !strstr(line, "KASLR is disabled"))
    return 1;

  /* The two arm64 lines: no seed was found, so no offset was added. */
  if (strstr(line, "KASLR disabled due to lack of seed") ||
      strstr(line, "KASLR disabled due to FDT remapping failure")) {
    m->no_seed = true;
    return 1;
  }

  /* Randomization-machinery-failed variants: no random offset was applied.
   * This is NOT a pin-to-default signal. The s390 boot stub may have relocated
   * the kernel all the same. */
  if (strstr(line, "KASLR disabled: CPU has no PRNG") ||
      strstr(line, "KASLR disabled: not enough memory")) {
    m->rand_failed = true;
    return 1;
  }

  /* A definitive opt-out (the kernel sits at the arch's compile-time default
   * text base) is asserted ONLY for the specific phrases the boot stubs print
   * for it: nokaslr / hibernation-selected on x86, the cmdline-confirming arm64
   * line, and the loongarch "KASLR is disabled." An opt-out feeds the
   * pin-to-default C_EQUALS via virt_/phys_kaslr_disabled_pin, so an
   * unrecognized "KASLR disabled" line must NOT be taken as opt-out: a
   * future/unknown randomization-failure reason would place the kernel at a
   * firmware-determined position (not the default), and pinning to default
   * would exclude the true base. Unknown variants emit nothing (a wide, honest
   * window) rather than a wrong guaranteed pin. */
  if (strstr(line, "'nokaslr'") || strstr(line, "'kaslr' not on cmdline") ||
      strstr(line, "KASLR disabled on command line") ||
      strstr(line, "KASLR is disabled")) {
    m->opt_out = true;
  }
  return 1;
}

/* "EFI_RNG_PROTOCOL unavailable" — logged by the EFI stub when
 * efi_get_random_bytes() returns EFI_NOT_FOUND. The stub sets
 * efi_nokaslr = true, which disables PHYSICAL randomization only — the
 * kernel stays at its PE/COFF loader placement (firmware-determined per
 * machine, not the link-time default). VIRTUAL KASLR is independent on
 * the affected arches (arm64 / riscv64 / loongarch64 EFI) and may still
 * succeed via the DTB /chosen/kaslr-seed or an arch RNG (riscv64 Zkr,
 * arm64 RNDR), so ONLY the phys-side fact is emitted. */
static int on_match_efi(const char *line, void *ctx) {
  struct match_ctx *m = ctx;
  if (strstr(line, "EFI_RNG_PROTOCOL unavailable"))
    m->efi_rng_unavailable = true;
  return 1;
}

int main(void) {
  struct match_ctx m = {false, false, false, false};

  kasld_info("searching dmesg for 'KASLR disabled' or 'KASLR is disabled' ...");
  int ds = dmesg_search("KASLR ", on_match, &m);

  kasld_info("searching dmesg for 'EFI_RNG_PROTOCOL unavailable' ...");
  int ds2 = dmesg_search("EFI_RNG_PROTOCOL ", on_match_efi, &m);

  if (!m.opt_out && !m.no_seed && !m.rand_failed && !m.efi_rng_unavailable) {
    if (ds < 0 && ds2 < 0)
      return KASLD_EXIT_NOPERM;
    kasld_err("KASLR disabled indicator not found in dmesg");
    return 0;
  }

  if (m.opt_out) {
    kasld_info("kernel was booted with KASLR disabled");
    /* The dmesg "KASLR disabled" / "KASLR is disabled" lines fire from the
     * boot stub's nokaslr path (or equivalent), which disables both virtual
     * and physical randomization on every arch that emits them. */
    kasld_emit_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
    kasld_emit_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  }

  if (m.no_seed) {
    kasld_info("no KASLR seed was found, so no random offset was applied");
    /* An opt-out in the same log already states the virtual side. */
    if (!m.opt_out)
      kasld_emit_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
    kasld_emit_scalar(SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  }

  if (m.rand_failed) {
    kasld_info("Kernel attempted KASLR but randomization did not run "
               "(no random offset applied)");
    /* Distinct from SF_*_KASLR_DISABLED: KERNEL_VIRT_TEXT_DEFAULT cannot be
     * pinned, for the reasons given at the match above. Both reasons
     * matched here ("CPU has no PRNG", "not enough memory") fail BOTH the
     * virt and the phys randomization paths in the boot stub's own code —
     * neither axis got a random offset — so both facts are emitted. */
    kasld_emit_scalar(SF_VIRT_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
    kasld_emit_scalar(SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  }

  if (m.efi_rng_unavailable) {
    kasld_info(
        "EFI stub could not get random bytes from EFI_RNG_PROTOCOL "
        "(physical placement is PE/COFF-loader-determined; virtual KASLR "
        "may have succeeded independently via DTB seed or arch RNG)");
    /* Phys-only randomization failure: emit SF_PHYS_KASLR_RANDOMIZATION_FAILED
     * alone. virt-side facts are NOT emitted — virt KASLR on EFI arm64 /
     * riscv64 / loongarch64 is independent of EFI_RNG_PROTOCOL and may have
     * succeeded via the DTB seed. */
    kasld_emit_scalar(SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  }

  return 0;
}
