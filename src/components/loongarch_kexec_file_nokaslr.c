// This file is part of KASLD - https://github.com/bcoles/kasld
//
// LoongArch: detect the `kexec_file` cmdline token that disables KASLR.
//
// Detection component — does not leak an address.
//   Purpose: arch/loongarch/kernel/relocate.c kaslr_disabled() returns true
//   when the bare token "kexec_file" appears on the cmdline (word-boundary
//   match identical to the kernel's own strstr-based check). The kernel then
//   runs where it was loaded, which is the first free 2 MiB-aligned hole that
//   the previous kernel found and not the compile-time VMLINUX_LOAD_ADDRESS.
//   The token is inserted by the previous kernel on the kexec_file_load(2)
//   path, so its presence reliably signals "this boot has KASLR off."
//
// Independent of the resume= / CONFIG_HIBERNATION path covered by
// hibernation_nokaslr.c, and of the nokaslr cmdline path covered by
// proc_cmdline.c. Emits SF_VIRT_KASLR_DISABLED and SF_PHYS_KASLR_DISABLED, and
// beside them the SF_*_KASLR_RANDOMIZATION_FAILED pair, which keeps
// virt_kaslr_disabled_pin and phys_kaslr_disabled_pin from stating the
// compile-time default. That holds with nokaslr on the same command line too.
//
// LoongArch only — gated at compile time so non-LoongArch builds skip via
// the Makefile's `cc-component` wrapper instead of shipping an empty
// main(). (MIPS, x86, PowerPC kaslr_disabled() do not check kexec_file.)
//
// References:
// https://elixir.bootlin.com/linux/v6.17/source/arch/loongarch/kernel/relocate.c#L176
// ---
// <bcoles@gmail.com>

#if !defined(__loongarch__)
#error "Architecture is not supported"
#endif

#include "include/cmdline.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <stdio.h>

KASLD_EXPLAIN(
    "LoongArch only: arch/loongarch/kernel/relocate.c kaslr_disabled() "
    "returns true when the bare 'kexec_file' token is on /proc/cmdline. The "
    "token is inserted by the previous kernel on the kexec_file_load(2) path. "
    "That kernel loads the new one in the first free hole it finds, so KASLR "
    "is off and the base is not the compile-time default. /proc/cmdline is "
    "world-readable (0444).");

KASLD_META("method:detection\n"
           "phase:inference\n"
           "discloses:facts\n"
           "source:files\n");

int main(void) {
  if (!cmdline_has_word("kexec_file")) {
    kasld_err("no 'kexec_file' token on /proc/cmdline");
    return 0;
  }

  kasld_info("LoongArch 'kexec_file' cmdline token present - KASLR disabled "
             "by kaslr_disabled()");
  kasld_emit_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
  kasld_emit_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
  /* Not at the compile-time default: kexec_file_load() chose the address. */
  kasld_emit_scalar(SF_VIRT_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  kasld_emit_scalar(SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED);
  return 0;
}
