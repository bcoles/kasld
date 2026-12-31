// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parse the `mem=N` cmdline token (x86) and emit it as SF_PHYS_CMDLINE_MEM.
//
// Detection component — does not leak an address.
//   Purpose: when the cmdline carries `mem=<size>`, the KASLR code in x86's
//   decompressor places the image below that value
//   (arch/x86/boot/compressed/kaslr.c handle_mem_options() +
//   find_random_phys_addr()): `phys_base + image_size <= mem`. The
//   cmdline_mem_phys_ceiling / cmdline_mem_virt_ceiling rules consume the
//   emitted scalar (plus SF_IMAGE_SIZE_MIN) to bound Q_PHYS_IMAGE_BASE or
//   Q_VIRT_IMAGE_BASE. The bound is likely and not guaranteed: kernels before
//   v4.13, and EFI boots from v6.6, are placed by code that does not compare
//   the address with `mem=`.
//
// /proc/cmdline is world-readable (0444), so the token is observable without
// privileges. The kernel-side parser is `memparse` (lib/cmdline.c): optional
// 0x/0 prefix, decimal/hex digits, optional K/M/G/T/P/E suffix — mirrored here
// in kasld_memparse() (cmdline.h) to accept exactly the same input.
//
// Scope: x86_32 + x86_64. On other arches `mem=` is parsed only after early
// boot and does not affect KASLR placement, so emitting the scalar would be
// misleading; the component is not built for them.
//
// References:
// https://elixir.bootlin.com/linux/v6.12/source/arch/x86/boot/compressed/kaslr.c#L260
// https://elixir.bootlin.com/linux/v6.12/source/lib/cmdline.c
// ---
// <bcoles@gmail.com>

#if !defined(__i386__) && !defined(__x86_64__) && !defined(__amd64__)
#error "Architecture is not supported"
#endif

#include "include/cmdline.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <stdio.h>

KASLD_EXPLAIN(
    "x86 only: parses the `mem=<size>` cmdline token and emits its bytes as "
    "SF_PHYS_CMDLINE_MEM. The KASLR code in x86's decompressor places the "
    "kernel image below this value, `phys_base + image_size <= mem`; an EFI "
    "boot from v6.6 skips that code, so the bound is likely and not "
    "guaranteed. The rules cmdline_mem_{phys,virt}_ceiling consume the scalar "
    "(with SF_IMAGE_SIZE_MIN) to bound the text base. /proc/cmdline is "
    "world-readable (0444).");

KASLD_META("method:detection\n"
           "phase:inference\n"
           "discloses:facts\n"
           "source:files\n");

int main(void) {
  unsigned long mem = 0;
  if (!cmdline_get_memparse("mem=", &mem) || mem == 0) {
    kasld_err("no `mem=` token on /proc/cmdline");
    return 0;
  }
  kasld_info("cmdline mem= cap: %#lx (%lu bytes)", mem, mem);
  kasld_emit_scalar(SF_PHYS_CMDLINE_MEM, mem, CONF_PARSED);
  return 0;
}
