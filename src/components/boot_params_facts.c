// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Emit x86 setup-header scalar facts: an upper bound on the in-memory kernel
// size (init_size, emitted as SF_IMAGE_SIZE_MAX alone -- it is the greater of
// the footprint and the decompressor's working space, so it bounds the image
// from above and not from below), SF_PHYS_KERNEL_ALIGN (CONFIG_PHYSICAL_ALIGN,
// the KASLR slot granularity), SF_PHYSICAL_START (LOAD_PHYSICAL_ADDR, the
// physical address the kernel was compiled for), and, for a kernel built
// without CONFIG_RELOCATABLE, SF_KERNEL_NONRELOCATABLE and the KASLR-off
// scalars.
//
// Two places carry the same header. /sys/kernel/boot_params/data is the
// structure the kernel copied it into, and /boot/vmlinuz-<release> is the image
// it came from -- same fields, same offsets. Neither is reliably the readable
// one: the sysfs file is absent on a kernel built without it and hidden by some
// container filesystems, while the image is 0600 on some distros and
// world-readable on others. Each BUILD-TIME field is taken from sysfs and falls
// back to the image, so a vantage holding either answers.
//
// The KASLR flag is the exception and takes no fallback: it is written at
// runtime into the copy the kernel kept, and the image's own copy is clear on
// every kernel ever built. Reading it from there would report that KASLR did
// not run, universally and confidently.
//
// x86 only; the readers return nothing elsewhere.
// ---
// <bcoles@gmail.com>
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L /* pread() in boot_params.h */
#endif
#include "include/kasld/api.h"
#include "include/kasld/boot_params.h"
#include "include/kasld/cli.h"
#include "include/kasld/kernel_image.h"

#include <sys/utsname.h>

KASLD_EXPLAIN(
    "Reads the x86 setup header, from /sys/kernel/boot_params/data or "
    "the /boot image it was copied from, for the exact kernel "
    "init_size, CONFIG_PHYSICAL_ALIGN, the physical address the "
    "kernel was compiled for and whether the kernel is relocatable "
    "at all. Emitted as scalar facts tightening the KASLR ceiling "
    "and floor, the slot granularity, and - for a non-relocatable "
    "kernel, which cannot be randomized - the base itself. x86 only.");
KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:facts\n"
           "source:files\n");

int main(void) {
  unsigned long init_size = 0, align = 0, pref = 0;
  int relocatable = -1;
  struct utsname uts;

  kasld_info("reading the boot_params image size, alignment, preferred address "
             "and relocatable flag ...");
  init_size = kasld_read_boot_init_size();
  align = kasld_read_boot_kernel_align();
  pref = kasld_read_boot_pref_address();
  relocatable = kasld_read_boot_relocatable();

  /* The image supplies only what sysfs did not: reading it is the fallback
   * path, so a run with boot_params present does not open /boot at all. */
  if ((!init_size || !align || !pref || relocatable < 0) &&
      kasld_uname(&uts) == 0) {
    unsigned long f_size = 0, f_align = 0, f_pref = 0;
    int f_reloc = -1;
    if (kasld_read_bzimage_hdr(uts.release, &f_size, &f_align, &f_pref,
                               &f_reloc)) {
      if (!init_size)
        init_size = f_size;
      if (!align)
        align = f_align;
      if (!pref)
        pref = f_pref;
      if (relocatable < 0)
        relocatable = f_reloc;
    }
  }

  if (init_size) {
    /* init_size is an UPPER bound on the footprint, not the footprint:
     * arch/x86/boot/header.S takes the greater of _end - _text and the space
     * the decompressor needs to run, and on 64-bit builds the latter wins by
     * several per cent. It therefore feeds the image-base floor (MAX) alone.
     * Offered as the ceiling's lower bound it would be worse than absent, since
     * the evidence layer takes the MAX over lower bounds: an over-stated one
     * displaces the exact facts and lowers the ceiling past what the truth
     * permits. */
    kasld_emit_scalar(SF_IMAGE_SIZE_MAX, init_size, CONF_PARSED);
  }
  if (align)
    kasld_emit_scalar(SF_PHYS_KERNEL_ALIGN, align, CONF_PARSED);
  /* The address the build asks for, not the one this boot used: a floor for a
   * randomized kernel, and for an unrandomized one the value the KASLR-off pin
   * rules start from. */
  if (pref)
    kasld_emit_scalar(SF_PHYSICAL_START, pref, CONF_PARSED);
  /* Whether the stub randomized the kernel this boot. The set case is a fact
   * nothing else can state -- the cmdline, the config and the dmesg string all
   * describe intent, while this is the randomizer's own record of what it did,
   * and it carries CONFIG_RANDOMIZE_BASE with it. The clear case says two
   * things. The kernel left its own memory regions where they were linked,
   * since it asks this flag before it moves them. And the image was not moved
   * either, unless the boot was an EFI one: the stub of some kernels moves it
   * and leaves the flag clear. */
  switch (kasld_read_boot_kaslr_randomized()) {
  case 1:
    kasld_emit_scalar(SF_KASLR_RANDOMIZED, 1, CONF_PARSED);
    break;
  case 0:
    kasld_emit_scalar(SF_KASLR_FLAG_CLEAR, 1, CONF_PARSED);
    if (kasld_boot_params_efi() == 0) {
      kasld_emit_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
      kasld_emit_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
    } else {
      kasld_info("the KASLR flag is clear, which on an EFI boot does not show "
                 "that the image was left in place");
    }
    break;
  default:
    break;
  }

  if (relocatable == 0) {
    /* CONFIG_RANDOMIZE_BASE depends on CONFIG_RELOCATABLE, so a kernel that
     * cannot be relocated cannot be randomized either — and it goes further
     * than a disabled-KASLR signal does: it ignores the address the boot
     * loader chose and decompresses to the one it was compiled for. The
     * KASLR-off scalars carry the first half and SF_KERNEL_NONRELOCATABLE the
     * second, which no other KASLR-off source can state: a relocatable kernel
     * booted with nokaslr runs from wherever it was loaded. */
    kasld_emit_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
    kasld_emit_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
    kasld_emit_scalar(SF_KERNEL_NONRELOCATABLE, 1, CONF_PARSED);
  }

  /* Whether this header was synthesized rather than copied out of the image.
   * It qualifies the KASLR-off scalars above rather than adding to them:
   * neither path that synthesizes a header leaves the image at its compile-time
   * physical address. The PVH entry runs no decompressor at all; the EFI stub
   * relocates the image itself before running one, randomized or not. Emitted
   * only for the positive case; an unreadable boot_params is not the opposite.
   */
  if (kasld_boot_params_hdr_synthesized() == 1) {
    kasld_info(
        "setup header is synthesized (no \"HdrS\"): the image's physical "
        "address is the loader's");
    kasld_emit_scalar(SF_BOOT_HEADER_SYNTHESIZED, 1, CONF_PARSED);
  }
  return 0;
}
