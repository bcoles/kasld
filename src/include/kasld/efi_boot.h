// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Whether the running system was booted through EFI, without privileges.
//
// Two signs show it, and either one is enough:
//   - /sys/firmware/efi. The kernel creates it on every EFI boot
//     (drivers/firmware/efi/efi.c efisubsys_init).
//   - /chosen/linux,uefi-system-table in the device tree. The EFI stub writes
//     it (drivers/firmware/efi/libstub/fdt.c), and the kernel looks for it to
//     learn that it was booted through EFI (drivers/firmware/efi/fdtparams.c).
//     arm, arm64 and riscv only.
// The second is there for a captured tree, which can hold the device tree
// without the directory, and for a vantage that can reach only one of them.
//
// Reads go through the kasld_* wrappers, so KASLD_SYSROOT applies.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_EFI_BOOT_H
#define KASLD_EFI_BOOT_H

#include "sysroot.h"

#include <errno.h>
#include <stddef.h>
#include <unistd.h>

enum kasld_efi_boot {
  KASLD_EFI_BOOT_NO,     /* every sign was looked for, and none is there */
  KASLD_EFI_BOOT_YES,    /* a sign is there */
  KASLD_EFI_BOOT_UNKNOWN /* none was seen, and access to one was denied */
};

/* A denied path is not an absent one: a confined process that cannot traverse
 * /sys/firmware would otherwise be told "not EFI" on an EFI boot, and callers
 * narrow a window on that answer. A denial is the only failure that leaves
 * doubt. The others mean there is nothing at the path, one too long to open
 * included: a KASLD_SYSROOT of any length that names no tree gives the same
 * answer. */
__attribute__((unused)) static enum kasld_efi_boot kasld_efi_boot(void) {
  static const char *const signs[] = {
      "/sys/firmware/efi",
      "/sys/firmware/devicetree/base/chosen/linux,uefi-system-table",
      "/proc/device-tree/chosen/linux,uefi-system-table",
  };
  int denied = 0;
  for (size_t i = 0; i < sizeof(signs) / sizeof(signs[0]); i++) {
    if (kasld_access(signs[i], F_OK) == 0)
      return KASLD_EFI_BOOT_YES;
    if (errno == EACCES || errno == EPERM)
      denied = 1;
  }
  return denied ? KASLD_EFI_BOOT_UNKNOWN : KASLD_EFI_BOOT_NO;
}

#endif /* KASLD_EFI_BOOT_H */
