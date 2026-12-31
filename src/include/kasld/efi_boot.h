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
// Finding neither is an answer only where one of them could have been seen. A
// container runtime covers /sys/firmware with an empty directory, and a sandbox
// may have no /sys at all; an EFI machine looks the same from there.
//
// Reads go through the kasld_* wrappers, so KASLD_SYSROOT applies.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_EFI_BOOT_H
#define KASLD_EFI_BOOT_H

#include "sysroot.h"

#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

enum kasld_efi_boot {
  KASLD_EFI_BOOT_NO,     /* every sign was looked for, and none is there */
  KASLD_EFI_BOOT_YES,    /* a sign is there */
  KASLD_EFI_BOOT_DENIED, /* none was seen, and access to one was denied */
  KASLD_EFI_BOOT_HIDDEN  /* none was seen, and nothing there would show one */
};

/* Whether a directory can be read and holds anything. */
__attribute__((unused)) static int kasld_dir_has_entry(const char *path) {
  DIR *d = kasld_opendir(path);
  const struct dirent *ent;
  int found = 0;
  if (!d)
    return 0;
  while (!found && (ent = readdir(d)) != NULL)
    found = strcmp(ent->d_name, ".") != 0 && strcmp(ent->d_name, "..") != 0;
  closedir(d);
  return found;
}

/* Callers narrow a window on NO, so it needs more than a failure to find a
 * sign. A confined process that cannot traverse /sys/firmware is DENIED. One
 * that finds /sys/firmware empty or missing, and no device tree, is looking at
 * a system that has hidden them: the kernel creates /sys/firmware on every boot
 * (drivers/base/firmware.c), and a PC that did not boot through EFI usually
 * lists its BIOS memory map or ACPI tables there. */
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
  if (denied)
    return KASLD_EFI_BOOT_DENIED;
  return kasld_dir_has_entry("/sys/firmware") ||
                 kasld_dir_has_entry("/proc/device-tree")
             ? KASLD_EFI_BOOT_NO
             : KASLD_EFI_BOOT_HIDDEN;
}

#endif /* KASLD_EFI_BOOT_H */
