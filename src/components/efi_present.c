// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Emit SF_EFI_PRESENT: 1 on an EFI boot, 0 on any other. kasld_efi_boot() says
// which. Where it cannot tell, because this vantage was denied the paths that
// would show it or they are hidden from it, emit NOTHING, so a consumer sees
// "unknown" (the fact absent) rather than a false "non-EFI": a path that cannot
// be seen must not manufacture a fact that lets a rule narrow the window.
// ---
// <bcoles@gmail.com>
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/efi_boot.h"

KASLD_EXPLAIN(
    "Looks for the signs of an EFI boot (/sys/firmware/efi, or the EFI "
    "properties the boot stub leaves in the device tree) and emits "
    "SF_EFI_PRESENT: 1 seen, 0 genuinely absent, nothing when "
    "undeterminable (EACCES to a confined process, or a container that hides "
    "/sys/firmware). Several rules gate on EFI vs non-EFI boot. No "
    "privileges.");
KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:facts\n"
           "source:files\n");

int main(void) {
  kasld_info("checking /sys/firmware/efi and the device tree for an EFI boot "
             "...");
  switch (kasld_efi_boot()) {
  case KASLD_EFI_BOOT_YES:
    kasld_emit_scalar(SF_EFI_PRESENT, 1, CONF_PARSED);
    break;
  case KASLD_EFI_BOOT_NO:
    kasld_emit_scalar(SF_EFI_PRESENT, 0, CONF_PARSED);
    break;
  case KASLD_EFI_BOOT_DENIED:
    kasld_err("access denied: cannot tell whether this is an EFI boot");
    return KASLD_EXIT_NOPERM;
  case KASLD_EFI_BOOT_HIDDEN:
    kasld_err("/sys/firmware is empty or missing: cannot tell whether this is "
              "an EFI boot");
    return KASLD_EXIT_UNAVAILABLE;
  }
  return 0;
}
