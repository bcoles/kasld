// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Read physical initrd/initramfs address from device tree sysfs.
// On device tree platforms, the bootloader passes the initrd location
// via the "chosen" node properties:
//
//   /sys/firmware/devicetree/base/chosen/linux,initrd-start
//   /sys/firmware/devicetree/base/chosen/linux,initrd-end
//
// These properties contain raw big-endian physical addresses. Unlike
// kaslr-seed and rng-seed (which are zeroed after boot), the initrd
// properties are NOT sanitized and persist in the live device tree.
//
// The initrd is loaded by the bootloader into physical DRAM, so the
// address falls within the usable DRAM range.
//
// Not available on x86/x86_64 (no device tree). Only present when
// the bootloader passes a separate initrd via device tree (common on
// U-Boot, QEMU -initrd, GRUB-EFI on ARM/RISC-V).
//
// Analogous to dmesg_check_for_initrd but works without dmesg access.
//
// Leak primitive:
//   Data leaked:      physical initrd load address (start and end)
//   Kernel subsystem: drivers/of —
//   /sys/firmware/devicetree/base/chosen/linux,initrd-* Data structure: device
//   tree chosen node (linux,initrd-start / linux,initrd-end) Address type:
//   physical (DRAM) Method:           parsed (binary sysfs property) Status:
//   unfixed (information exposure by design)
//   Access check:     none (world-readable sysfs attribute, 0444)
//   Source: https://elixir.bootlin.com/linux/v6.12/source/drivers/of/fdt.c#L785
//
// Mitigations:
//   CONFIG_OF=n removes device tree sysfs. CONFIG_BLK_DEV_INITRD=n prevents
//   the property from existing. The property is world-readable (0444);
//   no runtime sysctl can restrict access. On decoupled architectures,
//   physical addresses cannot derive the virtual text base.
//
// Requires:
// - CONFIG_OF (device tree support)
// - CONFIG_BLK_DEV_INITRD
// - Bootloader must pass initrd via device tree
//
// References:
// https://elixir.bootlin.com/linux/v6.12/source/drivers/of/fdt.c#L785
// https://elixir.bootlin.com/linux/v6.12/source/drivers/of/kobj.c#L65
// ---
// <bcoles@gmail.com>

#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/devicetree.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

KASLD_EXPLAIN(
    "Reads the physical initrd/initramfs address from the device tree "
    "sysfs chosen node (/sys/firmware/devicetree/base/chosen/"
    "linux,initrd-start). This world-readable binary property contains "
    "the physical address where the bootloader placed the initrd in "
    "RAM. Only present on device tree platforms with an initrd.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "config:CONFIG_OF\n"
           "config:CONFIG_BLK_DEV_INITRD\n");

/* Read a big-endian value of 4 or 8 bytes into *out. Returns 0, leaving *out
 * alone, for an unsupported length and for a value wider than this build's
 * address word: a refused start declines the read, a refused end leaves the
 * base alone. */
static int read_addr(const unsigned char *buf, int len, unsigned long *out) {
  uint64_t v;
  if (len == 8)
    v = ((uint64_t)kasld_dt_be32(buf) << 32) | kasld_dt_be32(buf + 4);
  else if (len == 4)
    v = kasld_dt_be32(buf);
  else
    return 0;
  if (!kasld_addr_fits(v))
    return 0;
  *out = (unsigned long)v;
  return 1;
}

int main(void) {
  const char *bases[] = {"/sys/firmware/devicetree/base/chosen",
                         "/proc/device-tree/chosen", NULL};
  const char *chosen = NULL;
  char path[512];
  unsigned char buf[8];
  int n;

  /* A base that exists but is hidden is a different fact from one that is
   * absent; keep it so the verdict below can say which. */
  int dt_denied = 0;
  for (int i = 0; bases[i]; i++) {
    snprintf(path, sizeof(path), "%s/linux,initrd-start", bases[i]);
    FILE *f = kasld_fopen(path, "rb");
    if (f) {
      fclose(f);
      chosen = bases[i];
      break;
    }
    if (errno == EACCES || errno == EPERM)
      dt_denied = 1;
  }

  if (!chosen) {
    kasld_err("device tree chosen node not found or no initrd properties");
    return dt_denied ? KASLD_EXIT_NOPERM : KASLD_EXIT_UNAVAILABLE;
  }

  kasld_info("trying %s/linux,initrd-{start,end} ...", chosen);

  /* Read linux,initrd-start */
  snprintf(path, sizeof(path), "%s/linux,initrd-start", chosen);
  n = kasld_dt_read_blob(path, buf, sizeof(buf));
  if (n != 4 && n != 8) {
    kasld_err("failed to read %s (got %d bytes)", path, n);
    return 0;
  }

  unsigned long start;
  if (!read_addr(buf, n, &start)) {
    kasld_err("initrd-start is wider than this build's word; not emitted");
    return 0;
  }

  /* Read linux,initrd-end */
  snprintf(path, sizeof(path), "%s/linux,initrd-end", chosen);
  n = kasld_dt_read_blob(path, buf, sizeof(buf));
  unsigned long end = 0;
  (void)read_addr(buf, n, &end);

  /* A boot loader with no initrd can leave both properties at 0. An initrd that
   * lies at 0 has an end above it. */
  if (start == 0 && end == 0) {
    kasld_err("initrd-start and initrd-end name no initrd");
    return 0;
  }

  kasld_found("initrd physical start: 0x%016lx", start);

  if (end > start) {
    /* `linux,initrd-end` names the byte after the initrd — the kernel takes
     * the size as end - start — while an extent is stored inclusive. */
    end--;
    kasld_found("initrd physical end:   0x%016lx", end);
    kasld_result_range(KASLD_TYPE_PHYS, REGION_INITRD, start, end, NULL,
                       CONF_PARSED);
  } else {
    kasld_result_base(KASLD_TYPE_PHYS, REGION_INITRD, start, NULL, CONF_PARSED);
  }

  return 0;
}
