// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parses EFI memory map entries from dmesg. Requires the `efi=debug`
// boot parameter (gates `efi_enabled(EFI_DBG)` in the kernel); not set
// by default on most distributions. Before v4.1 x86 printed the map on every
// EFI boot. Format differs by architecture:
//
// ARM / ARM64 / RISC-V / LoongArch (drivers/firmware/efi/efi-init.c):
//   efi:   0x000000000000-0x00000009ffff [Conventional|  ...]
//
// x86 (arch/x86/platform/efi/efi.c):
//   efi: mem00: [Conventional|  ...]
//   range=[0x0000000000000000-0x000000000009ffff] (0MB)
//
// x86 before v3.18:
//   efi: mem00: type=7, attr=0xf,
//   range=[0x0000000000000000-0x00000000000a0000) (0MB)
//
// Leak primitive:
//   Data leaked:      physical memory map (EFI memory map entries)
//   Kernel subsystem: drivers/firmware/efi — efi_print_memmap()
//   Data structure:   EFI memory descriptor entries (physical ranges)
//   Address type:     physical (DRAM + MMIO)
//   Method:           parsed (dmesg string)
//   Status:           unfixed; gated by efi=debug
//   Access check:     do_syslog() → check_syslog_permissions(),
//                     gated by dmesg_restrict
//   Source:
//   https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi-init.c#L164
//
// Mitigations:
//   efi=debug is off by default. Access is gated by dmesg_restrict (see
//   dmesg.h for the shared access path). On decoupled architectures the
//   physical addresses do not derive the virtual text base.
//
// Requires:
// - efi=debug kernel boot parameter.
// - kernel.dmesg_restrict = 0, or CAP_SYSLOG, or readable /var/log/dmesg.
//
// References:
// https://elixir.bootlin.com/linux/v6.12/source/drivers/firmware/efi/efi-init.c#L164
// https://elixir.bootlin.com/linux/v6.12/source/arch/x86/platform/efi/efi.c#L353
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/dmesg.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Parses EFI memory map entries from dmesg (requires efi=debug boot "
    "parameter). Each entry lists a physical address range and its type "
    "(conventional memory, MMIO, runtime services, loader code, etc.). "
    "Reports the lowest address known to be RAM, the top of RAM and the "
    "extent of MMIO. An entry of type Loader Code may hold a copy of the "
    "kernel, but the map can list several and does not say which is running, "
    "so none is reported as the kernel image. "
    "Access is gated by dmesg_restrict.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "sysctl:dmesg_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "fallback:/var/log/dmesg\n");

/* What an entry's type says about the memory it covers. */
enum efi_kind {
  EFI_OTHER,        /* reserved, unusable or unknown: may be RAM or a device */
  EFI_RAM,          /* RAM */
  EFI_CONVENTIONAL, /* RAM the firmware left free */
  EFI_IO,           /* device registers */
};

/* memory_type_name[] with the UEFI type numbers. Names are matched as prefixes:
 * the kernel pads them, and before v5.10 some were longer ("Conventional
 * Memory", "ACPI Memory NVS"). A type missing here is EFI_OTHER. */
static const struct {
  unsigned long type;
  const char *name;
  enum efi_kind kind;
} efi_types[] = {
    {1, "Loader Code", EFI_RAM},
    {2, "Loader Data", EFI_RAM},
    {3, "Boot Code", EFI_RAM},
    {4, "Boot Data", EFI_RAM},
    {5, "Runtime Code", EFI_RAM},
    {6, "Runtime Data", EFI_RAM},
    {7, "Conventional", EFI_CONVENTIONAL},
    {9, "ACPI Reclaim", EFI_RAM},
    {10, "ACPI Mem", EFI_RAM},
    {11, "MMIO", EFI_IO},
    {11, "Memory Mapped I/O", EFI_IO},
    {12, "MMIO Port", EFI_IO},
    {15, "Unaccepted", EFI_RAM},
};

struct efi_ctx {
  struct addr_range
      ram; /* lo: lowest RAM entry. hi: highest that is not MMIO */
  struct addr_range mmio;
  int conventional; /* a Conventional entry was read */
};

/* `entry` starts at "efi:", past any timestamp or caller id: those are
 * bracketed too, and come before the type. */
static enum efi_kind entry_kind(const char *entry) {
  const char *name = strchr(entry, '[');
  const char *number = strstr(entry, "type=");
  unsigned long type = 0;
  if (number)
    kasld_addr_parse(number + 5, 10, &type, NULL);

  for (size_t i = 0; i < sizeof(efi_types) / sizeof(efi_types[0]); i++) {
    if (number ? type == efi_types[i].type
               : name && strncmp(name + 1, efi_types[i].name,
                                 strlen(efi_types[i].name)) == 0)
      return efi_types[i].kind;
  }
  return EFI_OTHER;
}

/* Record one entry, whose "0x...-0x..." is at `range`. */
static void add_entry(struct efi_ctx *e, const char *entry, const char *range) {
  enum efi_kind kind = entry_kind(entry);
  struct addr_range *r = kind == EFI_IO ? &e->mmio : &e->ram;

  /* A descriptor can exceed a 32-bit build's word on a PAE/LPAE kernel. Refuse
   * the line and, where the value was too wide rather than absent, mark the
   * accumulator: its high edge is published as a DRAM ceiling, which an unread
   * descriptor above it would understate. */
  const char *end;
  unsigned long lo, hi;
  if (!kasld_addr_parse(range, 16, &lo, &end)) {
    r->incomplete |= kasld_addr_refused_wide(range, end);
    return;
  }
  if (*end != '-')
    return;
  range = end + 1;
  if (!kasld_addr_parse(range, 16, &hi, &end)) {
    r->incomplete |= kasld_addr_refused_wide(range, end);
    return;
  }

  /* An entry that may be a device is no evidence of RAM, but it may be RAM all
   * the same, so it counts towards the top. */
  if (kind != EFI_OTHER && lo && (!r->lo || lo < r->lo))
    r->lo = lo;
  if (hi > r->hi)
    r->hi = hi;
  if (kind == EFI_CONVENTIONAL)
    e->conventional = 1;
}

/* "efi:   0x000000000000-0x00000009ffff [..." */
static int on_efi_init(const char *line, void *ctx) {
  const char *entry = strstr(line, "efi:   0x");
  if (entry)
    add_entry(ctx, entry, entry + strlen("efi:   "));
  return 1; /* continue — multiple entries */
}

/* "efi: mem00: ... range=[0x...-0x...] (...MB)". The kernel drops an entry it
 * prints as "(invalid)" from its map. */
static int on_efi_x86(const char *line, void *ctx) {
  const char *entry = strstr(line, "efi: mem");
  const char *range = entry ? strstr(entry, "range=[") : NULL;
  if (range && !strstr(range, "(invalid)"))
    add_entry(ctx, entry, range + strlen("range=["));
  return 1; /* continue — multiple entries */
}

int main(void) {
  struct efi_ctx e;
  memset(&e, 0, sizeof(e));

  kasld_info("searching dmesg for EFI memory map (requires efi=debug) ...");

  int ds = dmesg_search("efi:   0x", on_efi_init, &e);
  if (ds < 0)
    return KASLD_EXIT_NOPERM;

  if (!e.ram.hi && !e.mmio.hi)
    dmesg_search("efi: mem", on_efi_x86, &e);

  if (!e.ram.hi && !e.mmio.hi) {
    kasld_err("EFI memory map not found in dmesg");
    kasld_info("    (requires efi=debug kernel boot parameter)");
    return 0;
  }

  /* A sample, not the base of RAM: RAM can begin in an entry below this one
   * whose type does not show it, such as the firmware's own reservation. */
  if (e.ram.lo) {
    kasld_found("lowest EFI RAM address:  0x%016lx", e.ram.lo);
    kasld_result_sample(KASLD_TYPE_PHYS, REGION_RAM, e.ram.lo, NULL,
                        CONF_PARSED);
  }

  /* The top of RAM needs the whole map. A kernel started by kexec on x86 is
   * given only the entries the firmware needs at run time, which can all lie
   * below the kernel; conventional memory is what those leave out. */
  if (e.ram.incomplete) {
    kasld_err("an EFI memory descriptor is wider than this build's word; "
              "DRAM ceiling suppressed");
  } else if (e.conventional) {
    kasld_found("highest EFI RAM address: 0x%016lx", e.ram.hi);
    kasld_result_top(KASLD_TYPE_PHYS, REGION_RAM, e.ram.hi, NULL, CONF_PARSED);
  }

  if (e.mmio.lo) {
    kasld_found("lowest EFI MMIO address:  0x%016lx", e.mmio.lo);
    kasld_found("highest EFI MMIO address: 0x%016lx", e.mmio.hi);

    kasld_result_sample(KASLD_TYPE_PHYS, REGION_MMIO, e.mmio.lo, NULL,
                        CONF_PARSED);

    if (e.mmio.hi != e.mmio.lo)
      kasld_result_sample(KASLD_TYPE_PHYS, REGION_MMIO, e.mmio.hi, NULL,
                          CONF_PARSED);
  }

  return 0;
}
