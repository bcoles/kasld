// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Search kernel log for e820 memory map physical addresses.
//
// On x86 systems, the BIOS/firmware provides the physical memory map via the
// e820 interface. The kernel prints these entries to dmesg during early boot.
//
// Usable RAM is printed under one of two names, depending on the kernel:
//
//   BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable
//   BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff]  System RAM
//
// The kernel also prints the ranges it reserves as RAM buffers:
//
//   e820: reserve RAM buffer [mem 0x0009fc00-0x0009ffff]
//
// These are not read. Each is the gap from the end of a RAM entry up to an
// alignment boundary, so it holds no RAM, and an entry that ends on a boundary
// has none, so the highest one can lie below the top of RAM.
//
// Leak primitive:
//   Data leaked:      physical memory map (BIOS/firmware e820 table)
//   Kernel subsystem: arch/x86/kernel/e820 — e820__print_table()
//   Data structure:   e820_table entries (physical address ranges)
//   Address type:     physical (DRAM + reserved regions)
//   Method:           parsed (dmesg string)
//   Status:           unfixed (printed unconditionally during boot)
//   Access check:     do_syslog() → check_syslog_permissions(); gated by
//                     dmesg_restrict
//   Source:
//   https://elixir.bootlin.com/linux/v6.1.1/source/arch/x86/kernel/e820.c#L203
//
// Mitigations:
//   Access gated by dmesg_restrict (see dmesg.h for shared access gate
//   details). The e820 table is printed unconditionally. On x86_64
//   (decoupled), physical addresses cannot derive the virtual text base.
//
// Requires:
// - kernel.dmesg_restrict = 0; or CAP_SYSLOG capabilities; or
//   readable /var/log/dmesg.
//
// References:
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/x86/kernel/e820.c#L203
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/x86/kernel/e820.c#L1240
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

#if !defined(__i386__) && !defined(__x86_64__) && !defined(__amd64__)
#error "Architecture is not supported"
#endif

KASLD_EXPLAIN(
    "Parses the x86 BIOS-provided E820 physical memory map from dmesg. "
    "This boot-time table shows all usable RAM and reserved physical "
    "address ranges. The highest usable entry bounds the top of physical "
    "DRAM, and an entry at address 0 gives its base. x86 only. Access is "
    "gated by dmesg_restrict.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "sysctl:dmesg_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "fallback:/var/log/dmesg\n");

struct e820_ctx {
  unsigned long lo; /* lowest start address of usable RAM */
  unsigned long hi; /* highest end address of usable RAM */
  int found;        /* an entry was read, so lo and hi hold addresses */
  int incomplete;   /* an entry could not be represented; see main() */
};

/* Whether the text after an entry's range names usable RAM. The name is matched
 * from its start, because "unusable" is a type of its own. */
static int is_usable_type(const char *range) {
  const char *type = strchr(range, ']');
  if (!type)
    return 0;
  type += 1 + strspn(type + 1, " ");
  return strncmp(type, "usable", strlen("usable")) == 0 ||
         strncmp(type, "System RAM", strlen("System RAM")) == 0;
}

static int on_match(const char *line, void *ctx) {
  struct e820_ctx *e = ctx;

  const char *p = strstr(line, "[mem ");
  if (!p || !is_usable_type(p))
    return 1;

  /* An entry above 4 GiB is ordinary on a PAE kernel and wider than a 32-bit
   * build's word. Record that the map could not be read in full: lo and hi are
   * accumulated across every entry, so an unread one leaves hi below the real
   * top of RAM, and hi is published as a ceiling. */
  const char *endptr;
  unsigned long start;
  if (!kasld_addr_parse(p + 5, 16, &start, &endptr)) {
    if (kasld_addr_refused_wide(p + 5, endptr))
      e->incomplete = 1;
    return 1;
  }

  /* Parse end address after the '-' separator */
  unsigned long end = 0;
  if (*endptr == '-') {
    const char *ep = endptr + 1;
    if (!kasld_addr_parse(ep, 16, &end, &endptr)) {
      if (kasld_addr_refused_wide(ep, endptr))
        e->incomplete = 1;
      return 1;
    }
  }

  if (!e->found || start < e->lo)
    e->lo = start;
  e->found = 1;
  if (end > e->hi)
    e->hi = end;

  return 1; /* continue scanning all entries */
}

int main(void) {
  struct e820_ctx e = {0, 0, 0, 0};

  kasld_info("searching dmesg for e820 physical memory map ...");
  int ds = dmesg_search("BIOS-e820:", on_match, &e);

  if (!e.found) {
    if (ds < 0)
      return KASLD_EXIT_NOPERM;
    kasld_err("e820 memory map not found in dmesg");
    return 0;
  }

  /* The map is printed from the lowest entry up and the log loses its oldest
   * lines first, so RAM can begin in an entry that is no longer there. Address
   * 0 is the base whatever is missing. Any other start is only RAM. */
  kasld_found("leaked e820 DRAM low:  0x%016lx", e.lo);
  if (e.lo == 0)
    kasld_result_base(KASLD_TYPE_PHYS, REGION_RAM, e.lo, NULL, CONF_PARSED);
  else
    kasld_result_sample(KASLD_TYPE_PHYS, REGION_RAM, e.lo, NULL, CONF_PARSED);

  /* The ceiling is only sound when every entry was read. An entry this build
   * cannot represent is one whose top is above everything accumulated here, so
   * publishing hi anyway would assert that RAM ends lower than it does — the
   * ceiling rules take a REGION_RAM top as an upper bound. Suppress it, and
   * keep the low edge, which an unread high entry cannot lower. */
  if (e.hi && !e.incomplete) {
    kasld_found("leaked e820 DRAM high: 0x%016lx", e.hi);
    kasld_result_top(KASLD_TYPE_PHYS, REGION_RAM, e.hi, NULL, CONF_PARSED);
  } else if (e.incomplete) {
    kasld_err("e820 map has an entry wider than this build's word; "
              "DRAM ceiling suppressed");
  }

  return 0;
}
