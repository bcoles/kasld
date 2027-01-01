// This file is part of KASLD - https://github.com/bcoles/kasld
//
// e820__end_of_ram_pfn() and e820__end_of_low_ram_pfn() print the last page
// frame number during boot on x86 / x86_64:
//
// last_pfn = 0x340000 max_arch_pfn = 0x400000000
// last_pfn = 0xc0000 max_arch_pfn = 0x400000000
//
// e820__end_of_ram_pfn() gives the overall RAM ceiling, and
// e820__end_of_low_ram_pfn() the ceiling below 4 GiB. Both print the same text,
// and how many lines there are and in what order varies:
//   - the overall ceiling comes first, and again where the MTRRs cut RAM short
//   - the low one follows on a 64-bit kernel with RAM above 4 GiB
//   - a KVM guest also asks for the low one before any other, since v6.18
//     (kvm_init_platform())
//
// So the lines are told apart by value. The low ceiling is never above the
// overall one: the highest line is the end of RAM, and the lowest of several is
// the end of RAM below 4 GiB. One line alone, below 4 GiB, can be either where
// the kernel log has lost its beginning.
//
// Multiplying last_pfn by KASLD_LAYOUT_GRANULE (0x1000) gives the physical end
// of RAM:
//   0x340000 * 0x1000 = 0x340000000 (~13 GiB)
//
// Leak primitive:
//   Data leaked:      physical RAM ceiling (last page frame number)
//   Kernel subsystem: arch/x86/kernel/e820 — e820__end_of_ram_pfn()
//   Data structure:   last_pfn, max_arch_pfn (page frame numbers)
//   Address type:     physical (DRAM, as PFN × 4 KiB)
//   Method:           parsed (dmesg string)
//   Status:           unfixed (printed unconditionally during boot)
//   Access check:     do_syslog() → check_syslog_permissions(); gated by
//                     dmesg_restrict
//   Source:
//   https://elixir.bootlin.com/linux/v6.8/source/arch/x86/kernel/e820.c
//
// Mitigations:
//   Access gated by dmesg_restrict (see dmesg.h for shared access gate
//   details). Always printed on x86/x86_64. On x86_64 (decoupled),
//   physical addresses cannot derive the virtual text base.
//
// Requires:
// - kernel.dmesg_restrict = 0; or CAP_SYSLOG capabilities; or
//   readable /var/log/dmesg.
//
// References:
// https://elixir.bootlin.com/linux/v6.8/source/arch/x86/kernel/e820.c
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
    "Searches dmesg for x86 last_pfn and max_arch_pfn values from "
    "e820__end_of_ram_pfn(). Multiplying the page frame number by "
    "the 4 KiB page size gives the physical RAM ceiling. x86 only. Access "
    "is gated by dmesg_restrict.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "sysctl:dmesg_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "fallback:/var/log/dmesg\n");

/* The last byte that a line about RAM below 4 GiB can name. */
#define LOW_RAM_LAST 0xffffffffull

struct last_pfn_ctx {
  int lines;
  unsigned long long highest; /* last byte of RAM, by each line's account */
  unsigned long long lowest;
};

static int on_match(const char *line, void *ctx) {
  struct last_pfn_ctx *c = ctx;

  /* Format: "last_pfn = 0x<hex> max_arch_pfn = 0x<hex>" */
  const char *p = strstr(line, "last_pfn = 0x");
  if (!p)
    return 1;

  char *endptr;
  unsigned long long pfn = strtoull(p + strlen("last_pfn = "), &endptr, 16);
  if (endptr == p + strlen("last_pfn = ") || pfn == 0)
    return 1;

  /* last_pfn is the first invalid PFN (one past the end of RAM); subtract 1 for
   * the last valid byte. Compute in 64-bit: on i386 (PAE) pfn * the granule
   * can exceed 32 bits. */
  unsigned long long last_byte =
      pfn * (unsigned long long)KASLD_LAYOUT_GRANULE - 1;

  kasld_found("leaked last_pfn: %#llx (last valid byte: 0x%016llx)", pfn,
              last_byte);

  if (c->lines == 0 || last_byte > c->highest)
    c->highest = last_byte;
  if (c->lines == 0 || last_byte < c->lowest)
    c->lowest = last_byte;
  c->lines++;

  return 1; /* every line counts */
}

/* State the last byte of `region`. The wire value is an unsigned long: a wider
 * address would arrive as another, lower one, and it is read as a ceiling. */
static void emit_top(enum kasld_region region, unsigned long long last_byte,
                     enum kasld_confidence conf) {
  if (!kasld_addr_fits(last_byte)) {
    kasld_info("ceiling 0x%016llx is past this build's address word; "
               "not emitting",
               last_byte);
    return;
  }
  kasld_result_top(KASLD_TYPE_PHYS, region, (unsigned long)last_byte, NULL,
                   conf);
}

int main(void) {
  struct last_pfn_ctx c = {0, 0, 0};

  kasld_info("searching dmesg for last_pfn ...");
  int found = dmesg_search("last_pfn = 0x", on_match, &c);
  if (found < 0)
    return KASLD_EXIT_NOPERM;
  if (c.lines == 0) {
    kasld_err("last_pfn not found in dmesg");
    return 0;
  }

  /* The kernel asks for the low ceiling at most once before the overall one and
   * once after it, so any two lines include the overall one, and so does a line
   * above 4 GiB. */
  int has_overall = c.lines > 1 || c.highest > LOW_RAM_LAST;
  emit_top(REGION_RAM, c.highest, has_overall ? CONF_PARSED : CONF_HEURISTIC);

  if (c.lines > 1 && c.lowest <= LOW_RAM_LAST)
    emit_top(REGION_DMA32, c.lowest, CONF_PARSED);
  return 0;
}
