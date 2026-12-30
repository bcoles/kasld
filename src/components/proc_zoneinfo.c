// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Read zone start_pfn and spanned page counts from /proc/zoneinfo.
// This file is world-readable (0444) and prints, for each populated
// memory zone, the start page frame number (PFN) and the number of
// spanned pages. The physical address of the zone start is:
// start_pfn * PAGE_SIZE. The zone end is: (start_pfn + spanned) * PAGE_SIZE.
//
// Using spanned pages to compute zone ends gives a more accurate DRAM
// upper bound than the highest zone start_pfn alone. For example, on
// a system with 4 GiB DRAM starting at 0x80000000:
//   Normal zone start_pfn = 262144    -> 0x100000000
//   Normal zone spanned   = 524288    -> zone end = 0x180000000
// Without spanned, the :hi result would report 0x100000000 (zone start),
// missing the top 2 GiB of DRAM.
//
// Soundness: a zone's span covers all the RAM the kernel took at boot
// that falls in it, reserved or not, the kernel image included. RAM the
// kernel left out — a no-map reservation, or on arm64 what is too far from
// the image for the linear map — can lie below the lowest zone, so the
// lowest zone start is not always where RAM begins. It is emitted as an
// interior SAMPLE, not a base: on some architectures a base also says where
// the linear map starts. No kernel image lies below it, though. That floor
// comes from SF_PHYS_MIN_PFN, the same page number stated as a fact, which
// dram_floor_bound reads. The HIGHEST zone end is a TOP bound.
//
// Example output (excerpt):
//   Node 0, zone      DMA
//     ...
//     spanned  4095
//     ...
//     start_pfn:           1
//   Node 0, zone    DMA32
//     ...
//     spanned  1044480
//     ...
//     start_pfn:           4096
//   Node 0, zone   Normal
//     ...
//     spanned  524288
//     ...
//     start_pfn:           1048576
//
// Leak primitive:
//   Data leaked:      physical DRAM base address (zone start PFN × PAGE_SIZE)
//   Kernel subsystem: mm/vmstat — /proc/zoneinfo (proc_zoneinfo_show)
//   Data structure:   struct zone → zone_start_pfn (unsigned long)
//   Address type:     physical (DRAM)
//   Method:           parsed (text file)
//   Status:           unfixed (information exposure by design)
//   Access check:     none (world-readable /proc/zoneinfo, 0444)
//   Source:           https://elixir.bootlin.com/linux/v6.12/source/mm/vmstat.c
//
// Mitigations:
//   None — /proc/zoneinfo is world-readable (0444); no runtime sysctl can
//   restrict access. The start_pfn field is part of core mm and cannot be
//   hidden without a kernel patch. On decoupled architectures (x86_64, ARM64,
//   RISC-V 64), the physical address cannot derive the virtual text base.
//
// Requires:
// - /proc filesystem
//
// References:
// https://elixir.bootlin.com/linux/v6.12/source/mm/vmstat.c#L1727
// ---
// <bcoles@gmail.com>

#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Reads /proc/zoneinfo to extract the start_pfn and spanned page "
    "count of each memory zone. Multiplying PFN by page size yields "
    "physical-RAM witnesses (interior samples) and a sound top edge of "
    "the published RAM extent. World-readable (0444); part of core mm; "
    "no sysctl or CONFIG option can hide the start_pfn field.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:hybrid\n");

int main(void) {
  FILE *f;
  const char *path = "/proc/zoneinfo";
  char line[512];
  unsigned long lo_pfn = 0, hi_pfn = 0, hi_end_pfn = 0;
  unsigned long cur_spanned = 0;
  int count = 0;

  kasld_info("searching %s for zone start_pfn and spanned ...", path);

  f = kasld_fopen(path, "r");
  if (f == NULL) {
    kasld_errno("fopen");
    return (errno == EACCES || errno == EPERM) ? KASLD_EXIT_NOPERM
                                               : KASLD_EXIT_UNAVAILABLE;
  }

  while (fgets(line, sizeof(line), f) != NULL) {
    unsigned long val;

    if (sscanf(line, " spanned %lu", &val) == 1) {
      cur_spanned = val;
      continue;
    }

    if (sscanf(line, "  start_pfn: %lu", &val) != 1)
      continue;

    /* `count` is the "no zones seen yet" sentinel — checking lo_pfn == 0
     * would conflate "first zone" with "zone genuinely starting at PFN 0"
     * (rare but admissible: some hot-plug / embedded boots place a zone at
     * PFN 0). The sscanf above already detected parse failure. */
    if (count == 0 || val < lo_pfn)
      lo_pfn = val;
    if (val > hi_pfn)
      hi_pfn = val;

    unsigned long end_pfn = cur_spanned ? val + cur_spanned : val;
    if (end_pfn > hi_end_pfn)
      hi_end_pfn = end_pfn;

    cur_spanned = 0;
    count++;
  }
  fclose(f);

  if (!count) {
    kasld_err("no zone start_pfn entries found");
    return 0;
  }

  unsigned long hi_use = hi_end_pfn > hi_pfn ? hi_end_pfn : hi_pfn;

  /* A zoneinfo PFN counts the pages of the kernel that published the file, so
   * the multiplier must be that kernel's page size.
   *
   * Where the architecture admits exactly one size that constant is it. Where
   * it admits several -- arm64, mips, powerpc, loongarch64 -- a compile-time
   * constant would be wrong by up to 64x, so the size is asked of the running
   * kernel. That answer describes the running kernel and nothing else: under
   * KASLD_SYSROOT the file came from a captured tree whose page size nothing
   * here knows, so the conversion is declined rather than made with the
   * analysing host's.
   *
   * The multiply is written out rather than routed through pfn_to_phys()
   * because the two want different answers at the top of the range: this site
   * CLAMPS the end of the highest zone to keep a bound, where pfn_to_phys()
   * returns 0 and declines. Clamping is what keeps a 32-bit (PAE) kernel's high
   * PFNs from wrapping unsigned long into a bogus too-low RAM bound. The start
   * of the lowest zone names an address in RAM and not a bound, so it is never
   * clamped. */
#if PAGE_SIZE_KNOWN_AT_BUILD
  unsigned long page_size = (unsigned long)PAGE_SIZE_MIN;
#else
  unsigned long page_size = 0;
  if (kasld_fact_source() == KASLD_FACTS_LIVE) {
    long p = sysconf(_SC_PAGESIZE);
    if (p > 0)
      page_size = (unsigned long)p;
  }
  /* Taken as reported, without a plausibility bracket: sysconf answers for the
   * kernel running this process, which is more authoritative about that
   * kernel's page size than this build's PAGE_SIZE_MIN / PAGE_SIZE_MAX axis
   * is. A value outside that bracket would mean the axis is wrong, and
   * rejecting it here would hide that rather than surface it. The engine rules
   * that read the same quantity off the wire do check it, because there it has
   * been through the tagged-line protocol and can be an artefact. */
  if (!page_size)
    return kasld_disp_absent("page size unknown for a captured tree on an "
                             "architecture that admits several; zone PFNs "
                             "cannot be converted to addresses");
#endif

  /* A 32-bit kernel can have all of its RAM above 4 GiB. No address this build
   * can state is then in RAM. */
  const unsigned long last_pfn = ULONG_MAX / page_size;
  if (lo_pfn > last_pfn) {
    kasld_err("the lowest zone starts at PFN %lu, an address wider than this "
              "build's word; not emitted",
              lo_pfn);
    return 0;
  }
  unsigned long lo = lo_pfn * page_size;
  /* hi_use is the page after the last one, so a zone that takes in the last
   * page the word can address ends at the word's last byte. */
  unsigned long hi = hi_use > last_pfn ? ULONG_MAX : hi_use * page_size - 1;

  /* lo: the start of the lowest zone — in RAM, but not always where RAM
   * begins (see the file header). Emit as an interior
   * sample. hi: the end of the highest zone — a sound TOP bound (RAM
   * does not extend above the highest published zone end). No single zone's own
   * bounds are reported. */
  kasld_found("lowest zone start PFN:  %lu (phys 0x%016lx)", lo_pfn, lo);
  kasld_result_sample(KASLD_TYPE_PHYS, REGION_RAM, lo, NULL, CONF_PARSED);

  if (hi_use != lo_pfn) {
    if (hi_end_pfn > hi_pfn)
      kasld_found("highest zone end PFN:   %lu (phys 0x%016lx)", hi_use, hi);
    else
      kasld_found("highest zone start PFN: %lu (phys 0x%016lx)", hi_use, hi);
    kasld_result_top(KASLD_TYPE_PHYS, REGION_RAM, hi, NULL, CONF_PARSED);
  }

  return 0;
}
