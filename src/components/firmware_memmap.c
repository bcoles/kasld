// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Emit the firmware System RAM map (/sys/firmware/memmap) as PHYS RAM extents
// (pos=extent), one per System RAM span. This is the authoritative, COMPLETE
// physical memory topology; the engine's map rules read it from coverings[] — a
// per-source store the cross-source merge bypasses, so the gaps between extents
// are preserved faithfully. As a covering source the WHOLE map must be emitted:
// a partial map would synthesize false gaps between extents.
//
// x86 only. The kernel fills the directory from the E820 table at boot
// (arch/x86/kernel/e820.c) and with memory added later (mm/memory_hotplug.c),
// so on any other architecture it lists the later memory alone, and the kernel
// is outside every span.
// ---
// <bcoles@gmail.com>
#if !defined(__i386__) && !defined(__x86_64__) && !defined(__amd64__)
#error "Architecture is not supported"
#endif

#include "include/kasld/firmware_memmap.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"

KASLD_EXPLAIN("Reads /sys/firmware/memmap (the authoritative firmware System "
              "RAM map) and emits each System RAM span as a PHYS RAM extent. "
              "The gaps between them are places the kernel cannot be. "
              "World-readable, no privileges.");
KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n");

int main(void) {
  struct kasld_ram_extent ext[128];
  kasld_info("reading the firmware RAM map ...");
  int n = kasld_load_ram_extents(ext, 128);
  /* n < 0: the map could not be captured completely (overflow, parse failure,
   * or word truncation). A partial covering would fabricate false gaps that
   * gap-carving rules turn into unsound exclusions, so emit nothing. */
  if (n < 0)
    return 0;
  for (int i = 0; i < n; i++) {
    kasld_found("firmware RAM extent: phys 0x%016lx-0x%016lx", ext[i].lo,
                ext[i].hi);
    kasld_result_extent(KASLD_TYPE_PHYS, REGION_RAM, ext[i].lo, ext[i].hi, NULL,
                        CONF_PARSED);
  }
  return 0;
}
