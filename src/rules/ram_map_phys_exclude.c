// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: physical-base exclusions for the non-RAM gaps in an authoritative
// System RAM map.
//
// A component that reads the COMPLETE physical RAM map — not a partial leak —
// yields the full set of RAM extents; the gaps between them are places the
// kernel image cannot be, because the boot placement code loads the image only
// into RAM and fits it wholly within one region. Such whole-map sources emit
// their extents as coverings (pos=extent → ev->coverings[]); the wire marker IS
// the contract, so this rule trusts every covering as part of a complete map.
// What such a map can be read from:
//   - the x86 E820 map, from /sys/firmware/memmap or from the boot_params zero
//     page, which has it when CONFIG_FIRMWARE_MEMMAP=n hides the first.
//     arch/x86/boot/compressed/kaslr.c skips entries != E820_TYPE_RAM and bails
//     a region when `region.size < image_size`.
//   - device-tree /memory nodes: each `reg` (addr,size) is passed to
//     memblock_add() (drivers/of/fdt.c early_init_dt_scan_memory), i.e. the RAM
//     the kernel places into — gaps between nodes are non-RAM. Not on an EFI
//     boot, where the kernel takes its RAM from the EFI map and the nodes need
//     not match it; the reader states no map there.
//   - hotplug memory blocks: merged runs of online
//     /sys/devices/system/memory blocks. Online = present RAM, and the image is
//     unmovable / never offlined, so the gaps are absent or runtime-offlined
//     blocks. Arch-general, block-coarse, and the only map that sees runtime
//     offlining (a block the boot E820 / static DT still call RAM).
//
// For each gap (prev_hi, next_lo) within ONE such map:
//   base forbidden in [prev_hi + 1 - kernel_size + 1, next_lo - 1]
//
// One C_EXCLUDE per gap, composing with the reservation excludes into a
// hole-aware slot count. Complements ram_map_image_conflict (a verdict that
// drops addresses landing in a hole): this carves the range even when no
// candidate was leaked into a hole.
//
// Soundness:
//   * Each map is processed SEPARATELY — never mix two maps' extents. They can
//     disagree (a runtime-offlined block is RAM in the boot E820 but a hole in
//     a hotplug view); unioning would lose one map's holes or, worse,
//     synthesize a false gap. Each map is independently complete for its own
//     substrate. Coverings bypass the cross-source merge and keep the one
//     source each came from, so grouping by source is the per-map split.
//   * Requires the COMPLETE map. Coverings are emitted only by whole-map
//     readers (the pos=extent contract), never partial leaks. Every extent is
//     read: a dropped middle one would synthesize a false gap.
//   * kernel_size is evidence_image_size_min() (the larger of the /boot
//   estimate
//     and the exact boot_params init_size; both <= the true footprint), so the
//     low-edge widening can only under-exclude, never drop a valid base.
//   * Overlapping / adjacent extents are merged (running max); RAM extents are
//     inclusive [lo, hi].
//
// Only where the physical base is independent of the virtual one
// (PHYS_IMAGE_BASE_INDEPENDENT); inert without a map or a size fact.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <limits.h>
#include <string.h>

/* Guarded under the predicate the rule body returns early on, so it is not a
 * defined-but-unused function where the rule is inert. */
#if PHYS_IMAGE_BASE_INDEPENDENT

/* Is this covering a usable extent of the map `source` stated? */
static int in_ram_map(const struct covering *c, int source) {
  return covering_active(c) && c->type == KASLD_TYPE_PHYS && c->hi >= c->lo &&
         c->source == source;
}

/* Carve the non-RAM gaps of ONE map (the coverings `source` stated) into out[].
 * Returns the count of C_EXCLUDE constraints emitted.
 *
 * The extents are read where they lie, in any order, so a map has no size this
 * cannot take. */
static int carve_map_gaps(const struct evidence_set *ev, int source,
                          unsigned long ksize, uint32_t ksrc,
                          enum kasld_confidence kconf, struct constraint *out,
                          int out_max) {
  /* The extent the run of RAM being walked ends in; at first the lowest. */
  const struct covering *end = NULL;
  unsigned long map_ceiling = 0; /* highest RAM address in this map */
  enum kasld_confidence econf = kconf;
  for (int i = 0; i < ev->n_coverings; i++) {
    const struct covering *c = &ev->coverings[i];
    if (!in_ram_map(c, source))
      continue;
    if (!end || c->lo < end->lo)
      end = c;
    if (c->hi > map_ceiling)
      map_ceiling = c->hi;
    if (c->conf < econf)
      econf = c->conf;
  }

  /* Safety: a kernel image cannot exceed the RAM it lives in. An implausible
   * ksize (e.g. a garbage SF_IMAGE_SIZE_MIN leak) would otherwise underflow the
   * size backoff below — gap_lo > ksize fails, hole_lo collapses to 0, and a
   * single high gap excludes ALL of low memory. The map itself is the reliable
   * RAM-size reference here, so cap against it (no dependence on a separate,
   * possibly-absent memtotal fact). */
  if (!end || ksize > map_ceiling)
    return 0;

  int n = 0;
  while (n < out_max) {
    /* Extend the run over every extent that overlaps or touches it, noting the
     * lowest that does neither. An extent reaching above the run ends above an
     * address, so the run's end + 1 cannot wrap. */
    const struct covering *next = NULL;
    int extended = 0;
    for (int i = 0; i < ev->n_coverings; i++) {
      const struct covering *c = &ev->coverings[i];
      if (!in_ram_map(c, source) || c->hi <= end->hi)
        continue;
      if (c->lo <= end->hi + 1) {
        end = c;
        extended = 1;
      } else if (!next || c->lo < next->lo) {
        next = c;
      }
    }
    if (extended)
      continue; /* `next` was judged against a shorter run */
    if (!next)
      break;

    /* non-RAM gap [end->hi + 1, next->lo - 1] (both inclusive). */
    unsigned long gap_lo = end->hi + 1;
    unsigned long hole_lo = (gap_lo > ksize) ? (gap_lo - ksize + 1) : 0;
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PHYS_IMAGE_BASE;
    c->op = C_EXCLUDE;
    c->value = hole_lo;
    c->value2 = next->lo - 1;
    c->conf = econf;
    c->derived_from[0] = end->id;
    c->derived_from[1] = ksrc;
    c->lineage_count = 2;
    snprintf(c->origin, ORIGIN_LEN, "ram_map_phys_exclude");
    end = next;
  }
  return n;
}

#endif /* PHYS_IMAGE_BASE_INDEPENDENT */

int rule_ram_map_phys_exclude(const struct evidence_set *ev,
                              const struct estimate *est,
                              struct constraint *out, int out_max) {
  (void)est;
#if !PHYS_IMAGE_BASE_INDEPENDENT
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#else
  enum kasld_confidence kconf = CONF_UNKNOWN;
  uint32_t ksrc = 0;
  unsigned long ksize = evidence_image_size_min(ev, &kconf, &ksrc);
  if (ksize == 0)
    return 0;

  /* Process each map separately, identified by the source its extents share.
   * Carve once per source: skip a covering whose source already appeared
   * earlier in the array (that map was carved on its first member). */
  int n = 0;
  for (int i = 0; i < ev->n_coverings && n < out_max; i++) {
    const struct covering *c = &ev->coverings[i];
    if (!covering_active(c) || c->type != KASLD_TYPE_PHYS)
      continue;
    int seen = 0;
    /* A gated member still counts as "this map was already handled": the
     * whole map shares one source and one confidence, so a below-floor map is
     * skipped entirely rather than carved from its surviving members. */
    for (int j = 0; j < i; j++) {
      if (ev->coverings[j].type == KASLD_TYPE_PHYS &&
          ev->coverings[j].source == c->source) {
        seen = 1;
        break;
      }
    }
    if (seen)
      continue;
    n +=
        carve_map_gaps(ev, c->source, ksize, ksrc, kconf, out + n, out_max - n);
  }
  return n;
#endif
}
