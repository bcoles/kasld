// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Verdict: invalidate a physical kernel-image address that a System RAM map
// leaves out of System RAM.
//
// The kernel is loaded into RAM, so an address claimed to lie in its text, data
// or image and found outside every extent of a complete RAM map is not one:
//
//   for each PHYS kernel-image observation O:
//     drop O if some System RAM map has no extent containing O's address
//
// The mirror of ram_map_nonram_conflict, which drops an address claimed NOT to
// be RAM that a map places inside it. That one is contradicted by an extent, so
// a map with extents missing can only fail to rule. This one is contradicted by
// a gap, so it needs the whole map, and each map is judged by its own extents:
// one map's extent says nothing about another's gap.
//
// x86 only, where every map that reaches the engine covers all the RAM the
// kernel can be in: the firmware's E820 table, the copy of it in boot_params,
// and the hotplug memory blocks. Elsewhere a map can be whole for its source
// and still leave out the kernel. A kernel booted through EFI takes its RAM
// from the EFI memory map and discards the device tree's /memory nodes, which
// may still be readable; and /sys/firmware/memmap is filled in only for memory
// added after boot.
//
// Containment is asked of the address alone, not of an image starting there: an
// observation may be interior, and one near the end of its extent is as true as
// one at the start. Reads coverings only; V_INVALID. Inert without a map.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <string.h>

#if defined(__x86_64__) || defined(__i386__)

static int is_ram_extent(const struct covering *m) {
  return covering_active(m) && m->type == KASLD_TYPE_PHYS &&
         m->region == REGION_RAM;
}

/* Whether some RAM map has no extent containing `a`. */
static int left_out_of_a_map(const struct evidence_set *ev, unsigned long a) {
  for (int i = 0; i < ev->n_coverings; i++) {
    const struct covering *map = &ev->coverings[i];
    if (!is_ram_extent(map))
      continue;
    int held = 0;
    for (int j = 0; j < ev->n_coverings && !held; j++) {
      const struct covering *m = &ev->coverings[j];
      held = m->source == map->source && is_ram_extent(m) && a >= m->lo &&
             a <= m->hi;
    }
    if (!held)
      return 1;
  }
  return 0;
}

#endif /* x86 */

int rule_ram_map_image_conflict(const struct evidence_set *ev,
                                struct verdict *out, int out_max) {
#if defined(__x86_64__) || defined(__i386__)
  int n = 0;
  for (int i = 0; i < ev->n_obs && n < out_max; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->eff_type != KASLD_TYPE_PHYS)
      continue;
    /* Only text, data and image addresses locate the base: not BSS, not RAM
     * landmarks, not MMIO. */
    if (o->eff_region != REGION_KERNEL_TEXT &&
        o->eff_region != REGION_KERNEL_DATA &&
        o->eff_region != REGION_KERNEL_IMAGE)
      continue;
    unsigned long a = obs_anchor(o);
    if (a == 0 || !left_out_of_a_map(ev, a))
      continue;

    struct verdict *v = &out[n++];
    memset(v, 0, sizeof(*v));
    v->observation_id = o->id;
    v->kind = V_INVALID;
    snprintf(v->origin, ORIGIN_LEN, "ram_map_image_conflict");
  }
  return n;
#else
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
