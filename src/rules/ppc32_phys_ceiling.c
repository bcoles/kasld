// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: ppc32 image-base bounds from the amount of RAM.
//
// GUARANTEED: the image is inside RAM, so it starts no later than the top of
// RAM less the smallest image. That is all the amount of RAM proves.
//
//   virt_image_base <= PAGE_OFFSET_hi + RAM - min_image             (aligned)
//
// LIKELY: where the kernel usually is, given that amount.
//
//   RAM < 64 MiB  : virt_image_base in [PAGE_OFFSET + IMAGE_BASE_OFFSET] over
//                   the resolved PAGE_OFFSET window: too little to randomize
//   RAM > 512 MiB : virt_image_base <= PAGE_OFFSET_hi + 512 MiB - min_image
//
// Both follow the 85xx randomizer (arch/powerpc/mm/nohash/kaslr_booke.c), which
// draws from the first min(RAM, 512 MiB) in 64 MiB blocks and leaves the kernel
// in place below 64 MiB. Neither is a limit on where the image can be:
//
//   - kaslr_legal_offset() reuses `offset` across retries. After a rejected
//     draw in block i it holds an absolute address, so the next search starts
//     near (2i - 1) * 64 MiB: past 512 MiB from block 5 up, and inside mapped
//     RAM on a machine with enough of it. A draw is rejected when it meets the
//     initrd, the crash kernel or a reserved range, and always when it is the
//     first address of a block.
//   - A relocatable kernel that was not randomized runs from the address it was
//     loaded at, whatever the amount of RAM: any 64 MiB block on 85xx, any
//     offset into a 256 MiB block on 44x (see IMAGE_ALIGN in arch/ppc32.h). A
//     crash kernel is loaded at its reserved range.
//
// SCOPE: the guard matches every 32-bit PowerPC (BookE *and* BookS) because
// BookE-vs-BookS is a runtime property, not a compile-time one -- a pure rule
// cannot distinguish them without a cpuinfo-derived fact. The guaranteed bound
// holds on both.
//
// RAM size prefers SF_PHYS_MAX_PFN (host-true zoneinfo, at CONF_INFERRED) over
// SF_PHYS_MEMTOTAL (/proc/meminfo — container-fakeable, so used only as a
// CONF_HEURISTIC fallback): a container reporting a faked-small MemTotal must
// not lower the guaranteed ceiling. ppc32 only.
//
// CROSS-QUANTITY: the outputs are physical facts carried into virtual space by
// adding the linear-map base, so they read the resolved Q_PAGE_OFFSET rather
// than a compile-time address. An UPPER bound takes the window's UPPER edge —
// the highest base the target could have — which starts at PAGE_OFFSET_MAX and
// tightens as evidence narrows it. Taking the architecture's text floor instead
// is correct only while the architecture admits a single base, and silently
// under-shoots the ceiling by the width of the bracket once it admits more.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <limits.h>
#include <string.h>

#define BOOKE_KASLR_MIN_RAM (64ul * 1024 * 1024)
#define BOOKE_PHYS_KASLR_MAX (512ul * 1024 * 1024)

#if defined(__powerpc__) && !defined(__powerpc64__)
/* The highest image base for an image that ends within `span` bytes of the
 * linear map, for the highest linear-map base in the window. 0 where that says
 * nothing: a 32-bit base plus a large span can pass the top of the address
 * space, and a wrapped ceiling is a low address that would reject every real
 * text base. */
static int virt_ceiling(unsigned long po_hi, unsigned long span,
                        unsigned long min_image, unsigned long *out) {
  const unsigned long room = kasld_image_ceiling_excl(span, min_image);
  if (room == 0 || room > ULONG_MAX - po_hi)
    return 0;
  *out = kasld_floor_virt_text_bound(po_hi + room,
                                     (unsigned long)KASLR_VIRT_ALIGN);
  return *out > (unsigned long)VIRT_TEXT_MIN_ANY_CONFIG;
}

static void emit_bound(struct constraint *c, enum constraint_op op,
                       unsigned long value, enum kasld_confidence conf,
                       uint32_t src) {
  memset(c, 0, sizeof(*c));
  c->q = Q_VIRT_IMAGE_BASE;
  c->op = op;
  c->value = value;
  c->conf = conf;
  c->derived_from[0] = src;
  c->lineage_count = src ? 1 : 0;
  snprintf(c->origin, ORIGIN_LEN, "ppc32_phys_ceiling");
}
#endif

int rule_ppc32_phys_ceiling(const struct evidence_set *ev,
                            const struct estimate *est, struct constraint *out,
                            int out_max) {
#if defined(__powerpc__) && !defined(__powerpc64__)
  if (out_max < 3)
    return 0;

  /* The linear-map base, as a window. Every bound below projects a physical
   * placement into virtual space through it. */
  unsigned long po_lo = 0, po_hi = 0;
  if (!quantity_window(Q_PAGE_OFFSET, &est[Q_PAGE_OFFSET], &po_lo, &po_hi))
    return 0;

  unsigned long mem = 0, max_pfn = 0, page_size = 0, value = 0;
  uint32_t mem_src = 0, pfn_src = 0;
  const unsigned long min_image = evidence_image_size_min_or_floor(ev);
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR)
      continue;
    switch (o->scalar_fact) {
    case SF_PHYS_MEMTOTAL:
      mem = o->scalar_value;
      mem_src = o->id;
      break;
    case SF_PHYS_MAX_PFN:
      max_pfn = o->scalar_value;
      pfn_src = o->id;
      break;
    default:
      break;
    }
  }

  page_size = kasld_page_size_observed(ev, NULL, NULL);
  /* No compile-time fallback. ppc32 admits 4, 16, 64 and 256 KiB pages
   * (PAGE_SIZE_MIN / PAGE_SIZE_MAX), so assuming the smallest would divide the
   * RAM figure below by up to 64, and a ceiling taken from an understated RAM
   * total falls below the true base. Without a page size the max_pfn path is
   * skipped and the MemTotal path -- already capped below the sound floor --
   * carries whatever it can. */

  /* RAM size. Prefer max_pfn (host-true zoneinfo) at the sound floor; fall back
   * to MemTotal (/proc/meminfo -- container-fakeable: lxcfs reports the cgroup
   * limit, not host RAM) BELOW the floor, so a faked value shapes the likely
   * window only. Where RAM does not start at 0, max_pfn counts the hole below
   * it as RAM, which only raises the ceiling. */
  unsigned long ram = 0;
  uint32_t src = 0;
  int from_max_pfn = 0;
  if (page_size > 0 && max_pfn > 0 && max_pfn < (~0ul / page_size)) {
    ram = (max_pfn + 1ul) * page_size;
    src = pfn_src;
    from_max_pfn = 1;
  } else if (mem > 0) {
    ram = mem;
    src = mem_src;
  }
  if (ram == 0)
    return 0;

  const enum kasld_confidence ram_conf =
      from_max_pfn ? CONF_INFERRED : CONF_HEURISTIC;
  int n = 0;

  /* The image is inside RAM. */
  if (virt_ceiling(po_hi, ram, min_image, &value))
    emit_bound(&out[n++], C_UPPER_BOUND, value, ram_conf, src);

  if (ram < BOOKE_KASLR_MIN_RAM) {
    /* Too little RAM to randomize: most likely where an unrandomised kernel
     * loads by default, at the linear-map base plus the image offset.
     *
     * BOUNDS over the resolved base, not a pin at the compile-time one. The
     * placement is a fact about the target and the base is the target's; where
     * the architecture admits a single base the two bounds coincide and the
     * estimate still resolves to a point. */
    if (po_lo > ULONG_MAX - (unsigned long)IMAGE_BASE_OFFSET ||
        po_hi > ULONG_MAX - (unsigned long)IMAGE_BASE_OFFSET)
      return n;
    emit_bound(&out[n++], C_LOWER_BOUND,
               po_lo + (unsigned long)IMAGE_BASE_OFFSET, CONF_HEURISTIC, src);
    emit_bound(&out[n++], C_UPPER_BOUND,
               po_hi + (unsigned long)IMAGE_BASE_OFFSET, CONF_HEURISTIC, src);
  } else if (ram > BOOKE_PHYS_KASLR_MAX) {
    /* The range the randomizer draws from. */
    if (virt_ceiling(po_hi, BOOKE_PHYS_KASLR_MAX, min_image, &value))
      emit_bound(&out[n++], C_UPPER_BOUND, value, CONF_HEURISTIC, src);
  }
  return n;
#else
  (void)ev;
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
