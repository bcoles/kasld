// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Builds the address-space model declared in memmap.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/memmap.h"
#include "include/kasld/capture.h"
#include "include/kasld/evidence.h"
#include "include/kasld/region_info.h"
#include "include/kasld/regions.h"
#include "include/kasld/section_query.h"

#include <limits.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * The virtual address space
 * -------------------------------------------------------------------------
 */

/* Total order, so the column is byte-identical run to run. Regions really can
 * share a start (riscv32 places its module window at PAGE_OFFSET, s390 leaves
 * both the text and module bands at the VAS floor until something is proven),
 * and leaving those ties to qsort let the same machine draw the map two ways.
 */
static int vregion_cmp(const struct kasld_vregion *a,
                       const struct kasld_vregion *b) {
  if (a->start != b->start)
    return a->start < b->start ? -1 : 1;
  if (a->end != b->end)
    return a->end < b->end ? -1 : 1;
  return a->id < b->id ? -1 : (a->id > b->id);
}

/* A region drawn from nothing but the addresses seen in it: its edges are the
 * lowest and highest of those, and neither is the region's own. It carries no
 * base, since where the region could start does not describe that span. */
static struct kasld_vregion observed_span(enum kasld_vregion_id id,
                                          unsigned long lo, unsigned long hi) {
  struct kasld_vregion r = {0};
  r.id = id;
  r.parent = VR_NONE;
  r.start = r.leak_lo = lo;
  r.end = r.leak_hi = hi;
  r.occupied = 1;
  return r;
}

/* Whether the engine proved a quantity to be one address. */
static int base_resolved(const struct kasld_report_quantity *it) {
  const struct kasld_report_window *w = kasld_report_proven(it);
  return w->present && w->has_lo && w->has_hi && w->lo == w->hi;
}

/* One member of the shared span: the window on its base, and what was seen. */
static struct kasld_vregion
memory_member(enum kasld_vregion_id id,
              const struct kasld_report_quantity *base, unsigned long leak_lo,
              unsigned long leak_hi) {
  const struct kasld_report_window *w = kasld_report_proven(base);
  int known = base_resolved(base);
  return (struct kasld_vregion){.id = id,
                                .parent = VR_MEMORY,
                                .base = base,
                                .base_known = known,
                                .start = w->lo,
                                .end = w->hi,
                                .leak_lo = leak_lo,
                                .leak_hi = leak_hi,
                                .occupied = leak_lo != 0 || known};
}

static void add_region(struct kasld_virt_map *out, struct kasld_vregion r) {
  out->regions[out->n_regions++] = r;
}

/* The bounds of the kernel's address space.
 *
 * The static bounds span the widest paging level the architecture admits. Where
 * one level is proven the space is smaller: each address bit fewer halves it.
 * It is measured down from the top of the word where the kernel has the upper
 * half, and up from 0 where it has a whole space of its own (s390).
 *
 * The upper half is a power of two at every level, so a static floor set inside
 * it is rounded out before scaling, and the result never falls below that
 * floor. */
static void virt_bounds(const struct kasld_report *rep, unsigned long *floor,
                        unsigned long *top) {
  *floor = layout.virt_kernel_vas_start;
  *top = layout.virt_kernel_vas_end;
#ifdef VA_BITS_CANDIDATES
  static const unsigned long levels[] = VA_BITS_CANDIDATES;
  const struct kasld_report_quantity *it = kasld_report_find(rep, Q_VA_BITS);
  unsigned long widest = levels[sizeof(levels) / sizeof(levels[0]) - 1];

  if (!it || !it->guaranteed.present || it->guaranteed.shape != RSHAPE_SET ||
      it->guaranteed.n_values != 1)
    return;
  unsigned long level = it->guaranteed.values[0];
  if (level >= widest)
    return;
  if (*floor) {
    unsigned long half = 1, span = 0ul - *floor;
    while (half < span && half <= ULONG_MAX / 2)
      half <<= 1;
    if (half >= span) {
      unsigned long scaled = 0ul - (half >> (widest - level));
      if (scaled > *floor)
        *floor = scaled;
    }
  } else if (1ul << level < *top) {
    *top = 1ul << level;
  }
#else
  (void)rep;
#endif
}

/* Where one address space places a section of the image, from records stating
 * an edge. Returns 0 where none does, or where two disagree about its start:
 * neither can then be preferred. `hi` is 0 where no end was stated. */
static int section_edges(const struct kasld_report_facts *facts,
                         enum kasld_addr_type type, enum kasld_region region,
                         unsigned long *lo, unsigned long *hi) {
  int found = 0;
  *lo = *hi = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || r->region != region || !HAS_LO(r) ||
        r->conf < CONF_PARSED || !in_bounds(facts, r))
      continue;
    if (found && r->lo != *lo)
      return 0;
    *lo = r->lo;
    if (HAS_HI(r) && r->hi > *hi)
      *hi = r->hi;
    found = 1;
  }
  return found;
}

/* Locate the image's data and bss sections in the virtual address space, and
 * the highest address they are known to reach (0 for none).
 *
 * A section observed at a virtual address is taken as it is. Otherwise it is
 * placed from its physical address: the image is mapped as one piece, so a
 * section sits as far above the base in one address space as in the other. That
 * needs both image bases resolved -- the physical one by the engine and not
 * from the start of a "Kernel code" resource, which some arm64 kernels set to
 * _stext and not to _text.
 *
 * An execute-in-place kernel is the exception: its text stays in ROM while its
 * data is copied to RAM, so the two are not one piece. The distance between ROM
 * and RAM is far outside any image, and a section placed further from the base
 * than an image can reach is dropped. */
static int locate_image_parts(const struct kasld_report *rep,
                              struct kasld_image_part *parts,
                              unsigned long *image_end) {
  static const enum kasld_region wanted[] = {REGION_KERNEL_DATA,
                                             REGION_KERNEL_BSS};
  const struct kasld_report_quantity *image =
      kasld_report_find(rep, Q_VIRT_IMAGE_BASE);
  const struct kasld_report_quantity *pbase =
      kasld_report_find(rep, Q_PHYS_IMAGE_BASE);
  unsigned long vbase = kasld_report_proven(image)->lo;
  int n = 0;

  *image_end = 0;
  if (!vbase || !base_resolved(image))
    return 0;
  parts[n++] = (struct kasld_image_part){REGION_KERNEL_TEXT, vbase, 0, 0};

  for (size_t k = 0; k < sizeof(wanted) / sizeof(wanted[0]); k++) {
    unsigned long lo, hi, base = vbase;
    int derived = 0;
    if (!section_edges(&rep->facts, KASLD_TYPE_VIRT, wanted[k], &lo, &hi)) {
      if (!base_resolved(pbase) ||
          !section_edges(&rep->facts, KASLD_TYPE_PHYS, wanted[k], &lo, &hi))
        continue;
      base = pbase->guaranteed.lo;
      derived = 1;
    }
    if (lo <= base || lo - base >= KASLD_MAX_IMAGE_SIZE ||
        lo - base > ULONG_MAX - vbase)
      continue;
    parts[n++] = (struct kasld_image_part){wanted[k], vbase + (lo - base),
                                           lo - base, derived};
    if (hi < lo || hi - base >= KASLD_MAX_IMAGE_SIZE ||
        hi - base > ULONG_MAX - vbase)
      hi = lo;
    if (vbase + (hi - base) > *image_end)
      *image_end = vbase + (hi - base);
  }
  if (n == 1)
    return 0;
  if (n == 3 && parts[1].addr > parts[2].addr) {
    struct kasld_image_part tmp = parts[1];
    parts[1] = parts[2];
    parts[2] = tmp;
  }
  return n;
}

/* A page-frame number of the target as a physical address, or 0 where the
 * target's page size is not known or the address does not fit.
 *
 * The number counts the target kernel's pages, so the multiplier is that
 * kernel's page size: the compile-time one only where the architecture admits a
 * single size, and `page_size`, the observed one, otherwise. */
static unsigned long target_pfn_addr(unsigned long pfn,
                                     unsigned long page_size) {
#ifdef pfn_to_phys
  (void)page_size;
  return pfn_to_phys(pfn);
#else
  return page_size && pfn <= ULONG_MAX / page_size ? pfn * page_size : 0;
#endif
}

/* The physical address the linear map sends to its base, from where the
 * architecture says its kernel takes it (LINEAR_MAP_ANCHOR). Returns 0 where
 * nothing states it.
 *
 * `ram_lo`, read where `has_ram_lo` is set, is the start of the lowest memory
 * zone. A kernel anchored at the base of DRAM starts that zone there. So does
 * an older riscv64 one, which anchors at its load address and discards the
 * memory below it.
 *
 * The other two answers name an address nothing here shows: arm64 displaces its
 * anchor from RAM, and arm32 can be loaded below the first zone, where memory
 * is reserved. */
static int directmap_anchor(int has_ram_lo, unsigned long ram_lo,
                            unsigned long *out) {
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  (void)has_ram_lo;
  (void)ram_lo;
  *out = (unsigned long)PHYS_OFFSET;
  return 1;
#elif LINEAR_MAP_ANCHOR == LM_ANCHOR_DRAM_BASE
  *out = ram_lo & ~((unsigned long)LINEAR_MAP_ANCHOR_ALIGN - 1);
  return has_ram_lo;
#else
  (void)has_ram_lo;
  (void)ram_lo;
  (void)out;
  return 0;
#endif
}

/* How far the direct map reaches from a proven base: the linear mapping covers
 * physical RAM, from the address it is anchored at up to max_pfn. Returns 0
 * where the reach cannot be derived.
 *
 * It is worked out here, from the base the engine resolved, rather than emitted
 * by a component as an address: it is not evidence, and a component could only
 * compute it from the compile-time PAGE_OFFSET, which need not be the running
 * kernel's.
 *
 * SF_PHYS_MIN_PFN and SF_PHYS_MAX_PFN are the kernel's own account of the
 * memory it manages (/proc/zoneinfo), taken at or above the sound floor. Each
 * step is guarded against wrap: a 32-bit highmem span added to a high base
 * wraps the word and would draw a ceiling BELOW the floor. */
static int directmap_end(unsigned long base, unsigned long *end) {
  unsigned long min_pfn = 0, max_pfn = 0, memtotal = 0, page_size = 0;
  int has_min = 0, highmem = 0;
  for (int i = 0; i < num_scalar_facts; i++) {
    const struct scalar_fact_record *f = &scalar_facts[i];
    if (f->fact == SF_PHYS_MEMTOTAL)
      memtotal = f->value;
    else if (f->fact == SF_PHYS_LOWMEM)
      highmem = 1;
    else if (f->conf < CONF_INFERRED)
      continue;
    else if (f->fact == SF_PHYS_MAX_PFN)
      max_pfn = f->value;
    else if (f->fact == SF_PHYS_MIN_PFN) {
      min_pfn = f->value;
      has_min = 1;
    } else if (f->fact == SF_PAGE_SIZE)
      page_size = f->value;
  }
#if ULONG_MAX <= 0xFFFFFFFFul
  /* max_pfn spans ALL RAM, highmem included, but a 32-bit linear map covers
   * lowmem only -- so on a highmem kernel it is not the mapping's reach and
   * would draw a ceiling past where the direct map really ends. LowTotal
   * would be the right span, but it is fakeable inside a container (lxcfs
   * reports the cgroup limit), which is why highmem_32bit_bound caps its own
   * use of it below the sound floor; a drawn band should not rest on it
   * either.
   *
   * So derive only on a kernel proven to have no highmem: SF_PHYS_LOWMEM is
   * emitted ONLY when HighTotal > 0, and SF_PHYS_MEMTOTAL confirms meminfo
   * was readable at all -- without that second test an unreadable
   * /proc/meminfo would look identical to a no-highmem kernel. With no
   * highmem, all RAM is linearly mapped and max_pfn is the reach exactly. */
  if (!memtotal || highmem)
    return 0;
#else
  (void)memtotal;
  (void)highmem;
#endif
  /* No extent is drawn without the page size or the anchor: a wrong one would
   * end the direct map somewhere it does not. */
  unsigned long top = target_pfn_addr(max_pfn, page_size), anchor;
  if (!directmap_anchor(has_min, target_pfn_addr(min_pfn, page_size),
                        &anchor) ||
      top <= anchor)
    return 0;
  unsigned long reach = top - anchor;
  if (reach - 1 > ULONG_MAX - base)
    return 0;
  *end = base + reach - 1;
  return 1;
}

static struct kasld_vregion directmap_region(const struct kasld_report *rep) {
  struct kasld_vregion r = {.id = VR_DIRECTMAP, .parent = VR_NONE};

  /* The section also carries vmalloc, vmemmap and addresses known only to lie
   * below the image, none of which show where the direct map is, so the band
   * takes the records whose source named the direct map. */
  section_range(&rep->facts, KASLD_TYPE_VIRT, "directmap", REGION_DIRECTMAP,
                &r.leak_lo, &r.leak_hi);
  r.base = kasld_report_find(rep, Q_PAGE_OFFSET);

  /* The floor is the low edge of the engine's window, which is the base itself
   * once the quantity is pinned.
   *
   * Zero is a LEGITIMATE linear-map base: s390 built without
   * CONFIG_RANDOMIZE_IDENTITY_BASE has __identity_base == 0, so a proven pin at
   * 0 is a real result, and reading the address as a truth value would label
   * the band a mere lower bound. */
  r.start = kasld_report_proven(r.base)->lo;
  /* Whether that floor is a proven single value or the low end of a window the
   * engine could not close. The band's label says which. */
  r.base_known = base_resolved(r.base);

  /* Short of a derived reach, the base is both start and end: the mapping
   * begins there and its extent is unknown. A base of 0 is drawn like any
   * other, being a legitimate linear-map base, and so is one equal to the text
   * floor: the two bands then share a bookend.
   *
   * The reach is derived only from a PINNED base. Measured from a floor that is
   * itself a lower bound, the ceiling would carry both uncertainties while
   * reading as a measurement. */
  r.end = r.start;
  r.extent_derived = r.base_known && directmap_end(r.start, &r.end);
  r.base_only = !r.extent_derived;
  r.occupied = r.leak_lo != 0 || r.base_known;
  return r;
}

static struct kasld_vregion module_region(const struct kasld_report *rep) {
  struct kasld_vregion r = {.id = VR_MODULES, .parent = VR_NONE};

  section_range(&rep->facts, KASLD_TYPE_VIRT, "module", REGION_UNKNOWN,
                &r.leak_lo, &r.leak_hi);
  r.base = kasld_report_find(rep, Q_MODULE_BASE);
  r.base_known = base_resolved(r.base);
  r.occupied = r.leak_lo != 0;
  if (!r.base)
    return r;

  /* The band covers every address a module may occupy, wherever one has been
   * seen. None lies below the region's base, so the base's proven floor bounds
   * the band as well: the band's own floor is the lowest any admitted
   * configuration uses. */
  unsigned long base_floor = kasld_report_proven(r.base)->lo;
  r.start = rep->facts.modules.lo;
  r.end = rep->facts.modules.hi;
  if (base_floor > r.start && base_floor <= r.end)
    r.start = base_floor;
  return r;
}

static struct kasld_vregion image_region(const struct kasld_report *rep) {
  struct kasld_vregion r = {.id = VR_KERNEL_IMAGE, .parent = VR_NONE};

  r.base = kasld_report_find(rep, Q_VIRT_IMAGE_BASE);
  r.start = kasld_report_proven(r.base)->lo;
  r.end = kasld_report_proven(r.base)->hi;
  r.base_known = base_resolved(r.base);
  /* Nothing in the image lies below its base, so a text record under the base's
   * proven floor is wrong about where it is and must not stretch the band. */
  section_range_above(&rep->facts, KASLD_TYPE_VIRT, "text", REGION_UNKNOWN,
                      r.start, &r.leak_lo, &r.leak_hi);
  r.occupied = r.leak_lo != 0 || r.base_known;
  return r;
}

/* vmalloc and vmemmap, with the band that holds them and the direct map where
 * the architecture places the three out of one shared span. Returns whether it
 * does. Their windows then overlap, so they cannot be stacked, while their
 * order is fixed: the kernel lays them out ascending as direct map, vmalloc,
 * vmemmap and keeps that order when it randomizes the gaps between them. */
static int place_memory_regions(const struct kasld_report *rep,
                                unsigned long dmap_base,
                                struct kasld_virt_map *out) {
  unsigned long vm_lo, vm_hi, vmm_lo, vmm_hi, any_lo, any_hi;
  section_range(&rep->facts, KASLD_TYPE_VIRT, "directmap", REGION_VMALLOC,
                &vm_lo, &vm_hi);
  section_range(&rep->facts, KASLD_TYPE_VIRT, "directmap", REGION_VMEMMAP,
                &vmm_lo, &vmm_hi);
  /* An address classified only by falling below the image may belong to any of
   * the three, so it is evidence about none of them in particular. */
  section_range(&rep->facts, KASLD_TYPE_VIRT, "directmap",
                REGION_DIRECTMAP_BAND, &any_lo, &any_hi);

  /* The report carries these two only where the architecture randomizes them,
   * which is where the three share a span. */
  const struct kasld_report_quantity *vm =
      kasld_report_find(rep, Q_VMALLOC_BASE);
  const struct kasld_report_quantity *vmm =
      kasld_report_find(rep, Q_VMEMMAP_BASE);
  if (kasld_report_proven(vm)->present && kasld_report_proven(vmm)->present) {
    /* Members top to bottom. */
    add_region(out, memory_member(VR_VMEMMAP, vmm, vmm_lo, vmm_hi));
    add_region(out, memory_member(VR_VMALLOC, vm, vm_lo, vm_hi));
    /* PAGE_OFFSET_MAX is where the image mapping begins. All three regions
     * end below it on every kernel, which their own base windows do not say:
     * those bound where a region starts and not how far it reaches. */
    add_region(out,
               (struct kasld_vregion){.id = VR_MEMORY,
                                      .parent = VR_NONE,
                                      .start = dmap_base,
                                      .end = (unsigned long)PAGE_OFFSET_MAX,
                                      .leak_lo = any_lo,
                                      .leak_hi = any_hi,
                                      .occupied = any_lo != 0});
    return 1;
  }

  /* Without a shared band, these appear only where an address was seen, and
   * only as far as the addresses seen reach. */
  if (vmm_lo)
    add_region(out, observed_span(VR_VMEMMAP, vmm_lo, vmm_hi));
  if (vm_lo)
    add_region(out, observed_span(VR_VMALLOC, vm_lo, vm_hi));
  if (any_lo)
    add_region(out, observed_span(VR_UNATTRIBUTED, any_lo, any_hi));
  return 0;
}

/* A band must contain the region it names, so it must contain every address
 * proven to be inside that region. The bounds above are the engine's *base*
 * estimates -- where the region starts, not how far it reaches -- so a leak
 * from the region's interior routinely sits above `end`, and the map would
 * draw an address it has just proven is inside the region outside the band
 * that names it. Widen each band to cover its own leaks: the result is the
 * smallest interval known to contain the region's observed parts, which is
 * exactly what the evidence supports.
 *
 * A direct map of unknown extent is built start == end, and takes its drawn
 * reach from here. */
static void widen_to_leaks(struct kasld_vregion *regions, int n) {
  for (int i = 0; i < n; i++) {
    if (regions[i].leak_lo && regions[i].leak_lo < regions[i].start)
      regions[i].start = regions[i].leak_lo;
    if (regions[i].leak_hi > regions[i].end)
      regions[i].end = regions[i].leak_hi;
    if (regions[i].leak_lo > regions[i].end)
      regions[i].end = regions[i].leak_lo;
  }
}

/* A container must cover what it contains, so the drawn band absorbs its
 * contained regions' extents. This is the only widening the enclosing region
 * needs: everything else about the direct map's reach stays unknown, which
 * its own label continues to say.
 *
 * A member of VR_MEMORY contributes only addresses seen in it. Its edges are
 * a window on its base, and the shared band is already bounded by what the
 * fixed order proves: nothing in it starts below the direct map. */
static void widen_to_contents(struct kasld_vregion *regions, int n) {
  for (int i = 0; i < n; i++) {
    unsigned long lo = regions[i].start, hi = regions[i].end;
    if (regions[i].parent == VR_NONE)
      continue;
    if (regions[i].parent == VR_MEMORY) {
      if (!regions[i].leak_lo)
        continue;
      lo = regions[i].leak_lo;
      hi = regions[i].leak_hi > lo ? regions[i].leak_hi : lo;
    }
    for (int j = 0; j < n; j++) {
      if (regions[j].id != regions[i].parent)
        continue;
      if (lo < regions[j].start)
        regions[j].start = lo;
      if (hi > regions[j].end)
        regions[j].end = hi;
    }
  }
}

/* The top-level bands, ascending.
 *
 * They are not clamped to one another, because they are NOT disjoint: a window
 * on where one region may start can cover another region entirely. Clamping
 * would cut a band short of an address seen in it, and would invert one of two
 * that share a start. */
static void order_bands(struct kasld_virt_map *out) {
  const struct kasld_vregion *regions = out->regions;

  for (int i = 0; i < out->n_regions; i++) {
    int at = out->n_bands;
    if (regions[i].parent != VR_NONE)
      continue;
    while (at > 0 &&
           vregion_cmp(&regions[i], &regions[out->bands[at - 1]]) < 0) {
      out->bands[at] = out->bands[at - 1];
      at--;
    }
    out->bands[at] = i;
    out->n_bands++;
  }
}

static void build_virt(const struct kasld_report *rep,
                       struct kasld_virt_map *out) {
  struct kasld_vregion *regions = out->regions;
  struct kasld_vregion dmap = directmap_region(rep);

  /* These two come first: each is at the index its identity names. */
  add_region(out, module_region(rep));
  add_region(out, image_region(rep));
  struct kasld_vregion *modules = &regions[VR_MODULES];
  struct kasld_vregion *image = &regions[VR_KERNEL_IMAGE];

  if (place_memory_regions(rep, dmap.start, out))
    dmap.parent = VR_MEMORY;
  add_region(out, dmap);

  /* Kernel text is mapped THROUGH the direct map on coupled arches -- the image
   * sits at PAGE_OFFSET + a small offset, inside the linear mapping, not beside
   * it -- so it is contained rather than stacked. The ordering test is a guard,
   * not a formality: a direct-map base above the text floor would not contain
   * it, and placing text inside it would assert something false. */
  if (TEXT_TRACKS_DIRECTMAP && dmap.start <= image->start)
    image->parent = VR_DIRECTMAP;
  /* Modules may sit on either side of the image where the arch draws their
   * window around it, so the band encloses the image rather than lying above or
   * below it. */
  if (MODULES_ANCHOR == MOD_ANCHOR_BRACKETS_TEXT && image->parent == VR_NONE &&
      modules->start <= image->start && modules->end >= image->end)
    image->parent = VR_MODULES;

  widen_to_leaks(regions, out->n_regions);

  /* The located sections reach further than the base alone, and further than
   * any one text address seen. */
  unsigned long image_end;
  out->n_parts = locate_image_parts(rep, out->parts, &image_end);
  for (int i = 0; i < out->n_parts; i++)
    image->extent_derived |= out->parts[i].derived;
  if (out->n_parts && image_end > image->end)
    image->end = image_end;

  widen_to_contents(regions, out->n_regions);

  for (int i = 0; i < out->n_regions; i++) {
    regions[i].pinned = regions[i].base_known && !regions[i].base_only &&
                        regions[i].start == regions[i].end;
    if (regions[i].parent == VR_MEMORY && regions[i].base_known)
      out->member_base_known = 1;
  }

  order_bands(out);

  /* The top label is never below a visible region: a region seen above the
   * bound the paging level gives raises it. */
  virt_bounds(rep, &out->floor, &out->top);
  for (int i = 0; i < out->n_bands; i++)
    if (regions[out->bands[i]].end > out->top)
      out->top = regions[out->bands[i]].end;
}

int kasld_virt_gap_claims(const struct kasld_virt_map *vm, int pos,
                          unsigned long above, int out[KASLD_VREGIONS_MAX],
                          unsigned long *reach) {
  unsigned long from = vm->regions[vm->bands[pos]].end;
  int n = 0;

  *reach = from;
  for (int i = pos - 1; i >= 0; i--) {
    unsigned long end = vm->regions[vm->bands[i]].end;
    if (end <= from)
      continue;
    out[n++] = vm->bands[i];
    if (end > *reach)
      *reach = end;
  }
  if (*reach > above)
    *reach = above;
  return n;
}

/* -------------------------------------------------------------------------
 * The physical address space
 * -------------------------------------------------------------------------
 */

/* A point listed inside a band, as opposed to one promoted to a band edge. */
static int point_is_interior(const struct kasld_phys_point *p) {
  return !p->is_dram_edge;
}

int kasld_phys_band_holds(const struct kasld_phys_band *b,
                          const struct kasld_phys_point *p) {
  if (!point_is_interior(p) || p->addr < b->lo || p->addr > b->hi)
    return 0;
  return b->kind != PB_IMAGE_WINDOW || p->is_text;
}

/* Boundary markers are single-valued by definition, so the map shows one line
 * for each regardless of how many components reported it. */
enum { BM_RAM_BASE, BM_RAM_TOP, BM_DMA32_TOP };
enum boundary_edge { BE_LO, BE_HI };
static const struct boundary_marker {
  enum kasld_region region;
  enum boundary_edge edge;
  const char *label;
} boundary_markers[] = {
    [BM_RAM_BASE] = {REGION_RAM, BE_LO, "ram_base"},
    [BM_RAM_TOP] = {REGION_RAM, BE_HI, "ram_top"},
    [BM_DMA32_TOP] = {REGION_DMA32, BE_HI, "dma32_top"},
};
#define N_BOUNDARY_MARKERS                                                     \
  (int)(sizeof(boundary_markers) / sizeof(boundary_markers[0]))

/* Whether a record states this marker's edge. Asked of HAS_LO / HAS_HI and
 * never of `pos`: merging collapses base and top contributors into one record
 * with pos=BASE. */
static int states_boundary(const struct result *r,
                           const struct boundary_marker *m) {
  return r->region == m->region &&
         (m->edge == BE_HI ? HAS_HI(r) : HAS_LO(r)) != 0;
}

/* A marker's consensus address: the lowest of the bases seen, or the highest of
 * the tops. Returns 0 where no record states the edge. */
static int boundary_addr(const struct kasld_report_facts *facts,
                         const struct boundary_marker *m, unsigned long *out) {
  int top = m->edge == BE_HI, found = 0;

  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != KASLD_TYPE_PHYS || !in_bounds(facts, r) ||
        !states_boundary(r, m))
      continue;
    unsigned long a = top ? r->hi : r->lo;
    if (!found || (top ? a > *out : a < *out))
      *out = a;
    found = 1;
  }
  return found;
}

static void add_point(struct kasld_phys_map *out, struct kasld_phys_point p) {
  if (out->n_points < MAX_RESULTS)
    out->points[out->n_points++] = p;
}

/* Every physical address the map shows, highest first: the image, the boundary
 * markers, then one entry per remaining address. */
static void collect_phys_points(const struct kasld_report_facts *facts,
                                struct kasld_phys_map *out) {
  unsigned long addr =
      section_consensus(facts, KASLD_TYPE_PHYS, "text", REGION_UNKNOWN);
  if (addr)
    add_point(out, (struct kasld_phys_point){.addr = addr,
                                             .marker = "kernel",
                                             .region = REGION_KERNEL_TEXT,
                                             .is_text = 1});

  for (int b = 0; b < N_BOUNDARY_MARKERS; b++) {
    const struct boundary_marker *m = &boundary_markers[b];
    if (boundary_addr(facts, m, &addr))
      add_point(out, (struct kasld_phys_point){.addr = addr,
                                               .marker = m->label,
                                               .region = m->region,
                                               .is_dram_edge =
                                                   m->region == REGION_RAM});
  }

  /* No section allowlist: in_bounds() is the gate. Regions whose physical leaks
   * belong here have open VAS (static_vas={0,ULONG_MAX}); virtual-only regions
   * have a kernel-VAS-bounded static_vas/derive_vas that rejects sub-ULONG_MAX
   * physical addresses. */
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != KASLD_TYPE_PHYS || !in_bounds(facts, r))
      continue;
    /* A record that states a marker's edge is already shown as that marker. One
     * on the same region that states the other edge, or only a sample, is not.
     */
    int shown = 0;
    for (int b = 0; b < N_BOUNDARY_MARKERS && !shown; b++)
      shown = states_boundary(r, &boundary_markers[b]);
    addr = anchor_addr(r);
    for (int j = 0; j < out->n_points && !shown; j++)
      shown = out->points[j].addr == addr;
    if (!shown)
      add_point(out, (struct kasld_phys_point){
                         .addr = addr,
                         .name = r->name[0] ? r->name : NULL,
                         .region = r->region,
                         .is_text = is_kernel_image_region(r->region)});
  }

  struct kasld_phys_point *p = out->points;
  for (int i = 0; i < out->n_points - 1; i++)
    for (int j = i + 1; j < out->n_points; j++)
      if (p[i].addr < p[j].addr) {
        struct kasld_phys_point tmp = p[i];
        p[i] = p[j];
        p[j] = tmp;
      }
}

/* Where DRAM lies: its observed edges, and 0 or an unbounded ceiling in place
 * of one nothing reported. No architecture fixes a higher start for DRAM. */
struct dram_span {
  unsigned long lo, hi;
  int lo_seen, hi_seen;
};

static struct dram_span dram_edges(const struct kasld_report_facts *facts) {
  struct dram_span d = {.lo = 0ul, .hi = ULONG_MAX};
  d.lo_seen = boundary_addr(facts, &boundary_markers[BM_RAM_BASE], &d.lo);
  d.hi_seen = boundary_addr(facts, &boundary_markers[BM_RAM_TOP], &d.hi);
  return d;
}

/* The map's top address before any band is placed. It dominates every point: an
 * address can lie above the top of RAM, as high MMIO routinely does.
 *
 * An observed RAM top is measured. The figure from total memory is an estimate
 * and is marked as one, so the reader can tell the two apart. It is counted
 * from where RAM was seen to start, or from the build's own figure, and comes
 * from the evidence: SF_PHYS_MEMTOTAL is the target's figure, where asking the
 * running system would describe the machine doing the analysis. */
static void phys_ceiling(const struct dram_span *d,
                         struct kasld_phys_map *out) {
  unsigned long highest = out->n_points ? out->points[0].addr : 0;

  out->top = d->hi;
  if (!d->hi_seen) {
    out->top = 0;
    for (int i = 0; i < num_scalar_facts; i++)
      if (scalar_facts[i].fact == SF_PHYS_MEMTOTAL) {
        unsigned long from = d->lo_seen ? d->lo : (unsigned long)PHYS_OFFSET;
        if (scalar_facts[i].value && scalar_facts[i].value <= ULONG_MAX - from)
          out->top = from + scalar_facts[i].value;
        break;
      }
  }
  out->top_is_estimate = !d->hi_seen;
  if (highest > out->top)
    out->top = highest;
}

/* Raise the ceiling to an edge the column draws, which must not lie above the
 * map's stated top. The edge is a proven bound or an observed one, so a ceiling
 * raised to meet it is not an estimate. */
static void raise_ceiling(struct kasld_phys_map *out, unsigned long edge) {
  if (edge <= out->top)
    return;
  out->top = edge;
  out->top_is_estimate = 0;
}

static int any_interior_point(const struct kasld_phys_map *pm, unsigned long lo,
                              unsigned long hi) {
  for (int i = 0; i < pm->n_points; i++)
    if (point_is_interior(&pm->points[i]) && pm->points[i].addr >= lo &&
        pm->points[i].addr <= hi)
      return 1;
  return 0;
}

static void add_band(struct kasld_phys_map *out, enum kasld_pband_kind kind,
                     unsigned long lo, unsigned long hi, unsigned long footer,
                     int occupied) {
  out->bands[out->n_bands++] =
      (struct kasld_phys_band){kind, lo, hi, footer, occupied};
}

/* The bands inside DRAM: one, or three where the image base has a window of its
 * own there. */
static void place_dram_bands(const struct kasld_report *rep,
                             const struct dram_span *d,
                             struct kasld_phys_map *out) {
  /* Whether DRAM's placement rests on a leak. Without one, the edges are 0 and
   * ULONG_MAX -- a partition of the column, not a region something reported --
   * and the band must not be drawn as though RAM had been observed there. */
  int seen = d->lo_seen || d->hi_seen;

  /* The proven window on the physical image base. Where it is a range with a
   * floor above 0, the in-DRAM portion splits into above-window / inside-window
   * / below-window; otherwise DRAM is a single box. */
  const struct kasld_report_window *image =
      kasld_report_proven(kasld_report_find(rep, Q_PHYS_IMAGE_BASE));
  unsigned long pmin = image->lo;
  unsigned long pmax = image->hi;

  /* The window as DRAWN is its intersection with DRAM. The bands PARTITION the
   * address space, and those outside DRAM own everything outside [lo, hi], so
   * an unclipped window would overlap one of them and list an image address in
   * the overlap twice. It does reach past: pmax is the engine's proven ceiling
   * on the physical image base, which stays at the architecture's default until
   * an observation narrows it. The engine's window itself is untouched. */
  unsigned long lo = d->lo, hi = d->hi;
  unsigned long wlo = pmin > lo ? pmin : lo;
  unsigned long whi = pmax < hi ? pmax : hi;
  /* wlo <= whi is exactly "the window meets DRAM"; when it does not, there is
   * no in-DRAM window to split around and the single DRAM band (which admits
   * every region) shows any leak the above/below bands do not. */
  if (!(pmax > pmin && pmin > 0 && lo <= hi && wlo <= whi)) {
    add_band(out, PB_DRAM, lo, hi, lo, seen);
    return;
  }

  /* The window's top is an edge the column draws. Raised before the bands are
   * placed, because the one above the window is bounded by this ceiling. */
  raise_ceiling(out, whi);

  /* Bounded by the drawn ceiling, not by the top of DRAM: that is ULONG_MAX
   * where nothing reported it, far above anything the column prints. No leak is
   * lost with it, since the ceiling dominates the highest point. */
  unsigned long above_hi = hi < out->top ? hi : out->top;
  if (above_hi > whi)
    add_band(out, PB_DRAM_ABOVE_IMAGE, whi + 1, above_hi, whi, seen);
  add_band(out, PB_IMAGE_WINDOW, wlo, whi, wlo, wlo == whi);
  if (wlo > lo)
    add_band(out, PB_DRAM_BELOW_IMAGE, lo, wlo - 1, lo, seen);
}

static void build_phys(const struct kasld_report *rep,
                       struct kasld_phys_map *out) {
  struct dram_span d = dram_edges(&rep->facts);

  collect_phys_points(&rep->facts, out);
  phys_ceiling(&d, out);

  /* Top to bottom. The bands outside DRAM exist only where something was seen
   * there, typically MMIO. */
  if (d.hi_seen && d.hi < ULONG_MAX &&
      any_interior_point(out, d.hi + 1, ULONG_MAX))
    add_band(out, PB_ABOVE_DRAM, d.hi + 1, ULONG_MAX, d.hi, 0);
  place_dram_bands(rep, &d, out);
  if (d.lo_seen && d.lo > 0 && any_interior_point(out, 0, d.lo - 1))
    add_band(out, PB_BELOW_DRAM, 0, d.lo - 1, 0, 0);

  /* A footer is an edge the column draws too. The image window's proven ceiling
   * routinely sits above both an observed RAM top and the estimate. */
  for (int b = 0; b < out->n_bands; b++)
    raise_ceiling(out, out->bands[b].footer);
}

void kasld_memmap_build(const struct kasld_report *rep,
                        struct kasld_memmap *out) {
  memset(out, 0, sizeof(*out));
  build_virt(rep, &out->virt);
  build_phys(rep, &out->phys);
}
