// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The arm64 address-space layouts, as functions from the build options to the
// size of the vmalloc area, and the search that turns an observed size back
// into the layouts that produce it.
//
// /proc/meminfo publishes the size on every kernel. Two consumers invert it:
// arm64_va_bits_from_vmalloc takes the address width from the layouts that fit,
// and kasld_image_link_base() takes the address the image was linked at, which
// on arm64 is where the vmalloc area starts. They share one table because a
// layout known to one of them and not to the other would let the two describe
// different kernels.
//
// The size is container-fakeable, so nothing read from here may reach the
// guaranteed window or be called proven. Each consumer applies that cap.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_ARM64_VMALLOC_H
#define KASLD_ARM64_VMALLOC_H

#include "vocabulary.h"

#include <stddef.h>

#if defined(__aarch64__)

/* One function per layout SHAPE, because the eras do not differ only in their
 * constants: where the vmemmap sits, what it is sized from, and what the
 * vmalloc span is measured against all changed between them. A table of
 * constants modelled the newest shape and could not express the others.
 *
 * Each is named for what it computes rather than for the release that
 * introduced it. A version number is not something to key on, and nothing here
 * selects a shape: arm64_vmalloc_layouts() tries them all and keeps the ones
 * that reproduce the observation.
 *
 * Each returns the span, or 0 where the combination cannot exist, and writes
 * VMALLOC_START through `start`. */
/* Two widths, not one. `va_run` is the width the kernel is RUNNING -- the
 * quantity being solved for -- and `va_cfg` is the width it was BUILT for.
 * They differ on a kernel configured wide that found no hardware support and
 * fell back, and the newest layout's vmalloc end depends on both: the linear
 * map is placed for the configured width, and the span left over is what the
 * running width did not use. Shapes from eras that cannot tell them apart
 * ignore `va_cfg`. */
typedef unsigned long (*arm64_vmalloc_fn)(unsigned long va_run,
                                          unsigned long va_cfg,
                                          unsigned long page_shift,
                                          unsigned long struct_page,
                                          unsigned long *start);

/* The newest shape. VMEMMAP_END is a fixed -1 GiB and the vmemmap hangs below
 * it, sized from the linear map; vmalloc starts above a 2 GiB module region at
 * _PAGE_END(VA_BITS_MIN).
 *
 * VA_BITS_MIN is not min(VA_BITS, 48). On a kernel built wider than 48 bits it
 * is 48 -- except at a 16 KiB granule, where it is 47, because that granule
 * reaches 48 bits only by adding a level it does not otherwise need. Treating
 * it as 48 everywhere puts the module region, and with it the whole vmalloc
 * span, an entire canonical bit away from where a 16 KiB kernel has it.
 *
 * Where the configured and running widths agree, vmalloc ends SZ_8M below the
 * vmemmap. Where they do not, the vmemmap was sized for the configured width
 * and the running one leaves a prefix of it unused; the kernel hands that
 * prefix back to vmalloc, so the end moves up by exactly the page structures
 * the unused linear map would have needed. */
static inline unsigned long arm64_vmalloc_vmemmap_anchored(
    unsigned long va_run, unsigned long va_cfg, unsigned long page_shift,
    unsigned long struct_page, unsigned long *start) {
  const unsigned long va_min =
      va_cfg > 48ul ? (page_shift == 14ul ? 47ul : 48ul) : va_cfg;
  if (va_min < 1)
    return 0;
  /* A kernel does not fall back to an arbitrary width. It runs at the width it
   * was built for, or -- when that needs hardware support it did not find --
   * at VA_BITS_MIN, which is what that name means: the narrowest the layout is
   * prepared to run. Admitting any narrower width would make this shape answer
   * for kernels that cannot exist, and because the span does not depend on the
   * running width when the two agree, every one of them would reproduce the
   * same figure and the rule would fall silent on a capture it can read. */
  if (va_run != va_cfg && va_run != va_min)
    return 0;
  const unsigned long page_end = 0ul - (1ul << (va_min - 1));
  const unsigned long page_offset = 0ul - (1ul << va_cfg);
  const unsigned long vmemmap_size =
      ((page_end - page_offset) >> page_shift) * struct_page;
  const unsigned long vmemmap_start = (0ul - (1ul << 30)) - vmemmap_size;
  const unsigned long vmalloc_start = page_end + (1ul << 31);

  unsigned long vmalloc_end;
  if (va_cfg == va_min) {
    vmalloc_end = vmemmap_start - (1ul << 23); /* SZ_8M */
  } else {
    const unsigned long unused =
        ((0ul - (1ul << va_run)) - page_offset) >> page_shift;
    vmalloc_end = vmemmap_start + unused * struct_page - (1ul << 23);
  }
  *start = vmalloc_start;
  return vmalloc_end > vmalloc_start ? vmalloc_end - vmalloc_start : 0;
}

/* The post-flip shapes that precede the fixed vmemmap anchor. The kernel half
 * and the linear map have already exchanged places -- PAGE_OFFSET is
 * -(1 << VA_BITS) and the image sits above _PAGE_END(VA_BITS_MIN) -- but the
 * vmemmap is not yet pinned to a fixed address near the top. Two arrangements
 * of that, and both size the vmemmap by STRUCT_PAGE_MAX_SHIFT rather than by
 * sizeof(struct page): the shift ROUNDS UP, so a 56-byte struct page is sized
 * as 64. The newest shape above uses the exact size instead, which is why it
 * cannot be reached by adding a constant to these.
 *
 * What varies between kernels of one arrangement is the region reserved below
 * vmalloc, so that is the parameter: a module window alone, a BPF window below
 * it, or the single large module region that replaced both. The region is not
 * inferable from the span, so each candidate is tried.  */
static inline unsigned long
arm64_vmalloc_vmemmap_pow2(unsigned long va_bits, unsigned long page_shift,
                           unsigned long struct_page,
                           unsigned long reserved_below, unsigned long *start) {
  unsigned long spms = 0;
  while ((1ul << spms) < struct_page)
    spms++;
  if (page_shift <= spms)
    return 0;
  /* VMEMMAP_START is a power-of-two boundary below the top, not a computed
   * size subtracted from a fixed end. */
  const unsigned long vmemmap_shift = page_shift - spms;
  if (va_bits <= vmemmap_shift || va_bits - vmemmap_shift >= 64)
    return 0;
  const unsigned long va_min = va_bits < 48ul ? va_bits : 48ul;
  const unsigned long page_end = 0ul - (1ul << (va_min - 1));
  const unsigned long vmemmap_start = 0ul - (1ul << (va_bits - vmemmap_shift));

  const unsigned long vmalloc_start = page_end + reserved_below;
  const unsigned long vmalloc_end = vmemmap_start - (1ul << 28); /* SZ_256M */
  *start = vmalloc_start;
  return vmalloc_end > vmalloc_start ? vmalloc_end - vmalloc_start : 0;
}

/* The earliest post-flip shape. Same upper half as above, but vmalloc ends a
 * PUD, a vmemmap and 64 KiB below the TOP of the address space rather than a
 * fixed distance below the vmemmap -- the end is measured absolutely, so the
 * vmemmap's own placement does not enter it.
 *
 * Only ONE region is tried here, where the shape above tries three. This
 * arrangement was replaced before the BPF window was removed, so every kernel
 * that ever used it had that window and reserved the larger region; a smaller
 * one would model nothing.
 *
 * Below 52 bits this reduces to exactly the pre-flip shape -- both come to
 * 2^(VA_BITS-1) less the PUD, the vmemmap and 64 KiB -- so it earns its place
 * only on a 52-bit kernel of that era, where the two diverge.
 *
 * THAT DEGENERACY IS ALSO A LIMIT ON WHAT THIS RULE MAY BE USED FOR. A span
 * reproduced by both of them says nothing about which side of the layout flip
 * the kernel is on, and the two agree at every width up to 48 at all three
 * granules -- so on any kernel narrower than 52 bits the figure cannot date
 * the layout. It is tempting to read the matching shape as proof of the era
 * and use it to drop the pre-flip image position from the window, which would
 * narrow the image base considerably on a machine with no leak. It is not
 * sound: at the widths where it would be applied the shape is not determined,
 * and the span is a container-fakeable figure besides, so an exclusion drawn
 * from it could put the guaranteed window past a real pre-flip image.
 *
 * The era is settled by a resolved PAGE_OFFSET instead, which arm64_text_base
 * already uses to license its tight floor -- a trustworthy observation of a
 * kernel address, not an inversion of a number userspace can rewrite. Nothing
 * here should grow a second answer to that question. */
static inline unsigned long
arm64_vmalloc_end_absolute(unsigned long va_bits, unsigned long page_shift,
                           unsigned long struct_page,
                           unsigned long reserved_below, unsigned long *start) {
  unsigned long spms = 0;
  while ((1ul << spms) < struct_page)
    spms++;
  if (page_shift <= spms || va_bits < page_shift + 2 || page_shift < 4)
    return 0;
  const unsigned long va_min = va_bits < 48ul ? va_bits : 48ul;
  const unsigned long page_end = 0ul - (1ul << (va_min - 1));
  const unsigned long page_offset = 0ul - (1ul << va_bits);
  const unsigned long vmemmap_size =
      (page_end - page_offset) >> (page_shift - spms);

  const unsigned long per_level = page_shift - 3ul;
  unsigned long levels = 1;
  while (page_shift + per_level * levels < va_bits)
    levels++;
  const unsigned long pud_shift = levels >= 4
                                      ? page_shift + per_level * 2ul
                                      : page_shift + per_level * (levels - 1ul);

  const unsigned long vmalloc_start = page_end + reserved_below;
  const unsigned long vmalloc_end =
      0ul - (1ul << pud_shift) - vmemmap_size - (1ul << 16);
  *start = vmalloc_start;
  return vmalloc_end > vmalloc_start ? vmalloc_end - vmalloc_start : 0;
}

/* Module window only. */
static inline unsigned long
arm64_vmalloc_pow2_modules(unsigned long va_run, unsigned long va_cfg,
                           unsigned long page_shift, unsigned long struct_page,
                           unsigned long *start) {
  (void)va_cfg;
  return arm64_vmalloc_vmemmap_pow2(va_run, page_shift, struct_page, 1ul << 27,
                                    start);
}
/* BPF window below the module window. */
static inline unsigned long arm64_vmalloc_pow2_bpf(unsigned long va_run,
                                                   unsigned long va_cfg,
                                                   unsigned long page_shift,
                                                   unsigned long struct_page,
                                                   unsigned long *start) {
  (void)va_cfg;
  return arm64_vmalloc_vmemmap_pow2(va_run, page_shift, struct_page, 1ul << 28,
                                    start);
}
/* The single 2 GiB module region that replaced both. */
static inline unsigned long arm64_vmalloc_pow2_large(unsigned long va_run,
                                                     unsigned long va_cfg,
                                                     unsigned long page_shift,
                                                     unsigned long struct_page,
                                                     unsigned long *start) {
  (void)va_cfg;
  return arm64_vmalloc_vmemmap_pow2(va_run, page_shift, struct_page, 1ul << 31,
                                    start);
}
static inline unsigned long
arm64_vmalloc_absolute_bpf(unsigned long va_run, unsigned long va_cfg,
                           unsigned long page_shift, unsigned long struct_page,
                           unsigned long *start) {
  (void)va_cfg;
  return arm64_vmalloc_end_absolute(va_run, page_shift, struct_page, 1ul << 28,
                                    start);
}

/* The pre-flip shape, before the kernel half and the linear map exchanged
 * places. PAGE_OFFSET is -(1 << (VA_BITS - 1)) rather than -(1 << VA_BITS);
 * the vmemmap is a power-of-two block below it; and vmalloc ends a PUD, a
 * vmemmap and 64 KiB under PAGE_OFFSET, starting above the reserved region
 * that sits at VA_START.
 *
 * That region is the one thing the two pre-flip arrangements disagree on, so
 * its size is the parameter. Either a module window alone, or a BPF window of
 * the same size below it -- once JIT allocations were moved out of the module
 * area they needed their own, and VMALLOC_START rose by 128 MiB without
 * anything else in the layout moving. Both are tried; see the wrappers.
 *
 * KASAN moves VMALLOC_START, since the lowest window begins above the shadow.
 * It is taken as absent: a shadow shifts the span by its own size, so a kernel
 * built with one reproduces nothing here and the rule stays silent on it
 * rather than answering from a layout it does not have. */
static inline unsigned long arm64_vmalloc_preflip(unsigned long va_bits,
                                                  unsigned long page_shift,
                                                  unsigned long struct_page,
                                                  unsigned long reserved_below,
                                                  unsigned long *start) {
  /* STRUCT_PAGE_MAX_SHIFT is order_base_2(sizeof(struct page)), which ROUNDS
   * UP: a 56-byte struct page gives 6, the same shift a 64-byte one gives.
   * Rounding rather than requiring a power of two is the kernel's own
   * arithmetic, and requiring one made this shape inert on every machine whose
   * struct page is not a power of two. */
  unsigned long spms = 0;
  while ((1ul << spms) < struct_page)
    spms++;
  if (va_bits < page_shift + 2 || page_shift < 4)
    return 0;

  const unsigned long va_start = 0ul - (1ul << va_bits);
  const unsigned long page_offset = 0ul - (1ul << (va_bits - 1));
  const unsigned long vmemmap_size = 1ul << (va_bits - page_shift - 1 + spms);
  /* PUD_SIZE for the levels this page size gives at this width: each level
   * below the top covers PAGE_SHIFT - 3 bits, and a folded PUD is the pgd. */
  const unsigned long per_level = page_shift - 3ul;
  unsigned long levels = 1;
  while (page_shift + per_level * levels < va_bits)
    levels++;
  const unsigned long pud_shift = levels >= 4
                                      ? page_shift + per_level * 2ul
                                      : page_shift + per_level * (levels - 1ul);
  const unsigned long pud_size = 1ul << pud_shift;

  const unsigned long vmalloc_start = va_start + reserved_below;
  const unsigned long vmalloc_end =
      page_offset - pud_size - vmemmap_size - (1ul << 16);
  *start = vmalloc_start;
  return vmalloc_end > vmalloc_start ? vmalloc_end - vmalloc_start : 0;
}

/* A module window of 128 MiB at VA_START, and nothing below it. */
static inline unsigned long
arm64_vmalloc_preflip_modules(unsigned long va_run, unsigned long va_cfg,
                              unsigned long page_shift,
                              unsigned long struct_page, unsigned long *start) {
  (void)va_cfg;
  return arm64_vmalloc_preflip(va_run, page_shift, struct_page, 1ul << 27,
                               start);
}

/* A BPF window of 128 MiB below the module window, so 256 MiB in total. */
static inline unsigned long arm64_vmalloc_preflip_bpf(unsigned long va_run,
                                                      unsigned long va_cfg,
                                                      unsigned long page_shift,
                                                      unsigned long struct_page,
                                                      unsigned long *start) {
  (void)va_cfg;
  return arm64_vmalloc_preflip(va_run, page_shift, struct_page, 1ul << 28,
                               start);
}

/* Whether _text is linked above VMALLOC_START, and by how much.
 *
 * The linker script places the image at KIMAGE_VADDR, which is MODULES_END,
 * which is VMALLOC_START, on every kernel that can randomize. It used to add
 * TEXT_OFFSET to that, and the constant went to zero and then away while one of
 * these layouts was current. So a layout answers the question, or says that it
 * cannot. arch/arm64/kernel/vmlinux.lds.S; arch/arm64/include/asm/memory.h */
enum arm64_text_offset {
  /* Only ever built without one. */
  ARM64_TEXT_OFFSET_NONE,
  /* Only ever built with one. ARM64_TEXT_OFFSET_DEFAULT_VALUE, unless the build
   * set CONFIG_ARM64_RANDOMIZE_TEXT_OFFSET, whose help text reserves it for
   * testing boot loaders. */
  ARM64_TEXT_OFFSET_DEFAULT,
  /* Built both ways. */
  ARM64_TEXT_OFFSET_EITHER,
};
#define ARM64_TEXT_OFFSET_DEFAULT_VALUE 0x80000ul

static const struct {
  arm64_vmalloc_fn span;
  enum arm64_text_offset text_offset;
} arm64_vmalloc_shapes[] = {
    {arm64_vmalloc_vmemmap_anchored, ARM64_TEXT_OFFSET_NONE},
    {arm64_vmalloc_pow2_modules, ARM64_TEXT_OFFSET_NONE},
    {arm64_vmalloc_pow2_bpf, ARM64_TEXT_OFFSET_NONE},
    {arm64_vmalloc_pow2_large, ARM64_TEXT_OFFSET_NONE},
    {arm64_vmalloc_absolute_bpf, ARM64_TEXT_OFFSET_EITHER},
    {arm64_vmalloc_preflip_bpf, ARM64_TEXT_OFFSET_DEFAULT},
    {arm64_vmalloc_preflip_modules, ARM64_TEXT_OFFSET_DEFAULT},
};

/* One layout that reproduces an observed VmallocTotal. */
struct arm64_vmalloc_layout {
  unsigned long va_bits; /* the width the kernel is running */
  unsigned long start;   /* VMALLOC_START */
  enum arm64_text_offset text_offset;
};

/* Room for more distinct layouts than any one figure fits: a few agree across
 * eras, and three at one figure is the most any modelled combination gives. */
#define ARM64_VMALLOC_LAYOUTS_MAX 16

/* Every distinct modelled layout whose vmalloc span is `observed` bytes, at the
 * resolution the kernel publishes. Writes at most `max` of them and returns how
 * many there are, so a return above `max` means the set in `out` is not whole.
 *
 * `page_size` and `struct_page` are 0 where they were not observed, and are
 * then enumerated rather than assumed. A guess that happened to be wrong would
 * not produce a wrong answer here -- the total would simply not match -- but it
 * would lose the answer on a machine that does not use the common value.
 *
 * VmallocTotal is printed as (VMALLOC_END - VMALLOC_START) >> 10, so up to 1023
 * bytes are floored away before it is read, and the comparison is made in kB.
 */
static inline int arm64_vmalloc_layouts(unsigned long observed,
                                        unsigned long page_size,
                                        unsigned long struct_page,
                                        struct arm64_vmalloc_layout *out,
                                        int max) {
  static const unsigned long page_shifts[] = {12ul, 14ul, 16ul};
  static const unsigned long struct_pages[] = {56ul, 64ul, 72ul, 80ul};
  static const unsigned long widths[] = VA_BITS_CANDIDATES;
  const size_t n_widths = sizeof(widths) / sizeof(widths[0]);
  int n = 0;

  for (size_t e = 0;
       e < sizeof(arm64_vmalloc_shapes) / sizeof(arm64_vmalloc_shapes[0]); e++)
    for (size_t p = 0; p < sizeof(page_shifts) / sizeof(page_shifts[0]); p++) {
      if (page_size && (1ul << page_shifts[p]) != page_size)
        continue;
      for (size_t s = 0; s < sizeof(struct_pages) / sizeof(struct_pages[0]);
           s++) {
        if (struct_page && struct_pages[s] != struct_page)
          continue;
        /* The width the kernel was BUILT for is enumerated alongside the one it
         * is RUNNING, because a kernel configured wider than its hardware
         * supports falls back, and the newest layout's span depends on both.
         * Only a configured width at least as wide as the running one is
         * possible; shapes from eras that cannot tell the two apart ignore it
         * and simply return the same span for each candidate. */
        for (size_t w = 0; w < n_widths; w++)
          for (size_t g = 0; g < n_widths; g++) {
            unsigned long start = 0;
            if (widths[g] < widths[w])
              continue;
            const unsigned long span = arm64_vmalloc_shapes[e].span(
                widths[w], widths[g], page_shifts[p], struct_pages[s], &start);
            if (!span || (span >> 10) != (observed >> 10))
              continue;

            const struct arm64_vmalloc_layout l = {
                widths[w], start, arm64_vmalloc_shapes[e].text_offset};
            int known = 0;
            for (int i = 0; i < n && i < max && !known; i++)
              known = out[i].va_bits == l.va_bits && out[i].start == l.start &&
                      out[i].text_offset == l.text_offset;
            if (known)
              continue;
            if (n < max)
              out[n] = l;
            n++;
          }
      }
    }
  return n;
}

#endif /* __aarch64__ */

#endif /* KASLD_ARM64_VMALLOC_H */
