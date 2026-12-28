// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: DRAM floor propagation.
//
// The kernel is loaded into physical RAM, so the lowest physical address
// at which any RAM exists is a lower bound on where the kernel text can
// sit.
//
//   Where the physical base is independent of the virtual one
//   (PHYS_IMAGE_BASE_INDEPENDENT: x86-64, arm64, riscv64, s390, and arm32 and
//   riscv32, whose linear map starts at the load address): the RAM floor,
//   rounded UP to a slot, is a direct floor on the physical base —
//   C_LOWER_BOUND on Q_PHYS_IMAGE_BASE.
//
//   Elsewhere (x86-32, MIPS, PPC32 BookE, ppc64, LoongArch): nothing. The floor
//   those arches place on their text base is a consequence of the linear-map
//   base and the architecture's placement rule, not of where DRAM begins, so it
//   belongs to page_offset_text_floor — where it carries no observation
//   lineage, because no observation supports it.
//
// Two kinds of evidence give the floor, each on its own:
//
//   A POS_BASE observation on REGION_RAM: a source stating where RAM begins.
//
//   SF_PHYS_MIN_PFN: the lowest page any memory zone spans. The zones span all
//   the RAM the kernel took at boot, reserved or not, and its own image is in
//   that RAM. The kernel can leave out RAM below the image — a no-map
//   reservation, or on arm64 the low end, to keep an image at the top of RAM
//   within reach of the linear map — so this can be above where RAM begins. It
//   is never above the image.
//
//   It is a page number. Multiplied by the smallest page size the architecture
//   admits, it gives an address at or below the true one, which is a floor
//   whatever the page size is. An observed larger size gives a tighter floor,
//   no more certain than that observation.
//
// IMPORTANT: no other observation counts. INITRD / CRASHKERNEL / VMCOREINFO /
// RESERVED_MEM regions, and an interior address in RAM, say only that DRAM
// exists at that address; they say nothing about how far below it DRAM extends.
// ppc64le routinely loads text at phys 0 with the initrd at e.g. 0x2c90000.
//
// Only the floor is touched: an incomplete DRAM sample cannot rule out
// upper slots.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <limits.h>
#include <string.h>

#if PHYS_IMAGE_BASE_INDEPENDENT
/* Write to *c the floor on the physical base that RAM starting at `ram_lo`
 * gives, rounded UP to a slot. The image is loaded on a slot at or above ram_lo
 * and _text is never below the load address, so this holds whatever _text's
 * offset within the slot is. Returns 1, or 0 where it adds nothing to the
 * window, as when ram_lo has no slot above it in the word: rounding wraps that
 * to 0. */
static int floor_from_ram_start(unsigned long ram_lo,
                                enum kasld_confidence conf, uint32_t src,
                                struct constraint *c) {
  const unsigned long align = (unsigned long)KASLR_PHYS_ALIGN;
  unsigned long floor = (ram_lo + align - 1) & ~(align - 1); /* phys-floor-ok */
  if (floor <= PHYS_MIN_ANY_CONFIG)
    return 0;
  memset(c, 0, sizeof(*c));
  c->q = Q_PHYS_IMAGE_BASE;
  c->op = C_LOWER_BOUND;
  c->value = floor;
  c->conf = conf;
  c->derived_from[0] = src;
  c->lineage_count = 1;
  snprintf(c->origin, ORIGIN_LEN, "dram_floor_bound");
  return 1;
}
#endif

int rule_dram_floor_bound(const struct evidence_set *ev,
                          const struct estimate *est, struct constraint *out,
                          int out_max) {
  (void)est;
#if PHYS_IMAGE_BASE_INDEPENDENT
  int n = 0;
  enum kasld_confidence conf = CONF_UNKNOWN;
  uint32_t src = 0;

  /* evidence_lowest_dram_base() holds the filter described in the header. The
   * linear-map anchor reads it too, so the two cannot disagree about where RAM
   * begins. */
  unsigned long ram_lo = 0;
  if (n < out_max && evidence_lowest_dram_base(ev, &ram_lo, &conf, &src))
    n += floor_from_ram_start(ram_lo, conf, src, &out[n]);

  /* A zero page number is no floor, so absent and zero need no telling apart.
   * One whose address the word cannot hold is RAM this build cannot name. */
  const unsigned long pfn =
      kasld_scalar_fact_value(ev, SF_PHYS_MIN_PFN, &conf, &src);
  if (n < out_max && pfn && pfn <= ULONG_MAX / PAGE_SIZE_MIN)
    n += floor_from_ram_start(pfn * PAGE_SIZE_MIN, conf, src, &out[n]);

  enum kasld_confidence ps_conf = CONF_UNKNOWN;
  uint32_t ps_src = 0;
  const unsigned long ps = kasld_page_size_observed(ev, &ps_conf, &ps_src);
  if (n < out_max && pfn && ps > PAGE_SIZE_MIN && pfn <= ULONG_MAX / ps &&
      floor_from_ram_start(pfn * ps, kasld_conf_min(conf, ps_conf), src,
                           &out[n])) {
    out[n].derived_from[1] = ps_src;
    out[n].lineage_count = 2;
    n++;
  }
  return n;
#else
  /* The other arches emit nothing here. The floor their text base actually gets
   * — PAGE_OFFSET + IMAGE_BASE_OFFSET — follows from the resolved linear-map
   * base and the architecture's placement rule, not from where DRAM begins, so
   * it lives in page_offset_text_floor with no observation lineage. Deriving it
   * here would attribute it to the DRAM witness that did not establish it.
   *
   * The DRAM floor is still a fact about the PHYSICAL base on these arches; it
   * is not emitted only because nothing consumes a phys floor here today. */
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
