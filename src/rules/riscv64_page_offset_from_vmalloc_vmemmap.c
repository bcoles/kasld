// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: riscv64 VMALLOC / VMEMMAP observation → Q_PAGE_OFFSET lower bound.
//
// riscv64's vmalloc area ends where the linear map begins, and vmemmap ends
// where vmalloc begins (arch/riscv/include/asm/pgtable.h):
//
//   VMALLOC_END   = PAGE_OFFSET
//   VMALLOC_START = PAGE_OFFSET - VMALLOC_SIZE
//   VMEMMAP_END   = VMALLOC_START
//   VMEMMAP_START = VMALLOC_START - VMEMMAP_SIZE
//
// Kernels up to v5.16 define both ends one byte lower. An address inside either
// area is below its end in both forms, which gives two lower bounds:
//
//   - V_va < PAGE_OFFSET                  → PAGE_OFFSET ≥ V_va + 1
//
//   - V_mm < PAGE_OFFSET − VMALLOC_SIZE   → PAGE_OFFSET ≥ V_mm + VMALLOC_SIZE
//                                                         + 1
//
// VMALLOC_SIZE is KERN_VIRT_SIZE >> 1. Up to v5.16 KERN_VIRT_SIZE is
// -PAGE_OFFSET. From v5.17, the release that made PAGE_OFFSET a boot-time
// choice, it is (PTRS_PER_PGD / 2 * PGDIR_SIZE) / 2. That gives:
//
//   PAGE_OFFSET 0xffffffff80000000 (SV39, up to v5.16)     1 GiB
//   PAGE_OFFSET 0xffffffe000000000 (SV39, up to v5.16)    64 GiB
//   PAGE_OFFSET 0xffffffd800000000 (SV39, v5.17 - v6.10)  64 GiB
//   PAGE_OFFSET 0xffffffd600000000 (SV39, v6.11 onwards)  64 GiB
//   PAGE_OFFSET 0xffffaf8000000000 (SV48)                 32 TiB
//   PAGE_OFFSET 0xff60000000000000 (SV57)                 16 PiB
//
// A size larger than the kernel's would put the bound above the true base, so
// the vmemmap branch takes the smallest size still possible. The size never
// grows with the base, so that is the size of the highest base the top of the
// PAGE_OFFSET window admits. The bound rests on that top as well as on the
// address, and carries the lower confidence of the two.
//
// Tightens Q_PAGE_OFFSET from a different direction than
// directmap_page_offset_bounds (which gives PAGE_OFFSET ≤ V_directmap); the
// two together bracket it when addresses from both sides are known.
//
// Inert when no riscv64 VIRT/VMALLOC or VIRT/VMEMMAP observation is
// present. riscv64 only.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <limits.h>
#include <string.h>

#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64

/* The smallest VMALLOC_SIZE of any kernel whose PAGE_OFFSET is at or below
 * po_hi, or 0 when there is none. */
static unsigned long riscv64_min_vmalloc_size(unsigned long po_hi) {
  /* Highest base first. The SV39 bases between the first two entries have the
   * size of the second. */
  static const struct {
    unsigned long page_offset, vmalloc_size;
  } layouts[] = {
      {RISCV_SV39_PAGE_OFFSET_MAX, 1ul << 30},
      {RISCV_SV39_PAGE_OFFSET_MIN, 1ul << 36},
      {RISCV_SV48_PAGE_OFFSET, 1ul << 45},
      {RISCV_SV57_PAGE_OFFSET, 1ul << 54},
  };
  for (size_t i = 0; i < sizeof(layouts) / sizeof(layouts[0]); i++)
    if (po_hi >= layouts[i].page_offset)
      return layouts[i].vmalloc_size;
  return 0;
}

#endif

int rule_riscv64_page_offset_from_vmalloc_vmemmap(const struct evidence_set *ev,
                                                  const struct estimate *est,
                                                  struct constraint *out,
                                                  int out_max) {
#if (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
  if (out_max < 1)
    return 0;

  /* Lowest VMALLOC / VMEMMAP observation. */
  unsigned long va = ULONG_MAX, mm = ULONG_MAX;
  uint32_t va_src = 0, mm_src = 0;
  enum kasld_confidence va_conf = CONF_UNKNOWN, mm_conf = CONF_UNKNOWN;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS || o->type != KASLD_TYPE_VIRT)
      continue;
    unsigned long a = obs_anchor(o);
    if (a == 0)
      continue;
    if (o->region == REGION_VMALLOC && a < va) {
      va = a;
      va_src = o->id;
      va_conf = o->conf;
    } else if (o->region == REGION_VMEMMAP && a < mm) {
      mm = a;
      mm_src = o->id;
      mm_conf = o->conf;
    }
  }
  if (va == ULONG_MAX && mm == ULONG_MAX)
    return 0;

  int n = 0;

  /* VMALLOC branch — no paging-mode dependency. */
  if (va != ULONG_MAX && va < ULONG_MAX && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PAGE_OFFSET;
    c->op = C_LOWER_BOUND;
    c->value = va + 1ul;
    c->conf = va_conf;
    c->derived_from[0] = va_src;
    c->lineage_count = 1;
    snprintf(c->origin, ORIGIN_LEN, "riscv64_page_offset_from_vmalloc_vmemmap");
  }

  /* VMEMMAP branch — the size depends on the base, see the header. */
  if (mm != ULONG_MAX && n < out_max) {
    const struct estimate *po = &est[Q_PAGE_OFFSET];
    unsigned long po_lo = 0, po_hi = 0;
    unsigned long vmalloc_size =
        quantity_window(Q_PAGE_OFFSET, po, &po_lo, &po_hi)
            ? riscv64_min_vmalloc_size(po_hi)
            : 0;
    if (vmalloc_size != 0 && mm <= ULONG_MAX - vmalloc_size - 1ul) {
      struct constraint *c = &out[n++];
      memset(c, 0, sizeof(*c));
      c->q = Q_PAGE_OFFSET;
      c->op = C_LOWER_BOUND;
      c->value = mm + vmalloc_size + 1ul;
      c->conf = kasld_conf_min(mm_conf, kasld_edge_conf(po->hi_conf));
      c->derived_from[c->lineage_count++] = mm_src;
      if (po->hi_binding)
        c->derived_from[c->lineage_count++] = po->hi_binding;
      snprintf(c->origin, ORIGIN_LEN,
               "riscv64_page_offset_from_vmalloc_vmemmap");
    }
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
