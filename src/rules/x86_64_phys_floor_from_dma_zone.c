// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: x86_64 floor on the physical image base from the page counts of the
// memory below 16 MiB.
//
// The kernel reserves its image at boot and hands every page that is not
// reserved to its page allocator. It hands over the init sections and the gaps
// between the image's segments later, and never its code. The pages of its code
// are therefore missing from the managed count of the zone they lie in.
//
// An image that starts below 16 MiB has its first 2 MiB there: the early boot
// code halts unless the load address is a multiple of 2 MiB, so the start is at
// most 14 MiB. The image begins with its code, about 10 MiB of it in a small
// distribution kernel, so those 2 MiB are all code and at least 512 pages are
// missing. The rule asks for half of that: where fewer pages are missing than
// KASLD_MIN_IMAGE_SIZE holds, the image is not below 16 MiB.
//
//   C_LOWER_BOUND on Q_PHYS_IMAGE_BASE at ZONE_DMA_END
//
// The memory below 640 KiB is usually all reserved, which leaves about 158
// pages missing on a kernel that lies higher. Anything else that takes memory
// there -- firmware, a balloon driver -- adds to the count, so it can cost the
// bound but not make it wrong.
//
// The bound holds however the kernel was loaded. The CONFIG_PHYSICAL_START one
// of physical_start_lower_bound does not: some EFI boots ignore that option.
//
// References:
// https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/setup.c#L640
// https://elixir.bootlin.com/linux/v6.12/source/arch/x86/kernel/head64.c#L170
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_x86_64_phys_floor_from_dma_zone(const struct evidence_set *ev,
                                         const struct estimate *est,
                                         struct constraint *out, int out_max) {
  (void)est;
#if defined(__x86_64__)
  unsigned long pages = 0;
  enum kasld_confidence conf = CONF_UNKNOWN;
  uint32_t src = 0;
  if (out_max < 1 ||
      !kasld_scalar_fact_present(ev, SF_PHYS_DMA_UNMANAGED_PAGES, &pages, &conf,
                                 &src) ||
      pages >= KASLD_MIN_IMAGE_SIZE / PAGE_SIZE_MIN)
    return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_PHYS_IMAGE_BASE;
  c->op = C_LOWER_BOUND;
  c->value = ZONE_DMA_END;
  c->conf = kasld_conf_min(conf, CONF_INFERRED);
  c->derived_from[0] = src;
  c->lineage_count = 1;
  snprintf(c->origin, ORIGIN_LEN, "x86_64_phys_floor_from_dma_zone");
  return 1;
#else
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
