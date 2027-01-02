// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: arm64 module-base floor from the kernel's address width.
//
// A kernel with VA_BITS of address space maps nothing below -(1 << VA_BITS),
// so its module region starts there or above, in every layout the architecture
// has had and wherever KASLR puts it:
//
//     module_base >= -(1 << VA_BITS)
//
// This is the floor where the layout is not settled. Where it is,
// module_base_from_text_bracket has a higher one, 2 GiB below the lowest image
// base. That needs a layout whose allocator stays that close to the image, and
// on a kernel whose linear map may be in either half the evidence often leaves
// the question open. The band's own floor covers every width at once, so at 39
// bits it is hundreds of TiB below anything the kernel can map.
//
// Several widths can still be possible. The widest has the lowest floor, and
// that one holds for all of them. At 48 bits and more the floor is about where
// the band already starts or below it.
//
// Cross-quantity and acyclic: it reads est[Q_VA_BITS] and writes Q_MODULE_BASE,
// and nothing derives Q_VA_BITS from the module base.
//
// arm64 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/quantity.h"

#include <string.h>

int rule_arm64_module_floor_from_va_bits(const struct evidence_set *ev,
                                         const struct estimate *est,
                                         struct constraint *out, int out_max) {
  (void)ev;
#if defined(__aarch64__)
  static const unsigned long widths[] = VA_BITS_CANDIDATES;
  const struct estimate *va = &est[Q_VA_BITS];
  unsigned long widest = 0;

  for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++)
    if (widths[i] > widest && quantity_admits(Q_VA_BITS, va, widths[i]))
      widest = widths[i];
  if (!widest || out_max < 1)
    return 0;

  const unsigned long floor = arm64_page_offset_for(widest);
  if (floor <= (unsigned long)MODULES_START)
    return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_MODULE_BASE;
  c->op = C_LOWER_BOUND;
  c->value = floor;
  /* No more trustworthy than what resolved the width. */
  c->conf = kasld_conf_min(kasld_edge_conf(va->lo_conf), CONF_INFERRED);
  c->derived_from[0] = va->lo_binding;
  c->lineage_count = va->lo_binding ? 1 : 0;
  snprintf(c->origin, ORIGIN_LEN, "arm64_module_floor_from_va_bits");
  return 1;
#else
  (void)est;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
