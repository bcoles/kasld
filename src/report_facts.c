// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's facts: what a run states about its target without resolving
// anything. Taken from the collected records once, so every format gives the
// same answer.
//
// Apart from report.c because the two have different inputs. That file is given
// finished resolutions and never sees a record; this one reads only records.
// ---
// <bcoles@gmail.com>

#include "include/kasld/capture.h"
#include "include/kasld/region_info.h"
#include "include/kasld/report.h"
#include "include/kasld/section_query.h"

#include <string.h>

/* The most trusted non-zero value the components stated for `fact`, or 0. How
 * far it is trusted goes into `*conf_out` where one is given. */
static unsigned long fact_stated(enum kasld_scalar_fact fact,
                                 enum kasld_confidence *conf_out) {
  unsigned long best = 0;
  enum kasld_confidence conf = CONF_UNKNOWN;
  for (int i = 0; i < num_scalar_facts; i++) {
    const struct scalar_fact_record *f = &scalar_facts[i];
    if (f->fact != fact || f->value == 0)
      continue;
    if (!best || f->conf > conf) {
      best = f->value;
      conf = f->conf;
    }
  }
  if (conf_out)
    *conf_out = conf;
  return best;
}

/* The target's page size, in bytes, or 0 where this run cannot state one.
 *
 * Two sources, in order. Where the architecture admits exactly one page size
 * the constant IS the answer and no probe is needed -- which is what makes this
 * answerable under a capture, where the live probe is deliberately absent.
 * Where it admits several, only an observation can say, and without one the
 * answer is nothing rather than a default: the sizes differ by a factor of
 * sixteen, so a guess is not an approximation.
 *
 * The architecture's own constant describes the binary reading the capture, as
 * every window in the output does; replaying one architecture's capture with
 * another's binary is a rendering convenience, not a soundness-bearing mode. */
static unsigned long target_page_size(void) {
#if PAGE_SIZE_KNOWN_AT_BUILD
  return (unsigned long)PAGE_SIZE_MIN;
#else
  return fact_stated(SF_PAGE_SIZE, NULL);
#endif
}

void kasld_report_facts_build(const char *machine,
                              const struct kasld_module_band *modules,
                              struct kasld_report_facts *out) {
  memset(out, 0, sizeof(*out));
  out->machine = machine;
  out->modules = *modules;
  out->results = results;
  out->n_results = num_results;
  out->page_size = target_page_size();
  out->default_base = layout.virt_image_base_default;
  /* Unlike the page size this has no architectural answer: nothing outside the
   * kernel's own BTF derives it, so it is the observation or nothing. */
  out->struct_page_bytes = fact_stated(SF_STRUCT_PAGE_BYTES, NULL);
  const unsigned long order = fact_stated(SF_TEXT_ORDER, &out->text_order_conf);
  out->text_order = (enum kasld_text_order)order;
  section_range(out, KASLD_TYPE_PHYS, "dram", REGION_UNKNOWN, &out->ram_lo,
                &out->ram_hi);
  /* Both edges are zero where nothing matched. Either one alone may be: memory
   * starts at physical 0 on x86 and s390. */
  out->has_ram = out->ram_lo || out->ram_hi;
  for (int i = 0; i < num_results; i++)
    if (results[i].conf == CONF_DERIVED)
      out->n_derived++;
}
