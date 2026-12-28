// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's discards section. See include/kasld/report_discards.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/report_discards.h"

#include <string.h>

void kasld_report_discards_build(struct kasld_report_discards *out) {
  memset(out, 0, sizeof(*out));
  for (int i = 0; i < kasld_discard_count(); i++) {
    const struct kasld_discard *d = kasld_discard_at(i);
    out->entries[out->n_entries++] = (struct kasld_report_discard){
        .why = d->reason,
        .reason = kasld_discard_reason_name(d->reason),
        .source = d->source,
        .count = d->count,
    };
  }
  out->total = kasld_discard_total();
  out->truncated = kasld_discard_truncated();
}
