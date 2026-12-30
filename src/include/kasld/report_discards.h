// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's account of the evidence the run threw away, copied once from
// the discard ledger (discard.h) so that a format draws it without reading the
// ledger itself.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REPORT_DISCARDS_H
#define KASLD_REPORT_DISCARDS_H

#include "discard.h"

/* The items one source lost for one reason. */
struct kasld_report_discard {
  enum kasld_discard_reason why;
  const char *reason; /* its published name */
  /* A component, a rule or the store that filled, or "" where the site named
   * none. Points into the ledger. */
  const char *source;
  unsigned int count;
};

struct kasld_report_discards {
  /* In the ledger's order: by reason, then by source. */
  struct kasld_report_discard entries[MAX_DISCARDS];
  int n_entries;
  /* Every item discarded, those with no entry included. */
  unsigned int total;
  /* The ledger ran out of entries, so theirs add up to less than `total`. */
  int truncated;
};

/* Build the section from the ledger. Called once collection and resolution are
 * over, since both discard. */
void kasld_report_discards_build(struct kasld_report_discards *out);

#endif /* KASLD_REPORT_DISCARDS_H */
