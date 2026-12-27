// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's components section: how the components that ran fared, and what
// those that found nothing gave as the reason. Built once from the execution
// log, so every format counts and selects the same way.
//
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REPORT_COMPONENTS_H
#define KASLD_REPORT_COMPONENTS_H

#include "internal.h"
#include "report.h"

/* The components that ran, by how each ended. The outcomes add up to `total`.
 */
struct component_stats {
  int total;
  int succeeded;
  int no_result;
  int unavailable;
  int access_denied;
  int timed_out;
  int crashed;
  int not_started; /* the execve failed; nothing ran */
};

/* Why one component produced no result, in its own words. Both point into the
 * execution log the section was built from. */
struct kasld_report_disposition {
  const char *component;
  const struct component_disposition *given;
};

struct kasld_report_components {
  struct component_stats stats;
  /* The first `n_slots` slots of the execution log. A record's origins are
   * slots in it. */
  const struct component_log *slots;
  int n_slots;
  /* In the order the components were discovered. One that gave no reason has no
   * entry. */
  struct kasld_report_disposition dispositions[MAX_COMPONENTS];
  int n_dispositions;
};

/* Build the section from the first `n` slots of the execution log. A slot no
 * component ran in is not counted. */
void kasld_report_components_build(const struct component_log *logs, int n,
                                   struct kasld_report_components *out);

/* The name of the component in one slot, or "" where the slot is outside the
 * log. */
const char *
kasld_report_component_name(const struct kasld_report_components *comps,
                            int slot);

#endif /* KASLD_REPORT_COMPONENTS_H */
