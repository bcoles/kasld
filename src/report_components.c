// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's components section. See include/kasld/report_components.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/report_components.h"

#include <string.h>

static void count_outcome(struct component_stats *st,
                          enum component_outcome outcome) {
  st->total++;
  switch (outcome) {
  case OUTCOME_SUCCESS:
    st->succeeded++;
    break;
  case OUTCOME_TIMEOUT:
    st->timed_out++;
    break;
  case OUTCOME_ACCESS_DENIED:
    st->access_denied++;
    break;
  case OUTCOME_UNAVAILABLE:
    st->unavailable++;
    break;
  case OUTCOME_NO_RESULT:
    st->no_result++;
    break;
  case OUTCOME_CRASHED:
    st->crashed++;
    break;
  case OUTCOME_NOT_STARTED:
    st->not_started++;
    break;
  }
}

void kasld_report_components_build(const struct component_log *logs, int n,
                                   const struct scalar_fact_record *facts,
                                   int n_facts,
                                   struct kasld_report_components *out) {
  memset(out, 0, sizeof(*out));
  out->slots = logs;
  out->n_slots = n;
  /* The log is indexed by discovery slot and sparse: a filtered component, or
   * one whose phase did not run, leaves its slot untouched. */
  for (int i = 0; i < n; i++) {
    if (!logs[i].ran)
      continue;
    count_outcome(&out->stats, logs[i].outcome);
    if (logs[i].disposition.category == DISP_NONE)
      continue;
    struct kasld_report_disposition *d =
        &out->dispositions[out->n_dispositions++];
    d->component = logs[i].name;
    d->given = &logs[i].disposition;
  }
  for (int i = 0; i < n_facts; i++) {
    if (!facts[i].value)
      continue;
    const char *by = kasld_report_component_name(out, facts[i].origin);
    if (facts[i].fact == SF_VIRT_KASLR_DISABLED)
      out->kaslr_off_by[out->n_kaslr_off_by++] = by;
    else if (facts[i].fact == SF_VIRT_KASLR_RANDOMIZATION_FAILED)
      out->kaslr_failed_by[out->n_kaslr_failed_by++] = by;
  }
}

const char *
kasld_report_component_name(const struct kasld_report_components *comps,
                            int slot) {
  return slot >= 0 && slot < comps->n_slots ? comps->slots[slot].name : "";
}
