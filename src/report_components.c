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

/* What one fact claims about virtual KASLR, weighed against the others. */
enum kaslr_claim {
  KASLR_CLAIM_NONE = 0,   /* nothing, or nothing that stands */
  KASLR_CLAIM_OFF,        /* it is off */
  KASLR_CLAIM_LIKELY_OFF, /* it is off, on evidence below the sound floor */
  KASLR_CLAIM_FAILED      /* the boot stub had no randomness to place with */
};

/* The claim fact `i` of `n` makes.
 *
 * The one reader of the KASLR state, so the state a report gives and the names
 * beside it cannot disagree. It rules as the engine does: a claim that KASLR is
 * off falls to an equally trusted record that the image was randomized
 * (kaslr_randomized_conflict). */
static enum kaslr_claim kaslr_claim(const struct scalar_fact_record *facts,
                                    int n, int i) {
  const struct scalar_fact_record *f = &facts[i];
  if (!f->value)
    return KASLR_CLAIM_NONE;
  if (f->fact == SF_VIRT_KASLR_RANDOMIZATION_FAILED)
    return KASLR_CLAIM_FAILED;
  if (f->fact != SF_VIRT_KASLR_DISABLED)
    return KASLR_CLAIM_NONE;
  for (int k = 0; k < n; k++)
    if (facts[k].fact == SF_KASLR_RANDOMIZED && facts[k].value &&
        (int)facts[k].conf >= (int)f->conf)
      return KASLR_CLAIM_NONE;
  return (int)f->conf >= (int)KASLD_SOUND_FLOOR ? KASLR_CLAIM_OFF
                                                : KASLR_CLAIM_LIKELY_OFF;
}

/* What the architecture settles comes first. A claim that is only likely
 * settles nothing that a proven one speaks to, so it is asked last. */
enum kasld_posture kasld_posture_of(const struct scalar_fact_record *facts,
                                    int n, int supported) {
  int off = 0, likely_off = 0, failed = 0;

  if (!supported)
    return RPOSTURE_UNSUPPORTED;
  for (int i = 0; i < n; i++) {
    switch (kaslr_claim(facts, n, i)) {
    case KASLR_CLAIM_OFF:
      off = 1;
      break;
    case KASLR_CLAIM_LIKELY_OFF:
      likely_off = 1;
      break;
    case KASLR_CLAIM_FAILED:
      failed = 1;
      break;
    case KASLR_CLAIM_NONE:
      break;
    }
  }
  if (off)
    return RPOSTURE_DISABLED;
  if (failed)
    return RPOSTURE_FAILED;
  return likely_off ? RPOSTURE_LIKELY_DISABLED : RPOSTURE_RANDOMIZED;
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
    const char *by = kasld_report_component_name(out, facts[i].origin);
    switch (kaslr_claim(facts, n_facts, i)) {
    case KASLR_CLAIM_OFF:
      out->kaslr_off_by[out->n_kaslr_off_by++] = by;
      break;
    case KASLR_CLAIM_LIKELY_OFF:
      out->kaslr_likely_off_by[out->n_kaslr_likely_off_by++] = by;
      break;
    case KASLR_CLAIM_FAILED:
      out->kaslr_failed_by[out->n_kaslr_failed_by++] = by;
      break;
    case KASLR_CLAIM_NONE:
      break;
    }
  }
}

const char *
kasld_report_component_name(const struct kasld_report_components *comps,
                            int slot) {
  return slot >= 0 && slot < comps->n_slots ? comps->slots[slot].name : "";
}
