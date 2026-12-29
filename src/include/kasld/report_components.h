// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's components section: how the components that ran fared, what
// those that found nothing gave as the reason, and which of them saw KASLR off
// or failing. Built once from the execution log and the facts they stated, so
// every format counts and selects the same way.
//
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REPORT_COMPONENTS_H
#define KASLD_REPORT_COMPONENTS_H

#include "component_log.h"
#include "origin_set.h"
#include "record.h"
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
  /* The names of those that stated virtual KASLR is off, in the order of the
   * facts. "" stands for a statement no component is credited with. */
  const char *kaslr_off_by[MAX_SCALAR_FACTS];
  int n_kaslr_off_by;
  /* Likewise, those that stated it on evidence below the sound floor. */
  const char *kaslr_likely_off_by[MAX_SCALAR_FACTS];
  int n_kaslr_likely_off_by;
  /* Likewise, those that stated the boot stub placed the image without
   * randomness. Evidence can name both states: which one the run settles on is
   * the report's posture. */
  const char *kaslr_failed_by[MAX_SCALAR_FACTS];
  int n_kaslr_failed_by;
};

/* What one fact claims about virtual KASLR, weighed against the others. */
enum kasld_kaslr_claim {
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
enum kasld_kaslr_claim kasld_kaslr_claim(const struct scalar_fact_record *facts,
                                         int n, int i);

/* The one state those claims leave the run in, or that the architecture has no
 * KASLR where `supported` is 0.
 *
 * It is a statement about the virtual image. A fact about the physical one
 * alone does not change it: the virtual image can still have moved. */
enum kasld_posture kasld_posture_of(const struct scalar_fact_record *facts,
                                    int n, int supported);

/* Build the section from the first `n` slots of the execution log and the
 * `n_facts` facts stated. A slot no component ran in is not counted. */
void kasld_report_components_build(const struct component_log *logs, int n,
                                   const struct scalar_fact_record *facts,
                                   int n_facts,
                                   struct kasld_report_components *out);

/* The name of the component in one slot, or "" where the slot is outside the
 * log. */
const char *
kasld_report_component_name(const struct kasld_report_components *comps,
                            int slot);

#endif /* KASLD_REPORT_COMPONENTS_H */
