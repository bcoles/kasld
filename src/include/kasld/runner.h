// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Running the components: each in a process of its own, for as long as it is
// allowed, with what it prints handed to capture and what became of it logged.
//
// The log belongs to runner.c, which writes each component's slot while that
// component runs. Everything else reads it once the run is over.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_RUNNER_H
#define KASLD_RUNNER_H

#include "internal.h"

/* What the run asks of the runner. */
struct runner_options {
  int workers;      /* components of a parallel phase run at once */
  int timeout_secs; /* one still running after this long is killed */
  /* Keep what each component prints, and say what capture refused of it. The
   * components then run one at a time, so what is shown is not interleaved. */
  int verbose;
  int narrate; /* print each component's name and output as it runs */
  int explain; /* log each component's explanation; printed when narrating */
  int quiet;   /* do not say which components could not start or were killed */
  struct kasld_style style;
};

/* Run every component select_components() left in, one phase after another, and
 * merge what each phase captured. Returns when the last has been reaped. Called
 * once. */
void run_components(const struct runner_options *opts);

/* What became of each component, by discovery slot: component_count() of them.
 * One that did not run has `ran` 0 and the reason in `exclusion`. */
const struct component_log *component_logs(void);

#endif /* KASLD_RUNNER_H */
