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

#include "component_log.h"

/* Told of each component while it runs, for a run that is shown as it goes. */
struct run_narrator {
  /* It is about to run. `explain` is NULL where `explain` below was not asked
   * for, or the component declares none. */
  void (*begin)(const char *name, const char *method, const char *explain);
  /* It printed this line, or this piece of one too long to hold whole. */
  void (*line)(const char *text);
  /* It is over. */
  void (*end)(void);
};

/* What the run asks of the runner. */
struct runner_options {
  int workers;      /* components of a parallel phase run at once */
  int timeout_secs; /* one still running after this long is killed */
  /* Keep what each component prints, and say what capture refused of it. The
   * components then run one at a time, so what is shown is not interleaved. */
  int verbose;
  int explain; /* log each component's explanation */
  int quiet;   /* do not say which components could not start or were killed */
  /* NULL where nothing is shown. Needs `verbose`, without which components run
   * at once and their lines would reach it mixed. */
  const struct run_narrator *narrator;
};

/* Run every component select_components() left in, one phase after another, and
 * merge what each phase captured. Returns when the last has been reaped. Called
 * once. */
void run_components(const struct runner_options *opts);

/* What became of each component, by discovery slot: component_count() of them.
 * One that did not run has `ran` 0 and the reason in `exclusion`. */
const struct component_log *component_logs(void);

#endif /* KASLD_RUNNER_H */
