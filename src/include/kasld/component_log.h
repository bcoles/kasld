// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What became of each component of a run: how it ended, or why it did not
// start, and what it said. The runner writes a slot while its component runs;
// everything else reads it once the run is over.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_COMPONENT_LOG_H
#define KASLD_COMPONENT_LOG_H

#include "meta.h"
#include "record.h"

#include <stddef.h>

/* How a component that ran ended. */
enum component_outcome {
  OUTCOME_SUCCESS,
  OUTCOME_NO_RESULT,
  OUTCOME_UNAVAILABLE,
  OUTCOME_ACCESS_DENIED,
  OUTCOME_TIMEOUT,
  /* Died on a fatal signal that was not the seccomp SIGSYS (which is a denial,
   * not a fault) and was not this orchestrator's own timeout kill. Separate
   * from OUTCOME_NO_RESULT because the two are otherwise indistinguishable in
   * every output: a component that faulted part-way through has not "found
   * nothing", and the input that killed it may be reproducible. */
  OUTCOME_CRASHED,
  /* The execve never succeeded, so the technique did not run at all. Separate
   * from OUTCOME_NO_RESULT for the same reason OUTCOME_CRASHED is — a component
   * that never started has not "found nothing" — and separate from
   * OUTCOME_CRASHED because the two send a reader to different places: a fault
   * is a defect in the component, while a failed exec is a property of the
   * host. A failed exec takes every component identically, so reporting it as a
   * fault names a whole directory of bugs that do not exist. */
  OUTCOME_NOT_STARTED,
};

/* Why a component did not run.
 *
 * The three filters are alternatives -- a component is held back for one
 * reason -- so the reason is a value set where each decision is made, not a
 * flag per filter re-read afterwards. A reporting site that re-derives it from
 * the inputs answers wrongly whenever two causes apply at once, and the one
 * that loses is the operator's own --skip, which is the only cause a reader
 * cannot work out for themselves.
 *
 * CEX_NONE is the zero value, so a slot no filter touched carries no claim.
 * The order below is the order the filters apply, and the first cause to
 * claim a component keeps it: an explicit --skip outranks a policy the tool
 * would have applied anyway. */
enum component_exclusion {
  CEX_NONE,               /* scheduled */
  CEX_SKIP_PATTERN,       /* a --skip pattern named it */
  CEX_LIVE_UNDER_CAPTURE, /* source:live, and the facts come from a capture */
  CEX_EXPERIMENTAL,       /* status:experimental without -x */
  CEX__COUNT
};

/* The machine-readable name, for the formats that publish it. */
static inline const char *component_exclusion_name(enum component_exclusion e) {
  switch (e) {
  case CEX_SKIP_PATTERN:
    return "skip_pattern";
  case CEX_LIVE_UNDER_CAPTURE:
    return "live_under_capture";
  case CEX_EXPERIMENTAL:
    return "experimental";
  case CEX_NONE:
  case CEX__COUNT:
    break;
  }
  return "none";
}

/* Per-component execution record, indexed by the component's discovery slot —
 * component_logs()[i] describes the component in slot i. The array is therefore
 * sparse: a component that was filtered out, or that belongs to a phase that
 * did not run, leaves its slot untouched. `ran` marks a populated slot;
 * consumers iterate 0..component_count() and skip the rest. */
struct component_log {
  int ran; /* 0 for a slot no component wrote to */
  /* Why it did not run, for a slot with ran == 0. Recorded for every discovered
   * component, so a format can report what was held back and why without
   * reaching into the runner's own scheduling state. */
  enum component_exclusion exclusion;
  char name[256];
  int exit_code;
  enum component_outcome outcome;
  /* Wall milliseconds the component ran for, over the same span the per-
   * component timeout bounds. 0 for a slot that never ran.
   *
   * WALL time, so in a parallel phase it includes whatever the component spent
   * waiting rather than working: two components contending on one kernel path
   * each report the whole wait, and a figure is not a cost attributable to the
   * component alone. A sequential run (`-w 0`) is what isolates that. */
  long long elapsed_ms;
  /* Why the component did not produce a result. Recorded in default output too,
   * so a gated leak's disposition shows without re-running under --verbose. */
  struct component_disposition disposition;
  /* Captured stdout lines for verbose/JSON output. Dynamically allocated
   * by run_component() only when verbose mode is active; non-verbose runs
   * leave `lines` == NULL and `lines_cap` == 0 so the per-component overhead
   * is a few pointers rather than 32 KiB. Each `lines[i]` is a malloc'd
   * NUL-terminated string sized to its own content, not to MAX_LINE_LEN: a
   * component line averages ~40 characters, so a fixed slot would spend an
   * order of magnitude more than it holds. `lines_bytes` is the running total
   * those allocations account for, bounded by COMPONENT_LINES_MAX_BYTES. */
  char **lines;
  int num_lines;
  int lines_cap;
  size_t lines_bytes;
  char *explain;
  /* The component's metadata text, owned here. `meta` points into it, so
   * it outlives every meta_get() the renderers make. */
  char *meta_raw;
  struct component_meta meta;
};

#endif /* KASLD_COMPONENT_LOG_H */
