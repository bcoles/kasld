// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the evidence implies: the captured records handed to the engine, and
// the resolutions it reaches over them.
//
// The engine itself stays behind this header. A reader gets each resolution as
// the plain view every report builder takes, so what follows from one can be
// tested without running the engine.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_RESOLVE_H
#define KASLD_RESOLVE_H

#include "report.h"
#include "report_hardening.h"

struct evidence_set;

/* The three resolutions of a run: the same rules over the same captured
 * records, differing in which of the evidence each admits. */
struct kasld_resolutions {
  /* What the guaranteed resolution was taken over, with its rulings. */
  const struct evidence_set *ev;
  /* The evidence at or above KASLD_SOUND_FLOOR. The answer a report leads
   * with. */
  struct kasld_resolution_view guaranteed;
  /* All of the evidence. `est` is NULL where no such resolution was run. */
  struct kasld_resolution_view likely;
  /* The guaranteed resolution with every leaked address withheld. What
   * survives is what describes the machine, so what is still proven is the
   * window the kernel drew from: the denominator a residual is stated against.
   * `est` is NULL where no such resolution was run. */
  struct kasld_resolution_view leak_free;
};

/* Resolve what the components stated, and record in the discard ledger what
 * the engine set aside on the way to the guaranteed answer. No component runs
 * and nothing is read from the machine.
 *
 * What `out` points at is held here and overwritten by the next call. Not
 * safe to call from two threads. */
void kasld_resolve_evidence(struct kasld_resolutions *out);

/* Resolve the guaranteed window again without the named components, and state
 * the entropy that leaves: a kasld_posture_projector. With none named it gives
 * the current figure. Leaves what kasld_resolve_evidence() returned as
 * it was. */
void kasld_project_posture(const char *const *exclude, int n_exclude,
                           struct projected_posture *out);

#endif /* KASLD_RESOLVE_H */
