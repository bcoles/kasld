// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Which component a record came from: a component's slot, and a set of slots.
//
// The identity is a number and carries no name. Whoever holds a record can ask
// whether two records share a contributor, or how many stand behind one, and
// cannot ask which component that is. Names are for display, and come from the
// discovery table (kasld_origin_name() in kasld/discover.h).
// ---
// <bcoles@gmail.com>

#ifndef KASLD_ORIGIN_SET_H
#define KASLD_ORIGIN_SET_H

#include <stdint.h>

/* Upper bound on the components one run holds, built in or from a
 * KASLD_COMPONENT_DIR. Overridable at build time (-DMAX_COMPONENTS=...) for an
 * install carrying a larger set, matching the engine-side caps.
 * tests/check-component-cap fails the build when the in-tree component count
 * leaves too little headroom beneath it. A build carrying more components than
 * this fails; a directory holding more executables than this runs the first
 * MAX_COMPONENTS by name and reports the truncation. */
#ifndef MAX_COMPONENTS
#define MAX_COMPONENTS 512
#endif

/* Provenance: which components contributed a record.
 *
 * A component's identity is its slot in the discovery table, assigned once
 * after discovery sorts that table — so it is fixed for the run and does not
 * depend on the order components finish in. A record carries its contributors
 * as a bitset over those slots: union is a word-wise OR, membership a bit test,
 * and the contributor count a popcount. Names are resolved for display from the
 * discovery table, so a record can never name a component that was not
 * discovered.
 *
 * The set is sized to the structural maximum (every component corroborating one
 * record), which costs one bit per component rather than a name per component,
 * so raising MAX_COMPONENTS stays cheap. */
#define ORIGIN_WORDS ((MAX_COMPONENTS + 31) / 32)

struct origin_set {
  uint32_t w[ORIGIN_WORDS];
};

static inline void origin_set_add(struct origin_set *s, int idx) {
  if (idx >= 0 && idx < MAX_COMPONENTS)
    s->w[idx / 32] |= 1u << (idx % 32);
}

static inline int origin_set_has(const struct origin_set *s, int idx) {
  if (idx < 0 || idx >= MAX_COMPONENTS)
    return 0;
  return (s->w[idx / 32] & (1u << (idx % 32))) != 0;
}

static inline void origin_set_union(struct origin_set *a,
                                    const struct origin_set *b) {
  for (int i = 0; i < ORIGIN_WORDS; i++)
    a->w[i] |= b->w[i];
}

/* Index of the lowest contributor at or above `from`, or -1 when none remains.
 * Iterating from 0 walks the contributors in discovery order:
 *   for (int i = origin_set_next(&r->origins, 0); i >= 0;
 *        i = origin_set_next(&r->origins, i + 1))
 */
static inline int origin_set_next(const struct origin_set *s, int from) {
  if (from < 0)
    from = 0;
  for (int i = from; i < MAX_COMPONENTS; i++)
    if (s->w[i / 32] & (1u << (i % 32)))
      return i;
  return -1;
}

static inline int origin_set_count(const struct origin_set *s) {
  int n = 0;
  for (int i = 0; i < ORIGIN_WORDS; i++) {
    uint32_t v = s->w[i];
    while (v) {
      v &= v - 1;
      n++;
    }
  }
  return n;
}

/* Origin slots below zero name a producer that is not a discovered component.
 * A result's provenance only ever holds real component slots (every result
 * arrives on a component's wire channel); the sentinels exist for the scalar
 * facts the orchestrator synthesises itself, which still need a display name.
 */
#define ORIGIN_NONE (-1)       /* unattributed */
#define ORIGIN_ARCH_SYNTH (-2) /* synthesised from compile-time arch facts */

#endif /* KASLD_ORIGIN_SET_H */
