// This file is part of KASLD - https://github.com/bcoles/kasld
//
// A record: one line of a component's output once it has been read. One struct
// for each kind the wire carries:
//
//   result                  `V` / `P`: a located address
//   scalar_fact_record      `S`: a system fact with no address
//   constraint_fact_record  `C`: a bound on a quantity a component cannot state
//                           as an address
//   component_disposition   `R`: why a component found nothing
//
// These are the types alone. The stores they are filed in belong to
// kasld/capture.h, and a report hands its records on by pointer, so a reader of
// the report has no use for the stores.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_RECORD_H
#define KASLD_RECORD_H

#include "constraint.h"
#include "extent.h"
#include "origin_set.h"
#include "vocabulary.h"

#include <stdint.h>
#include <string.h>

/* Analytical method a component claims for a leak (the `method:` meta value).
 * Closed set, ordered weakest->strongest so the strongest member of a set is
 * the highest bit. A merged record stores the union of its contributors'
 * methods as a bitmask (method_set); this is the only place the names live. */
enum kasld_method {
  KM_DETECTION = 0,
  KM_BRUTE,
  KM_TIMING,
  KM_HEURISTIC,
  KM_INFERRED,
  KM_DERIVED,
  KM_PARSED,
  KM_COUNT
};

static inline const char *kasld_method_name(enum kasld_method m) {
  switch (m) {
  case KM_DETECTION:
    return "detection";
  case KM_BRUTE:
    return "brute";
  case KM_TIMING:
    return "timing";
  case KM_HEURISTIC:
    return "heuristic";
  case KM_INFERRED:
    return "inferred";
  case KM_DERIVED:
    return "derived";
  case KM_PARSED:
    return "parsed";
  case KM_COUNT:
    break;
  }
  return "unknown";
}

/* Strongest method present in a set, as a display string ("unknown" if empty).
 */
static inline const char *kasld_method_set_strongest(uint16_t set) {
  for (int m = KM_COUNT - 1; m >= 0; m--)
    if (set & (1u << m))
      return kasld_method_name((enum kasld_method)m);
  return "unknown";
}

/* =========================================================================
 * Result: (extent, position, confidence) over a typed region
 *
 * `pos` describes what `sample` represents (BASE/TOP/INTERIOR/UNKNOWN).
 * It is NEVER a check for "is there a known base?" -- that is HAS_LO(r).
 *
 * Provenance is an owned, fixed-width bitset. The struct lives in a static
 * results[] table; pointer-to-transient-buffer fields would dangle.
 * ========================================================================= */
#define MAX_RESULTS 4096

struct result {
  enum kasld_addr_type type;
  enum kasld_region region;
  char name[NAME_LEN]; /* "" if no specific instance */

  kasld_addr_t lo, hi;
  kasld_addr_t sample;
  uint32_t set_mask;

  enum kasld_position pos;
  enum kasld_confidence conf;

  /* The components that corroborate this record, and method_set, the union of
   * their methods. */
  struct origin_set origins;
  uint16_t method_set; /* bitmask over enum kasld_method */
};

/* Zero-initialise a result. set_mask=0, no contributors, all enums to their
 * _UNKNOWN values, empty strings — all the correct unset state. */
static inline void result_init(struct result *r) { memset(r, 0, sizeof(*r)); }

/* The address that stands for a result (kasld_extent_addr()); 0 for none. */
static inline unsigned long anchor_addr(const struct result *r) {
  return r ? kasld_extent_addr(r->pos, r->set_mask, r->lo, r->hi, r->sample)
           : 0;
}

struct scalar_fact_record {
  enum kasld_scalar_fact fact;
  unsigned long value;
  enum kasld_confidence conf;
  int origin; /* discovery slot of the producing component; -1 if unattributed
               */
};
#define MAX_SCALAR_FACTS 64

struct constraint_fact_record {
  enum kasld_quantity q;
  enum constraint_op op;
  unsigned long value;
  enum kasld_confidence conf;
  int origin; /* discovery slot of the producing component; -1 if unattributed
               */
};
#define MAX_CONSTRAINT_FACTS 32

/* A component's self-reported disposition, parsed from an `R` wire line (see
 * kasld_disposition in api.h): why it produced no tagged result, as a closed
 * category plus, for a mitigation, the specific control that fired and an
 * optional human string. Short by design — a triage hint, not prose. `gate`
 * and `message` are empty unless the wire line carried them; `category` is
 * DISP_NONE when no `R` line was emitted. */
#define DISP_GATE_LEN 64
#define DISP_MSG_LEN 192
struct component_disposition {
  enum kasld_disp category;
  char gate[DISP_GATE_LEN];
  char message[DISP_MSG_LEN];
};

#endif /* KASLD_RECORD_H */
