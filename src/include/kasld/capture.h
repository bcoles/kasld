// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The captured evidence store: what components said, recorded verbatim.
//
// A component is a separate process that prints tagged lines. Capture reads
// those lines, validates them against the static region table, and files them
// into one of three stores -- one per wire record kind. It records what a
// component said; it does not interpret what the value means. Deciding that a
// KERNEL_TEXT base is _stext and normalising it to the image base is analysis,
// and lives with the analysis.
//
//   filed_results[]     `V` / `P` records: a located address
//   scalar_facts[]      `S` records: a system fact with no address
//   constraint_facts[]  `C` records: a bound on a quantity a component cannot
//                       state as an address
//
// An `R` record says why a component found nothing. It carries no address and
// goes to no store: the caller is handed it, and keeps it with the component.
//
// results[] is what the reports and the engine read: the filed addresses in
// canonical content order, with those that agree collapsed into one record. It
// is computed from filed_results[] and from nothing else, so it is a function
// of the record SET and not of the order components happened to finish. Nothing
// is inferred here.
//
// Included from kasld/internal.h, after struct origin_set: a result carries its
// provenance as a bitset over component discovery slots, so the two cannot be
// separated. Not for components -- they emit through the scalar-argument
// helpers in api.h and the wire is the only thing that crosses.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_CAPTURE_H
#define KASLD_CAPTURE_H

/* A result carries its provenance as a bitset over component discovery slots,
 * so this header needs struct origin_set and cannot stand on its own. Say so
 * here rather than let a direct include fail on an incomplete type, which names
 * a field instead of the fix. */
#ifndef KASLD_INTERNAL_H
#error "include kasld/internal.h instead; capture.h needs struct origin_set"
#endif

#include "api.h"
#include "discard.h"

#include <stdint.h>
#include <string.h>

#define MAX_RESULTS 4096

struct result {
  enum kasld_addr_type type;
  enum kasld_region region;
  char name[NAME_LEN]; /* "" if no specific instance */

  kasld_addr_t lo, hi;
  kasld_addr_t sample;
  kasld_addr_t base_align;
  uint32_t set_mask;

  enum kasld_position pos;
  enum kasld_confidence conf;

  /* The components that corroborate this record, and method_set, the union of
   * their methods. */
  struct origin_set origins;
  uint16_t method_set; /* bitmask over enum kasld_method */
};

#define HAS_LO(r) ((r)->set_mask & LO_SET)
#define HAS_HI(r) ((r)->set_mask & HI_SET)
#define HAS_SAMPLE(r) ((r)->set_mask & SAMPLE_SET)
#define HAS_BASE_ALIGN(r) ((r)->set_mask & BASE_ALIGN_SET)

/* Zero-initialise a result. set_mask=0, no contributors, all enums to their
 * _UNKNOWN values, empty strings — all the correct unset state. */
static inline void result_init(struct result *r) { memset(r, 0, sizeof(*r)); }

/* Pick the most representative address from a result. Prefers a known
 * base (when pos=BASE and lo is set), else any interior sample, else
 * any set bound, else 0. Used by the engine bridge and the renderer
 * when they need a single representative address. */
static inline unsigned long anchor_addr(const struct result *r) {
  if (!r)
    return 0;
  if (r->pos == POS_BASE && HAS_LO(r))
    return r->lo;
  if (HAS_SAMPLE(r))
    return r->sample;
  if (HAS_LO(r))
    return r->lo;
  if (HAS_HI(r))
    return r->hi;
  return 0;
}

/* Each address as the one component that found it stated it. */
extern struct result filed_results[MAX_RESULTS];
extern int num_filed_results;

/* The same addresses, merged. A record several components agree on holds the
 * tightest bounds and the strongest confidence any of them gave, and not which
 * of them gave it: what one contributor is responsible for can be told only
 * from filed_results[]. */
extern struct result results[MAX_RESULTS];
extern int num_results;

/* Scalar system facts collected from components' `S` wire records, parallel to
 * results[]. The engine bridge copies these to OBS_SCALAR observations; the
 * orchestrator, the report's builders and the renderer also read them directly
 * (e.g. SF_VIRT_KASLR_DISABLED drives s->kaslr.disabled). */
struct scalar_fact_record {
  enum kasld_scalar_fact fact;
  unsigned long value;
  enum kasld_confidence conf;
  int origin; /* discovery slot of the producing component; -1 if unattributed
               */
};
#define MAX_SCALAR_FACTS 64
extern struct scalar_fact_record scalar_facts[MAX_SCALAR_FACTS];
extern int num_scalar_facts;

/* Direct constraints collected from components' `C` wire records, parallel to
 * scalar_facts[]. The engine bridge copies these to OBS_CONSTRAINT
 * observations, which a passthrough rule folds into the meet as the named C_*
 * constraint. A component uses this channel for a bound on a known quantity it
 * cannot state as a located address (see kasld_emit_constraint). */
struct constraint_fact_record {
  enum kasld_quantity q;
  enum constraint_op op;
  unsigned long value;
  enum kasld_confidence conf;
  int origin; /* discovery slot of the producing component; -1 if unattributed
               */
};
#define MAX_CONSTRAINT_FACTS 64
extern struct constraint_fact_record constraint_facts[MAX_CONSTRAINT_FACTS];
extern int num_constraint_facts;

/* The component a line came from. `slot` is its discovery slot, which becomes
 * the provenance of whatever the line files. `name` is what the discard ledger
 * counts a refusal against, and `method` how the component says it obtains
 * addresses, or NULL. */
struct capture_source {
  int slot;
  const char *name;
  const char *method;
};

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

/* What to say about a refused line, for a caller that reports refusals as they
 * happen. The ledger has counted a refused record of evidence either way; an
 * `R` line is no evidence, and is only described here. `detail` is empty where
 * the line was filed, was no record, or was refused for a reason that needs
 * nothing added, and `reason` is meaningful only where it is not. */
#define CAPTURE_DETAIL_LEN 192
struct capture_refusal {
  enum kasld_discard_reason reason;
  char detail[CAPTURE_DETAIL_LEN];
};

/* Merge the `n` records at `rs` where they lie, and return how many are left.
 */
int merge_records(struct result *rs, int n);

/* Compute results[] from filed_results[]. */
void merge_results(void);

/* Capture one whole line of a component's output, by the kind its first letter
 * names. A record of evidence goes to its store, and a rejected one is counted
 * in the discard ledger, never dropped silently. An `R` record goes to `disp`,
 * which a malformed one leaves as it was. A line that is no record is passed
 * over. Returns non-zero when evidence was filed. Safe to call from several
 * threads at once. `disp` and `why` may be NULL. */
int capture_line(const char *line, const struct capture_source *src,
                 struct component_disposition *disp,
                 struct capture_refusal *why);

/* Count a line whose end is missing, where it claims to be a record. None of it
 * is filed: a value cut short still reads as a value, and a wrong one. */
void capture_cut_line(const char *line, const struct capture_source *src);

/* Put scalar_facts[] in an order that depends on the facts alone. */
void order_scalar_facts(void);

#endif /* KASLD_CAPTURE_H */
