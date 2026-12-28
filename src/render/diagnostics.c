// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What --verbose says of the evidence behind the answer: the constraints each
// resolution refused, how many sources stand behind each quantity, and what
// the run discarded. Written to stderr, so that stdout holds the report alone.
//
// None of it is a finding. The report states what the evidence came to, and
// this is for a reader asking why it did not come to something else.
// ---
// <bcoles@gmail.com>

#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"
#include "include/kasld/report_discards.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Constraints
 * -------------------------------------------------------------------------
 */

/* The token the wire uses for an operator, so that a constraint reads the same
 * here as in the component that sent it. */
static const char *op_name(enum constraint_op op) {
  const char *w = kasld_constraint_op_wire(op);
  return w ? w : "?";
}

static const char *source_name(const struct constraint *cc) {
  return cc->origin[0] ? cc->origin : "rule";
}

/* Whether the resolution refused `cc`. */
static int is_refused(const struct kasld_resolution_view *v,
                      const struct constraint *cc) {
  if (!v->conflicts)
    return 0;
  for (int c = 0; c < v->n_conflicts[cc->q]; c++)
    if (v->conflicts[cc->q][c] == cc->id)
      return 1;
  return 0;
}

/* The constraints a resolution refused as contradictory, so that evidence
 * dropped from a noisy or adversarial input is explained rather than silent.
 * A conflict in the guaranteed window matters to soundness: two facts at or
 * above the floor disagree. One in the likely window is usually a stronger
 * signal overruling a speculative one. */
static void print_refused(const char *window,
                          const struct kasld_resolution_view *v) {
  if (!v->conflicts)
    return;
  for (int q = 0; q < Q__COUNT; q++)
    for (int c = 0; c < v->n_conflicts[q]; c++)
      for (int i = 0; i < v->n_cs; i++) {
        const struct constraint *cc = &v->cs[i];
        if (cc->id != v->conflicts[q][c])
          continue;
        fprintf(stderr, "[engine %s] %s: rejected '%s 0x%lx", window,
                quantities[q].name, op_name(cc->op), cc->value);
        if (cc->op == C_EXCLUDE)
          fprintf(stderr, " - 0x%lx", cc->value2);
        fprintf(stderr, "' from %s - contradicts the evidence kept\n",
                source_name(cc));
        break;
      }
}

/* How many distinct sources gave each quantity a constraint that was kept. This
 * is corroboration, which is not confidence: a quantity several independent
 * sources bound is harder to spoof than one that rests on a single, possibly
 * forgeable, source. Said only where there are two or more. */
static void print_corroboration(const struct kasld_resolution_view *v) {
  for (int q = 0; q < Q__COUNT; q++) {
    const char *sources[64];
    int n = 0;
    for (int i = 0; i < v->n_cs; i++) {
      const struct constraint *cc = &v->cs[i];
      if ((int)cc->q != q || is_refused(v, cc))
        continue;
      int seen = 0;
      for (int k = 0; k < n && !seen; k++)
        seen = strcmp(sources[k], source_name(cc)) == 0;
      if (!seen && n < (int)(sizeof(sources) / sizeof(sources[0])))
        sources[n++] = source_name(cc);
    }
    if (n < 2)
      continue;
    fprintf(stderr, "[engine] %s: constrained by %d independent sources:",
            quantities[q].name, n);
    for (int k = 0; k < n; k++)
      fprintf(stderr, " %s", sources[k]);
    fputc('\n', stderr);
  }
}

void render_constraints(const struct kasld_resolution_view *v) {
  for (int q = 0; q < Q__COUNT; q++) {
    int header = 0;
    for (int i = 0; i < v->n_cs; i++) {
      const struct constraint *cc = &v->cs[i];
      if ((int)cc->q != q)
        continue;
      if (!header) {
        fprintf(stderr, "[engine] %s constraints:\n", quantities[q].name);
        header = 1;
      }
      const char *tag = is_refused(v, cc) ? " [rejected]" : "";
      /* Two of the operators take a second operand: the end of a range, or a
       * modulus. */
      if (cc->op == C_EXCLUDE)
        fprintf(stderr, "[engine]   exclude [0x%016lx, 0x%016lx]  (%s)%s\n",
                cc->value, cc->value2, source_name(cc), tag);
      else if (cc->op == C_STRIDE)
        fprintf(stderr, "[engine]   stride %lu mod %lu  (%s)%s\n", cc->value,
                cc->value2, source_name(cc), tag);
      else
        fprintf(stderr, "[engine]   %s 0x%016lx  (%s)%s\n", op_name(cc->op),
                cc->value, source_name(cc), tag);
    }
  }
}

/* -------------------------------------------------------------------------
 * Discards
 * -------------------------------------------------------------------------
 */

/* What filling one store cost, or NULL for a store with no sentence of its own.
 * The report holds the fact: which store, and how many items it turned away. */
static const char *discard_capacity_detail(const char *src) {
  if (strcmp(src, DSRC_RESULTS) == 0)
    return "MAX_RESULTS reached; further observations were dropped at capture";
  if (strcmp(src, DSRC_SCALARS) == 0)
    return "MAX_SCALAR_FACTS reached; further scalar system facts were dropped "
           "at capture";
  if (strcmp(src, DSRC_CONSTRAINT_FACTS) == 0)
    return "MAX_CONSTRAINT_FACTS reached; further direct constraints were "
           "dropped at capture";
  if (strcmp(src, DSRC_COMPONENTS) == 0)
    return "MAX_COMPONENTS reached; the component directory holds more "
           "executables and only the first by name ran";
  if (strcmp(src, DSRC_META) == 0)
    return "META_MAX_ENTRIES reached; a component declared more metadata keys "
           "than fit and the excess was not read";
  if (strcmp(src, DSRC_COMPONENT_LINES) == 0)
    return "allocation failure while capturing component stdout for --verbose";
  if (strcmp(src, DSRC_CONSTRAINTS) == 0)
    return "ENGINE_MAX_CONSTRAINTS reached; later rule emissions in the same "
           "pass were dropped";
  if (strcmp(src, DSRC_RULE_EMIT) == 0)
    return "a constraint rule returned more than ENGINE_RULE_MAX_EMIT; the "
           "excess was dropped";
  if (strcmp(src, DSRC_VRULE_EMIT) == 0)
    return "a verdict rule returned more than ENGINE_RULE_MAX_EMIT; the excess "
           "was dropped";
  if (strcmp(src, DSRC_ESTIMATE_WORK) == 0)
    return "ESTIMATE_MAX_WORK reached in the resolver gather; constraints "
           "beyond the cap were dropped in insertion order";
  if (strcmp(src, DSRC_CONFLICT_STORE) == 0)
    return "ESTIMATE_MAX_CONFLICTS reached; further rejected constraints were "
           "not recorded";
  /* The two below leave the engine reading evidence it had ruled on, so the
   * estimates are not merely looser — they may rest on rejected evidence. */
  if (strcmp(src, DSRC_VERDICTS) == 0)
    return "MAX_VERDICTS reached; a curation ruling was not applied and its "
           "observation stayed in the effective set";
  if (strcmp(src, DSRC_CURATION_ROUNDS) == 0)
    return "curation still emitting after ENGINE_MAX_CURATION_ROUNDS; the "
           "constraint rules ran against partially curated evidence";
  return NULL;
}

static void print_discards(const struct kasld_report_discards *discards) {
  if (discards->n_entries == 0)
    return;
  fprintf(stderr,
          "[discarded] %u item(s) left the pipeline; the residual entropy "
          "below is an upper bound on what remained reachable\n",
          discards->total);
  for (int i = 0; i < discards->n_entries; i++) {
    const struct kasld_report_discard *d = &discards->entries[i];
    const char *detail =
        d->why == DISCARD_CAPACITY ? discard_capacity_detail(d->source) : NULL;
    fprintf(stderr, "  %-9s %-20s x%u", d->reason,
            d->source[0] ? d->source : "-", d->count);
    if (detail)
      fprintf(stderr, " — %s", detail);
    fprintf(stderr, "\n");
  }
  if (discards->truncated)
    fprintf(stderr,
            "  (ledger full at %d distinct kinds; the count above is complete "
            "but the breakdown is not)\n",
            MAX_DISCARDS);
}

void render_diagnostics(const struct kasld_resolution_view *guaranteed,
                        const struct kasld_resolution_view *likely,
                        const struct kasld_report_discards *discards) {
  print_refused("guaranteed", guaranteed);
  print_refused("likely", likely);
  print_corroboration(guaranteed);
  print_discards(discards);
}
