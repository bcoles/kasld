// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the text output says of the run itself, as opposed to what the run
// found: the header naming the tool, the target and what is about to run, the
// components held back, what each prints as it runs, and those that did not end
// normally.
//
// It is written around the run, before there is a report to read, so what each
// function states is the caller's to hand over.
// ---
// <bcoles@gmail.com>

#include "include/kasld/render_internal.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Before the run
 * -------------------------------------------------------------------------
 */

/* Why one component was held back. */
static const char *exclusion_reason(enum component_exclusion e) {
  switch (e) {
  case CEX_SKIP_PATTERN:
    return "matched --skip filter";
  case CEX_LIVE_UNDER_CAPTURE:
    return "live probe, not replayable under KASLD_SYSROOT";
  case CEX_EXPERIMENTAL:
    return "experimental; use -x to enable";
  case CEX_NONE:
  case CEX__COUNT:
    break;
  }
  return "";
}

/* The clause naming one cause in the header's parenthetical. A switch and not a
 * table indexed by the enum: a table has to be filled in the enumerator's own
 * order and says nothing when a new value arrives short, where -Wswitch names
 * every mapping that has not been extended. */
static const char *exclusion_phrase(enum component_exclusion e) {
  switch (e) {
  case CEX_SKIP_PATTERN:
    return "skipped by --skip";
  case CEX_LIVE_UNDER_CAPTURE:
    return "not replayable from a capture";
  case CEX_EXPERIMENTAL:
    return "experimental skipped";
  case CEX_NONE:
  case CEX__COUNT:
    break;
  }
  return "";
}

/* The header's parenthetical: one clause per cause present, in the order the
 * filters apply, or empty when everything runs. Built rather than selected from
 * a fixed set of sentences because the causes combine freely. The hint that
 * lifts the gate is attached to the experimental clause, that being the cause
 * an operator can undo. */
static void exclusion_summary(const int count[CEX__COUNT], char *buf,
                              size_t n) {
  size_t used = 0;
  int gated = 0;

  buf[0] = '\0';
  for (int e = CEX_NONE + 1; e < CEX__COUNT; e++) {
    int w;
    if (count[e] == 0)
      continue;
    w = snprintf(buf + used, n - used, "%s%d %s", used ? ", " : "", count[e],
                 exclusion_phrase((enum component_exclusion)e));
    if (w < 0 || (size_t)w >= n - used)
      return; /* buf holds what fit, NUL-terminated by snprintf */
    used += (size_t)w;
    if (e == CEX_EXPERIMENTAL)
      gated = 1;
  }
  if (gated)
    snprintf(buf + used, n - used, "; use -x to enable");
}

void render_held_back(const char *name, enum component_exclusion why) {
  printf("[.] skipping %s (%s)\n", name, exclusion_reason(why));
}

void render_run_header(const struct kasld_environment *env, int replay,
                       const int count[CEX__COUNT],
                       const struct kasld_style *st) {
  const int due = count[CEX_NONE];
  int total = 0;
  char why[160];

  printf("%sKASLD %s%s  --  Kernel Address Space Layout Derandomization\n",
         style_color(st, C_BOLD), VERSION, style_color(st, C_RESET));
  if (env->have_uts)
    printf("%sTarget: %s / %s%s%s\n", style_color(st, C_DIM), env->uts.machine,
           env->uts.release, replay ? " (replayed capture)" : "",
           style_color(st, C_RESET));
  printf("\n");

  for (int e = 0; e < CEX__COUNT; e++)
    total += count[e];
  exclusion_summary(count, why, sizeof(why));
  /* "N of M" rather than a bare N: the counts in the parenthetical are
   * excluded from N, so a bare count reads either way. */
  if (due == 0)
    /* Every discovered component was held back, so the result below is the
     * engine's leak-free structural inference rather than a scan. The
     * parenthetical names which filters emptied the set: the three causes
     * need different responses. */
    printf("Structural baseline: no components ran%s%s%s\n", why[0] ? " (" : "",
           why, why[0] ? ")" : "");
  else if (why[0])
    printf("Running %d of %d components (%s)...\n", due, total, why);
  else
    printf("Running %d components...\n", due);
}

/* -------------------------------------------------------------------------
 * While it runs
 * -------------------------------------------------------------------------
 */

/* The width a component's heading is ruled out to. */
#define COMPONENT_RULE_COLS 64

/* A labelled rule, so a component's heading, explanation and lines read as one
 * unit. The lines themselves stay at column 0: the echoed wire lines are a
 * documented interface, parsed by extra/check-results. */
void render_component_begin(const char *name, const char *method,
                            const char *explain, const struct kasld_style *st) {
  /* Box-drawing rule + middle-dot separator, ASCII fallbacks in a non-UTF-8
   * locale (--ascii). Each fallback is the same display width as its glyph, so
   * the column accounting below is unchanged. */
  const char *bar2 = style_glyph(st, "\xe2\x94\x80\xe2\x94\x80", "--"); /* ── */
  const char *bar1 = style_glyph(st, "\xe2\x94\x80", "-");              /* ─  */
  const char *dot = style_glyph(st, "\xc2\xb7", "-");                   /* ·  */
  const char *dim = style_color(st, C_DIM);
  const char *bold = style_color(st, C_BOLD);
  const char *reset = style_color(st, C_RESET);
  int cols = 3 + (int)strlen(name); /* bar2 + name */
  printf("\n%s%s%s %s%s%s", dim, bar2, reset, bold, name, reset);
  if (method && *method) {
    /* Labelled, because the value alone does not say which vocabulary it comes
     * from. It names a technique category, and five of that vocabulary's six
     * words -- parsed, inferred, heuristic, timing, brute -- are also rungs of
     * the confidence ladder, which grades an individual record's trust instead.
     * A bare word heading a block that produced nothing therefore reads as a
     * verdict on values the component never emitted, and a component whose
     * technique parses a file can carry records grading lower than the word
     * above them. The label is what keeps the two apart. */
    static const char label[] = "method: ";
    printf(" %s%s%s %s%s%s%s", dim, dot, reset, dim, label, method, reset);
    /* " . " + label + value; the label's width is taken from the string itself
     * so the two cannot drift apart. */
    cols += 3 + (int)(sizeof(label) - 1) + (int)strlen(method);
  }
  putchar(' ');
  cols += 1;
  printf("%s", dim);
  for (; cols < COMPONENT_RULE_COLS; cols++)
    printf("%s", bar1);
  printf("%s\n", reset);

  if (explain)
    printf("%s  %s%s\n\n", dim, explain, reset);
}

/* Verbatim except for control bytes: DEL and everything below 0x20, including a
 * stray CR that would redraw the line just printed. What a filter removes here
 * is an escape sequence on a line that never reaches a parser and so is never
 * rejected by one — the same terminal the readout protects, reached through the
 * debugging channel instead.
 *
 * The range is narrower than the one wire_text_ok() applies to the wire's
 * free-text fields, which also refuse everything at or above 0x80. That is
 * deliberate rather than an omission: those fields are identifiers whose
 * sources are ASCII by their own specifications, while a diagnostic line
 * quotes arbitrary kernel text — a dmesg line, a /proc string — where a high
 * byte can be legitimate UTF-8 that the operator asked to see. The residue is
 * that a raw C1 byte survives here, which a terminal in an 8-bit locale would
 * act on; mangling quoted kernel text on every run is the worse trade. */
void render_component_line(const char *text) {
  for (const char *p = text; *p; p++) {
    unsigned char c = (unsigned char)*p;
    putchar((c < 0x20 || c == 0x7f) ? '?' : c);
  }
  putchar('\n');
}

void render_component_end(void) { printf("\n"); }

/* -------------------------------------------------------------------------
 * After the run
 * -------------------------------------------------------------------------
 */

/* The components that did not end normally, so a run carrying a kill or a fault
 * is distinguishable from a clean one in the report itself. Silent when every
 * component ended normally. Names beyond the first three fold into a count, the
 * same way leak provenance does.
 *
 * Subdued rather than coloured as a caution: no such ending costs soundness,
 * only coverage. Only whole lines a component emitted before it died are read,
 * so one that ends early contributes fewer observations and the resolved
 * windows come back wider -- never wrong. A warning colour here would rank a
 * note about this tool's own run alongside the findings, and imply the values
 * above it are suspect. */
#define OUTCOME_NAMES_SHOWN 3

/* The names of the components that ended in `want`, up to OUTCOME_NAMES_SHOWN
 * of them. Returns how many there are, which may exceed what was stored. */
static int collect_outcome_names(const struct component_log *logs, int n_logs,
                                 enum component_outcome want,
                                 const char *names[OUTCOME_NAMES_SHOWN]) {
  int n = 0;
  for (int i = 0; i < n_logs; i++) {
    if (!logs[i].ran || logs[i].outcome != want)
      continue;
    if (n < OUTCOME_NAMES_SHOWN)
      names[n] = logs[i].name;
    n++;
  }
  return n;
}

/* The trailing "(a, b, c, +N more)" of a sentence about `n` components. */
static void print_outcome_names(const char *const *names, int n,
                                const struct kasld_style *st) {
  printf("(");
  for (int i = 0; i < n && i < OUTCOME_NAMES_SHOWN; i++)
    printf("%s%s", i ? ", " : "", names[i]);
  if (n > OUTCOME_NAMES_SHOWN)
    printf(", +%d more", n - OUTCOME_NAMES_SHOWN);
  printf(")%s\n", style_color(st, C_RESET));
}

/* Each of the three below returns whether it said anything. */

/* Components killed for outrunning the timeout. */
static int print_killed(const struct component_log *logs, int n_logs,
                        int timeout_secs, const struct kasld_style *st) {
  const char *names[OUTCOME_NAMES_SHOWN] = {NULL};
  const int n = collect_outcome_names(logs, n_logs, OUTCOME_TIMEOUT, names);
  if (n == 0)
    return 0;

  printf("%s%d component%s timed out after %ds and %s killed ",
         style_color(st, C_DIM), n, n == 1 ? "" : "s", timeout_secs,
         n == 1 ? "was" : "were");
  print_outcome_names(names, n, st);
  return 1;
}

/* Components that died on a signal. Named rather than left to the tally
 * because a fault is reproducible: which component died is the whole of the
 * report. */
static int print_crashed(const struct component_log *logs, int n_logs,
                         const struct kasld_style *st) {
  const char *names[OUTCOME_NAMES_SHOWN] = {NULL};
  const int n = collect_outcome_names(logs, n_logs, OUTCOME_CRASHED, names);
  if (n == 0)
    return 0;

  printf("%s%d component%s died on a signal ", style_color(st, C_DIM), n,
         n == 1 ? "" : "s");
  print_outcome_names(names, n, st);
  return 1;
}

/* Components whose execve never succeeded. Counted rather than named: a failed
 * exec is a property of the host, so it takes every component identically and
 * the list would be the whole set. What the reader needs is that the run had
 * nothing to work from — the windows below are this architecture's defaults,
 * not a measurement — and the count says exactly that. */
static int print_not_started(const struct component_log *logs, int n_logs,
                             const struct kasld_style *st) {
  int due = 0, n = 0;
  for (int i = 0; i < n_logs; i++) {
    due += logs[i].exclusion == CEX_NONE;
    n += logs[i].ran && logs[i].outcome == OUTCOME_NOT_STARTED;
  }
  if (n == 0)
    return 0;

  /* Measured against the components that were GOING to run, not against every
   * one discovered: a filter excludes some on most hosts, so comparing with the
   * discovered total withholds the sentence in exactly the run that needs it.
   */
  printf("%s%d component%s could not be started%s%s\n", style_color(st, C_DIM),
         n, n == 1 ? "" : "s",
         n == due ? "; the windows below rest on no evidence" : "",
         style_color(st, C_RESET));
  return 1;
}

/* One blank separates the narration from what follows it. The notes are usually
 * absent, so the second blank belongs to them and not to the gap. */
void render_run_endings(const struct component_log *logs, int n_logs,
                        int timeout_secs, const struct kasld_style *st) {
  int said;

  printf("\n");
  said = print_killed(logs, n_logs, timeout_secs, st);
  said |= print_crashed(logs, n_logs, st);
  said |= print_not_started(logs, n_logs, st);
  if (said)
    printf("\n");
}
