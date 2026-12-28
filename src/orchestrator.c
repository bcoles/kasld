// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Orchestrator: discovers and runs leak components, then post-processes
// tagged output to produce a section-aware summary.
//
// Components are the ones linked into this binary. KASLD_COMPONENT_DIR names a
// directory of component executables to run instead of them.
//
// Tagged line format (full spec: src/include/kasld/api.h):
//   <type> <region>[:<name>] pos=<pos> conf=<conf>
//       [lo=<hex>] [hi=<hex>|sz=<hex>] [sample=<hex>] [base_align=<hex>]
//
//   type:   P (physical), V (virtual)
//   region: closed vocabulary (enum kasld_region; snake_case wire names)
//   name:   specific instance, when known (symbol, module, PCI BDF, ...)
//   pos:    base | top | interior | unknown (what `sample` represents)
//   conf:   parsed | derived | inferred | heuristic | timing | brute
// ---
// <bcoles@gmail.com>

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "include/kasld/component_table.h"
#include "include/kasld/discover.h"
#include "include/kasld/internal.h"
#include "include/kasld/memmap.h"
#include "include/kasld/outcome.h"
#include "include/kasld/progress.h"
#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"
#include "include/kasld/report_components.h"
#include "include/kasld/report_discards.h"
#include "include/kasld/report_hardening.h"
#include "include/kasld/report_resolution.h"
#include "include/kasld/resolve.h"
#include "include/kasld/runner.h"

#include <errno.h>
#include <langinfo.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef VERSION
#define VERSION "unknown"
#endif

static int verbose;
static int quiet;
enum out_format out_format;
/* Unicode glyphs are on by default; main() lowers them for a non-UTF-8 locale,
 * and --ascii forces them off. */
struct kasld_style out_style = {.color = 0, .unicode = 1};
static int explain_mode;
static int fast_mode;
int hardening_mode;
/* --map: draw the address-space diagram without the per-component narration
 * --verbose also turns on. Implied by --verbose, which keeps showing it. */
int map_mode;
/* Which components --skip and -x ask to leave out or let in. */
static struct component_selection selection;

/* The observing environment. Unknown until kasld_env_snapshot() takes it, so a
 * consumer that runs before the snapshot — or in a harness that never takes one
 * — sees "not observed" and not "not hardened". */
static struct kasld_environment kasld_env = KASLD_ENV_UNKNOWN;

/* True when no structured output format is selected (plain text mode) */
#define plain_output() (out_format == OUT_TEXT)

/* Constants used only by the orchestrator */
#define DEFAULT_TIMEOUT_SECS 30
#define FAST_TIMEOUT_SECS 2
static int component_timeout = DEFAULT_TIMEOUT_SECS;
/* Set when -t supplied a value, so --fast can distinguish an explicit 30
 * from the default 30. */
static int timeout_explicit;

/* The -t parser and the --fast adjustment sit beside the two variables
 * they own, outside the KASLD_TESTING-gated CLI block below, so both are
 * visible to the unit tests. */
static int set_timeout(const char *val) {
  /* strtol with end-pointer + errno check — atoi accepts trailing garbage
   * silently (atoi("5junk") == 5), which lets a typo land a degraded value. */
  errno = 0;
  char *end;
  long t = strtol(val, &end, 10);
  if (errno || end == val || *end != '\0' || t <= 0 || t > INT_MAX) {
    fprintf(stderr, "--timeout must be a positive integer\n");
    return 2;
  }
  component_timeout = (int)t;
  timeout_explicit = 1;
  return 0;
}

/* --fast tightens the per-component timeout, except where -t set one. An
 * explicit `-t 30` holds the same value as the default, so the two are
 * distinguishable only by the flag, never by comparing the value. */
static void apply_fast_timeout(void) {
  if (fast_mode && !timeout_explicit)
    component_timeout = FAST_TIMEOUT_SECS;
}

/* How many components of a parallel phase run at once; 1 or less is one at a
 * time. */
static int parallel_workers = 0;

#ifndef KASLD_TESTING
/* How many components are going to run: those no filter held back. */
static int components_due(void) {
  int n = 0;
  for (int i = 0; i < component_count(); i++)
    if (component_at(i)->exclusion == CEX_NONE)
      n++;
  return n;
}

/* Why one component was held back, for the per-component verbose line. */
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

/* The clause naming one cause in the run banner's parenthetical. A switch and
 * not a table indexed by the enum: a table has to be filled in the enumerator's
 * own order and says nothing when a new value arrives short, where -Wswitch
 * names every mapping that has not been extended. */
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

/* The run banner's parenthetical: one clause per cause present, in the order
 * the filters apply, or empty when everything runs. Built rather than selected
 * from a fixed set of sentences because the causes combine freely, and a
 * sentence per combination is where the wording drifted -- the count used to
 * be worded neutrally under a capture precisely because one field could not
 * tell two of them apart. The hint that lifts the gate is attached to the
 * experimental clause, that being the cause an operator can undo. */
static void exclusion_summary(char *buf, size_t n) {
  int count[CEX__COUNT] = {0};
  size_t used = 0;
  int gated = 0;

  buf[0] = '\0';
  for (int i = 0; i < component_count(); i++)
    count[component_at(i)->exclusion]++;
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
#endif /* !KASLD_TESTING */

/* -------------------------------------------------------------------------
 * Pre-computation: what the arch settles before anything is observed
 * -------------------------------------------------------------------------
 */

/* Seed the facts the architecture settles at compile time, before any
 * component runs.
 *
 * Called first because these depend on nothing observed: a component's output
 * cannot change whether the arch supports KASLR. Seeding into an empty table
 * also means they cannot be crowded out of it — appended last, they competed
 * for whatever room components had left, and a full table dropped them with no
 * record, the one evidence loss that did not reach the ledger. Any overflow
 * now belongs to a component, where capture_scalar() caps and records it. */
void seed_arch_kaslr_facts(void) {
#if !KASLR_SUPPORTED
  /* Surface the compile-time arch-off as SF_VIRT_KASLR_DISABLED +
   * SF_PHYS_KASLR_DISABLED so the engine sees it like any runtime detector
   * signal.
   *
   * Emitting the facts is not pinning. Whether a KASLR-off fact fixes the text
   * base is KASLR_DISABLED_PINS_VIRT_TEXT / KASLR_DISABLED_PINS_PHYS, which
   * default to 0 and are raised per arch with the rationale beside them; api.h
   * states the contract and what obliges an arch to stay at the default. An
   * arch at the default gets the renderer's "KASLR not supported" banner and
   * default-addr line while the engine refuses to pin; an arch that raises one
   * pins through the same rule path a runtime detector uses.
   *
   * The pair is a single claim -- a virt disable without its phys partner says
   * something else -- so both slots are taken together or neither is.
   *
   * Room is settled by the call ordering, not by the test below: seeded into an
   * empty table, the pair always fits. The test is kept for what it protects
   * against, which is not a full table but a future caller moving this after
   * capture -- unconditional writes would then run off the end of one. It
   * records rather than returns quietly, so a broken ordering shows up in the
   * ledger instead of corrupting memory.
   *
   * __extension__ silences -Wpedantic: _Static_assert is a C11 keyword gcc
   * accepts under -std=c99 as an extension, matching REGION_FIELD_CAP above. */
  __extension__ _Static_assert(MAX_SCALAR_FACTS >= 2,
                               "the arch-off pair is seeded into an empty "
                               "scalar_facts[] and must always fit");
  if (num_scalar_facts + 1 >= MAX_SCALAR_FACTS) {
    kasld_discard_record(DISCARD_CAPACITY, DSRC_SCALARS);
    return;
  }
  struct scalar_fact_record *fv = &scalar_facts[num_scalar_facts++];
  fv->fact = SF_VIRT_KASLR_DISABLED;
  fv->value = 1;
  fv->conf = CONF_PARSED;
  fv->origin = ORIGIN_ARCH_SYNTH;
  struct scalar_fact_record *fp = &scalar_facts[num_scalar_facts++];
  fp->fact = SF_PHYS_KASLR_DISABLED;
  fp->value = 1;
  fp->conf = CONF_PARSED;
  fp->origin = ORIGIN_ARCH_SYNTH;
#endif
}

/* =========================================================================
 * Main
 * =========================================================================
 */
/* The view the options asked for. */
static struct kasld_view run_view(void) {
  const struct kasld_view view = {
      .format = out_format,
      .verbose = verbose,
      .quiet = quiet,
      .map = map_mode,
      .hardening = hardening_mode,
      .style = out_style,
  };
  return view;
}

/* What the options ask of the runner. */
static struct runner_options run_options(void) {
  const struct runner_options settings = {
      .workers = parallel_workers,
      .timeout_secs = component_timeout,
      .verbose = verbose,
      .narrate = verbose && plain_output(),
      .explain = explain_mode || out_format == OUT_JSON,
      .quiet = quiet,
      .style = out_style,
  };
  return settings;
}

/* Whether a view draws the hardening assessment. JSON always carries it; text
 * and markdown do where it was asked for. Building it resolves again for every
 * suggestion, so a run that would not draw it does not build it. */
static int draws_hardening(const struct kasld_view *view) {
  return view->format == OUT_JSON ||
         (view->hardening &&
          (view->format == OUT_TEXT || view->format == OUT_MARKDOWN));
}

#ifndef KASLD_TESTING

/* -------------------------------------------------------------------------
 * Argument parsing: table-driven.
 *
 * One row per option. The handler receives the value string for arg-bearing
 * options (NULL for flags) and returns 0 on success or non-zero (the desired
 * process exit code) on failure. The same table drives usage(): rows are
 * printed in registration order, grouped by `section` headings.
 * -------------------------------------------------------------------------
 */
/* Section id and heading in one list, so the two cannot disagree: usage()
 * walks 0..OPT_SECT__COUNT-1 and prints the heading the moment a section holds
 * an option, and a section carrying no heading would reach printf as a NULL.
 * Generating both from here makes that unreachable rather than merely
 * unobserved -- the enum and the table grow together or not at all. */
#define KASLD_OPT_SECTION_LIST(X)                                              \
  /* mutually-exclusive output formats */                                      \
  X(OPT_SECT_FORMAT, "Output format (mutually exclusive)")                     \
  /* output detail toggles */                                                  \
  X(OPT_SECT_DETAIL, "Output detail")                                          \
  /* component selection / scheduling */                                       \
  X(OPT_SECT_COMPONENT, "Component control")                                   \
  /* version, help */                                                          \
  X(OPT_SECT_MISC, "Misc")

enum opt_section {
#define X(name, title) name,
  KASLD_OPT_SECTION_LIST(X)
#undef X
  /* Sentinel. Must be last so iteration over 0..OPT_SECT__COUNT-1 covers every
   * section exactly once. */
  OPT_SECT__COUNT,
};

static const char *const opt_section_titles[OPT_SECT__COUNT] = {
#define X(name, title) [name] = title,
    KASLD_OPT_SECTION_LIST(X)
#undef X
};

/* Handlers. Each sets one or more globals, optionally consuming `val`. */

/* Take the format axis for `f`, or refuse if a different one already holds it.
 * Repeating the same flag is not a conflict -- it asks for what is already
 * set. Naming two formats is a usage error rather than a silent last-one-wins,
 * which is what the single axis makes expressible: the old booleans could not
 * tell "set twice" from "set once" after the fact. */
static int set_out_format(enum out_format f, const char *const *names) {
  if (out_format != OUT_TEXT && out_format != f) {
    fprintf(stderr, "conflicting output format flags: %s after %s; pick one\n",
            names[f], names[out_format]);
    return 2;
  }
  out_format = f;
  return 0;
}

static const char *const out_format_names[] = {
    "plain text", "--json", "--oneline", "--markdown", "--base"};

static int set_json(const char *val) {
  (void)val;
  return set_out_format(OUT_JSON, out_format_names);
}
static int set_oneline(const char *val) {
  (void)val;
  return set_out_format(OUT_ONELINE, out_format_names);
}
static int set_markdown(const char *val) {
  (void)val;
  return set_out_format(OUT_MARKDOWN, out_format_names);
}
static int set_base(const char *val) {
  (void)val;
  return set_out_format(OUT_BASE, out_format_names);
}
static int set_color(const char *val) {
  (void)val;
  out_style.color = 1;
  return 0;
}
static int set_ascii(const char *val) {
  (void)val;
  out_style.unicode = 0;
  return 0;
}
static int set_quiet(const char *val) {
  (void)val;
  quiet = 1;
  return 0;
}
static int set_verbose(const char *val) {
  (void)val;
  verbose = 1;
  return 0;
}
static int set_explain(const char *val) {
  (void)val;
  explain_mode = 1;
  verbose = 1; /* --explain implies --verbose */
  return 0;
}
static int set_fast(const char *val) {
  (void)val;
  fast_mode = 1;
  return 0;
}
static int set_workers(const char *val) {
  char *end;
  long n = strtol(val, &end, 10);
  if (*end != '\0' || n < 0 || n > 65535) {
    fprintf(stderr, "--workers must be a non-negative integer\n");
    return 2;
  }
  parallel_workers = (int)n;
  return 0;
}
static int set_experimental(const char *val) {
  (void)val;
  selection.experimental = 1;
  return 0;
}
static int set_skip(const char *val) {
  /* Comma-separated globs; multiple --skip flags accumulate. */
  char buf[1024];
  snprintf(buf, sizeof(buf), "%s", val);
  for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
    if (selection.n_skip < MAX_SKIP_PATTERNS) {
      char *pattern = selection.skip[selection.n_skip++];
      strncpy(pattern, tok, sizeof(selection.skip[0]) - 1);
      pattern[sizeof(selection.skip[0]) - 1] = '\0';
    }
  }
  return 0;
}
static int set_hardening(const char *val) {
  (void)val;
  hardening_mode = 1;
  return 0;
}
static int set_map(const char *val) {
  (void)val;
  map_mode = 1;
  return 0;
}
/* Sentinel handlers used by main() to detect early-exit flags after the
 * table walk; the actual --version/--help output is printed there so the
 * usage() helper still has access to `argv[0]` for the program name. */
static int wants_version;
static int wants_help;
static int set_want_version(const char *val) {
  (void)val;
  wants_version = 1;
  return 0;
}
static int set_want_help(const char *val) {
  (void)val;
  wants_help = 1;
  return 0;
}

struct opt {
  const char *short_name; /* "-j" or NULL */
  const char *long_name;  /* "--json" */
  int takes_arg;          /* 1 if a value follows */
  const char *arg_name;   /* display name in usage, e.g. "N" */
  enum opt_section section;
  int (*set)(const char *val); /* applies the option; returns exit code or 0 */
  const char *help; /* one-line description (printf-style %d/%s allowed) */
  /* Optional printf argument for `help` — only one slot, to keep the table
   * data-driven without resorting to varargs per row. NULL means no
   * substitution. */
  int help_arg_int;
  int help_has_int_arg;
};

/* The table. New flags: add a row here, nothing else changes. */
static const struct opt opts[] = {
    /* ── Output format (mutually exclusive) ──────────────────────────── */
    {"-j", "--json", 0, NULL, OPT_SECT_FORMAT, set_json,
     "Machine-readable JSON output", 0, 0},
    {"-1", "--oneline", 0, NULL, OPT_SECT_FORMAT, set_oneline,
     "Single-line summary output", 0, 0},
    {"-m", "--markdown", 0, NULL, OPT_SECT_FORMAT, set_markdown,
     "Markdown table output", 0, 0},
    {"-b", "--base", 0, NULL, OPT_SECT_FORMAT, set_base,
     "Best-guess kernel base as one bare address (may be wrong)", 0, 0},

    /* ── Output detail ───────────────────────────────────────────────── */
    {"-v", "--verbose", 0, NULL, OPT_SECT_DETAIL, set_verbose,
     "Show component output, KASLR analysis, address-space diagram", 0, 0},
    {"-e", "--explain", 0, NULL, OPT_SECT_DETAIL, set_explain,
     "Show technique explanations before each component (implies --verbose)", 0,
     0},
    {"-q", "--quiet", 0, NULL, OPT_SECT_DETAIL, set_quiet,
     "Suppress banner, progress, and warnings", 0, 0},
    {"-c", "--color", 0, NULL, OPT_SECT_DETAIL, set_color,
     "Colourize text output (auto for TTYs; honours NO_COLOR / CLICOLOR)", 0,
     0},
    {"-a", "--ascii", 0, NULL, OPT_SECT_DETAIL, set_ascii,
     "ASCII-only output: no Unicode glyphs or banner (auto in a non-UTF-8 "
     "locale)",
     0, 0},
    {"-H", "--hardening", 0, NULL, OPT_SECT_DETAIL, set_hardening,
     "Append the hardening assessment to text/markdown output", 0, 0},
    /* Long form only: -m is --markdown, and a -m/-M pair between two flags
     * that both reshape output is a shift-slip away from silently swapping a
     * diagram for a Markdown document. */
    {NULL, "--map", 0, NULL, OPT_SECT_DETAIL, set_map,
     "Draw the address-space diagram (implied by --verbose)", 0, 0},

    /* ── Component control ───────────────────────────────────────────── */
    {"-x", "--experimental", 0, NULL, OPT_SECT_COMPONENT, set_experimental,
     "Enable experimental components", 0, 0},
    {"-s", "--skip", 1, "PATTERN", OPT_SECT_COMPONENT, set_skip,
     "Skip matching components (glob, comma-separated; flag may repeat)", 0, 0},
    {"-t", "--timeout", 1, "N", OPT_SECT_COMPONENT, set_timeout,
     "Per-component timeout in seconds (default: %d)", DEFAULT_TIMEOUT_SECS, 1},
    {"-f", "--fast", 0, NULL, OPT_SECT_COMPONENT, set_fast,
     "Shortcut for a %ds per-component timeout (--timeout wins if both given)",
     FAST_TIMEOUT_SECS, 1},
    {"-w", "--workers", 1, "N", OPT_SECT_COMPONENT, set_workers,
     "Parallel component workers (default: nproc; 0 = sequential)", 0, 0},

    /* ── Misc ────────────────────────────────────────────────────────── */
    {"-V", "--version", 0, NULL, OPT_SECT_MISC, set_want_version,
     "Print version and exit", 0, 0},
    {"-h", "--help", 0, NULL, OPT_SECT_MISC, set_want_help, "Show this help", 0,
     0},
};
static const int n_opts = (int)(sizeof(opts) / sizeof(opts[0]));

/* Render one section's worth of rows. `col` is the left-column width for
 * the "  -x, --long ARG  " prefix; computed once before the first section
 * so columns align across sections. */
static void usage_print_section(enum opt_section sect, int col) {
  int printed_heading = 0;
  for (int i = 0; i < n_opts; i++) {
    const struct opt *o = &opts[i];
    if (o->section != sect)
      continue;
    if (!printed_heading) {
      printf("%s:\n", opt_section_titles[sect]);
      printed_heading = 1;
    }
    char prefix[64];
    /* A long-only option has no short_name; indent its long form to the column
     * the long forms occupy so the list stays aligned. */
    if (!o->short_name)
      snprintf(prefix, sizeof(prefix), "      %s%s%s", o->long_name,
               o->arg_name ? " " : "", o->arg_name ? o->arg_name : "");
    else if (o->arg_name)
      snprintf(prefix, sizeof(prefix), "  %s, %s %s", o->short_name,
               o->long_name, o->arg_name);
    else
      snprintf(prefix, sizeof(prefix), "  %s, %s", o->short_name, o->long_name);
    if (o->help_has_int_arg) {
      printf("%-*s  " /*help*/, col, prefix);
      /* The one format in this program that is not a literal at its call. Every
       * o->help is a literal in the option table, and help_has_int_arg marks
       * the entries carrying the single %d that help_arg_int fills, so the
       * pairing is fixed at compile time -- just not where the compiler can see
       * it. Scoped to this call so the check stays live everywhere else. */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
      printf(o->help, o->help_arg_int);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
      printf("\n");
    } else
      printf("%-*s  %s\n", col, prefix, o->help);
  }
  printf("\n");
}

static void usage(const char *progname) {
  /* Compute the longest "  -x, --long ARG" prefix so all sections share
   * one description column. */
  int col = 0;
  for (int i = 0; i < n_opts; i++) {
    /* short_name is NULL for a long-only option (see the struct comment); it
     * occupies the same indent width its "-x, " prefix would have. */
    int len = (int)strlen("  ") +
              (opts[i].short_name
                   ? (int)strlen(opts[i].short_name) + (int)strlen(", ")
                   : (int)strlen("    ")) +
              (int)strlen(opts[i].long_name);
    if (opts[i].arg_name)
      len += 1 + (int)strlen(opts[i].arg_name);
    if (len > col)
      col = len;
  }
  printf("Usage: %s [OPTIONS]\n\n", progname);
  for (int s = 0; s < OPT_SECT__COUNT; s++)
    usage_print_section((enum opt_section)s, col);
  printf("Short flags may be combined: -fq is -f -q. A value-taking flag "
         "(-s/-t/-w)\nmay appear only last, taking the next argument.\n");
}

/* Look up an option by its short or long name. Returns NULL if no match. */
static const struct opt *opt_find(const char *arg) {
  for (int i = 0; i < n_opts; i++) {
    if ((opts[i].short_name && strcmp(arg, opts[i].short_name) == 0) ||
        (opts[i].long_name && strcmp(arg, opts[i].long_name) == 0))
      return &opts[i];
  }
  return NULL;
}

/* Apply option `o`, consuming argv[*i + 1] as its value if it takes one (and
 * advancing *i past it). Returns the handler's exit code (0 = ok), or 2 if a
 * value-taking option is missing its value. Shared by the whole-token and the
 * combined-short-flag paths in main(). */
static int apply_opt(const struct opt *o, int *i, int argc, char *argv[]) {
  const char *val = NULL;
  if (o->takes_arg) {
    if (*i + 1 >= argc) {
      fprintf(stderr, "%s requires a value\n", o->long_name);
      return 2;
    }
    val = argv[++(*i)];
  }
  return o->set(val);
}

/* Abnormal-termination reports.
 *
 * Name the components that did not reap normally, so a run carrying a kill or
 * a fault is distinguishable from a clean one in the report itself rather than
 * only in the run narration the progress bar scrolls past. Silent when every
 * component was reaped normally. Names beyond the first three fold into a
 * count, the same way leak provenance does.
 *
 * Subdued rather than coloured as a caution: neither ending costs soundness,
 * only coverage. Only whole lines a component emitted before it died are read,
 * so one that ends early contributes fewer observations and the resolved
 * windows come back wider -- never wrong. A warning colour here would rank a
 * note about this tool's own run alongside the findings, and imply the values
 * above it are suspect. */
#define OUTCOME_NAMES_SHOWN 3

/* Collect the names of components that reached `want`, up to `max` of them.
 * Returns the total, which may exceed what was stored. A caller wanting only
 * the total passes a `max` of 0, and `names` is then never written. */
static int collect_outcome_names(enum component_outcome want,
                                 const char **names, int max, int *shown) {
  const struct component_log *logs = component_logs();
  int n = 0;
  *shown = 0;
  for (int i = 0; i < component_count(); i++) {
    if (!logs[i].ran || logs[i].outcome != want)
      continue;
    if (*shown < max)
      names[(*shown)++] = logs[i].name;
    n++;
  }
  return n;
}

/* Print the trailing "(a, b, c, +N more)" once the sentence before it is
 * written. */
static void print_outcome_names(const char **names, int shown, int n) {
  for (int i = 0; i < shown; i++)
    printf("%s%s", i ? ", " : "", names[i]);
  if (n > shown)
    printf(", +%d more", n - shown);
  printf(")%s\n", c(C_RESET));
}

/* Components the orchestrator killed for outrunning the timeout. */
/* Returns whether anything was reported, so the caller can space the block
 * without emitting a separator for a report that is not there. */
static int report_killed_components(void) {
  const char *names[OUTCOME_NAMES_SHOWN];
  int shown, n = collect_outcome_names(OUTCOME_TIMEOUT, names,
                                       OUTCOME_NAMES_SHOWN, &shown);
  if (n == 0)
    return 0;

  printf("%s%d component%s timed out after %ds and %s killed (", c(C_DIM), n,
         n == 1 ? "" : "s", component_timeout, n == 1 ? "was" : "were");
  print_outcome_names(names, shown, n);
  return 1;
}

/* Components that died on a signal. Named rather than left to the tally
 * because a fault is reproducible: which component died is the whole of the
 * report. */
static int report_crashed_components(void) {
  const char *names[OUTCOME_NAMES_SHOWN];
  int shown, n = collect_outcome_names(OUTCOME_CRASHED, names,
                                       OUTCOME_NAMES_SHOWN, &shown);
  if (n == 0)
    return 0;

  printf("%s%d component%s died on a signal (", c(C_DIM), n, n == 1 ? "" : "s");
  print_outcome_names(names, shown, n);
  return 1;
}

/* Components whose execve never succeeded. Counted rather than named: a failed
 * exec is a property of the host, so it takes every component identically and
 * the list would be the whole set. What the reader needs is that the run had
 * nothing to work from — the windows below are this architecture's defaults,
 * not a measurement — and the count says exactly that. */
static int report_not_started_components(void) {
  int shown;
  int n = collect_outcome_names(OUTCOME_NOT_STARTED, NULL, 0, &shown);
  if (n == 0)
    return 0;

  /* Measured against the components that were GOING to run, not against every
   * one discovered: a filter excludes some on most hosts, so comparing with the
   * discovered total withholds the sentence in exactly the run that needs it.
   */
  printf("%s%d component%s could not be started%s%s\n", c(C_DIM), n,
         n == 1 ? "" : "s",
         n == components_due() ? "; the windows below rest on no evidence" : "",
         c(C_RESET));
  return 1;
}

/* Resolve what the components stated, build the report from it and hand that to
 * the renderer. The one place any of the three is asked for: the renderer reads
 * a finished report, and what builds the report takes the resolutions as they
 * are. */
static int emit_summary(void) {
  /* Static for their size. */
  static struct kasld_report report;
  static struct kasld_report_components component_section;
  static struct kasld_report_discards discards;
  static struct hardening_report hardening;
  static struct kasld_memmap map;
  const struct kasld_view view = run_view();
  struct kasld_resolutions resolved;

  order_scalar_facts();
  kasld_resolve_evidence(&resolved);
  const struct kasld_module_band modules = kasld_module_band_of(&resolved);
  kasld_report_resolution_build(&resolved, &modules, &report);

  kasld_report_facts_build(kasld_env.have_uts ? kasld_env.uts.machine : NULL,
                           &modules, &report.facts);
  kasld_report_components_build(component_logs(), component_count(),
                                scalar_facts, num_scalar_facts,
                                &component_section);
  report.components = &component_section;
  kasld_report_discards_build(&discards);
  report.discards = &discards;
  report.environment = &kasld_env;
  kasld_memmap_build(&report, &map);
  report.map = &map;
  if (draws_hardening(&view)) {
    kasld_report_hardening_build(&report, kasld_project_posture, &hardening);
    report.hardening = &hardening;
  }

  if (verbose && plain_output())
    render_diagnostics(&resolved.guaranteed, &resolved.likely, &discards);
  /* Every constraint, which is more than --verbose is asked for. */
  if (kasld_env_enabled("KASLD_DEBUG_CONSTRAINTS"))
    render_constraints(&resolved.guaranteed);
  return render_summary(&report, &view);
}

/* The exit status of a run that printed something: `status`, or 2 where the
 * output did not all reach stdout. The stream reports a failed write only when
 * asked, and without that a report cut short by a full disk passes for a whole
 * one. A write that failed earlier leaves no errno to name by now. */
static int finish_output(int status) {
  errno = 0;
  if (fflush(stdout) == 0 && !ferror(stdout))
    return status;
  int err = errno;
  fprintf(stderr, "error: could not write the output%s%s\n", err ? ": " : "",
          err ? strerror(err) : "");
  return 2;
}

/* -------------------------------------------------------------------------
 * The steps of a run, in the order main() takes them
 * -------------------------------------------------------------------------
 */

/* Run the one component `argv` names and return its status. The components are
 * linked in rather than sitting in a directory, so a component runs by this
 * binary re-executing itself with the name.
 *
 * A name the table does not carry is a usage error, never a fall-through to a
 * normal run: a fall-through turns one wrong name into a nested scan per child
 * rather than into a message. */
static int run_component_child(int argc, char *argv[]) {
  if (argc < 3) {
    fprintf(stderr, "error: --run-component needs a component name\n");
    return 2;
  }
  for (int i = 0; i < kasld_builtin_component_count; i++)
    if (strcmp(kasld_builtin_components[i].name, argv[2]) == 0)
      return kasld_builtin_components[i].entry(argc - 2, argv + 2);
  fprintf(stderr, "error: no such component: %s\n", argv[2]);
  return 2;
}

/* One worker per processor online, where --workers does not say. */
static int default_workers(void) {
  const long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  return ncpu > 1 ? (int)ncpu : 4;
}

/* Whether the locale can draw the banner and the check, cross and arrow
 * glyphs. A non-UTF-8 one (C/POSIX, or a legacy 8-bit terminal) cannot, so the
 * output falls back to ASCII. --ascii forces that regardless of locale (e.g. a
 * screen reader on a UTF-8 system). The machine formats (-j/-1) carry no glyphs
 * and are unaffected. */
static int locale_draws_glyphs(void) {
  const char *cs = nl_langinfo(CODESET);
  return cs && (strstr(cs, "UTF-8") || strstr(cs, "UTF8"));
}

/* Apply a bundle of short flags, argv[*i]: "-fq" is "-f" "-q". A value-taking
 * flag (-s/-t/-w) may appear only as the last, taking the next argument, which
 * moves *i past it. Returns 0, or the status to exit with. */
static int apply_bundle(int *i, int argc, char *argv[]) {
  const char *const arg = argv[*i];

  for (int k = 1; arg[k] != '\0'; k++) {
    const char sh[3] = {'-', arg[k], '\0'};
    const struct opt *o = opt_find(sh);
    int rc;
    if (!o) {
      fprintf(stderr, "unknown option: -%c (in '%s')\n", arg[k], arg);
      usage(argv[0]);
      return 2;
    }
    if (o->takes_arg && arg[k + 1] != '\0') {
      fprintf(stderr, "-%c takes a value, so it must be last in '%s'\n", arg[k],
              arg);
      usage(argv[0]);
      return 2;
    }
    rc = apply_opt(o, i, argc, argv);
    if (rc != 0)
      return rc;
  }
  return 0;
}

/* Apply every option given, each through its row in the table. An early-exit
 * option (--version, --help) only sets a sentinel, which main() asks for once
 * the rest have been read. Returns 0, or the status to exit with. */
static int parse_options(int argc, char *argv[]) {
  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    const struct opt *o = opt_find(arg);
    int rc;
    if (o) {
      rc = apply_opt(o, &i, argc, argv);
    } else if (arg[0] == '-' && arg[1] != '-' && arg[1] != '\0' &&
               arg[2] != '\0') {
      /* A single-dash token of length >= 3 that did not match as a whole: long
       * options and two-character short flags took the branch above. */
      rc = apply_bundle(&i, argc, argv);
    } else {
      fprintf(stderr, "unknown option: %s\n", arg);
      usage(argv[0]);
      rc = 2;
    }
    if (rc != 0)
      return rc;
  }
  return 0;
}

/* Whether text output is coloured, where `asked` is --color. The machine
 * formats never are. Precedence, highest first:
 *   --color / CLICOLOR_FORCE (non-empty, != "0"): force on. An explicit
 *     request is deliberate intent, so it beats NO_COLOR.
 *   NO_COLOR present (any value, incl. empty): off (https://no-color.org).
 *   CLICOLOR=0: off (BSD convention).
 *   otherwise: on when stdout is a TTY. */
static int color_wanted(int asked) {
  const char *force = getenv("CLICOLOR_FORCE");
  const char *clicolor = getenv("CLICOLOR");

  if (asked || (force && force[0] && strcmp(force, "0") != 0))
    return 1;
  if (getenv("NO_COLOR") != NULL)
    return 0;
  if (clicolor && strcmp(clicolor, "0") == 0)
    return 0;
  return isatty(STDOUT_FILENO);
}

/* The caveats the environment puts on the answer. On stderr, which keeps them
 * out of the document on stdout, and printed even under --quiet: that
 * suppresses progress noise and not a caveat on the answer. */
static void warn_about_settings(void) {
  const char *rel = getenv("KASLD_UNAME_RELEASE");

  /* A privilege-gaining exec had its KASLD_* settings dropped before main()
   * ran. Nothing else in the run says so, and the difference is not cosmetic:
   * a discarded KASLD_SYSROOT means the readout describes this machine rather
   * than the captured tree the caller named.
   *
   * Unconditional because the variables are gone by the time this could ask
   * which of them were set. */
  if (kasld_exec_gained_privilege())
    fprintf(stderr,
            "warning: elevated privileges (set-uid, set-gid or file "
            "capabilities); KASLD_* environment settings are not honoured, so "
            "this readout describes the local system\n");

  /* The report presents an unidentified capture's kernel as unknown, which is
   * correct but silent: a reader sees an absence without learning that the
   * capture caused it, or that supplying the release would fill it in. */
  if (!kasld_uname_describes_target()) {
    fprintf(stderr, "warning: the captured tree states no kernel identity "
                    "(/proc/version absent or unparseable)\n");
    if (rel && *rel)
      fprintf(stderr, "  the release comes from KASLD_UNAME_RELEASE; the "
                      "version stays unknown, so build-keyed lookups cannot "
                      "match\n");
    else
      fprintf(stderr,
              "  hint:  set KASLD_UNAME_RELEASE to the captured release\n");
  }

  /* The release override names the kernel a capture came from, so with no
   * capture there is nothing for it to name and it is ignored. Said out loud
   * for the same reason as the caveat above: honouring it labels a scan of the
   * running system with a kernel that system is not running, and ignoring it
   * without a word leaves a caller believing the label it asked for is the one
   * on the report. */
  if (kasld_fact_source() == KASLD_FACTS_LIVE && rel && *rel)
    fprintf(stderr,
            "warning: KASLD_UNAME_RELEASE is set without KASLD_SYSROOT; the "
            "facts come from the running kernel, which uname(2) already "
            "names, so the release is ignored\n");
}

/* Warn where the running kernel is not of the architecture this build models.
 *
 * The layout model comes from THIS binary's architecture, so if the facts
 * describe another machine every window resolved from them describes an address
 * space that does not exist. One machine name answers both halves of that -- a
 * foreign architecture and a foreign address width -- because a name states
 * both.
 *
 * It warns rather than declining. A wrong answer here would otherwise disable
 * the tool on a machine it models, with no way past it, and that is a worse
 * failure than the wrong window it prevents. */
static void warn_of_foreign_kernel(void) {
  if (kasld_fact_source() != KASLD_FACTS_LIVE)
    return;

  /* PER_LINUX32 makes uname answer with the architecture's COMPAT_UTS_MACHINE
   * rather than the kernel's own — i686 on x86_64, armv8l on arm64, mips on
   * mips64 — and it is the TASK's personality that decides, not the binary's
   * width, so a 64-bit run under setarch(8) or inside a linux32 chroot is
   * told a 32-bit name. Nothing distinguishes the two there: a genuine
   * 32-bit kernel defines no COMPAT_UTS_MACHINE, so it reports that same
   * name for itself, and the field describes a persona rather than a kernel.
   * The run is left alone rather than warned about wrongly, and the width
   * this otherwise catches goes unchecked with it. Querying costs nothing and
   * changes nothing: the kernel returns the current value for 0xffffffff and
   * sets none. */
  int persona = personality(0xffffffffUL);
  struct utsname u;

  if ((persona == -1 || (persona & PER_MASK) != PER_LINUX32) &&
      uname(&u) == 0 && u.machine[0] && !KASLD_UNAME_IS_OURS(u.machine)) {
    fprintf(stderr, "[!] this build models %s; this kernel reports %s\n",
            KASLD_ARCH_NAME, u.machine);
    fprintf(stderr,
            "[!] every address below describes the wrong machine; "
            "run the build for %s\n",
            u.machine);
  }
}

/* Settle which of the discovered components run. */
static void choose_components(void) {
  /* -x reaches the components it forks through the environment, so the
   * decision is published before the filter reads it and before any child
   * inherits it. */
  if (selection.experimental)
    setenv("KASLD_EXPERIMENTAL", "1", 1);
  select_components(&selection);

  /* Verbose: name every component that will not run, and why. */
  if (verbose && plain_output()) {
    for (int i = 0; i < component_count(); i++) {
      const struct component *held = component_at(i);
      if (held->exclusion == CEX_NONE)
        continue;
      printf("[.] skipping %s (%s)\n", held->name,
             exclusion_reason(held->exclusion));
    }
  }
}

/* Tool and target header, and what is about to run. Printed before the first
 * component so the reader knows what is running and against what host before
 * the progress bar starts (header → work → results). The readout that follows
 * the progress bar omits this block; see render_readout(). */
static void print_run_header(void) {
  const int due = components_due();

  printf("%sKASLD %s%s  --  Kernel Address Space Layout Derandomization\n",
         c(C_BOLD), VERSION, c(C_RESET));
  const char *replayed =
      kasld_fact_source() == KASLD_FACTS_CAPTURE ? " (replayed capture)" : "";
  struct utsname u;
  if (kasld_uname(&u) == 0)
    printf("%sTarget: %s / %s%s%s\n", c(C_DIM), u.machine, u.release, replayed,
           c(C_RESET));
  printf("\n");

  progress_begin(due > 0 ? due : component_count(), &out_style);
  char why[160];
  exclusion_summary(why, sizeof(why));
  /* "N of M" rather than a bare N: the counts in the parenthetical are
   * excluded from N, so a bare count reads either way. */
  if (due == 0)
    /* Every discovered component was held back, so the result below is the
     * engine's leak-free structural inference rather than a scan. The
     * parenthetical names which filters emptied the set: the three causes
     * need different responses. A component directory that is missing or
     * empty cannot reach here -- discover_components() fails the run before
     * any output. */
    printf("Structural baseline: no components ran%s%s%s\n", why[0] ? " (" : "",
           why, why[0] ? ")" : "");
  else if (why[0])
    printf("Running %d of %d components (%s)...\n", due, component_count(),
           why);
  else
    printf("Running %d components...\n", due);
  fflush(stdout);
}

/* What the run narration ends with, and which components did not reap normally.
 *
 * One blank separates the narration from what follows it. The reports are
 * usually absent, and bracketing them with a separator each printed two blank
 * lines whenever they were -- the trailing one belongs to the reports, not to
 * the gap. */
static void print_run_endings(void) {
  int reported;
  progress_finish();
  printf("\n");
  reported = report_killed_components();
  reported |= report_crashed_components();
  reported |= report_not_started_components();
  if (reported)
    printf("\n");
}

/* Whether components were due to run and none of them ever started. The windows
 * are the architecture's defaults then rather than a measurement, so the run is
 * not the "no leak produced a result" of exit 1. */
static int none_started(void) {
  const int due = components_due();
  int shown;
  return due > 0 &&
         collect_outcome_names(OUTCOME_NOT_STARTED, NULL, 0, &shown) == due;
}

/* The status of a run that was a valid scan: 0 where it found what was asked
 * for, 1 where it did not.
 *
 * --base is the one mode whose status answers the question its output answers.
 * Everywhere else the status reports whether any component emitted an address,
 * which is a different question from whether a base resolved: num_results
 * counts address results only, so a run can carry a hundred of them and no
 * base, and a base can be pinned from scalar facts and rules with no address
 * result behind it. Inheriting that here would let `BASE=$(kasld --base)` hand
 * an empty string to a caller that believed it had succeeded. Exit 1 keeps its
 * band -- 0 and 1 both mean the scan is valid -- narrowed in this mode from "no
 * leak produced a result" to "no single base". */
static int scan_status(int printed_base) {
  if (out_format == OUT_BASE)
    return printed_base ? 0 : 1;
  return num_results > 0 ? 0 : 1;
}

int main(int argc, char *argv[]) {
  int rc, printed_base;

  /* Answered FIRST, before any of the initialisation below: a component child
   * that ran orchestrator startup would read the host it is about to measure,
   * which is the worst case for the timing techniques. */
  if (argc > 1 && strcmp(argv[1], "--run-component") == 0)
    return run_component_child(argc, argv);

  /* Statics start zeroed, so this is a no-op for the process that runs once.
   * It is here so the ledger's lifetime is stated rather than inherited from
   * BSS, which is what a test driving several runs in one process relies on. */
  kasld_discard_reset();

  /* What the options may override. */
  parallel_workers = default_workers();
  setlocale(LC_CTYPE, "");
  out_style.unicode = locale_draws_glyphs();

  rc = parse_options(argc, argv);
  if (rc != 0)
    return rc;
  if (wants_version) {
    printf("kasld %s\n", VERSION);
    return finish_output(0);
  }
  if (wants_help) {
    usage(argv[0]);
    return finish_output(0);
  }

  /* Ensure line-buffered stdout so output appears in real-time */
  setvbuf(stdout, NULL, _IOLBF, 0);
  if (plain_output())
    out_style.color = color_wanted(out_style.color);
  apply_fast_timeout();

  /* The short form of the text output: a header, a progress bar, and then the
   * readout. */
  const int short_form = !quiet && !verbose && plain_output();
  const struct runner_options settings = run_options();

  warn_about_settings();

  /* Take the environment before anything else looks at the system: every
   * format's readout, the "KASLR disabled" branch and the hardening advisor
   * read it, and the advisor weighs a component's denial against the settings
   * that were in force while that component ran. Taken here, they were.
   *
   * The banner and the system-config block live behind --verbose (or
   * --hardening, which consumes the same state in its own report); the default
   * text mode renders a tight readout instead. Both render the snapshot. */
  kasld_env_snapshot(&kasld_env);
  if (verbose && !quiet && plain_output()) {
    render_banner(&kasld_env, &out_style);
    render_system_config(&kasld_env, kasld_fact_source() == KASLD_FACTS_CAPTURE,
                         &out_style);
  }
  warn_of_foreign_kernel();

  if (discover_components() < 0)
    return 2;
  choose_components();
  if (short_form)
    print_run_header();

  /* Before the first component: what the arch settles at compile time goes in
   * while the table is empty and cannot be crowded out of it. */
  seed_arch_kaslr_facts();
  run_components(&settings);
  if (short_form)
    print_run_endings();

  /* The KASLR default-window analysis and, with -H, the hardening assessment
   * are meaningful even with zero leaks — a hardened host that yields nothing
   * is the success case, not an error — so every format renders the summary.
   * The exit code still distinguishes "found leaks" (0) from "none" (1). */
  printed_base = emit_summary();
  if (none_started()) {
    fprintf(stderr, "error: no component could be started\n");
    return 2;
  }
  return finish_output(scan_status(printed_base));
}
#endif /* !KASLD_TESTING */
