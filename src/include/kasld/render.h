// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the render layer draws for the program: the report in the format asked
// for, and what the text output says of the run while it happens. Everything
// stated is handed in, so drawing never triggers inference and reads nothing of
// the host.
//
// The helpers the formats share among themselves are in
// kasld/render_internal.h.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_RENDER_H
#define KASLD_RENDER_H

#include "component_log.h"
#include "environment.h"
#include "style.h"

#ifndef VERSION
#define VERSION "unknown"
#endif

/* The output format. One axis carrying one value, because the formats are
 * alternatives: as three independent booleans every setter had to clear its
 * siblings and every reader had to test all of them, so the invariant that
 * exactly one is set lived in the setters rather than in the type, and a
 * fourth format would have made it six pairwise cases. OUT_TEXT is the zero
 * value, so an unset format is plain text. */
enum out_format {
  OUT_TEXT = 0,
  OUT_JSON,
  OUT_ONELINE,
  OUT_MARKDOWN,
  OUT_BASE, /* --base: the bare address, nothing else */
};

/* How the reader asked for the report to be shown: the format, and how much of
 * the report it states. Handed to the renderer, so a format reads none of the
 * run's own state. */
struct kasld_view {
  enum out_format format;
  int verbose;   /* every record and disposition, not the short form */
  int quiet;     /* no word of how the components fared */
  int map;       /* the address-space map, which `verbose` also draws */
  int hardening; /* the hardening assessment */
  struct kasld_style style;
};

struct kasld_report; /* kasld/report.h; a pointer is all this needs */

/* Pure consumer: render an already-built report. Everything it states was
 * resolved before the call, so drawing never triggers inference.
 *
 * Renders in the format `view` names. Returns 1 only in OUT_BASE mode and only
 * when an address was printed, so --base's exit status comes from the same act
 * that produced the output rather than from a second test of the model. Every
 * other format returns 0, having nothing to say about the status. */
int render_summary(const struct kasld_report *rep,
                   const struct kasld_view *view);

/* The -v flow's opening blocks, rendered from the environment snapshot: the
 * tool banner, then the hardening settings, confinement and source
 * readability of the vantage the analysis ran from. */
void render_banner(const struct kasld_environment *env,
                   const struct kasld_style *st);
void render_system_config(const struct kasld_environment *env, int replay,
                          const struct kasld_style *st);

/* What the text output says of the run itself. Defined in
 * src/render/narration.c.
 *
 * The short form's opening: the tool, the target, and what is about to run.
 * `count` is how many components each exclusion holds back, those going to run
 * being under CEX_NONE. */
void render_run_header(const struct kasld_environment *env, int replay,
                       const int count[CEX__COUNT],
                       const struct kasld_style *st);
/* The -v flow's line for one component that will not run. */
void render_held_back(const char *name, enum component_exclusion why);
/* The -v flow's block for one component as it runs: its heading, with the
 * explanation where there is one, then each line it prints, then the gap after
 * it. */
void render_component_begin(const char *name, const char *method,
                            const char *explain, const struct kasld_style *st);
void render_component_line(const char *text);
void render_component_end(void);
/* The short form's close, once every component has ended: how many were killed
 * after `timeout_secs`, died, or never started, from the execution log. */
void render_run_endings(const struct component_log *logs, int n_logs,
                        int timeout_secs, const struct kasld_style *st);

/* The -v flow's account of the evidence, on stderr: the constraints each
 * resolution refused, how many sources stand behind each quantity in the
 * guaranteed one, and what the run discarded. Defined in
 * src/render/diagnostics.c. */
struct kasld_resolution_view;
struct kasld_report_discards;
void render_diagnostics(const struct kasld_resolution_view *guaranteed,
                        const struct kasld_resolution_view *likely,
                        const struct kasld_report_discards *discards);
/* Every constraint of one resolution, on stderr: what each source bounds, and
 * whether it was refused. The way to see which rule pins a quantity's edge. */
void render_constraints(const struct kasld_resolution_view *v);

#endif /* KASLD_RENDER_H */
