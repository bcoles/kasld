// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Render-layer cross-file glue. Used to share helpers between the
// per-output-mode files (src/render/*.c) and the dispatcher (src/render.c).
// Public consumers of the render layer use only `render_summary()` from
// kasld/internal.h — this header is internal to the renderer.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_RENDER_INTERNAL_H
#define KASLD_RENDER_INTERNAL_H

#include "internal.h"
#include "section_query.h"

#include <stddef.h>

/* -------------------------------------------------------------------------
 * Shared formatting helpers — defined in src/render.c.
 * -------------------------------------------------------------------------
 */
const char *human_size(unsigned long bytes, char *buf, size_t bufsz);

/* Phys/virt text-base coupling, in one phrase shared by every renderer so the
 * classification never drifts between formats. On coupled arches a physical
 * leak reveals the virtual text base; on decoupled arches they randomize
 * independently. */
static inline const char *kasld_coupling_descr(void) {
  return TEXT_TRACKS_DIRECTMAP
             ? "physical and virtual text move together (coupled)"
             : "physical and virtual text randomize independently";
}

const char *kasld_oracle_status_name(enum oracle_access a);
const char *kasld_oracle_answer(enum oracle_access a);

/* Display heading for a (type, section) bucket. NULL for metadata-only
 * sections (e.g. "pageoffset") that have no leak-group view. */
const char *section_display_name(enum kasld_addr_type type,
                                 const char *section);

/* Display heading for one region's group within a section: the section's own,
 * except where the region is a distinct mapping the section's name would
 * misstate. REGION_UNKNOWN asks for the whole section. */
const char *group_display_name(enum kasld_addr_type type, const char *section,
                               enum kasld_region region);

/* JSON string escaper — used by json.c and hardening.c. */
void json_print_escaped(const char *s);

/* The component tally as one unstyled phrase: "Components: 9 total, 3
 * succeeded, ...". An outcome nothing ended in is left out. */
struct component_stats;
void render_component_tally(const struct component_stats *st);

/* The components that said KASLR is off without proving it, by name, separated
 * by commas. */
struct kasld_report_components;
void render_likely_off_by(const struct kasld_report_components *ran);

/* Canonical section iteration order (NULL-terminated), shared by all modes. */
extern const char *const kasld_render_sections[];

/* -------------------------------------------------------------------------
 * Per-mode entry points — each is defined in one src/render/<mode>.c file.
 * render_summary() in render.c dispatches to these based on the output flags.
 * -------------------------------------------------------------------------
 */
void render_text(const struct kasld_report *rep, const struct kasld_view *view);
void render_json(const struct kasld_report *rep, const struct kasld_view *view);
void render_oneline(const struct kasld_report *rep);
void render_markdown(const struct kasld_report *rep,
                     const struct kasld_view *view);
/* Prints one quantity read from the report, and returns whether it printed,
 * which is what --base's exit status is derived from. */
int render_base(const struct kasld_report *rep);

/* The compile-time default as a remark on the resolved image base, or NULL when
 * there is nothing to say. Shared by every format that reports a base with no
 * slide, so the same bounds always produce the same sentence. Defined in
 * src/render.c. */
const char *default_base_remark(unsigned long def, unsigned long lo,
                                unsigned long hi, const char *addr_text,
                                char *buf, size_t bufsz);

/* Size with the trailing ".0" trimmed: a slot pitch is exact by construction,
 * so the decimal is noise. Shared by every format that prints a grid. */
const char *kasld_grain(unsigned long align, char *buf, size_t sz);

/* The address vocabulary the readout and the map share instead of keeping one
 * each: un-padded right-aligned hex, sized to the widest address a column
 * actually draws. Two blocks rendering the same address two ways is a
 * difference a reader reads as meaning. */
int readout_hex_digits(unsigned long v);

/* A decimal with thousands separators, for human-facing formats only. One
 * rendering of a number, so the same figure does not appear grouped in one
 * block and undivided in another a few lines below it.
 *
 * Callers size their buffer with KASLD_DECIMAL_MAX rather than a literal: the
 * renderer falls back to ungrouped digits where it is handed less, and
 * truncates where even those do not fit, so an under-sized buffer states a
 * WRONG count in a column whose whole worth is exactness. Naming the size here
 * is what keeps the right one the easiest to write. */
#define KASLD_DECIMAL_MAX 28 /* 20 digits + 6 separators + NUL */
const char *kasld_decimal(unsigned long v, char *buf, size_t sz);

/* Report-model types used by the prototypes below; the full definitions live in
 * kasld/report.h, which the renderers include directly. */
struct kasld_report;
struct kasld_report_quantity;
struct kasld_report_window;

/* The denominator a residual is stated against, as a raw count. One definition,
 * because three formats stating "N of M" against different M is a difference a
 * reader reads as disagreement about the target. */
unsigned long kasld_entropy_top(const struct kasld_report_quantity *it);
/* The same baseline, withheld where it is below the count it would be stated
 * against. Every format publishing a count beside a baseline uses this. */
unsigned long kasld_entropy_baseline(const struct kasld_report_quantity *it,
                                     const struct kasld_report_window *w);
/* The same, in bits, which is the form the readout's entropy line states. */
int kasld_entropy_baseline_bits(const struct kasld_report_quantity *it,
                                const struct kasld_report_window *w);

/* Residual entropy in bits, against the baseline where one is modelled. One
 * definition, because the shape of the phrase is a claim: a bare "N bits"
 * states that no baseline exists, and a missing "~" states that ceil(log2)
 * rounded nothing. A format that composes its own is a format that can assert
 * either of those by accident. */
const char *kasld_entropy_phrase(int bits, int bits_top,
                                 unsigned long candidates, unsigned long top,
                                 char *buf, size_t bufsz);
const char *readout_addr(unsigned long v, int digits, char *buf, size_t sz);

/* The two grades, and the displacement note a concrete base carries. Shared
 * vocabulary: every format states the same word for the same claim. */
#define GRADE_LIKELY "likely"
#define GRADE_GUARANTEED "guaranteed"
const char *readout_slide(long slide, int likely, char *buf, size_t sz);

/* Whether a window states a single address rather than a range. */
int window_names_one(const struct kasld_report_window *w);

/* The resolved image base and how far it is proven: the opening claim of the
 * two human views. VERDICT_NONE where no resolution admits a single address,
 * which is a state to state rather than a line to omit.
 *
 * One axis rather than a value beside a grade flag. The three states are
 * alternatives, and a format holding them as two fields can pair "no value"
 * with "guaranteed". The value comes from kasld_report_value() and the grade
 * from whether the guaranteed window names it, so the line states the base
 * --base prints and grades it as json's `speculative` does. */
enum base_verdict {
  VERDICT_NONE = 0,
  VERDICT_GUARANTEED,
  VERDICT_LIKELY,
};
enum base_verdict render_base_verdict(unsigned long *out);

/* The Layout table's rows, built once in render.c and rendered per format. */
#define LAYOUT_COLS 5
#define LAYOUT_CELL 72
/* Every quantity at both grades, which is the most a run can state. */
#define LAYOUT_MAX_ROWS (2 * Q__COUNT)
struct layout_row {
  char cell[LAYOUT_COLS][LAYOUT_CELL];
  /* The range's parts, kept alongside the composed cell so a format that
   * aligns columns can re-compose with its own padding. Addresses are never
   * zero-padded -- a 16 MiB physical address must not wear the costume of a
   * 64-bit kernel pointer -- so alignment is done with spaces or not at all. */
  unsigned long lo, hi;
  /* Which of the two the row actually states. Carried rather than read off the
   * value, because zero is a real edge on some quantities and the absence of an
   * edge on others, and a format that tells them apart by truthiness renders a
   * base pinned at zero as though nothing were known about it. */
  int has_lo, has_hi;
  /* The counts behind cell[3], kept so a format that presents rows in a shape
   * other than the table (the static-posture block) need not re-derive them
   * from the summary -- which is how a renderer ends up deciding for itself
   * which quantities exist. The model carries values; each format does its own
   * formatting. */
  unsigned long slots, top;
  unsigned long align;
  /* Whether `align` is the grain or a floor under it. A floor makes the row's
   * candidate count a ceiling: a coarser true alignment admits fewer. */
  int align_exact;
  char note[32];
  int dim; /* nothing bounded: the row recedes */
  /* The row's window names ONE address rather than a span.
   *
   * Grade-free on purpose. The readout's emphasis encodes two independent
   * things -- weight says a row names a single address, hue says it is
   * unproven -- and a flag carrying both would entangle them where it is set
   * while they still read as orthogonal where they are drawn. The name states
   * the test it performs, so it cannot be reached for as a general "solved": a
   * quantity can be resolved without being an address, and the emphasis this
   * drives belongs to addresses. */
  int one_address;
  /* The row states a SET of admissible values, not a window. Its Window cell
   * holds the values themselves and `lo`/`hi` are unset, so a format that
   * judges a compile-time default against a row's bounds must skip it: a set
   * has no bounds to judge against, and reading its zeroed edges as a window
   * would rule the default out on every run. */
  int is_set;
};
extern struct layout_row layout_rows[LAYOUT_MAX_ROWS];
extern int n_layout_rows;
extern const char *const layout_hdr[LAYOUT_COLS];
void layout_build(void);
/* The report model for the run being rendered, or NULL where none was built
 * (the engine-less test build). Formats read the model through this. */
const struct kasld_report *render_report(void);
/* True when any row carries a bound -- the model's own answer to "is there a
 * table to draw", which every format asks instead of inferring it from the
 * summary's slot counts. */
int layout_has_resolved(void);

/* The address-space map: the virtual and physical layout, drawn from the report
 * in the style given. Defined in src/render/map.c; text prints it in the run's
 * own style, and markdown embeds it, color-free, in a code block. */
void print_memory_map(const struct kasld_report *rep,
                      const struct kasld_style *style);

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

/* The hardening assessment, one per format that carries it: text and markdown
 * append it under -H, JSON always embeds it. Defined in
 * src/render/hardening.c. */
void render_hardening_text(const struct kasld_report *rep,
                           const struct kasld_style *st);
void render_hardening_json(const struct kasld_report *rep);
void render_hardening_markdown(const struct kasld_report *rep,
                               const struct kasld_style *st);

#endif /* KASLD_RENDER_INTERNAL_H */
