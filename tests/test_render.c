// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Renderer unit tests. Split out of test_kasld.c: that suite covers the
// orchestrator's parse / merge / anchor / report-building internals; this
// one covers the renderer (render.c + render/*.c). Both #include the
// orchestrator + render translation units directly so static helpers are in
// scope, and share the result-collection helpers via test_orch_common.h.
//
// Each test captures stdout via dup2() to a tmpfile so render's printf output
// is verifiable without leaking into the runner transcript. Runs on every
// width/endianness under tests/test-cross (fixtures derive from arch
// constants), which is how the hardening paths get exercised per-arch.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE

#include "../src/environment.c"
/* The orchestrator is compiled into this test, so every static it does not
 * happen to call is unused here. Suppressed at the include rather than by
 * tagging the definitions: they are production code, and the property is a
 * fact about this translation unit, not about them. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "../src/capture.c"
#include "../src/discard.c"
#include "../src/discover.c"
#include "../src/meta.c"
#include "../src/orchestrator.c"
#include "../src/progress.c"
#include "../src/runner.c"
/* The component child's exec path, which orchestrator.c reaches between fork
 * and exec. A translation unit of its own in the program, so this one names it
 * beside the orchestrator that calls it. */
#include "../src/self_exec.c"
#pragma GCC diagnostic pop
/* The value model without the engine: reading a resolved estimate means knowing
 * its lattice, and nothing here resolves one. */
#include "../src/estimate.c"
#include "../src/memmap.c"
#include "../src/quantities.c"
#include "../src/region_info.c"
#include "../src/report.c"
#include "../src/report_components.c"
#include "../src/report_discards.c"
#include "../src/report_environment.c"
#include "../src/report_facts.c"
#include "../src/report_hardening.c"
#include "../src/report_resolution.c"
#include "../src/section_query.c"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../src/render.c"
#pragma GCC diagnostic pop
#include "../src/render/base.c"
#include "../src/render/diagnostics.c"
#include "../src/render/hardening.c"
#include "../src/render/json.c"
#include "../src/render/map.c"
#include "../src/render/markdown.c"
#include "../src/render/narration.c"
#include "../src/render/oneline.c"
#include "../src/render/text.c"
#include "test_harness.h"
#include "test_orch_common.h"
#include "test_sysroot.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* =========================================================================
 * Renderer unit tests.
 *
 * render.c is included into this translation unit via the top-level
 * `#include "../src/render.c"`, so static helpers are in scope. The
 * coverage-e2e harness (tests/coverage-e2e) exercises the real binary
 * end-to-end against fixtures; these tests target render.c paths the e2e
 * runs can't reach because the anonymized fixtures don't carry the
 * triggering data (escapable chars in metadata, kernel-locating phys
 * observations, etc.).
 *
 * Each test captures stdout into a buffer via freopen() so render's printf
 * output is verifiable without leaking into the test runner's transcript.
 * ========================================================================= */

#define RENDER_CAP_BUF 65536
static char render_cap[RENDER_CAP_BUF];

/* Redirect stdout to a tmpfile for the duration of a render call, then read
 * it back into render_cap (null-terminated). fmemopen() doesn't expose a real
 * fd dup2() can use, so we route via tmpfile() — small overhead, portable.
 * Restores stdout on return. Single-threaded (matches the test harness). */
static int capture_stdout(void (*fn)(void *), void *arg) {
  fflush(stdout);
  int saved_fd = dup(STDOUT_FILENO);
  TH_CHECK(saved_fd >= 0);
  FILE *tmp = tmpfile();
  TH_CHECK(tmp);
  int rc = dup2(fileno(tmp), STDOUT_FILENO);
  TH_CHECK(rc >= 0);
  fn(arg);
  fflush(stdout);
  /* Restore stdout BEFORE reading the tmpfile so subsequent prints work. */
  dup2(saved_fd, STDOUT_FILENO);
  close(saved_fd);
  rewind(tmp);
  size_t n = fread(render_cap, 1, RENDER_CAP_BUF - 1, tmp);
  render_cap[n] = '\0';
  fclose(tmp);
  return (int)n;
}

static void wrap_json_print_escaped(void *arg) {
  json_print_escaped((const char *)arg);
}

/* json_print_escaped: the escape branches (\\, \", \b, \f, \n, \r, \t, and
 * generic \u00XX for other control chars) never fire on normal metadata
 * (component names are filenames; meta values are well-formed key:value
 * pairs). Exercise each branch with crafted input. */
/* Mutable char[] inputs throughout these tests so capture_stdout's
 * `void *arg` parameter can receive them without a const-discarding cast
 * (which would trip -Wcast-qual under the strict build). */
static void test_json_print_escaped_passthrough(void) {
  char in[] = "hello world";
  capture_stdout(wrap_json_print_escaped, in);
  TH_CHECK(strcmp(render_cap, "\"hello world\"") == 0);
}

static void test_json_print_escaped_all_named_escapes(void) {
  /* Every named-escape branch in one call. The string contains literal
   * backslash, quote, BS, FF, LF, CR, TAB. */
  char in[] = "a\\b\"c\bd\fe\nf\rg\th";
  capture_stdout(wrap_json_print_escaped, in);
  /* Expected: opening ", each special escaped, closing ". */
  TH_CHECK(strcmp(render_cap, "\"a\\\\b\\\"c\\bd\\fe\\nf\\rg\\th\"") == 0);
}

static void test_json_print_escaped_other_control(void) {
  /* Generic \u00XX path: a control byte that isn't one of the named ones
   * (e.g. 0x01 SOH). */
  char in[] = {'a', 0x01, 'b', 0};
  capture_stdout(wrap_json_print_escaped, in);
  TH_CHECK(strcmp(render_cap, "\"a\\u0001b\"") == 0);
}

static void test_json_print_escaped_empty(void) {
  char in[] = "";
  capture_stdout(wrap_json_print_escaped, in);
  TH_CHECK(strcmp(render_cap, "\"\"") == 0);
}

/* JSON is UTF-8 by definition, and some of the strings printed here -- a host
 * name, a line a component echoed -- are bytes nothing has decoded. One byte
 * that is not UTF-8 makes the whole document unreadable to a strict parser. */
static void test_json_print_escaped_invalid_utf8(void) {
  /* A Latin-1 byte, a sequence cut short by the end of the string, an overlong
   * '/', a surrogate, and a value past the last code point. */
  char latin1[] = "caf\xe9!";
  char cut[] = "a\xe2\x80";
  char overlong[] = "\xc0\xaf";
  char surrogate[] = "\xed\xa0\x80";
  char beyond[] = "\xf4\x90\x80\x80";

  capture_stdout(wrap_json_print_escaped, latin1);
  TH_CHECK(strcmp(render_cap, "\"caf\\ufffd!\"") == 0);
  capture_stdout(wrap_json_print_escaped, cut);
  TH_CHECK(strcmp(render_cap, "\"a\\ufffd\\ufffd\"") == 0);
  capture_stdout(wrap_json_print_escaped, overlong);
  TH_CHECK(strcmp(render_cap, "\"\\ufffd\\ufffd\"") == 0);
  capture_stdout(wrap_json_print_escaped, surrogate);
  TH_CHECK(strcmp(render_cap, "\"\\ufffd\\ufffd\\ufffd\"") == 0);
  capture_stdout(wrap_json_print_escaped, beyond);
  TH_CHECK(strcmp(render_cap, "\"\\ufffd\\ufffd\\ufffd\\ufffd\"") == 0);
}

/* Text that is UTF-8 passes through byte for byte: two, three and four byte
 * sequences, and the last code point there is. */
static void test_json_print_escaped_valid_utf8(void) {
  char in[] = "\xc3\xa9 \xe2\x80\x94 \xf0\x9f\x90\xa7 \xf4\x8f\xbf\xbf";
  char want[sizeof(in) + 2];
  snprintf(want, sizeof(want), "\"%s\"", in);
  capture_stdout(wrap_json_print_escaped, in);
  TH_CHECK(strcmp(render_cap, want) == 0);
}

/* (No null-input test — json_print_escaped requires non-NULL by contract;
 * every call site in render.c pre-checks and emits literal "null" itself
 * for the null case. Testing NULL would just segfault on dereference.) */

static void wrap_md_print_cell(void *arg) { md_print_cell((const char *)arg); }

/* md_print_cell escapes the markdown column separator '|' and a literal '\' (so
 * it can't escape the following byte), and collapses control bytes to a space,
 * so a wire-supplied name/origin cannot break the table layout. Ordinary names
 * pass through unchanged. */
static void test_md_print_cell_escaping(void) {
  char in1[] = "foo|bar";
  capture_stdout(wrap_md_print_cell, in1);
  TH_CHECK(strcmp(render_cap, "foo\\|bar") == 0);

  char in2[] = "a\\b"; /* literal backslash doubled */
  capture_stdout(wrap_md_print_cell, in2);
  TH_CHECK(strcmp(render_cap, "a\\\\b") == 0);

  char in3[] = {'x', 0x09, 'y', 0}; /* TAB (control) -> space */
  capture_stdout(wrap_md_print_cell, in3);
  TH_CHECK(strcmp(render_cap, "x y") == 0);

  char in4[] = "proc_kallsyms"; /* ordinary name/origin: unchanged */
  capture_stdout(wrap_md_print_cell, in4);
  TH_CHECK(strcmp(render_cap, "proc_kallsyms") == 0);
}

/* render_summary dispatcher: a synthetic minimal summary should hit one of
 * render_text / render_json / render_oneline / render_markdown depending on
 * the global mode flags. Verifies the dispatch + minimal banner output. */
/* Stage a report model equivalent to the state a test set up.
 *
 * The tests stage a RESOLVED run by filling `t_stage`, `t_base` and a
 * `struct summary` directly, having no engine to resolve one for them. This
 * turns that staging into the model it stands for, so what is under test stays
 * the drawing of a model rather than this mapping.
 *
 * Deliberately mechanical: it asserts nothing and decides nothing. Anything it
 * had to be clever about would be a sign the model cannot express what a test
 * needs to say, which is the thing worth discovering. */
static void stage_window(struct kasld_report_window *w, unsigned long lo,
                         unsigned long hi, unsigned long cand) {
  memset(w, 0, sizeof(*w));
  w->shape = RSHAPE_INTERVAL;
  w->lo = lo;
  w->hi = hi;
  w->has_lo = lo != 0;
  w->has_hi = hi != 0;
  w->present = w->has_lo || w->has_hi;
  w->candidates = cand;
  /* Through the builder's own conversion, not a second one here: a test that
   * reimplemented it could agree with itself while disagreeing with what ships.
   */
  w->bits = report_bits(cand);
}

/* Test-local staging for the speculative windows.
 *
 * The orchestrator builds these into the model from the engine's second
 * resolution; the summary never carried them usefully and no longer has fields
 * for them. A test that wants a speculative window sets these, and
 * stage_likely_reset() clears them -- they are globals, and a window left over
 * from the previous test would stage a state this one did not ask for, which is
 * how an assertion comes to pass for the wrong reason. */
static unsigned long t_vlikely_lo, t_vlikely_hi, t_vlikely_slots;
static unsigned long t_plikely_lo, t_plikely_hi, t_plikely_slots;
/* One carved interior range, the total carved -- which may exceed what the
 * model retains, so a format can be checked for disclosing the truncation as
 * well as the range -- and the quantity it belongs to.
 *
 * Any windowed quantity, not just the image base: the region and module windows
 * carve holes of their own, and no capture in the corpus produces one, so a
 * test is the only thing that reaches their emitters. Defaults to the virtual
 * image base, which is the quantity a test staging a hole without naming one
 * means. */
static unsigned long t_excl_lo, t_excl_hi;
static int t_excl_total;
static enum kasld_quantity t_excl_q;

static void stage_likely_reset(void) {
  t_vlikely_lo = t_vlikely_hi = t_vlikely_slots = 0;
  t_plikely_lo = t_plikely_hi = t_plikely_slots = 0;
  t_excl_lo = t_excl_hi = 0;
  t_excl_total = 0;
  t_excl_q = Q_VIRT_IMAGE_BASE;
}

/* What a test says its run concluded: the KASLR state, the virtual image base
 * it located (0 for none), and how many places the direct map had to begin
 * with. */
struct summary {
  enum kasld_posture posture;
  unsigned long vtext;
  unsigned long virt_page_offset_top_slots;
};

/* Windows and counts a test stages to drive the report model it renders.
 * Cleared wherever the summary is. */
struct test_staging {
  unsigned long vslots, pslots, vtop_slots, varch_slots, parch_slots;
  unsigned long virt_page_offset_min, virt_page_offset_max,
      virt_page_offset_slots;
  unsigned long virt_vmalloc_min, virt_vmalloc_max, virt_vmalloc_slots;
  unsigned long virt_vmemmap_min, virt_vmemmap_max, virt_vmemmap_slots;
  unsigned long virt_module_min, virt_module_max, virt_module_slots;
  unsigned long virt_page_offset_likely_min, virt_page_offset_likely_max;
  unsigned long virt_page_offset_likely_slots, virt_vmalloc_likely_slots,
      virt_vmemmap_likely_slots;
  unsigned long virt_page_offset_bits_top;
  unsigned long virt_page_offset_unrandomized; /* 0 = the level is unresolved */
  int virt_page_offset_bits, virt_vmalloc_bits, virt_vmemmap_bits;
  /* The virtual image base's slide. A slide is known or it is not, so staging
   * one says which; the `_likely` flags are the model's. */
  int has_vslide;
  long vslide;
  int vslide_likely, vlink_likely;
  /* Stands in for the architecture's own, where a test needs another. */
  unsigned long default_base;
};
static struct test_staging t_stage;

/* The two image bases' proven windows, and the grid each is counted on. Apart
 * from the rest because they open at a default build's range rather than at
 * nothing, and so are put back rather than cleared. */
struct test_bases {
  unsigned long virt_min, virt_max, virt_align;
  unsigned long phys_min, phys_max, phys_align;
};
static struct test_bases t_base;

static void stage_bases_init(void) {
  struct estimate top;
  t_base.virt_min = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;
  t_base.virt_max = (unsigned long)VIRT_TEXT_MAX_DEFAULT_CONFIG;
  t_base.virt_align = (unsigned long)KASLR_VIRT_ALIGN;
  quantities[Q_PHYS_IMAGE_BASE].init_top(&top);
  t_base.phys_min = top.lo;
  t_base.phys_max = top.hi;
  t_base.phys_align = (unsigned long)KASLR_PHYS_ALIGN;
}

static struct kasld_report_quantity *
stage_item(struct kasld_report *r, enum kasld_quantity q, const char *label,
           unsigned long lo, unsigned long hi, unsigned long cand,
           unsigned long top, unsigned long grain) {
  struct kasld_report_quantity *it = &r->quantities[r->n_quantities++];
  memset(it, 0, sizeof(*it));
  it->q = q;
  it->key = quantities[q].name;
  it->label = label;
  it->align_min = grain;
  /* Exactness from the builder's own rule rather than restated here: a harness
   * deciding it separately would drift from what a real run produces, and the
   * grain cell would then be marked one way in tests and another in the field.
   */
  it->align_exact = q_grain_exact(q, NULL, grain);
  it->entropy_top = top;
  it->search_top = top;
  /* Through the builder's own conversion, as `bits` is: a denominator staged
   * without its bit count renders as a bare residual, and an assertion about
   * "N of M bits" then fails for a reason that has nothing to do with the
   * renderer under test. */
  it->top_bits = report_bits(top);
  stage_window(&it->guaranteed, lo, hi, cand);
  /* The carved interior range, where the test staged one for this quantity.
   * Applied here rather than at a call site so that every windowed quantity is
   * reached by the same staging. */
  if (t_excl_total > 0 && q == t_excl_q) {
    it->guaranteed.n_excluded = t_excl_total;
    it->guaranteed.excluded_listed = 1;
    it->guaranteed.excluded[0].lo = t_excl_lo;
    it->guaranteed.excluded[0].hi = t_excl_hi;
  }
  return it;
}

static void test_build_report(const struct summary *s, struct kasld_report *r) {
  struct kasld_report_quantity *it;
  memset(r, 0, sizeof(*r));
  r->posture = s->posture;

  it = stage_item(r, Q_VIRT_IMAGE_BASE, "Virtual Image Base", t_base.virt_min,
                  t_base.virt_max, t_stage.vslots, t_stage.vtop_slots,
                  t_base.virt_align);
  if (s->vtext) {
    it->has_point = 1;
    it->point = s->vtext;
    it->has_slide = t_stage.has_vslide;
    it->slide = t_stage.vslide;
    it->slide_likely = t_stage.vslide_likely;
    it->link = it->point - (unsigned long)it->slide;
    it->link_likely = t_stage.vlink_likely;
  }
  /* Independently of the point, not instead of it: the orchestrator fills the
   * concrete base and the likely resolution from separate sources, and a run
   * commonly has both -- the observation that supplies the base is the same one
   * the engine narrows with. Staging them as alternatives modelled a state the
   * orchestrator cannot produce. */
  if (t_vlikely_hi)
    stage_window(&it->likely, t_vlikely_lo, t_vlikely_hi, t_vlikely_slots);

  it = stage_item(r, Q_PHYS_IMAGE_BASE, "Physical Image Base", t_base.phys_min,
                  t_base.phys_max, t_stage.pslots, 0, t_base.phys_align);
  if (t_plikely_hi)
    stage_window(&it->likely, t_plikely_lo, t_plikely_hi, t_plikely_slots);

#if RANDOMIZE_MEMORY_ALIGN > 0
  it = stage_item(r, Q_PAGE_OFFSET, "Direct Map Base",
                  t_stage.virt_page_offset_min, t_stage.virt_page_offset_max,
                  t_stage.virt_page_offset_slots, s->virt_page_offset_top_slots,
                  (unsigned long)RANDOMIZE_MEMORY_ALIGN);
  it->has_unrandomized = t_stage.virt_page_offset_unrandomized != 0;
  it->unrandomized = t_stage.virt_page_offset_unrandomized;
  if (t_stage.virt_page_offset_likely_max)
    stage_window(&it->likely, t_stage.virt_page_offset_likely_min,
                 t_stage.virt_page_offset_likely_max,
                 t_stage.virt_page_offset_likely_slots);
  stage_item(r, Q_VMALLOC_BASE, "Vmalloc Base", t_stage.virt_vmalloc_min,
             t_stage.virt_vmalloc_max, t_stage.virt_vmalloc_slots, 0,
             (unsigned long)RANDOMIZE_MEMORY_ALIGN);
  stage_item(r, Q_VMEMMAP_BASE, "Vmemmap Base", t_stage.virt_vmemmap_min,
             t_stage.virt_vmemmap_max, t_stage.virt_vmemmap_slots, 0,
             (unsigned long)RANDOMIZE_MEMORY_ALIGN);
#else
  stage_item(r, Q_PAGE_OFFSET, "Direct Map Base", t_stage.virt_page_offset_min,
             t_stage.virt_page_offset_max, t_stage.virt_page_offset_slots,
             s->virt_page_offset_top_slots, 0);
#endif

  /* The paging level: a SET, and the only quantity of that shape. Staged so a
   * format's handling of a set is exercised at all -- without it every
   * assertion about `vabits` passes on the `na` that a missing item produces,
   * which is how a set value formatted as an address went unnoticed. */
  if (quantities[Q_VA_BITS].n_candidates > 1) {
    struct kasld_report_quantity *sv = &r->quantities[r->n_quantities++];
    memset(sv, 0, sizeof(*sv));
    sv->q = Q_VA_BITS;
    sv->key = quantities[Q_VA_BITS].name;
    sv->label = "Paging Level";
    sv->search_top = (unsigned long)quantities[Q_VA_BITS].n_candidates;
    sv->guaranteed.present = 1;
    sv->guaranteed.shape = RSHAPE_SET;
    sv->guaranteed.n_values = 1;
    sv->guaranteed.values[0] = quantities[Q_VA_BITS].candidates[0];
    sv->guaranteed.candidates = 1;
  }

  stage_item(r, Q_MODULE_BASE, "Module Region Base", t_stage.virt_module_min,
             t_stage.virt_module_max, t_stage.virt_module_slots, 0, 0);
}

/* The Sources count on the evidence row naming `label`, and `pos` where given
 * -- a region can draw two rows, one per kind of observation, so the label
 * alone does not identify one. Returns -1 when no such row was drawn.
 *
 * The count is read as the row's last whitespace-separated field rather than by
 * column offset, because the table sizes its columns to the run's content. */
static int evidence_sources(const char *cap, const char *label,
                            const char *pos) {
  const char *p = cap;
  while ((p = strstr(p, label)) != NULL) {
    const char *eol = strchr(p, '\n'), *tail;
    char line[256];
    if (!eol || (size_t)(eol - p) >= sizeof(line))
      return -1;
    snprintf(line, (size_t)(eol - p) + 1, "%s", p);
    p = eol;
    if (pos && !strstr(line, pos))
      continue;
    tail = line + strlen(line);
    while (tail > line && tail[-1] != ' ')
      tail--;
    return (int)strtol(tail, NULL, 10);
  }
  return -1;
}

/* The report a test renders, and the sections it points at. Static because the
 * staging and the rendering are separate functions, and some tests read the
 * report after it is drawn. */
static struct kasld_report wrap_render_rep;
static struct kasld_report_components wrap_render_components;
static struct kasld_report_discards wrap_render_discards;
static struct hardening_report wrap_render_hardening;
static struct kasld_memmap wrap_render_map;

/* What the collected records state, for a question asked of them directly. */
static const struct kasld_report_facts *collected(void) {
  static struct kasld_report_facts f;
  kasld_report_facts_build(NULL, &module_band, &f);
  return &f;
}

/* Build the map of a report whose windows the test staged itself. */
static void build_memmap(struct kasld_report *rep, struct kasld_memmap *mm) {
  rep->facts = *collected();
  kasld_memmap_build(rep, mm);
}

/* Stands in for resolving again without some of the components. Unavailable
 * until a test sets test_projection, which chooses how the entropy left answers
 * to what was excluded:
 *   1 = grows with the size of the set, for the exposure and load-bearing rows;
 *   2 = the same whatever is excluded: a base that is never recoverable, so
 *       every suggestion forfeits 0 (the speculative-only verdict rows);
 *   3 = one component ("c_critical") is the sole base pin, so the base is
 *       recoverable (9 bits) only when it is excluded and other leaks are
 *       redundant: the load-bearing and not-required verdicts in one report;
 *   4 = neither axis counted: the projection is available but the window admits
 *       no candidate count, so the advisor must state no figure at all rather
 *       than the zero a memset would leave behind. */
static int test_projection;
static void test_project_posture(const char *const *exclude, int n_exclude,
                                 struct projected_posture *out) {
  memset(out, 0, sizeof(*out));
  if (!test_projection) {
    out->vbits = KASLD_POSTURE_BITS_UNKNOWN;
    out->pbits = KASLD_POSTURE_BITS_UNKNOWN;
    return;
  }
  out->available = 1;
  if (test_projection == 4) {
    out->vbits = KASLD_POSTURE_BITS_UNKNOWN;
    out->pbits = KASLD_POSTURE_BITS_UNKNOWN;
    return;
  }
  out->pbits = test_projection == 3 ? 9 : 8;
  if (test_projection == 2) {
    out->vbits = 9;
  } else if (test_projection == 3) {
    int critical_removed = 0;
    for (int i = 0; i < n_exclude; i++)
      if (exclude[i] && strcmp(exclude[i], "c_critical") == 0) {
        critical_removed = 1;
        break;
      }
    out->vbits = critical_removed ? 9 : 0;
  } else {
    out->vbits = 4 + n_exclude;
  }
}

/* Add the sections built from the collected records and the environment. */
static const struct kasld_report *stage_report_sections(void) {
  kasld_report_facts_build(kasld_env.have_uts ? kasld_env.uts.machine : NULL,
                           &module_band, &wrap_render_rep.facts);
  if (t_stage.default_base)
    wrap_render_rep.facts.default_base = t_stage.default_base;
  kasld_report_components_build(comp_logs, num_components, scalar_facts,
                                num_scalar_facts, &wrap_render_components);
  wrap_render_rep.components = &wrap_render_components;
  kasld_report_discards_build(&wrap_render_discards);
  wrap_render_rep.discards = &wrap_render_discards;
  wrap_render_rep.environment = &kasld_env;
  kasld_report_hardening_build(&wrap_render_rep, test_project_posture,
                               &wrap_render_hardening);
  wrap_render_rep.hardening = &wrap_render_hardening;
  return &wrap_render_rep;
}

/* The hardening assessment of what the test staged. */
static void stage_hardening_report(struct hardening_report *r) {
  *r = *stage_report_sections()->hardening;
}

/* Add the sections, as the orchestrator does once the quantities are in, and
 * draw the result. */
static void render_staged_report(void) {
  stage_report_sections();
  kasld_memmap_build(&wrap_render_rep, &wrap_render_map);
  wrap_render_rep.map = &wrap_render_map;
  const struct kasld_view view = run_view();
  render_summary(&wrap_render_rep, &view);
}

static void wrap_render_summary(void *arg) {
  memset(&wrap_render_rep, 0, sizeof(wrap_render_rep));
  test_build_report((const struct summary *)arg, &wrap_render_rep);
  render_staged_report();
}

static void set_render_mode(enum out_format f) { out_format = f; }

static void test_render_summary_text_mode_minimal(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  set_render_mode(OUT_TEXT); /* default text mode */
  capture_stdout(wrap_render_summary, &s);
  /* Text mode prints a section header somewhere; the exact wording is the
   * renderer's, but a non-empty output is the minimum invariant. */
  TH_CHECK(strlen(render_cap) > 0);
}

static void test_render_summary_json_mode_minimal(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  /* JSON mode produces a top-level object. */
  TH_CHECK(render_cap[0] == '{');
  /* Restore default for subsequent tests. */
  set_render_mode(OUT_TEXT);
}

static void test_render_summary_oneline_mode_minimal(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  /* Oneline output is one line; no embedded newlines except optional
   * trailing one. */
  int newlines = 0;
  for (int i = 0; render_cap[i]; i++)
    if (render_cap[i] == '\n')
      newlines++;
  TH_CHECK(newlines <= 1);
  set_render_mode(OUT_TEXT);
}

static void test_render_summary_markdown_mode_minimal(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  /* Markdown mode emits at least one # heading. */
  TH_CHECK(strchr(render_cap, '#') != NULL);
  set_render_mode(OUT_TEXT);
}

/* Build a content-rich synthetic state for the heavier render branches:
 *   - one VIRT/KERNEL_TEXT result with lo
 *   - one PHYS/RAM result with lo and hi, for the DRAM band
 *   - a component log with method, discloses and sysctl metadata, for the
 *     hardening lists
 *   - a text base, slide and slot count, for each format's KASLR section
 * Reusable across multiple render-mode tests. */
static void set_rich_render_state(struct summary *s) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(s, 0, sizeof(*s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* Use the kasld_layout's own (compile-time) text-base default for the
   * VIRT/KERNEL_TEXT result so it lies inside whatever in_bounds() expects.
   * This makes the test arch-portable. */
  unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;

  struct result *r1 = push_result();
  r1->type = KASLD_TYPE_VIRT;
  r1->region = REGION_KERNEL_TEXT;
  r1->pos = POS_BASE;
  r1->conf = CONF_PARSED;
  r1->lo = vt;
  r1->set_mask = LO_SET;
  add_origin(r1, "synthetic_test");
  r1->method_set = 1u << KM_PARSED;

  struct result *r2 = push_result();
  r2->type = KASLD_TYPE_PHYS;
  r2->region = REGION_RAM;
  r2->pos = POS_BASE;
  r2->conf = CONF_PARSED;
  r2->lo = 0x40000000ul;
  r2->hi = 0xf0000000ul;
  r2->set_mask = LO_SET | HI_SET;
  add_origin(r2, "synthetic_test");
  r2->method_set = 1u << KM_PARSED;

  /* A component log with the metadata shape render_hardening_* reads. */
  struct component_log *cl = seed_comp_log("synthetic_component");
  cl->outcome = OUTCOME_SUCCESS;
  cl->exit_code = 0;
  cl->meta.num_entries = 3;
  cl->meta.entries[0].key = "method";
  cl->meta.entries[0].value = "parsed";
  cl->meta.entries[1].key = "discloses";
  cl->meta.entries[1].value = "virtual";
  cl->meta.entries[2].key = "sysctl";
  cl->meta.entries[2].value = "kptr_restrict>=1";

  /* Populate summary KASLR info — drives render_kaslr_text and the JSON /
   * markdown KASLR rows. Values are illustrative (arch-portable enough; the
   * renderer doesn't validate them, it just prints). */
  s->vtext = vt;
  t_stage.has_vslide = 1;
  t_stage.vslide = 0x10000000;
  t_stage.vslots = 512;
}

static void test_render_text_with_rich_content(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_TEXT); /* text */
  capture_stdout(wrap_render_summary, &s);
  /* Text output should mention the section ("text") and a hex address from the
   * VIRT/KERNEL_TEXT record. */
  TH_CHECK(strstr(render_cap, "text") != NULL ||
           strstr(render_cap, "kernel") != NULL);
  TH_CHECK(strstr(render_cap, "0x") != NULL);
}

/* `-1` must not assert a direct-map base the engine only bounded. The field is
 * documented as an engine-resolved floor or pin, and on an arch whose
 * PAGE_OFFSET varies with VMSPLIT the compile-time constant is neither: it is a
 * link-time seed that a moved split leaves pointing at the wrong place. The
 * regression prints it anyway, because the fallback was gated on
 * DIRECTMAP_STATIC ("KASLR does not move this") rather than on
 * PAGE_OFFSET_INVARIANT ("the compile-time value IS the runtime one").
 *
 * Set up as the engine leaves it when no oracle pins the split: an upper bound
 * and no floor. Live witness — Debian 6.12.94-armmp with the boot config and
 * the mmap probe unavailable — reported min:null max:0xc0000000 in JSON and
 * `<= 0xc0000000` in the readout, while `-1` stated dmap=0xc0000000. */
static void test_render_oneline_dmap_not_asserted_when_unpinned(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* Bounded from above only: nothing proves where the base sits. */
  t_stage.virt_page_offset_min = 0;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET;

  /* A direct-map leak, which is what arms the fallback: on its own it confirms
   * the linear map exists, and the regression treated that as confirming WHERE
   * it starts. The live witness had one from bpf_verifier_log. */
  struct result *dm = push_result();
  dm->type = KASLD_TYPE_VIRT;
  dm->region = REGION_DIRECTMAP;
  dm->pos = POS_INTERIOR;
  dm->conf = CONF_PARSED;
  dm->lo = (unsigned long)PAGE_OFFSET + 0x1000ul;
  dm->sample = dm->lo;
  dm->set_mask = LO_SET | SAMPLE_SET;
  add_origin(dm, "synthetic_directmap");
  dm->method_set = 1u << KM_PARSED;

  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  /* On an arch where the compile-time value is guaranteed, naming it is sound
   * and the field may carry it. Where it is not, the value must not be a BARE
   * address: that is the form reserved for a resolved base, and nothing here
   * resolved one. The windowed and `na` forms both say so honestly, so the
   * assertion is on the grammar rather than on which of the two appears. */
#if PAGE_OFFSET_INVARIANT
  TH_CHECK(strstr(render_cap, "dmap=") != NULL);
#else
  {
    const char *v = strstr(render_cap, "dmap=");
    TH_CHECK(v != NULL);
    v += strlen("dmap=");
    TH_CHECK(*v == '[' || strncmp(v, "na", 2) == 0);
  }
#endif
}

static void test_render_json_with_rich_content(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  /* JSON object with a results array — confirms render_json_group ran. */
  TH_CHECK(render_cap[0] == '{');
  TH_CHECK(strstr(render_cap, "\"results\"") != NULL ||
           strstr(render_cap, "\"groups\"") != NULL);
  /* Each leak result discloses its extent-position. */
  TH_CHECK(strstr(render_cap, "\"pos\": \"base\"") != NULL);
  set_render_mode(OUT_TEXT);
}

/* Plain -j (no --hardening, no --verbose) is the complete posture snapshot a
 * fleet/CI layer consumes: it always carries the per-component records with
 * their parsed metadata and the full hardening block, including each
 * suggestion's enforcement surface and the hardware side-channel section. Raw
 * component stdout stays behind --verbose. */
static void test_render_json_posture_always_present(void) {
  struct summary s;
  set_rich_render_state(&s);
  hardening_mode = 0; /* NOT in hardening mode */
  verbose = 0;        /* NOT verbose */
  /* The synthetic component declares a kptr_restrict>=1 gate and succeeded;
   * a readable-but-permissive value makes that gate fire (an active-defense
   * row and a hardening suggestion), so the enforcement surface is emitted. */
  int saved_kptr = kasld_env.hardening.kptr_restrict;
  kasld_env.hardening.kptr_restrict = 0;
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  kasld_env.hardening.kptr_restrict = saved_kptr;

  /* Per-component records with parsed meta, without -H/-v. */
  TH_CHECK(strstr(render_cap, "\"components\": [") != NULL);
  TH_CHECK(strstr(render_cap, "synthetic_component") != NULL);
  TH_CHECK(strstr(render_cap, "\"meta\": {") != NULL);
  /* The full hardening block, without -H. */
  TH_CHECK(strstr(render_cap, "\"hardening\": {") != NULL);
  TH_CHECK(strstr(render_cap, "\"active_defenses\": [") != NULL);
  TH_CHECK(strstr(render_cap, "\"hardware_side_channels\": [") != NULL);
  /* Enforcement surface accompanies each active-defense / suggestion row. */
  TH_CHECK(strstr(render_cap, "\"surface\":") != NULL);
  /* Raw stdout lines stay behind --verbose. */
  TH_CHECK(strstr(render_cap, "\"output\": [") == NULL);

  set_render_mode(OUT_TEXT);
}

/* The speculative "likely" window renders as a sub-line under the guaranteed
 * (inferred) text range in -v text, and as a "likely" object with
 * "speculative": true in -j JSON. Set up the no-concrete-base case (guaranteed
 * is a range) with a tighter likely window. */
static void test_render_likely_window(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* Guaranteed window is a range (no concrete vtext/ptext) with a tighter
   * speculative likely window. Changes no global but verbose. */
  t_stage.vslots = 60;
  t_vlikely_lo = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x19000000ul;
  t_vlikely_hi = t_vlikely_lo; /* a single slot */
  t_vlikely_slots = 1;

  verbose = 1; /* the KASLR analysis block shows in the verbose text flow */
  set_render_mode(OUT_TEXT); /* text */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);
  /* A single surviving slot is one address, not a degenerate "0xX - 0xX"
     range: the row states the address and a search space of one. */
  {
    char one[32];
    snprintf(one, sizeof(one), "0x%lx - 0x%lx", t_vlikely_lo, t_vlikely_lo);
    TH_CHECK(strstr(render_cap, one) == NULL);
    TH_CHECK(strstr(render_cap, "1 slots") == NULL);
  }

  verbose = 0; /* DEFAULT (compact readout) must also show the likely line */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);

  set_render_mode(OUT_JSON); /* json */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"likely\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"speculative\": true") != NULL);

  /* Markdown carries the same likely window, as a row of the same Layout
     table the readout draws — both are rendered from one row model, so the
     grade word is the one the readout uses. */
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);
  TH_CHECK(strstr(render_cap, "## Layout") != NULL);
  set_render_mode(OUT_TEXT);
}

/* A concrete vtext while the guaranteed window is a RANGE is a speculative
 * best-guess. Every GRADED format surfaces the concrete base as "likely
 * (speculative)": the DEFAULT compact readout as a headline point + the
 * guaranteed window beneath; -v the same with "Guaranteed range"; -j the
 * virtual object marked speculative alongside the inferred range; markdown
 * the same row model the readout draws. The word "likely" appears only for
 * this speculative grade, and those four are what this case covers.
 *
 * oneline is not among them and is not exercised here: its fixed schema has
 * no grade field, so `text=` carries a speculative base as a bare value. A
 * scraper separates the two cases by `slots=`, the residual count over the
 * guaranteed window, which is greater than one exactly when the base is not
 * pinned. */
static void test_render_vtext_speculative(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  struct test_bases sb = t_base;

  s.vtext = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x10000000ul;
  t_stage.has_vslide = 1;
  t_stage.vslide = 0x10000000l;
  t_stage.vslots = 60;
  /* The engine's likely resolution, pinned at the same observation the concrete
   * base was picked from. Staged because that is what a run HAS: the anchor
   * scan and the engine read the same observation, so a base witness both
   * supplies the headline value and pins the speculative window. A concrete
   * base with no window behind it is not a state the orchestrator reaches, and
   * a row drawn from one would be asserting a count no resolution produced. */
  t_vlikely_lo = s.vtext;
  t_vlikely_hi = s.vtext;
  t_vlikely_slots = 1;
  t_base.virt_min = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  t_base.virt_max = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x3c000000ul;
  t_base.virt_align = 0x1000000ul;

  verbose = 1;
  set_render_mode(OUT_TEXT); /* text */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);
  /* -v draws the same Layout table as the readout, so the proven window is
     the guaranteed row rather than a separately-worded line. */
  TH_CHECK(strstr(render_cap, GRADE_GUARANTEED) != NULL);

  /* DEFAULT compact readout: the concrete base is the headline, graded
   * speculative, with its slide alongside and the proven window shown as
   * "guaranteed" beneath — never buried as a bare status word alone. */
  verbose = 0;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);
  TH_CHECK(strstr(render_cap, GRADE_GUARANTEED) != NULL);
  /* A concrete best-guess base carries its slide, graded likely. */
  TH_CHECK(strstr(render_cap, "slide +0x10000000") != NULL);
  {
    char base_hex[32];
    /* The readout right-aligns addresses without zero-padding, so build the
     * expectation the same way: "0x%016lx" only matches on arches whose
     * addresses happen to fill 16 hex digits. */
    snprintf(base_hex, sizeof(base_hex), "0x%lx", s.vtext);
    TH_CHECK(strstr(render_cap, base_hex) != NULL);
  }

  set_render_mode(
      OUT_JSON); /* json: virtual marked speculative + inferred range */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"speculative\": true") != NULL);
  TH_CHECK(strstr(render_cap, "\"inferred\"") != NULL);

  set_render_mode(OUT_MARKDOWN); /* markdown: concrete base graded likely */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);
  set_render_mode(OUT_TEXT);

  t_base = sb;
}

static int base_printed;
static void wrap_render_base(void *arg) {
  const struct kasld_view view = run_view();
  (void)arg;
  base_printed = render_summary(&wrap_render_rep, &view);
}

/* --base prints the address --oneline gives as `text=` and nothing else,
 * whether it is proven or only likely. Where the run resolves no single base it
 * prints nothing, and the return value, which becomes the exit status, says so.
 */
static void test_render_base_states_the_oneline_base(void) {
  const unsigned long def = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  const unsigned long top = def + 0x3b800000ul;
  const unsigned long mid = def + 0x27c00000ul;
  const struct {
    unsigned long lo, hi, likely;
  } cases[] = {{def, def, 0}, {def, top, mid}, {def, top, 0}};
  struct test_bases sb = t_base;

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    int resolved = cases[i].lo == cases[i].hi || cases[i].likely;
    struct summary s;
    char want[64];

    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));
    t_base.virt_min = cases[i].lo;
    t_base.virt_max = cases[i].hi;
    t_stage.vslots = cases[i].lo == cases[i].hi ? 1 : 477;
    if (cases[i].likely) {
      t_vlikely_lo = t_vlikely_hi = cases[i].likely;
      t_vlikely_slots = 1;
    }

    set_render_mode(OUT_ONELINE);
    capture_stdout(wrap_render_summary, &s);
    snprintf(want, sizeof(want), " text=0x%lx ",
             cases[i].likely ? cases[i].likely : def);
    TH_CHECK((strstr(render_cap, want) != NULL) == resolved);

    set_render_mode(OUT_BASE);
    capture_stdout(wrap_render_base, &s);
    set_render_mode(OUT_TEXT);
    snprintf(want, sizeof(want), "0x%lx\n",
             cases[i].likely ? cases[i].likely : def);
    TH_CHECK(base_printed == resolved);
    TH_CHECK(strcmp(render_cap, resolved ? want : "") == 0);
  }
  t_base = sb;
  stage_likely_reset();
}

/* A windowed image base (no concrete text pinned) with a tighter likely window
 * renders, in the default readout, as the "narrowed" headline, then the
 * speculative likely window, then the guaranteed range labelled "guaranteed" —
 * the same likely-over-guaranteed order a concrete base uses. Regression for
 * the bare-window path that printed the unlabelled guaranteed range first and
 * the likely line after it. Exercised on the physical base to isolate the row.
 */
/* The readout's opening claim: the base, and how far it is proven, above the
 * table. Three states, one per outcome of render_base_verdict(), and each
 * asserts the line precedes the table -- a verdict printed beneath the window
 * it summarises is the ordering this exists to fix. */
static void test_render_verdict_guaranteed(void) {
  struct summary s;
  struct test_bases sb = t_base;
  char want[64];

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* A guaranteed window naming one address: the proven case. */
  t_base.virt_min = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  t_base.virt_max = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  t_stage.vslots = 1;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  snprintf(want, sizeof(want), "Kernel image base: 0x%lx  (%s)",
           (unsigned long)KERNEL_VIRT_TEXT_DEFAULT, GRADE_GUARANTEED);
  TH_CHECK(strstr(render_cap, want) != NULL);
  TH_CHECK(strstr(render_cap, "Kernel image base:") <
           strstr(render_cap, "Quantity"));

  t_base = sb;
}

static void test_render_verdict_likely(void) {
  struct summary s;
  struct test_bases sb = t_base;
  char want[64];

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* A guaranteed range with a likely window naming one address inside it: the
   * state the finding measured, where the answer sits beneath a row still
   * holding every candidate. */
  t_base.virt_min = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  t_base.virt_max = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x3b800000ul;
  t_stage.vslots = 477;
  t_vlikely_lo = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x27c00000ul;
  t_vlikely_hi = t_vlikely_lo;
  t_vlikely_slots = 1;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  snprintf(want, sizeof(want), "Kernel image base: 0x%lx  (%s)", t_vlikely_lo,
           GRADE_LIKELY);
  TH_CHECK(strstr(render_cap, want) != NULL);
  TH_CHECK(strstr(render_cap, "Kernel image base:") <
           strstr(render_cap, "Quantity"));
  /* The residual belongs to the table, not to the line: one count, one place.
   */
  {
    char n[KASLD_DECIMAL_MAX];
    const char *line_end = strchr(render_cap, '\n');
    TH_CHECK(line_end != NULL);
    TH_CHECK(strstr(render_cap, kasld_decimal(477, n, sizeof(n))) > line_end);
  }

  t_base = sb;
}

static void test_render_verdict_unresolved(void) {
  struct summary s;
  struct test_bases sb = t_base;

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* No resolution admits a single address. The line says so rather than being
   * omitted: an absent verdict leaves the reader inferring one from the
   * widest row, which is the inference this line exists to replace. */
  t_base.virt_min = 0;
  t_base.virt_max = 0;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Kernel image base: not resolved") != NULL);
  TH_CHECK(strstr(render_cap, "Kernel image base: 0x") == NULL);

  t_base = sb;
}

static void test_render_windowed_base_likely_order(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  struct test_bases sb = t_base;

  /* Isolate the physical row: no virtual window to render. */
  t_base.virt_min = 0;
  t_base.virt_max = 0;

  /* Guaranteed phys window is a range (no concrete ptext) with a tighter likely
   * window (same low edge, lower top) and a slot grain. */
  t_stage.pslots = 1391;
  t_base.phys_min = 0x01000000ul;
  t_base.phys_max = 0xbffffffful;
  t_base.phys_align = 0x200000ul; /* 2 MiB */
  t_plikely_lo = 0x01000000ul;
  t_plikely_hi = 0x2a447000ul;

  set_render_mode(OUT_TEXT); /* default compact readout */
  capture_stdout(wrap_render_summary, &s);
  /* A graded residual, not a binary verdict: both windows are narrowings, so
   * "not derandomized" would contradict them. The residual is the candidate
   * count in the row's own Candidates cell. */
  {
    /* Composed through the renderer's own formatter rather than written out:
     * a count is grouped for display, so a literal here asserts the digits and
     * the grouping at once and breaks on a change to either. */
    char want[KASLD_DECIMAL_MAX];
    TH_CHECK(strstr(render_cap, kasld_decimal(1391, want, sizeof(want))) !=
             NULL);
  }
  TH_CHECK(strstr(render_cap, "not derandomized") == NULL);
  {
    const char *lk = strstr(render_cap, GRADE_LIKELY);
    const char *gt = strstr(render_cap, GRADE_GUARANTEED);
    TH_CHECK(lk != NULL); /* speculative window shown */
    TH_CHECK(gt != NULL); /* proven range shown, graded */
    /* Proven first, speculative beneath: a quantity's rows read as the claim
       and then the guess drawn inside it. */
    TH_CHECK(gt < lk);
  }

  t_base = sb;
}

/* Memory-KASLR regions (directmap/vmalloc/vmemmap) carry their own speculative
 * "likely" sub-windows. A guaranteed region range plus a tighter likely sub-
 * range must surface in the verbose Memory KASLR block, the default direct-map
 * readout, JSON, and markdown. */
/* The direct-map search space is reported against a baseline, the way the
 * virtual image base is: "16 of 16384" rather than a bare "16" with nothing to
 * read it against. The denominator is virt_page_offset_top_slots, the
 * RANDOMIZE_MEMORY budget window's candidate count computed at the engine
 * boundary. It is carried as a raw count and not derived from bits_top: bits
 * round up, so 2^bits_top over-states the baseline. The row must present it,
 * and must degrade to the bare residual when it is absent -- off x86_64, or
 * where the model could not be evaluated at or above the sound floor. Runs the
 * same on every arch. */
static void test_render_directmap_entropy_denominator(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  t_stage.vslots = 60; /* keep render_kaslr_text from early-returning */
  /* A narrowed, non-pinned direct-map window (no likely sub-window, so the
   * bare-window row renders). Offsets from the arch PAGE_OFFSET macro so the
   * constants fit `unsigned long` on 32-bit arches. */
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET + 0x01000000ul;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET + 0x09000000ul;
  t_stage.virt_page_offset_slots = 16;
  t_stage.virt_page_offset_bits = 4;
  t_stage.virt_page_offset_bits_top = 14;
  s.virt_page_offset_top_slots = 16384;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  /* The residual is stated on the guaranteed window row, beside the slot count
   * it restates -- not on the block header, which carries no grade and so
   * cannot own a figure describing one particular row. */
  const char *row = strstr(render_cap, "Direct Map Base");
  TH_CHECK(row != NULL);
  row = strstr(row, GRADE_GUARANTEED);
  TH_CHECK(row != NULL);
  {
    const char *eol = strchr(row, '\n');
    TH_CHECK(eol != NULL);
    char line[256];
    size_t len = (size_t)(eol - row);
    TH_CHECK(len < sizeof(line));
    memcpy(line, row, len);
    line[len] = '\0';
    char want[64], nb[KASLD_DECIMAL_MAX];
    snprintf(want, sizeof(want), "16 of %s",
             kasld_decimal(16384, nb, sizeof(nb)));
    TH_CHECK(strstr(line, want) != NULL);
  }

  /* No sound baseline: the residual stands alone rather than being presented
   * against a denominator drawn from somewhere else. */
  t_stage.virt_page_offset_bits_top = 0;
  s.virt_page_offset_top_slots = 0;
  capture_stdout(wrap_render_summary, &s);
  row = strstr(render_cap, "Direct Map Base");
  TH_CHECK(row != NULL);
  row = strstr(row, GRADE_GUARANTEED);
  TH_CHECK(row != NULL);
  {
    const char *eol = strchr(row, '\n');
    TH_CHECK(eol != NULL);
    char line[256];
    size_t len = (size_t)(eol - row);
    TH_CHECK(len < sizeof(line));
    memcpy(line, row, len);
    line[len] = '\0';
    TH_CHECK(strstr(line, "16") != NULL);
    TH_CHECK(strstr(line, " of ") == NULL);
  }
#endif
}

static void test_render_memory_likely_window(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  t_stage.vslots = 60; /* keep render_kaslr_text from early-returning */
  /* Guaranteed direct-map (page_offset) range with a tighter pinned likely
   * best-guess. Based on the arch PAGE_OFFSET macro so the constants fit
   * `unsigned long` on 32-bit arches too (matches set_richer_render_state). */
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET + 0x01000000ul;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET + 0x09000000ul;
  t_stage.virt_page_offset_likely_min =
      (unsigned long)PAGE_OFFSET + 0x03000000ul;
  t_stage.virt_page_offset_likely_max = t_stage.virt_page_offset_likely_min;

  verbose = 1;               /* verbose Memory KASLR block */
  set_render_mode(OUT_TEXT); /* text */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);

  verbose = 0; /* DEFAULT readout direct-map likely line */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);

  set_render_mode(OUT_JSON); /* json */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"likely\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"speculative\": true") != NULL);

  set_render_mode(OUT_MARKDOWN); /* markdown */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);
  set_render_mode(OUT_TEXT);
#endif
}

/* A concrete likely direct-map base — a POS_BASE timing pin
 * (prefetch_directmap) narrowed the likely window to a single-slot bracket at
 * the base — is promoted in the default readout to a graded headline (the base
 * address graded "likely") with the guaranteed window beneath it
 * ("guaranteed"), the same form as the image bases, rather than a bound row +
 * dim sub-line. The "guaranteed" label is unique to that promoted window row,
 * so its presence proves the promotion fired. RANDOMIZE_MEMORY arches only
 * (align > 0). */
static void test_render_directmap_base_promoted(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  t_stage.vslots = 60; /* keep the regular KASLR readout path */
  /* Base above the un-randomized direct-map base, so the displayed offset is
   * the realistic small positive value it always is on a live kernel
   * (page_offset_base >= the level's __PAGE_OFFSET_BASE). Which base that is
   * comes from the engine; a 4-level target is seeded here.
   * test_render_directmap_offset_follows_paging_level covers the selection. */
  t_stage.virt_page_offset_unrandomized = (unsigned long)PAGE_OFFSET_BASE_L4;
  unsigned long align = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  unsigned long base = (unsigned long)PAGE_OFFSET_BASE_L4 + 20ul * align;
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET_BASE_L4;
  t_stage.virt_page_offset_max = base; /* guaranteed window top */
  t_stage.virt_page_offset_slots = 21;
  /* A genuine pin, which is what "promoted" means: the engine resolved the
   * direct-map base to one value, and the count says so. A bracket one grain
   * WIDE is not this -- [base - align, base] has a grid point at each end, so
   * the engine counts two candidates, and an offset measured from one of them
   * is not a measurement of the base. */
  t_stage.virt_page_offset_likely_min = base;
  t_stage.virt_page_offset_likely_max = base;
  t_stage.virt_page_offset_likely_slots = 1;

  set_render_mode(OUT_TEXT); /* default text readout */
  capture_stdout(wrap_render_summary, &s);
  char hex[32], off[32];
  snprintf(hex, sizeof(hex), "0x%lx", base);
  snprintf(off, sizeof(off), "off +0x%lx", 20ul * align); /* base - default */
  TH_CHECK(strstr(render_cap, hex) != NULL);              /* headline base */
  TH_CHECK(strstr(render_cap, off) != NULL);              /* RM offset */
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL);     /* graded */
  TH_CHECK(strstr(render_cap, GRADE_GUARANTEED) != NULL); /* window beneath */
  set_render_mode(OUT_TEXT);
#endif
}

/* The realistic direct-map recovery: a timing directmap base narrows only the
 * LIKELY window (it is filtered out of the guaranteed floor), so page_offset
 * has NO sound upper bound — the guaranteed window is unbounded above
 * (virt_page_offset_max == 0). The concrete likely base must still be promoted
 * to a headline, with the guaranteed floor (">=") shown beneath it, not fall
 * back to a bare ">= floor" row that hides the recovery. Regression guard for
 * the promotion gate that previously required a bounded guaranteed window. */
static void test_render_directmap_base_promoted_unbounded(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  t_stage.vslots = 60;
  t_stage.virt_page_offset_unrandomized = (unsigned long)PAGE_OFFSET_BASE_L4;
  unsigned long align = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  unsigned long base = (unsigned long)PAGE_OFFSET_BASE_L4 + 20ul * align;
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET_BASE_L4; /* floor */
  t_stage.virt_page_offset_max = 0; /* UNBOUNDED above (no sound ceiling) */
  /* A genuine pin, which is what "promoted" means: the engine resolved the
   * direct-map base to one value, and the count says so. A bracket one grain
   * WIDE is not this -- [base - align, base] has a grid point at each end, so
   * the engine counts two candidates, and an offset measured from one of them
   * is not a measurement of the base. */
  t_stage.virt_page_offset_likely_min = base;
  t_stage.virt_page_offset_likely_max = base;
  t_stage.virt_page_offset_likely_slots = 1;

  set_render_mode(OUT_TEXT); /* default text readout */
  capture_stdout(wrap_render_summary, &s);
  char hex[32], off[32];
  snprintf(hex, sizeof(hex), "0x%lx", base);
  snprintf(off, sizeof(off), "off +0x%lx", 20ul * align);
  TH_CHECK(strstr(render_cap, hex) != NULL);          /* headline base */
  TH_CHECK(strstr(render_cap, off) != NULL);          /* RM offset */
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) != NULL); /* graded */
  TH_CHECK(strstr(render_cap, GRADE_GUARANTEED) !=
           NULL); /* floor beneath, labelled */
  set_render_mode(OUT_TEXT);
#endif
}

/* The RANDOMIZE_MEMORY offset is measured from the base for the paging level
 * actually in force, which the engine projects — not from a compile-time
 * constant. x86_64 has two un-randomized direct-map bases 59.6 PiB apart and a
 * build cannot know which one its target runs: measuring a 5-level base
 * against the 4-level constant yields `off -0xee888000000000` where the truth
 * is a small positive slide, and the sign handling renders that as a
 * measurement rather than an obvious wrap.
 *
 * Drives the same slide against each base in turn, so an implementation that
 * names either one can satisfy at most half of it. The unresolved case asserts
 * the annotation is dropped rather than measured from a default — the headline
 * address must survive, since that part is known. */
static void test_render_directmap_offset_follows_paging_level(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  unsigned long align = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  const unsigned long refs[2] = {(unsigned long)PAGE_OFFSET_BASE_L4,
                                 (unsigned long)PAGE_OFFSET_BASE_L5};

  for (int i = 0; i < 2; i++) {
    struct summary s;
    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));

    unsigned long base = refs[i] + 20ul * align;
    t_stage.virt_page_offset_unrandomized = refs[i];
    t_stage.vslots = 60;
    t_stage.virt_page_offset_min = refs[i];
    t_stage.virt_page_offset_max = base;
    t_stage.virt_page_offset_slots = 21;
    /* Pinned, so the offset annotates a resolved value rather than one end of
     * a bracket: a window one grain wide holds a grid point at each end, which
     * is two candidates, and an offset from one of them measures nothing. */
    t_stage.virt_page_offset_likely_min = base;
    t_stage.virt_page_offset_likely_max = base;
    t_stage.virt_page_offset_likely_slots = 1;

    set_render_mode(OUT_TEXT);
    capture_stdout(wrap_render_summary, &s);
    char off[32], wrong[48];
    snprintf(off, sizeof(off), "off +0x%lx", 20ul * align);
    /* What measuring from the OTHER level's base would print. */
    long bad = (long)(base - refs[i ^ 1]);
    snprintf(wrong, sizeof(wrong), "off %s0x%lx", bad < 0 ? "-" : "+",
             (unsigned long)(bad < 0 ? -bad : bad));
    TH_CHECK(strstr(render_cap, off) != NULL);
    TH_CHECK(strstr(render_cap, wrong) == NULL);
    set_render_mode(OUT_TEXT);
  }

  /* Level unresolved: the base is still known and still headlined, but there
   * is nothing sound to measure it from, so no offset is claimed. */
  {
    struct summary s;
    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));

    unsigned long base = (unsigned long)PAGE_OFFSET_BASE_L4 + 20ul * align;
    t_stage.virt_page_offset_unrandomized = 0;
    t_stage.vslots = 60;
    t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET_BASE_L4;
    t_stage.virt_page_offset_max = base;
    t_stage.virt_page_offset_slots = 21;
    /* Pinned, so the offset annotates a resolved value rather than one end of
     * a bracket: a window one grain wide holds a grid point at each end, which
     * is two candidates, and an offset from one of them measures nothing. */
    t_stage.virt_page_offset_likely_min = base;
    t_stage.virt_page_offset_likely_max = base;
    t_stage.virt_page_offset_likely_slots = 1;

    set_render_mode(OUT_TEXT);
    capture_stdout(wrap_render_summary, &s);
    char hex[32];
    snprintf(hex, sizeof(hex), "0x%lx", base);
    TH_CHECK(strstr(render_cap, hex) != NULL);
    TH_CHECK(strstr(render_cap, "off ") == NULL);
    set_render_mode(OUT_TEXT);
  }

#endif
}

/* JSON carries no offset annotation, so a consumer recovers the
 * RANDOMIZE_MEMORY slide as virt_page_offset minus the un-randomized base.
 * That base has to be published rather than left to be worked out: the obvious
 * reconstruction, range-testing virt_page_offset against the two known x86_64
 * bases, is unsound because the 4-level base lies inside the 5-level span, so a
 * sufficiently slid 5-level map reads as 4-level.
 *
 * Both bases are driven through, so a field wired to either constant satisfies
 * at most half. An unresolved level is null, as is every architecture that
 * randomizes no region bases, since subtracting a zero would return the base
 * itself as the slide — and the pairing is asserted alongside it, the two
 * fields being useless apart. */
static void test_render_json_publishes_unrandomized_directmap_base(void) {
  const unsigned long refs[] = {
#if RANDOMIZE_MEMORY_ALIGN > 0
      (unsigned long)PAGE_OFFSET_BASE_L4, (unsigned long)PAGE_OFFSET_BASE_L5,
#endif
      0ul};

  for (size_t i = 0; i < sizeof(refs) / sizeof(refs[0]); i++) {
    struct summary s;
    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));

    t_stage.virt_page_offset_unrandomized = refs[i];
    set_render_mode(OUT_JSON);
    capture_stdout(wrap_render_summary, &s);

    char want[80];
    if (refs[i])
      snprintf(want, sizeof(want),
               "\"virt_page_offset_unrandomized\": \"0x%016lx\"", refs[i]);
    else
      snprintf(want, sizeof(want), "\"virt_page_offset_unrandomized\": null");
    TH_CHECK(strstr(render_cap, want) != NULL);
    /* The minuend the slide is taken from, in the same object. */
    TH_CHECK(strstr(render_cap, "\"virt_page_offset\":") != NULL);
    set_render_mode(OUT_TEXT);
  }
}

/* The windows the next render states for one quantity, in place of the staged
 * ones: the staging reads a zero edge as unstated, and a base of zero is a case
 * under test. */
static enum kasld_quantity t_exact_q;
static struct kasld_report_window t_exact_proven, t_exact_likely;

static void wrap_render_exact_windows(void *arg) {
  memset(&wrap_render_rep, 0, sizeof(wrap_render_rep));
  test_build_report((const struct summary *)arg, &wrap_render_rep);
  for (int i = 0; i < wrap_render_rep.n_quantities; i++)
    if (wrap_render_rep.quantities[i].q == t_exact_q) {
      wrap_render_rep.quantities[i].guaranteed = t_exact_proven;
      wrap_render_rep.quantities[i].likely = t_exact_likely;
    }
  render_staged_report();
}

/* JSON's layout.virt_page_offset is the direct map's base or null. A consumer
 * translates addresses through it, so neither end of an open window, nor a
 * likely value, nor this build's default may appear there. A proven zero is a
 * base: s390 maps from there. The likely value is still published, in the
 * object that grades it. */
static void test_render_json_directmap_base_only_where_proven(void) {
  const unsigned long base = layout.virt_kernel_vas_start + 0x1000000ul;
  const unsigned long top = base + 0x1000000ul;
  const struct {
    unsigned long lo, hi, likely;
    int has_hi, proven;
  } cases[] = {
      {base, base, 0, 1, 1},  /* pinned */
      {0, 0, 0, 1, 1},        /* pinned at zero */
      {base, top, 0, 1, 0},   /* open window */
      {base, top, top, 1, 0}, /* open, one likely value */
      {base, 0, 0, 0, 0},     /* a floor and no ceiling */
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct summary s;
    char want[80];
    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));

    stage_window(&t_exact_proven, cases[i].lo, cases[i].hi,
                 cases[i].proven ? 1 : 64);
    t_exact_proven.present = t_exact_proven.has_lo = 1;
    t_exact_proven.has_hi = cases[i].has_hi;
    stage_window(&t_exact_likely, cases[i].likely, cases[i].likely, 1);

    t_exact_q = Q_PAGE_OFFSET;

    set_render_mode(OUT_JSON);
    capture_stdout(wrap_render_exact_windows, &s);
    set_render_mode(OUT_TEXT);

    /* The map calls the base known in the same cases, zero included. */
    for (int k = 0; k < wrap_render_map.virt.n_regions; k++)
      if (wrap_render_map.virt.regions[k].id == VR_DIRECTMAP)
        TH_CHECK(wrap_render_map.virt.regions[k].base_known == cases[i].proven);

    if (cases[i].proven)
      snprintf(want, sizeof(want), "\"virt_page_offset\": \"0x%016lx\"",
               cases[i].lo);
    else
      snprintf(want, sizeof(want), "\"virt_page_offset\": null");
    TH_CHECK(strstr(render_cap, want) != NULL);
    if (cases[i].likely) {
      snprintf(want, sizeof(want), "\"likely\": { \"min\": \"0x%016lx\"",
               cases[i].likely);
      TH_CHECK(strstr(render_cap, want) != NULL);
    }
  }
}

/* JSON's layout object states the image bases' proven windows and the physical
 * grid, all from the model. A physical edge at 0 is an edge: a kernel can run
 * at the bottom of RAM. Only a window that is absent reads null. */
static void test_render_json_layout_states_the_image_windows(void) {
  struct test_bases sb = t_base;
  const unsigned long lo = t_base.virt_min + 0x1000000ul;
  const struct {
    unsigned long lo, hi;
    int present;
  } cases[] = {
      {0x1000000ul, 0x3000000ul, 1}, /* open window */
      {0, 0x3000000ul, 1},           /* open from the bottom of RAM */
      {0, 0, 1},                     /* pinned there */
      {0, 0, 0},                     /* nothing stated */
  };

  t_base.virt_min = lo;
  t_base.virt_max = lo + 0x800000ul;
  t_base.phys_align = 0x40000ul;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct summary s;
    char want[96];
    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));

    stage_window(&t_exact_proven, cases[i].lo, cases[i].hi,
                 cases[i].lo == cases[i].hi ? 1 : 64);
    t_exact_proven.present = cases[i].present;
    t_exact_proven.has_lo = t_exact_proven.has_hi = cases[i].present;
    memset(&t_exact_likely, 0, sizeof(t_exact_likely));
    t_exact_q = Q_PHYS_IMAGE_BASE;

    set_render_mode(OUT_JSON);
    capture_stdout(wrap_render_exact_windows, &s);
    set_render_mode(OUT_TEXT);

    snprintf(want, sizeof(want), "\"virt_image_base_min\": \"0x%016lx\"", lo);
    TH_CHECK(strstr(render_cap, want) != NULL);
    snprintf(want, sizeof(want), "\"virt_image_base_max\": \"0x%016lx\"",
             lo + 0x800000ul);
    TH_CHECK(strstr(render_cap, want) != NULL);
    TH_CHECK(strstr(render_cap, "\"phys_kaslr_align\": \"0x40000\"") != NULL);
    if (cases[i].present)
      snprintf(want, sizeof(want),
               "\"phys_kaslr_text_min\": \"0x%016lx\",\n"
               "    \"phys_kaslr_text_max\": \"0x%016lx\"",
               cases[i].lo, cases[i].hi);
    else
      snprintf(want, sizeof(want),
               "\"phys_kaslr_text_min\": null,\n"
               "    \"phys_kaslr_text_max\": null");
    TH_CHECK(strstr(render_cap, want) != NULL);
  }
  t_base = sb;
}

/* The residual search space is stated against the space the KASLR window
 * started with, so a reader can tell whether almost everything or almost
 * nothing was recovered — "24 remain" says nothing on its own. Where that
 * baseline is not known the residual stands alone: a denominator borrowed from
 * a quantity whose honest top is an addressable range rather than a
 * randomization window would read as KASLR entropy the kernel never had. */
static void test_render_entropy_states_its_baseline(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 24;
  t_stage.vtop_slots = 512;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "24 of 512") != NULL);

  t_stage.vtop_slots = 0; /* baseline unknown */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "24") != NULL);
  TH_CHECK(strstr(render_cap, "of 512") == NULL);
  set_render_mode(OUT_TEXT);
}

/* Every window row states its grade, including one with no speculative line
 * above it to contrast against. Within a single readout some quantities carry
 * a likely window and others do not; an unlabelled range would then be
 * indistinguishable from an unstated grade rather than reading as guaranteed,
 * and the reader could not tell which of the two windows a row belongs to. */
static void test_render_window_row_always_graded(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  unsigned long align = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  t_stage.vslots = 60;
  /* A bounded direct-map window and deliberately NO likely window. */
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET_BASE_L4;
  t_stage.virt_page_offset_max =
      (unsigned long)PAGE_OFFSET_BASE_L4 + 12ul * align;
  t_stage.virt_page_offset_slots = 13;
  t_stage.virt_page_offset_likely_min = 0;
  t_stage.virt_page_offset_likely_max = 0;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Direct Map Base") != NULL);
  TH_CHECK(strstr(render_cap, GRADE_LIKELY) == NULL); /* none to show */
  TH_CHECK(strstr(render_cap, GRADE_GUARANTEED) !=
           NULL); /* graded regardless */
  /* The count reconciles with the window it is printed beside: a closed
   * 12-slot span holds 13 candidates. */
  TH_CHECK(strstr(render_cap, "13") != NULL);
  set_render_mode(OUT_TEXT);
#endif
}

/* The Phys/Virt coupling line states a static architectural property, so it is
 * present whenever the readout reaches the layout: every arch has both a
 * physical and a virtual image base row, so there is always something to
 * relate. What governs it is the posture — the unsupported and disabled banners
 * answer the base question themselves and stop before the layout, in text and
 * markdown alike, so neither may state a coupling there.
 *
 * Runs on every arch: the two wordings ("move together (coupled)" and
 * "randomize independently") share an opening, so one assertion covers both,
 * and the phrase belongs to kasld_coupling_descr() alone. Nothing here writes
 * to `layout` — the note no longer depends on its contents. */
static void test_render_coupling_note(void) {
  struct summary s;

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60; /* keep the regular KASLR readout path */

  /* KASLR live: stated by both formats that carry it. */
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "physical and virtual text") != NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Phys/Virt coupling") != NULL);

  /* Unsupported: the banner is the whole answer, and no coupling follows it. */
  s.posture = RPOSTURE_UNSUPPORTED;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "physical and virtual text") == NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Phys/Virt coupling") == NULL);
  s.posture = RPOSTURE_RANDOMIZED;

  /* Disabled: likewise. */
  s.posture = RPOSTURE_DISABLED;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "physical and virtual text") == NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Phys/Virt coupling") == NULL);
  s.posture = RPOSTURE_RANDOMIZED;

  set_render_mode(OUT_TEXT);
}

/* A reordered (non-canonical) kernel-text function order surfaces a Caution in
 * the markdown readout, mirroring the text headline warning: a leaked address
 * no longer generalises through a generic System.map. Canonical order is
 * silent. */
static void test_render_markdown_text_order_caution(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60; /* keep the KASLR readout path alive */

  scalar_facts[num_scalar_facts].fact = SF_TEXT_ORDER;
  scalar_facts[num_scalar_facts].value = TEXT_ORDER_STATIC;
  scalar_facts[num_scalar_facts].conf = CONF_PARSED;
  scalar_facts[num_scalar_facts].origin = test_origin("fingerprint");
  num_scalar_facts++;

  set_render_mode(OUT_MARKDOWN); /* markdown */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "**Caution:**") != NULL);
  TH_CHECK(strstr(render_cap, "non-canonical") != NULL);

  /* Per-boot (dynamic) variant carries the stronger wording. */
  scalar_facts[0].value = TEXT_ORDER_DYNAMIC;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "per-boot randomized") != NULL);

  /* Canonical order → no caution. */
  scalar_facts[0].value = TEXT_ORDER_CANONICAL;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "**Caution:**") == NULL);

  set_render_mode(OUT_TEXT);
  num_scalar_facts = 0;
}

/* The verbose Memory-KASLR candidate count is the hole-aware one the report
 * model carries, NOT a renderer-local (max-min)/align. Set a slot count the
 * naive formula could never produce for this window and assert it is what
 * renders. */
static void test_render_memory_kaslr_uses_stored_slots(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  t_stage.vslots = 60; /* keep render_kaslr_text from early-returning */
  /* Both-sided direct-map window (portable constants). */
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET + 0x01000000ul;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET + 0x09000000ul;
  t_stage.virt_page_offset_slots = 7; /* engine-supplied; naive width gives 0 */

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  /* The engine-supplied count is used verbatim in the row's Candidates
     cell; a naive (max-min)/align would give a different number. */
  {
    const char *row = strstr(render_cap, "Direct Map Base");
    const char *eol;
    char line[256];
    TH_CHECK(row != NULL);
    eol = strchr(row, '\n');
    TH_CHECK(eol != NULL);
    TH_CHECK((size_t)(eol - row) < sizeof(line));
    snprintf(line, (size_t)(eol - row) + 1, "%s", row);
    TH_CHECK(strstr(line, " 7  ") != NULL);
  }
#endif
}

/* json and markdown must carry the hole-aware candidate count for the
 * memory-KASLR windows. A consumer cannot recompute it: interior C_EXCLUDE
 * holes are carved at read time inside quantity_slots() and never reach the
 * wire, so (max - min) / align is the hole-blind figure, not this one. */
/* The Grain cell distinguishes a pitch from a floor under one, and the count
 * beside a floor is published as a ceiling.
 *
 * An image base's alignment is resolved with C_AT_LEAST_ALIGN and nothing caps
 * it, so a kernel built more coarsely aligned sits on fewer placements than the
 * row states. Printing the alignment bare states it as fact, and the count
 * beside it then reads as exact.
 *
 * Asserted against the builder's own rule rather than against a list of
 * quantities, so the arch decides which rows are which: where the architecture
 * fixes the memory-randomization pitch the memory rows are exact, and where it
 * does not they are floors like the image bases. */
/* A markdown Evidence group that carries an edge is named by that edge.
 *
 * The output contract fixes this: a group carrying an edge resolves to a base
 * address, and only a group of interior samples alone resolves to the span they
 * prove is inside the region. Two ways to break it, both of which produce a
 * plausible-looking row -- span the base against the interior samples beside
 * it, or represent the group with section_consensus(), which ranks confidence
 * above position and so hands back an interior sample whenever one outranks the
 * base.
 *
 * Staged with the interior sample at HIGHER confidence than the base, because
 * that is the ordering under which a position-blind pick goes wrong; with the
 * base ranked top, both a correct and an incorrect rule return it. */
/* A baseline that equals the count is stated, not collapsed to a bare number.
 *
 * Three states share the Candidates cell: no baseline is modelled, a baseline
 * exists and evidence narrowed below it, and a baseline exists that evidence
 * did not narrow at all. The last two both printed a bare count, so a reader
 * could not tell "the kernel had this many choices and none were excluded" from
 * "no baseline is modelled for this quantity" -- and the documented reading was
 * the wrong one for whichever quantity had no model.
 *
 * Asserted in both directions from one staging, since the difference is the
 * whole point: same count, baseline present versus absent. */
/* The readout never emits two blank lines in a row.
 *
 * Each block spaces itself from what precedes it and spaces nothing after; two
 * blocks that both supply a separator put a hole in the output. That is what
 * separated the two Notes below the table by two blank lines while leaving the
 * Evidence heading with none, and it is invisible to every other guard here --
 * the width check measures columns, the parity checks compare values, and
 * neither reads the shape of the page. */
static void test_render_readout_has_no_double_blank(void) {
  struct summary s;
  const char *p;
  int run = 0, worst = 0;

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  s.vtext = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;

  capture_stdout(wrap_render_summary, &s);

  for (p = render_cap; *p; p++) {
    if (*p != '\n')
      continue;
    if (p[1] == '\n') {
      if (++run > worst)
        worst = run;
    } else {
      run = 0;
    }
  }
  /* One blank line between blocks is the separator; two is the defect. */
  TH_CHECK(worst <= 1);
}

/* The verbose block states a baseline the model carries.
 *
 * This is the one loss no other guard here can see. The corpus diffs that
 * justify renderer changes render the DEFAULT readout; `tests/replay` runs
 * every mode but only checks the binary survives; `check-render-parity`
 * compares the formats against EACH OTHER, so a figure that disappears from all
 * of them at once leaves them in perfect agreement. That is exactly how the
 * direct map's
 * "~4 of 15 bits" once shipped as "~4 bits" -- the commit was justified by a
 * corpus diff over the Layout rows, and the line that lost its denominator was
 * not a Layout row.
 *
 * Asserted as a relation against the model rather than against saved output: a
 * golden file would need one per fixture per architecture, would fail on every
 * intentional change, and would be regenerated on sight. */
static void test_render_verbose_states_the_baseline(void) {
  struct summary s;
  const char *line, *eol;

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  t_stage.vtop_slots = 505;
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;

  line = strstr(render_cap, "Virtual entropy:");
  TH_CHECK(line != NULL);
  eol = strchr(line, '\n');
  TH_CHECK(eol != NULL);
  /* The baseline is carried, so the line must state what the residual is
   * measured against. */
  TH_CHECK(memchr(line, 'o', (size_t)(eol - line)) != NULL &&
           strstr(line, " of ") != NULL && strstr(line, " of ") < eol);

  /* The converse, so the assertion above cannot pass on a line that always
   * says "of": with no baseline modelled, the residual stands alone. */
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  t_stage.vtop_slots = 0;
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;

  line = strstr(render_cap, "Virtual entropy:");
  TH_CHECK(line != NULL);
  eol = strchr(line, '\n');
  TH_CHECK(eol != NULL);
  TH_CHECK(strstr(line, " of ") == NULL || strstr(line, " of ") > eol);
}

static void test_render_baseline_equal_to_count_is_stated(void) {
  struct summary s;

  /* Baseline present and equal to the count. */
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 505;
  t_stage.vtop_slots = 505;
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  TH_CHECK(strstr(render_cap, "505 of 505") != NULL);

  /* Same count, no baseline: bare, which is the only thing bare says. */
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 505;
  t_stage.vtop_slots = 0;
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  TH_CHECK(strstr(render_cap, "505 of") == NULL);
  TH_CHECK(strstr(render_cap, "505") != NULL);
}

static void test_render_markdown_evidence_names_the_edge(void) {
  struct summary s;
  /* From the arch's own text window, not written as addresses: a literal here
   * is one arch's number compiled for all of them, and truncates where an
   * unsigned long is 32 bits. */
  const unsigned long base = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;
  const unsigned long inside = base + 0x234000ul;
  char addr[32];

  if (!base || inside <= base) {
    fprintf(stderr, "(skipped: no usable text window on this target) ");
    return;
  }

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  {
    struct result *r = push_result();
    r->type = KASLD_TYPE_VIRT;
    r->region = REGION_KERNEL_IMAGE;
    r->pos = POS_BASE;
    r->conf = CONF_INFERRED;
    r->lo = base;
    r->set_mask = LO_SET;
    add_origin(r, "synthetic_base");
    r->method_set = 1u << KM_PARSED;
  }
  {
    struct result *r = push_result();
    r->type = KASLD_TYPE_VIRT;
    r->region = REGION_KERNEL_IMAGE;
    r->pos = POS_INTERIOR;
    r->conf = CONF_PARSED; /* outranks the base */
    r->sample = inside;
    r->set_mask = SAMPLE_SET;
    add_origin(r, "synthetic_interior");
    r->method_set = 1u << KM_PARSED;
  }

  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  snprintf(addr, sizeof addr, "`0x%016lx`", base);
  TH_CHECK(strstr(render_cap, addr) != NULL);
  /* The interior sample must not stand in for the group's address, whether as
   * the anchor itself or as the far end of a span rooted at the base. */
  snprintf(addr, sizeof addr, "`0x%016lx` |", inside);
  TH_CHECK(strstr(render_cap, addr) == NULL);
  snprintf(addr, sizeof addr, "- `0x%016lx`", inside);
  TH_CHECK(strstr(render_cap, addr) == NULL);
}

static void test_render_grain_states_a_floor_as_one(void) {
  struct summary s;
  const char *line;

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  s.vtext = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;

  set_render_mode(
      OUT_MARKDOWN); /* markdown: one row per line, no width budget */
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  /* An image base whose alignment nothing resolved is a floor on every arch:
   * the architectural minimum is a bound, not the granularity the kernel was
   * built with. The converse -- a resolved granularity dropping the marker --
   * belongs with the report model, which is where the estimate lives. */
  line = strstr(render_cap, "| Virtual Image Base |");
  TH_CHECK(line != NULL);
  {
    const char *eol = strchr(line, '\n');
    TH_CHECK(eol != NULL);
    TH_CHECK(memchr(line, '>', (size_t)(eol - line)) != NULL);
  }

  /* json publishes the same judgement as a field rather than a glyph. */
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "\"slots_upper_bound\": true") != NULL);
  TH_CHECK(q_grain_exact(Q_VIRT_IMAGE_BASE, NULL,
                         (unsigned long)KASLR_VIRT_ALIGN) == 0);
}

static void test_render_memory_kaslr_slots_reach_machine_formats(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  unsigned long align = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET_BASE_L4;
  t_stage.virt_page_offset_max =
      (unsigned long)PAGE_OFFSET_BASE_L4 + 8ul * align;
  t_stage.virt_page_offset_slots = 7; /* engine value; a naive width gives 9 */
  t_stage.virt_page_offset_bits = 3;

  set_render_mode(OUT_JSON); /* json */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"slots\": 7") != NULL);
  TH_CHECK(strstr(render_cap, "\"entropy_bits\": 3") != NULL);

  /* Markdown reports the same hole-aware count in the Layout table's search
     space column. Bits stay a machine-format figure: the human table states
     the candidate count itself, which is the same fact without the log. */
  set_render_mode(OUT_MARKDOWN); /* markdown */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "| 7 | 1 GiB |") != NULL);
  set_render_mode(OUT_TEXT);
#endif
}

/* A slide is stated as far as it is known, in every format.
 *
 * Three states: known as well as the base, only likely beside a proven base,
 * and unknown. An unknown one must never reach a reader as a number -- zero
 * least of all, since zero is what an un-randomized kernel has. */
static void test_render_slide_states(void) {
  struct summary s;
  struct test_bases sb = t_base;
  const unsigned long align = (unsigned long)KASLR_VIRT_ALIGN;
  const long D = (long)(4 * align);
  const unsigned long base =
      (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 8 * align;
  enum { PROVEN, LIKELY_LINK, UNKNOWN };

  for (int state = PROVEN; state <= UNKNOWN; state++)
    for (int off = 0; off < 2; off++) {
      char note[64], num[64], one[64], link[64];
      reset_results();
      reset_comp_logs();
      stage_likely_reset();
      num_scalar_facts = 0;
      memset(&s, 0, sizeof(s));
      memset(&t_stage, 0, sizeof(t_stage));
      s.vtext = base;
      t_stage.default_base = base;
      s.posture = off ? RPOSTURE_DISABLED : RPOSTURE_RANDOMIZED;
      t_base.virt_min = t_base.virt_max = base;
      t_base.virt_align = align;
      t_stage.vslots = 1;
      t_stage.has_vslide = state != UNKNOWN;
      t_stage.vslide = state != UNKNOWN ? D : 0;
      t_stage.vslide_likely = t_stage.vlink_likely = state == LIKELY_LINK;

      snprintf(note, sizeof(note), "slide +0x%lx", (unsigned long)D);
      snprintf(num, sizeof(num), "\"slide_bytes\": %ld,", D);
      snprintf(one, sizeof(one), " slide=+0x%lx(%ld) ", (unsigned long)D, D);
      snprintf(link, sizeof(link), "0x%016lx", base - (unsigned long)D);

      /* JSON states the displacement whatever caused it. */
      set_render_mode(OUT_JSON);
      capture_stdout(wrap_render_summary, &s);
      TH_CHECK((strstr(render_cap, num) != NULL) == (state != UNKNOWN));
      TH_CHECK((strstr(render_cap, "\"slide_bytes\": null,") != NULL) ==
               (state == UNKNOWN));
      TH_CHECK((strstr(render_cap, "\"slide_speculative\": true") != NULL) ==
               (state == LIKELY_LINK));

      /* One line has no mark for a likely value, so it withholds one. */
      set_render_mode(OUT_ONELINE);
      capture_stdout(wrap_render_summary, &s);
      TH_CHECK((strstr(render_cap, one) != NULL) == (state == PROVEN && !off));
      TH_CHECK((strstr(render_cap, " slide=na ") != NULL) ==
               !(state == PROVEN && !off));

      /* The tables mark it, and leave an unknown one out. */
      for (int md = 0; md < 2; md++) {
        verbose = !md;
        set_render_mode(md ? OUT_MARKDOWN : OUT_TEXT);
        capture_stdout(wrap_render_summary, &s);
        verbose = 0;
        const char *at = strstr(render_cap, note);
        TH_CHECK((at != NULL) == (state != UNKNOWN && !off));
        if (at)
          TH_CHECK((strncmp(at + strlen(note), " (likely)", 9) == 0) ==
                   (state == LIKELY_LINK));
        TH_CHECK(state != UNKNOWN || strstr(render_cap, "slide ") == NULL);

        at = strstr(render_cap, link);
        if (!off) {
          TH_CHECK((at != NULL) == (state != UNKNOWN));
          TH_CHECK((strstr(render_cap, "Link address") != NULL) ==
                   (state != UNKNOWN));
          TH_CHECK(strstr(render_cap, "Compile-time default") == NULL);
        }
      }
      set_render_mode(OUT_TEXT);
    }

  t_base = sb;
  memset(&t_stage, 0, sizeof(t_stage));
}

/* The image base under the no-slide postures (KASLR unsupported / disabled),
 * across every format that reports it and every shape the engine can resolve.
 *
 * Two rules, one table:
 *
 *   1. The base comes from the ENGINE, never from the compile-time default.
 *      The default is a build-time constant a differently-configured kernel
 *      does not honour. Live witness: an Alpine armv7 kernel built VMSPLIT_2G
 *      has _text at 0x80008000 while its arch default is 0xc0008000 -- printing
 *      the default there states a wrong address as the answer.
 *   2. The default appears only as a remark, and the remark's verdict is a
 *      property of the resolved BOUNDS, not of how a format drew them. It is
 *      "ruled out" exactly when a known edge lies on the wrong side of it; an
 *      unresolved edge rules nothing out. Containment is not corroboration --
 *      that armv7 default sits inside the proven bounds and is still wrong --
 *      so the surviving verdict claims only "still possible".
 *
 * Portable: every address is built from this arch's own text floor and KASLR
 * alignment, so nothing here can overflow a 32-bit unsigned long. */
static void check_static_base_case(int posture_disabled, unsigned long lo,
                                   unsigned long hi, unsigned long dflt,
                                   const char *want_verdict, int json_mode,
                                   int md_mode, int want_verbose) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct test_bases sb = t_base;
  t_base.virt_min = lo;
  t_base.virt_max = hi;
  s.posture = posture_disabled ? RPOSTURE_DISABLED : RPOSTURE_UNSUPPORTED;
  t_stage.default_base = dflt;

  verbose = want_verbose;
  set_render_mode(json_mode ? OUT_JSON : md_mode ? OUT_MARKDOWN : OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  verbose = 0;

  t_base = sb;

  /* Every format renders the resolved window through the shared Layout table,
   * which right-aligns addresses without zero-filling, so one expected string
   * serves all three. A per-format width here would only re-assert that the
   * formats spell a value differently, which is the thing they no longer do. */
  char abuf[40];
  if (lo) {
    snprintf(abuf, sizeof(abuf), "0x%lx", lo);
    TH_CHECK(strstr(render_cap, abuf) != NULL);
  }
  if (hi) {
    snprintf(abuf, sizeof(abuf), "0x%lx", hi);
    TH_CHECK(strstr(render_cap, abuf) != NULL);
  }

  const char *rem = strstr(render_cap, "The compile-time default");
  if (!want_verdict) {
    TH_CHECK(rem == NULL);
    return;
  }
  TH_CHECK(rem != NULL);
  const char *eol = strchr(rem, '\n');
  char line[256];
  TH_CHECK(eol != NULL);
  TH_CHECK((size_t)(eol - rem) < sizeof(line));
  snprintf(line, (size_t)(eol - rem) + 1, "%s", rem);
  /* The verdict, the default, and no grade word: the remark is a sentence
   * about a constant, never a row on the confidence ladder. */
  TH_CHECK(strstr(line, want_verdict) != NULL);
  snprintf(abuf, sizeof(abuf), "0x%lx", dflt);
  TH_CHECK(strstr(line, abuf) != NULL);
  TH_CHECK(strstr(line, GRADE_GUARANTEED) == NULL);
  TH_CHECK(strstr(line, GRADE_LIKELY) == NULL);
}

static void test_render_static_base_prefers_engine_window(void) {
  unsigned long al = t_base.virt_align ? t_base.virt_align : 0x1000;
  /* Grid-aligned so the readout's own edge snapping is a no-op and the printed
   * edges are the ones set here. */
  unsigned long b = (t_base.virt_min + al - 1) & ~(al - 1);
  /* The "below" case uses b itself as the compile-time default, and a default
     of 0 is the renderer's "no default known" sentinel. Where the arch floors
     text at 0 (s390), start a grid step up so the case still carries an
     address. */
  if (!b)
    b = al;
  unsigned long lo = b + al * 2;
  unsigned long hi = b + al * 6;
  unsigned long inside = b + al * 4;
  unsigned long below = b;          /* < lo */
  unsigned long above = b + al * 8; /* > hi */

  struct {
    const char *name;
    unsigned long lo, hi, dflt;
    const char *want;
  } cases[] = {
      /* Closed range. */
      {"inside", lo, hi, inside, "still possible"},
      {"below", lo, hi, below, "ruled out"},
      {"above", lo, hi, above, "ruled out"},
      /* Pinned: the default either IS the answer (nothing to remark on) or is
         ruled out by the same edge test, with no special case. */
      {"pin is default", inside, inside, inside, NULL},
      {"pin elsewhere", inside, inside, below, "ruled out"},
      /* Half-bounds: an unresolved edge rules nothing out on that side. A
         ceiling alone cannot exclude a default beneath it. */
      {"ceiling only, under", 0, hi, inside, "still possible"},
      {"ceiling only, over", 0, hi, above, "ruled out"},
      {"floor only, over", lo, 0, inside, "still possible"},
      {"floor only, under", lo, 0, below, "ruled out"},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    /* Both postures, and every format that carries the base: the compact
       readout, the verbose text block, and markdown. A representation
       difference between them is fine; a different verdict is a bug. */
    for (int disabled = 0; disabled <= 1; disabled++) {
      check_static_base_case(disabled, cases[i].lo, cases[i].hi, cases[i].dflt,
                             cases[i].want, 0, 0, 0);
      check_static_base_case(disabled, cases[i].lo, cases[i].hi, cases[i].dflt,
                             cases[i].want, 0, 0, 1);
      check_static_base_case(disabled, cases[i].lo, cases[i].hi, cases[i].dflt,
                             cases[i].want, 0, 1, 0);
    }
  }
}

/* The direct map's ceiling is DERIVED at display time -- the resolved base plus
 * the kernel's own RAM span -- under gates that cannot be satisfied by
 * accident. Each is asserted on its own because each fails SILENTLY: a ceiling
 * computed from the wrong span still draws a perfectly plausible band.
 *
 *   base PINNED      -- measured from a floor that is itself a lower bound, the
 *                       ceiling would carry both uncertainties while reading as
 *                       a measurement.
 *   anchor KNOWN     -- the span is counted from the physical address mapped
 *                       at the base: where RAM starts on some architectures,
 *                       and unobservable on others.
 *   highmem RULED OUT -- max_pfn spans ALL RAM, but a 32-bit linear map covers
 *                       lowmem only, so on a highmem kernel it names a ceiling
 *                       past where the mapping really ends (32-bit only).
 *   meminfo READ      -- without it an unreadable /proc/meminfo is
 *                       indistinguishable from a kernel that has no highmem.
 *
 * Every virtual value is an offset from this arch's own VAS floor, so the test
 * states real addresses on the arch under test and cannot overflow a 32-bit
 * word. */

/* A page-frame number is in the TARGET kernel's pages, so the extent is drawn
 * with that kernel's page size: the compile-time one where the architecture
 * admits a single size, and the observed SF_PAGE_SIZE where it admits several.
 * The observation is staged on the latter, since the map declines to draw an
 * extent it cannot compute soundly. */
#ifdef pfn_to_phys
#define DM_TGT_PAGE ((unsigned long)PAGE_SIZE_MIN)
#else
#define DM_TGT_PAGE 65536ul /* a 64 KiB-page target */
#endif

static void push_fact(enum kasld_scalar_fact fact, unsigned long value) {
  scalar_facts[num_scalar_facts].fact = fact;
  scalar_facts[num_scalar_facts].value = value;
  scalar_facts[num_scalar_facts++].conf = CONF_PARSED;
}

/* Memory spanning [lo, hi), as the facts a run would hold. */
static void stage_ram_span(unsigned long lo, unsigned long hi) {
  num_scalar_facts = 0;
  push_fact(SF_PHYS_MIN_PFN, lo / DM_TGT_PAGE);
  push_fact(SF_PHYS_MAX_PFN, hi / DM_TGT_PAGE);
  push_fact(SF_PHYS_MEMTOTAL, hi - lo);
#ifndef pfn_to_phys
  push_fact(SF_PAGE_SIZE, DM_TGT_PAGE);
#endif
}

static void test_render_map_directmap_extent_derived(void) {
  struct summary s;
  struct test_bases sb = t_base;
  unsigned long step = 0x100000ul;
  unsigned long base = layout.virt_kernel_vas_start + step;
  /* Where boards put RAM. The third is a start left just above a boundary by
   * firmware memory below it. */
  static const unsigned long starts[] = {
      0ul,          0x40000000ul,  0x40060000ul,
#if ULONG_MAX > 0xFFFFFFFFul
      0x80000000ul, 0x400000000ul,
#endif
  };
  char abuf[32];

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.virt_page_offset_min = base;
  t_stage.virt_page_offset_max = base; /* pinned */
  /* Inside the reach staged below. On a coupled arch the image sits inside the
   * linear map, so a ceiling drawn under it would describe a layout that cannot
   * exist and the map declines to draw the top edge at all. */
  t_base.virt_min = layout.virt_kernel_vas_start + step * 10;
  t_base.virt_max = t_base.virt_min;
  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);

  /* --- pinned base, meminfo read, no highmem: the ceiling is derived, counted
   * from the anchor wherever RAM starts. --- */
  for (size_t i = 0; i < sizeof(starts) / sizeof(starts[0]); i++) {
    unsigned long hi = starts[i] + step * 20;
    stage_ram_span(starts[i], hi);
    capture_stdout(wrap_render_summary, &s);
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET ||                              \
    LINEAR_MAP_ANCHOR == LM_ANCHOR_DRAM_BASE
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
    unsigned long anchor = (unsigned long)PHYS_OFFSET;
#else
    unsigned long anchor =
        starts[i] / LINEAR_MAP_ANCHOR_ALIGN * LINEAR_MAP_ANCHOR_ALIGN;
#endif
    snprintf(abuf, sizeof(abuf), "0x%lx", base + (hi - anchor) - 1);
    TH_CHECK(strstr(render_cap, "extent derived") != NULL);
    TH_CHECK(strstr(render_cap, abuf) != NULL);
#else
    TH_CHECK(strstr(render_cap, "extent derived") == NULL);
#endif
  }

  stage_ram_span(0, step * 20);
  snprintf(abuf, sizeof(abuf), "0x%lx", base + step * 20 - 1);

  /* --- same facts, base only a lower bound: no derivation. --- */
  t_stage.virt_page_offset_max = base + step;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "extent derived") == NULL);
  TH_CHECK(strstr(render_cap, abuf) == NULL);
  t_stage.virt_page_offset_max = base;

#if LINEAR_MAP_ANCHOR == LM_ANCHOR_DRAM_BASE
  /* --- RAM's start unreported: absent is not a start at 0. --- */
  scalar_facts[0].fact = SF_NONE;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "extent derived") == NULL);
  scalar_facts[0].fact = SF_PHYS_MIN_PFN;
#endif

#if ULONG_MAX <= 0xFFFFFFFFul
  /* --- highmem present: max_pfn is not the linear map's reach. --- */
  push_fact(SF_PHYS_LOWMEM, step * 20);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "extent derived") == NULL);
  num_scalar_facts--;

  /* --- meminfo unreadable: indistinguishable from no highmem, so decline. ---
   */
  scalar_facts[2].fact = SF_NONE; /* drop the MEMTOTAL witness */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "extent derived") == NULL);
#endif

  verbose = 0;
  set_render_mode(OUT_TEXT);
  num_scalar_facts = 0;
  t_base = sb;
}

/* The map's direct-map band is floored on the low edge of the engine's window,
 * and labelled as a bound for as long as that window is open. */
static void test_render_map_directmap_base_from_engine(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct test_bases sb = t_base;

  /* Offsets from this arch's own VAS floor, so every value is a real address
   * on the arch under test and none can overflow a 32-bit unsigned long. */
  unsigned long step = 0x100000ul;
  unsigned long po_min = layout.virt_kernel_vas_start + step;
  unsigned long po_max = layout.virt_kernel_vas_start + step * 2;

  t_stage.virt_page_offset_min = po_min;
  t_stage.virt_page_offset_max = po_max;
  /* Put the text band clear of the direct-map floor. A decoupled arch draws no
   * direct-map band at all when the two coincide (there the region proves
   * nothing the text band does not already say) -- and on s390 the VAS floor
   * plus one step lands exactly on VIRT_TEXT_PLAUSIBLE_MIN. */
  t_base.virt_min = layout.virt_kernel_vas_start + step * 10;
  t_base.virt_max = t_base.virt_min;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  t_base = sb;

  const char *map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  const char *dmap = strstr(map, "direct map");
  TH_CHECK(dmap != NULL);

  /* Bound the search to the virtual column. */
  const char *end = strstr(map, "Physical address space");
  size_t vlen = end ? (size_t)(end - map) : strlen(map);

  char abuf[32];
  snprintf(abuf, sizeof(abuf), "0x%lx", po_min);
  const char *good = strstr(map, abuf);
  TH_CHECK(good != NULL && (size_t)(good - map) < vlen);

  /* And the floor is not promoted to a proven address while the engine still
   * holds a window around it: the band's own label line says which it is. */
  const char *eol = strchr(dmap, '\n');
  TH_CHECK(eol != NULL);
  char line[256];
  size_t ln = (size_t)(eol - dmap);
  if (ln >= sizeof(line))
    ln = sizeof(line) - 1;
  memcpy(line, dmap, ln);
  line[ln] = '\0';
  TH_CHECK(strstr(line, "base proven") == NULL);
  /* A band of its own words it as a bound; a row in a shared band says the base
   * is unresolved. */
  TH_CHECK(strstr(line, "lower bound") != NULL ||
           strstr(line, "base unresolved") != NULL);
}

/* A band that the band above it OVERLAPS has no bookend to carry its top edge:
 * the transition is suppressed (an overlap has no boundary to draw), so the
 * last address in the column is the overlapping band's floor -- below this
 * band's ceiling. The ceiling then went unstated entirely, and where a leak had
 * widened the band, that leak printed above BOTH of the band's bookends and
 * broke the descending column. Live on aarch64: the engine's module window
 * spans most of the kernel VAS and so covers the direct map, and the
 * direct-map band drew one address as both of its bookends with its own
 * interior leak 64 MiB above them.
 *
 * Every address here is an offset from this arch's own VAS floor, so the case
 * is built the same way on a 32- and a 64-bit target. */
static void test_render_map_overlapped_band_states_its_ceiling(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  unsigned long sv_ms = module_band.lo;
  unsigned long sv_me = module_band.hi;
  struct test_bases sb = t_base;

  unsigned long step = 0x100000ul;
  unsigned long base = layout.virt_kernel_vas_start;
  /* A module window straddling the direct-map base: the two bands overlap and
   * neither can print the other's ceiling as a shared bookend. */
  module_band.lo = base + step;
  module_band.hi = base + step * 3;
  t_stage.virt_page_offset_min = base + step * 2;
  t_stage.virt_page_offset_max = base + step * 2;
  t_base.virt_min = base + step * 10;
  t_base.virt_max = base + step * 10;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  unsigned long mod_end = module_band.hi;
  module_band.lo = sv_ms;
  module_band.hi = sv_me;
  t_base = sb;

  const char *map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  const char *end = strstr(map, "Physical address space");
  size_t vlen = end ? (size_t)(end - map) : strlen(map);

  /* The overlapped band's ceiling is stated, and stated as what it is: an edge
   * that overlaps the band drawn above it, not a bookend of its own. */
  char abuf[32];
  snprintf(abuf, sizeof(abuf), "0x%lx", mod_end);
  const char *hit = NULL;
  for (const char *p = map; p && (size_t)(p - map) < vlen;
       p = strchr(p + 1, '\n')) {
    const char *nl = strchr(p + 1, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    char line[256];
    if (len >= sizeof(line))
      len = sizeof(line) - 1;
    memcpy(line, p, len);
    line[len] = '\0';
    if (strstr(line, abuf) && strstr(line, "overlaps the band above")) {
      hit = p;
      break;
    }
  }
  TH_CHECK(hit != NULL);
}

/* The trailing hint is a footer, so it must come after everything it
 * advertises. It was emitted from inside the readout, which put it BETWEEN the
 * readout and the map -- where it reads as a section divider. Nothing caught
 * that, because without --map there was no content after it to be wrong about.
 * The hint also names only what this run did not already produce. */
static void test_render_footer_hint_is_last(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  verbose = 0;

  /* No --map: the hint stands alone and offers the map. */
  map_mode = 0;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  const char *hint = strstr(render_cap, "[-v:");
  TH_CHECK(hint != NULL);
  TH_CHECK(strstr(hint, "memory map") != NULL);

  /* --map: the hint follows the diagram, and stops offering what is already
   * on screen. */
  map_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  const char *map = strstr(render_cap, "Virtual address space");
  hint = strstr(render_cap, "[-v:");
  TH_CHECK(map != NULL);
  TH_CHECK(hint != NULL);
  TH_CHECK(hint > map);
  TH_CHECK(strstr(hint, "memory map") == NULL);
  map_mode = 0;
}

/* Reads a physical-map boundary line -- an address alone on its line, with at
 * most the speculative tag after it. Leak rows carry a `[tag] name` suffix and
 * are inside a band, not edges of one, so they are rejected here. */
/* A BOUNDARY line of the map: an address joined to the rail by one of the
 * junctions that mark an edge between bands. The tick junction is deliberately
 * rejected -- it marks a single address INSIDE a band, and those are not edges.
 * Keying on the junction rather than on what follows the address also admits
 * the bottom bookend, which carries a trailing note. */
static int map_boundary_addr(const char *line, unsigned long *out) {
  const char *p = line;
  while (*p == ' ')
    p++;
  if (p[0] != '0' || p[1] != 'x')
    return 0;
  char *end;
  unsigned long v = strtoul(p + 2, &end, 16);
  if (end == p + 2)
    return 0;
  if (*end != ' ')
    return 0;
  end++;
  size_t arm = strlen(RAIL_ARM(&out_style));
  if (strncmp(end, RAIL_ARM(&out_style), arm) != 0)
    return 0;
  end += arm;
  if (strncmp(end, RAIL_EDGE(&out_style), strlen(RAIL_EDGE(&out_style))) != 0 &&
      strncmp(end, RAIL_TOP(&out_style), strlen(RAIL_TOP(&out_style))) != 0 &&
      strncmp(end, RAIL_BOTTOM(&out_style), strlen(RAIL_BOTTOM(&out_style))) !=
          0)
    return 0;
  *out = v;
  return 1;
}

/* The physical column runs strictly downward. Two consequences, both of which
 * were violated at once by a band bounded with ULONG_MAX when no RAM top was
 * known: a band whose bookends are the SAME address is a labelled region of
 * zero height, and a band drawn ABOVE the stated ceiling is off the map it
 * belongs to. Asserting strict descent covers both without the test having to
 * reproduce the bucket arithmetic. */
static void test_render_phys_map_descends_strictly(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  verbose = 0;
  map_mode = 1;

  /* A physical window is required, or the column is a single undivided DRAM
   * band and there is no bucket arithmetic to get wrong. Its ceiling has to
   * sit above the sysconf RAM estimate, which is the case the defect needed:
   * the proven ceiling outruns anything observed, no RAM top is known, and the
   * band above the window is left bounded by the ULONG_MAX placeholder.
   * Derived from ULONG_MAX so it holds on 32-bit as well as 64-bit. */
  struct test_bases sb = t_base;
  t_base.phys_min = 0x200000ul;
  t_base.phys_max = ULONG_MAX / 2;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  map_mode = 0;
  t_base = sb;

  const char *phys = strstr(render_cap, "Physical address space");
  TH_CHECK(phys != NULL);

  int seen = 0;
  unsigned long prev = 0;
  for (const char *p = phys; p; p = strchr(p + 1, '\n')) {
    const char *nl = strchr(p + 1, '\n');
    size_t len = nl ? (size_t)(nl - (p + 1)) : strlen(p + 1);
    char line[256];
    if (len >= sizeof(line))
      len = sizeof(line) - 1;
    memcpy(line, p + 1, len);
    line[len] = '\0';
    unsigned long addr;
    if (!map_boundary_addr(line, &addr))
      continue;
    if (seen)
      TH_CHECK(addr < prev);
    prev = addr;
    seen = 1;
  }
  /* The column exists at all -- otherwise the loop above proves nothing. */
  TH_CHECK(seen);
}

/* --map draws the address-space diagram without --verbose, which is the whole
 * point of the flag: the diagram is a view of the resolved layout, not run
 * narration, so it must be reachable without the per-component stream. */
/* bar_cell_of must land inside the grid for every window it can be handed, and
 * must not wrap. The product `off * BAR_CELLS` overflows on a window spanning
 * most of the address space -- a page_offset hull does -- and a wrapped product
 * places the mark at an arbitrary cell, which reads as a positive claim about
 * where the answer is. Driven at the widest span rather than a realistic one:
 * the realistic spans are exactly the ones that do not exercise the reduction.
 */
static void test_render_map_bar_cell_never_overflows(void) {
  unsigned long wide = ULONG_MAX;
  unsigned prev = 0;

  TH_CHECK(bar_cell_of(0, wide) == 0);
  TH_CHECK(bar_cell_of(wide, wide) == BAR_CELLS - 1);
  TH_CHECK(bar_cell_of(wide / 2, wide) < BAR_CELLS);

  /* Monotone: a higher address never maps to an earlier cell. Stepped across
   * the whole span so the reduction loop runs at every magnitude. */
  for (int i = 0; i <= 64; i++) {
    unsigned long off = (wide / 64) * (unsigned long)i;
    unsigned cell = bar_cell_of(off, wide);
    TH_CHECK(cell < BAR_CELLS);
    TH_CHECK(cell >= prev);
    prev = cell;
  }

  /* A span narrower than the grid still resolves, and a degenerate one does
   * not divide by zero. */
  TH_CHECK(bar_cell_of(0, 0) == 0);
  TH_CHECK(bar_cell_of(3, 4) < BAR_CELLS);
}

/* The carving rule rounds INWARD: a cell is drawn as ruled out only where a
 * hole covers the whole of it. A hole narrower than one cell must therefore
 * leave the bar solid and be reported as undrawn, because shading its cell
 * would state that candidates its neighbours hold are ruled out -- the display
 * form of over-narrowing, and unsound in the one direction this tool must
 * never be wrong in.
 *
 * Both halves are asserted from one staging, changing only the hole's width,
 * so a bar that never draws a hole at all cannot pass the first half alone. */
static void test_render_map_bar_rounds_holes_inward(void) {
  struct summary s;
  unsigned long lo = t_base.virt_min;
  unsigned long hi = t_base.virt_max;
  unsigned long span, cell;
  const char *carved = style_glyph(&out_style, "\xe2\x96\x91", ".");

  if (hi <= lo)
    return; /* architecture pins the image base; no window to draw */
  span = hi - lo;
  cell = span / BAR_CELLS;
  if (cell < 4)
    return; /* window narrower than the grid; the rule is vacuous */

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  verbose = 0;
  map_mode = 1;
  set_render_mode(OUT_TEXT);

  /* Narrower than one cell: nothing carved, and the omission is stated. */
  t_excl_total = 1;
  t_excl_lo = lo + cell * 8;
  t_excl_hi = t_excl_lo + cell / 2;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Candidates within each resolved window") !=
           NULL);
  TH_CHECK(strstr(render_cap, carved) == NULL);
  TH_CHECK(strstr(render_cap, "narrower than one cell") != NULL);

  /* Wide enough to cover whole cells: now it is drawn. */
  t_excl_hi = t_excl_lo + cell * 6;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, carved) != NULL);

  stage_likely_reset();
  map_mode = 0;
}

/* The likely window is annotated on its own line, never shaded into the bar.
 * A window naming ONE address is marked with a caret and that address; a wider
 * one is bracketed and left to the counts, so the line cannot outgrow the
 * column budget on a 64-bit target. */
static void test_render_map_bar_likely_is_a_span(void) {
  struct summary s;
  unsigned long lo = t_base.virt_min;
  unsigned long hi = t_base.virt_max;
  unsigned long span;

  if (hi <= lo)
    return;
  span = hi - lo;
  if (span / BAR_CELLS < 4)
    return;

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  t_stage.vtop_slots = 500;
  verbose = 0;
  map_mode = 1;
  set_render_mode(OUT_TEXT);

  /* A range: bracketed, and the edges stay out of the annotation. */
  t_vlikely_lo = lo + span / 4;
  t_vlikely_hi = lo + span / 2;
  t_vlikely_slots = 12;
  capture_stdout(wrap_render_summary, &s);
  {
    const char *bar = strstr(render_cap, "Candidates within each resolved");
    TH_CHECK(bar != NULL);
    TH_CHECK(strstr(bar, style_glyph(&out_style, "\xe2\x94\x94", "[")) != NULL);
  }

  /* Nothing marked and nothing carved: a full bar repeats the table, and is
   * left out. */
  stage_likely_reset();
  capture_stdout(wrap_render_summary, &s);
  {
    const char *bar = strstr(render_cap, "Candidates within each resolved");
    TH_CHECK(!bar || strstr(bar, "Virtual Image Base  ") == NULL);
  }

  stage_likely_reset();
  map_mode = 0;
}

/* A band drawn solid states that the region was observed there. A band is
 * usually a WINDOW -- the kernel-text band is the engine's resolved image-base
 * bounds -- so a run that has seen no address inside one must draw it light:
 * solid would claim the region occupies a span it may merely lie somewhere
 * within, which is the display form of over-narrowing.
 *
 * Driven from one staging with the observation added, so a map that drew every
 * band light could not pass the first half alone.
 */
static void test_render_map_unobserved_band_is_not_solid(void) {
  struct summary s;
  const char *solid = RAIL_SOLID(&out_style);
  const char *light = RAIL_BAND(&out_style);
  unsigned long base = t_base.virt_min;

  if (!base || t_base.virt_min == t_base.virt_max)
    return; /* the architecture pins the image base; no window to draw */

  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  verbose = 0;
  map_mode = 1;
  set_render_mode(OUT_TEXT);

  /* Nothing observed anywhere: every band is admissible extent only, so no
   * band may be filled solid. */
  capture_stdout(wrap_render_summary, &s);
  {
    const char *map = strstr(render_cap, "Virtual address space");
    TH_CHECK(map != NULL);
    TH_CHECK(strstr(map, light) != NULL); /* bands are drawn at all */
    TH_CHECK(strstr(map, solid) == NULL);
  }

  /* One leaked kernel-text address, and the kernel-text band turns solid.
   *
   * Asserted on THAT band's own row rather than on the block as a whole: a
   * search for the glyph anywhere passes on any architecture that already
   * draws some other band solid, and would have missed the band the evidence
   * was staged for. On the coupled architectures the row is the nested
   * `> kernel text` entry inside the direct map, which is the case that
   * matters -- the text band is always nested there. */
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->lo = base + (t_base.virt_max - base) / 2;
  r->set_mask = LO_SET;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;

  capture_stdout(wrap_render_summary, &s);
  {
    const char *map = strstr(render_cap, "Virtual address space");
    const char *row, *nl;
    TH_CHECK(map != NULL);
    row = strstr(map, "kernel text");
    TH_CHECK(row != NULL);
    /* Back up to the start of that line, then look for the fill within it. */
    while (row > map && row[-1] != '\n')
      row--;
    nl = strchr(row, '\n');
    TH_CHECK(nl != NULL);
    {
      char line[256];
      size_t len = (size_t)(nl - row);
      if (len >= sizeof(line))
        len = sizeof(line) - 1;
      memcpy(line, row, len);
      line[len] = '\0';
      TH_CHECK(strstr(line, solid) != NULL);
    }
  }

  reset_results();
  map_mode = 0;
}

/* Copy the line holding `needle`, searching from `from`; 0 where absent. */
static int map_line_with(const char *from, const char *needle, char *out,
                         size_t sz) {
  const char *hit = from ? strstr(from, needle) : NULL;
  const char *nl;
  size_t len;
  if (!hit)
    return 0;
  while (hit > from && hit[-1] != '\n')
    hit--;
  nl = strchr(hit, '\n');
  len = nl ? (size_t)(nl - hit) : strlen(hit);
  if (len >= sz)
    len = sz - 1;
  memcpy(out, hit, len);
  out[len] = '\0';
  return 1;
}

static void map_test_begin(struct summary *s) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(s, 0, sizeof(*s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  verbose = 0;
  map_mode = 1;
  set_render_mode(OUT_TEXT);
}

static void map_test_push(enum kasld_region region, unsigned long addr) {
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = region;
  r->sample = addr;
  r->set_mask = SAMPLE_SET;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;
}

/* The module band's floor follows the engine's proven floor on the region's
 * base. No module lies below the region it is in, so the static band's floor
 * says less than is known and overlaps whatever sits beneath it. An observed
 * module still widens the band, whatever the floor claims. */
static void test_render_map_module_floor_from_engine(void) {
  struct summary s;
  struct kasld_module_band sv = module_band;
  struct test_bases sb = t_base;
  char hex[32], key[64];
  const char *map;
  unsigned long base = layout.virt_kernel_vas_start, step = 0x100000ul;
  unsigned long mods;

  map_test_begin(&s);
  t_stage.virt_page_offset_min = t_stage.virt_page_offset_max = base;
  t_base.virt_min = t_base.virt_max = base + step * 2;
  module_band.lo = base + step * 5;
  module_band.hi = base + step * 9;
  t_stage.virt_module_min = base + step * 7;
  t_stage.virt_module_max = base + step * 8;

  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  snprintf(hex, sizeof(hex), "0x%lx %s", base + step * 7, RAIL_ARM(&out_style));
  TH_CHECK(strstr(map, hex) != NULL);
  snprintf(hex, sizeof(hex), "0x%lx %s", base + step * 5, RAIL_ARM(&out_style));
  TH_CHECK(strstr(map, hex) == NULL);

  /* JSON states the band the map draws. */
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  snprintf(key, sizeof(key), "\"modules_start\": \"0x%016lx\"",
           base + step * 7);
  TH_CHECK(strstr(render_cap, key) != NULL);
  snprintf(key, sizeof(key), "\"modules_end\": \"0x%016lx\"", base + step * 9);
  TH_CHECK(strstr(render_cap, key) != NULL);

  /* A floor above the band's own end would invert it, and is not adopted. */
  t_stage.virt_module_min = base + step * 10;
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  TH_CHECK(strstr(map, hex) != NULL);

  /* An observed module below the proven floor lowers the band to itself. The
   * address has to lie in the architecture's own module range to count. */
  mods = (unsigned long)MODULES_START + step;
  module_band.lo = mods;
  module_band.hi = mods + step * 4;
  t_stage.virt_module_min = mods + step * 2;
  map_test_push(REGION_MODULE, mods + step);
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  snprintf(hex, sizeof(hex), "0x%lx %s", mods + step, RAIL_ARM(&out_style));
  TH_CHECK(strstr(map, hex) != NULL);

  reset_results();
  map_mode = 0;
  module_band = sv;
  t_base = sb;
}

/* Push one section of the image, as the range a memory map states for it. */
static void push_image_section(enum kasld_addr_type type,
                               enum kasld_region region, unsigned long lo,
                               unsigned long hi) {
  struct result *r = push_result();
  r->type = type;
  r->region = region;
  r->lo = lo;
  r->hi = hi;
  r->set_mask = LO_SET | HI_SET;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;
}

/* A report proving the virtual image base to lie in [vlo, vhi] and the physical
 * one in [plo, phi], and nothing else. */
static void report_image_bases(struct kasld_report *rep, unsigned long vlo,
                               unsigned long vhi, unsigned long plo,
                               unsigned long phi) {
  memset(rep, 0, sizeof(*rep));
  rep->n_quantities = 2;
  rep->quantities[0].q = Q_VIRT_IMAGE_BASE;
  stage_window(&rep->quantities[0].guaranteed, vlo, vhi, vlo == vhi ? 1 : 16);
  rep->quantities[1].q = Q_PHYS_IMAGE_BASE;
  stage_window(&rep->quantities[1].guaranteed, plo, phi, plo == phi ? 1 : 16);
}

/* The model places data and bss from their physical addresses, and only where
 * both bases are proven, the sources agree, and the distance fits an image. */
static void test_memmap_places_image_sections(void) {
  static struct kasld_memmap mm;
  static struct kasld_report rep;
  unsigned long vb = t_base.virt_min + 0x1000000ul;
  unsigned long pb = 0x1000000ul;
  const struct kasld_virt_map *vm = &mm.virt;

  reset_results();
  num_scalar_facts = 0;
  report_image_bases(&rep, vb, vb, pb, pb);
  push_image_section(KASLD_TYPE_PHYS, REGION_KERNEL_BSS, pb + 0x300000ul,
                     pb + 0x3ffffful);
  push_image_section(KASLD_TYPE_PHYS, REGION_KERNEL_DATA, pb + 0x200000ul,
                     pb + 0x2ffffful);

  build_memmap(&rep, &mm);
  TH_CHECK(vm->n_parts == 3);
  TH_CHECK(vm->parts[0].addr == vb && !vm->parts[0].derived);
  TH_CHECK(vm->parts[1].region == REGION_KERNEL_DATA);
  TH_CHECK(vm->parts[1].addr == vb + 0x200000ul && vm->parts[1].derived);
  TH_CHECK(vm->parts[2].region == REGION_KERNEL_BSS);
  TH_CHECK(vm->parts[2].offset == 0x300000ul);
  TH_CHECK(vm->regions[1].id == VR_KERNEL_IMAGE);
  TH_CHECK(vm->regions[1].end == vb + 0x3ffffful);
  TH_CHECK(vm->regions[1].extent_derived && !vm->regions[1].pinned);

  /* An unproven base on either side places nothing. */
  report_image_bases(&rep, vb, vb, pb, pb + 0x1000000ul);
  build_memmap(&rep, &mm);
  TH_CHECK(vm->n_parts == 0);
  report_image_bases(&rep, vb, vb + 0x1000000ul, pb, pb);
  build_memmap(&rep, &mm);
  TH_CHECK(vm->n_parts == 0);
  report_image_bases(&rep, vb, vb, pb, pb);

  /* Two sources disagreeing about data leave bss alone placed. */
  push_image_section(KASLD_TYPE_PHYS, REGION_KERNEL_DATA, pb + 0x210000ul,
                     pb + 0x2fffffful);
  build_memmap(&rep, &mm);
  TH_CHECK(vm->n_parts == 2 && vm->parts[1].region == REGION_KERNEL_BSS);

  /* Further from the base than an image can reach: not one piece. */
  reset_results();
  push_image_section(KASLD_TYPE_PHYS, REGION_KERNEL_DATA,
                     pb + KASLD_MAX_IMAGE_SIZE,
                     pb + KASLD_MAX_IMAGE_SIZE + 0xffful);
  build_memmap(&rep, &mm);
  TH_CHECK(vm->n_parts == 0);

  reset_results();
}

/* Each region is drawn at the window of its own quantity, both edges. */
static void test_memmap_regions_take_their_own_windows(void) {
  static struct kasld_memmap mm;
  static struct kasld_report rep;
  struct summary s;
  struct test_bases sb = t_base;
  unsigned long step = 0x100000ul;
  unsigned long base = layout.virt_kernel_vas_start + step;
  int members = 0;

  map_test_begin(&s);
  t_stage.virt_page_offset_min = base;
  t_stage.virt_page_offset_max = base + step;
  t_stage.virt_vmalloc_min = base + step * 2;
  t_stage.virt_vmalloc_max = base + step * 3;
  t_stage.virt_vmemmap_min = base + step * 4;
  t_stage.virt_vmemmap_max = base + step * 6;
  t_base.virt_min = base + step * 7;
  t_base.virt_max = base + step * 9;
  memset(&rep, 0, sizeof(rep));
  test_build_report(&s, &rep);
  build_memmap(&rep, &mm);

  for (int i = 0; i < mm.virt.n_regions; i++) {
    const struct kasld_vregion *r = &mm.virt.regions[i];
    if (r->id == VR_KERNEL_IMAGE)
      TH_CHECK(r->start == base + step * 7 && r->end == base + step * 9);
    else if (r->id == VR_DIRECTMAP)
      TH_CHECK(r->start == base);
    else if (r->id == VR_VMALLOC && ++members)
      TH_CHECK(r->start == base + step * 2 && r->end == base + step * 3);
    else if (r->id == VR_VMEMMAP && ++members)
      TH_CHECK(r->start == base + step * 4 && r->end == base + step * 6);
  }
  TH_CHECK(members == (RANDOMIZE_MEMORY_ALIGN > 0 ? 2 : 0));
  map_mode = 0;
  t_base = sb;
}

/* A text record below the base's proven floor is wrong about where it is. It
 * must not stretch the image band down over whatever lies beneath. */
static void test_memmap_drops_text_below_the_base_floor(void) {
  static struct kasld_memmap mm;
  static struct kasld_report rep;
  unsigned long step = 0x100000ul;
  unsigned long vb = t_base.virt_min + step * 16;

  reset_results();
  num_scalar_facts = 0;
  report_image_bases(&rep, vb, vb + step * 2, 0, 0);
  map_test_push(REGION_KERNEL_IMAGE, vb - step * 8);
  map_test_push(REGION_KERNEL_TEXT, vb + step * 3);
  build_memmap(&rep, &mm);
  TH_CHECK(mm.virt.regions[1].id == VR_KERNEL_IMAGE);
  TH_CHECK(mm.virt.regions[1].start == vb);
  TH_CHECK(mm.virt.regions[1].leak_lo == vb + step * 3);
  TH_CHECK(mm.virt.regions[1].end == vb + step * 3);

  /* A range that begins under the floor counts by its upper end alone. The
   * floor itself is not an address any record states. */
  reset_results();
  map_test_push(REGION_KERNEL_TEXT, vb - step * 8);
  results[0].hi = vb + step;
  results[0].set_mask |= HI_SET;
  build_memmap(&rep, &mm);
  TH_CHECK(mm.virt.regions[1].leak_lo == vb + step);

  /* With nothing else seen, the band states no leak at all. */
  reset_results();
  map_test_push(REGION_KERNEL_IMAGE, vb - step * 8);
  build_memmap(&rep, &mm);
  TH_CHECK(mm.virt.regions[1].leak_lo == 0 && !mm.virt.regions[1].occupied);

  reset_results();
}

/* A size takes the largest unit its printed figure fills, including where
 * rounding is what fills it. */
static void test_human_size_units(void) {
  char b[32];
  TH_CHECK(strcmp(human_size(0, b, sizeof(b)), "0 B") == 0);
  TH_CHECK(strcmp(human_size(1023, b, sizeof(b)), "1023 B") == 0);
  TH_CHECK(strcmp(human_size(KB, b, sizeof(b)), "1.0 KiB") == 0);
  TH_CHECK(strcmp(human_size(KB * 3 / 2, b, sizeof(b)), "1.5 KiB") == 0);
  TH_CHECK(strcmp(human_size(MB - 1, b, sizeof(b)), "1.0 MiB") == 0);
  TH_CHECK(strcmp(human_size(GB - 1, b, sizeof(b)), "1.0 GiB") == 0);
  TH_CHECK(strcmp(human_size(GB - MB, b, sizeof(b)), "1023.0 MiB") == 0);
  TH_CHECK(strcmp(kasld_grain(GB - 1, b, sizeof(b)), "1 GiB") == 0);
#if ULONG_MAX > 0xFFFFFFFFul
  TH_CHECK(strcmp(human_size(PB, b, sizeof(b)), "1.0 PiB") == 0);
  TH_CHECK(strcmp(human_size(PB * 6912, b, sizeof(b)), "6.8 EiB") == 0);
  TH_CHECK(strcmp(human_size(ULONG_MAX, b, sizeof(b)), "16.0 EiB") == 0);
#else
  TH_CHECK(strcmp(human_size(ULONG_MAX, b, sizeof(b)), "4.0 GiB") == 0);
#endif
}

static void wrap_virtual_layout(void *arg) {
  print_virtual_layout(arg, &out_style);
}

/* Space above a band is a gap only where no lower band reaches into it. A
 * window reaching through it is said to, and a window reaching part of the way
 * leaves the rest a gap. */
static void test_render_map_gap_names_what_reaches_into_it(void) {
  static struct kasld_memmap mm;
  struct kasld_virt_map *vm = &mm.virt;
  unsigned long step = 0x100000ul;
  int claims[KASLD_VREGIONS_MAX];
  unsigned long reach;

  memset(&mm, 0, sizeof(mm));
  vm->regions[0] = (struct kasld_vregion){
      .id = VR_MODULES, .parent = VR_NONE, .start = step * 2, .end = step * 16};
  vm->regions[1] = (struct kasld_vregion){.id = VR_KERNEL_IMAGE,
                                          .parent = VR_NONE,
                                          .start = step * 4,
                                          .end = step * 6};
  vm->n_regions = vm->n_bands = 2;
  vm->bands[0] = 0;
  vm->bands[1] = 1;
  vm->floor = step;
  vm->top = step * 16;

  TH_CHECK(kasld_virt_gap_claims(vm, 1, vm->top, claims, &reach) == 1);
  TH_CHECK(claims[0] == 0 && reach == step * 16);
  capture_stdout(wrap_virtual_layout, vm);
  TH_CHECK(strstr(render_cap, "10 MiB, modules may lie here") != NULL);
  TH_CHECK(strstr(render_cap, "10 MiB gap") == NULL);
  /* Nothing reaches below the lowest band, which stays a gap. */
  TH_CHECK(strstr(render_cap, "1 MiB gap") != NULL);

  vm->regions[0].end = step * 10;
  TH_CHECK(kasld_virt_gap_claims(vm, 1, vm->top, claims, &reach) == 1);
  TH_CHECK(reach == step * 10);
  capture_stdout(wrap_virtual_layout, vm);
  TH_CHECK(strstr(render_cap, "6 MiB gap") != NULL);
  TH_CHECK(strstr(render_cap, "4 MiB, modules may lie here") != NULL);

  /* A band ending inside the one above it claims nothing beyond. */
  vm->regions[0].end = step * 5;
  TH_CHECK(kasld_virt_gap_claims(vm, 1, vm->top, claims, &reach) == 0);
  TH_CHECK(reach == step * 6);
}

#ifdef VA_BITS_CANDIDATES
/* The kernel's space shrinks with the proven paging level, and only then: from
 * the bottom where it is the upper half, from the top where it starts at 0. */
static unsigned long bound_of(const struct kasld_report *rep, int want_top) {
  unsigned long lo, hi;
  virt_bounds(rep, &lo, &hi);
  return want_top ? hi : lo;
}

static void test_memmap_floor_follows_paging_level(void) {
  static const unsigned long levels[] = VA_BITS_CANDIDATES;
  int n = (int)(sizeof(levels) / sizeof(levels[0]));
  static struct kasld_report rep;
  struct kasld_report_window *w = &rep.quantities[0].guaranteed;
  unsigned long widest = levels[n - 1], floor = layout.virt_kernel_vas_start;
  unsigned long top = layout.virt_kernel_vas_end;

  memset(&rep, 0, sizeof(rep));
  rep.n_quantities = 1;
  rep.quantities[0].q = Q_VA_BITS;
  w->present = 1;
  w->shape = RSHAPE_SET;
  w->n_values = 1;
  w->values[0] = widest;
  TH_CHECK(bound_of(&rep, 0) == floor);
  w->values[0] = levels[0];
  if (floor) {
    unsigned long half = 0ul - bound_of(&rep, 0);
    TH_CHECK(bound_of(&rep, 0) > floor);
    TH_CHECK((half & (half - 1)) == 0);
    TH_CHECK((half << (widest - levels[0])) >= 0ul - floor);
    TH_CHECK(bound_of(&rep, 1) == top);
  } else {
    TH_CHECK(bound_of(&rep, 0) == 0);
    TH_CHECK(bound_of(&rep, 1) == 1ul << levels[0]);
  }
  w->n_values = 2;
  TH_CHECK(bound_of(&rep, 0) == floor);
  TH_CHECK(bound_of(&rep, 1) == top);
#if defined(__x86_64__)
  w->n_values = 1;
  w->values[0] = 48;
  TH_CHECK(bound_of(&rep, 0) == 0xffff800000000000ul);
#endif
}
#endif

/* A source that names a region after itself is not repeated beside it. */
static void test_render_phys_point_names_a_region_once(void) {
  struct kasld_phys_point p = {0};
  char lb[64];
  p.region = REGION_KERNEL_BSS;
  p.name = "kernel_bss";
  phys_point_label(&p, lb, sizeof(lb));
  TH_CHECK(strcmp(lb, "  [bss] kernel_bss") == 0);
  p.name = "cr3";
  phys_point_label(&p, lb, sizeof(lb));
  TH_CHECK(strcmp(lb, "  [bss] kernel_bss:cr3") == 0);
}

/* "(pinned)" is a claim about the base the engine resolved. A band whose edges
 * coincide, staged here on the one module seen, does not make it. */
static void test_render_map_single_module_is_not_pinned(void) {
  struct summary s;
  struct kasld_module_band sv = module_band;
  char line[256], hex[64];
  const char *map;
  unsigned long addr = (unsigned long)MODULES_START + 0x100000ul;

  map_test_begin(&s);
  module_band.lo = module_band.hi = addr;
  t_stage.virt_module_min = 0;
  map_test_push(REGION_MODULE, addr);
  t_stage.virt_module_min = addr - 0x100000ul;
  t_stage.virt_module_max = addr;
  t_stage.virt_module_slots = 257;
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  /* The address follows its label with no column padding. */
  snprintf(hex, sizeof(hex), "modules (257 candidates) -- leak 0x%lx", addr);
  TH_CHECK(map_line_with(map, hex, line, sizeof(line)));

  t_stage.virt_module_min = t_stage.virt_module_max = addr;
  t_stage.virt_module_slots = 1;
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map_line_with(map, "modules (pinned)", line, sizeof(line)));

  reset_results();
  map_mode = 0;
  module_band = sv;
}

/* A direct map starting where the image window does is still drawn, with the
 * addresses seen in it. */
static void test_render_map_directmap_at_text_floor(void) {
  struct summary s;
  struct test_bases sb = t_base;
  char hex[32];
  const char *map;
  unsigned long base = (unsigned long)PAGE_OFFSET, step = 0x100000ul;

  map_test_begin(&s);
  t_stage.virt_page_offset_min = base;
  t_stage.virt_page_offset_max = base + step;
  t_base.virt_min = base;
  t_base.virt_max = base + step * 2;
  map_test_push(REGION_DIRECTMAP, base + step * 4);
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL && strstr(map, "direct map") != NULL);
  snprintf(hex, sizeof(hex), "0x%lx", base + step * 4);
  TH_CHECK(map != NULL && strstr(map, hex) != NULL);

  reset_results();
  map_mode = 0;
  t_base = sb;
}

/* A direct map starting at the bottom of the kernel's address space is drawn,
 * and bands starting at one address share its bookend. That address is 0 where
 * the kernel has a whole space of its own (s390). */
static void test_render_map_directmap_at_vas_floor(void) {
  struct summary s;
  struct kasld_module_band sv = module_band;
  struct test_bases sb = t_base;
  char edge[32];
  const char *map, *hit;
  unsigned long step = 0x1000000ul, base = layout.virt_kernel_vas_start;
  int n = 0;

  map_test_begin(&s);
  t_stage.virt_page_offset_min = base;
  t_stage.virt_page_offset_max = base + step;
  t_base.virt_min = base + step * 2;
  t_base.virt_max = base + step * 3;
  module_band.lo = base;
  module_band.hi = base + step;
  t_stage.virt_module_min = base;
  t_stage.virt_module_max = base + step;

  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL && strstr(map, "direct map") != NULL);
  snprintf(edge, sizeof(edge), " 0x%lx ", base);
  for (hit = map; hit && (hit = strstr(hit, edge)) != NULL; hit++)
    if (hit < strstr(map, "Physical address space"))
      n++;
  TH_CHECK(n == 1);

  map_mode = 0;
  module_band = sv;
  t_base = sb;
}

#if RANDOMIZE_MEMORY_ALIGN == 0
/* vmalloc, vmemmap and unattributed addresses are not direct-map evidence:
 * the map draws each in a band of its own, and no format heads one as the
 * direct map. */
static void test_render_vmalloc_is_not_directmap(void) {
  struct summary s;
  struct test_bases sb = t_base;
  char line[256], hex[32];
  const char *map;
  unsigned long base = layout.virt_kernel_vas_start, step = 0x100000ul;
  static const struct {
    enum kasld_region region;
    const char *band, *row, *heading, *display;
  } cases[] = {
      {REGION_VMALLOC, "vmalloc", "| vmalloc (virtual) |",
       "vmalloc (virtual) / vmalloc", "\"display\": \"vmalloc (virtual)\""},
      {REGION_VMEMMAP, "vmemmap", "| vmemmap (virtual) |",
       "vmemmap (virtual) / vmemmap", "\"display\": \"vmemmap (virtual)\""},
      {REGION_DIRECTMAP_BAND, "direct map, vmalloc or vmemmap",
       "| Direct map region (virtual) |",
       "Direct map region (virtual) / directmap_band",
       "\"display\": \"Direct map region (virtual)\""},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    map_test_begin(&s);
    t_stage.virt_page_offset_min = base;
    t_stage.virt_page_offset_max = base + step;
    t_base.virt_min = t_base.virt_max = base + step * 2;
    map_test_push(cases[i].region, base + step * 20);

    capture_stdout(wrap_render_summary, &s);
    map = strstr(render_cap, "Virtual address space");
    snprintf(hex, sizeof(hex), "0x%lx", base + step * 20);
    TH_CHECK(map_line_with(map, "-- leak", line, sizeof(line)));
    /* One band carries the address, and the direct map is not a second. */
    TH_CHECK(strstr(strstr(map, "-- leak") + 1, "-- leak") == NULL);
    TH_CHECK(strstr(line, hex) != NULL);
    TH_CHECK(strstr(line, cases[i].band) != NULL);
    TH_CHECK(strstr(line, "pinned") == NULL);
    TH_CHECK(strstr(line, RAIL_SOLID(&out_style)) != NULL);

    map_mode = 0;
    set_render_mode(OUT_MARKDOWN);
    capture_stdout(wrap_render_summary, &s);
    TH_CHECK(strstr(render_cap, cases[i].row) != NULL);
    TH_CHECK(strstr(render_cap, "| Direct map (virtual) |") == NULL);

    set_render_mode(OUT_JSON);
    capture_stdout(wrap_render_summary, &s);
    TH_CHECK(strstr(render_cap, cases[i].display) != NULL);
    TH_CHECK(strstr(render_cap, "\"section\": \"directmap\"") != NULL);
    TH_CHECK(strstr(render_cap, "Direct map (virtual)") == NULL);

    set_render_mode(OUT_TEXT);
    verbose = 1;
    capture_stdout(wrap_render_summary, &s);
    verbose = 0;
    TH_CHECK(strstr(render_cap, cases[i].heading) != NULL);
    TH_CHECK(strstr(render_cap, "Direct map (virtual)") == NULL);
    set_render_mode(OUT_TEXT);
  }

  reset_results();
  t_base = sb;
}
#endif

#if MODULES_ANCHOR == MOD_ANCHOR_BRACKETS_TEXT
/* Where modules may sit on either side of the image, their band encloses it and
 * kernel text is drawn inside, whether or not a module has been seen. */
static void test_render_map_module_bracket_encloses_text(void) {
  struct summary s;
  struct test_bases sb = t_base;
  char line[256];
  const char *map;
  unsigned long base = t_base.virt_min, step = 0x100000ul;

  map_test_begin(&s);
  t_stage.virt_page_offset_min = layout.virt_kernel_vas_start;
  t_stage.virt_page_offset_max = layout.virt_kernel_vas_end;
  t_stage.virt_module_min = 0;
  t_base.virt_min = base + step * 8;
  t_base.virt_max = base + step * 9;
  TH_CHECK(module_band.lo < t_base.virt_min);

  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map_line_with(map, "kernel text", line, sizeof(line)));
  TH_CHECK(strstr(line, "> kernel text") != NULL);
  TH_CHECK(strstr(map, "modules") < strstr(map, "kernel text"));

  map_test_push(REGION_MODULE, base + step);
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map_line_with(map, "kernel text", line, sizeof(line)));
  TH_CHECK(strstr(line, "> kernel text") != NULL);

  reset_results();
  map_mode = 0;
  t_base = sb;
}
#endif

#if RANDOMIZE_MEMORY_ALIGN > 0
/* The direct map, vmalloc and vmemmap are rows of one band, in the order the
 * kernel lays them out. A leak belongs to the row whose region was named, and
 * an address classified only by falling below the image belongs to none. */
static void test_render_map_memory_regions_are_ordered(void) {
  struct summary s;
  char line[256], hex[32];
  const char *map, *vmm, *vm, *dm, *phys;
  unsigned long floor = 0xffff888000000000ul;
  unsigned long in_vmm = 0xffffea0000001000ul;
  unsigned long in_band = 0xffffc90000001000ul;

  map_test_begin(&s);
  t_stage.virt_page_offset_min = floor;
  t_stage.virt_page_offset_max = floor + (1ul << 40);
  t_stage.virt_vmalloc_min = floor + (1ul << 40);
  t_stage.virt_vmalloc_max = floor + (1ul << 45);
  t_stage.virt_vmemmap_min = floor + (1ul << 41);
  t_stage.virt_vmemmap_max = floor + (1ul << 46);

  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  phys = strstr(map, "Physical address space");
  vmm = strstr(map, "> vmemmap");
  vm = strstr(map, "> vmalloc");
  dm = strstr(map, "> direct map");
  TH_CHECK(vmm && vm && dm && phys);
  TH_CHECK(vmm < vm && vm < dm && dm < phys);
  /* The band starts at the direct map's floor. A sibling's window that admits
   * less than the order does cannot lower it. */
  t_stage.virt_vmalloc_min = 0;
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  snprintf(hex, sizeof(hex), "0x%lx %s", floor, RAIL_ARM(&out_style));
  TH_CHECK(strstr(map, hex) != NULL);
  TH_CHECK(strstr(strstr(map, "> direct map"), hex) != NULL);
  /* An unpinned floor is not stated as the base. */
  TH_CHECK(map_line_with(map, "> direct map", line, sizeof(line)));
  TH_CHECK(strstr(line, "base 0x") == NULL);
  TH_CHECK(strstr(map, RAIL_SOLID(&out_style)) == NULL);

  TH_CHECK(map_line_with(map, "memory regions", line, sizeof(line)));
  TH_CHECK(strstr(line, "boundaries unknown") != NULL);

  /* A pinned direct map states its base, and one known base is enough for the
   * band not to call its boundaries unknown. */
  t_stage.virt_page_offset_max = floor;
  t_stage.virt_page_offset_slots = 1;
  scalar_facts[0].fact = SF_PHYS_MAX_PFN;
  scalar_facts[0].value = 0x100000ul;
  scalar_facts[0].conf = CONF_PARSED;
  num_scalar_facts = 1;
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map_line_with(map, "memory regions", line, sizeof(line)));
  TH_CHECK(strstr(line, "boundaries unknown") == NULL);
  TH_CHECK(map_line_with(map, "> direct map", line, sizeof(line)));
  snprintf(hex, sizeof(hex), "base 0x%lx", floor);
  TH_CHECK(strstr(line, hex) != NULL);
  TH_CHECK(strstr(line, RAIL_SOLID(&out_style)) != NULL);
  snprintf(hex, sizeof(hex), "ends 0x%lx", floor + 0x100000000ul - 1);
  TH_CHECK(strstr(map, hex) != NULL);
  num_scalar_facts = 0;
  t_stage.virt_page_offset_max = floor + (1ul << 40);
  t_stage.virt_page_offset_slots = 0;

  /* A vmemmap address: its row alone turns solid, and carries it. */
  map_test_push(REGION_VMEMMAP, in_vmm);
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  snprintf(hex, sizeof(hex), "0x%lx", in_vmm);
  TH_CHECK(map_line_with(map, "> vmemmap", line, sizeof(line)));
  TH_CHECK(strstr(line, RAIL_SOLID(&out_style)) != NULL);
  TH_CHECK(map_line_with(map, "> direct map", line, sizeof(line)));
  TH_CHECK(strstr(line, RAIL_SOLID(&out_style)) == NULL);
  TH_CHECK(strstr(map, hex) > strstr(map, "> vmemmap"));
  TH_CHECK(strstr(map, hex) < strstr(map, "> vmalloc"));

  /* An address known only to lie below the image: evidence for the band, and
   * for no row in it. */
  reset_results();
  map_test_push(REGION_DIRECTMAP_BAND, in_band);
  capture_stdout(wrap_render_summary, &s);
  map = strstr(render_cap, "Virtual address space");
  snprintf(hex, sizeof(hex), "0x%lx", in_band);
  TH_CHECK(strstr(map, hex) != NULL);
  TH_CHECK(strstr(map, hex) < strstr(map, "> vmemmap"));
  TH_CHECK(map_line_with(map, "memory regions", line, sizeof(line)));
  TH_CHECK(strstr(line, RAIL_SOLID(&out_style)) != NULL);
  TH_CHECK(map_line_with(map, "> direct map", line, sizeof(line)));
  TH_CHECK(strstr(line, RAIL_SOLID(&out_style)) == NULL);

  reset_results();
  map_mode = 0;
}
#endif

static void test_render_map_flag(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;

  /* Default readout: no diagram. */
  verbose = 0;
  map_mode = 0;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "address space") == NULL);

  /* --map alone: diagram, and still no per-component narration. */
  map_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Virtual address space") != NULL);

  /* markdown honours it too, as its own section. */
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "## Address space") != NULL);

  /* --verbose implies it: removing content from --verbose would regress
   * anyone relying on it today. */
  map_mode = 0;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Virtual address space") != NULL);

  verbose = 0;
  map_mode = 0;
  set_render_mode(OUT_TEXT);
}

/* A virtual map band must contain the region it names, and therefore every
 * address proven to be inside it. The band bounds come from the engine's *base*
 * estimates -- where a region starts, not how far it reaches -- so an interior
 * leak routinely sits above them, and the map drew an address it had just
 * proven was inside kernel text above the band that named it. */
static void test_render_map_band_contains_its_leaks(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  struct test_bases sb = t_base;

  /* Narrow the base window so there is room between its ceiling and the next
   * region: at the honest top it abuts modules_start, leaving nowhere for an
   * interior sample to sit. */
  unsigned long win_lo = t_base.virt_min;
  unsigned long win_hi = t_base.virt_max;
  /* The map stacks disjoint bands, so a band widened past the next region's
   * floor is clamped back to it and the widened edge is never drawn. On some
   * layouts a neighbouring region starts *inside* the base window rather than
   * above it -- ppc64 places modules at PAGE_OFFSET + 32 PiB while its text
   * window spans the whole kernel VAS -- so the window alone does not bound
   * where the next band begins. Cap the synthetic window at the nearest region
   * floor above it, keeping the sample in the stretch no other region claims.
   */
  if (module_band.lo > win_lo && module_band.lo < win_hi)
    win_hi = module_band.lo;
  if ((unsigned long)PAGE_OFFSET > win_lo &&
      (unsigned long)PAGE_OFFSET < win_hi)
    win_hi = (unsigned long)PAGE_OFFSET;
  unsigned long win_span = win_hi - win_lo;
  t_base.virt_max = win_lo + win_span / 4;
  /* One byte above the narrowed ceiling: the widening must still fire, while
   * the sample stays well inside the unclaimed stretch on every arch layout --
   * and it is derived, so nothing overflows on 32-bit. */
  unsigned long interior = t_base.virt_max + 1;

  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  r->sample = interior;
  r->set_mask = SAMPLE_SET;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);
  t_base = sb;

  /* Assert the property directly: the ceiling the map gives kernel text must
   * cover the address proven to be inside it. An occurrence count will not do
   * -- whether the widened edge is printed at all depends on whether a region
   * sits above kernel text, which differs by arch (on arm64 modules are placed
   * below the image, so kernel text is topmost and its ceiling comes from the
   * map's own top instead).
   *
   * Kernel text is drawn in one of two shapes. As a band of its own, its
   * ceiling is the bookend printed above the label. Mapped through the direct
   * map (coupled arches), it is drawn nested inside its container with its own
   * span inline -- there is no bookend of its own, and the inline upper edge is
   * the ceiling. Read whichever shape was emitted. */
  const char *map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  const char *lbl = strstr(map, "kernel text");
  TH_CHECK(lbl != NULL);

  unsigned long ceiling = 0;
  int found = 0;
  const char *eol = strchr(lbl, '\n');
  const char *inline_hi = strstr(lbl, " - 0x");
  if (inline_hi && eol && inline_hi < eol &&
      sscanf(inline_hi + 3, "0x%lx", &ceiling) == 1) {
    found = 1; /* contained form: the entry states its own span */
  } else {
    for (const char *l = map; l < lbl;) {
      const char *nl = strchr(l, '\n');
      if (!nl || nl > lbl)
        break;
      unsigned long v;
      if (sscanf(l, " 0x%lx", &v) == 1 && strncmp(l, "  0x", 4) == 0) {
        ceiling = v;
        found = 1;
      }
      l = nl + 1;
    }
  }
  TH_CHECK(found);
  TH_CHECK(ceiling >= interior);
}

/* The physical map's ceiling must sit above every point drawn beneath it. High
 * MMIO routinely lies above the leaked DRAM top, and pinning the ceiling to
 * ram_top drew those points outside the map that lists them -- and, where the
 * above-DRAM band's own footer is ram_top too, printed one address as both
 * bookends of a band holding points gigabytes higher. */
static void test_render_map_ceiling_covers_high_mmio(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* Small, so both fit a 32-bit unsigned long; the property under test is
   * only that the MMIO point sits above the leaked DRAM top. */
  unsigned long top = (unsigned long)PHYS_OFFSET + 0x1000000ul;
  unsigned long mmio = top + 0x1000000ul;

  struct result *r1 = push_result();
  r1->type = KASLD_TYPE_PHYS;
  r1->region = REGION_RAM;
  r1->hi = top;
  r1->set_mask = HI_SET;
  r1->pos = POS_TOP;
  r1->conf = CONF_PARSED;
  add_origin(r1, "synthetic_test");
  r1->method_set = 1u << KM_PARSED;

  struct result *r2 = push_result();
  r2->type = KASLD_TYPE_PHYS;
  r2->region = REGION_MMIO;
  r2->sample = mmio;
  r2->set_mask = SAMPLE_SET;
  r2->pos = POS_INTERIOR;
  r2->conf = CONF_PARSED;
  add_origin(r2, "synthetic_test");
  r2->method_set = 1u << KM_PARSED;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  const char *blk = strstr(render_cap, "Physical address space");
  TH_CHECK(blk != NULL);
  char hex[32];
  /* Un-padded: the map prints addresses right-aligned to the widest one in the
   * block, not zero-filled to 16 digits. */
  snprintf(hex, sizeof(hex), "0x%lx", mmio);
  TH_CHECK(strstr(blk, hex) != NULL); /* the point is drawn */

  /* The first bare address line after the heading is the ceiling. Right
   * alignment means the leading run of spaces varies with the block's widest
   * address, so skip it rather than matching a fixed indent. */
  unsigned long ceiling = 0;
  for (const char *l = strchr(blk, '\n'); l; l = strchr(l + 1, '\n')) {
    const char *p = l + 1;
    while (*p == ' ')
      p++;
    if (sscanf(p, "0x%lx", &ceiling) == 1)
      break;
  }
  TH_CHECK(ceiling >= mmio);
}

/* The physical map's bands must PARTITION the address space: a leak belongs to
 * exactly one band, under exactly one header. The phys-text window band is
 * [phys_kaslr_text_min, phys_kaslr_text_max] and the above-DRAM band is
 * (ram_top, ULONG_MAX]; phys_kaslr_text_max is the engine's proven ceiling and
 * stays at the arch default until an observation narrows it, so it routinely
 * sits above a leaked ram_top and the two ranges overlap. Bands drawn from them
 * as they stand would list a kernel-image leak in the overlap twice, under
 * "above DRAM" and under "phys kernel text". */
static void test_render_map_phys_buckets_partition(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct test_bases sb = t_base;

  /* Small offsets from PHYS_OFFSET so every value fits a 32-bit unsigned
   * long. The property under test is only the ordering
   * pmin < ram_top < ktext <= pmax. */
  unsigned long ram_top = (unsigned long)PHYS_OFFSET + 0x1000000ul;
  unsigned long ktext = ram_top + 0x400000ul;

  t_base.phys_min = (unsigned long)PHYS_OFFSET + 0x100000ul;
  t_base.phys_max = ram_top + 0x1000000ul;

  struct result *r1 = push_result();
  r1->type = KASLD_TYPE_PHYS;
  r1->region = REGION_RAM;
  r1->hi = ram_top;
  r1->set_mask = HI_SET;
  r1->pos = POS_TOP;
  r1->conf = CONF_PARSED;
  add_origin(r1, "synthetic_test");
  r1->method_set = 1u << KM_PARSED;

  /* A kernel-image leak above the leaked DRAM top but inside the (still wide)
   * proven text window — the overlap. */
  struct result *r2 = push_result();
  r2->type = KASLD_TYPE_PHYS;
  r2->region = REGION_KERNEL_IMAGE;
  r2->lo = ktext;
  r2->set_mask = LO_SET;
  r2->pos = POS_BASE;
  r2->conf = CONF_PARSED;
  add_origin(r2, "synthetic_test");
  r2->method_set = 1u << KM_PARSED;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  t_base = sb;

  const char *blk = strstr(render_cap, "Physical address space");
  TH_CHECK(blk != NULL);

  char hex[32];
  /* Un-padded (the map right-aligns rather than zero-fills); the two trailing
   * spaces plus `[` still anchor this to a leak row, not a bare bookend. */
  snprintf(hex, sizeof(hex), "0x%lx %s%s  [", ktext, RAIL_ARM(&out_style),
           RAIL_TICK(&out_style));
  int seen = 0;
  for (const char *p = strstr(blk, hex); p; p = strstr(p + 1, hex))
    seen++;
  TH_CHECK(seen == 1); /* drawn, and drawn once */
}

/* A physical window is drawn where the engine puts it, including below the
 * address a default build loads at. With no RAM edge observed the column begins
 * at 0, because no architecture fixes a higher address for the start of RAM. */
static void test_render_map_draws_low_phys_window(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 60;
  verbose = 0;
  map_mode = 1;

  struct test_bases sb = t_base;
  t_base.phys_min = 0x1230000ul;
  t_base.phys_max = 0x4560000ul;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  map_mode = 0;
  t_base = sb;

  const char *phys = strstr(render_cap, "Physical address space");
  TH_CHECK(phys != NULL);
  TH_CHECK(strstr(phys, "0x1230000 ") != NULL);
}

/* Kernel text is mapped THROUGH the direct map on coupled arches, and the map
 * has to say so. It previously could not: the direct-map region was only added
 * when its base differed from the text floor, which on the default
 * configuration of every coupled arch it does not -- so the largest kernel
 * region was absent from the map entirely (verified missing on ppc64le, ppc32,
 * mips32, riscv32) -- and on the configurations where it did appear it was
 * stacked as a sibling BELOW the region it contains.
 *
 * Drive the coinciding case directly and assert the direct map is drawn with
 * kernel text nested inside its bookends. On decoupled arches the same input
 * is two bands that share a start, so the arms differ; both are asserted rather
 * than skipped. */
static void test_render_map_directmap_contains_text(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* The coupled default: the direct map begins exactly where the kernel image
   * may begin. Derived from layout, so it is that arch's own address. */
  t_stage.virt_page_offset_min = t_base.virt_min;
  t_stage.virt_page_offset_max = t_base.virt_min;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  const char *map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);
  const char *dmap = strstr(map, "direct map");

#if TEXT_TRACKS_DIRECTMAP
  /* Present at all -- the whole defect was its absence. The band's own label
   * carries a qualifier; a note that the region may reach into the space above
   * another band names it without one. */
  dmap = strstr(map, "direct map (");
  TH_CHECK(dmap != NULL);
  const char *text = strstr(dmap, "kernel text");
  TH_CHECK(text != NULL);
  /* Nested, not stacked: no band bookend separates the two, and the contained
   * region is indented one level deeper than its container's label. */
  for (const char *l = strchr(dmap, '\n'); l && l < text;
       l = strchr(l + 1, '\n'))
    TH_CHECK(strncmp(l + 1, "  0x", 4) != 0);
  const char *text_bol = text;
  while (text_bol > map && text_bol[-1] != '\n')
    text_bol--;
  const char *dmap_bol = dmap;
  while (dmap_bol > map && dmap_bol[-1] != '\n')
    dmap_bol--;
  TH_CHECK((text - text_bol) > (dmap - dmap_bol));
#else
  /* Decoupled: both are drawn, and neither contains the other. */
  TH_CHECK(dmap != NULL);
  TH_CHECK(strstr(map, "kernel text") != NULL);
#if MODULES_ANCHOR != MOD_ANCHOR_BRACKETS_TEXT
  /* Elsewhere the module window may be what text is drawn inside. */
  TH_CHECK(strstr(map, "> kernel text") == NULL);
#endif
#endif
}

/* The map's address bookends are shared: one line is at once the floor of the
 * band above and the ceiling of the band below, and the band above prints it.
 * Nothing sits above the topmost band, so its ceiling has no other printer --
 * leave it out and the reader takes the map's top edge for the band's own end,
 * which contradicts the window the readout states for that same region.
 *
 * Lay three narrow bands strictly inside the kernel VAS so the map's top edge
 * is provably above every band's end on every arch (several arches ship a
 * modules or text region that really does reach the VAS ceiling, where there is
 * correctly nothing extra to draw), then assert the first thing under the top
 * edge is an address BELOW it and not a region label. */
static void test_render_map_draws_topmost_band_ceiling(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct test_bases sb = t_base;
  unsigned long sv_mstart = module_band.lo;
  unsigned long sv_mend = module_band.hi;

  /* Eighths of the kernel VAS at the paging level the staged report proves:
   * derived, so nothing overflows a 32-bit word and the bands land inside the
   * VAS on every layout. */
  unsigned long vas_lo, vas_hi;
  memset(&wrap_render_rep, 0, sizeof(wrap_render_rep));
  test_build_report(&s, &wrap_render_rep);
  virt_bounds(&wrap_render_rep, &vas_lo, &vas_hi);
  unsigned long q = (vas_hi - vas_lo) / 8;
  t_base.virt_min = vas_lo + 3 * q;
  t_base.virt_max = vas_lo + 4 * q;
  module_band.lo = vas_lo + 5 * q;
  module_band.hi = vas_lo + 6 * q;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  t_base = sb;
  module_band.lo = sv_mstart;
  module_band.hi = sv_mend;

  const char *map = strstr(render_cap, "Virtual address space");
  TH_CHECK(map != NULL);

  unsigned long top = 0, next = 0;
  int have_top = 0, have_next = 0;
  for (const char *l = map; l && *l && !have_next;) {
    const char *nl = strchr(l, '\n');
    unsigned long v;
    if (strncmp(l, "  0x", 4) == 0 && sscanf(l + 2, "0x%lx", &v) == 1) {
      if (!have_top) {
        top = v;
        have_top = 1;
      } else {
        next = v;
        have_next = 1;
      }
    } else if (have_top) {
      /* Only a gap separator, a note of what reaches into that space, or the
       * open-extent marker may stand between the map's top edge and the topmost
       * band's ceiling. A region label here means the ceiling was never drawn.
       * Copy the line out first: strstr() over the raw cursor would happily
       * match a gap separator further down the block and pass a test that
       * should fail. */
      char line[256];
      size_t len = nl ? (size_t)(nl - l) : strlen(l);
      if (len >= sizeof(line))
        len = sizeof(line) - 1;
      memcpy(line, l, len);
      line[len] = '\0';
      TH_CHECK(line[0] == '\0' || strstr(line, " gap") != NULL ||
               strstr(line, " may lie here") != NULL ||
               strstr(line, "^ extent unknown") != NULL);
    }
    l = nl ? nl + 1 : NULL;
  }
  TH_CHECK(have_top && have_next);
  TH_CHECK(top == vas_hi);
  TH_CHECK(next < top);
}

/* Walk the bare address bookends of one map block (lines whose first four
 * characters are exactly "  0x" -- the column that brackets each band; leaks
 * and sub-entries are indented further and are deliberately skipped) and assert
 * the column never rises as it descends. Returns the number of bookends seen so
 * a caller can check the block was actually drawn. */
static int assert_map_column_descends(const char *block) {
  unsigned long prev = 0;
  int seen = 0;
  for (const char *l = block; l && *l;) {
    const char *nl = strchr(l, '\n');
    size_t len = nl ? (size_t)(nl - l) : strlen(l);
    const char *p = l;
    while ((size_t)(p - l) < len && *p == ' ')
      p++;
    unsigned long v;
    /* A bookend is a bare address line. The map right-aligns addresses to the
     * widest in the block, so the indent varies with the block's contents and
     * cannot be matched literally; what separates a bookend from a leak row
     * under a bucket header is that the leak row carries a "[section]" tag. */
    if (sscanf(p, "0x%lx", &v) == 1 && memchr(l, '[', len) == NULL) {
      if (seen)
        TH_CHECK(v <= prev);
      prev = v;
      seen++;
    }
    l = nl ? nl + 1 : NULL;
  }
  return seen;
}

/* The physical column must descend: the ceiling has to dominate every edge
 * drawn beneath it, and the bucket FOOTERS are edges too. The bucket above the
 * phys-text window carries `phys_kaslr_text_max` as its footer, and that bound
 * routinely sits above both a leaked ram_top and the sysconf estimate whenever
 * no DRAM-extent observation narrowed it -- so the map printed an address above
 * its own stated top. The engine's window must NOT be clipped to fix this
 * (truncating it would misreport the window); the ceiling rises instead. */
static void test_render_phys_ceiling_covers_bucket_footers(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct test_bases sb = t_base;

  /* No RAM observation at all, so the DRAM ceiling falls back to the sysconf
   * estimate and the DRAM span reaches ULONG_MAX -- the configuration that
   * emits a band above the image window, whose footer is pmax. A pmax of
   * ULONG_MAX - 1 is above any estimate sysconf can produce on any word size,
   * so the ordering violation is deterministic rather than dependent on the
   * host's RAM. */
  t_base.phys_min = ULONG_MAX / 2;
  t_base.phys_max = ULONG_MAX - 1;

  t_stage.vslots = 60;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  t_base = sb;

  const char *blk = strstr(render_cap, "Physical address space");
  TH_CHECK(blk != NULL);
  TH_CHECK(assert_map_column_descends(blk) >= 2);

  /* And the window itself is reported untouched: the ceiling moved, pmax did
   * not. */
  char hex[32];
  /* Un-padded: the map right-aligns addresses rather than zero-filling them,
   * so on a 32-bit target the padded form does not appear at all. */
  snprintf(hex, sizeof(hex), "0x%lx", ULONG_MAX - 1);
  TH_CHECK(strstr(blk, hex) != NULL);
}

/* A KASLR-disabled base is a proven pin, not a speculative "likely" value: the
 * word "Likely" must not prefix the kernel image base. */
static void test_render_disabled_base_not_labeled_likely(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  s.posture = RPOSTURE_DISABLED;
  unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  struct test_bases sb = t_base;
  t_base.virt_min = vt; /* engine pin: min == max != 0 */
  t_base.virt_max = vt;

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  /* The static postures render from the shared row model, so the quantity
   * wears the same name it does in the table -- not a second label for the
   * same thing. */
  TH_CHECK(strstr(render_cap, "Virtual Image Base") != NULL);
  TH_CHECK(strstr(render_cap, "Likely kernel image base") == NULL);

  /* Markdown carries the same pinned base in the disabled case (not just a
   * "KASLR is disabled" banner) — the base IS the answer when there is no
   * slide. The address itself is the assertion: the pin is an engine result,
   * and it is reported without a qualifier naming where it happens to land. */
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  /* The static postures render from the shared row model, so the quantity
   * wears the same name it does in the table -- not a second label for the
   * same thing. */
  TH_CHECK(strstr(render_cap, "Virtual Image Base") != NULL);
  char pinhex[32];
  /* Built unpadded: the Layout rows markdown draws are the ones the readout
   * draws, and they right-align addresses rather than zero-filling them, so
   * "0x%016lx" matches only on arches whose addresses fill 16 hex digits. */
  snprintf(pinhex, sizeof(pinhex), "0x%lx", vt);
  TH_CHECK(strstr(render_cap, pinhex) != NULL);

  t_base = sb;
}

/* A leaked interior sample must self-disclose "[interior]" in the leak rows so
 * a reader never mistakes it for the region base. A lone in-bounds
 * interior kernel-text sample is the best record for its region, so the readout
 * Leaks list surfaces it. */
static void test_render_leak_discloses_interior(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  r->lo = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  r->set_mask = LO_SET;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;

  set_render_mode(OUT_TEXT); /* readout */
  capture_stdout(wrap_render_summary, &s);

  /* The row states the position in its own column, so a reader cannot take the
   * sample for the region's base. Asserted on that row rather than anywhere on
   * screen: "interior" appearing somewhere proves nothing about which finding
   * carries it. */
  TH_CHECK(evidence_sources(render_cap, "virt kernel text", "interior") == 1);
  TH_CHECK(evidence_sources(render_cap, "virt kernel text", "base") == -1);
}

static void test_render_markdown_with_rich_content(void) {
  struct summary s;
  set_rich_render_state(&s);
  verbose = 1; /* per-record Evidence table (with the Pos column) */
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  /* Markdown produces a table and discloses each leak's extent-position. */
  TH_CHECK(strstr(render_cap, "|") != NULL);
  TH_CHECK(strstr(render_cap, "| Pos |") != NULL);
  TH_CHECK(strstr(render_cap, "| base |") != NULL);
  /* Verbose markdown embeds the ASCII memory-layout maps in a fenced code
   * block (the same diagrams the text readout draws). */
  TH_CHECK(strstr(render_cap, "## Address space") != NULL);
  TH_CHECK(strstr(render_cap, "```") != NULL);
  TH_CHECK(strstr(render_cap, "address space") != NULL); /* map heading text */
  set_render_mode(OUT_TEXT);
}

static void test_render_oneline_with_rich_content(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  /* Oneline output should contain the vtext address. */
  TH_CHECK(strstr(render_cap, "0x") != NULL);
  set_render_mode(OUT_TEXT);
}

/* The oneline `dmap=` field reports the direct-map BASE (PAGE_OFFSET, as
 * the engine resolved it), never an interior linear-map
 * sample. Seed an interior directmap leak alongside a resolved base and assert
 * the base — not the leak — is what `dmap=` prints. */
/* A region key states a BARE address only where the engine resolved the region
 * to one, and the window otherwise -- the grammar every value key on that line
 * follows.
 *
 * The floor alone was reported instead, under a key named for the base, on
 * windows that commonly admit tens of thousands of placements. A scraper cannot
 * tell that from a resolved base, and a floor put through a direct-map
 * translation gives a wrong address rather than an approximate one. The window
 * says the same thing without the ambiguity, and says more of it. */
/* Every token on the oneline splits into a key and a value.
 *
 * The line is documented as whitespace-separated key=value pairs, and one value
 * broke that: the DRAM extent carried its size as "(13.0 GiB)", so the obvious
 * tokenizer produced a trailing "GiB)" with no `=` in it. A format whose
 * contract is a stable key set has to be splittable by that contract. */
/* A set's values are not addresses, and must not be formatted as ones.
 *
 * The paging level is a count of bits: 48, not 0x30. It shares the value
 * grammar's "resolved" state with the address quantities, so a helper that
 * reads the value before reading the SHAPE formats it through the address path
 * and publishes a plausible-looking wrong number. */
/* The direct map's residual is measured against the budget window the kernel
 * draws page_offset_base from, not against nothing.
 *
 * That denominator is derived from engine evidence and cannot be reached from
 * the estimates, so the caller supplies it to the model. When it stopped being
 * supplied the readout quietly changed from "~4 of 15 bits" to "~4 bits" and
 * the row's count lost its denominator -- no assertion noticed, because
 * nothing tied the two together. */
/* A window's excluded interior ranges are disclosed, not merely counted.
 *
 * The range a format prints is the convex HULL; the engine carves sub-ranges
 * out of it, and the candidate count already reflects them. So the count and
 * the range disagree by exactly the carved amount, and a reader reconciling the
 * two has nothing to reconcile with -- while anyone brute-forcing the hull
 * spends effort on placements already ruled out. On one x86_64 host that is 647
 * of 6616 physical placements. */
/* The physical map's derived ceiling follows the TARGET's memory, not the
 * analysing host's.
 *
 * With no observed DRAM top the map derives one, and the figure has to come
 * from the evidence. sysconf(_SC_PHYS_PAGES) answers for the machine running
 * the analysis and does not honour KASLD_SYSROOT, so a renderer calling it
 * describes whichever computer opened a capture rather than the target, and is
 * wrong by however much the two machines differ. The engine carries the
 * target's own figure as SF_PHYS_MEMTOTAL.
 *
 * Asserted as a RELATIONSHIP rather than an exact top: the ceiling is folded in
 * against the band footers and the physical window afterwards, so which value
 * ends up printed depends on the rest of the map. What must hold is that
 * changing the target's memory changes the map -- a host-bound source could
 * not. */
static void render_map_with_memtotal(struct summary *s, unsigned long memtotal,
                                     unsigned long ram_base) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(s, 0, sizeof(*s));
  memset(&t_stage, 0, sizeof(t_stage));

  scalar_facts[num_scalar_facts].fact = SF_PHYS_MEMTOTAL;
  scalar_facts[num_scalar_facts].value = memtotal;
  scalar_facts[num_scalar_facts++].conf = CONF_PARSED;

  /* A physical point far below the derived ceiling, and deliberately no
   * ram_top: an observed edge would win and the estimate would not be drawn. */
  {
    struct result *r = push_result();
    r->type = KASLD_TYPE_PHYS;
    r->region = REGION_KERNEL_IMAGE;
    r->pos = POS_BASE;
    r->conf = CONF_PARSED;
    r->lo = (unsigned long)PHYS_OFFSET + 0x100000ul;
    r->set_mask = LO_SET;
    add_origin(r, "synthetic_test");
    r->method_set = 1u << KM_PARSED;
  }
  if (ram_base) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_PHYS;
    r->region = REGION_RAM;
    r->pos = POS_BASE;
    r->conf = CONF_PARSED;
    r->lo = ram_base;
    r->set_mask = LO_SET;
    add_origin(r, "synthetic_test");
    r->method_set = 1u << KM_PARSED;
  }

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, s);
  verbose = 0;
  set_render_mode(OUT_TEXT);
}

static void test_render_map_ceiling_from_target_not_host(void) {
  struct summary s;
  char small[RENDER_CAP_BUF];
  unsigned long ceiling = t_base.phys_max;

  /* Both figures are taken from the arch's own physical ceiling rather than
   * written as addresses. A derived ceiling only reaches the column when it
   * sits above that ceiling, and which addresses do so is a different answer on
   * each of the targets this compiles for -- written as one arch's numbers it
   * truncates to zero wherever an unsigned long is 32 bits.
   *
   * Two ways the case cannot arise, both skipped rather than asserted around:
   * an arch modelling no physical KASLR window has no ceiling to sit above, and
   * one whose ceiling leaves no headroom in an unsigned long has no figure that
   * can. The first is most of them, so this covers fewer arches than it
   * compiles for. */
  if (ceiling == 0 || ceiling > (ULONG_MAX - (unsigned long)PHYS_OFFSET) / 4) {
    fprintf(stderr, "(skipped: no headroom above the physical ceiling) ");
    return;
  }

  render_map_with_memtotal(&s, ceiling * 2, 0);
  snprintf(small, sizeof small, "%s", render_cap);

  render_map_with_memtotal(&s, ceiling * 4, 0);
  TH_CHECK(strcmp(small, render_cap) != 0);

  /* Counted from where RAM was seen to start, which is a board's choice. */
  {
    const unsigned long ram = 0x200000ul;
    char hex[40];
    snprintf(hex, sizeof hex, "0x%lx", ceiling * 2 + ram);
    render_map_with_memtotal(&s, ceiling * 2, ram);
    TH_CHECK(strstr(strstr(render_cap, "Physical address space"), hex) != NULL);
  }
}

/* Cells in one markdown table line. An escaped pipe is cell text. */
static int md_cells(const char *line, size_t len) {
  int n = -1;
  for (size_t i = 0; i < len; i++) {
    if (line[i] == '\\' && i + 1 < len)
      i++;
    else if (line[i] == '|')
      n++;
  }
  return n;
}

/* 1 when `line` is the |:---|---:| row that turns the line above it into a
 * header. */
static int md_is_delimiter(const char *line, size_t len) {
  int dash = 0;
  for (size_t i = 0; i < len; i++) {
    if (line[i] == '-')
      dash = 1;
    else if (line[i] != '|' && line[i] != ':' && line[i] != ' ')
      return 0;
  }
  return dash;
}

/* Whether every line of `doc` opening with a pipe belongs to a table: a header,
 * its delimiter, and at least one row, all as wide as the header. Anything else
 * is shown to the reader as literal pipes, or shifts cells under the wrong
 * heading. Lines inside a code fence are not markdown. */
static int md_tables_ok(const char *doc) {
  enum { MD_OUTSIDE, MD_HEADER, MD_EMPTY, MD_ROWS } st = MD_OUTSIDE;
  int width = 0, fenced = 0;

  for (const char *p = doc; *p;) {
    size_t len = strcspn(p, "\n");
    int is_row = !fenced && len > 0 && p[0] == '|';
    if (len >= 3 && strncmp(p, "```", 3) == 0)
      fenced = !fenced;

    if (!is_row) {
      if (st == MD_HEADER || st == MD_EMPTY)
        return 0;
      st = MD_OUTSIDE;
    } else if (st == MD_OUTSIDE) {
      width = md_cells(p, len);
      st = MD_HEADER;
    } else {
      if (md_cells(p, len) != width)
        return 0;
      if (st == MD_HEADER && !md_is_delimiter(p, len))
        return 0;
      st = st == MD_HEADER ? MD_EMPTY : MD_ROWS;
    }
    p += len;
    if (*p)
      p++;
  }
  return st == MD_OUTSIDE || st == MD_ROWS;
}

/* Excluded ranges are a list, and a list ends the table above it. The rows of
 * the table therefore all come before the first list. */
static void test_render_markdown_tables_survive_excluded_ranges(void) {
  struct summary s;

  set_rich_render_state(&s);
  t_excl_lo = t_base.virt_min + 0x1000ul;
  t_excl_hi = t_base.virt_min + 0x2000ul;
  t_excl_total = 3;
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "excludes 3 ranges") != NULL);
  TH_CHECK(strstr(render_cap, "| Phys/Virt coupling |") != NULL);
  TH_CHECK(md_tables_ok(render_cap));

  /* Nothing to state: no second address, no slide, and no coupling on a kernel
   * that randomized neither base. The table is left out, header and all. */
  t_stage.has_vslide = 0;
  s.posture = RPOSTURE_DISABLED;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "| Metric | Value |") == NULL);
  TH_CHECK(md_tables_ok(render_cap));
  t_excl_total = 0;
  set_render_mode(OUT_TEXT);
}

/* A record whose section is not in the presentation order still fills every
 * column of the evidence table. A direct-map base read from a configuration is
 * the ordinary one. */
static void test_render_markdown_evidence_row_is_complete(void) {
  struct summary s;

  set_rich_render_state(&s);
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_PAGE_OFFSET;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = (unsigned long)PAGE_OFFSET;
  r->set_mask = LO_SET;
  add_origin(r, "synthetic_config");
  r->method_set = 1u << KM_PARSED;

  verbose = 1;
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "| pageoffset |") != NULL);
  TH_CHECK(md_tables_ok(render_cap));
}

/* The tallies account for every component. One that never started has not
 * "found nothing", so a total that omits it does not add up. */
static void test_render_markdown_counts_components_never_started(void) {
  struct summary s;

  set_rich_render_state(&s);
  seed_comp_log("synthetic_unstarted_a")->outcome = OUTCOME_NOT_STARTED;
  seed_comp_log("synthetic_unstarted_b")->outcome = OUTCOME_NOT_STARTED;
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap,
                  "*Components: 3 total, 1 succeeded, 2 never started*") !=
           NULL);
}

/* Draw the report the last render left staged, under a view of the test's own.
 */
static void wrap_render_with(void *arg) {
  render_summary(&wrap_render_rep, (const struct kasld_view *)arg);
}

/* Text draws what the view it is handed asks for. The run's own options and
 * style stay as they were throughout, so none of this can come from them. */
static void test_render_text_follows_the_view(void) {
  struct summary s;

  set_rich_render_state(&s);
  capture_stdout(wrap_render_summary, &s);
  struct kasld_view view = run_view();
  TH_CHECK(!view.verbose && !view.style.color);

  capture_stdout(wrap_render_with, &view);
  TH_CHECK(strstr(render_cap, "\033[") == NULL);
  TH_CHECK(strstr(render_cap, "[-v: detailed results, memory map,") != NULL);
  TH_CHECK(strstr(render_cap, "[-H: hardening assessment]") != NULL);
  view.style.color = 1;
  capture_stdout(wrap_render_with, &view);
  TH_CHECK(strstr(render_cap, C_BOLD "Evidence" C_RESET) != NULL);
  view.style.color = 0;

  /* What was drawn is not offered again. */
  view.map = view.hardening = 1;
  capture_stdout(wrap_render_with, &view);
  TH_CHECK(strstr(render_cap, "[-v: detailed results, system info]") != NULL);
  TH_CHECK(strstr(render_cap, "[-H: hardening assessment]") == NULL);
  view.map = view.hardening = 0;

  view.verbose = 1;
  capture_stdout(wrap_render_with, &view);
  TH_CHECK(strstr(render_cap, "Components: 1 total") != NULL);
  TH_CHECK(strstr(render_cap, "[-v:") == NULL);
  TH_CHECK(strstr(render_cap, "physical leaks do not reveal") == NULL);
  view.quiet = 1;
  wrap_render_rep.phys_only = 1;
  capture_stdout(wrap_render_with, &view);
  TH_CHECK(strstr(render_cap, " Results\n") != NULL);
  TH_CHECK(strstr(render_cap, "Components: 1 total") == NULL);
  TH_CHECK(strstr(render_cap, "physical leaks do not reveal") != NULL);
}

static struct result *stage_directmap_sample(unsigned long addr,
                                             const char *from) {
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_DIRECTMAP;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  r->sample = addr;
  r->set_mask = SAMPLE_SET;
  add_origin(r, from);
  return r;
}

/* The verbose listing names who found each address, and marks one that lies
 * where its region cannot be. */
static void test_render_text_marks_a_stale_address(void) {
  struct summary s;

  set_rich_render_state(&s);
  reset_results();
  stage_directmap_sample(layout.virt_kernel_vas_start + 0x1000000ul,
                         "probe_live");
  /* One end of the address space or the other is no kernel address. */
  struct result *stale = stage_directmap_sample(0, "probe_stale");
  if (in_bounds(collected(), stale))
    stale->sample = ULONG_MAX;
  TH_CHECK(!in_bounds(collected(), stale));
  /* A region with nothing else to show has no block. */
  struct result *alone = push_result();
  *alone = *stale;
  alone->region = REGION_VMALLOC;

  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  /* The heading counts the addresses that stand. */
  TH_CHECK(strstr(render_cap, " / directmap [1]:\n") != NULL);
  TH_CHECK(strstr(render_cap, " / vmalloc [") == NULL);
  TH_CHECK(strstr(render_cap, " [interior] (probe_live)\n") != NULL);
  TH_CHECK(strstr(render_cap, " [interior] (probe_stale, stale)\n") != NULL);
}

/* A physical RAM record with a known base, credited to `from`. */
static struct result *stage_ram_record(unsigned long base, const char *from) {
  struct result *r = push_result();
  r->type = KASLD_TYPE_PHYS;
  r->region = REGION_RAM;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = base;
  r->set_mask = LO_SET;
  add_origin(r, from);
  return r;
}

/* How often `what` occurs in the captured output before `end`. */
static int count_before(const char *what, const char *end) {
  int n = 0;
  for (const char *p = render_cap; (p = strstr(p, what)) != NULL && p < end;
       p++)
    n++;
  return n;
}

/* JSON has a group per type and region with an address that stands, and lists
 * beside it the ones that do not. Virtual groups come first, every record is in
 * one group, and it is listed among the derived only where it is one. */
static void test_render_json_groups_and_derived(void) {
  struct summary s;

  set_rich_render_state(&s);
  reset_results();
  stage_ram_record(0x40000000ul, "probe_ram");
  stage_directmap_sample(layout.virt_kernel_vas_start + 0x1000000ul,
                         "probe_live");
  struct result *stale = stage_directmap_sample(0, "probe_stale");
  if (in_bounds(collected(), stale))
    stale->sample = ULONG_MAX;
  struct result *alone = push_result();
  *alone = *stale;
  alone->region = REGION_VMALLOC;
  struct result *derived = stage_ram_record(0x50000000ul, "probe_derived");
  derived->region = REGION_KERNEL_TEXT;
  derived->conf = CONF_DERIVED;
  struct result *text = stage_ram_record(
      layout.virt_kernel_vas_start + 0x2000000ul, "probe_text");
  text->type = KASLD_TYPE_VIRT;
  text->region = REGION_KERNEL_TEXT;

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  const char *dmap =
      strstr(render_cap, "\"region\": \"directmap\",\n      \"d");
  const char *ram = strstr(render_cap, "\"region\": \"ram\",\n      \"d");
  TH_CHECK(dmap && ram && dmap < ram);
  TH_CHECK(strstr(render_cap, "\"region\": \"vmalloc\"") == NULL);
  if (!dmap || !ram)
    return;
  const char *live = strstr(dmap, "[\"probe_live\"]");
  const char *gone = strstr(dmap, "[\"probe_stale\"]");
  TH_CHECK(live &&
           strncmp(strstr(live, "\"valid\": "), "\"valid\": true", 13) == 0);
  TH_CHECK(gone &&
           strncmp(strstr(gone, "\"valid\": "), "\"valid\": false", 14) == 0);
  TH_CHECK(strstr(ram, "[\"probe_live\"]") == NULL);

  const char *list = strstr(render_cap, "\"derived\": [\n    {\n");
  TH_CHECK(list != NULL);
  if (!list)
    return;
  TH_CHECK(count_before("    {\n      \"type\": ", list) == 4);
  TH_CHECK(count_before("},\n    {\n      \"type\": ", list) == 3);
  TH_CHECK(count_before("\"origins\": [\"", list) == 5);
  TH_CHECK(count_before("\"via\": ", render_cap + strlen(render_cap)) == 1);
  TH_CHECK(strstr(list, "50000000\",\n      \"label\": \"kernel_text\"") !=
           NULL);
}

/* Verbose text and markdown list the reason each component gave. What foiled a
 * component is named by its gate, and a missing prerequisite by its kind. */
static void test_render_lists_component_dispositions(void) {
  struct summary s;
  struct component_log *foiled, *absent;

  set_rich_render_state(&s);
  foiled = seed_comp_log("synthetic_foiled");
  foiled->outcome = OUTCOME_NO_RESULT;
  foiled->disposition.category = DISP_MITIGATION;
  snprintf(foiled->disposition.gate, DISP_GATE_LEN, "kpti");
  snprintf(foiled->disposition.message, DISP_MSG_LEN, "KPTI enabled");
  absent = seed_comp_log("synthetic_absent");
  absent->outcome = OUTCOME_UNAVAILABLE;
  absent->disposition.category = DISP_ABSENT;

  verbose = 1;
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "## Component dispositions\n\n"
                              "- **kpti** - synthetic_foiled (KPTI enabled)\n"
                              "- *absent* - synthetic_absent\n\n") != NULL);

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Component dispositions:\n"
                              "  kpti         synthetic_foiled (KPTI enabled)\n"
                              "  absent       synthetic_absent\n\n") != NULL);

  /* Without -v neither prints the list. */
  verbose = 0;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "synthetic_foiled") == NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "synthetic_foiled") == NULL);
  set_render_mode(OUT_TEXT);
}

/* The records of one group come back in address order, and its sources are the
 * components behind them. A record out of bounds is listed, and is no source.
 */
static void test_section_records_and_sources(void) {
  const struct result *in[MAX_RESULTS];
  struct origin_set from;

  reset_results();
  reset_comp_logs();
  stage_ram_record(0x300000ul, "probe_high");
  stage_ram_record(0x100000ul, "probe_low");
  add_origin(stage_ram_record(0x200000ul, "probe_mid"), "probe_low");
  stage_ram_record(0x400000ul, "probe_other")->region = REGION_INITRD;
  stage_ram_record(0x500000ul, "probe_virt")->type = KASLD_TYPE_VIRT;

  TH_CHECK(section_records(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM,
                           in) == 3);
  TH_CHECK(in[0]->lo == 0x100000ul && in[1]->lo == 0x200000ul &&
           in[2]->lo == 0x300000ul);
  TH_CHECK(section_records(collected(), KASLD_TYPE_PHYS, "dram", REGION_UNKNOWN,
                           in) == 4);
  TH_CHECK(section_records(collected(), KASLD_TYPE_PHYS, "text", REGION_UNKNOWN,
                           in) == 0);

  TH_CHECK(section_sources(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM,
                           &from) == 3);
  TH_CHECK(origin_set_count(&from) == 3);
  TH_CHECK(!origin_set_has(&from, test_origin("probe_other")));
  TH_CHECK(section_sources(collected(), KASLD_TYPE_PHYS, "text", REGION_UNKNOWN,
                           &from) == 0);
  TH_CHECK(origin_set_count(&from) == 0);

  /* A record of no region is out of bounds whatever its address. */
  stage_ram_record(0x600000ul, "probe_nowhere")->region = REGION_UNKNOWN;
  TH_CHECK(section_records(collected(), KASLD_TYPE_PHYS, "", REGION_UNKNOWN,
                           in) == 1);
  TH_CHECK(section_sources(collected(), KASLD_TYPE_PHYS, "", REGION_UNKNOWN,
                           &from) == 0);
  TH_CHECK(origin_set_count(&from) == 0);
}

/* A RAM record of a bare point rather than a base. */
static struct result *stage_ram_sample(unsigned long at, const char *from) {
  struct result *r = stage_ram_record(0, from);
  r->pos = POS_INTERIOR;
  r->sample = at;
  r->set_mask = SAMPLE_SET;
  return r;
}

/* What a group establishes, one kind of record at a time: each kind has the
 * strongest record to stand for it and the components behind all of it, and
 * the samples' span leaves the edges out. */
static void test_section_evidence(void) {
  struct section_evidence ev;
  unsigned long at = 0;

  reset_results();
  reset_comp_logs();
  section_evidence(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM, &ev);
  TH_CHECK(!ev.edge && !ev.sample);
  TH_CHECK(!section_edge_addr(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM,
                              &at));

  stage_ram_sample(0x500000ul, "probe_weak")->conf = CONF_HEURISTIC;
  stage_ram_sample(0x400000ul, "probe_first");
  stage_ram_sample(0x300000ul, "probe_second");
  section_evidence(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM, &ev);
  TH_CHECK(!ev.edge && origin_set_count(&ev.edge_sources) == 0);
  /* The strongest stands for the kind, the first of those that tie. */
  TH_CHECK(ev.sample && ev.sample->sample == 0x400000ul);
  TH_CHECK(ev.sample_lo == 0x300000ul && ev.sample_hi == 0x500000ul);
  TH_CHECK(origin_set_count(&ev.sample_sources) == 3);
  TH_CHECK(!section_edge_addr(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM,
                              &at));

  stage_ram_record(0x100000ul, "probe_guess")->conf = CONF_HEURISTIC;
  stage_ram_record(0x200000ul, "probe_first");
  struct result *top = stage_ram_record(0x900000ul, "probe_top");
  top->pos = POS_TOP;
  top->hi = top->lo;
  top->set_mask = HI_SET;
  /* Another region of the section, and the same region of the other type. */
  stage_ram_record(0x600000ul, "probe_other")->region = REGION_INITRD;
  stage_ram_sample(0x700000ul, "probe_virt")->type = KASLD_TYPE_VIRT;
  section_evidence(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM, &ev);
  TH_CHECK(ev.edge && ev.edge->lo == 0x200000ul);
  TH_CHECK(origin_set_count(&ev.edge_sources) == 3);
  TH_CHECK(!origin_set_has(&ev.edge_sources, test_origin("probe_other")));
  TH_CHECK(ev.sample_lo == 0x300000ul && ev.sample_hi == 0x500000ul);
  TH_CHECK(origin_set_count(&ev.sample_sources) == 3);
  TH_CHECK(
      section_edge_addr(collected(), KASLD_TYPE_PHYS, "dram", REGION_RAM, &at));
  TH_CHECK(at == 0x200000ul);
  section_evidence(collected(), KASLD_TYPE_PHYS, "dram", REGION_UNKNOWN, &ev);
  TH_CHECK(origin_set_has(&ev.edge_sources, test_origin("probe_other")));

  /* A record out of bounds establishes nothing. */
  reset_results();
  stage_ram_record(0x100000ul, "probe_nowhere")->region = REGION_UNKNOWN;
  section_evidence(collected(), KASLD_TYPE_PHYS, "", REGION_UNKNOWN, &ev);
  TH_CHECK(!ev.edge && !ev.sample);
}

/* The regions of a section come in the order each was first recorded, once
 * each. */
static void test_section_regions(void) {
  enum kasld_region in[REGION__COUNT];

  reset_results();
  reset_comp_logs();
  TH_CHECK(section_regions(collected(), KASLD_TYPE_PHYS, "dram", in) == 0);
  stage_ram_record(0x900000ul, "probe")->region = REGION_INITRD;
  stage_ram_record(0x800000ul, "probe")->type = KASLD_TYPE_VIRT;
  stage_ram_record(0x700000ul, "probe")->region = REGION_MMIO;
  stage_ram_record(0x200000ul, "probe");
  stage_ram_record(0x100000ul, "probe")->region = REGION_INITRD;
  TH_CHECK(section_regions(collected(), KASLD_TYPE_PHYS, "dram", in) == 2);
  TH_CHECK(in[0] == REGION_INITRD && in[1] == REGION_RAM);
  TH_CHECK(section_regions(collected(), KASLD_TYPE_PHYS, "mmio", in) == 1);
  TH_CHECK(in[0] == REGION_MMIO);
}

/* Every region belongs to a section the formats list, or to one that is no leak
 * group at all. A section that was neither would leave its records out of every
 * grouped view without a word. */
static void test_every_region_section_is_listed(void) {
  for (int r = REGION_UNKNOWN + 1; r < REGION__COUNT; r++) {
    const char *sec = region_info[r].section_name;
    int listed = 0;
    for (int i = 0; kasld_render_sections[i]; i++)
      listed |= strcmp(sec, kasld_render_sections[i]) == 0;
    TH_CHECK(listed == (section_display_name(KASLD_TYPE_VIRT, sec) != NULL));
    TH_CHECK(listed == (section_display_name(KASLD_TYPE_PHYS, sec) != NULL));
  }
}

/* Markdown's evidence: a row per record under -v and a row per group without.
 * A record that belongs to no leak group follows the others under -v, and a
 * derived one is listed again in a table of its own. */
static void test_render_markdown_evidence(void) {
  struct summary s;
  struct result *r;

  set_rich_render_state(&s);
  reset_results();
  r = stage_ram_record((unsigned long)PAGE_OFFSET, "probe_offset");
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_PAGE_OFFSET;
  stage_ram_record(0x300000ul, "probe_high")->conf = CONF_DERIVED;
  add_origin(stage_ram_record(0x100000ul, "probe_low"), "probe|odd");

  set_render_mode(OUT_MARKDOWN);
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  const char *low = strstr(render_cap, "| P | dram | `0x0000000000100000` |");
  const char *high = strstr(render_cap, "| P | dram | `0x0000000000300000` |");
  const char *offset = strstr(render_cap, "| V | pageoffset | `");
  TH_CHECK(low && high && offset);
  TH_CHECK(low < high && high < offset);
  const char *both = strstr(low, "| probe_low, probe\\|odd |");
  TH_CHECK(both && both < high);
  TH_CHECK(strstr(offset, "| probe_offset |") != NULL);

  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "| Physical DRAM | `0x0000000000100000` - "
                              "`0x0000000000300000` (2.0 MiB) | "
                              "probe_high, probe_low, probe\\|odd |\n\n"
                              "## Derived Addresses\n") != NULL);
  TH_CHECK(strstr(render_cap, "| `0x0000000000300000` | base | ram | ") !=
           NULL);
  TH_CHECK(strstr(render_cap, "| `0x0000000000100000` | base | ram | ") ==
           NULL);

  results[1].conf = CONF_PARSED;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "## Derived Addresses") == NULL);
  set_render_mode(OUT_TEXT);
}

/* The Layout table has room for every quantity at both grades. A row past the
 * limit is dropped without a word, and the quantities listed last go first. */
static void test_layout_holds_every_quantity_at_both_grades(void) {
  static struct kasld_report rep;

  memset(&rep, 0, sizeof(rep));
  for (int q = 0; q < Q__COUNT; q++) {
    struct kasld_report_quantity *it =
        stage_item(&rep, (enum kasld_quantity)q, quantities[q].name, 0x10000ul,
                   0x80000ul, 8, 8, 0x10000ul);
    stage_window(&it->likely, 0x10000ul, 0x20000ul, 2);
  }
  layout_build(&rep);
  TH_CHECK(n_layout_rows == 2 * Q__COUNT);
  TH_CHECK(strcmp(layout_rows[n_layout_rows - 1].cell[0],
                  quantities[Q__COUNT - 1].name) == 0);
}

/* A rule separates two evidence blocks and opens none: one fewer rule than
 * blocks, whichever sections are empty and however many regions share one. */
static void test_render_verbose_group_separators(void) {
  static const char rule[] = "\n----------------------------------------\n";
  static const enum kasld_region both[] = {REGION_KERNEL_TEXT,
                                           REGION_KERNEL_IMAGE};
  struct summary s;

  for (int with_text = 0; with_text < 2; with_text++) {
    set_rich_render_state(&s);
    if (with_text) {
      /* A second region of the first section. */
      struct result *r = push_result();
      *r = results[0];
      r->region = both[1];
    } else {
      /* The first section has no record at all. */
      results[0].type = KASLD_TYPE_PHYS;
      results[0].region = REGION_RAM;
      results[0].lo = 0x40000000ul;
    }
    verbose = 1;
    set_render_mode(OUT_TEXT);
    capture_stdout(wrap_render_summary, &s);
    verbose = 0;

    int blocks = 0, rules = 0;
    const char *first = NULL, *last = NULL;
    for (const char *p = render_cap; (p = strstr(p, "]:\n")) != NULL; p++) {
      if (!first)
        first = p;
      last = p;
      blocks++;
    }
    TH_CHECK(blocks == (with_text ? 3 : 1));
    if (!first)
      return;
    for (const char *p = render_cap; (p = strstr(p, rule)) != NULL; p++) {
      TH_CHECK(p > first);
      if (p < last)
        rules++;
    }
    TH_CHECK(rules == blocks - 1);
  }
}

static void test_render_excluded_ranges_are_disclosed(void) {
  struct summary s;

  set_rich_render_state(&s);
  /* One carved range, and a total larger than the number listed, so the
   * truncation is visible too. */
  t_excl_lo = t_base.virt_min + 0x1000ul;
  t_excl_hi = t_base.virt_min + 0x2000ul;
  t_excl_total = 3;

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);
  {
    char hex[40];
    TH_CHECK(strstr(render_cap, "excludes 3 ranges") != NULL);
    snprintf(hex, sizeof hex, "0x%lx - 0x%lx", t_excl_lo, t_excl_hi);
    TH_CHECK(strstr(render_cap, hex) != NULL);
  }

  /* The default readout has no room for the ranges, but must still say why its
   * Window and Candidates cells disagree -- that reconciliation gap is the
   * whole complaint, and it is the format most people see. */
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "sub-range") != NULL);
  TH_CHECK(strstr(render_cap, "3") != NULL);

  /* Markdown is a document with room, so it lists them like -v does. */
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  {
    char hex[48];
    TH_CHECK(strstr(render_cap, "excludes 3 ranges") != NULL);
    snprintf(hex, sizeof hex, "`0x%016lx` - `0x%016lx`", t_excl_lo, t_excl_hi);
    TH_CHECK(strstr(render_cap, hex) != NULL);
  }

  /* And json, which is the only consumer of these keys that nothing else
   * reaches. The corpus used to cover it: a capture resolved the width at the
   * sound floor, the holes carved below it survived, and the emitter ran. That
   * route closed when the width was moved below the floor -- correctly, since
   * the figure it rested on is container-fakeable -- and no capture has reached
   * this path since. A machine-readable field with no test and no corpus is one
   * a rename would silently delete, so the format is asserted here directly. */
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  {
    char pair[96];
    TH_CHECK(strstr(render_cap, "\"excluded_total\"") != NULL);
    TH_CHECK(strstr(render_cap, "\"excluded\"") != NULL);
    /* The range itself, as the emitter spells a member of that array. */
    snprintf(pair, sizeof pair, "\"min\": \"0x%016lx\"", t_excl_lo);
    TH_CHECK(strstr(render_cap, pair) != NULL);
    snprintf(pair, sizeof pair, "\"max\": \"0x%016lx\"", t_excl_hi);
    TH_CHECK(strstr(render_cap, pair) != NULL);
  }
}

/* A region or module window's carved ranges are disclosed too, not only the
 * image base's.
 *
 * Every windowed quantity is a window over an address, and the engine carves
 * interior holes out of the region bases as readily as out of the image base --
 * `arm64_page_offset_from_va_bits` excludes on the direct map. Publishing the
 * count without the ranges leaves a consumer brute-forcing placements already
 * ruled out, and leaves anyone checking a window against a known base unable to
 * tell whether it is inside the candidate SET or merely inside the edges.
 *
 * Both emitter layouts are exercised, because they are the thing that differs:
 * the module window is written one field per line, the memory_kaslr regions
 * inline, and a shared emitter has to produce valid JSON in either. The holes
 * are also asserted to fall INSIDE the object that owns them: a reader taking
 * the first match of a field name answers for whichever object the emitter
 * printed first, which on this document is not the one it was asked about. */
static void test_render_region_excluded_ranges_are_disclosed(void) {
  struct summary s;
  unsigned long base;

  /* The module window: emitted one field per line.
   *
   * The base comes from the arch's own compile-time module band rather than a
   * literal, for the reason the text-base staging gives: a 64-bit address
   * written out here does not fit `unsigned long` on a 32-bit target, and the
   * test would describe an address space the target does not have. */
  set_rich_render_state(&s);
  base = module_band.lo;
  t_stage.virt_module_min = base;
  t_stage.virt_module_max = base + 0x400000ul;
  t_stage.virt_module_slots = 1025;
  t_excl_q = Q_MODULE_BASE;
  t_excl_lo = base + 0x1000ul;
  t_excl_hi = base + 0x2000ul;
  t_excl_total = 2;

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);
  {
    char hex[40];
    TH_CHECK(strstr(render_cap, "Module region base excludes 2 ranges") !=
             NULL);
    snprintf(hex, sizeof hex, "0x%lx - 0x%lx", t_excl_lo, t_excl_hi);
    TH_CHECK(strstr(render_cap, hex) != NULL);
  }

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  {
    const char *obj = strstr(render_cap, "\"module_base\"");
    char pair[96];
    TH_CHECK(obj != NULL);
    TH_CHECK(strstr(obj, "\"excluded_total\": 2") != NULL);
    snprintf(pair, sizeof pair, "\"min\": \"0x%016lx\"", t_excl_lo);
    TH_CHECK(strstr(obj, pair) != NULL);
  }

#if RANDOMIZE_MEMORY_ALIGN > 0
  /* A memory_kaslr region: emitted inline, and followed by a sibling, so the
   * holes landing in the wrong object would be visible. */
  set_rich_render_state(&s);
  /* All three regions, so the one carrying holes has a sibling after it. */
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET + 0x01000000ul;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET + 0x02000000ul;
  t_stage.virt_page_offset_slots = 2;
  t_stage.virt_vmalloc_min = (unsigned long)PAGE_OFFSET + 0x11000000ul;
  t_stage.virt_vmalloc_max = (unsigned long)PAGE_OFFSET + 0x11400000ul;
  t_stage.virt_vmalloc_slots = 4;
  t_stage.virt_vmemmap_min = (unsigned long)PAGE_OFFSET + 0x13000000ul;
  t_stage.virt_vmemmap_max = (unsigned long)PAGE_OFFSET + 0x14000000ul;
  t_stage.virt_vmemmap_slots = 8;
  t_excl_q = Q_VMALLOC_BASE;
  t_excl_lo = t_stage.virt_vmalloc_min + 0x1000ul;
  t_excl_hi = t_stage.virt_vmalloc_min + 0x2000ul;
  t_excl_total = 1;

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "Vmalloc base excludes 1 range") != NULL);

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  {
    const char *own = strstr(render_cap, "\"virt_vmalloc_base\"");
    const char *next = own ? strstr(own, "\"virt_vmemmap_base\"") : NULL;
    const char *holes = own ? strstr(own, "\"excluded\"") : NULL;
    TH_CHECK(own != NULL);
    TH_CHECK(holes != NULL);
    /* Within its own object: before the sibling that follows it. */
    TH_CHECK(next == NULL || holes < next);
  }
#endif
}

static void test_render_directmap_residual_has_a_denominator(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  set_rich_render_state(&s);
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET_BASE_L4;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET_BASE_L4 +
                                 12ul * (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  t_stage.virt_page_offset_slots = 13;
  s.virt_page_offset_top_slots = 16384;

  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  set_render_mode(OUT_TEXT);

  /* The phrase carries both figures: "~N of M bits", never the bare residual.
   */
  {
    const char *e = strstr(render_cap, "Direct map entropy:");
    const char *eol;
    TH_CHECK(e != NULL);
    eol = strchr(e, '\n');
    TH_CHECK(eol != NULL);
    TH_CHECK(memchr(e, 'o', (size_t)(eol - e)) != NULL);
    TH_CHECK(strstr(e, " of ") != NULL && strstr(e, " of ") < eol);
  }
#endif
}

static void test_render_oneline_set_value_is_not_hex(void) {
  struct summary s;
  /* Only where the architecture has a set quantity to report at all. */
  if (quantities[Q_VA_BITS].n_candidates <= 1)
    return;
  set_rich_render_state(&s);
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  {
    const char *v = strstr(render_cap, " vabits=");
    TH_CHECK(v != NULL);
    v += strlen(" vabits=");
    /* Decimal, or the `na` sentinel -- never `0x`. */
    TH_CHECK(strncmp(v, "0x", 2) != 0);
  }
}

/* The geometry keys are always present, decimal or `na`, never hex. They are
 * facts rather than resolved unknowns, so unlike the quantity keys they carry a
 * value precisely where the architecture pins one -- on an arch admitting a
 * single page size, `pagesize` states it with no observation at all. */
static void test_render_oneline_page_geometry_present(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  const char *keys[] = {" pagesize=", " structpage="};
  for (int k = 0; k < 2; k++) {
    const char *v = strstr(render_cap, keys[k]);
    TH_CHECK(v != NULL); /* fixed key set: present on every line */
    v += strlen(keys[k]);
    TH_CHECK(strncmp(v, "0x", 2) != 0); /* a count, not an address */
    TH_CHECK((*v >= '0' && *v <= '9') || strncmp(v, "na", 2) == 0);
  }
}

/* Where the architecture admits exactly one page size, the value is knowable
 * with no probe, so the key must state it rather than report `na`. That is the
 * whole reason the axis is consulted before the observation. */
static void test_render_oneline_page_size_from_the_axis(void) {
#if PAGE_SIZE_KNOWN_AT_BUILD
  struct summary s;
  char want[32];
  set_rich_render_state(&s);
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  snprintf(want, sizeof want, " pagesize=%lu", (unsigned long)PAGE_SIZE_MIN);
  TH_CHECK(strstr(render_cap, want) != NULL);
#endif
}

/* The report's account of what the run threw away holds everything the ledger
 * does, and says so where the ledger could not keep it apart. */
static void test_report_discards(void) {
  static struct kasld_report_discards d;

  kasld_discard_reset();
  memset(&d, 0xff, sizeof(d)); /* the builder clears what it is given */
  kasld_report_discards_build(&d);
  TH_CHECK(d.n_entries == 0 && d.total == 0 && !d.truncated);

  kasld_discard_record(DISCARD_PARSE, "alpha");
  kasld_discard_record(DISCARD_CURATED, NULL);
  kasld_discard_record(DISCARD_PARSE, "alpha");
  kasld_report_discards_build(&d);
  TH_CHECK(d.n_entries == 2 && d.total == 3 && !d.truncated);
  TH_CHECK(strcmp(d.entries[0].reason, "curated") == 0 &&
           d.entries[0].source[0] == '\0' && d.entries[0].count == 1);
  TH_CHECK(d.entries[0].why == DISCARD_CURATED &&
           d.entries[1].why == DISCARD_PARSE);
  TH_CHECK(strcmp(d.entries[1].reason, "parse") == 0 &&
           strcmp(d.entries[1].source, "alpha") == 0 &&
           d.entries[1].count == 2);

  for (int i = 0; i < MAX_DISCARDS; i++) {
    char src[32];
    snprintf(src, sizeof(src), "store%d", i);
    kasld_discard_record(DISCARD_CAPACITY, src);
  }
  kasld_report_discards_build(&d);
  TH_CHECK(d.n_entries == MAX_DISCARDS && d.truncated);
  TH_CHECK(d.total == 3 + MAX_DISCARDS);
  kasld_discard_reset();
}

/* A resolution made by hand: the constraints on two quantities, with the ids of
 * those it refused. */
static const struct constraint diag_cs[] = {
    {.q = Q_VIRT_IMAGE_BASE,
     .op = C_LOWER_BOUND,
     .value = 0x1000,
     .origin = "alpha",
     .id = 1},
    {.q = Q_PHYS_IMAGE_BASE,
     .op = C_STRIDE,
     .value = 3,
     .value2 = 64,
     .origin = "alpha",
     .id = 2},
    {.q = Q_VIRT_IMAGE_BASE,
     .op = C_EQUALS,
     .value = 0xf000,
     .origin = "beta",
     .id = 3},
    {.q = Q_VIRT_IMAGE_BASE,
     .op = C_EXCLUDE,
     .value = 0x2000,
     .value2 = 0x2fff,
     .id = 4},
    {.q = Q_VIRT_IMAGE_BASE,
     .op = C_UPPER_BOUND,
     .value = 0x9000,
     .origin = "alpha",
     .id = 5},
};
static uint32_t diag_ids[2][Q__COUNT][ESTIMATE_MAX_CONFLICTS];
static int diag_n[2][Q__COUNT];
static struct kasld_report_discards diag_discards;

static struct kasld_resolution_view diag_view(int which) {
  const uint32_t (*ids)[ESTIMATE_MAX_CONFLICTS] =
      (const uint32_t (*)[ESTIMATE_MAX_CONFLICTS])diag_ids[which];
  return (struct kasld_resolution_view){
      .cs = diag_cs,
      .n_cs = (int)(sizeof(diag_cs) / sizeof(diag_cs[0])),
      .conflicts = ids,
      .n_conflicts = diag_n[which],
  };
}
static void diag_render(void) {
  const struct kasld_resolution_view g = diag_view(0), l = diag_view(1);
  render_diagnostics(&g, &l, &diag_discards);
}
static void diag_render_no_likely(void) {
  const struct kasld_resolution_view g = diag_view(0), none = {0};
  render_diagnostics(&g, &none, &diag_discards);
}
static void diag_render_constraints(void) {
  const struct kasld_resolution_view g = diag_view(0);
  render_constraints(&g);
}

/* Each refused constraint is named with the resolution that refused it, and is
 * no part of what the sources that agree are counted from. */
static void test_diagnostics_constraints(void) {
  static char err[4096];
  char want[1024];
  const char *virt = quantities[Q_VIRT_IMAGE_BASE].name;

  memset(diag_n, 0, sizeof(diag_n));
  memset(&diag_discards, 0, sizeof(diag_discards));
  diag_ids[0][Q_VIRT_IMAGE_BASE][0] = 3;
  diag_n[0][Q_VIRT_IMAGE_BASE] = 1;
  diag_ids[1][Q_VIRT_IMAGE_BASE][0] = 4;
  diag_n[1][Q_VIRT_IMAGE_BASE] = 1;

  capture_stderr(diag_render, err, sizeof(err));
  snprintf(want, sizeof(want),
           "[engine guaranteed] %s: rejected '== 0xf000' from beta - "
           "contradicts the evidence kept\n"
           "[engine likely] %s: rejected 'exclude 0x2000 - 0x2fff' from rule - "
           "contradicts the evidence kept\n"
           "[engine] %s: constrained by 2 independent sources: alpha rule\n",
           virt, virt, virt);
  TH_CHECK(strcmp(err, want) == 0);

  capture_stderr(diag_render_no_likely, err, sizeof(err));
  TH_CHECK(strstr(err, "[engine guaranteed]") != NULL);
  TH_CHECK(strstr(err, "[engine likely]") == NULL);

  capture_stderr(diag_render_constraints, err, sizeof(err));
  snprintf(want, sizeof(want),
           "[engine]   >= 0x%016lx  (alpha)\n"
           "[engine]   == 0x%016lx  (beta) [rejected]\n"
           "[engine]   exclude [0x%016lx, 0x%016lx]  (rule)\n"
           "[engine]   <= 0x%016lx  (alpha)\n",
           0x1000ul, 0xf000ul, 0x2000ul, 0x2ffful, 0x9000ul);
  TH_CHECK(strstr(err, want) != NULL);
  TH_CHECK(strstr(err, "[engine]   stride 3 mod 64  (alpha)\n") != NULL);
  snprintf(want, sizeof(want), "[engine] %s constraints:\n", virt);
  TH_CHECK(strstr(err, want) != NULL);
}

/* The discards are counted, a full store is said to be one, and a component
 * named like a store is not mistaken for it. */
static void test_diagnostics_discards(void) {
  static char err[8192];

  memset(diag_n, 0, sizeof(diag_n));
  kasld_discard_reset();
  kasld_discard_record(DISCARD_PARSE, DSRC_RESULTS);
  kasld_discard_record(DISCARD_PARSE, DSRC_RESULTS);
  kasld_discard_record(DISCARD_CAPACITY, DSRC_RESULTS);
  kasld_discard_record(DISCARD_CURATED, NULL);
  kasld_report_discards_build(&diag_discards);
  capture_stderr(diag_render, err, sizeof(err));
  TH_CHECK(strstr(err, "[discarded] 4 item(s) left the pipeline; ") != NULL);
  TH_CHECK(strstr(err, "\n  parse     results              x2\n") != NULL);
  TH_CHECK(strstr(err, "\n  capacity  results              x1 \xe2\x80\x94 "
                       "MAX_RESULTS reached; ") != NULL);
  TH_CHECK(strstr(err, "\n  curated   -                    x1\n") != NULL);
  TH_CHECK(strstr(err, "ledger full") == NULL);

  for (int i = 0; i < MAX_DISCARDS; i++) {
    char src[32];
    snprintf(src, sizeof(src), "store%d", i);
    kasld_discard_record(DISCARD_CAPACITY, src);
  }
  kasld_report_discards_build(&diag_discards);
  capture_stderr(diag_render, err, sizeof(err));
  TH_CHECK(strstr(err, "  (ledger full at 64 distinct kinds; ") != NULL);
  /* A store with no sentence of its own is still named. */
  TH_CHECK(strstr(err, "\n  capacity  store0               x1\n") != NULL);

  /* Nothing discarded, nothing said. */
  kasld_discard_reset();
  kasld_report_discards_build(&diag_discards);
  capture_stderr(diag_render, err, sizeof(err));
  TH_CHECK(strstr(err, "[discarded]") == NULL);
}

/* JSON states what was thrown away, and that nothing was. */
static void test_render_json_discards(void) {
  struct summary s;

  set_rich_render_state(&s);
  kasld_discard_reset();
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "  \"discarded\": {\n    \"total\": 0,\n"
                              "    \"kinds\": 0,\n    \"truncated\": false,\n"
                              "    \"entries\": []\n  },\n") != NULL);

  kasld_discard_record(DISCARD_BOUNDS, "alpha \"quoted\"");
  kasld_discard_record(DISCARD_CONFLICT, NULL);
  kasld_discard_record(DISCARD_CONFLICT, NULL);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap,
                  "  \"discarded\": {\n    \"total\": 3,\n    \"kinds\": 2,\n"
                  "    \"truncated\": false,\n    \"entries\": [\n"
                  "      {\"reason\": \"conflict\", \"source\": null, "
                  "\"count\": 2},\n"
                  "      {\"reason\": \"bounds\", \"source\": "
                  "\"alpha \\\"quoted\\\"\", \"count\": 1}\n    ]\n  },\n") !=
           NULL);

  for (int i = 0; i < MAX_DISCARDS; i++) {
    char src[32];
    snprintf(src, sizeof(src), "store%d", i);
    kasld_discard_record(DISCARD_CAPACITY, src);
  }
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "    \"truncated\": true,\n") != NULL);
  set_render_mode(OUT_TEXT);
  kasld_discard_reset();
}

/* JSON lists the components that ran, each key it declared once, and those held
 * back with the reason. A slot no decision was recorded for is in neither. */
static void test_render_json_lists_components(void) {
  struct summary s;

  set_rich_render_state(&s);
  reset_comp_logs();
  struct component_log *cl = seed_comp_log("probe_ran");
  static const struct meta_entry said[] = {{"sysctl", "one"},
                                           {"method", "parsed"},
                                           {"sysctl", "two"},
                                           {"config", "THREE"},
                                           {"sysctl", "four"}};
  memcpy(cl->meta.entries, said, sizeof(said));
  cl->meta.num_entries = 5;
  static const struct {
    const char *name;
    enum component_exclusion why;
  } idle[] = {{"probe_skipped", CEX_SKIP_PATTERN},
              {"probe_trial", CEX_EXPERIMENTAL},
              {"probe_untold", CEX_NONE}};
  for (int i = 0; i < 3; i++) {
    struct component_log *held_back = seed_comp_log(idle[i].name);
    held_back->ran = 0;
    held_back->exclusion = idle[i].why;
  }
  seed_comp_log("probe_also_ran");

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap,
                  "      \"meta\": {\n"
                  "        \"sysctl\": [\"one\", \"two\", \"four\"],\n"
                  "        \"method\": \"parsed\",\n"
                  "        \"config\": \"THREE\"\n      }") != NULL);
  TH_CHECK(strstr(render_cap, "  \"excluded_components\": [\n"
                              "    {\"name\": \"probe_skipped\", \"reason\": "
                              "\"skip_pattern\"},\n"
                              "    {\"name\": \"probe_trial\", \"reason\": "
                              "\"experimental\"}\n  ],\n") != NULL);
  const char *ran = strstr(render_cap, "  \"components\": [\n");
  const char *held = strstr(render_cap, "  \"excluded_components\": [");
  TH_CHECK(ran && held && ran < held);
  TH_CHECK(count_before("      \"name\": \"probe_ran\",\n", held) == 1);
  TH_CHECK(count_before("      \"name\": \"probe_also_ran\",\n", held) == 1);
  TH_CHECK(count_before("\"outcome\": ", held) == 2);
  TH_CHECK(strstr(render_cap, "probe_untold") == NULL);
  reset_comp_logs();
}

/* The report's account of the components: how they ended, the reasons they
 * gave, and which of them saw KASLR off. */
static void test_report_components(void) {
  static struct kasld_report_components c;
  const enum component_outcome ends[] = {
      OUTCOME_SUCCESS,       OUTCOME_NO_RESULT, OUTCOME_UNAVAILABLE,
      OUTCOME_ACCESS_DENIED, OUTCOME_TIMEOUT,   OUTCOME_CRASHED,
      OUTCOME_NOT_STARTED,   OUTCOME_NO_RESULT};
  static struct component_log logs[10];

  memset(&c, 0xff, sizeof(c)); /* the builder clears what it is given */
  memset(logs, 0, sizeof(logs));
  kasld_report_components_build(logs, 10, NULL, 0, &c);
  TH_CHECK(c.stats.total == 0 && c.n_dispositions == 0);
  TH_CHECK(c.n_kaslr_off_by == 0 && c.n_kaslr_failed_by == 0);

  /* Slot 0 never ran, and what it holds is not a component's word. */
  logs[0].outcome = OUTCOME_CRASHED;
  logs[0].disposition.category = DISP_ABSENT;
  for (int i = 0; i < 8; i++) {
    logs[i + 1].ran = 1;
    logs[i + 1].outcome = ends[i];
    snprintf(logs[i + 1].name, sizeof(logs[i + 1].name), "probe%d", i);
  }
  logs[2].disposition.category = DISP_ABSENT;
  logs[8].disposition.category = DISP_MITIGATION;
  snprintf(logs[8].disposition.gate, DISP_GATE_LEN, "kpti");
  logs[9] = logs[8]; /* past the slots the builder is given */
  /* Said of the virtual side, by a component or by none; said to be on; said of
   * the physical side alone. */
  const struct scalar_fact_record said[] = {
      {SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED, 7},
      {SF_VIRT_KASLR_DISABLED, 1, CONF_HEURISTIC, 3},
      {SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED, ORIGIN_NONE},
      {SF_VIRT_KASLR_DISABLED, 0, CONF_PARSED, 4},
      {SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED, 5},
      {SF_VIRT_KASLR_RANDOMIZATION_FAILED, 0, CONF_PARSED, 1},
      {SF_VIRT_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED, 6},
      {SF_PHYS_KASLR_RANDOMIZATION_FAILED, 1, CONF_PARSED, 2},
  };
  kasld_report_components_build(logs, 9, said, 8, &c);

  TH_CHECK(c.stats.total == 8);
  TH_CHECK(c.stats.succeeded == 1 && c.stats.no_result == 2);
  TH_CHECK(c.stats.unavailable == 1 && c.stats.access_denied == 1);
  TH_CHECK(c.stats.timed_out == 1 && c.stats.crashed == 1);
  TH_CHECK(c.stats.not_started == 1);
  TH_CHECK(c.n_dispositions == 2);
  TH_CHECK(strcmp(c.dispositions[0].component, "probe1") == 0);
  TH_CHECK(c.dispositions[0].given->category == DISP_ABSENT);
  TH_CHECK(strcmp(c.dispositions[1].component, "probe7") == 0);
  TH_CHECK(strcmp(c.dispositions[1].given->gate, "kpti") == 0);

  TH_CHECK(c.n_kaslr_off_by == 2);
  TH_CHECK(strcmp(c.kaslr_off_by[0], "probe6") == 0);
  TH_CHECK(strcmp(c.kaslr_off_by[1], "") == 0);
  TH_CHECK(c.n_kaslr_likely_off_by == 1);
  TH_CHECK(strcmp(c.kaslr_likely_off_by[0], "probe2") == 0);
  TH_CHECK(c.n_kaslr_failed_by == 1);
  TH_CHECK(strcmp(c.kaslr_failed_by[0], "probe5") == 0);

  TH_CHECK(strcmp(kasld_report_component_name(&c, 8), "probe7") == 0);
  TH_CHECK(strcmp(kasld_report_component_name(&c, 9), "") == 0);
  TH_CHECK(strcmp(kasld_report_component_name(&c, ORIGIN_NONE), "") == 0);
}

/* The report's facts, from records to the line that prints them. */
static void test_report_facts(void) {
  struct kasld_report_facts f;
  struct summary s;

  /* Nothing collected: every fact is absent, except a page size the
   * architecture settles by itself. */
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(&f, 0xff, sizeof(f)); /* the builder clears what it is given */
  kasld_report_facts_build(NULL, &module_band, &f);
  TH_CHECK(f.machine == NULL);
  TH_CHECK(f.page_size ==
           (PAGE_SIZE_KNOWN_AT_BUILD ? (unsigned long)PAGE_SIZE_MIN : 0));
  TH_CHECK(f.struct_page_bytes == 0);
  TH_CHECK(f.text_order == 0);
  TH_CHECK(!f.has_ram);
  TH_CHECK(f.n_results == 0 && f.n_derived == 0);

  /* RAM starting at physical 0 is an extent, and it spans every record. A
   * virtual address is counted among the results and is not RAM. */
  const struct {
    enum kasld_addr_type type;
    enum kasld_region region;
    unsigned long lo, hi;
  } recs[] = {
      {KASLD_TYPE_PHYS, REGION_RAM, 0, 0x3ffffffful},
      {KASLD_TYPE_PHYS, REGION_RAM, 0x50000000ul, 0x5ffffffful},
      {KASLD_TYPE_VIRT, REGION_KERNEL_TEXT,
       (unsigned long)KERNEL_VIRT_TEXT_DEFAULT,
       (unsigned long)KERNEL_VIRT_TEXT_DEFAULT},
  };
  for (size_t i = 0; i < sizeof(recs) / sizeof(recs[0]); i++) {
    struct result *r = push_result();
    r->type = recs[i].type;
    r->region = recs[i].region;
    r->pos = POS_BASE;
    r->conf = CONF_PARSED;
    r->lo = recs[i].lo;
    r->hi = recs[i].hi;
    r->set_mask = LO_SET | HI_SET;
    add_origin(r, "synthetic_test");
  }
  /* The most trusted statement wins wherever it stands, and a zero is not one.
   */
  const struct {
    enum kasld_confidence conf;
    unsigned long value;
  } said[] = {{CONF_PARSED, 0}, {CONF_HEURISTIC, 56}, {CONF_PARSED, 64}};
  for (size_t i = 0; i < sizeof(said) / sizeof(said[0]); i++) {
    memset(&scalar_facts[i], 0, sizeof(scalar_facts[i]));
    scalar_facts[i].fact = SF_STRUCT_PAGE_BYTES;
    scalar_facts[i].conf = said[i].conf;
    scalar_facts[i].value = said[i].value;
  }
  scalar_facts[3] = scalar_facts[2];
  scalar_facts[3].fact = SF_PAGE_SIZE;
  scalar_facts[3].value = (unsigned long)PAGE_SIZE_MAX;
  /* The order a listing suggests, then the one a configuration states. */
  scalar_facts[4] = scalar_facts[1];
  scalar_facts[4].fact = SF_TEXT_ORDER;
  scalar_facts[4].value = TEXT_ORDER_CANONICAL;
  scalar_facts[5] = scalar_facts[2];
  scalar_facts[5].fact = SF_TEXT_ORDER;
  scalar_facts[5].value = TEXT_ORDER_STATIC;
  num_scalar_facts = 6;
  kasld_report_facts_build("testarch", &module_band, &f);
  TH_CHECK(strcmp(f.machine, "testarch") == 0);
  TH_CHECK(f.page_size == (unsigned long)PAGE_SIZE_MAX);
  TH_CHECK(f.struct_page_bytes == 64);
  TH_CHECK(f.text_order == TEXT_ORDER_STATIC);
  TH_CHECK(f.text_order_conf == CONF_PARSED);
  TH_CHECK(f.has_ram && f.ram_lo == 0 && f.ram_hi == 0x5ffffffful);
  TH_CHECK(f.results == results && f.n_results == 3 && f.n_derived == 0);
  results[1].conf = CONF_DERIVED;
  kasld_report_facts_build("testarch", &module_band, &f);
  TH_CHECK(f.n_results == 3 && f.n_derived == 1);

  /* The line prints those facts, and the run's own record of the machine. */
  char want[96];
  int saved_uts = kasld_env.have_uts;
  struct utsname saved_uts_val = kasld_env.uts;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  set_render_mode(OUT_ONELINE);
  kasld_env.have_uts = 1;
  snprintf(kasld_env.uts.machine, sizeof(kasld_env.uts.machine), "testarch");
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strncmp(render_cap, "arch=testarch ", 14) == 0);
  snprintf(want, sizeof want, " pagesize=%lu structpage=64 dram=[0x0..0x%lx] ",
           (unsigned long)PAGE_SIZE_MAX, 0x5ffffffful);
  TH_CHECK(strstr(render_cap, want) != NULL);
  TH_CHECK(strstr(render_cap, " results=3 ") != NULL);
  kasld_env.have_uts = 0;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strncmp(render_cap, "arch=unknown ", 13) == 0);
  kasld_env.have_uts = saved_uts;
  kasld_env.uts = saved_uts_val;

  /* Every posture has its own word. */
  for (int i = 0; i < 5; i++) {
    static const char *const word[] = {
        [RPOSTURE_RANDOMIZED] = " kaslr=on ",
        [RPOSTURE_DISABLED] = " kaslr=off ",
        [RPOSTURE_UNSUPPORTED] = " kaslr=unsupported ",
        [RPOSTURE_FAILED] = " kaslr=failed ",
        [RPOSTURE_LIKELY_DISABLED] = " kaslr=likely-off "};
    memset(&s, 0, sizeof(s));
    s.posture = (enum kasld_posture)i;
    capture_stdout(wrap_render_summary, &s);
    TH_CHECK(strstr(render_cap, word[i]) != NULL);
  }
  set_render_mode(OUT_TEXT);
  reset_results();
  num_scalar_facts = 0;
}

static void test_render_oneline_tokens_are_key_value(void) {
  struct summary s;
  char *tok, *save, buf[RENDER_CAP_BUF];

  set_rich_render_state(&s);
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  snprintf(buf, sizeof buf, "%s", render_cap);
  for (tok = strtok_r(buf, " \t\n", &save); tok;
       tok = strtok_r(NULL, " \t\n", &save)) {
    const char *eq = strchr(tok, '=');
    TH_CHECK(eq != NULL); /* a token with no '=' is not a pair */
    TH_CHECK(eq != tok);  /* nor is one with an empty key */
  }
}

static void test_render_oneline_region_key_needs_one_candidate(void) {
  struct summary s;
  unsigned long base;

  set_rich_render_state(&s);
  base =
      t_stage.virt_module_min ? t_stage.virt_module_min : 0xffffffffc0000000ul;

  /* A window with room in it: the window is stated, never a bare address. The
   * bare form is reserved for a resolved value, and a consumer tests for it by
   * the absence of a bracket. */
  t_stage.virt_module_min = base;
  t_stage.virt_module_max = base + 0x400000ul;
  t_stage.virt_module_slots = 1025;
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  {
    char want[64];
    const char *v = strstr(render_cap, "module=");
    TH_CHECK(v != NULL);
    TH_CHECK(v[strlen("module=")] == '[');
    snprintf(want, sizeof want, "module=[0x%lx..0x%lx]", base,
             base + 0x400000ul);
    TH_CHECK(strstr(render_cap, want) != NULL);
  }

  /* The same region resolved: the address, now that it is one. */
  t_stage.virt_module_max = base;
  t_stage.virt_module_slots = 1;
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  {
    char hex[32];
    snprintf(hex, sizeof hex, "module=0x%lx", base);
    TH_CHECK(strstr(render_cap, hex) != NULL);
  }
}

static void test_render_oneline_dmap_is_base_not_interior(void) {
  struct summary s;
  set_rich_render_state(&s);

  /* Values fit unsigned long on 32- and 64-bit arches; the render logic under
   * test is arch-independent. */
  const unsigned long base = 0xc0000000ul;     /* aligned directmap base */
  const unsigned long interior = 0xc1a2b000ul; /* interior leak, not base */
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_DIRECTMAP;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  r->lo = interior;
  r->set_mask = LO_SET;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;

  /* Engine-resolved base: the window admits exactly this address. A floor
   * alone is not a resolved base -- `dmap=` states a value only where one
   * candidate remains, since a floor cannot be translated through. */
  t_stage.virt_page_offset_min = base;
  t_stage.virt_page_offset_max = base;
  t_stage.virt_page_offset_slots = 1;

  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  TH_CHECK(strstr(render_cap, "dmap=0xc0000000") != NULL);
  TH_CHECK(strstr(render_cap, "c1a2b000") == NULL);
}

/* oneline `text=` presents the engine-resolved image base only, never a raw
 * leak consensus. set_rich_render_state seeds an in-bounds VIRT text base leak
 * (which the old consensus fallback would surface); with the engine reporting
 * no resolved base (vtext==0), `text=` does not render a bare address — an
 * unresolved base is not backfilled from a leak (sibling of the dmap=
 * base/interior rule). The fixed schema keeps the key present; the value
 * degrades to the proven window, or to `na` where there is not even one, and
 * neither form asserts a base. */
static void test_render_oneline_text_na_when_engine_unresolved(void) {
  struct summary s;
  set_rich_render_state(&s);
  const unsigned long leak = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  s.vtext = 0; /* engine resolved no concrete base */

  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  /* The key is present, and its value is not a bare address: the bare form
   * means "resolved", and nothing resolved a base here. What it may carry is
   * the proven window, which is a statement about bounds rather than the leak
   * -- and the leak's own address must not appear as the value either. */
  {
    const char *v = strstr(render_cap, " text=");
    char leakbuf[32];
    TH_CHECK(v != NULL);
    v += strlen(" text=");
    TH_CHECK(*v == '[' || strncmp(v, "na", 2) == 0);
    snprintf(leakbuf, sizeof(leakbuf), " text=0x%lx", leak);
    TH_CHECK(strstr(render_cap, leakbuf) == NULL);
  }
}

/* Contract lock for the fixed oneline schema: every documented key must appear
 * on every line so a scraper can rely on matching `field=` unconditionally. A
 * fully-zeroed summary (nothing resolved) is the worst case — each optional
 * value must fall back to its `na` sentinel rather than dropping the key. A
 * future edit that drops or renames a key fails here. */
static void test_render_oneline_schema_is_stable(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  /* "Nothing resolved" has to be made true, not assumed: the image bases'
   * windows outlive a test and open at a default build's range, which the value
   * keys would honestly report. Clearing them is what makes `na` the
   * correct answer here rather than an accident of test order. */
  struct test_bases sb = t_base;
  memset(&t_base, 0, sizeof(t_base));

  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  t_base = sb;

  static const char *const keys[] = {
      "arch=",   "kaslr=",  " text=",    " stext=",  " slide=",
      " slots=", " ptext=", " pstext=",  " pslide=", " pslots=",
      " dmap=",  " dram=",  " results=",
  };
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
    TH_CHECK(strstr(render_cap, keys[i]) != NULL);

  /* With nothing resolved, every optional field is the na sentinel. */
  TH_CHECK(strstr(render_cap, " text=na") != NULL);
  TH_CHECK(strstr(render_cap, " slide=na") != NULL);
  TH_CHECK(strstr(render_cap, " slots=na") != NULL);
  TH_CHECK(strstr(render_cap, " ptext=na") != NULL);
  TH_CHECK(strstr(render_cap, " pslide=na") != NULL);
  TH_CHECK(strstr(render_cap, " dmap=na") != NULL);
  TH_CHECK(strstr(render_cap, " dram=na") != NULL);
}

/* Oneline slots reflect the guaranteed-window residual even with NO concrete
 * base (the unpinned windowed case — the number a fleet/CI scraper needs), and
 * one slot for a pin (not na); and the randomization-failed posture surfaces as
 * kaslr=failed, distinct from off/on. */
static void test_render_oneline_slots_and_failed(void) {
  struct summary s;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;

  /* Unpinned windowed case: a resolved window (vslots/pslots), no concrete
   * base. The residual slot count must still surface for both virt and phys. */
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  t_stage.vslots = 512;
  t_stage.pslots = 64;
  set_render_mode(OUT_ONELINE);
  capture_stdout(wrap_render_summary, &s);
  {
    /* No concrete base: not a bare address. The window may be reported in its
     * place, which states bounds rather than an answer. */
    const char *v = strstr(render_cap, " text=");
    TH_CHECK(v != NULL);
    v += strlen(" text=");
    TH_CHECK(*v == '[' || strncmp(v, "na", 2) == 0);
  }
  TH_CHECK(strstr(render_cap, " slots=512") != NULL); /* residual shown */
  TH_CHECK(strstr(render_cap, " pslots=64") != NULL); /* phys too */
  TH_CHECK(strstr(render_cap, " kaslr=on") != NULL);

  /* Pin: one surviving slot, reported as slots=1 (not na). */
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  s.vtext = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  t_stage.vslots = 1;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, " slots=1") != NULL);
  TH_CHECK(strstr(render_cap, " slots=na") == NULL);

  /* Randomization-failed posture -> kaslr=failed (distinct from off/on). The
   * proven window residual is still reported; kaslr=failed is the effective-
   * zero signal. */
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  s.posture = RPOSTURE_FAILED;
  t_stage.vslots = 512;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, " kaslr=failed") != NULL);
  TH_CHECK(strstr(render_cap, " kaslr=on") == NULL);
  TH_CHECK(strstr(render_cap, " kaslr=off") == NULL);
  TH_CHECK(strstr(render_cap, " slots=512") != NULL);

  set_render_mode(OUT_TEXT);
}

/* The randomization-failed posture is stated in every format, and is never
 * conflated with the disabled one.
 *
 * `disabled` means the boot stub took the no-KASLR path and the image stayed at
 * its link-time base. `failed` means the stub ran and relocated the image with
 * no randomness to place it with: neither randomized nor at the compile-time
 * default. A reader (or a consumer branching on `disabled == false`) that could
 * not tell the two apart would assume full randomization on a kernel that has
 * none, so the posture must appear in its own right rather than only under -H.
 *
 * The engine's windows stay the answer here, so the human formats state the
 * posture and continue rather than branching to a single base line -- and the
 * compile-time-default remark must NOT appear, since the image did move. */
static void test_render_randomization_failed_posture(void) {
  struct summary s;
  /* The arch's own resolved window is left exactly as it is: this test is
     about the posture line, not about any particular bounds, and narrowing
     the window here would push the shared fixture's text result out of
     bounds for whichever test runs next. */
  struct {
    int json, md, verb;
    const char *want;
  } modes[] = {
      {0, 0, 0, "KASLR randomization did not run"},
      {0, 0, 1, "KASLR randomization did not run"},
      {0, 1, 0, "KASLR randomization did not run"},
      {1, 0, 0, "\"randomization_failed\": true"},
  };

  for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
    reset_results();
    reset_comp_logs();
    stage_likely_reset();
    num_scalar_facts = 0;
    memset(&s, 0, sizeof(s));
    memset(&t_stage, 0, sizeof(t_stage));
    s.posture = RPOSTURE_FAILED;
    scalar_facts[0].fact = SF_VIRT_KASLR_RANDOMIZATION_FAILED;
    scalar_facts[0].value = 1;
    scalar_facts[0].origin = test_origin("dmesg_kaslr");
    num_scalar_facts = 1;
    t_stage.vslots = 7;

    verbose = modes[i].verb;
    set_render_mode(modes[i].json ? OUT_JSON
                    : modes[i].md ? OUT_MARKDOWN
                                  : OUT_TEXT);
    capture_stdout(wrap_render_summary, &s);
    set_render_mode(OUT_TEXT);
    verbose = 0;

    TH_CHECK(strstr(render_cap, modes[i].want) != NULL);
    /* Never reported as the disabled posture ... */
    TH_CHECK(strstr(render_cap, "KASLR is disabled") == NULL);
    TH_CHECK(strstr(render_cap, "\"disabled\": true") == NULL);
    /* ... and the default is not offered as a candidate: the stub relocated
       the image, so "still possible" would invite the wrong guess. */
    TH_CHECK(strstr(render_cap, "The compile-time default") == NULL);
  }
}

/* set_rich_render_state seeds a single-origin record; this overlays a second
 * and third origin on the VIRT/KERNEL_TEXT record so the renderer tests below
 * exercise the multi-contributor display path text.c, markdown.c and json.c
 * walk r->origins for. */
static void seed_multi_origin_text_result(struct summary *s) {
  set_rich_render_state(s);
  for (int i = 0; i < num_results; i++) {
    struct result *r = &results[i];
    if (r->type == KASLD_TYPE_VIRT && r->region == REGION_KERNEL_TEXT) {
      add_origin(r, "prefetch");
      add_origin(r, "perf_event_open");
      add_origin(r, "perf_lbr_sampling");
      r->method_set = 1u << KM_TIMING;
      r->method_set |= 1u << KM_PARSED;
      r->method_set |= 1u << KM_PARSED;
      return;
    }
  }
  TH_CHECK(0 && "set_rich_render_state did not seed VIRT/KERNEL_TEXT");
}

static void test_render_text_lists_all_origins(void) {
  struct summary s;
  seed_multi_origin_text_result(&s);
  set_render_mode(OUT_TEXT); /* text */
  capture_stdout(wrap_render_summary, &s);

  /* The evidence table counts contributors rather than naming them, so what the
   * default must get right is the COUNT: all three origins credited to the one
   * finding, not just the record that represents it. Asserted on the row's own
   * trailing field, since a bare "3" could match any digit on screen. */
  TH_CHECK(strstr(render_cap, "virt kernel text") != NULL);
  /* The base leak self-discloses its position, not just interior/top. */
  TH_CHECK(strstr(render_cap, "base") != NULL);
  /* At least the three seeded here: the row credits every contributor, not the
   * single record that represents the finding. The exact figure is not pinned
   * because the rich state this builds on seeds origins of its own, and a test
   * that hardcoded the total would fail whenever that fixture gained one. */
  TH_CHECK(evidence_sources(render_cap, "virt kernel text", NULL) >= 3);

  /* The names themselves are detail, and -v is where they live. */
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  TH_CHECK(strstr(render_cap, "prefetch") != NULL);
  TH_CHECK(strstr(render_cap, "perf_event_open") != NULL);
  TH_CHECK(strstr(render_cap, "perf_lbr_sampling") != NULL);
}

/* The leaks bracket must aggregate provenance across SEPARATE merged records of
 * the same (type, region): results merge by (type, region, NAME), so the same
 * address tagged under a different symbol name (proc_kallsyms's _stext vs an
 * unnamed/side-channel text leak) lands in a distinct record. Every contributor
 * must surface — named in verbose, and counted (via "+N more") in the clamped
 * default line — not just the single highest-confidence record's. */
static void test_render_text_leaks_aggregates_across_records(void) {
  struct summary s;
  seed_multi_origin_text_result(&s); /* rich state + one VIRT/KERNEL_TEXT rec */

  /* A second VIRT/KERNEL_TEXT record under a different name, in bounds (reuse
   * the first record's address), as proc_kallsyms's _stext would form. */
  unsigned long addr = 0;
  for (int i = 0; i < num_results; i++)
    if (results[i].type == KASLD_TYPE_VIRT &&
        results[i].region == REGION_KERNEL_TEXT) {
      addr = anchor_addr(&results[i]);
      break;
    }
  /* The Sources count before the second record exists. */
  set_render_mode(OUT_TEXT); /* text */
  capture_stdout(wrap_render_summary, &s);
  int before = evidence_sources(render_cap, "virt kernel text", NULL);
  TH_CHECK(before > 0);

  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->lo = addr;
  r->set_mask = LO_SET;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  snprintf(r->name, NAME_LEN, "_stext");
  add_origin(r, "proc_kallsyms");

  /* One further distinct origin, carried on a SEPARATE record, must raise the
   * finding's count by exactly one. That is the whole claim: the row credits
   * every record of the (type, region), not the single one that represents it.
   * Counting is a stronger test than naming was -- a row that listed only the
   * representing record's origins would still have contained the name, since
   * both records sit under the same finding. */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(evidence_sources(render_cap, "virt kernel text", NULL) ==
           before + 1);

  /* Verbose lists every aggregated contributor by name, including the one from
   * the separate record. */
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  TH_CHECK(strstr(render_cap, "proc_kallsyms") != NULL);
  TH_CHECK(strstr(render_cap, "prefetch") != NULL);
}

static void test_render_json_emits_origins_array(void) {
  struct summary s;
  seed_multi_origin_text_result(&s);
  set_render_mode(OUT_JSON); /* json */
  capture_stdout(wrap_render_summary, &s);
  /* JSON must carry "origins": [...] with all three names. The deprecated
   * single-value "origin": string field must NOT reappear. */
  TH_CHECK(strstr(render_cap, "\"origins\":") != NULL);
  TH_CHECK(strstr(render_cap, "\"prefetch\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"perf_event_open\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"perf_lbr_sampling\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"origin\":") == NULL);
  /* The methods array surfaces the full diversity: prefetch contributes
   * "timing", perf_event_open "parsed". */
  TH_CHECK(strstr(render_cap, "\"methods\":") != NULL);
  TH_CHECK(strstr(render_cap, "\"timing\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"parsed\"") != NULL);
  set_render_mode(OUT_TEXT);
}

/* result_method returns the strongest method in the record's set (consistent
 * with the resolved confidence), not any single contributor's. */
static void test_result_method_returns_strongest(void) {
  struct result r = {0};
  r.method_set = (1u << KM_TIMING) | (1u << KM_PARSED);
  TH_CHECK(strcmp(result_method(&r), "parsed") == 0);
  r.method_set = 1u << KM_TIMING;
  TH_CHECK(strcmp(result_method(&r), "timing") == 0);
  r.method_set = 0;
  TH_CHECK(strcmp(result_method(&r), "unknown") == 0);
}

static void test_render_markdown_lists_all_origins(void) {
  struct summary s;
  seed_multi_origin_text_result(&s);
  set_render_mode(
      OUT_MARKDOWN); /* markdown verbose to reach the detail table */
  verbose = 1;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  TH_CHECK(strstr(render_cap, "prefetch") != NULL);
  TH_CHECK(strstr(render_cap, "perf_event_open") != NULL);
  TH_CHECK(strstr(render_cap, "perf_lbr_sampling") != NULL);
  set_render_mode(OUT_TEXT);
}

/* Defensive: when a record has no contributors recorded, the
 * renderers must still produce sensible output for the record without
 * crashing or emitting a stray "()" empty-origin block. */
static void seed_no_provenance_text_result(struct summary *s) {
  set_rich_render_state(s);
  for (int i = 0; i < num_results; i++) {
    struct result *r = &results[i];
    if (r->type == KASLD_TYPE_VIRT && r->region == REGION_KERNEL_TEXT) {
      memset(&r->origins, 0, sizeof(r->origins));
      r->method_set = 0;
      return;
    }
  }
  TH_CHECK(0 && "set_rich_render_state did not seed VIRT/KERNEL_TEXT");
}

static void test_render_text_leaks_no_provenance(void) {
  struct summary s;
  seed_no_provenance_text_result(&s);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  /* Address must still appear, and a record with no origins gets no
   * provenance line at all. */
  TH_CHECK(strstr(render_cap, "0x") != NULL);
  const char *evidence = strstr(render_cap, "Evidence");
  TH_CHECK(evidence != NULL);
  const char *label = strstr(evidence, "virt kernel text");
  TH_CHECK(label != NULL);
  /* The single finding has no origins, so the "from ..." continuation the
   * empty-origins fallback suppresses must be absent from the whole block. */
  TH_CHECK(strstr(evidence, "from") == NULL);
}

static void test_render_json_emits_empty_origins_array(void) {
  struct summary s;
  seed_no_provenance_text_result(&s);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  /* Empty array is the well-formed shape. The deprecated single-value
   * "origin": string must not reappear. */
  TH_CHECK(strstr(render_cap, "\"origins\": []") != NULL);
  TH_CHECK(strstr(render_cap, "\"origin\":") == NULL);
  set_render_mode(OUT_TEXT);
}

/* Leaks-section count is the number of distinct (type, region) groups with
 * a renderable record, NOT the sum of contributors across them. A
 * multi-origin record on one group still produces one Leaks row; adding a
 * second region adds exactly one row. */
static void seed_two_region_groups(struct summary *s) {
  set_rich_render_state(s);
  /* set_rich_render_state seeds:
   *  - VIRT/KERNEL_TEXT at KERNEL_VIRT_TEXT_DEFAULT
   *  - PHYS/RAM (REGION_RAM is NOT in the Leaks "interesting" table)
   * Add a VIRT/DIRECTMAP record so the Leaks section has two rows to count.
   * Anchor it to the layout's directmap so in_bounds() accepts it. */
  for (int i = 0; i < num_results; i++) {
    struct result *r = &results[i];
    if (r->type == KASLD_TYPE_VIRT && r->region == REGION_KERNEL_TEXT) {
      add_origin(r, "origin_a");
      add_origin(r, "origin_b");
      r->method_set = 1u << KM_PARSED;
      r->method_set |= 1u << KM_PARSED;
      break;
    }
  }
  unsigned long dm = (unsigned long)PAGE_OFFSET + 0x1000ul;
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_DIRECTMAP;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = dm;
  r->set_mask = LO_SET;
  add_origin(r, "synthetic_test");
  r->method_set = 1u << KM_PARSED;
}

static void test_render_text_leaks_count_is_groups_not_contributors(void) {
  struct summary s;
  seed_two_region_groups(&s);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  /* Two groups (virt kernel text + virt directmap), regardless of how many
   * origins contribute to each. The heading now states findings and
   * contributing components separately, so a row count can no longer be
   * mistaken for a component count. */
  TH_CHECK(strstr(render_cap, "2 findings") != NULL);
  TH_CHECK(strstr(render_cap, "components)") != NULL);
  TH_CHECK(strstr(render_cap, "virt kernel text") != NULL);
  TH_CHECK(strstr(render_cap, "virt directmap") != NULL);
  /* Both seeded contributors are credited to the text row, and the directmap
   * row carries its own single one -- the counts are per finding, so a row's
   * figure never borrows from its neighbour. */
  TH_CHECK(evidence_sources(render_cap, "virt kernel text", NULL) >= 2);
  TH_CHECK(evidence_sources(render_cap, "virt directmap", NULL) >= 1);
}

/* Even richer state: in addition to set_rich_render_state(), seed
 *   - a CONF_DERIVED result, for render_derived_text
 *   - a REGION_KERNEL_BSS result beside it, so two more sections of the image
 *     have a record
 *   - t_base.phys_min/max, for the image window in the physical map
 *   - t_stage.virt_page_offset_min/max, virt_vmalloc_min/max and
 *     virt_vmemmap_min/max, one pinned, one with a floor only and one with both
 *     edges, for the direct-map, vmalloc and vmemmap rows */
static void set_richer_render_state(struct summary *s) {
  set_rich_render_state(s);

  /* CONF_DERIVED record — render_derived_text picks it up. */
  unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  struct result *r3 = push_result();
  r3->type = KASLD_TYPE_VIRT;
  r3->region = REGION_KERNEL_DATA;
  r3->pos = POS_BASE;
  r3->conf = CONF_DERIVED;
  r3->lo = vt + 0x800000ul;
  r3->set_mask = LO_SET;
  add_origin(r3, "synthetic_test");
  r3->method_set = 1u << KM_DERIVED;

  /* CONF_PARSED record in the BSS. */
  struct result *r4 = push_result();
  r4->type = KASLD_TYPE_VIRT;
  r4->region = REGION_KERNEL_BSS;
  r4->pos = POS_BASE;
  r4->conf = CONF_PARSED;
  r4->lo = vt + 0x900000ul;
  r4->set_mask = LO_SET;
  add_origin(r4, "synthetic_test");
  r4->method_set = 1u << KM_PARSED;

  /* Phys-side band so render_text's phys map has something to draw. */
  t_base.phys_min = 0x1000000ul;
  t_base.phys_max = 0x10000000ul;

  /* memory_kaslr (RANDOMIZE_MEMORY) — populate all three to hit the
   * pinned branch (min == max), the one-sided branch (min only), and the
   * window branch (min < max). */
  /* pinned: min == max. quantity_slots() reports one candidate for a pinned
     estimate, so the fixture carries the count a real run would. */
  t_stage.virt_page_offset_min = (unsigned long)PAGE_OFFSET + 0x01000000ul;
  t_stage.virt_page_offset_max = (unsigned long)PAGE_OFFSET + 0x01000000ul;
  t_stage.virt_page_offset_slots = 1;
  /* one-sided: min only */
  t_stage.virt_vmalloc_min = (unsigned long)PAGE_OFFSET + 0x11000000ul;
  t_stage.virt_vmalloc_max = 0;
  /* window: min < max */
  t_stage.virt_vmemmap_min = (unsigned long)PAGE_OFFSET + 0x13000000ul;
  t_stage.virt_vmemmap_max = (unsigned long)PAGE_OFFSET + 0x14000000ul;
}

static void test_render_text_with_memory_kaslr_bound(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  struct summary s;
  set_richer_render_state(&s);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  /* The default (no-verbose) readout surfaces the direct-map base as its own
   * table row. The richer-render-state setup pins virt_page_offset_min ==
   * virt_page_offset_max, and a pinned quantity needs no separate annotation:
   * the row carries the single address and a search space of one. */
  const char *row = strstr(render_cap, "Direct Map Base");
  TH_CHECK(row != NULL);
  {
    const char *eol = strchr(row, '\n');
    char line[256];
    TH_CHECK(eol != NULL);
    TH_CHECK((size_t)(eol - row) < sizeof(line));
    snprintf(line, (size_t)(eol - row) + 1, "%s", row);
    /* One candidate, and one address rather than a range. */
    TH_CHECK(strstr(line, " 1  ") != NULL);
    TH_CHECK(strstr(line, " - ") == NULL);
  }
#endif
}

static void test_render_derived_text(void) {
  struct summary s;
  set_richer_render_state(&s);
  set_render_mode(OUT_TEXT);
  verbose = 1; /* "Derived addresses:" lives in the verbose render path */
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  /* The heading fires when at least one CONF_DERIVED result is present, and
   * the one set_richer_render_state plants is all there is under it. */
  static const char heading[] = "Derived addresses:\n";
  const char *list = strstr(render_cap, heading);
  TH_CHECK(list != NULL);
  if (!list)
    return;
  list += strlen(heading);
  TH_CHECK(strncmp(list, "  kernel_data ", 14) == 0);
  const char *next = strchr(list, '\n');
  TH_CHECK(next && strncmp(next + 1, "  ", 2) != 0);
}

/* Seed one PHYS "dram" section carrying two unrelated regions: a RAM extent
 * and a much lower cmdline blob. Both are POS_BASE at CONF_PARSED, so a
 * section-wide consensus (which resolves ties by lowest anchor) would pick the
 * cmdline address and publish it as the consensus for DRAM. */
static void seed_two_regions_one_section(struct summary *s) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  memset(s, 0, sizeof(*s));
  memset(&t_stage, 0, sizeof(t_stage));

  struct result *ram = push_result();
  ram->type = KASLD_TYPE_PHYS;
  ram->region = REGION_RAM;
  ram->pos = POS_BASE;
  ram->conf = CONF_PARSED;
  ram->lo = 0x40000000ul;
  ram->hi = 0xf0000000ul;
  ram->set_mask = LO_SET | HI_SET;
  add_origin(ram, "origin_ram");
  ram->method_set = 1u << KM_PARSED;

  struct result *cmdline = push_result();
  cmdline->type = KASLD_TYPE_PHYS;
  cmdline->region = REGION_CMDLINE;
  cmdline->pos = POS_BASE;
  cmdline->conf = CONF_PARSED;
  cmdline->lo = 0x10000000ul;
  cmdline->set_mask = LO_SET;
  add_origin(cmdline, "origin_cmdline");
  cmdline->method_set = 1u << KM_PARSED;
}

/* Point at a JSON group's "region" key. Every aggregate key the group reports
 * (consensus, lo, hi) is emitted after it within the same object, so a caller
 * can assert on this group by searching forward from the returned pointer. */
static const char *json_group_at_region(const char *region) {
  static char needle[64];
  snprintf(needle, sizeof(needle), "\"region\": \"%s\"", region);
  return strstr(render_cap, needle);
}

/* Assert the next occurrence of `key` at or after `from` carries `want`. */
static void assert_group_key_hex(const char *from, const char *key,
                                 unsigned long want) {
  char needle[64], expect[96];
  snprintf(needle, sizeof(needle), "\"%s\": ", key);
  const char *p = strstr(from, needle);
  TH_CHECK(p != NULL);
  snprintf(expect, sizeof(expect), "\"%s\": \"0x%016lx\"", key, want);
  TH_CHECK(strncmp(p, expect, strlen(expect)) == 0);
}

/* A JSON group's aggregate describes exactly the region it names — it never
 * spans the other regions sharing its section. Without the per-region split,
 * the single "dram" group reports the cmdline address as the DRAM consensus
 * and a span reaching from the cmdline blob to the top of RAM. */
static void test_render_json_group_aggregate_is_per_region(void) {
  struct summary s;
  seed_two_regions_one_section(&s);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  const char *ram = json_group_at_region("ram");
  const char *cmdline = json_group_at_region("cmdline");
  TH_CHECK(ram != NULL);
  TH_CHECK(cmdline != NULL);

  /* Each group's consensus and span come from its own records only. */
  assert_group_key_hex(ram, "consensus", 0x40000000ul);
  assert_group_key_hex(ram, "lo", 0x40000000ul);
  assert_group_key_hex(ram, "hi", 0xf0000000ul);

  assert_group_key_hex(cmdline, "consensus", 0x10000000ul);
  assert_group_key_hex(cmdline, "lo", 0x10000000ul);
}

/* One group per region present, not one per section: a section carrying N
 * regions emits N groups, each naming its region. */
static void test_render_json_groups_split_by_region(void) {
  struct summary s;
  seed_two_regions_one_section(&s);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  /* Count by a group-only key: "region" also appears on every record inside a
   * group, so it cannot stand in for the group count. */
  int groups = 0;
  for (const char *p = render_cap;
       (p = strstr(p, "\"consensus_method\": ")) != NULL; p++)
    groups++;
  TH_CHECK(groups == 2);

  /* Both groups still report the section they belong to. */
  int sections = 0;
  for (const char *p = render_cap;
       (p = strstr(p, "\"section\": \"dram\"")) != NULL; p++)
    sections++;
  TH_CHECK(sections == 2);

  /* ...and are told apart by their region. */
  TH_CHECK(json_group_at_region("ram") != NULL);
  TH_CHECK(json_group_at_region("cmdline") != NULL);
}

/* The verbose listing has a block per region too, in the order the regions were
 * first recorded rather than by address. */
static void test_render_text_groups_split_by_region(void) {
  struct summary s;
  seed_two_regions_one_section(&s);
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;

  const char *ram = strstr(render_cap, "Physical DRAM / ram [1]:\n");
  const char *cmdline = strstr(render_cap, "Physical DRAM / cmdline [1]:\n");
  TH_CHECK(ram && cmdline && ram < cmdline);
}

static void test_render_text_kernel_region_promotion(void) {
  struct summary s;
  set_richer_render_state(&s);
  set_render_mode(OUT_TEXT);
  verbose = 1; /* per-region promotion lives in the verbose render path */
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  /* Checks only that the verbose report is printed from records in the text,
   * data and BSS of the image. */
  TH_CHECK(strstr(render_cap, "Results") != NULL ||
           strstr(render_cap, "KASLR") != NULL);
}

static void wrap_readout_leaks(void *arg) {
  (void)arg;
  static struct kasld_report rep;
  rep.facts = *collected();
  readout_print_leaks(&rep, &out_style);
}

/* A directmap finding built from distinct interior samples plus a coexisting
 * base bound must render as a corroborated SPAN, not a single sample address
 * credited to every source. Three independent leaks — two interior pointers at
 * different addresses and one base — agree on the base but did NOT all find the
 * same pointer; collapsing them onto one interior address and crediting all
 * three to it misattributes (the reported readout bug: one interior value
 * "from" three components that each found something different). The
 * lower-suffix fix gates the span on `best`, not on any record, so a coexisting
 * base bound no longer suppresses the span. */
static void test_render_evidence_distinct_interior_samples_span(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  unsigned long base = (unsigned long)PAGE_OFFSET;
  unsigned long s1 =
      base + 0x03ace520ul; /* interior sample 1 (best: pushed 1st) */
  unsigned long s2 =
      base + 0x05000000ul; /* interior sample 2 — higher, distinct */

  struct result *i1 = push_result();
  i1->type = KASLD_TYPE_VIRT;
  i1->region = REGION_DIRECTMAP;
  i1->pos = POS_INTERIOR;
  i1->conf = CONF_PARSED;
  i1->sample = s1;
  i1->set_mask = SAMPLE_SET;
  add_origin(i1, "alsa_synth");
  i1->method_set = 1u << KM_PARSED;

  struct result *i2 = push_result();
  i2->type = KASLD_TYPE_VIRT;
  i2->region = REGION_DIRECTMAP;
  i2->pos = POS_INTERIOR;
  i2->conf = CONF_PARSED;
  i2->sample = s2;
  i2->set_mask = SAMPLE_SET;
  add_origin(i2, "dmesg_synth");
  i2->method_set = 1u << KM_PARSED;

  struct result *b = push_result(); /* coexisting base bound (an edge) */
  b->type = KASLD_TYPE_VIRT;
  b->region = REGION_DIRECTMAP;
  b->pos = POS_BASE;
  b->conf = CONF_PARSED;
  b->lo = base;
  b->set_mask = LO_SET;
  add_origin(b, "prefetch_synth");
  b->method_set = 1u << KM_PARSED;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_readout_leaks, NULL);
  set_render_mode(OUT_TEXT);

  /* Span form: the higher interior sample's address appears only when the
   * finding renders as a span [lo, hi]; the pre-fix single-address form would
   * show only `best` (s1). And all three sources stay credited. */
  char hex2[24];
  snprintf(hex2, sizeof hex2, "0x%lx", s2);
  TH_CHECK(strstr(render_cap, hex2) != NULL);
  /* All three stay credited, and to the right rows: the two interior samples
   * to the span, the base bound to its own. A row crediting every record of the
   * region regardless of kind would put 3 on both. */
  TH_CHECK(evidence_sources(render_cap, "virt directmap", "interior span") ==
           2);
  TH_CHECK(evidence_sources(render_cap, "virt directmap", "base") == 1);
  TH_CHECK(strstr(render_cap, "(2 findings, 3 components)") != NULL);

  /* A component behind both rows counts for each, and once in the heading. */
  add_origin(b, "alsa_synth");
  capture_stdout(wrap_readout_leaks, NULL);
  TH_CHECK(evidence_sources(render_cap, "virt directmap", "base") == 2);
  TH_CHECK(strstr(render_cap, "(2 findings, 3 components)") != NULL);
}

/* section_consensus / section_consensus_pick: every observation in a
 * section satisfies `addr = base + nonneg_offset`, so the picker must
 * (1) prefer higher CONF, then (2) prefer POS_BASE, then (3) prefer the
 * lowest address. Regression for the directmap "==> highest" bug
 * documented in render.c — see [src/render.c] picker comment. */
static void test_section_consensus_lowest_among_ties(void) {
  /* Three CONF_PARSED directmap observations, all POS_INTERIOR. Picker
   * must return the lowest. */
  reset_results();
  /* Offsets stay within 32-bit direct-map headroom (PAGE_OFFSET is as high
   * as 0xc0000000 on 32-bit arches) so the fixture is valid everywhere. */
  unsigned long lo = (unsigned long)PAGE_OFFSET + 0x04220000ul;
  unsigned long mid = (unsigned long)PAGE_OFFSET + 0x102a0000ul;
  unsigned long hi = (unsigned long)PAGE_OFFSET + 0x2ffffcfful;
  unsigned long addrs[3] = {hi, lo, mid}; /* insertion ≠ address order */
  for (int i = 0; i < 3; i++) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_VIRT;
    r->region = REGION_DIRECTMAP;
    r->pos = POS_INTERIOR;
    r->conf = CONF_PARSED;
    r->sample = addrs[i];
    r->set_mask = SAMPLE_SET;
    add_origin(r, "synth");
    r->method_set = 1u << KM_PARSED;
  }
  /* All three pass in_bounds, being above PAGE_OFFSET. */
  TH_CHECK(section_consensus(collected(), KASLD_TYPE_VIRT, "directmap",
                             REGION_UNKNOWN) == lo);
}

static void test_section_consensus_prefers_pos_base(void) {
  /* Two CONF_PARSED text observations, one POS_BASE (the canonical
   * answer) at a higher address and one POS_INTERIOR at a lower address.
   * The base observation must win despite being numerically higher,
   * because POS_BASE outranks POS_INTERIOR at the same CONF. */
  reset_results();
  unsigned long base_addr =
      (unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x800000ul;
  unsigned long interior_addr = base_addr - 0x10000ul;

  struct result *r_interior = push_result();
  r_interior->type = KASLD_TYPE_VIRT;
  r_interior->region = REGION_KERNEL_TEXT;
  r_interior->pos = POS_INTERIOR;
  r_interior->conf = CONF_PARSED;
  r_interior->sample = interior_addr;
  r_interior->set_mask = SAMPLE_SET;
  add_origin(r_interior, "synth");
  r_interior->method_set = 1u << KM_PARSED;

  struct result *r_base = push_result();
  r_base->type = KASLD_TYPE_VIRT;
  r_base->region = REGION_KERNEL_TEXT;
  r_base->pos = POS_BASE;
  r_base->conf = CONF_PARSED;
  r_base->lo = base_addr;
  r_base->set_mask = LO_SET;
  add_origin(r_base, "synth");
  r_base->method_set = 1u << KM_PARSED;

  TH_CHECK(section_consensus(collected(), KASLD_TYPE_VIRT, "text",
                             REGION_UNKNOWN) == base_addr);
}

static void test_section_consensus_higher_conf_wins(void) {
  /* CONF_PARSED at a higher address beats CONF_HEURISTIC at a lower —
   * confidence is the outermost tiebreaker. */
  reset_results();
  unsigned long lo_heuristic = (unsigned long)PAGE_OFFSET + 0x1000000ul;
  unsigned long hi_parsed = (unsigned long)PAGE_OFFSET + 0x8000000ul;

  struct result *r_h = push_result();
  r_h->type = KASLD_TYPE_VIRT;
  r_h->region = REGION_DIRECTMAP;
  r_h->pos = POS_INTERIOR;
  r_h->conf = CONF_HEURISTIC;
  r_h->sample = lo_heuristic;
  r_h->set_mask = SAMPLE_SET;
  add_origin(r_h, "synth");
  r_h->method_set = 1u << KM_HEURISTIC;

  struct result *r_p = push_result();
  r_p->type = KASLD_TYPE_VIRT;
  r_p->region = REGION_DIRECTMAP;
  r_p->pos = POS_INTERIOR;
  r_p->conf = CONF_PARSED;
  r_p->sample = hi_parsed;
  r_p->set_mask = SAMPLE_SET;
  add_origin(r_p, "synth");
  r_p->method_set = 1u << KM_PARSED;

  TH_CHECK(section_consensus(collected(), KASLD_TYPE_VIRT, "directmap",
                             REGION_UNKNOWN) == hi_parsed);
}

static void test_section_consensus_empty(void) {
  reset_results();
  TH_CHECK(section_consensus(collected(), KASLD_TYPE_VIRT, "directmap",
                             REGION_UNKNOWN) == 0);
}

/* The "dram" section bundles multiple regions (ram, initrd, crashkernel,
 * …). A subgroup-scoped picker must restrict its candidate set to records
 * in the requested region, so the displayed `==>` value always appears
 * in the displayed record list. Regression for the ppc64 case where the
 * crashkernel subgroup printed `==> 0x6300000` (the section-wide pick's
 * initrd record) above a record list containing only crashkernel
 * addresses. */
static void test_section_consensus_per_subgroup_scope(void) {
  reset_results();
  struct result *initrd = push_result();
  initrd->type = KASLD_TYPE_PHYS;
  initrd->region = REGION_INITRD;
  initrd->pos = POS_BASE;
  initrd->conf = CONF_PARSED;
  initrd->lo = 0x6300000ul;
  initrd->hi = 0x9e86eaeul;
  initrd->set_mask = LO_SET | HI_SET;

  struct result *ck = push_result();
  ck->type = KASLD_TYPE_PHYS;
  ck->region = REGION_CRASHKERNEL;
  ck->pos = POS_INTERIOR;
  ck->conf = CONF_PARSED;
  ck->sample = 0x20000000ul;
  ck->set_mask = SAMPLE_SET;

  /* Section-wide pick: layer 2 prefers POS_BASE → initrd record wins. */
  TH_CHECK(section_consensus(collected(), KASLD_TYPE_PHYS, "dram",
                             REGION_UNKNOWN) == 0x6300000ul);
  /* Subgroup pick on crashkernel: scoped to that region only. */
  TH_CHECK(section_consensus(collected(), KASLD_TYPE_PHYS, "dram",
                             REGION_CRASHKERNEL) == 0x20000000ul);
  /* Subgroup pick on initrd: scoped to that region only. */
  TH_CHECK(section_consensus(collected(), KASLD_TYPE_PHYS, "dram",
                             REGION_INITRD) == 0x6300000ul);
}

static void test_render_json_with_memory_kaslr(void) {
  struct summary s;
  set_richer_render_state(&s);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  /* memory_kaslr block emitted when at least one of virt_page_offset/vmalloc/
   * vmemmap min or max is set. */
  TH_CHECK(strstr(render_cap, "memory_kaslr") != NULL);
  set_render_mode(OUT_TEXT);
}

/* render_text + a CONF_DERIVED record with both LO and HI set — exercises the
 * range-form branch in render_derived_text. */
static void test_render_derived_text_range_form(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_VMALLOC;
  r->pos = POS_BASE;
  r->conf = CONF_DERIVED;
  r->lo = vt + 0x1000000ul;
  r->hi = vt + 0x2000000ul;
  r->set_mask = LO_SET | HI_SET;
  add_origin(r, "synth");
  r->method_set = 1u << KM_DERIVED;
  set_render_mode(OUT_TEXT);
  verbose = 1; /* Derived addresses are surfaced in the verbose render path */
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  /* Both ends and the method, and no count of positions: a component's own
   * range is not a window the kernel drew a base from. */
  char line[160];
  snprintf(line, sizeof(line),
           "Derived addresses:\n  %-24s0x%016lx - 0x%016lx  (%s)",
           kasld_region_wire(REGION_VMALLOC), r->lo, r->hi, result_method(r));
  TH_CHECK(strstr(render_cap, line) != NULL);
}

/* A KASLR-disabled kernel whose text base resolves to a *range* rather than a
 * single pinned address (legacy riscv64: linear-map text at a non-randomized,
 * build-specific offset). KASLR is off, so the readout shows a plain range with
 * NO slot/entropy count — there is no randomization to quantify. The renderer
 * is arch-agnostic: it branches only on disabled + range-vs-pin, never on the
 * arch. */
static void test_render_readout_disabled_range_no_entropy(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));
  unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  s.posture = RPOSTURE_DISABLED;
  t_stage.vslots = 0; /* KASLR off ⇒ no entropy */
  struct test_bases sb = t_base;
  t_base.virt_min = vt;
  t_base.virt_max = vt + 0x402000ul; /* range, min != max */
  set_render_mode(OUT_TEXT);         /* default text (readout) */
  capture_stdout(wrap_render_summary, &s);
  t_base = sb;
  /* Plain range, no fabricated entropy: a hex range but no "bits"/"candidates".
   */
  /* Every posture renders the same table from the shared row model, so the
   * quantity wears the name and the range spelling it wears when KASLR is
   * active -- not a second label and a second grammar for the same thing. */
  TH_CHECK(strstr(render_cap, "Virtual Image Base") != NULL);
  TH_CHECK(strstr(render_cap, " - ") != NULL);
  TH_CHECK(strstr(render_cap, "bits") == NULL);
  TH_CHECK(strstr(render_cap, "candidates") == NULL);
}

/* Exercise render_hardening_text and render_hardening_json by toggling
 * hardening_mode. The synthetic component log set up in set_rich_render_state
 * carries method/sysctl/addr metadata so classify_components has something
 * to classify. */
static void test_render_hardening_text(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_TEXT);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  /* The hardening section emits a labelled heading; both "Hardening" and
   * "Defenses" appear in the renderer's vocabulary. Match any. */
  TH_CHECK(strstr(render_cap, "ardening") != NULL ||
           strstr(render_cap, "efenses") != NULL ||
           strstr(render_cap, "itigation") != NULL);
}

static void test_render_hardening_json(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_JSON);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  set_render_mode(OUT_TEXT);
  /* JSON output gains a hardening object/key when -H is on. */
  TH_CHECK(strstr(render_cap, "ardening") != NULL ||
           strstr(render_cap, "itigation") != NULL ||
           strstr(render_cap, "lockdown") != NULL);
}

/* Markdown mode under -H appends the hardening assessment (built from the same
 * report model as the text/json renderers), as markdown headings/sections. */
static void test_render_hardening_markdown(void) {
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_MARKDOWN);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "## Hardening Assessment") != NULL);
  TH_CHECK(strstr(render_cap, "### Active defenses") != NULL);
  TH_CHECK(strstr(render_cap, "### Available hardening") != NULL);
}

/* Direct coverage of the hardening model (the text/json/markdown renderers all
 * consume it; this asserts its fields without going through
 * a formatter). Seeds a representative component set + sysctl state and checks
 * exposure, posture, per-gate counts/names, suggestions, and the vuln /
 * surface / side-channel / no-mitigation lists. */
static struct component_log *hr_seed_comp(const char *name,
                                          enum component_outcome oc) {
  struct component_log *cl = seed_comp_log(name);
  cl->outcome = oc;
  return cl;
}
/* A physical record attributed to `name`, so the compile-time surface reads a
 * PHYSICAL disclosure off what the component produced. The surface's disclosure
 * is OBSERVED, not declared, so seeding the `discloses:` key alone leaves a
 * component in the "does not state" group. */
static void hr_seed_phys_record(const char *name) {
  struct result *r = push_result();
  r->type = KASLD_TYPE_PHYS;
  r->region = REGION_RAM;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = 0x40000000ul;
  r->hi = 0xf0000000ul;
  r->set_mask = LO_SET | HI_SET;
  origin_set_add(&r->origins, test_origin(name));
}

static void hr_seed_meta(struct component_log *cl, const char *k,
                         const char *v) {
  /* An entry holds pointers into the raw section a log slot owns; here the
   * caller's string literals stand in for it, and outlive the test. */
  int i = cl->meta.num_entries++;
  cl->meta.entries[i].key = k;
  cl->meta.entries[i].value = v;
}

/* Start from a report input carrying nothing: no components, no scalar facts,
 * no KASLR state but the default, an unconfined vantage and a known
 * perf_event_paranoid. Each test below adds
 * exactly the state its branch needs, so a field it asserts cannot be the
 * residue of an earlier case. */
static void hr_reset_state(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  wrap_render_rep.posture = RPOSTURE_RANDOMIZED;
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.hardening.dmesg_restrict = 0;
  kasld_env.hardening.perf_event_paranoid = 0;
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;
  memset(&kasld_env.vantage, 0, sizeof(kasld_env.vantage));
  kasld_env.vantage.seccomp = 0;
  kasld_env.vantage.selinux = SELINUX_PERMISSIVE;
}

static void hr_seed_fact(enum kasld_scalar_fact f, unsigned long v,
                         const char *origin) {
  scalar_facts[num_scalar_facts].fact = f;
  scalar_facts[num_scalar_facts].value = v;
  scalar_facts[num_scalar_facts].conf = CONF_PARSED;
  scalar_facts[num_scalar_facts].origin = test_origin(origin);
  num_scalar_facts++;
}

static void wrap_render_system_config(void *arg) {
  render_system_config(&kasld_env, *(int *)arg, &out_style);
}

/* The verbose block reports three independent things: what the target is, how
 * it is hardened, and what confines the process reading it. Only the first
 * comes from uname(), so a run that cannot name its target must still report
 * the other two -- a capture masking /proc/version is exactly the vantage the
 * confinement lines describe, and it is the one where withholding them costs
 * most. Guarded here rather than only in the container harness: that harness is
 * opt-in, and this behaviour regressed under it unnoticed. */
static void test_render_system_config_confinement_without_identity(void) {
  hr_reset_state();
  int saved_uts = kasld_env.have_uts;
  kasld_env.have_uts = 0;
  kasld_env.vantage.container = "docker";
  kasld_env.vantage.seccomp = 2;

  int replay = 1;
  capture_stdout(wrap_render_system_config, &replay);
  kasld_env.have_uts = saved_uts;

  TH_CHECK(strstr(render_cap, "Container:") != NULL);
  TH_CHECK(strstr(render_cap, "docker") != NULL);
  /* The identity lines are the ones that genuinely depend on the fact, so
   * their absence is half the claim: without it this passes on a renderer
   * that ignores have_uts altogether. */
  TH_CHECK(strstr(render_cap, "Kernel release:") == NULL);
  TH_CHECK(strstr(render_cap, "Kernel arch:") == NULL);
}

/* The other direction: with an identity to print, the block still leads with
 * it. A gate that had been removed rather than narrowed would pass the test
 * above and fail this one. */
static void test_render_system_config_identity_when_known(void) {
  hr_reset_state();
  int saved_uts = kasld_env.have_uts;
  struct utsname saved_uts_val = kasld_env.uts;
  kasld_env.have_uts = 1;
  snprintf(kasld_env.uts.release, sizeof(kasld_env.uts.release), "9.9.9-test");
  snprintf(kasld_env.uts.machine, sizeof(kasld_env.uts.machine), "testarch");
  kasld_env.vantage.container = NULL;

  int replay = 0;
  capture_stdout(wrap_render_system_config, &replay);
  kasld_env.have_uts = saved_uts;
  kasld_env.uts = saved_uts_val;

  TH_CHECK(strstr(render_cap, "9.9.9-test") != NULL);
  TH_CHECK(strstr(render_cap, "testarch") != NULL);
  TH_CHECK(strstr(render_cap, "Container:") != NULL);
}

/* What the text output says of the run itself. */
struct narration_case {
  const struct kasld_environment *env;
  int replay;
  int count[CEX__COUNT];
  int color;
};
static void wrap_render_run_header(void *arg) {
  const struct narration_case *nc = arg;
  const struct kasld_style st = {.color = nc->color, .unicode = 1};
  render_run_header(nc->env, nc->replay, nc->count, &st);
}

/* The header names the tool, the target and what is about to run, and accounts
 * for every component that will not. */
static void test_render_run_header(void) {
  static struct kasld_environment env;
  struct narration_case nc = {.env = &env, .count = {[CEX_NONE] = 7}};
#define NARRATION_TITLE                                                        \
  "KASLD " VERSION "  --  Kernel Address Space Layout Derandomization\n"

  env.have_uts = 1;
  snprintf(env.uts.release, sizeof(env.uts.release), "9.9.9-test");
  snprintf(env.uts.machine, sizeof(env.uts.machine), "testarch");
  capture_stdout(wrap_render_run_header, &nc);
  TH_CHECK(strcmp(render_cap,
                  NARRATION_TITLE "Target: testarch / 9.9.9-test\n\n"
                                  "Running 7 components...\n") == 0);

  /* Every cause at once, in the order the filters apply, and a replay. */
  nc.replay = 1;
  nc.count[CEX_SKIP_PATTERN] = 1;
  nc.count[CEX_LIVE_UNDER_CAPTURE] = 20;
  nc.count[CEX_EXPERIMENTAL] = 3;
  capture_stdout(wrap_render_run_header, &nc);
  TH_CHECK(
      strcmp(render_cap, NARRATION_TITLE
             "Target: testarch / 9.9.9-test (replayed capture)\n\n"
             "Running 7 of 31 components (1 skipped by --skip, 20 not "
             "replayable from a capture, 3 experimental skipped; use -x to "
             "enable)...\n") == 0);

  /* The hint belongs to the experimental ones alone. A target that cannot be
   * named is left out rather than guessed at. */
  nc.count[CEX_EXPERIMENTAL] = 0;
  env.have_uts = 0;
  capture_stdout(wrap_render_run_header, &nc);
  TH_CHECK(strcmp(render_cap, NARRATION_TITLE
                  "\nRunning 7 of 28 components (1 skipped by --skip, 20 not "
                  "replayable from a capture)...\n") == 0);

  /* Nothing left to run is not a scan, and does not read as one. */
  nc.count[CEX_NONE] = 0;
  nc.count[CEX_LIVE_UNDER_CAPTURE] = 0;
  capture_stdout(wrap_render_run_header, &nc);
  TH_CHECK(strcmp(render_cap, NARRATION_TITLE
                  "\nStructural baseline: no components ran (1 skipped by "
                  "--skip)\n") == 0);

  /* Each line that is styled closes what it opens. */
  env.have_uts = 1;
  nc.color = 1;
  capture_stdout(wrap_render_run_header, &nc);
  const struct kasld_style on = {.color = 1, .unicode = 1};
  char want[256];
  snprintf(want, sizeof(want),
           "%sKASLD " VERSION "%s  --  Kernel Address Space Layout "
           "Derandomization\n%sTarget: testarch / 9.9.9-test (replayed "
           "capture)%s\n",
           style_color(&on, C_BOLD), style_color(&on, C_RESET),
           style_color(&on, C_DIM), style_color(&on, C_RESET));
  TH_CHECK(strncmp(render_cap, want, strlen(want)) == 0);
#undef NARRATION_TITLE
}

static void wrap_render_held_back(void *arg) {
  (void)arg;
  for (int e = CEX_NONE + 1; e < CEX__COUNT; e++)
    render_held_back("probe", (enum component_exclusion)e);
}

/* Each cause has its own reason, and none is left blank. */
static void test_render_held_back(void) {
  capture_stdout(wrap_render_held_back, NULL);
  TH_CHECK(strcmp(render_cap,
                  "[.] skipping probe (matched --skip filter)\n"
                  "[.] skipping probe (live probe, not replayable under "
                  "KASLD_SYSROOT)\n"
                  "[.] skipping probe (experimental; use -x to enable)\n") ==
           0);
}

struct component_case {
  const char *name, *method, *explain;
  struct kasld_style style;
};
static void wrap_render_component(void *arg) {
  const struct component_case *cc = arg;
  render_component_begin(cc->name, cc->method, cc->explain, &cc->style);
  /* A tab, an escape, a CR and DEL, beside a character of two bytes. */
  render_component_line("P ram lo=0x1000");
  render_component_line("a\tb\x1b[2Jc\rd\x7f \xc3\xa9");
  render_component_line("");
  render_component_end();
}

/* A component's block as --verbose shows it: a heading ruled out to a fixed
 * width, the explanation where there is one, and what it printed, unindented
 * and with nothing in it that a terminal would act on. */
static void test_render_component_block(void) {
  static const char lines[] = "P ram lo=0x1000\n"
                              "a?b?[2Jc?d? \xc3\xa9\n"
                              "\n\n";
  struct component_case cc = {.name = "probe", .method = "timing"};
  char want[1024];

  capture_stdout(wrap_render_component, &cc);
  snprintf(want, sizeof(want), "\n-- probe - method: timing %s\n%s",
           "--------------------------------------", lines);
  TH_CHECK(strcmp(render_cap, want) == 0);
  TH_CHECK(strcspn(render_cap + 1, "\n") == 64);

  /* No method, and an explanation set apart from the lines after it. */
  cc.method = "";
  cc.explain = "Reads a file.";
  capture_stdout(wrap_render_component, &cc);
  TH_CHECK(strcspn(render_cap + 1, "\n") == 64);
  TH_CHECK(strncmp(render_cap, "\n-- probe ---", 13) == 0);
  TH_CHECK(strstr(render_cap, "--\n  Reads a file.\n\nP ram") != NULL);

  /* A name too long for the rule still ends its line. */
  cc.name = "a_component_with_a_name_that_is_longer_than_the_rule_it_is_set_in";
  cc.explain = NULL;
  capture_stdout(wrap_render_component, &cc);
  snprintf(want, sizeof(want), "\n-- %s \n%s", cc.name, lines);
  TH_CHECK(strcmp(render_cap, want) == 0);

  /* Drawn and coloured, it takes the same columns and closes every colour. */
  cc = (struct component_case){.name = "probe",
                               .method = "timing",
                               .explain = "Why.",
                               .style = {.color = 1, .unicode = 1}};
  capture_stdout(wrap_render_component, &cc);
  const char *dim = style_color(&cc.style, C_DIM);
  const char *bold = style_color(&cc.style, C_BOLD);
  const char *off = style_color(&cc.style, C_RESET);
  int n = snprintf(want, sizeof(want),
                   "\n%s\xe2\x94\x80\xe2\x94\x80%s %sprobe%s "
                   "%s\xc2\xb7%s %smethod: timing%s %s",
                   dim, off, bold, off, dim, off, dim, off, dim);
  for (int i = 0; i < 38; i++)
    n += snprintf(want + n, sizeof(want) - (size_t)n, "\xe2\x94\x80");
  snprintf(want + n, sizeof(want) - (size_t)n, "%s\n%s  Why.%s\n\n%s", off, dim,
           off, lines);
  TH_CHECK(strcmp(render_cap, want) == 0);
}

struct endings_case {
  struct component_log logs[8];
  int n;
  int color;
};
static void wrap_render_run_endings(void *arg) {
  const struct endings_case *ec = arg;
  const struct kasld_style st = {.color = ec->color, .unicode = 1};
  render_run_endings(ec->logs, ec->n, 30, &st);
}
static struct component_log *endings_add(struct endings_case *ec,
                                         const char *name,
                                         enum component_outcome how) {
  struct component_log *cl = &ec->logs[ec->n++];
  cl->ran = 1;
  cl->outcome = how;
  snprintf(cl->name, sizeof(cl->name), "%s", name);
  return cl;
}

/* The components that did not end normally are named under how they ended, and
 * a run in which all of them did says nothing. */
static void test_render_run_endings(void) {
  static struct endings_case ec;

  /* An ordinary end is one of these, whatever it found. A slot nothing ran in
   * is no ending at all, though what it holds reads as one. */
  memset(&ec, 0, sizeof(ec));
  endings_add(&ec, "found", OUTCOME_SUCCESS);
  endings_add(&ec, "empty", OUTCOME_NO_RESULT);
  endings_add(&ec, "absent", OUTCOME_UNAVAILABLE);
  endings_add(&ec, "refused", OUTCOME_ACCESS_DENIED);
  endings_add(&ec, "idle", OUTCOME_CRASHED)->ran = 0;
  capture_stdout(wrap_render_run_endings, &ec);
  TH_CHECK(strcmp(render_cap, "\n") == 0);

  /* One of each. */
  endings_add(&ec, "slow", OUTCOME_TIMEOUT);
  endings_add(&ec, "faulty", OUTCOME_CRASHED);
  endings_add(&ec, "unborn", OUTCOME_NOT_STARTED);
  capture_stdout(wrap_render_run_endings, &ec);
  TH_CHECK(strcmp(render_cap,
                  "\n1 component timed out after 30s and was killed (slow)\n"
                  "1 component died on a signal (faulty)\n"
                  "1 component could not be started\n\n") == 0);

  /* Up to three names, and a count of the rest. */
  memset(&ec, 0, sizeof(ec));
  endings_add(&ec, "slow_a", OUTCOME_TIMEOUT);
  endings_add(&ec, "bad_a", OUTCOME_CRASHED);
  endings_add(&ec, "slow_b", OUTCOME_TIMEOUT);
  endings_add(&ec, "bad_b", OUTCOME_CRASHED);
  endings_add(&ec, "bad_c", OUTCOME_CRASHED);
  endings_add(&ec, "slow_c", OUTCOME_TIMEOUT);
  endings_add(&ec, "bad_d", OUTCOME_CRASHED);
  endings_add(&ec, "bad_e", OUTCOME_CRASHED);
  capture_stdout(wrap_render_run_endings, &ec);
  TH_CHECK(strcmp(render_cap,
                  "\n3 components timed out after 30s and were killed (slow_a, "
                  "slow_b, slow_c)\n"
                  "5 components died on a signal (bad_a, bad_b, bad_c, +2 "
                  "more)\n\n") == 0);

  /* None that were due to run started, so nothing below was measured. One that
   * was held back was not due. */
  memset(&ec, 0, sizeof(ec));
  endings_add(&ec, "unborn_a", OUTCOME_NOT_STARTED);
  endings_add(&ec, "unborn_b", OUTCOME_NOT_STARTED);
  struct component_log *held = endings_add(&ec, "held", OUTCOME_NOT_STARTED);
  held->ran = 0;
  held->exclusion = CEX_EXPERIMENTAL;
  ec.color = 1;
  const struct kasld_style on = {.color = 1, .unicode = 1};
  char want[160];
  snprintf(want, sizeof(want),
           "\n%s2 components could not be started; the windows below rest on "
           "no evidence%s\n\n",
           style_color(&on, C_DIM), style_color(&on, C_RESET));
  capture_stdout(wrap_render_run_endings, &ec);
  TH_CHECK(strcmp(render_cap, want) == 0);

  endings_add(&ec, "slow", OUTCOME_TIMEOUT);
  snprintf(want, sizeof(want),
           "\n%s1 component timed out after 30s and was killed (slow)%s\n"
           "%s2 components could not be started%s\n\n",
           style_color(&on, C_DIM), style_color(&on, C_RESET),
           style_color(&on, C_DIM), style_color(&on, C_RESET));
  capture_stdout(wrap_render_run_endings, &ec);
  TH_CHECK(strcmp(render_cap, want) == 0);
}

/* A perf denial under a seccomp filter, on a host whose perf_event_paranoid is
 * permissive enough that the sysctl cannot explain it. The gate is synthesised
 * rather than declared: no component carries "sysctl: seccomp". Attributing it
 * to the paranoid knob instead would tell an operator to raise a setting that
 * was already low enough. */
static void test_hardening_synthesises_a_seccomp_gate(void) {
  hr_reset_state();
  kasld_env.vantage.seccomp = 2; /* filter */
  kasld_env.hardening.perf_event_paranoid = 0;
  struct component_log *c = hr_seed_comp("c_perf", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  int found = 0;
  for (int i = 0; i < rep.n_gates; i++) {
    if (strcmp(rep.gates[i].surface, "seccomp") != 0)
      continue;
    found = 1;
    TH_CHECK(rep.gates[i].active == 1);
    TH_CHECK(rep.gates[i].value == 2);
    TH_CHECK(rep.gates[i].gated == 1);
    TH_CHECK(rep.gates[i].blocked == 1);
    TH_CHECK(rep.gates[i].blocked == 1);
    TH_CHECK(strcmp(rep.gates[i].blocked_names[0], "c_perf") == 0);
  }
  TH_CHECK(found);
}

/* Without a filter there is no seccomp gate to synthesise, however the denial
 * is otherwise shaped — the gate claims a mechanism, so it may not appear when
 * the mechanism is absent.
 *
 * Gated twice: the block is entered only when a filter is present, and
 * seccomp_blocked_perf independently returns 0 for a non-positive mode, so the
 * gate is dropped for having no members either way. This asserts the contract
 * rather than which of the two enforces it. */
static void test_hardening_no_seccomp_gate_without_a_filter(void) {
  hr_reset_state();
  kasld_env.vantage.seccomp = 0;
  kasld_env.hardening.perf_event_paranoid = 0;
  struct component_log *c = hr_seed_comp("c_perf", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");

  struct hardening_report rep;
  stage_hardening_report(&rep);
  for (int i = 0; i < rep.n_gates; i++)
    TH_CHECK(strcmp(rep.gates[i].surface, "seccomp") != 0);
}

/* A denial no declared sysctl accounts for, under an enforcing policy, is
 * attributed to that policy — and the gate names the LSM that is actually
 * enforcing rather than a generic label. */
static void test_hardening_attributes_a_denial_to_selinux(void) {
  hr_reset_state();
  kasld_env.vantage.selinux = SELINUX_ENFORCING;
  kasld_env.hardening.kptr_restrict = 0; /* permits, so cannot explain it */
  struct component_log *c = hr_seed_comp("c_mac", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  int found = 0;
  for (int i = 0; i < rep.n_gates; i++) {
    if (strcmp(rep.gates[i].surface, HR_SURFACE_MAC) != 0)
      continue;
    found = 1;
    TH_CHECK(strcmp(rep.gates[i].display, "SELinux policy") == 0);
    TH_CHECK(rep.gates[i].gated == 1 && rep.gates[i].blocked == 1);
    TH_CHECK(strcmp(rep.gates[i].blocked_names[0], "c_mac") == 0);
  }
  TH_CHECK(found);
}

/* The same denial under an enforcing AppArmor profile carries the other label.
 * The two are distinguished by which LSM reported enforcing, not by which
 * happened to be listed first. */
static void test_hardening_names_apparmor_when_it_is_the_enforcer(void) {
  hr_reset_state();
  kasld_env.vantage.selinux = SELINUX_PERMISSIVE;
  snprintf(kasld_env.vantage.sec_context, sizeof(kasld_env.vantage.sec_context),
           "/usr/bin/kasld (enforce)");
  kasld_env.hardening.kptr_restrict = 0;
  struct component_log *c = hr_seed_comp("c_mac", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  int found = 0;
  for (int i = 0; i < rep.n_gates; i++) {
    if (strcmp(rep.gates[i].surface, HR_SURFACE_MAC) != 0)
      continue;
    found = 1;
    TH_CHECK(strcmp(rep.gates[i].display, "AppArmor profile") == 0);
  }
  TH_CHECK(found);
}

/* What a vulnerability-tagged component's empty run says about the target. An
 * exit 0 with nothing emitted and no disposition is the kernel answering: the
 * technique ran and found nothing, so it counts as likely patched. An
 * inconclusive disposition is the component answering about itself -- the run
 * reached no verdict -- and counts as not applicable instead, since a component
 * that recovered a value it could not attribute has shown the leak is open. */
static void test_hardening_inconclusive_is_not_likely_patched(void) {
  hr_reset_state();
  struct component_log *undisposed = hr_seed_comp("c_quiet", OUTCOME_NO_RESULT);
  hr_seed_meta(undisposed, "method", "parsed");
  hr_seed_meta(undisposed, "patch", "v7.2");
  struct component_log *dropped = hr_seed_comp("c_dropped", OUTCOME_NO_RESULT);
  hr_seed_meta(dropped, "method", "parsed");
  hr_seed_meta(dropped, "patch", "v7.2");
  dropped->disposition.category = DISP_INCONCLUSIVE;

  struct hardening_report rep;
  stage_hardening_report(&rep);
  TH_CHECK(rep.vuln_total == 2);
  TH_CHECK(rep.vuln_succeeded == 0);
  TH_CHECK(rep.vuln_quiet == 1);
  TH_CHECK(rep.vuln_na == 1);
}

static void test_build_hardening_report(void) {
  memset(&kasld_env.vantage, 0, sizeof kasld_env.vantage);
  kasld_env.vantage.selinux = SELINUX_PERMISSIVE;
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  kasld_env.hardening.kptr_restrict = 1;       /* active   (threshold 1) */
  kasld_env.hardening.dmesg_restrict = 1;      /* active   (threshold 1) */
  kasld_env.hardening.perf_event_paranoid = 0; /* inactive (threshold 2) */
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;

  /* Every component carries `discloses`: the guards make it mandatory, so a
   * seeded component without one describes a state no real run produces, and
   * it is the field the exposure is drawn from. */
  struct component_log *c;
  c = hr_seed_comp("c_kptr_blocked", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");

  c = hr_seed_comp("c_dmesg_bypass", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "fallback", "yes");

  c = hr_seed_comp("c_perf_bypass", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");

  c = hr_seed_comp("c_vuln", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");
  hr_seed_meta(c, "cve", "CVE-2021-1234");
  hr_seed_meta(c, "patch", "v5.10");

  c = hr_seed_comp("c_surface", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "config", "CONFIG_FOO");
  hr_seed_meta(c, "discloses", "physical");

  c = hr_seed_comp("c_hw", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "hardware", "KPTI");
  hr_seed_meta(c, "discloses", "virtual");

  c = hr_seed_comp("c_nomit", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");

  c = hr_seed_comp("c_lockdown", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");
  hr_seed_meta(c, "lockdown", "yes");

  /* Out of the exposure because it discloses a fact rather than an address --
   * which is what excludes it, not its method. */
  c = hr_seed_comp("c_detection", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "detection");
  hr_seed_meta(c, "discloses", "facts");

  /* The converse, and the real case this pair pins: four shipped components
   * report a configuration fact by parsing a declared source AND disclose an
   * address off it. `method:detection` must not take such a component out of
   * the exposure. Seeded without a result so it moves `total` alone, leaving
   * every other list in this test untouched. */
  c = hr_seed_comp("c_detection_addr", OUTCOME_NO_RESULT);
  hr_seed_meta(c, "method", "detection");
  hr_seed_meta(c, "discloses", "virtual");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  /* Exposure: the 9 address-disclosing components, 7 succeeded (the blocked
   * one and the one with no result did not); the fact-only component is
   * excluded. 9 rather than 8 is what separates this from a `method`-keyed
   * exposure, which would drop `c_detection_addr` and keep `c_detection`. */
  TH_CHECK(rep.total == 9);
  TH_CHECK(rep.succeeded == 7);

  /* Gates: all three are gated by >= 1 component. */
  TH_CHECK(rep.n_gates == 3);
  const struct hr_gate *gk = NULL, *gd = NULL, *gp = NULL;
  for (int i = 0; i < rep.n_gates; i++) {
    if (strcmp(rep.gates[i].display, "kernel.kptr_restrict") == 0)
      gk = &rep.gates[i];
    else if (strcmp(rep.gates[i].display, "kernel.dmesg_restrict") == 0)
      gd = &rep.gates[i];
    else if (strcmp(rep.gates[i].display, "kernel.perf_event_paranoid") == 0)
      gp = &rep.gates[i];
  }
  TH_CHECK(gk && gd && gp);
  TH_CHECK(gk->active && gk->gated == 1 && gk->blocked == 1 &&
           gk->bypassed == 0);
  TH_CHECK(gk->blocked == 1 &&
           strcmp(gk->blocked_names[0], "c_kptr_blocked") == 0);
  TH_CHECK(gd->active && gd->bypassed == 1 && gd->fallback == 1);
  TH_CHECK(!gp->active && gp->bypassed == 1);

  /* Available hardening: the inactive perf gate is a suggestion; lockdown is
   * off with a lockdown-gated component, so suggest enabling it. The dmesg
   * leak got past an active dmesg_restrict by a route nothing established, so
   * it stays a bypass -- and no copy is known to be readable by every
   * account, so nothing is suggested for the copies. */
  TH_CHECK(rep.n_gate_suggestions == 1);
  TH_CHECK(strcmp(rep.gate_suggestions[0].display,
                  "kernel.perf_event_paranoid") == 0);
  TH_CHECK(rep.gate_suggestions[0].threshold == 2);
  TH_CHECK(gd->exempt == 0);
  TH_CHECK(rep.log_route == HR_LOG_UNSETTLED && rep.suggest_world_log == 0);
  TH_CHECK(rep.suggest_lockdown == 1 && rep.lockdown_impact == 1);

  /* Lists. */
  TH_CHECK(rep.vuln_total == 1 && rep.vuln_succeeded == 1);
  TH_CHECK(strcmp(rep.vulns[0].cve, "CVE-2021-1234") == 0);
  TH_CHECK(strcmp(rep.vulns[0].patch, "v5.10") == 0);
  TH_CHECK(rep.n_surface == 1 &&
           strcmp(rep.surface[0].config, "CONFIG_FOO") == 0);
  TH_CHECK(rep.n_hw == 1 && rep.hw_succeeded == 1 &&
           strcmp(rep.hw[0].hardware, "KPTI") == 0);
  TH_CHECK(rep.n_nomit == 1 && strcmp(rep.nomit[0].name, "c_nomit") == 0);

  /* Restore globals so later tests see a clean sysctl state. */
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.hardening.dmesg_restrict = 0;
  kasld_env.hardening.perf_event_paranoid = 0;
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* The per-component disposition surfaces in JSON: a mitigation carries its
 * category, gate, and message; a non-mitigation (absent) carries category and
 * message with no gate. */
static void test_render_json_disposition(void) {
  struct summary s;
  set_rich_render_state(
      &s); /* resets, stages a summary + one success comp_log */

  struct component_log *m = hr_seed_comp("prefetch", OUTCOME_UNAVAILABLE);
  m->disposition.category = DISP_MITIGATION;
  snprintf(m->disposition.gate, DISP_GATE_LEN, "kpti");
  snprintf(m->disposition.message, DISP_MSG_LEN, "KPTI enabled");

  struct component_log *a = hr_seed_comp("databounce", OUTCOME_UNAVAILABLE);
  a->disposition.category = DISP_ABSENT;
  snprintf(a->disposition.message, DISP_MSG_LEN, "not an Intel CPU");

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  TH_CHECK(strstr(render_cap, "\"disposition\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"category\": \"mitigation\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"gate\": \"kpti\"") != NULL);
  TH_CHECK(strstr(render_cap, "KPTI enabled") != NULL);
  TH_CHECK(strstr(render_cap, "\"category\": \"absent\"") != NULL);
  TH_CHECK(strstr(render_cap, "not an Intel CPU") != NULL);

  reset_comp_logs();
  stage_likely_reset();
}

/* A mitigation disposition is confirmed active in the hardening report; absent
 * and inconclusive dispositions are not. Asserts both the report model and the
 * rendered JSON confirmed_mitigations array. */
/* The disclosure a report row carries is OBSERVED, not declared: it is read off
 * the records attributed to the component. The declaration is consulted only
 * where nothing was produced, and where neither answers the row must say so
 * rather than name a kind -- reporting an unstated disclosure as "virtual" is
 * the defect this replaced. */
static void test_hardening_disclosure_is_observed(void) {
  struct summary s;
  set_rich_render_state(&s);

  /* Declares physical, discloses a VIRTUAL address: observation must win. */
  struct component_log *c = hr_seed_comp("c_obs", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "config", "CONFIG_OBS");
  hr_seed_meta(c, "discloses", "physical");
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  r->set_mask = LO_SET;
  origin_set_add(&r->origins, test_origin("c_obs"));

  /* Ran, produced nothing, declares nothing: no kind may be invented. The
   * hardware section is where that can arise -- the compile-time surface lists
   * only OUTCOME_SUCCESS, so it always has something to observe. */
  struct component_log *u = hr_seed_comp("c_unstated", OUTCOME_NO_RESULT);
  hr_seed_meta(u, "method", "timing");
  hr_seed_meta(u, "hardware", "some CPU feature");
  /* A fact is its own component's disclosure and no other's. */
  hr_seed_fact(SF_EFI_PRESENT, 1, "c_obs");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  int seen_obs = 0, seen_unstated = 0;
  for (int i = 0; i < rep.n_surface; i++)
    if (strcmp(rep.surface[i].name, "c_obs") == 0) {
      seen_obs = 1;
      TH_CHECK(rep.surface[i].discloses != NULL);
      TH_CHECK(strcmp(rep.surface[i].discloses, DISCLOSE_VIRT) == 0);
    }
  for (int i = 0; i < rep.n_hw; i++)
    if (strcmp(rep.hw[i].name, "c_unstated") == 0) {
      seen_unstated = 1;
      TH_CHECK(rep.hw[i].discloses == NULL);
    }
  TH_CHECK(seen_obs && seen_unstated);
}

/* The declaration IS used where there is nothing to observe, and only there. */
static void test_hardening_disclosure_declared_fallback(void) {
  struct summary s;
  set_rich_render_state(&s);

  struct component_log *c = hr_seed_comp("c_quiet", OUTCOME_NO_RESULT);
  hr_seed_meta(c, "method", "timing");
  hr_seed_meta(c, "hardware", "TSX required");
  hr_seed_meta(c, "discloses", "facts");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  int seen = 0;
  for (int i = 0; i < rep.n_hw; i++)
    if (strcmp(rep.hw[i].name, "c_quiet") == 0) {
      seen = 1;
      TH_CHECK(rep.hw[i].discloses != NULL);
      TH_CHECK(strcmp(rep.hw[i].discloses, DISCLOSE_FACTS) == 0);
      TH_CHECK(!rep.hw[i].succeeded);
    }
  TH_CHECK(seen);
}

static void test_render_hardening_confirmed_mitigations(void) {
  struct summary s;
  set_rich_render_state(
      &s); /* resets, stages a summary + one success comp_log */

  struct component_log *m = hr_seed_comp("prefetch", OUTCOME_UNAVAILABLE);
  m->disposition.category = DISP_MITIGATION;
  snprintf(m->disposition.gate, DISP_GATE_LEN, "kpti");
  snprintf(m->disposition.message, DISP_MSG_LEN, "KPTI enabled");
  struct component_log *a = hr_seed_comp("databounce", OUTCOME_UNAVAILABLE);
  a->disposition.category = DISP_ABSENT;
  struct component_log *ic =
      hr_seed_comp("mmap_brute_vmsplit", OUTCOME_NO_RESULT);
  ic->disposition.category = DISP_INCONCLUSIVE;

  /* Report model: only the mitigation is confirmed; its gate/component/message
   * carry through, and absent/inconclusive are excluded. */
  struct hardening_report rep;
  stage_hardening_report(&rep);
  TH_CHECK(rep.n_confirmed == 1);
  TH_CHECK(strcmp(rep.confirmed[0].gate, "kpti") == 0);
  TH_CHECK(strcmp(rep.confirmed[0].component, "prefetch") == 0);
  TH_CHECK(rep.confirmed[0].message != NULL &&
           strcmp(rep.confirmed[0].message, "KPTI enabled") == 0);

  /* Rendered JSON hardening object carries the array. */
  set_render_mode(OUT_JSON);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "\"confirmed_mitigations\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"gate\": \"kpti\"") != NULL);

  reset_comp_logs();
  stage_likely_reset();
}

/* Every listing line of the compile-time surface block fits the readout width.
 *
 * Scoped to that block deliberately: the hardening renderer's fixed prose (the
 * decoupled-KASLR note, the hardware requirement lines) is already wider, and
 * this asserts the one field whose width is a function of metadata rather than
 * of the sentence -- which is why that field wraps and they do not. */
static void check_surface_block_width(const char *cap) {
  const char *line = cap;
  int in_block = 0;
  while (line && *line) {
    const char *nl = strchr(line, '\n');
    size_t len = nl ? (size_t)(nl - line) : strlen(line);
    if (strncmp(line, "Compile-time attack surface:", 28) == 0) {
      in_block = 1;
    } else if (in_block) {
      /* The block ends at its note, at a blank line, or at the next heading. */
      if (len == 0 || line[0] != ' ' || strncmp(line, "  Note:", 7) == 0)
        return;
      TH_CHECK(len <= (size_t)KASLD_READOUT_COLS);
    }
    line = nl ? nl + 1 : NULL;
  }
}

/* A component depending on SEVERAL config options is ONE component.
 *
 * surface[] carries one row per (component, option) pair, so a two-option
 * component holds two rows; counting rows called it two components and printed
 * its name twice. The options are a conjunction -- the technique needs all of
 * them -- so they belong on one line against one name. Five shipped components
 * declare two options each, and the readout is where the miscount showed.
 *
 * The JSON pair list is the general form and is deliberately unchanged: a
 * consumer groups it as it likes, and the published schema pins its shape. */
static void test_render_hardening_surface_multi_config(void) {
  struct summary s;
  set_rich_render_state(&s);

  struct component_log *two = hr_seed_comp("c_two_opts", OUTCOME_SUCCESS);
  hr_seed_meta(two, "method", "parsed");
  hr_seed_meta(two, "config", "CONFIG_OF");
  hr_seed_meta(two, "config", "CONFIG_BLK_DEV_INITRD");
  hr_seed_phys_record("c_two_opts");

  struct component_log *one = hr_seed_comp("c_one_opt", OUTCOME_SUCCESS);
  hr_seed_meta(one, "method", "parsed");
  hr_seed_meta(one, "config", "CONFIG_PCI");
  hr_seed_phys_record("c_one_opt");

  /* The report model keeps the pair: three rows over two components. */
  struct hardening_report rep;
  stage_hardening_report(&rep);
  int rows_two = 0;
  for (int i = 0; i < rep.n_surface; i++)
    if (strcmp(rep.surface[i].name, "c_two_opts") == 0)
      rows_two++;
  TH_CHECK(rows_two == 2);

  hardening_mode = 1;

  /* Text: two components, each named once, the pair joined on one line. */
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "2 components disclose physical addresses") !=
           NULL);
  TH_CHECK(strstr(render_cap, "CONFIG_OF, CONFIG_BLK_DEV_INITRD") != NULL);
  {
    const char *p = render_cap;
    int seen = 0;
    while ((p = strstr(p, "c_two_opts")) != NULL) {
      seen++;
      p += 10;
    }
    TH_CHECK(seen == 1);
  }

  check_surface_block_width(render_cap);

  /* JSON keeps one object per (component, option) pair. */
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(
      strstr(render_cap,
             "{\"component\": \"c_two_opts\", \"config\": \"CONFIG_OF\"") !=
      NULL);
  TH_CHECK(strstr(render_cap, "\"config\": \"CONFIG_BLK_DEV_INITRD\"") != NULL);

  hardening_mode = 0;
  reset_comp_logs();
  stage_likely_reset();
}

/* Four long option names on one component overflow the readout width, so the
 * list wraps to the option column instead of running past it or being cut: an
 * option dropped for width is one the reader cannot account for. No shipped
 * component declares four, which is why this case is constructed. */
static void test_render_hardening_surface_config_wrap(void) {
  struct summary s;
  set_rich_render_state(&s);

  struct component_log *c = hr_seed_comp("c_many_opts", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_phys_record("c_many_opts");
  hr_seed_meta(c, "config", "CONFIG_A_VERY_LONG_OPTION_NAME_ONE");
  hr_seed_meta(c, "config", "CONFIG_A_VERY_LONG_OPTION_NAME_TWO");
  hr_seed_meta(c, "config", "CONFIG_A_VERY_LONG_OPTION_NAME_THREE");
  hr_seed_meta(c, "config", "CONFIG_A_VERY_LONG_OPTION_NAME_FOUR");

  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;

  /* Every option survives the wrap, the component is still named once, and no
   * line ran past the budget. */
  TH_CHECK(strstr(render_cap, "CONFIG_A_VERY_LONG_OPTION_NAME_ONE") != NULL);
  TH_CHECK(strstr(render_cap, "CONFIG_A_VERY_LONG_OPTION_NAME_TWO") != NULL);
  TH_CHECK(strstr(render_cap, "CONFIG_A_VERY_LONG_OPTION_NAME_THREE") != NULL);
  TH_CHECK(strstr(render_cap, "CONFIG_A_VERY_LONG_OPTION_NAME_FOUR") != NULL);
  TH_CHECK(strstr(render_cap, "1 component discloses physical addresses") !=
           NULL);
  check_surface_block_width(render_cap);

  reset_comp_logs();
  stage_likely_reset();
}

/* An empty confirmed-mitigations list is RENDERED, not suppressed. The list
 * holds only controls that stopped a technique and named themselves, so it is
 * never a survey of the target's defenses; printed only when non-empty, a host
 * whose every technique was denied before it reached a control renders exactly
 * like one that defended nothing, with a blank space carrying the difference.
 * Text and markdown state the empty case; JSON already carries an empty array.
 */
static void test_render_hardening_no_confirmed_mitigations(void) {
  struct summary s;
  set_rich_render_state(&s);

  /* Dispositions that are NOT mitigations, so nothing is confirmed. */
  struct component_log *a = hr_seed_comp("databounce", OUTCOME_UNAVAILABLE);
  a->disposition.category = DISP_ABSENT;
  struct component_log *ic =
      hr_seed_comp("mmap_brute_vmsplit", OUTCOME_NO_RESULT);
  ic->disposition.category = DISP_INCONCLUSIVE;

  struct hardening_report rep;
  stage_hardening_report(&rep);
  TH_CHECK(rep.n_confirmed == 0);

  hardening_mode = 1;

  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "Confirmed active mitigations") != NULL);
  TH_CHECK(strstr(render_cap, "None observed") != NULL);

  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "### Confirmed active mitigations") != NULL);
  TH_CHECK(strstr(render_cap, "None observed") != NULL);

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "\"confirmed_mitigations\": []") != NULL);

  hardening_mode = 0;
  reset_comp_logs();
  stage_likely_reset();
}

/* Interior samples corroborate an extent; they are not competing base claims.
 * A section with only interior samples is interior-only (no single base), its
 * sources count the distinct contributors, and it has no conflicts. Adding a
 * base does not make the interior samples "conflict" with it — only a second,
 * differing base does. */
static void stage_vt_interior(unsigned long sample, const char *origin) {
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  r->sample = sample;
  r->set_mask = SAMPLE_SET;
  add_origin(r, origin);
  r->method_set = 1u << KM_PARSED;
}
static void stage_vt_base(unsigned long lo, const char *origin) {
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->pos = POS_BASE;
  r->conf = CONF_TIMING;
  r->lo = lo;
  r->set_mask = LO_SET;
  add_origin(r, origin);
  r->method_set = 1u << KM_TIMING;
}

static void test_section_interior_only_and_conflicts(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  const unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  const char *sec = "text"; /* REGION_KERNEL_TEXT's section name */

  const char *bm;
  int ns, nc, io;

  /* Two interior samples from two components: interior-only, 2 sources, no
   * conflict. */
  stage_vt_interior(vt + 0x1000, "comp_a");
  stage_vt_interior(vt + 0x5000, "comp_b");
  TH_CHECK(section_is_interior_only(collected(), KASLD_TYPE_VIRT, sec,
                                    REGION_UNKNOWN) == 1);
  TH_CHECK(section_source_count(collected(), KASLD_TYPE_VIRT, sec,
                                REGION_UNKNOWN) == 2);
  section_consensus_info(collected(), KASLD_TYPE_VIRT, sec, REGION_UNKNOWN, &bm,
                         &ns, &nc, &io);
  TH_CHECK(io == 1 && ns == 2 && nc == 0);

  /* Add a base from a third component: no longer interior-only, still no
   * conflict (a base and interior samples above it agree), 3 sources. */
  stage_vt_base(vt, "comp_c");
  TH_CHECK(section_is_interior_only(collected(), KASLD_TYPE_VIRT, sec,
                                    REGION_UNKNOWN) == 0);
  section_consensus_info(collected(), KASLD_TYPE_VIRT, sec, REGION_UNKNOWN, &bm,
                         &ns, &nc, &io);
  TH_CHECK(io == 0 && ns == 3 && nc == 0);

  /* A second, differing base is a genuine disagreement: one conflict. */
  stage_vt_base(vt + 0x100000, "comp_d");
  section_consensus_info(collected(), KASLD_TYPE_VIRT, sec, REGION_UNKNOWN, &bm,
                         &ns, &nc, &io);
  TH_CHECK(io == 0 && nc == 1);

  reset_results();
}

/* The interior-only resolution surfaces in the rendered output: the JSON group
 * is flagged interior_only with zero conflicts (interior samples corroborate an
 * extent, they never compete for a base). */
static void test_render_interior_only_surface(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  const unsigned long vt = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  stage_vt_interior(vt + 0x1000, "comp_a");
  stage_vt_interior(vt + 0x9000, "comp_b");

  struct summary s;
  memset(&s, 0, sizeof(s));
  memset(&t_stage, 0, sizeof(t_stage));

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "\"interior_only\": true") != NULL);
  TH_CHECK(strstr(render_cap, "\"conflicts\": 0") != NULL);

  reset_results();
}

/* The unprivileged_bpf_disabled gate: 0 = unprivileged bpf() allowed (the leak
 * fires), >=1 = disabled (blocks it), so it uses the "value >= threshold
 * blocks" model with threshold 1. Inactive (0) with a succeeded bpf component
 * yields a "Set kernel.unprivileged_bpf_disabled = 1" suggestion; active (>=1)
 * with a denied component credits the gate as blocking. */
static void test_hardening_unprivileged_bpf_gate(void) {
  const struct hr_gate *gb;
  struct hardening_report rep;

  /* Inactive gate + succeeded leak -> a suggestion. */
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  /* inactive (threshold 1) */
  kasld_env.hardening.unprivileged_bpf_disabled = 0;
  struct component_log *c = hr_seed_comp("c_bpf_leak", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "unprivileged_bpf_disabled>=1");
  hr_seed_meta(c, "discloses", "virtual");

  stage_hardening_report(&rep);
  gb = NULL;
  for (int i = 0; i < rep.n_gates; i++)
    if (strcmp(rep.gates[i].display, "kernel.unprivileged_bpf_disabled") == 0)
      gb = &rep.gates[i];
  TH_CHECK(gb && !gb->active && gb->gated == 1 && gb->bypassed == 1);
  int found = 0;
  for (int i = 0; i < rep.n_gate_suggestions; i++)
    if (strcmp(rep.gate_suggestions[i].display,
               "kernel.unprivileged_bpf_disabled") == 0) {
      found = 1;
      TH_CHECK(rep.gate_suggestions[i].threshold == 1);
    }
  TH_CHECK(found);

  /* Active gate + denied leak -> credited as blocking, not a suggestion. */
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  /* active (>= threshold 1) */
  kasld_env.hardening.unprivileged_bpf_disabled = 2;
  c = hr_seed_comp("c_bpf_blocked", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "unprivileged_bpf_disabled>=1");

  stage_hardening_report(&rep);
  gb = NULL;
  for (int i = 0; i < rep.n_gates; i++)
    if (strcmp(rep.gates[i].display, "kernel.unprivileged_bpf_disabled") == 0)
      gb = &rep.gates[i];
  TH_CHECK(gb && gb->active && gb->gated == 1 && gb->blocked == 1);
  for (int i = 0; i < rep.n_gate_suggestions; i++)
    TH_CHECK(strcmp(rep.gate_suggestions[i].display,
                    "kernel.unprivileged_bpf_disabled") != 0);

  kasld_env.hardening.unprivileged_bpf_disabled = KASLD_SYSCTL_UNREAD;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* The verbose block's hardening rows distinguish the three states a value can
 * be in. A refused read is not an absent one: these knobs are world-readable,
 * so a refusal is a policy acting on this vantage — information about where the
 * analysis stands, which "(unavailable)" would discard. And a negative value is
 * not necessarily either: perf_event_paranoid reports -1 for "unrestricted",
 * which must print as the setting it is. */
static void wrap_print_hardening_value(void *a) {
  print_hardening_value("k:", *(int *)a, &out_style);
}

static void test_render_hardening_value_states(void) {
  int v;

  v = 2;
  capture_stdout(wrap_print_hardening_value, &v);
  TH_CHECK(strstr(render_cap, "2") != NULL);
  TH_CHECK(strstr(render_cap, "(") == NULL);

  /* The permissive extreme, not a marker. */
  v = -1;
  capture_stdout(wrap_print_hardening_value, &v);
  TH_CHECK(strstr(render_cap, "-1") != NULL);
  TH_CHECK(strstr(render_cap, "(") == NULL);

  v = KASLD_SYSCTL_UNREAD;
  capture_stdout(wrap_print_hardening_value, &v);
  TH_CHECK(strstr(render_cap, "(unavailable)") != NULL);

  v = KASLD_SYSCTL_DENIED;
  capture_stdout(wrap_print_hardening_value, &v);
  TH_CHECK(strstr(render_cap, "(denied)") != NULL);
  TH_CHECK(strstr(render_cap, "(unavailable)") == NULL);
}

static void wrap_render_hardening_text(void *a) {
  (void)a;
  render_hardening_text(stage_report_sections(), &out_style);
}
static void wrap_render_hardening_json(void *a) {
  (void)a;
  render_hardening_json(stage_report_sections());
}
static void wrap_render_hardening_markdown(void *a) {
  (void)a;
  render_hardening_markdown(stage_report_sections(), &out_style);
}

/* The assessment states the KASLR state of the report it is given, and settles
 * none of its own: components that saw it off, and that saw it fail, stand
 * beside every state here. A log that spans two boots supplies both. Only a
 * failed kernel gets the section saying that it can be away from its link-time
 * default, and what saw the failure is listed in JSON whatever the state. */
static void test_render_hardening_states_the_reports_kaslr_state(void) {
  static const struct {
    enum kasld_posture posture;
    const char *state, *entropy_zero, *at_link_time_default;
  } cases[] = {
      {RPOSTURE_RANDOMIZED, "active", "false", "false"},
      {RPOSTURE_DISABLED, "disabled", "true", "true"},
      {RPOSTURE_UNSUPPORTED, "unsupported", "true", "false"},
      {RPOSTURE_FAILED, "randomization_failed", "true", "false"},
      {RPOSTURE_LIKELY_DISABLED, "active", "false", "false"},
  };
  char want[320];

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    const int failed = cases[i].posture == RPOSTURE_FAILED;
    hr_reset_state();
    hr_seed_fact(SF_VIRT_KASLR_RANDOMIZATION_FAILED, 1, "dmesg_kaslr");
    hr_seed_fact(SF_VIRT_KASLR_RANDOMIZATION_FAILED, 1, NULL);
    hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, "no_seed");
    wrap_render_rep.posture = cases[i].posture;

    capture_stdout(wrap_render_hardening_json, NULL);
    snprintf(want, sizeof(want),
             "\"kaslr_posture\": {\n"
             "      \"state\": \"%s\",\n"
             "      \"slot_entropy_zero\": %s,\n"
             "      \"kernel_at_link_time_default\": %s,\n"
             "      \"detected_by\": [\"dmesg_kaslr\", \"unknown\"]\n    },\n",
             cases[i].state, cases[i].entropy_zero,
             cases[i].at_link_time_default);
    TH_CHECK(strstr(render_cap, want) != NULL);

    capture_stdout(wrap_render_hardening_text, NULL);
    TH_CHECK((strstr(render_cap, "KASLR posture:") != NULL) == failed);
    TH_CHECK(
        (strstr(render_cap, "Detected by:\n    dmesg_kaslr\n    (unknown)\n") !=
         NULL) == failed);
    TH_CHECK((strstr(render_cap, "may not be at the link-time default") !=
              NULL) == failed);
    capture_stdout(wrap_render_hardening_markdown, NULL);
    TH_CHECK((strstr(render_cap, "### KASLR posture\n") != NULL) == failed);
    TH_CHECK(
        (strstr(render_cap, "Detected by:\n\n- dmesg_kaslr\n- (unknown)\n") !=
         NULL) == failed);
  }
  hr_reset_state();
}

struct hardening_draw {
  const struct kasld_report *report;
  struct kasld_style style;
  void (*render)(const struct kasld_report *, const struct kasld_style *);
};

static void wrap_draw_hardening(void *arg) {
  const struct hardening_draw *d = arg;
  d->render(d->report, &d->style);
}

/* The assessment weighs the environment of the report it is given, and is drawn
 * in the style asked for. The run's own environment and style stay as they were
 * throughout, so neither can come from them. */
static void test_render_hardening_reads_what_it_is_handed(void) {
  hr_reset_state();
  struct component_log *cl = hr_seed_comp("c_gated", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(cl, "method", "parsed");
  hr_seed_meta(cl, "sysctl", "kptr_restrict>=1");
  struct component_log *perf = hr_seed_comp("c_perf", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(perf, "method", "parsed");
  hr_seed_meta(perf, "sysctl", "perf_event_paranoid>=1");
  struct kasld_environment other = kasld_env;
  other.hardening.kptr_restrict = 1;
  other.hardening.lockdown = LOCKDOWN_INTEGRITY;
  other.vantage.seccomp = 2;
  struct kasld_report report = *stage_report_sections();
  report.environment = &other;
  report.facts.text_order = TEXT_ORDER_STATIC;
  report.facts.text_order_conf = CONF_HEURISTIC;

  struct hardening_report rep;
  kasld_report_hardening_build(&report, test_project_posture, &rep);
  report.hardening = &rep;
  TH_CHECK(rep.lockdown == LOCKDOWN_INTEGRITY);
  TH_CHECK(rep.text_order == TEXT_ORDER_STATIC);
  TH_CHECK(rep.text_order_conf == CONF_HEURISTIC);
  /* The filter refused perf, whose own setting was open. */
  TH_CHECK(rep.n_gates == 3);
  TH_CHECK(rep.gates[0].value == 1 && rep.gates[0].active);
  TH_CHECK(rep.gates[0].blocked == 1 && rep.gates[1].blocked == 0);
  TH_CHECK(rep.gates[2].value == 2 && rep.gates[2].blocked == 1);

  struct hardening_draw d = {&report, {1, 0}, render_hardening_text};
  capture_stdout(wrap_draw_hardening, &d);
  TH_CHECK(strstr(render_cap, C_GREEN "[ok]" C_RESET) != NULL);
  d.style = (struct kasld_style){0, 1};
  capture_stdout(wrap_draw_hardening, &d);
  TH_CHECK(strstr(render_cap, "\033[") == NULL);
  TH_CHECK(strstr(render_cap, "[ok]") == NULL);
  TH_CHECK(strstr(render_cap, "\xe2\x9c\x93") != NULL);

  d.render = render_hardening_markdown;
  capture_stdout(wrap_draw_hardening, &d);
  TH_CHECK(strstr(render_cap, "[ok]") == NULL);
  d.style = (struct kasld_style){1, 0};
  capture_stdout(wrap_draw_hardening, &d);
  TH_CHECK(strstr(render_cap, "| [ok]") != NULL);
  TH_CHECK(strstr(render_cap, "\033[") == NULL);
}

/* The assessment is built for the views that draw it and no others: each one
 * resolves again for every suggestion. */
static void test_hardening_is_built_where_it_is_drawn(void) {
  const enum out_format all[] = {OUT_TEXT, OUT_JSON, OUT_ONELINE, OUT_MARKDOWN,
                                 OUT_BASE};
  for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
    struct kasld_view view = run_view();
    view.format = all[i];
    view.hardening = 0;
    TH_CHECK(draws_hardening(&view) == (all[i] == OUT_JSON));
    view.hardening = 1;
    TH_CHECK(draws_hardening(&view) ==
             (all[i] != OUT_ONELINE && all[i] != OUT_BASE));
  }
}

/* A lockdown state that could not be read is not an inactive one. The file is
 * absent on a kernel without the LSM and wherever securityfs is not mounted. */
static void test_render_markdown_lockdown_unreadable(void) {
  hr_reset_state();
  kasld_env.hardening.lockdown = LOCKDOWN_UNAVAILABLE;
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "| Kernel lockdown | | - | unavailable |") !=
           NULL);
  TH_CHECK(strstr(render_cap, "| inactive |") == NULL);

  kasld_env.hardening.lockdown = LOCKDOWN_NONE;
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "| inactive |") != NULL);
}

/* "All available runtime hardening is active" is a claim about settings that
 * were read. Where one gating a component could not be, the report names it,
 * and nothing introduces a list that is not there. */
static void test_render_hardening_unread_setting_is_not_active(void) {
  static const char all_active[] = "All available runtime hardening is active.";
  void (*const fmt[])(void *) = {wrap_render_hardening_text,
                                 wrap_render_hardening_markdown};

  for (int v = 0; v < 3; v++) {
    static const int value[] = {KASLD_SYSCTL_UNREAD, KASLD_SYSCTL_DENIED, 1};
    hr_reset_state();
    kasld_env.hardening.kptr_restrict = value[v];
    struct component_log *c = hr_seed_comp("c_gated", OUTCOME_NO_RESULT);
    hr_seed_meta(c, "method", "parsed");
    hr_seed_meta(c, "sysctl", "kptr_restrict>=1");
    for (size_t f = 0; f < sizeof(fmt) / sizeof(fmt[0]); f++) {
      capture_stdout(fmt[f], NULL);
      TH_CHECK((strstr(render_cap, all_active) != NULL) == (v == 2));
      TH_CHECK((strstr(render_cap, "could not be read:") != NULL) == (v != 2));
      TH_CHECK((strstr(render_cap, "kernel.kptr_restrict") != NULL));
      TH_CHECK(strstr(render_cap, "the below silence") == NULL);
    }
  }
}

static int hr_oracle_row(const char *path) {
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    if (strcmp(kasld_oracles[i].path, path) == 0)
      return i;
  return -1;
}

static void hr_set_reach(int row, enum oracle_route route, int world,
                         unsigned long g1) {
  struct kasld_oracle_reach *r = &kasld_env.vantage.oracle_reach[row];
  memset(r, 0, sizeof *r);
  kasld_env.vantage.oracle_access[row] = ORACLE_READABLE;
  r->route = route;
  r->world = world;
  if (g1)
    r->grant[r->ngrant++] = g1;
}

/* A vantage with every oracle row named, none readable, and the given
 * capabilities; one held group, adm. */
static void hr_stage_vantage(int have_caps, unsigned long long cap_eff) {
  struct kasld_vantage *v = &kasld_env.vantage;
  memset(v, 0, sizeof *v);
  v->selinux = SELINUX_PERMISSIVE;
  v->have_caps = have_caps;
  v->cap_eff = cap_eff;
  /* Read, and unelevated: a gate whose check compares the reader's real and
   * effective ids credits nothing until it can see that they agree. */
  v->have_ids = 1;
  /* The initial namespace, which is what makes a capability set the one the
   * gate checks consult. */
  v->userns = KASLD_USERNS_INITIAL;
  v->ngroups = 1;
  v->groups[0] = 4;
  snprintf(v->group_names[0], sizeof v->group_names[0], "adm");
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    snprintf(v->oracle_path[i], sizeof v->oracle_path[i], "%s",
             kasld_oracles[i].path);
}

/* The hardening report opens with a warning where the run was privileged, and
 * names what it held. */
static void test_hardening_warns_of_a_privileged_run(void) {
  const unsigned long long syslog = 1ull << 34, bpf = 1ull << 39,
                           net_raw = 1ull << 13;
  const struct {
    unsigned long euid;
    unsigned long long caps;
    enum kasld_userns userns;
    int replay;
    const char *held; /* NULL: no warning */
  } cases[] = {
      {0, ~0ull, KASLD_USERNS_INITIAL, 0, "root"},
      {0, 0, KASLD_USERNS_UNKNOWN, 0, "root"},
      {1000, syslog, KASLD_USERNS_INITIAL, 0, "CAP_SYSLOG"},
      {1000, syslog | bpf, KASLD_USERNS_INITIAL, 0, "CAP_SYSLOG, CAP_BPF"},
      {1000, 0, KASLD_USERNS_INITIAL, 0, NULL},
      /* A capability that opens no source changes no result. */
      {1000, net_raw, KASLD_USERNS_INITIAL, 0, NULL},
      /* Root in a nested namespace is a normal user outside it. */
      {0, ~0ull, KASLD_USERNS_NESTED, 0, NULL},
      {0, ~0ull, KASLD_USERNS_INITIAL, 1, NULL},
  };
  void (*const fmt[])(void *) = {wrap_render_hardening_text,
                                 wrap_render_hardening_markdown};

  hr_reset_state();
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    hr_stage_vantage(1, cases[i].caps);
    kasld_env.vantage.euid = cases[i].euid;
    kasld_env.vantage.userns = cases[i].userns;
    wrap_render_rep.replay = cases[i].replay;
    for (size_t f = 0; f < sizeof(fmt) / sizeof(fmt[0]); f++) {
      char want[160];
      capture_stdout(fmt[f], NULL);
      if (!cases[i].held) {
        TH_CHECK(strstr(render_cap, "Warning:") == NULL);
        continue;
      }
      snprintf(want, sizeof want,
               "Warning: running with elevated privileges (%s). Run as a "
               "normal user for accurate results.",
               cases[i].held);
      TH_CHECK(strstr(render_cap, want) != NULL);
    }
  }
  wrap_render_rep.replay = 0;
}

/* A held capability opens a source only where it is effective in the initial
 * user namespace. Anywhere else, or where the set was never read, it opens
 * none. */
static void test_vantage_cap_leaks(void) {
  const struct kasld_cap_leak *open[KASLD_N_CAP_LEAKS];
  struct kasld_vantage v;

  memset(&v, 0, sizeof(v));
  v.have_caps = 1;
  v.userns = KASLD_USERNS_INITIAL;
  TH_CHECK(kasld_vantage_cap_leaks(&v, open) == 0);
  v.cap_eff = (1ull << 38) | (1ull << 34) | (1ull << 5);
  TH_CHECK(kasld_vantage_cap_leaks(&v, open) == 2);
  TH_CHECK(strcmp(open[0]->cap, "CAP_SYSLOG") == 0);
  TH_CHECK(strcmp(open[1]->cap, "CAP_PERFMON") == 0);
  v.cap_eff = ~0ull;
  TH_CHECK(kasld_vantage_cap_leaks(&v, open) == KASLD_N_CAP_LEAKS);

  v.userns = KASLD_USERNS_NESTED;
  TH_CHECK(kasld_vantage_cap_leaks(&v, open) == 0);
  v.userns = KASLD_USERNS_UNKNOWN;
  TH_CHECK(kasld_vantage_cap_leaks(&v, open) == 0);
  v.userns = KASLD_USERNS_INITIAL;
  v.have_caps = 0;
  TH_CHECK(kasld_vantage_cap_leaks(&v, open) == 0);
}

/* The three documents that describe the environment state the same vantage. */
static void test_render_environment_in_every_format(void) {
  struct kasld_environment saved = kasld_env;
  struct summary s;
  int replay = 0;

  set_rich_render_state(&s);
  hr_stage_vantage(1, 1ull << 34);
  struct kasld_vantage *v = &kasld_env.vantage;
  v->container = "podman";
  v->seccomp = 2;
  v->have_ids = 1;
  v->uid = v->euid = 1000;
  v->gid = v->egid = 1001;
  v->ngroups = 2;
  v->groups[0] = 4;
  snprintf(v->group_names[0], sizeof(v->group_names[0]), "adm");
  v->groups[1] = 4242;
  v->group_names[1][0] = '\0';
  kasld_env.have_uts = 1;
  snprintf(kasld_env.uts.release, sizeof(kasld_env.uts.release), "9.9.9-test");
  snprintf(kasld_env.uts.machine, sizeof(kasld_env.uts.machine), "testarch");
  kasld_env.uts.version[0] = '\0';

  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "**Kernel:** 9.9.9-test (testarch)\n") != NULL);
  TH_CHECK(strstr(render_cap, "| Container | podman |\n") != NULL);
  TH_CHECK(strstr(render_cap,
                  "| Identity | uid=1000 gid=1001 |\n"
                  "| Supplementary groups | 4(adm),4242 |\n"
                  "| Seccomp | filter |\n"
                  "| Effective capabilities | 0x400000000 |\n") != NULL);
  TH_CHECK(strstr(render_cap, "Capability-reachable leaks:\n\n"
                              "- `CAP_SYSLOG` ") != NULL);
  TH_CHECK(strstr(render_cap, "`CAP_BPF`") == NULL);

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"cap_reachable_leaks\": [\n"
                              "      {\"capability\": \"CAP_SYSLOG\", "
                              "\"source\": ") != NULL);
  TH_CHECK(strstr(render_cap, "CAP_BPF") == NULL);
  v->userns = KASLD_USERNS_NESTED;
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"cap_reachable_leaks\": []\n") != NULL);
  v->userns = KASLD_USERNS_INITIAL;

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_system_config, &replay);
  TH_CHECK(strstr(render_cap, "4(adm),4242\n") != NULL);
  TH_CHECK(strstr(render_cap, "Cap-reachable leaks:\n"
                              "  CAP_SYSLOG       -> ") != NULL);
  TH_CHECK(strstr(render_cap, "CAP_BPF") == NULL);

  /* Nothing named the kernel, so no line claims to. */
  kasld_env.have_uts = 0;
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "**Kernel:**") == NULL);
  TH_CHECK(strstr(render_cap, "| Container | podman |\n") != NULL);
  set_render_mode(OUT_TEXT);
  kasld_env = saved;
}

/* The system block has a row per readable source. A row is headed by the path
 * it reports on, or by a label where the path would not fit. */
static void test_render_system_config_names_each_source(void) {
  struct kasld_environment saved = kasld_env;
  int replay = 0;

  hr_stage_vantage(0, 0);
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    const int by_release = kasld_oracles[i].probe == ORACLE_PROBE_RELEASE;
    snprintf(kasld_env.vantage.oracle_path[i],
             sizeof(kasld_env.vantage.oracle_path[i]), "%s%s",
             kasld_oracles[i].path, by_release ? "9.9.9-test" : "");
    kasld_env.vantage.oracle_access[i] =
        by_release ? ORACLE_READABLE : ORACLE_DENIED;
  }
  capture_stdout(wrap_render_system_config, &replay);
  TH_CHECK(strstr(render_cap, "\nReadable /proc/kallsyms:      ") != NULL);
  TH_CHECK(strstr(render_cap, "\nReadable debugfs:             ") != NULL);
  TH_CHECK(strstr(render_cap, "\nReadable /boot/System.map:    yes\n") != NULL);
  TH_CHECK(strstr(render_cap, "\nReadable /boot/config:        yes\n") != NULL);
  TH_CHECK(strstr(render_cap, "9.9.9-test") == NULL);

  int rows = 0;
  for (const char *p = render_cap; (p = strstr(p, "\nReadable ")) != NULL; p++)
    rows++;
  TH_CHECK(rows == KASLD_N_ORACLES);
  kasld_env = saved;
}

/* Verbose text names who saw KASLR off: those that said so of the virtual side,
 * and not one that reported it on, or that spoke of the physical side alone. */
static void test_render_text_names_who_saw_kaslr_off(void) {
  struct summary s;

  set_rich_render_state(&s);
  num_scalar_facts = 0;
  hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, "probe_cmdline");
  hr_seed_fact(SF_VIRT_KASLR_DISABLED, 0, "probe_denies");
  hr_seed_fact(SF_PHYS_KASLR_DISABLED, 1, "probe_physical");
  hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, "probe_config");
  hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, NULL);
  s.posture = RPOSTURE_DISABLED;
  verbose = 1;
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "** KASLR is disabled **\n\nDetected by:\n"
                              "  probe_cmdline\n  probe_config\n"
                              "  (unknown)\n\n") != NULL);

  /* An architecture without KASLR has no one to credit. */
  s.posture = RPOSTURE_UNSUPPORTED;
  capture_stdout(wrap_render_summary, &s);
  verbose = 0;
  TH_CHECK(strstr(render_cap, "Detected by:") == NULL);
  num_scalar_facts = 0;
}

/* JSON describes the environment the report names and prints what the view asks
 * for. The run's own of each stay as they were, so neither can come from them.
 */
static void test_render_json_follows_the_report_and_the_view(void) {
  struct kasld_environment saved = kasld_env;
  static struct kasld_environment other;
  static char line[] = "raw line";
  char *lines[] = {line};
  struct summary s;

  set_rich_render_state(&s);
  kasld_env.have_uts = 0;
  struct component_log *cl = seed_comp_log("probe_talks");
  cl->outcome = OUTCOME_SUCCESS;
  cl->lines = lines;
  cl->num_lines = 1;
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  TH_CHECK(strstr(render_cap, "\"arch\": \"unknown\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"host\": null") != NULL);
  TH_CHECK(strstr(render_cap, "\"container\": null") != NULL);
  TH_CHECK(strstr(render_cap, "\"output\": [") == NULL);

  other = kasld_env;
  other.have_uts = 1;
  memset(&other.uts, 0, sizeof(other.uts));
  snprintf(other.uts.nodename, sizeof(other.uts.nodename), "otherhost");
  snprintf(other.uts.release, sizeof(other.uts.release), "9.9.9-test");
  snprintf(other.uts.machine, sizeof(other.uts.machine), "testarch");
  other.vantage.container = "podman";
  wrap_render_rep.environment = &other;
  wrap_render_rep.facts.machine = other.uts.machine;
  struct kasld_view view = run_view();
  view.verbose = 1;
  capture_stdout(wrap_render_with, &view);
  set_render_mode(OUT_TEXT);
  TH_CHECK(!verbose);
  TH_CHECK(strstr(render_cap, "\"arch\": \"testarch\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"host\": \"otherhost\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"release\": \"9.9.9-test\",\n"
                              "    \"version\": null,\n"
                              "    \"machine\": \"testarch\"\n") != NULL);
  TH_CHECK(strstr(render_cap, "\"container\": \"podman\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"output\": [\n        \"raw line\"\n") != NULL);

  cl->num_lines = 0;
  cl->lines = NULL;
  wrap_render_rep.environment = &kasld_env;
  kasld_env = saved;
}

/* JSON's KASLR flags state what the evidence says, each by itself: a log that
 * spans two boots can show KASLR off in one and failing in the other. */
static void test_render_json_states_each_kaslr_flag(void) {
  static const struct {
    int off, failed, unsupported;
    const char *want;
  } cases[] = {
      {0, 0, 0,
       "\"disabled\": false,\n    \"unsupported\": false,\n"
       "    \"randomization_failed\": false"},
      {1, 0, 0,
       "\"disabled\": true,\n    \"unsupported\": false,\n"
       "    \"randomization_failed\": false"},
      {0, 1, 0,
       "\"disabled\": false,\n    \"unsupported\": false,\n"
       "    \"randomization_failed\": true"},
      {1, 1, 0,
       "\"disabled\": true,\n    \"unsupported\": false,\n"
       "    \"randomization_failed\": true"},
      {1, 0, 1,
       "\"disabled\": true,\n    \"unsupported\": true,\n"
       "    \"randomization_failed\": false"},
  };
  struct summary s;

  set_render_mode(OUT_JSON);
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    set_rich_render_state(&s);
    num_scalar_facts = 0;
    if (cases[i].off)
      hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, "probe_off");
    if (cases[i].failed)
      hr_seed_fact(SF_VIRT_KASLR_RANDOMIZATION_FAILED, 1, "probe_failed");
    s.posture =
        cases[i].unsupported ? RPOSTURE_UNSUPPORTED : RPOSTURE_RANDOMIZED;
    capture_stdout(wrap_render_summary, &s);
    TH_CHECK(strstr(render_cap, cases[i].want) != NULL);
  }
  set_render_mode(OUT_TEXT);
  num_scalar_facts = 0;
}

/* The state is weighed, not merely present: evidence below the sound floor is
 * likely and never fact, any proven state outranks it, and a record that the
 * kernel was randomized overrules a claim that it was not. The state and the
 * names beside it are read through one function, and asked together here. */
static void test_kaslr_state_weighs_the_evidence(void) {
  static const enum kasld_scalar_fact OFF = SF_VIRT_KASLR_DISABLED,
                                      FAILED =
                                          SF_VIRT_KASLR_RANDOMIZATION_FAILED,
                                      RAN = SF_KASLR_RANDOMIZED;
  const struct {
    struct scalar_fact_record f[3];
    int n;
    enum kasld_posture want;
    int off, likely, failed;
  } cases[] = {
      {{{OFF, 1, CONF_PARSED, 0}}, 1, RPOSTURE_DISABLED, 1, 0, 0},
      {{{OFF, 1, CONF_INFERRED, 0}}, 1, RPOSTURE_DISABLED, 1, 0, 0},
      {{{OFF, 1, CONF_HEURISTIC, 0}}, 1, RPOSTURE_LIKELY_DISABLED, 0, 1, 0},
      {{{OFF, 0, CONF_HEURISTIC, 0}}, 1, RPOSTURE_RANDOMIZED, 0, 0, 0},
      /* Weak evidence beside proven evidence, in either order. */
      {{{OFF, 1, CONF_HEURISTIC, 0}, {OFF, 1, CONF_PARSED, 1}},
       2,
       RPOSTURE_DISABLED,
       1,
       1,
       0},
      {{{OFF, 1, CONF_HEURISTIC, 0}, {FAILED, 1, CONF_PARSED, 1}},
       2,
       RPOSTURE_FAILED,
       0,
       1,
       1},
      /* Both proven: off is the stronger statement. */
      {{{FAILED, 1, CONF_PARSED, 0}, {OFF, 1, CONF_PARSED, 1}},
       2,
       RPOSTURE_DISABLED,
       1,
       0,
       1},
      /* The boot stub's own record. */
      {{{OFF, 1, CONF_PARSED, 0}, {RAN, 1, CONF_PARSED, 1}},
       2,
       RPOSTURE_RANDOMIZED,
       0,
       0,
       0},
      {{{RAN, 1, CONF_PARSED, 1}, {OFF, 1, CONF_HEURISTIC, 0}},
       2,
       RPOSTURE_RANDOMIZED,
       0,
       0,
       0},
      {{{OFF, 1, CONF_PARSED, 0}, {RAN, 0, CONF_PARSED, 1}},
       2,
       RPOSTURE_DISABLED,
       1,
       0,
       0},
      {{{OFF, 1, CONF_PARSED, 0}, {RAN, 1, CONF_HEURISTIC, 1}},
       2,
       RPOSTURE_DISABLED,
       1,
       0,
       0},
  };
  static struct component_log logs[2];
  static struct kasld_report_components c;

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    memcpy(scalar_facts, cases[i].f, sizeof(cases[i].f));
    num_scalar_facts = cases[i].n;
    TH_CHECK(kasld_posture_of(scalar_facts, num_scalar_facts, 1) ==
             cases[i].want);
    /* The architecture's answer outranks them all. */
    TH_CHECK(kasld_posture_of(scalar_facts, num_scalar_facts, 0) ==
             RPOSTURE_UNSUPPORTED);

    kasld_report_components_build(logs, 2, scalar_facts, num_scalar_facts, &c);
    TH_CHECK(c.n_kaslr_off_by == cases[i].off);
    TH_CHECK(c.n_kaslr_likely_off_by == cases[i].likely);
    TH_CHECK(c.n_kaslr_failed_by == cases[i].failed);
  }
  num_scalar_facts = 0;
}

/* Likely-disabled is stated in every format as likely, with who said it, and
 * the report otherwise reads as for a kernel nothing is proven about: the
 * image can have moved, so a slide is still drawn. */
static void test_render_likely_disabled(void) {
  static const struct {
    enum out_format fmt;
    int verb;
    const char *want;
  } modes[] = {
      {OUT_TEXT, 0,
       "KASLR is likely disabled on this kernel, according to old_config, "
       "(unknown).\n"},
      {OUT_TEXT, 1,
       "** KASLR is likely disabled **\n\nAccording to:\n  old_config\n"
       "  (unknown)\n"},
      {OUT_MARKDOWN, 0,
       "> **KASLR is likely disabled** (according to old_config, (unknown))\n"},
      {OUT_ONELINE, 0, " kaslr=likely-off "},
      {OUT_JSON, 0,
       "\"disabled\": false,\n    \"unsupported\": false,\n"
       "    \"randomization_failed\": false,\n"
       "    \"likely_disabled\": true"},
  };
  struct summary s;

  for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
    for (int weak = 1; weak >= 0; weak--) {
      set_rich_render_state(&s);
      num_scalar_facts = 0;
      hr_seed_comp("old_config", OUTCOME_NO_RESULT);
      hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, "old_config");
      hr_seed_fact(SF_VIRT_KASLR_DISABLED, 1, "old_config");
      scalar_facts[1].origin = ORIGIN_NONE;
      scalar_facts[0].conf = scalar_facts[1].conf =
          weak ? CONF_HEURISTIC : CONF_PARSED;
      s.posture = weak ? RPOSTURE_LIKELY_DISABLED : RPOSTURE_DISABLED;
      verbose = modes[i].verb;
      set_render_mode(modes[i].fmt);
      capture_stdout(wrap_render_summary, &s);
      verbose = 0;
      TH_CHECK((strstr(render_cap, modes[i].want) != NULL) == weak);
      TH_CHECK((strstr(render_cap, "likely disabled") != NULL ||
                strstr(render_cap, "likely-off") != NULL ||
                strstr(render_cap, "likely_disabled") != NULL) == weak);
      if (weak) {
        TH_CHECK(strstr(render_cap, "KASLR is disabled") == NULL);
        TH_CHECK(strstr(render_cap, "\"disabled\": true") == NULL);
      }
    }
  }
  set_render_mode(OUT_TEXT);
  num_scalar_facts = 0;
}

static const struct hr_gate *hr_dmesg_gate(const struct hardening_report *r) {
  for (int i = 0; i < r->n_gates; i++)
    if (strcmp(r->gates[i].display, "kernel.dmesg_restrict") == 0)
      return &r->gates[i];
  return NULL;
}

/* dmesg_restrict governs the ring buffer and nothing else, so a component that
 * got past it did so either through a privilege the account holds -- a
 * capability, or a group or access of its own that the log copies grant -- or
 * through a copy every account can read. Only the second is a way around the
 * sysctl. Each route is staged in turn; one component reads the fallback file
 * and one does not, so "every success" and "every fallback success" cannot be
 * what passes. */
static void wrap_print_bypassed(void *a) {
  hr_print_bypassed((const struct hardening_report *)a, 3, 3);
}

static void test_hardening_dmesg_restrict_attribution(void) {
  int dm = hr_oracle_row("/var/log/dmesg");
  struct hardening_report rep;
  const struct hr_gate *g;

  TH_CHECK(dm >= 0);
  if (dm < 0)
    return;
  hr_reset_state();
  kasld_env.hardening.dmesg_restrict = 1;
  struct component_log *c = hr_seed_comp("c_dmesg_file", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "bypass", "CAP_SYSLOG");
  hr_seed_meta(c, "fallback", "/var/log/dmesg");
  c = hr_seed_comp("c_dmesg_ring", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "bypass", "CAP_SYSLOG");
  /* Gated, and succeeded, but names no capability that bypasses it: whatever
   * the account holds did not explain this one, so it is never exempt. */
  c = hr_seed_comp("c_dmesg_other", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");

  /* Nothing established: all stay bypasses, credited to nothing. */
  hr_stage_vantage(0, 0);
  stage_hardening_report(&rep);
  g = hr_dmesg_gate(&rep);
  TH_CHECK(g && g->bypassed == 3 && g->fallback == 1 && g->exempt == 0);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "3 bypassed (1 by a route not established)") !=
           NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"exemption\": null") != NULL);

  /* CAP_SYSLOG: the ring buffer answers, so every success is exempt. */
  hr_stage_vantage(1, 1ull << 34);
  hr_set_reach(dm, ORACLE_ROUTE_GROUP, 0, 4);
  stage_hardening_report(&rep);
  g = hr_dmesg_gate(&rep);
  TH_CHECK(rep.log_route == HR_LOG_CAPABILITY);
  TH_CHECK(g && g->exempt == 2 && g->bypassed == 1);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "1 bypassed; 2 exempt: read the ring buffer "
                              "with CAP_SYSLOG\n") != NULL);
  /* One component did get around the gate, so the row stays marked. */
  TH_CHECK(strstr(render_cap, "\xe2\x9a\xa0  1 bypassed") != NULL); /* warn */
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"components_exempt\": [\"c_dmesg_file\", "
                              "\"c_dmesg_ring\"]") != NULL);
  /* The one naming no bypass stays a bypass beside them. */
  TH_CHECK(strstr(render_cap, "\"components_bypassed\": [\"c_dmesg_other\"]") !=
           NULL);
  TH_CHECK(strstr(render_cap, "\"exemption\": {\"kind\": \"capability\", "
                              "\"capability\": \"CAP_SYSLOG\"}") != NULL);

  /* Refused by the buffer, read the file through adm: only the component
   * that reads the file is exempt. */
  hr_stage_vantage(1, 0);
  hr_set_reach(dm, ORACLE_ROUTE_GROUP, 0, 4);
  stage_hardening_report(&rep);
  g = hr_dmesg_gate(&rep);
  TH_CHECK(rep.log_route == HR_LOG_GROUP);
  TH_CHECK(g && g->exempt == 1 && g->bypassed == 2 && g->fallback == 0);
  TH_CHECK(g && g->n_exempt_group == 1 && g->exempt_group[0].gid == 4 &&
           g->exempt_group[0].name &&
           strcmp(g->exempt_group[0].name, "adm") == 0);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "2 bypassed; 1 exempt: read /var/log/dmesg as a "
                              "member of adm\n") != NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "1 exempt: read /var/log/dmesg as a member of "
                              "adm |") != NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"exemption\": {\"kind\": \"group\", "
                              "\"groups\": [{\"gid\": 4, \"name\": "
                              "\"adm\"}]}") != NULL);

  /* A granting group nothing named -- one a directory service serves, say --
   * is stated by number, and JSON keeps the gid with a null name. */
  kasld_env.vantage.ngroups = 2;
  kasld_env.vantage.groups[1] = 4242;
  hr_set_reach(dm, ORACLE_ROUTE_GROUP, 0, 4242);
  stage_hardening_report(&rep);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "1 exempt: read /var/log/dmesg as a member of "
                              "gid 4242\n") != NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"groups\": [{\"gid\": 4242, \"name\": "
                              "null}]") != NULL);

  /* The account's own access to the file. */
  hr_set_reach(dm, ORACLE_ROUTE_SELF, 0, 0);
  stage_hardening_report(&rep);
  TH_CHECK(rep.log_route == HR_LOG_SELF);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "1 exempt: read /var/log/dmesg by this "
                              "account's own access\n") != NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"exemption\": {\"kind\": \"account\"}") !=
           NULL);

  /* Readable by every account, even though adm grants it too: a bypass. */
  hr_set_reach(dm, ORACLE_ROUTE_GROUP, 1, 4);
  stage_hardening_report(&rep);
  g = hr_dmesg_gate(&rep);
  TH_CHECK(rep.log_route == HR_LOG_WORLD);
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 3 && g->fallback == 1);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "3 bypassed (1 read /var/log/dmesg, which any "
                              "account can read)") != NULL);

  /* Every bypass a fallback read: the count says what they read, or that it
   * could not be established. */
  {
    struct hardening_report one;
    memset(&one, 0, sizeof one);
    one.log_route = HR_LOG_WORLD;
    rep = one;
    capture_stdout(wrap_print_bypassed, &rep);
    TH_CHECK(strcmp(render_cap, "3 bypassed: read /var/log/dmesg, which any "
                                "account can read") == 0);
    rep.log_route = HR_LOG_UNSETTLED;
    capture_stdout(wrap_print_bypassed, &rep);
    TH_CHECK(strcmp(render_cap, "3 bypassed; how could not be established") ==
             0);
  }

  /* CAP_SYS_ADMIN is credited only where the file was not readable, leaving
   * the buffer as the one way the reads could have gone. */
  hr_stage_vantage(1, 1ull << 21);
  kasld_env.vantage.oracle_access[dm] = ORACLE_DENIED;
  stage_hardening_report(&rep);
  TH_CHECK(rep.log_route == HR_LOG_CAPABILITY &&
           strcmp(rep.log_route_cap, "CAP_SYS_ADMIN") == 0);
  hr_set_reach(dm, ORACLE_ROUTE_GROUP, 0, 4);
  stage_hardening_report(&rep);
  TH_CHECK(rep.log_route == HR_LOG_GROUP);

  /* An inactive sysctl exempts nothing: there is nothing to be exempt from. */
  kasld_env.hardening.dmesg_restrict = 0;
  hr_stage_vantage(1, 1ull << 34);
  stage_hardening_report(&rep);
  g = hr_dmesg_gate(&rep);
  TH_CHECK(g && !g->active && g->exempt == 0 && g->bypassed == 3);

  set_render_mode(OUT_TEXT);
  hr_reset_state();
}

static const struct hr_gate *hr_named_gate(const struct hardening_report *r,
                                           const char *display) {
  for (int i = 0; i < r->n_gates; i++)
    if (strcmp(r->gates[i].display, display) == 0)
      return &r->gates[i];
  return NULL;
}

/* Every gate whose own check accepts a capability credits a holder as exempt,
 * not as having got around it, and each names the capability its own check
 * accepts rather than one borrowed from another gate.
 *
 * The conditions are what the kernel actually imposes, so each is asserted
 * from both sides. kptr_restrict lifts for CAP_SYSLOG only up to value 1 and
 * only where the reader's effective ids equal its real ones; perf and bpf lift
 * for either of two capabilities at any value they are active at. A component
 * that declares no bypassing capability is never credited whatever the account
 * holds -- the shape of a technique that reached its data through a set-uid
 * helper rather than through this account. */
static void test_hardening_capability_exemption_per_gate(void) {
  struct hardening_report rep;
  const struct hr_gate *g;
  struct component_log *c;

  hr_reset_state();
  kasld_env.hardening.kptr_restrict = 1;
  kasld_env.hardening.perf_event_paranoid = 2;
  kasld_env.hardening.unprivileged_bpf_disabled = 1;

  c = hr_seed_comp("c_kptr", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");
  hr_seed_meta(c, "bypass", "CAP_SYSLOG");
  /* Gated by the same knob, but owed to a set-uid helper rather than to
   * anything this account holds, so it declares no bypass. */
  c = hr_seed_comp("c_kptr_setuid", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");
  c = hr_seed_comp("c_perf", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");
  hr_seed_meta(c, "bypass", "CAP_PERFMON");
  c = hr_seed_comp("c_bpf", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "unprivileged_bpf_disabled>=1");
  hr_seed_meta(c, "bypass", "CAP_BPF");

  /* Holding every one of them: three gates exempt through three different
   * capabilities, which is why the reason is held per gate. */
  hr_stage_vantage(1, (1ull << 34) | (1ull << 38) | (1ull << 39));
  stage_hardening_report(&rep);

  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 1 && g->bypassed == 1);
  TH_CHECK(g && g->exempt_kind == HR_EXEMPT_CAPABILITY &&
           strcmp(g->exempt_cap, "CAP_SYSLOG") == 0);
  TH_CHECK(g && g->exempt == 1 && strcmp(g->exempt_names[0], "c_kptr") == 0);
  TH_CHECK(g && g->bypassed == 1 &&
           strcmp(g->bypassed_names[0], "c_kptr_setuid") == 0);

  g = hr_named_gate(&rep, "kernel.perf_event_paranoid");
  TH_CHECK(g && g->exempt == 1 && g->bypassed == 0 &&
           strcmp(g->exempt_cap, "CAP_PERFMON") == 0);

  g = hr_named_gate(&rep, "kernel.unprivileged_bpf_disabled");
  TH_CHECK(g && g->exempt == 1 && g->bypassed == 0 &&
           strcmp(g->exempt_cap, "CAP_BPF") == 0);

  /* The set-uid one is a bypass, so it is not among the exempt. */
  TH_CHECK(rep.exempt == 3);

  /* A gate with nothing left bypassing it reads as satisfied, and names what
   * its own check accepted. */
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "\xe2\x9c\x93  1 exempt: this account holds "
                              "CAP_PERFMON\n") != NULL); /* ✓ */
  TH_CHECK(strstr(render_cap, "1 exempt: this account holds CAP_BPF\n") !=
           NULL);
  TH_CHECK(strstr(render_cap, "1 bypassed; 1 exempt: this account holds "
                              "CAP_SYSLOG\n") != NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"exemption\": {\"kind\": \"capability\", "
                              "\"capability\": \"CAP_PERFMON\"}") != NULL);

  /* CAP_SYS_ADMIN alone lifts perf and bpf, whose checks accept it, and not
   * kptr_restrict, whose check does not. */
  hr_stage_vantage(1, 1ull << 21);
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "kernel.perf_event_paranoid");
  TH_CHECK(g && g->exempt == 1 && strcmp(g->exempt_cap, "CAP_SYS_ADMIN") == 0);
  g = hr_named_gate(&rep, "kernel.unprivileged_bpf_disabled");
  TH_CHECK(g && g->exempt == 1 && strcmp(g->exempt_cap, "CAP_SYS_ADMIN") == 0);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 2);

  /* kptr_restrict at 2 zeroes the pointer for everyone, so the capability
   * stops lifting it; perf and bpf lift at any active value. */
  hr_stage_vantage(1, (1ull << 34) | (1ull << 38));
  kasld_env.hardening.kptr_restrict = 2;
  kasld_env.hardening.perf_event_paranoid = 3;
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 2);
  g = hr_named_gate(&rep, "kernel.perf_event_paranoid");
  TH_CHECK(g && g->exempt == 1);
  kasld_env.hardening.kptr_restrict = 1;
  kasld_env.hardening.perf_event_paranoid = 2;

  /* Effective ids that differ from the real ones: %pK withholds the real
   * pointer from a CAP_SYSLOG holder, so kptr_restrict credits nothing, while
   * a gate whose check makes no such comparison is unaffected. */
  hr_stage_vantage(1, (1ull << 34) | (1ull << 38));
  kasld_env.vantage.uid = 1000;
  kasld_env.vantage.euid = 0;
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 2);
  g = hr_named_gate(&rep, "kernel.perf_event_paranoid");
  TH_CHECK(g && g->exempt == 1);

  /* An identity that was never read cannot be shown to pass that comparison. */
  hr_stage_vantage(1, 1ull << 34);
  kasld_env.vantage.have_ids = 0;
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 0);

  /* The same full set, held in a nested user namespace: the checks these
   * gates make resolve against the initial one, so none of it counts and every
   * gate reports a bypass. */
  hr_stage_vantage(1, (1ull << 34) | (1ull << 38) | (1ull << 39));
  kasld_env.vantage.userns = KASLD_USERNS_NESTED;
  stage_hardening_report(&rep);
  TH_CHECK(rep.exempt == 0);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 2);
  g = hr_named_gate(&rep, "kernel.perf_event_paranoid");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 1);
  g = hr_named_gate(&rep, "kernel.unprivileged_bpf_disabled");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 1);
  /* A namespace that could not be established is read the same way. */
  kasld_env.vantage.userns = KASLD_USERNS_UNKNOWN;
  stage_hardening_report(&rep);
  TH_CHECK(rep.exempt == 0);

  /* Holding nothing: every gate reports what it always did. */
  hr_stage_vantage(0, 0);
  stage_hardening_report(&rep);
  TH_CHECK(rep.exempt == 0);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 2);
  g = hr_named_gate(&rep, "kernel.perf_event_paranoid");
  TH_CHECK(g && g->exempt == 0 && g->bypassed == 1);

  set_render_mode(OUT_TEXT);
  hr_reset_state();
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.hardening.perf_event_paranoid = 0;
  kasld_env.hardening.unprivileged_bpf_disabled = 0;
}

/* A copy of the kernel log every account can read is flagged from any vantage
 * -- root included -- and whatever dmesg_restrict is set to, because the sysctl
 * does not govern it. It names only such copies, in table order, and silences
 * only the leaks this run read through it. Every format carries the same
 * action, and the JSON action opens the markdown bullet, as the fixture check
 * requires. */
static void test_hardening_world_log_suggestion(void) {
  int dm = hr_oracle_row("/var/log/dmesg");
  int kl = hr_oracle_row("/var/log/kern.log");
  int jv = hr_oracle_row("/var/log/journal");
  int ks = hr_oracle_row("/proc/kallsyms");
  struct hardening_report rep;

  TH_CHECK(dm >= 0 && kl >= 0 && jv >= 0 && ks >= 0);
  if (dm < 0 || kl < 0 || jv < 0 || ks < 0)
    return;
  hr_reset_state();
  kasld_env.hardening.dmesg_restrict = 1;
  struct component_log *c = hr_seed_comp("c_dmesg_file", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "fallback", "/var/log/dmesg");

  /* Readable copies, none by every account: nothing to flag. A readable
   * non-log source open to everyone is not a log copy. */
  hr_stage_vantage(1, 0);
  hr_set_reach(dm, ORACLE_ROUTE_GROUP, 0, 4);
  hr_set_reach(ks, ORACLE_ROUTE_WORLD, 1, 0);
  stage_hardening_report(&rep);
  TH_CHECK(rep.suggest_world_log == 0);

  /* Root, which reads the ring buffer itself, still sees kern.log open to
   * everyone: flagged, silencing nothing of this run's. */
  hr_stage_vantage(1, 1ull << 34);
  hr_set_reach(dm, ORACLE_ROUTE_SELF, 0, 0);
  hr_set_reach(kl, ORACLE_ROUTE_SELF, 1, 0);
  stage_hardening_report(&rep);
  TH_CHECK(rep.suggest_world_log == 1 && rep.n_world_log_copies == 1 &&
           strcmp(rep.world_log_copy[0], "/var/log/kern.log") == 0 &&
           rep.world_log_worth.silences == 0);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "Remove world read from kernel log copies  "
                              "[file_permissions]\n") != NULL);
  TH_CHECK(strstr(render_cap, "readable by any account: /var/log/kern.log\n") !=
           NULL);
  TH_CHECK(strstr(render_cap, "dmesg_restrict does not govern log files; set "
                              "each mode where the file is written\n") != NULL);
  TH_CHECK(strstr(render_cap, "read the log through it") == NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"impact\": 0,") != NULL);

  /* The run's own reads went through a world-readable fallback file, and the
   * journal is open too: both named, in table order, and the leak silenced. */
  hr_stage_vantage(1, 0);
  hr_set_reach(dm, ORACLE_ROUTE_WORLD, 1, 0);
  hr_set_reach(jv, ORACLE_ROUTE_WORLD, 1, 0);
  stage_hardening_report(&rep);
  TH_CHECK(rep.n_world_log_copies == 2 &&
           strcmp(rep.world_log_copy[0], "/var/log/dmesg") == 0 &&
           strcmp(rep.world_log_copy[1], "/var/log/journal") == 0 &&
           rep.world_log_worth.silences == 1);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "readable by any account: /var/log/dmesg, "
                              "/var/log/journal\n") != NULL);
  TH_CHECK(strstr(render_cap, "1 dmesg component read the log through it\n") !=
           NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"action\": \"Remove world read from kernel "
                              "log copies\"") != NULL);
  TH_CHECK(strstr(render_cap,
                  "\"detail\": \"readable by any account: "
                  "/var/log/dmesg, /var/log/journal; "
                  "dmesg_restrict does not govern log files; 1 "
                  "dmesg component read the log through it\"") != NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "- Remove world read from kernel log copies - "
                              "readable by any account: `/var/log/dmesg`, "
                              "`/var/log/journal`; ") != NULL);

  /* With the sysctl off the copy is still flagged: it is what would keep
   * turning it on from closing anything. */
  kasld_env.hardening.dmesg_restrict = 0;
  stage_hardening_report(&rep);
  TH_CHECK(rep.suggest_world_log == 1 && rep.world_log_worth.silences == 0);

  set_render_mode(OUT_TEXT);
  hr_reset_state();
}

/* The headline counts every leak that succeeded, and says how many of those
 * went through a privilege this account holds rather than past a defense --
 * calling them successes "against current defenses" would contradict the gate
 * row that credits them as exempt.
 *
 * The exempt figure is a share of that count, so it is drawn from the same
 * population: a detection component reports a fact rather than leaking an
 * address, is left out of the exposure, and must be left out of the share even
 * though the gate it declares does credit it. One is seeded here exempt, so a
 * figure summed over the gate's population instead reads one too many -- and
 * can exceed the successes outright where a detection component is the only
 * one a gate exempts.
 *
 * A vulnerability line opens its parenthesis with a space whether or not a CVE
 * precedes the fixed-in version. */
static void test_render_hardening_headline_and_vuln_lines(void) {
  struct component_log *c;

  hr_reset_state();
  kasld_env.hardening.dmesg_restrict = 1;
  c = hr_seed_comp("c_dmesg_file", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "bypass", "CAP_SYSLOG");
  hr_seed_meta(c, "fallback", "/var/log/dmesg");
  /* Exempt by the same gate, but no part of the exposure -- because it
   * discloses a fact rather than an address, which is what a shipped
   * detection component that leaks nothing looks like. */
  c = hr_seed_comp("c_detect", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "detection");
  hr_seed_meta(c, "discloses", "facts");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "bypass", "CAP_SYSLOG");
  hr_seed_meta(c, "fallback", "/var/log/dmesg");
  c = hr_seed_comp("c_vuln_bare", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "patch", "v6.1");
  c = hr_seed_comp("c_vuln_cve", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "cve", "CVE-2021-1234");
  hr_seed_meta(c, "patch", "v5.10");

  /* Both dmesg components are exempt: this account holds CAP_SYSLOG. */
  hr_stage_vantage(1, 1ull << 34);
  struct hardening_report rep;
  stage_hardening_report(&rep);
  /* Three successes in the exposure, of which one is exempt; the gate's own
   * row counts both components it exempted. */
  TH_CHECK(rep.succeeded == 3 && rep.total == 3 && rep.exempt == 1);
  const struct hr_gate *g = hr_dmesg_gate(&rep);
  TH_CHECK(g && g->exempt == 2 && g->bypassed == 0);

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap,
                  "3 of 3 leak techniques succeeded, 1 of them "
                  "through this account's own privileges.\n") != NULL);
  TH_CHECK(strstr(render_cap, "2 exempt: read the ring buffer with "
                              "CAP_SYSLOG\n") != NULL);
  TH_CHECK(strstr(render_cap, "against current defenses") == NULL);
  TH_CHECK(strstr(render_cap, "    c_vuln_bare (fixed v6.1)\n") != NULL);
  TH_CHECK(strstr(render_cap,
                  "    c_vuln_cve (CVE-2021-1234, fixed v5.10)\n") != NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap,
                  "**3 of 3** leak techniques succeeded, 1 of them "
                  "through this account's own privileges.\n") != NULL);
  TH_CHECK(strstr(render_cap, "- c_vuln_bare (fixed v6.1)\n") != NULL);
  TH_CHECK(strstr(render_cap, "- c_vuln_cve (CVE-2021-1234, fixed v5.10)\n") !=
           NULL);

  /* Nothing exempt: every success got past a defense, as the headline says. */
  hr_stage_vantage(0, 0);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, " leak techniques succeeded against current "
                              "defenses.\n") != NULL);
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "** leak techniques succeeded against current "
                              "defenses.\n") != NULL);

  set_render_mode(OUT_TEXT);
  hr_reset_state();
}

/* Projected posture, leave-one-out framing. The stand-in reports a posture
 * whose entropy grows with the exclude-set size, so the current / ceiling /
 * leave-one-out re-resolutions can be exercised without the resolver. Seeds
 * three suggestion sources, each silencing exactly one component: an inactive
 * sysctl gate, the lockdown suggestion (a succeeded no-fallback lockdown leak),
 * and the world-readable-log suggestion (a succeeded dmesg leak that read a
 * copy every account can read). Checks the report fields, the ceiling union,
 * the per-suggestion forfeit, each renderer's output — and that the default
 * (unavailable) stub suppresses every projected row. */
static void test_hardening_projection(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  kasld_env.hardening.kptr_restrict = 1; /* active   — not a suggestion */
  /* active, but fallback bypass -> suggestion */
  kasld_env.hardening.dmesg_restrict = 1;
  kasld_env.hardening.perf_event_paranoid =
      0; /* inactive (threshold 2) — a gate suggestion */
  /* inactive -> lockdown suggestion */
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;

  struct component_log *c = hr_seed_comp("c_perf_leak", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");
  hr_seed_meta(c, "discloses", "virtual");
  /* No fallback, so enabling the gate silences it: gate exclude-set size 1. */

  c = hr_seed_comp("c_lockdown_leak", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "lockdown", "yes");
  hr_seed_meta(c, "discloses", "virtual");
  /* No fallback, so enabling lockdown silences it: lockdown set size 1. */

  c = hr_seed_comp("c_dmesg_fallback", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");
  hr_seed_meta(c, "fallback", "yes");
  /* The ring buffer refuses this account (no capability), and the fallback
   * file is readable by every account: removing world read silences it, set
   * size 1. */
  memset(&kasld_env.vantage, 0, sizeof kasld_env.vantage);
  kasld_env.vantage.selinux = SELINUX_PERMISSIVE;
  kasld_env.vantage.have_caps = 1;
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    snprintf(kasld_env.vantage.oracle_path[i],
             sizeof kasld_env.vantage.oracle_path[i], "%s",
             kasld_oracles[i].path);
    if (strcmp(kasld_oracles[i].path, "/var/log/dmesg") == 0) {
      kasld_env.vantage.oracle_access[i] = ORACLE_READABLE;
      kasld_env.vantage.oracle_reach[i].route = ORACLE_ROUTE_WORLD;
      kasld_env.vantage.oracle_reach[i].world = 1;
    }
  }

  test_projection = 1;

  struct hardening_report rep;
  stage_hardening_report(&rep);

  /* Current posture (stub: 4 + 0 excluded). Ceiling excludes the union of the
   * three size-1 silenced sets (stub: 4 + 3 = 7). Each suggestion's
   * leave-one-out excludes the union minus its own set = 2 (stub: 4 + 2 = 6),
   * so each forfeits 7 - 6 = 1 bit. */
  TH_CHECK(rep.has_projection == 1);
  TH_CHECK(rep.cur_vbits == 4);
  TH_CHECK(rep.all_impact == 3 && rep.all_vbits == 7);
  TH_CHECK(rep.n_gate_suggestions == 1);
  TH_CHECK(rep.suggest_lockdown && rep.suggest_world_log);
  const struct hr_worth *const worths[] = {&rep.gate_suggestions[0].worth,
                                           &rep.lockdown_worth,
                                           &rep.world_log_worth};
  for (size_t i = 0; i < sizeof worths / sizeof worths[0]; i++)
    TH_CHECK(worths[i]->has_projection == 1 && worths[i]->silences == 1 &&
             worths[i]->skip_vbits == 6 && worths[i]->forfeit_vbits == 1);

  /* Text: the current-vs-hardened anchor + a load-bearing verdict per
   * suggestion (each forfeits 1 bit). */
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap,
                  "base recoverable: 4 bits now \xe2\x86\x92 7 bits") != NULL);
  TH_CHECK(strstr(render_cap,
                  "load-bearing - omitting forfeits 1 virtual bits") != NULL);

  /* JSON: each suggestion carries silences + the leave-one-out projection;
   * top-level projected_posture reports current and the all-applied ceiling. */
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"silences\": 1") != NULL);
  TH_CHECK(strstr(render_cap, "\"virt_base_entropy_forfeited\": 1") != NULL);
  TH_CHECK(strstr(render_cap, "\"projected_posture\"") != NULL);

  /* Markdown: the inline load-bearing verdict on the suggestion bullets, plus
   * each suggestion's enforcement surface as a trailing [`lever`] tag — the
   * three suggestions here sit on three distinct levers. */
  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap,
                  "load-bearing - omitting forfeits 1 virtual bits") != NULL);
  TH_CHECK(strstr(render_cap, "[`sysctl`]") != NULL);
  TH_CHECK(strstr(render_cap, "[`lsm`]") != NULL);
  TH_CHECK(strstr(render_cap, "[`file_permissions`]") != NULL);

  /* Suppressed path: the default (unavailable) stub drops every projected row.
   */
  test_projection = 0;
  stage_hardening_report(&rep);
  TH_CHECK(rep.has_projection == 0 && rep.lockdown_worth.has_projection == 0 &&
           rep.world_log_worth.has_projection == 0);
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "load-bearing") == NULL &&
           strstr(render_cap, "base recoverable") == NULL);
  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "projected_posture") == NULL);

  set_render_mode(OUT_TEXT);
  kasld_env.hardening.perf_event_paranoid = 0;
  kasld_env.hardening.dmesg_restrict = 0;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* Projected posture on a base that is never recoverable (the fully-hardened
 * host). The constant stand-in (test_projection == 2) reports the same
 * entropy regardless of exclusions, so every suggestion silences a real leak
 * yet forfeits 0 guaranteed bits — the "speculative window only" verdict,
 * matching the "guaranteed base already at N bits" anchor. */
static void test_hardening_projection_no_exposure(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  kasld_env.hardening.kptr_restrict = 1;
  kasld_env.hardening.dmesg_restrict = 1;
  kasld_env.hardening.perf_event_paranoid = 2;
  /* inactive -> lockdown suggestion */
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;

  struct component_log *c = hr_seed_comp("c_lockdown_leak", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "lockdown", "yes");
  hr_seed_meta(c, "discloses", "virtual");

  test_projection = 2;

  struct hardening_report rep;
  stage_hardening_report(&rep);

  /* Constant stub: current == ceiling == 9, so no recoverable exposure; the
   * lockdown suggestion silences its leak but forfeits nothing. */
  TH_CHECK(rep.has_projection && rep.cur_vbits == 9 && rep.all_vbits == 9);
  TH_CHECK(rep.suggest_lockdown && rep.lockdown_worth.has_projection &&
           rep.lockdown_worth.silences == 1 &&
           rep.lockdown_worth.skip_vbits == 9 &&
           rep.lockdown_worth.forfeit_vbits == 0);

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "guaranteed base already at 9 bits") != NULL);
  TH_CHECK(strstr(render_cap, "speculative window only, no guaranteed bits") !=
           NULL);
  TH_CHECK(strstr(render_cap, "load-bearing") == NULL);

  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "speculative window only (no guaranteed bits)") !=
           NULL);

  test_projection = 0;
  set_render_mode(OUT_TEXT);
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* Projected posture with a recoverable base pinned by ONE leak, plus a second,
 * redundant leak. The set-membership stand-in (test_projection == 3) makes
 * the base recoverable (9 bits) only when "c_critical" is silenced. So the gate
 * that silences it is load-bearing (forfeits all 9), while the gate that
 * silences the redundant leak forfeits 0 despite silencing a real leak — the
 * "not required (the rest reach the same posture)" verdict, distinct from
 * speculative-only because the base IS recoverable. */
static void test_hardening_projection_redundant(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  /* inactive -> a suggestion (redundant leak) */
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.hardening.dmesg_restrict = 1; /* active */
  /* inactive -> a suggestion (critical leak) */
  kasld_env.hardening.perf_event_paranoid = 0;
  /* active: no lockdown suggestion */
  kasld_env.hardening.lockdown = LOCKDOWN_INTEGRITY;

  struct component_log *c = hr_seed_comp("c_critical", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");
  hr_seed_meta(c, "discloses", "virtual");

  c = hr_seed_comp("c_redundant", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");
  hr_seed_meta(c, "discloses", "virtual");

  /* A gate that governs a component which did NOT succeed: it becomes a
   * suggestion (impact > 0) but silences nothing -> the "no base-leak" verdict.
   */
  kasld_env.hardening.unprivileged_bpf_disabled = 0; /* inactive */
  c = hr_seed_comp("c_bpf_denied", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "unprivileged_bpf_disabled>=1");
  hr_seed_meta(c, "discloses", "virtual");

  test_projection = 3;

  struct hardening_report rep;
  stage_hardening_report(&rep);

  /* Base recoverable (stub: 0 with c_critical present, 9 once excluded). */
  TH_CHECK(rep.has_projection && rep.cur_vbits == 0 && rep.all_vbits == 9);
  const struct hr_suggestion *crit = NULL, *redu = NULL;
  for (int i = 0; i < rep.n_gate_suggestions; i++) {
    if (strcmp(rep.gate_suggestions[i].display, "kernel.perf_event_paranoid") ==
        0)
      crit = &rep.gate_suggestions[i];
    else if (strcmp(rep.gate_suggestions[i].display, "kernel.kptr_restrict") ==
             0)
      redu = &rep.gate_suggestions[i];
  }
  TH_CHECK(crit && redu);
  /* Critical gate: leave-one-out keeps c_critical in -> 0 bits -> forfeits 9.
   */
  TH_CHECK(crit->worth.silences == 1 && crit->worth.skip_vbits == 0 &&
           crit->worth.forfeit_vbits == 9);
  /* Redundant gate: leave-one-out still excludes c_critical -> 9 bits -> 0. */
  TH_CHECK(redu->worth.silences == 1 && redu->worth.skip_vbits == 9 &&
           redu->worth.forfeit_vbits == 0);
  /* Suggestions are ranked by forfeit, so the critical gate (forfeits 9) sorts
   * ahead of the redundant one (forfeits 0), regardless of gate-table order. */
  TH_CHECK(&rep.gate_suggestions[0] == crit);
  /* The bpf gate governs a denied component, so it silences nothing. */
  const struct hr_suggestion *none = NULL;
  for (int i = 0; i < rep.n_gate_suggestions; i++)
    if (strcmp(rep.gate_suggestions[i].display,
               "kernel.unprivileged_bpf_disabled") == 0)
      none = &rep.gate_suggestions[i];
  TH_CHECK(none && none->worth.silences == 0);

  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap,
                  "base recoverable: 0 bits now \xe2\x86\x92 9 bits") != NULL);
  TH_CHECK(strstr(render_cap,
                  "load-bearing - omitting forfeits 9 virtual bits") != NULL);
  TH_CHECK(strstr(render_cap,
                  "not required (the rest reach the same posture)") != NULL);
  TH_CHECK(strstr(render_cap, "no base-leak behind this - recovers "
                              "nothing") != NULL);

  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap,
                  "not required - the rest reach the same posture") != NULL);

  test_projection = 0;
  set_render_mode(OUT_TEXT);
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.hardening.dmesg_restrict = 0;
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;
  kasld_env.hardening.unprivileged_bpf_disabled = KASLD_SYSCTL_UNREAD;
  memset(&kasld_env.vantage, 0, sizeof kasld_env.vantage);
  kasld_env.vantage.selinux = SELINUX_PERMISSIVE;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* An axis the engine could not count. quantity_slots returns 0 both for "no
 * candidate survives" and for a window it cannot put a grid on, and the
 * projection used to fold that onto 0 bits -- which the advisor states as a
 * base pinned exactly, the strongest claim it can make, from the least
 * evidence. The uncounted stand-in (test_projection == 4) makes the
 * projection available while neither axis carries a figure, so the anchor line
 * is withheld and json emits null rather than a number no reader can tell from
 * a pin. */
static void test_hardening_projection_uncounted(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  kasld_env.hardening.kptr_restrict = 1;
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;

  struct component_log *c = hr_seed_comp("c_lockdown_leak", OUTCOME_SUCCESS);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "lockdown", "yes");
  hr_seed_meta(c, "discloses", "virtual");

  test_projection = 4;

  struct hardening_report rep;
  stage_hardening_report(&rep);

  /* Available, but neither axis states a figure. */
  TH_CHECK(rep.has_projection);
  TH_CHECK(!KASLD_POSTURE_BITS_KNOWN(rep.cur_vbits));
  TH_CHECK(!KASLD_POSTURE_BITS_KNOWN(rep.cur_pbits));
  TH_CHECK(!KASLD_POSTURE_BITS_KNOWN(rep.all_vbits));
  TH_CHECK(!KASLD_POSTURE_BITS_KNOWN(rep.all_pbits));
  /* What is left off an unknown is unknown. */
  TH_CHECK(rep.lockdown_worth.has_projection &&
           !KASLD_POSTURE_BITS_KNOWN(rep.lockdown_worth.forfeit_vbits) &&
           !KASLD_POSTURE_BITS_KNOWN(rep.lockdown_worth.forfeit_pbits));

  /* Neither anchor is printed: an uncounted axis is withheld exactly as an
   * unavailable projection is, and in particular is never stated as 0 bits. */
  set_render_mode(OUT_TEXT);
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "base recoverable") == NULL);
  TH_CHECK(strstr(render_cap, "guaranteed base already at") == NULL);
  TH_CHECK(strstr(render_cap, "0 bits") == NULL);
  /* An uncounted axis forfeits nothing that can be shown, so no suggestion is
   * ranked load-bearing off the sentinel. */
  TH_CHECK(strstr(render_cap, "load-bearing") == NULL);

  set_render_mode(OUT_MARKDOWN);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "Base recoverable") == NULL);
  TH_CHECK(strstr(render_cap, "Guaranteed base already at") == NULL);

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "\"virt_base_entropy_bits\": null") != NULL);
  TH_CHECK(strstr(render_cap, "\"phys_base_entropy_bits\": null") != NULL);
  TH_CHECK(strstr(render_cap, "\"virt_base_entropy_bits\": 0") == NULL);
  TH_CHECK(strstr(render_cap, "\"phys_base_entropy_bits\": 0") == NULL);

  test_projection = 0;
  set_render_mode(OUT_TEXT);
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* A setting at its blocking level whose component ran and found nothing: a
 * source that opens and yields no address. The row counts the component as one
 * it gates, and as neither blocked nor a bypass; and a setting already in force
 * is not offered as available hardening. */
static void test_render_hardening_active_gate_without_a_denial(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  /* The other settings unread, so only this one can have a row. */
  kasld_env.hardening.kptr_restrict = 1;
  kasld_env.hardening.dmesg_restrict = KASLD_SYSCTL_UNREAD;
  kasld_env.hardening.perf_event_paranoid = KASLD_SYSCTL_UNREAD;
  kasld_env.hardening.lockdown = LOCKDOWN_NONE;

  struct component_log *c = hr_seed_comp("c_pk_leak", OUTCOME_NO_RESULT);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");

  struct hardening_report rep;
  stage_hardening_report(&rep);

  TH_CHECK(rep.total == 1 && rep.succeeded == 0);
  TH_CHECK(rep.n_gates == 1);
  const struct hr_gate *g = &rep.gates[0];
  TH_CHECK(strcmp(g->display, "kernel.kptr_restrict") == 0);
  TH_CHECK(strcmp(g->surface, "sysctl") == 0);
  TH_CHECK(g->active && g->value == 1);
  TH_CHECK(g->gated == 1 && strcmp(g->gated_names[0], "c_pk_leak") == 0);
  TH_CHECK(g->blocked == 0 && g->bypassed == 0);
  TH_CHECK(rep.n_gate_suggestions == 0);

  kasld_env.hardening.kptr_restrict = KASLD_SYSCTL_UNREAD;
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
}

/* Every gate entry must name both the group and what it gates: an entry with a
 * name but no consequence tells a reader nothing they could act on. */
static void test_group_gate_table_is_complete(void) {
  for (int i = 0; i < KASLD_N_GROUP_GATES; i++) {
    TH_CHECK(kasld_group_gates[i].name != NULL);
    TH_CHECK(kasld_group_gates[i].name[0] != '\0');
    TH_CHECK(kasld_group_gates[i].gates != NULL);
    TH_CHECK(kasld_group_gates[i].gates[0] != '\0');
  }
  /* readproc is the load-bearing one: without it a hidepid /proc hides every
   * other task, which silences a whole class of components. */
  int seen = 0;
  for (int i = 0; i < KASLD_N_GROUP_GATES; i++)
    if (kasld_group_gates[i].gid == 3009)
      seen = 1;
  TH_CHECK(seen);
}

/* A held gid names a gate only where the gid's RESOLVED name agrees with the
 * table's.
 *
 * The Android ids live in the range a distro hands to its first user accounts,
 * so gid 1001 is `radio` on a device and somebody's login group on a
 * workstation. The name kasld reports comes from the analysed tree's
 * /etc/group, falling back to the table only where nothing named the gid --
 * which is why an Android tree, whose /etc/group is empty, still resolves 1001
 * to `radio`. The JSON once matched on the gid alone and asserted `radio` for a
 * group the readout beside it was calling `user`. */
static void test_vantage_group_gate_needs_the_resolved_name(void) {
  struct summary s;
  set_rich_render_state(&s);
  struct kasld_vantage *v = &kasld_env.vantage;
  memset(v, 0, sizeof(*v));
  v->have_ids = 1;
  v->ngroups = 3;
  v->groups[0] = 4;    /* adm, named by every distro tree */
  v->groups[1] = 1001; /* radio on Android; a user's own group on a distro */
  v->groups[2] = 3012; /* readtracefs, unnamed outside Android */
  snprintf(v->group_names[0], sizeof(v->group_names[0]), "adm");
  snprintf(v->group_names[1], sizeof(v->group_names[1]), "user");
  /* Unnamed by the tree: the gate table is what named it, as on Android. */
  snprintf(v->group_names[2], sizeof(v->group_names[2]), "readtracefs");

  set_render_mode(OUT_JSON);
  capture_stdout(wrap_render_summary, &s);
  set_render_mode(OUT_TEXT);

  /* The two the tree agrees with are claimed. */
  TH_CHECK(strstr(render_cap, "\"gid\": 4, \"name\": \"adm\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"gid\": 3012, \"name\": \"readtracefs\"") !=
           NULL);
  /* The one it does not is claimed by neither the gid nor the Android prose. */
  TH_CHECK(strstr(render_cap, "\"gid\": 1001") == NULL);
  TH_CHECK(strstr(render_cap, "radio") == NULL);

  memset(v, 0, sizeof(*v));
  reset_comp_logs();
  stage_likely_reset();
}

/* The MAC posture helpers. Two honesty rules are load-bearing: an unreadable
 * LSM is reported as unknown and never as absent, and a policy that only logs
 * is not confinement. */
static void test_vantage_mac_posture_helpers(void) {
  struct kasld_vantage v;
  char buf[224];

  /* Nothing observable: "unknown", not "none". */
  memset(&v, 0, sizeof(v));
  v.selinux = SELINUX_UNAVAILABLE;
  TH_CHECK(!kasld_vantage_mac_enforcing(&v));
  TH_CHECK(strcmp(kasld_vantage_lsm_str(&v, buf, sizeof(buf)), "unknown") == 0);

  /* SELinux enforcing, securityfs unreadable (the Android shape). */
  v.selinux = SELINUX_ENFORCING;
  snprintf(v.sec_context, sizeof(v.sec_context), "u:r:shell:s0");
  TH_CHECK(kasld_vantage_mac_enforcing(&v));
  TH_CHECK(kasld_vantage_confined(&v));
  TH_CHECK(strcmp(kasld_vantage_lsm_str(&v, buf, sizeof(buf)),
                  "selinux (enforcing)") == 0);

  /* Permissive logs but does not deny, so it is not confinement. */
  v.selinux = SELINUX_PERMISSIVE;
  TH_CHECK(!kasld_vantage_mac_enforcing(&v));
  TH_CHECK(strcmp(kasld_vantage_lsm_str(&v, buf, sizeof(buf)),
                  "selinux (permissive)") == 0);

  /* AppArmor: the mode is carried in the context, and only enforce denies. */
  memset(&v, 0, sizeof(v));
  v.selinux = SELINUX_UNAVAILABLE;
  snprintf(v.lsm_list, sizeof(v.lsm_list), "capability,yama,apparmor");
  snprintf(v.sec_context, sizeof(v.sec_context), "firefox (unconfined)");
  TH_CHECK(!kasld_vantage_mac_enforcing(&v));
  snprintf(v.sec_context, sizeof(v.sec_context), "firefox (complain)");
  TH_CHECK(!kasld_vantage_mac_enforcing(&v));
  snprintf(v.sec_context, sizeof(v.sec_context), "firefox (enforce)");
  TH_CHECK(kasld_vantage_mac_enforcing(&v));
  TH_CHECK(strcmp(kasld_vantage_lsm_str(&v, buf, sizeof(buf)),
                  "capability,yama,apparmor") == 0);
}

/* Which denials a MAC policy may be credited with. The rule is narrow: the
 * component must declare at least one sysctl knob, and every knob
 * it declares must be observably not-blocking — either read and below its
 * threshold, or refused (these files are world-readable, so a refusal is the
 * policy itself and not file permissions). A component declaring no knob is
 * never attributed, which is what keeps ordinary DAC denials out. */
static void test_hardening_mac_attribution_scope(void) {
  reset_comp_logs();
  stage_likely_reset();
  struct component_log *c = hr_seed_comp("c_gated", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");

  /* readable and permissive => attributable */
  kasld_env.hardening.dmesg_restrict = 0;
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, c) == 1);

  /* the knob was blocking => it explains it */
  kasld_env.hardening.dmesg_restrict = 1;
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, c) == 0);

  /* Absent => unexplained, so attribute nothing. */
  kasld_env.hardening.dmesg_restrict = KASLD_SYSCTL_UNREAD;
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, c) == 0);

  /* A negative value that is a real SETTING, not an unread marker, is a knob
   * that was read and found permissive — so it does not explain the denial and
   * something else must. perf_event_paranoid reports -1 for "unrestricted";
   * treating that as unread would silently withdraw the attribution on exactly
   * the hosts where perf is wide open and the denial therefore came from
   * somewhere else. */
  struct component_log *pp =
      hr_seed_comp("c_perf_permissive", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(pp, "method", "parsed");
  hr_seed_meta(pp, "sysctl", "perf_event_paranoid>=2");
  kasld_env.hardening.perf_event_paranoid = -1;
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, pp) == 1);
  kasld_env.hardening.perf_event_paranoid = KASLD_SYSCTL_UNREAD;
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, pp) == 0);

  /* refused => policy is acting */
  kasld_env.hardening.dmesg_restrict = KASLD_SYSCTL_DENIED;
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, c) == 1);

  /* No declared knob: nothing is known about what should have gated it, so it
   * stays unattributed however the denial arose. */
  reset_comp_logs();
  stage_likely_reset();
  struct component_log *u = hr_seed_comp("c_ungated", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(u, "method", "parsed");
  TH_CHECK(declared_sysctl_gates_permit(&kasld_env.hardening, u) == 0);

  kasld_env.hardening.dmesg_restrict = 0;
  reset_comp_logs();
  stage_likely_reset();
}

/* The full attribution predicate. A denial is credited to the policy only when
 * the policy is enforcing, no declared knob accounts for it, and seccomp — the
 * more specific mechanism — has not already claimed it. */
static void test_hardening_mac_blocked_predicate(void) {
  reset_comp_logs();
  stage_likely_reset();
  struct kasld_environment env;
  memset(&env, 0, sizeof(env));
  env.vantage.selinux = SELINUX_ENFORCING;
  env.hardening.perf_event_paranoid = -1;

  struct component_log *c = hr_seed_comp("c_gated", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "sysctl", "dmesg_restrict>=1");

  TH_CHECK(mac_blocked(c, &env) == 1);

  /* Not enforcing: a permissive policy logs, it does not deny. */
  env.vantage.selinux = SELINUX_PERMISSIVE;
  TH_CHECK(mac_blocked(c, &env) == 0);
  env.vantage.selinux = SELINUX_ENFORCING;

  /* A component that ran or found nothing is not a denial to attribute. */
  c->outcome = OUTCOME_SUCCESS;
  TH_CHECK(mac_blocked(c, &env) == 0);
  c->outcome = OUTCOME_NO_RESULT;
  TH_CHECK(mac_blocked(c, &env) == 0);
  c->outcome = OUTCOME_ACCESS_DENIED;

  /* The knob was blocking, so it — not the policy — explains the denial. */
  env.hardening.dmesg_restrict = 1;
  TH_CHECK(mac_blocked(c, &env) == 0);
  env.hardening.dmesg_restrict = 0;

  /* seccomp wins the tie for a perf denial it can account for. */
  reset_comp_logs();
  stage_likely_reset();
  struct component_log *p = hr_seed_comp("c_perf", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(p, "method", "parsed");
  hr_seed_meta(p, "sysctl", "perf_event_paranoid>=2");
  env.hardening.perf_event_paranoid = 0;
  env.vantage.seccomp = 2;
  TH_CHECK(mac_blocked(p, &env) == 0); /* host paranoid 0 < 2 => seccomp's */
  env.vantage.seccomp = 0;
  TH_CHECK(mac_blocked(p, &env) == 1); /* no filter => the policy's */

  reset_comp_logs();
  stage_likely_reset();
}

/* Every row at once: each setting with a component it gates, a syscall filter
 * and an enforcing policy. The policy's row is built last, so it is the one a
 * list too short for them all would lose, and the denials it accounts for would
 * be left with no explanation. The settings are permissive and the filter takes
 * the perf denial, which leaves three to the policy. */
static void test_hardening_holds_every_defense_row(void) {
  static const struct {
    const char *name, *gate;
  } seed[] = {
      {"c_kptr", "kptr_restrict>=1"},
      {"c_dmesg", "dmesg_restrict>=1"},
      {"c_perf", "perf_event_paranoid>=2"},
      {"c_bpf", "unprivileged_bpf_disabled>=1"},
  };
  hr_reset_state();
  kasld_env.hardening.unprivileged_bpf_disabled = 0;
  kasld_env.vantage.seccomp = 2; /* filter */
  kasld_env.vantage.selinux = SELINUX_ENFORCING;
  for (size_t i = 0; i < sizeof(seed) / sizeof(seed[0]); i++) {
    struct component_log *c = hr_seed_comp(seed[i].name, OUTCOME_ACCESS_DENIED);
    hr_seed_meta(c, "method", "parsed");
    hr_seed_meta(c, "sysctl", seed[i].gate);
  }

  struct hardening_report rep;
  stage_hardening_report(&rep);
  TH_CHECK(rep.n_gates == ngates + HR_POLICY_GATES);
  for (int g = 0; g < ngates; g++)
    TH_CHECK(hr_named_gate(&rep, gates[g].display) != NULL);

  const struct hr_gate *f = hr_named_gate(&rep, "seccomp syscall filter");
  TH_CHECK(f && f->blocked == 1 && strcmp(f->blocked_names[0], "c_perf") == 0);
  const struct hr_gate *m = hr_named_gate(&rep, "SELinux policy");
  TH_CHECK(m && m->blocked == 3);
  /* By name: a component's slot, and so its place in the row, is not the order
   * it was seeded in. */
  int accounted = 0;
  for (int i = 0; m && i < m->blocked; i++)
    accounted += strcmp(m->blocked_names[i], "c_kptr") == 0 ||
                 strcmp(m->blocked_names[i], "c_dmesg") == 0 ||
                 strcmp(m->blocked_names[i], "c_bpf") == 0;
  TH_CHECK(accounted == 3);

  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "SELinux policy") != NULL);
  capture_stdout(wrap_render_hardening_json, NULL);
  TH_CHECK(strstr(render_cap, "SELinux policy") != NULL);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "SELinux policy") != NULL);

  hr_reset_state();
  kasld_env.hardening.unprivileged_bpf_disabled = KASLD_SYSCTL_UNREAD;
}

/* Seed `n` components named `<stem>_<i>`, each ending in `oc`, and return the
 * slot of the first. A test that needs a crowd starts from an empty discovery
 * table and leaves an empty one, so it takes no slot from the others. */
static int hr_seed_crowd(const char *stem, int n, enum component_outcome oc) {
  const int first = num_components;
  for (int i = 0; i < n; i++) {
    char name[32];
    snprintf(name, sizeof(name), "%s_%d", stem, i);
    hr_seed_meta(hr_seed_comp(name, oc), "method", "parsed");
  }
  return first;
}

static void hr_crowd_meta(int first, int n, const char *k, const char *v) {
  for (int i = first; i < first + n; i++)
    hr_seed_meta(&comp_logs[i], k, v);
}

/* The assessment lists every component a statement covers. One left out would
 * make a count too low, drop a name a reader greps for, and leave its leak in
 * the posture that is meant to be without it. The crowd is larger than the
 * whole set in the tree. */
static void test_hardening_lists_hold_every_component(void) {
  enum { N = 140 };
  static struct hardening_report rep;
  hr_reset_state();
  num_components = 0;
  kasld_env.hardening.kptr_restrict = 1;
  kasld_env.vantage.seccomp = 2;

  /* Past an active kptr_restrict, with a CVE, six options and a hardware
   * requirement each. */
  const int leaky = hr_seed_crowd("leaky", N, OUTCOME_SUCCESS);
  hr_crowd_meta(leaky, N, "discloses", "virtual");
  hr_crowd_meta(leaky, N, "sysctl", "kptr_restrict>=1");
  hr_crowd_meta(leaky, N, "bypass", "CAP_SYSLOG");
  hr_crowd_meta(leaky, N, "cve", "CVE-2021-1234");
  hr_crowd_meta(leaky, N, "hardware", "KPTI");
  for (int i = 0; i < 6; i++)
    hr_crowd_meta(leaky, N, "config", "CONFIG_FOO");

  /* Denied, by kptr_restrict and by the syscall filter, and each names the
   * control that stopped it. */
  const int denied = hr_seed_crowd("denied", N, OUTCOME_ACCESS_DENIED);
  hr_crowd_meta(denied, N, "discloses", "virtual");
  hr_crowd_meta(denied, N, "sysctl", "kptr_restrict>=1");
  hr_crowd_meta(denied, N, "sysctl", "perf_event_paranoid>=2");
  for (int i = denied; i < denied + N; i++) {
    comp_logs[i].disposition.category = DISP_MITIGATION;
    snprintf(comp_logs[i].disposition.gate, DISP_GATE_LEN, "kpti");
  }

  /* Nothing is known to stop these. */
  const int open = hr_seed_crowd("open", N, OUTCOME_SUCCESS);
  hr_crowd_meta(open, N, "discloses", "virtual");

  stage_hardening_report(&rep);
  const struct hr_gate *g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->gated == 2 * N &&
           strcmp(g->gated_names[2 * N - 1], "denied_139") == 0);
  TH_CHECK(g && g->blocked == N &&
           strcmp(g->blocked_names[N - 1], "denied_139") == 0);
  TH_CHECK(g && g->bypassed == N &&
           strcmp(g->bypassed_names[N - 1], "leaky_139") == 0);
  TH_CHECK(g && g->n_silenced == N &&
           strcmp(g->silenced_names[N - 1], "leaky_139") == 0);
  g = hr_named_gate(&rep, "seccomp syscall filter");
  TH_CHECK(g && g->gated == N && g->blocked == N &&
           strcmp(g->blocked_names[N - 1], "denied_139") == 0);

  TH_CHECK(rep.vuln_succeeded == N &&
           strcmp(rep.vulns[N - 1].name, "leaky_139") == 0);
  TH_CHECK(rep.n_surface == 6 * N &&
           strcmp(rep.surface[6 * N - 1].name, "leaky_139") == 0);
  TH_CHECK(rep.n_hw == N && rep.hw_succeeded == N &&
           strcmp(rep.hw[N - 1].name, "leaky_139") == 0);
  TH_CHECK(rep.n_nomit == N && strcmp(rep.nomit[N - 1].name, "open_139") == 0);
  TH_CHECK(rep.n_confirmed == N &&
           strcmp(rep.confirmed[N - 1].component, "denied_139") == 0);

  /* The formats print what the lists hold. */
  capture_stdout(wrap_render_hardening_text, NULL);
  TH_CHECK(strstr(render_cap, "    leaky_139 (CVE-2021-1234)\n") != NULL);
  TH_CHECK(strstr(render_cap, "    open_139\n") != NULL);
  capture_stdout(wrap_render_hardening_markdown, NULL);
  TH_CHECK(strstr(render_cap, "- leaky_139 (CVE-2021-1234)\n") != NULL);
  TH_CHECK(strstr(render_cap, "| open_139 | ") != NULL);

  /* Holding the capability the same leaks declare: exempt, every one. */
  hr_stage_vantage(1, 1ull << 34);
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->exempt == N && g->bypassed == 0 &&
           strcmp(g->exempt_names[N - 1], "leaky_139") == 0);

  /* No declared setting explains the same denials, so the policy does. */
  hr_reset_state();
  num_components = 0;
  kasld_env.vantage.selinux = SELINUX_ENFORCING;
  const int policy = hr_seed_crowd("policy", N, OUTCOME_ACCESS_DENIED);
  hr_crowd_meta(policy, N, "sysctl", "kptr_restrict>=1");
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "SELinux policy");
  TH_CHECK(g && g->gated == N && g->blocked == N &&
           strcmp(g->blocked_names[N - 1], "policy_139") == 0);

  hr_reset_state();
  num_components = 0;
}

/* The posture with every suggestion applied leaves out each leak once, however
 * many of the suggestions silence it. The overlap is large enough that counting
 * a leak once per suggestion would exceed the most components a run can hold,
 * and the last leak is one only the last suggestion silences. */
static void test_hardening_projection_counts_a_leak_once(void) {
  static struct hardening_report rep;
  static const char *const settings[] = {
      "dmesg_restrict>=1", "kptr_restrict>=1", "perf_event_paranoid>=2",
      "unprivileged_bpf_disabled>=1"};
  enum {
    N_SETTINGS = sizeof(settings) / sizeof(settings[0]),
    /* Each is silenced by every setting and by lockdown. */
    N = MAX_COMPONENTS / (N_SETTINGS + 1) + 1
  };

  hr_reset_state();
  num_components = 0;
  const int bpf = kasld_env.hardening.unprivileged_bpf_disabled;
  kasld_env.hardening.unprivileged_bpf_disabled = 0;
  const int many = hr_seed_crowd("many", N, OUTCOME_SUCCESS);
  hr_crowd_meta(many, N, "discloses", "virtual");
  for (int i = 0; i < N_SETTINGS; i++)
    hr_crowd_meta(many, N, "sysctl", settings[i]);
  hr_crowd_meta(many, N, "lockdown", "confidentiality");
  struct component_log *last = hr_seed_comp("lockdown_only", OUTCOME_SUCCESS);
  hr_seed_meta(last, "method", "parsed");
  hr_seed_meta(last, "discloses", "virtual");
  hr_seed_meta(last, "lockdown", "confidentiality");

  test_projection = 1; /* 4 bits, and one for each component left out */
  stage_hardening_report(&rep);
  test_projection = 0;
  TH_CHECK(rep.n_gate_suggestions == N_SETTINGS);
  TH_CHECK(rep.lockdown_worth.silences == N + 1);
  TH_CHECK(rep.all_impact == N + 1);
  TH_CHECK(rep.all_vbits == 4 + N + 1);
  for (int i = 0; i < rep.n_gate_suggestions; i++)
    TH_CHECK(rep.gate_suggestions[i].worth.silences == N &&
             rep.gate_suggestions[i].worth.skip_vbits == 4 + 1);
  TH_CHECK(rep.lockdown_worth.skip_vbits == 4);

  kasld_env.hardening.unprivileged_bpf_disabled = bpf;
  hr_reset_state();
  num_components = 0;
}

/* A component is weighed by every setting it declares, wherever in its list the
 * one that matters stands. */
static void test_hardening_reads_every_declared_setting(void) {
  static struct hardening_report rep;
  hr_reset_state();
  kasld_env.hardening.kptr_restrict = 1;
  struct component_log *c = hr_seed_comp("c_ninth", OUTCOME_ACCESS_DENIED);
  hr_seed_meta(c, "method", "parsed");
  hr_seed_meta(c, "discloses", "virtual");
  for (int i = 0; i < 8; i++)
    hr_seed_meta(c, "sysctl", "another_setting>=1");
  hr_seed_meta(c, "sysctl", "kptr_restrict>=1");
  stage_hardening_report(&rep);
  const struct hr_gate *g = hr_named_gate(&rep, "kernel.kptr_restrict");
  TH_CHECK(g && g->gated == 1 && g->blocked == 1);

  /* The same setting at a value that permits the read, which is what leaves the
   * denial to the policy. */
  kasld_env.hardening.kptr_restrict = 0;
  kasld_env.vantage.selinux = SELINUX_ENFORCING;
  stage_hardening_report(&rep);
  g = hr_named_gate(&rep, "SELinux policy");
  TH_CHECK(g && g->blocked == 1);

  /* And one whose level leaves the denial to the syscall filter. */
  hr_reset_state();
  kasld_env.vantage.seccomp = 2;
  c = hr_seed_comp("c_ninth", OUTCOME_ACCESS_DENIED);
  for (int i = 0; i < 8; i++)
    hr_seed_meta(c, "sysctl", "another_setting>=1");
  hr_seed_meta(c, "sysctl", "perf_event_paranoid>=2");
  stage_hardening_report(&rep);
  TH_CHECK(hr_named_gate(&rep, "seccomp syscall filter") != NULL);
  hr_reset_state();
}

/* SF_VIRT_KASLR_RANDOMIZATION_FAILED surfaces in the text hardening report as a
 * dedicated posture section (entropy downgrade). The fact is distinct from
 * SF_VIRT_KASLR_DISABLED — the kernel was relocated to a firmware-determined
 * position, not the link-time default — so the renderer must call this out
 * with its own banner rather than reuse the opt-out banner. */
static void test_render_hardening_text_rand_failed_surfaces(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  set_rich_render_state(&s);
  /* Plant the new scalar fact a randomization-failed boot would emit. */
  scalar_facts[num_scalar_facts].fact = SF_VIRT_KASLR_RANDOMIZATION_FAILED;
  scalar_facts[num_scalar_facts].value = 1;
  scalar_facts[num_scalar_facts].conf = CONF_PARSED;
  scalar_facts[num_scalar_facts].origin = test_origin("dmesg_kaslr_disabled");
  num_scalar_facts++;
  s.posture = RPOSTURE_FAILED;
  set_render_mode(OUT_TEXT);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  /* The dedicated posture section names the state and the detector. */
  TH_CHECK(strstr(render_cap, "KASLR posture") != NULL);
  TH_CHECK(strstr(render_cap, "randomization failed") != NULL);
  TH_CHECK(strstr(render_cap, "dmesg_kaslr_disabled") != NULL);
}

/* JSON mirror: the kaslr_posture object reports state="randomization_failed",
 * slot_entropy_zero=true, kernel_at_link_time_default=false. */
static void test_render_hardening_json_rand_failed_state(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  set_rich_render_state(&s);
  scalar_facts[num_scalar_facts].fact = SF_VIRT_KASLR_RANDOMIZATION_FAILED;
  scalar_facts[num_scalar_facts].value = 1;
  scalar_facts[num_scalar_facts].conf = CONF_PARSED;
  scalar_facts[num_scalar_facts].origin = test_origin("dmesg_kaslr_disabled");
  num_scalar_facts++;
  s.posture = RPOSTURE_FAILED;
  set_render_mode(OUT_JSON);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  set_render_mode(OUT_TEXT);
  TH_CHECK(strstr(render_cap, "\"kaslr_posture\"") != NULL);
  TH_CHECK(strstr(render_cap, "\"state\": \"randomization_failed\"") != NULL);
  /* What saw it is named in the JSON detected_by array. */
  TH_CHECK(strstr(render_cap, "\"detected_by\": [\"dmesg_kaslr_disabled\"]") !=
           NULL);
}

/* Without the new scalar, the posture section must NOT appear in text mode.
 * Guards against a regression where the renderer fires unconditionally. */
static void test_render_hardening_text_no_rand_failed_silent(void) {
  reset_results();
  reset_comp_logs();
  stage_likely_reset();
  num_scalar_facts = 0;
  struct summary s;
  set_rich_render_state(&s);
  set_render_mode(OUT_TEXT);
  hardening_mode = 1;
  capture_stdout(wrap_render_summary, &s);
  hardening_mode = 0;
  /* Distinguish: the new posture section's heading is "KASLR posture";
   * the always-present results banner is "KASLR is disabled" (different
   * substring). Asserting absence of the posture heading. */
  TH_CHECK(strstr(render_cap, "KASLR posture") == NULL);
}

/* An empty tree for the whole suite. It is staged before the first test because
 * the sysroot prefix is resolved once and cached, and it must be the suite's
 * view rather than the host's.
 *
 * Nothing is put in it. The renderers here read the environment snapshot, which
 * this suite leaves unobserved, so no render reaches a fact source at all --
 * that is the property, and the empty tree is what proves it: under the
 * hermeticity probe a render that did reach one would resolve a path against
 * this root and find nothing, and a render that reached PAST it would be
 * recorded and fail the binary. The gatherer's own behaviour is exercised in
 * the orchestrator suite, where each source is staged and asserted in both
 * directions. */
static void stage_render_sysroot(void) { th_sysroot_init("render"); }

/* The text-order class is reported twice over: a prose label for the reader and
 * a token for JSON consumers. The two vocabularies are written side by side and
 * nothing but their shape distinguishes them, so a swap reads as a rename until
 * a consumer parses `reordered (static)` as a class name. Asserted here: every
 * class has both forms, the JSON form stays a bare token, the two are
 * one-to-one so no class is reported as another, and anything outside the enum
 * lands on the fallback rather than on whichever case the switch happened to
 * end with. */
static const enum kasld_text_order th_orders[] = {
    TEXT_ORDER_CANONICAL, TEXT_ORDER_STATIC, TEXT_ORDER_DYNAMIC,
    TEXT_ORDER_UNKNOWN};

static void test_text_order_labels_cover_every_class(void) {
  TH_CHECK(strcmp(text_order_label(TEXT_ORDER_CANONICAL), "canonical") == 0);
  TH_CHECK(strcmp(text_order_label(TEXT_ORDER_STATIC), "reordered (static)") ==
           0);
  TH_CHECK(strcmp(text_order_label(TEXT_ORDER_DYNAMIC),
                  "reordered (per-boot)") == 0);
  /* The actionable half: what a System.map is worth under each class. */
  TH_CHECK(strcmp(symbol_resolution_label(TEXT_ORDER_CANONICAL),
                  "generic System.map OK") == 0);
  TH_CHECK(strcmp(symbol_resolution_label(TEXT_ORDER_STATIC),
                  "needs this build's System.map") == 0);
  TH_CHECK(strcmp(symbol_resolution_json(TEXT_ORDER_DYNAMIC), "none") == 0);
}

static void test_text_order_json_classes_are_bare_tokens(void) {
  /* A JSON class is consumed by machine: no spaces, no parentheses, and never
   * empty. The prose labels deliberately carry both, which is what makes a
   * swap between the two vocabularies silent. */
  for (unsigned i = 0; i < sizeof(th_orders) / sizeof(th_orders[0]); i++) {
    const char *j = text_order_json_class(th_orders[i]);
    const char *s = symbol_resolution_json(th_orders[i]);
    TH_CHECK(j && *j && s && *s);
    TH_CHECK(strchr(j, ' ') == NULL && strchr(j, '(') == NULL);
    TH_CHECK(strchr(s, ' ') == NULL && strchr(s, '(') == NULL);
  }
  /* And the prose form is the one allowed to be prose. */
  TH_CHECK(strchr(text_order_label(TEXT_ORDER_STATIC), '(') != NULL);
}

static void test_text_order_vocabularies_are_injective(void) {
  /* Two classes sharing a string would report one as the other. */
  for (unsigned i = 0; i < sizeof(th_orders) / sizeof(th_orders[0]); i++) {
    for (unsigned k = i + 1; k < sizeof(th_orders) / sizeof(th_orders[0]);
         k++) {
      TH_CHECK(strcmp(text_order_label(th_orders[i]),
                      text_order_label(th_orders[k])) != 0);
      TH_CHECK(strcmp(text_order_json_class(th_orders[i]),
                      text_order_json_class(th_orders[k])) != 0);
      TH_CHECK(strcmp(symbol_resolution_label(th_orders[i]),
                      symbol_resolution_label(th_orders[k])) != 0);
      TH_CHECK(strcmp(symbol_resolution_json(th_orders[i]),
                      symbol_resolution_json(th_orders[k])) != 0);
    }
  }
}

static void test_text_order_unknown_is_the_fallback(void) {
  /* 0 is "fact absent in the scalar pipeline", and a value past the enum is
   * what a future class looks like to today's build. Both must read as
   * unknown rather than inheriting a neighbour's answer. */
  const enum kasld_text_order off[] = {(enum kasld_text_order)0,
                                       (enum kasld_text_order)99};
  for (unsigned i = 0; i < sizeof(off) / sizeof(off[0]); i++) {
    TH_CHECK(strcmp(text_order_label(off[i]), "unknown") == 0);
    TH_CHECK(strcmp(text_order_json_class(off[i]), "unknown") == 0);
    TH_CHECK(strcmp(symbol_resolution_label(off[i]), "unknown") == 0);
    TH_CHECK(strcmp(symbol_resolution_json(off[i]), "unknown") == 0);
  }
  TH_CHECK(strcmp(text_order_label(TEXT_ORDER_UNKNOWN), "unknown") == 0);
}

static void test_disclosure_eq_null_handling(void) {
  /* Components without a `discloses` key reach this with NULL, and two of them
   * are equal in the sense the caller groups by. A plain strcmp would fault. */
  TH_CHECK(disclosure_eq(NULL, NULL));
  TH_CHECK(!disclosure_eq(NULL, "virtual"));
  TH_CHECK(!disclosure_eq("virtual", NULL));
  TH_CHECK(disclosure_eq("virtual", "virtual"));
  TH_CHECK(!disclosure_eq("virtual", "physical"));
  TH_CHECK(disclosure_eq("", ""));
  TH_CHECK(!disclosure_eq("", "virtual"));
}

int main(void) {
  TEST_SUITE("render — renderer unit suite");
  stage_render_sysroot();
  stage_bases_init();

  BEGIN_CATEGORY("Hardening — text-order vocabulary");
  RUN(test_text_order_labels_cover_every_class);
  RUN(test_text_order_json_classes_are_bare_tokens);
  RUN(test_text_order_vocabularies_are_injective);
  RUN(test_text_order_unknown_is_the_fallback);
  RUN(test_disclosure_eq_null_handling);

  BEGIN_CATEGORY("Renderer — json_print_escaped");
  RUN(test_json_print_escaped_passthrough);
  RUN(test_json_print_escaped_all_named_escapes);
  RUN(test_json_print_escaped_other_control);
  RUN(test_json_print_escaped_empty);
  RUN(test_json_print_escaped_invalid_utf8);
  RUN(test_json_print_escaped_valid_utf8);
  RUN(test_md_print_cell_escaping);

  BEGIN_CATEGORY("Renderer — dispatcher (minimal summary)");
  RUN(test_render_summary_text_mode_minimal);
  RUN(test_render_summary_json_mode_minimal);
  RUN(test_render_summary_oneline_mode_minimal);
  RUN(test_render_summary_markdown_mode_minimal);

  BEGIN_CATEGORY("Renderer — rich content");
  RUN(test_render_text_with_rich_content);
  RUN(test_render_oneline_dmap_not_asserted_when_unpinned);
  RUN(test_render_json_with_rich_content);
  RUN(test_render_json_posture_always_present);
  RUN(test_render_markdown_with_rich_content);
  RUN(test_render_oneline_with_rich_content);
  RUN(test_render_map_ceiling_from_target_not_host);
  RUN(test_render_markdown_tables_survive_excluded_ranges);
  RUN(test_render_markdown_evidence_row_is_complete);
  RUN(test_render_markdown_counts_components_never_started);
  RUN(test_render_text_follows_the_view);
  RUN(test_render_text_marks_a_stale_address);
  RUN(test_render_json_groups_and_derived);
  RUN(test_render_lists_component_dispositions);
  RUN(test_section_records_and_sources);
  RUN(test_section_evidence);
  RUN(test_section_regions);
  RUN(test_every_region_section_is_listed);
  RUN(test_render_markdown_evidence);
  RUN(test_layout_holds_every_quantity_at_both_grades);
  RUN(test_render_verbose_group_separators);
  RUN(test_render_excluded_ranges_are_disclosed);
  RUN(test_render_region_excluded_ranges_are_disclosed);
  RUN(test_render_directmap_residual_has_a_denominator);
  RUN(test_render_oneline_set_value_is_not_hex);
  RUN(test_render_oneline_page_geometry_present);
  RUN(test_render_oneline_page_size_from_the_axis);
  RUN(test_report_facts);
  RUN(test_report_components);
  RUN(test_report_discards);
  RUN(test_diagnostics_constraints);
  RUN(test_diagnostics_discards);
  RUN(test_render_json_discards);
  RUN(test_render_json_lists_components);
  RUN(test_render_oneline_tokens_are_key_value);
  RUN(test_render_oneline_region_key_needs_one_candidate);
  RUN(test_render_oneline_dmap_is_base_not_interior);
  RUN(test_render_oneline_text_na_when_engine_unresolved);
  RUN(test_render_oneline_schema_is_stable);
  RUN(test_render_oneline_slots_and_failed);
  RUN(test_render_randomization_failed_posture);
  RUN(test_render_text_lists_all_origins);
  RUN(test_render_text_leaks_aggregates_across_records);
  RUN(test_render_json_emits_origins_array);
  RUN(test_result_method_returns_strongest);
  RUN(test_render_markdown_lists_all_origins);
  RUN(test_render_text_leaks_no_provenance);
  RUN(test_render_json_emits_empty_origins_array);
  RUN(test_render_text_leaks_count_is_groups_not_contributors);
  RUN(test_render_hardening_text);
  RUN(test_render_hardening_json);
  RUN(test_render_hardening_markdown);
  RUN(test_build_hardening_report);
  RUN(test_render_system_config_confinement_without_identity);
  RUN(test_render_system_config_identity_when_known);
  RUN(test_render_run_header);
  RUN(test_render_held_back);
  RUN(test_render_component_block);
  RUN(test_render_run_endings);
  RUN(test_vantage_cap_leaks);
  RUN(test_render_environment_in_every_format);
  RUN(test_render_system_config_names_each_source);
  RUN(test_render_text_names_who_saw_kaslr_off);
  RUN(test_render_json_follows_the_report_and_the_view);
  RUN(test_render_json_states_each_kaslr_flag);
  RUN(test_kaslr_state_weighs_the_evidence);
  RUN(test_render_likely_disabled);
  RUN(test_render_hardening_states_the_reports_kaslr_state);
  RUN(test_render_markdown_lockdown_unreadable);
  RUN(test_render_hardening_unread_setting_is_not_active);
  RUN(test_render_hardening_reads_what_it_is_handed);
  RUN(test_hardening_is_built_where_it_is_drawn);
  RUN(test_hardening_synthesises_a_seccomp_gate);
  RUN(test_hardening_no_seccomp_gate_without_a_filter);
  RUN(test_hardening_attributes_a_denial_to_selinux);
  RUN(test_hardening_names_apparmor_when_it_is_the_enforcer);
  RUN(test_hardening_inconclusive_is_not_likely_patched);
  RUN(test_render_json_disposition);
  RUN(test_hardening_disclosure_is_observed);
  RUN(test_hardening_disclosure_declared_fallback);
  RUN(test_render_hardening_confirmed_mitigations);
  RUN(test_render_hardening_no_confirmed_mitigations);
  RUN(test_render_hardening_surface_multi_config);
  RUN(test_render_hardening_surface_config_wrap);
  RUN(test_section_interior_only_and_conflicts);
  RUN(test_render_interior_only_surface);
  RUN(test_hardening_unprivileged_bpf_gate);
  RUN(test_hardening_projection);
  RUN(test_hardening_dmesg_restrict_attribution);
  RUN(test_hardening_capability_exemption_per_gate);
  RUN(test_hardening_world_log_suggestion);
  RUN(test_render_hardening_headline_and_vuln_lines);
  RUN(test_hardening_projection_no_exposure);
  RUN(test_hardening_projection_redundant);
  RUN(test_hardening_projection_uncounted);
  RUN(test_render_hardening_active_gate_without_a_denial);
  RUN(test_group_gate_table_is_complete);
  RUN(test_vantage_group_gate_needs_the_resolved_name);
  RUN(test_render_hardening_value_states);
  RUN(test_vantage_mac_posture_helpers);
  RUN(test_hardening_mac_attribution_scope);
  RUN(test_hardening_mac_blocked_predicate);
  RUN(test_hardening_holds_every_defense_row);
  RUN(test_hardening_lists_hold_every_component);
  RUN(test_hardening_warns_of_a_privileged_run);
  RUN(test_hardening_projection_counts_a_leak_once);
  RUN(test_hardening_reads_every_declared_setting);
  RUN(test_render_hardening_text_rand_failed_surfaces);
  RUN(test_render_hardening_json_rand_failed_state);
  RUN(test_render_hardening_text_no_rand_failed_silent);

  BEGIN_CATEGORY(
      "Renderer — richer content (derived / memory_kaslr / kernel regions)");
  RUN(test_render_text_with_memory_kaslr_bound);
  RUN(test_render_derived_text);
  RUN(test_render_derived_text_range_form);
  RUN(test_render_readout_disabled_range_no_entropy);
  RUN(test_render_text_kernel_region_promotion);
  RUN(test_section_consensus_per_subgroup_scope);
  RUN(test_render_evidence_distinct_interior_samples_span);
  RUN(test_section_consensus_lowest_among_ties);
  RUN(test_section_consensus_prefers_pos_base);
  RUN(test_section_consensus_higher_conf_wins);
  RUN(test_section_consensus_empty);
  RUN(test_render_json_with_memory_kaslr);
  RUN(test_render_likely_window);
  RUN(test_render_vtext_speculative);
  RUN(test_render_slide_states);
  RUN(test_render_verdict_guaranteed);
  RUN(test_render_verdict_likely);
  RUN(test_render_base_states_the_oneline_base);
  RUN(test_render_verdict_unresolved);
  RUN(test_render_windowed_base_likely_order);
  RUN(test_render_memory_likely_window);
  RUN(test_render_directmap_entropy_denominator);
  RUN(test_render_directmap_base_promoted);
  RUN(test_render_directmap_base_promoted_unbounded);
  RUN(test_render_directmap_offset_follows_paging_level);
  RUN(test_render_json_publishes_unrandomized_directmap_base);
  RUN(test_render_json_directmap_base_only_where_proven);
  RUN(test_render_json_layout_states_the_image_windows);
  RUN(test_render_entropy_states_its_baseline);
  RUN(test_render_readout_has_no_double_blank);
  RUN(test_render_verbose_states_the_baseline);
  RUN(test_render_baseline_equal_to_count_is_stated);
  RUN(test_render_markdown_evidence_names_the_edge);
  RUN(test_render_grain_states_a_floor_as_one);
  RUN(test_render_memory_kaslr_slots_reach_machine_formats);
  RUN(test_render_map_band_contains_its_leaks);
  RUN(test_render_map_ceiling_covers_high_mmio);
  RUN(test_render_map_phys_buckets_partition);
  RUN(test_render_map_draws_low_phys_window);
  RUN(test_render_phys_ceiling_covers_bucket_footers);
  RUN(test_render_map_draws_topmost_band_ceiling);
  RUN(test_render_map_directmap_contains_text);
  RUN(test_render_static_base_prefers_engine_window);
  RUN(test_render_map_directmap_base_from_engine);
  RUN(test_render_map_directmap_extent_derived);
  RUN(test_render_map_overlapped_band_states_its_ceiling);
  RUN(test_render_map_unobserved_band_is_not_solid);
  RUN(test_render_map_bar_cell_never_overflows);
  RUN(test_render_map_bar_rounds_holes_inward);
  RUN(test_render_map_bar_likely_is_a_span);
  RUN(test_render_map_flag);
  RUN(test_render_map_module_floor_from_engine);
  RUN(test_memmap_places_image_sections);
  RUN(test_memmap_regions_take_their_own_windows);
  RUN(test_memmap_drops_text_below_the_base_floor);
  RUN(test_render_map_gap_names_what_reaches_into_it);
  RUN(test_human_size_units);
#ifdef VA_BITS_CANDIDATES
  RUN(test_memmap_floor_follows_paging_level);
#endif
  RUN(test_render_phys_point_names_a_region_once);
  RUN(test_render_map_single_module_is_not_pinned);
  RUN(test_render_map_directmap_at_text_floor);
  RUN(test_render_map_directmap_at_vas_floor);
#if RANDOMIZE_MEMORY_ALIGN == 0
  RUN(test_render_vmalloc_is_not_directmap);
#endif
#if MODULES_ANCHOR == MOD_ANCHOR_BRACKETS_TEXT
  RUN(test_render_map_module_bracket_encloses_text);
#endif
#if RANDOMIZE_MEMORY_ALIGN > 0
  RUN(test_render_map_memory_regions_are_ordered);
#endif
  RUN(test_render_footer_hint_is_last);
  RUN(test_render_phys_map_descends_strictly);
  RUN(test_render_window_row_always_graded);
  RUN(test_render_coupling_note);
  RUN(test_render_markdown_text_order_caution);
  RUN(test_render_memory_kaslr_uses_stored_slots);
  RUN(test_render_disabled_base_not_labeled_likely);
  RUN(test_render_leak_discloses_interior);
  RUN(test_render_json_group_aggregate_is_per_region);
  RUN(test_render_json_groups_split_by_region);
  RUN(test_render_text_groups_split_by_region);

  return TEST_DONE();
}
