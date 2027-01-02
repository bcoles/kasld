// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for the orchestrator internals: the result model (parser, merge
// pass, select_anchor, result_in_bounds), the report built from a resolution,
// the module band projected from one, region_info, and the renderers. Compiled
// via `make check` as a single TU: the sources under test are #included
// directly below, with -DKASLD_TESTING, so their static helpers
// (json_print_escaped, render_summary, section_consensus, etc.) are reachable
// without exporting them. main() is compiled out, and nothing here
// runs the engine: a resolution is filled in by hand.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#ifndef KASLD_TESTING
#define KASLD_TESTING /* Makefile passes -DKASLD_TESTING; this is the          \
                         fallback. */
#endif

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
/* The component child's exec path, which runner.c reaches between fork and
 * exec. A translation unit of its own in the program, so this one names it
 * beside the runner that calls it. */
#include "../src/self_exec.c"
#pragma GCC diagnostic pop
/* The value model without the engine: reading a resolved estimate means knowing
 * its lattice, and nothing here resolves one. */
#include "../src/estimate.c"
#include "../src/memmap.c"
#include "../src/quantities.c"
#include "../src/region_info.c"
#include "../src/render.c"
#include "../src/render/base.c"
#include "../src/render/diagnostics.c"
#include "../src/render/hardening.c"
#include "../src/render/json.c"
#include "../src/render/map.c"
#include "../src/render/markdown.c"
#include "../src/render/narration.c"
#include "../src/report.c"
#include "../src/report_components.c"
#include "../src/report_environment.c"
#include "../src/report_facts.c"
#include "../src/report_hardening.c"
#include "../src/report_resolution.c"
#include "../src/section_query.c"

#include "../src/render/oneline.c"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../src/render/text.c"
#pragma GCC diagnostic pop
/* A component's side of the wire: the records these tests parse are printed by
 * the functions a component calls. */
#include "include/kasld/api.h"

#include "test_harness.h"
#include "test_orch_common.h"
#include "test_po_access.h"
#include "test_sysroot.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Helpers
 * ========================================================================= */

/* capture_result takes the component a line came from, the way run_component
 * supplies it; register the name so provenance resolves back to it the way a
 * real run's does. */
static int parse_line(const char *line, const char *method,
                      const char *origin) {
  return capture_line(line, test_source(origin, method), NULL, NULL);
}

/* =========================================================================
 * Portable fixture addresses
 *
 * These suites run on every cross target via tests/test-cross — 32- and
 * 64-bit, big- and little-endian. A hardcoded x86_64 kernel address (e.g.
 * 0xffffffff81000000) overflows a 32-bit `unsigned long` and falls outside
 * other arches' parse-time VAS windows, so fixtures derive their addresses
 * from the current arch's own layout constants. This mirrors the idiom the
 * section_consensus tests already use (PAGE_OFFSET / KERNEL_VIRT_TEXT_DEFAULT
 * plus a byte offset).
 * ========================================================================= */

/* Kernel-text base for the current arch. Never truncates; kernel-image
 * regions are VAS-open so the parser admits it everywhere. */
#define FX_TEXT ((unsigned long)KERNEL_VIRT_TEXT_DEFAULT)

/* The text window and KASLR step this build's own configuration gives. */
#define FX_WIN_LO ((unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG)
#define FX_WIN_HI ((unsigned long)VIRT_TEXT_MAX_DEFAULT_CONFIG)
#define FX_STEP ((unsigned long)KASLR_VIRT_ALIGN)

/* A virtual address inside `region`'s parse-time VAS window (the range
 * capture_result() validates against) on the current arch. VAS-open and
 * runtime-derived regions report a {0, ULONG_MAX} or {0, 0} static window;
 * for those any kernel address is admitted, so fall back to the text base. */
static unsigned long fx_region_addr(enum kasld_region region) {
  unsigned long lo = region_info[region].static_vas.lo;
  unsigned long hi = region_info[region].static_vas.hi;
  if (lo == 0 && (hi == 0 || hi == ULONG_MAX))
    return FX_TEXT;
  unsigned long a = lo + 0x123456ul; /* a little above the window floor */
  return a <= hi ? a : lo;
}

/* =========================================================================
 * result_init
 * ========================================================================= */
static void test_result_init_zeroes_everything(void) {
  struct result r;
  memset(&r, 0xAA, sizeof(r));
  result_init(&r);
  TH_CHECK(r.type == KASLD_TYPE_UNKNOWN);
  TH_CHECK(r.region == REGION_UNKNOWN);
  TH_CHECK(r.set_mask == 0);
  TH_CHECK(r.pos == POS_UNKNOWN);
  TH_CHECK(r.conf == CONF_UNKNOWN);
  TH_CHECK(origin_set_count(&r.origins) == 0);
  TH_CHECK(r.name[0] == '\0');
  TH_CHECK(!HAS_LO(&r) && !HAS_HI(&r) && !HAS_SAMPLE(&r));
}

/* =========================================================================
 * Parser
 * ========================================================================= */
/* The confidence ladder and the method set are closed vocabularies shared with
 * every component over the tagged-line protocol. A component writes the word,
 * the orchestrator maps it back to the enum, and nothing else checks that the
 * two agree: a word mapped to the wrong rung silently regrades a result, and a
 * word mapped to CONF_UNKNOWN drops it. Both directions are asserted here —
 * every word in the vocabulary maps to its own value, and a word outside it
 * maps to the sentinel rather than to whichever rung the last strcmp tested. */
static void test_conf_from_wire_maps_every_rung(void) {
  TH_CHECK(conf_from_wire("parsed") == CONF_PARSED);
  TH_CHECK(conf_from_wire("derived") == CONF_DERIVED);
  TH_CHECK(conf_from_wire("inferred") == CONF_INFERRED);
  TH_CHECK(conf_from_wire("heuristic") == CONF_HEURISTIC);
  TH_CHECK(conf_from_wire("timing") == CONF_TIMING);
  TH_CHECK(conf_from_wire("brute") == CONF_BRUTE);
}

static void test_conf_from_wire_rejects_off_vocabulary(void) {
  /* Empty, unknown, wrong case, and a prefix/suffix of a real rung: a prefix
   * match would accept "parse" or "parsedx" as CONF_PARSED. */
  static const char *const bad[] = {"",      "unknown", "Parsed", "PARSED",
                                    "parse", "parsedx", "brut",   "bruteforce",
                                    "conf",  " parsed", "parsed "};
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    TH_CHECK(conf_from_wire(bad[i]) == CONF_UNKNOWN);
}

static void test_conf_from_wire_is_ordered_by_trust(void) {
  /* The ladder is ordered, and the sound floor is expressed as a comparison
   * against it, so the mapping must preserve the documented ranking rather
   * than merely being injective. */
  TH_CHECK(conf_from_wire("parsed") > conf_from_wire("derived"));
  TH_CHECK(conf_from_wire("derived") > conf_from_wire("inferred"));
  TH_CHECK(conf_from_wire("inferred") > conf_from_wire("heuristic"));
  TH_CHECK(conf_from_wire("heuristic") > conf_from_wire("timing"));
  TH_CHECK(conf_from_wire("timing") > conf_from_wire("brute"));
  TH_CHECK(conf_from_wire("brute") > CONF_UNKNOWN);
}

static void test_method_bit_maps_every_value(void) {
  TH_CHECK(method_bit("parsed") == (uint16_t)(1u << KM_PARSED));
  TH_CHECK(method_bit("derived") == (uint16_t)(1u << KM_DERIVED));
  TH_CHECK(method_bit("inferred") == (uint16_t)(1u << KM_INFERRED));
  TH_CHECK(method_bit("heuristic") == (uint16_t)(1u << KM_HEURISTIC));
  TH_CHECK(method_bit("timing") == (uint16_t)(1u << KM_TIMING));
  TH_CHECK(method_bit("brute") == (uint16_t)(1u << KM_BRUTE));
  TH_CHECK(method_bit("detection") == (uint16_t)(1u << KM_DETECTION));
}

static void test_method_bit_rejects_off_vocabulary(void) {
  /* NULL is a caller-reachable input: a component carrying no method: key
   * reaches here with the value unset. */
  TH_CHECK(method_bit(NULL) == 0);
  static const char *const bad[] = {"",       "Parsed",  "parse",  "parsedx",
                                    "detect", "unknown", " parsed"};
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    TH_CHECK(method_bit(bad[i]) == 0);
}

static void test_method_bits_are_distinct(void) {
  /* method_set is a bitmask, so two values sharing a bit would merge two
   * technique categories into one wherever the mask is read. */
  static const char *const all[] = {"parsed",    "derived", "inferred",
                                    "heuristic", "timing",  "brute",
                                    "detection"};
  uint16_t seen = 0;
  for (unsigned i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
    uint16_t b = method_bit(all[i]);
    TH_CHECK(b != 0);
    TH_CHECK((seen & b) == 0);
    seen |= b;
  }
  /* KM_COUNT distinct values, each one bit. */
  TH_CHECK(seen == (uint16_t)((1u << KM_COUNT) - 1u));
}

static void test_parse_base_record(void) {
  reset_results();
  int ok =
      parse_line("P initrd pos=base conf=parsed lo=0x33000000 hi=0x333fffff",
                 "parsed", "proc-iomem");
  TH_CHECK(ok == 1);
  TH_CHECK(num_filed_results == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_PHYS);
  TH_CHECK(r->region == REGION_INITRD);
  TH_CHECK(r->pos == POS_BASE);
  TH_CHECK(r->conf == CONF_PARSED);
  TH_CHECK(HAS_LO(r) && HAS_HI(r));
  TH_CHECK(r->lo == 0x33000000ul);
  TH_CHECK(r->hi == 0x333ffffful);
  TH_CHECK(origin_set_count(&r->origins) == 1);
  TH_CHECK(strcmp(first_origin(r), "proc-iomem") == 0);
}

static void test_parse_interior_sample(void) {
  reset_results();
  unsigned long vaddr = fx_region_addr(REGION_VMALLOC);
  char line[160];
  snprintf(line, sizeof(line),
           "V vmalloc pos=interior conf=heuristic sample=0x%lx", vaddr);
  TH_CHECK(parse_line(line, "heuristic", "comp") == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_VIRT);
  TH_CHECK(r->region == REGION_VMALLOC);
  TH_CHECK(r->pos == POS_INTERIOR);
  TH_CHECK(HAS_SAMPLE(r) && !HAS_LO(r) && !HAS_HI(r));
  TH_CHECK(r->sample == vaddr);
}

static void test_parse_pos_extent(void) {
  reset_results();
  /* kasld_result_extent's wire form: a [lo,hi] member of a complete RAM map
   * (a covering). Must parse to POS_EXTENT with both edges set — the map rules
   * read lo+hi, and floor rules (which require pos=base) must NOT treat lo as
   * the DRAM floor. The orchestrator routes POS_EXTENT records to coverings[],
   * out of the cross-source merge. */
  int ok =
      parse_line("P ram pos=extent conf=parsed lo=0x10000000 hi=0x1fffffff",
                 "parsed", "sysfs_memory_blocks");
  TH_CHECK(ok == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_PHYS);
  TH_CHECK(r->region == REGION_RAM);
  TH_CHECK(r->pos == POS_EXTENT);
  TH_CHECK(HAS_LO(r) && HAS_HI(r));
  TH_CHECK(r->lo == 0x10000000ul);
  TH_CHECK(r->hi == 0x1ffffffful);
}

static void test_parse_extent_requires_both_edges(void) {
  reset_results();
  /* A covering member is a closed extent; a half-open pos=extent is rejected.
   */
  TH_CHECK(parse_line("P ram pos=extent conf=parsed lo=0x10000000", NULL,
                      NULL) == 0);
  TH_CHECK(parse_line("P ram pos=extent conf=parsed hi=0x1fffffff", NULL,
                      NULL) == 0);
}

static void test_parse_named_record(void) {
  reset_results();
  TH_CHECK(parse_line("V kernel_image:commit_creds pos=interior conf=parsed "
                      "sample=0x1000",
                      "parsed", "kallsyms") == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(strcmp(r->name, "commit_creds") == 0);
  TH_CHECK(r->region == REGION_KERNEL_IMAGE);
}

static void test_parse_name_with_colons(void) {
  reset_results();
  TH_CHECK(parse_line("P pci_mmio:0000:00:14.0 pos=base conf=parsed "
                      "lo=0xfe000000 hi=0xfeffffff",
                      "parsed", "sysfs") == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->region == REGION_PCI_MMIO);
  TH_CHECK(strcmp(r->name, "0000:00:14.0") == 0);
}

static void test_parse_sz_normalizes_to_hi(void) {
  reset_results();
  TH_CHECK(parse_line("P initrd pos=base conf=parsed lo=0x100000 sz=0x10000",
                      "parsed", "x") == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(HAS_LO(r) && HAS_HI(r));
  TH_CHECK(r->lo == 0x100000ul);
  TH_CHECK(r->hi == 0x10ffffu);
}

static void test_parse_rejects_unknown_key(void) {
  reset_results();
  TH_CHECK(parse_line("V kernel_text pos=base conf=parsed lo=0x1000 "
                      "bogus=0x1",
                      NULL, NULL) == 0);
  TH_CHECK(num_filed_results == 0);
}

static void test_parse_rejects_missing_pos(void) {
  reset_results();
  TH_CHECK(parse_line("V kernel_text conf=parsed lo=0x1000", NULL, NULL) == 0);
}

static void test_parse_rejects_missing_conf(void) {
  reset_results();
  TH_CHECK(parse_line("V kernel_text pos=base lo=0x1000", NULL, NULL) == 0);
}

static void test_parse_rejects_pos_base_without_lo(void) {
  reset_results();
  TH_CHECK(parse_line("V kernel_text pos=base conf=parsed sample=0x1000", NULL,
                      NULL) == 0);
}

static void test_parse_rejects_pos_top_without_hi(void) {
  reset_results();
  TH_CHECK(parse_line("P ram pos=top conf=parsed lo=0x1000", NULL, NULL) == 0);
}

static void test_parse_rejects_lo_above_hi(void) {
  reset_results();
  TH_CHECK(parse_line("V kernel_text pos=base conf=parsed lo=0x2000 hi=0x1000",
                      NULL, NULL) == 0);
}

static void test_parse_rejects_sample_outside_extent(void) {
  reset_results();
  TH_CHECK(
      parse_line(
          "P initrd pos=base conf=parsed lo=0x1000 hi=0x2000 sample=0x3000",
          NULL, NULL) == 0);
}

static void test_parse_rejects_sz_overflow(void) {
  reset_results();
  /* lo at the top of the arch's address space so lo + sz - 1 overflows. */
  char line[96];
  snprintf(line, sizeof(line), "P ram pos=base conf=parsed lo=0x%lx sz=0x2",
           ULONG_MAX);
  TH_CHECK(parse_line(line, NULL, NULL) == 0);
}

static void test_parse_genuine_zero_lo(void) {
  reset_results();
  TH_CHECK(parse_line("P ram pos=base conf=parsed lo=0x0", NULL, NULL) == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(HAS_LO(r));
  TH_CHECK(r->lo == 0);
}

/* =========================================================================
 * result_in_bounds
 * ========================================================================= */
static void test_result_in_bounds_rejects_region_unknown(void) {
  struct result r;
  result_init(&r);
  r.region = REGION_UNKNOWN;
  TH_CHECK(result_in_bounds(&r, &module_band) == 0);
}

static void test_result_in_bounds_open_vas_accepts_anything(void) {
  struct result r;
  result_init(&r);
  r.region = REGION_RAM;
  r.lo = 0x12345678;
  r.set_mask = LO_SET;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
}

static void test_result_in_bounds_no_set_bits_passes(void) {
  struct result r;
  result_init(&r);
  r.region = REGION_RAM;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
}

/* =========================================================================
 * select_anchor
 * ========================================================================= */
static void test_select_anchor_prefers_no_name(void) {
  reset_results();
  struct result *named = push_result();
  named->type = KASLD_TYPE_VIRT;
  named->region = REGION_KERNEL_IMAGE;
  snprintf(named->name, NAME_LEN, "commit_creds");
  named->pos = POS_INTERIOR;
  named->conf = CONF_PARSED;
  named->sample = (FX_TEXT + 0x234000ul);
  named->set_mask = SAMPLE_SET;

  struct result *anchor = push_result();
  anchor->type = KASLD_TYPE_VIRT;
  anchor->region = REGION_KERNEL_IMAGE;
  anchor->pos = POS_BASE;
  anchor->conf = CONF_HEURISTIC;
  anchor->lo = FX_TEXT;
  anchor->set_mask = LO_SET;

  const struct result *picked =
      select_anchor(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, &module_band);
  TH_CHECK(picked == anchor);
}

static void test_select_anchor_falls_back_to_named(void) {
  reset_results();
  struct result *named = push_result();
  named->type = KASLD_TYPE_VIRT;
  named->region = REGION_KERNEL_IMAGE;
  snprintf(named->name, NAME_LEN, "commit_creds");
  named->pos = POS_INTERIOR;
  named->conf = CONF_PARSED;
  named->sample = (FX_TEXT + 0x234000ul);
  named->set_mask = SAMPLE_SET;

  const struct result *picked =
      select_anchor(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, &module_band);
  TH_CHECK(picked == named);
}

static void test_select_anchor_returns_null_on_miss(void) {
  reset_results();
  const struct result *picked =
      select_anchor(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, &module_band);
  TH_CHECK(picked == NULL);
}

/* =========================================================================
 * Merge pass
 * ========================================================================= */
/* Merge the records a test pushed, where they lie. */
static void merge_pushed(void) {
  num_results = merge_records(results, num_results);
}

static void test_merge_collapses_same_key(void) {
  reset_results();
  struct result *base = push_result();
  base->type = KASLD_TYPE_PHYS;
  base->region = REGION_INITRD;
  base->pos = POS_BASE;
  base->conf = CONF_PARSED;
  base->lo = 0x33000000;
  base->set_mask = LO_SET;
  add_origin(base, "proc-iomem");

  struct result *top = push_result();
  top->type = KASLD_TYPE_PHYS;
  top->region = REGION_INITRD;
  top->pos = POS_TOP;
  top->conf = CONF_PARSED;
  top->hi = 0x333fffff;
  top->set_mask = HI_SET;
  add_origin(top, "dmesg");

  merge_pushed();
  TH_CHECK(num_results == 1);
  struct result *r = &results[0];
  TH_CHECK(HAS_LO(r) && HAS_HI(r));
  TH_CHECK(r->lo == 0x33000000ul && r->hi == 0x333ffffful);
  TH_CHECK(origin_set_count(&r->origins) == 2);
}

static void test_merge_keeps_conflicting_records(void) {
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_PHYS;
  a->region = REGION_INITRD;
  a->pos = POS_BASE;
  a->conf = CONF_PARSED;
  a->lo = 0x100000;
  a->hi = 0x1fffff;
  a->set_mask = LO_SET | HI_SET;
  add_origin(a, "source-a");

  struct result *b = push_result();
  b->type = KASLD_TYPE_PHYS;
  b->region = REGION_INITRD;
  b->pos = POS_BASE;
  b->conf = CONF_PARSED;
  b->lo = 0x500000;
  b->hi = 0x5fffff;
  b->set_mask = LO_SET | HI_SET;
  add_origin(b, "source-b");

  int before = num_results;
  merge_pushed();
  TH_CHECK(num_results == before);
}

static void test_merge_does_not_cross_types(void) {
  reset_results();
  struct result *p = push_result();
  p->type = KASLD_TYPE_PHYS;
  p->region = REGION_INITRD;
  p->pos = POS_BASE;
  p->conf = CONF_PARSED;
  p->lo = 0x33000000;
  p->set_mask = LO_SET;

  struct result *v = push_result();
  v->type = KASLD_TYPE_VIRT;
  v->region = REGION_INITRD;
  v->pos = POS_BASE;
  v->conf = CONF_DERIVED;
  v->lo = (unsigned long)PAGE_OFFSET + 0x33000000ul;
  v->set_mask = LO_SET;

  merge_pushed();
  TH_CHECK(num_results == 2);
}

/* A sample OUTSIDE an extent is a distinct witness (different instance of
 * the region), not a refinement that should be clamped onto the extent's
 * edge. sample_bound_clamp_conflict in merge_records refuses to merge
 * sample-vs-bound pairs that would force clamp_sample() to rewrite the
 * sample address — silently shifting an observation to fit a bound was a
 * data-loss bug exposed by ppc64-no-KASLR. */
static void test_merge_keeps_sample_outside_extent_separate(void) {
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_PHYS;
  a->region = REGION_INITRD;
  a->pos = POS_BASE;
  a->conf = CONF_PARSED;
  a->lo = 0x1000;
  a->hi = 0x1fff;
  a->set_mask = LO_SET | HI_SET;

  struct result *b = push_result();
  b->type = KASLD_TYPE_PHYS;
  b->region = REGION_INITRD;
  b->pos = POS_INTERIOR;
  b->conf = CONF_HEURISTIC;
  b->sample = 0x500; /* below the extent's lo */
  b->set_mask = SAMPLE_SET;

  merge_pushed();
  TH_CHECK(num_results == 2);
}

/* A sample INSIDE an extent legitimately refines it — that merge should
 * still happen. */
static void test_merge_sample_inside_extent_collapses(void) {
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_PHYS;
  a->region = REGION_INITRD;
  a->pos = POS_BASE;
  a->conf = CONF_PARSED;
  a->lo = 0x1000;
  a->hi = 0x1fff;
  a->set_mask = LO_SET | HI_SET;

  struct result *b = push_result();
  b->type = KASLD_TYPE_PHYS;
  b->region = REGION_INITRD;
  b->pos = POS_INTERIOR;
  b->conf = CONF_HEURISTIC;
  b->sample = 0x1500; /* inside [0x1000, 0x1fff] */
  b->set_mask = SAMPLE_SET;

  merge_pushed();
  TH_CHECK(num_results == 1);
  struct result *r = &results[0];
  TH_CHECK(HAS_SAMPLE(r));
  TH_CHECK(r->sample == 0x1500);
}

/* Two LO-only POS_BASE records at different addresses are independent
 * point witnesses (not refinements of a single range). Same rationale as
 * sample-conflict: silently collapsing them via max(lo) would discard the
 * lower one — exposed on ppc64-no-KASLR where sysfs_devicetree_memory and
 * sysfs_memory_blocks legitimately emit different directmap-base
 * witnesses. */
static void test_merge_keeps_lo_only_witnesses_separate(void) {
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_VIRT;
  a->region = REGION_DIRECTMAP;
  a->pos = POS_BASE;
  a->conf = CONF_PARSED;
  a->lo = (unsigned long)PAGE_OFFSET;
  a->set_mask = LO_SET;
  add_origin(a, "source-a");

  struct result *b = push_result();
  b->type = KASLD_TYPE_VIRT;
  b->region = REGION_DIRECTMAP;
  b->pos = POS_BASE;
  b->conf = CONF_PARSED;
  b->lo = (unsigned long)PAGE_OFFSET + 0x10000000ul;
  b->set_mask = LO_SET;
  add_origin(b, "source-b");

  merge_pushed();
  TH_CHECK(num_results == 2);
  /* Origin attribution is preserved (no cross-witness merging). */
  TH_CHECK(strcmp(first_origin(&results[0]), "source-a") == 0);
  TH_CHECK(strcmp(first_origin(&results[1]), "source-b") == 0);
}

static void test_merge_picks_highest_conf_sample(void) {
  reset_results();
  /* Same-key contributors where only one has SAMPLE_SET: the sample
   * survives, the other contributes nothing sample-wise.
   *
   * Both at the same confidence, deliberately. What this exercises is the
   * sample-owner and pos handling; giving the bound-only record a WEAKER
   * confidence would instead exercise conf_edge_conflict, which refuses the
   * merge precisely because the merged record would publish that record's `lo`
   * at the sample contributor's stronger tier. That case has its own test. */
  struct result *no_sample = push_result();
  no_sample->type = KASLD_TYPE_VIRT;
  no_sample->region = REGION_KERNEL_IMAGE;
  no_sample->pos = POS_BASE;
  no_sample->conf = CONF_PARSED;
  no_sample->lo = FX_TEXT;
  no_sample->set_mask = LO_SET;

  struct result *sample = push_result();
  sample->type = KASLD_TYPE_VIRT;
  sample->region = REGION_KERNEL_IMAGE;
  sample->pos = POS_INTERIOR;
  sample->conf = CONF_PARSED;
  sample->sample = (FX_TEXT + 0x222222ul);
  sample->set_mask = SAMPLE_SET;

  merge_pushed();
  TH_CHECK(num_results == 1);
  struct result *r = &results[0];
  TH_CHECK(HAS_LO(r) && r->lo == FX_TEXT);
  TH_CHECK(HAS_SAMPLE(r) && r->sample == (FX_TEXT + 0x222222ul));
  /* pos must NOT downgrade to POS_INTERIOR when the surviving sample's
   * contributor was POS_INTERIOR but the merged record retains a POS_BASE
   * claim from another contributor. Skipping this assertion let a real
   * regression land: text_pin_from_observation gates on POS_BASE and silently
   * skipped merged records whose pos had been overwritten. */
  TH_CHECK(r->pos == POS_BASE);
}

/* Inverse seed order of the above: POS_INTERIOR record is the merge seed,
 * a later POS_BASE contributor must promote the merged record's pos.
 * Without the promote branch in merge_into the result stays POS_INTERIOR
 * and downstream text_pin_from_observation never fires. */
static void test_merge_promotes_pos_to_base_from_later_contributor(void) {
  reset_results();
  struct result *sample = push_result();
  sample->type = KASLD_TYPE_VIRT;
  sample->region = REGION_KERNEL_IMAGE;
  sample->pos = POS_INTERIOR;
  sample->conf = CONF_PARSED;
  sample->sample = (FX_TEXT + 0x333333ul);
  sample->set_mask = SAMPLE_SET;

  /* Same confidence as the seed: this test is about the pos-promotion branch.
   * A weaker contributor supplying `lo` is refused by conf_edge_conflict, since
   * the merged record would carry that bound at the seed's stronger tier. */
  struct result *base = push_result();
  base->type = KASLD_TYPE_VIRT;
  base->region = REGION_KERNEL_IMAGE;
  base->pos = POS_BASE;
  base->conf = CONF_PARSED;
  base->lo = FX_TEXT;
  base->set_mask = LO_SET;

  merge_pushed();
  TH_CHECK(num_results == 1);
  struct result *r = &results[0];
  TH_CHECK(r->pos == POS_BASE);
  TH_CHECK(HAS_LO(r) && r->lo == FX_TEXT);
  TH_CHECK(HAS_SAMPLE(r) && r->sample == (FX_TEXT + 0x333333ul));
}

static void test_merge_samples_conflict_kept_separate(void) {
  /* Per the regression-fix to merge_records: two interior samples at
   * different addresses with the same merge key are treated as a conflict
   * (they're almost always different instances of the region — two swiotlb
   * buffers, two initrd witnesses). Both records must survive. */
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_PHYS;
  a->region = REGION_SWIOTLB;
  a->pos = POS_INTERIOR;
  a->conf = CONF_PARSED;
  a->sample = 0xbbed0000;
  a->set_mask = SAMPLE_SET;

  struct result *b = push_result();
  b->type = KASLD_TYPE_PHYS;
  b->region = REGION_SWIOTLB;
  b->pos = POS_INTERIOR;
  b->conf = CONF_PARSED;
  b->sample = 0xbfed0000;
  b->set_mask = SAMPLE_SET;

  merge_pushed();
  TH_CHECK(num_results == 2);
}

/* A weaker record must not tighten a stronger one. merge_into takes the
 * tightest edge from any contributor and the strongest confidence across all of
 * them; without conf_edge_conflict the two come from different contributors and
 * the merged record publishes a heuristic edge at the inferred tier, where the
 * engine's sound floor admits it. This is the shape mmap_brute_vmsplit emits
 * where TASK_SIZE does not name PAGE_OFFSET: a measured bound plus a
 * stride-rounded guess strictly inside it. */
static void test_merge_weaker_tightening_edge_kept_separate(void) {
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_VIRT;
  a->region = REGION_PAGE_OFFSET;
  a->pos = POS_BASE;
  a->conf = CONF_INFERRED; /* the measurement */
  a->lo = 0x7f000000ul;
  a->hi = 0xc0000000ul;
  a->set_mask = LO_SET | HI_SET;

  struct result *b = push_result();
  b->type = KASLD_TYPE_VIRT;
  b->region = REGION_PAGE_OFFSET;
  b->pos = POS_BASE;
  b->conf = CONF_HEURISTIC; /* the guess, tighter than what was measured */
  b->lo = 0x80000000ul;
  b->set_mask = LO_SET;

  merge_pushed();
  TH_CHECK(num_results == 2);
  /* The measured edge survives intact on its own record, still inferred. */
  int seen_measured = 0, seen_guess = 0;
  for (int i = 0; i < num_results; i++) {
    if (results[i].conf == CONF_INFERRED && results[i].lo == 0x7f000000ul)
      seen_measured = 1;
    if (results[i].conf == CONF_HEURISTIC && results[i].lo == 0x80000000ul)
      seen_guess = 1;
  }
  TH_CHECK(seen_measured && seen_guess);
}

/* ...but a weaker record that merely AGREES still merges. That is the
 * corroboration the merge exists for, and the consensus-source counting the
 * renderers do depends on those collapsing. Nothing tightens here, so there is
 * no edge to publish above its tier. */
static void test_merge_weaker_agreeing_still_merges(void) {
  reset_results();
  struct result *a = push_result();
  a->type = KASLD_TYPE_VIRT;
  a->region = REGION_KERNEL_TEXT;
  a->pos = POS_BASE;
  a->conf = CONF_PARSED;
  a->lo = 0xc0300000ul;
  a->set_mask = LO_SET;

  struct result *b = push_result();
  b->type = KASLD_TYPE_VIRT;
  b->region = REGION_KERNEL_TEXT;
  b->pos = POS_BASE;
  b->conf = CONF_DERIVED;
  b->lo = 0xc0300000ul;
  b->set_mask = LO_SET;

  merge_pushed();
  TH_CHECK(num_results == 1);
  TH_CHECK(results[0].conf == CONF_PARSED);
  TH_CHECK(results[0].lo == 0xc0300000ul);
}

/* =========================================================================
 * enum kasld_confidence
 * ========================================================================= */
/* Two confidences are compared as they stand, so the enumerators have to be in
 * trust order. */
static void test_confidences_are_in_trust_order(void) {
  static const enum kasld_confidence order[] = {
      CONF_UNKNOWN,  CONF_BRUTE,   CONF_TIMING, CONF_HEURISTIC,
      CONF_INFERRED, CONF_DERIVED, CONF_PARSED};
  for (size_t i = 1; i < sizeof(order) / sizeof(order[0]); i++)
    TH_CHECK(order[i] > order[i - 1]);
}

/* =========================================================================
 * anchor_addr
 * ========================================================================= */
static void test_anchor_addr_base(void) {
  struct result r;
  result_init(&r);
  r.pos = POS_BASE;
  r.lo = 0x1000;
  r.set_mask = LO_SET;
  TH_CHECK(anchor_addr(&r) == 0x1000);
}

static void test_anchor_addr_interior_sample(void) {
  struct result r;
  result_init(&r);
  r.pos = POS_INTERIOR;
  r.sample = 0x2000;
  r.set_mask = SAMPLE_SET;
  TH_CHECK(anchor_addr(&r) == 0x2000);
}

static void test_anchor_addr_null(void) { TH_CHECK(anchor_addr(NULL) == 0); }

/* =========================================================================
 * What the report states from a resolution: which record a base comes from
 * ========================================================================= */

/* A run resolved to what `e`, filled in by hand, holds. The likely resolution
 * is `likely`, with no constraints of its own, or absent where that is NULL. */
static struct kasld_resolutions
resolutions_from(const struct engine *e, const struct estimate *likely) {
  return (struct kasld_resolutions){
      .ev = &e->ev,
      .guaranteed = {.est = e->est,
                     .cs = e->constraints,
                     .n_cs = e->n_constraints,
                     .floor = KASLD_SOUND_FLOOR},
      .likely = {.est = likely, .floor = CONF_BRUTE},
      .leak_free = {.floor = KASLD_SOUND_FLOOR},
  };
}

/* Make `e` an engine that resolved nothing and holds no evidence: every
 * quantity at its top. A zeroed estimate is not that. It is a window holding
 * one address, 0. */
static void start_unresolved(struct engine *e) {
  memset(e, 0, sizeof(*e));
  for (int q = 0; q < Q__COUNT; q++)
    quantities[q].init_top(&e->est[q]);
}

static const struct engine *unresolved(void) {
  static struct engine e;
  start_unresolved(&e);
  return &e;
}

static void report_from(const struct engine *e, const struct estimate *likely,
                        struct kasld_report *rep) {
  const struct kasld_resolutions res = resolutions_from(e, likely);
  kasld_report_resolution_build(&res, &module_band, rep);
}

/* Whether the records and `res` locate an image base between them, and whether
 * they locate it at `want`. */
static int base_located(enum kasld_addr_type type,
                        const struct kasld_resolutions *res) {
  unsigned long base;
  return located_image_base(type, res, &module_band, &base);
}

static int base_is(enum kasld_addr_type type,
                   const struct kasld_resolutions *res, unsigned long want) {
  unsigned long base;
  return located_image_base(type, res, &module_band, &base) && base == want;
}

static int virt_base_located(const struct engine *e) {
  const struct kasld_resolutions res = resolutions_from(e, NULL);
  return base_located(KASLD_TYPE_VIRT, &res);
}

static int virt_base_is(const struct engine *e, unsigned long want) {
  const struct kasld_resolutions res = resolutions_from(e, NULL);
  return base_is(KASLD_TYPE_VIRT, &res, want);
}

static struct kasld_module_band engine_module_band(const struct engine *e) {
  const struct kasld_resolutions res = resolutions_from(e, NULL);
  return kasld_module_band_of(&res);
}

static void test_report_resolution_uses_kernel_image_anchor(void) {
  reset_results();
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_IMAGE;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = FX_WIN_LO + FX_STEP;
  r->set_mask = LO_SET;

  TH_CHECK(virt_base_is(unresolved(), FX_WIN_LO + FX_STEP));
}

/* A pinned guaranteed estimate wins over the raw anchor scan: the scan reads
 * results[] and is blind to the verdicts, so the engine's pin is what decides.
 */
static void test_report_resolution_engine_pin_overrides_raw_anchor(void) {
  struct engine auth;
  start_unresolved(&auth);

  unsigned long raw = FX_WIN_LO + FX_STEP;
  unsigned long pinned = FX_WIN_LO + 2 * FX_STEP;

  reset_results();
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_IMAGE;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = raw;
  r->set_mask = LO_SET;

  /* Nothing resolved: the raw pick stands. */
  TH_CHECK(virt_base_is(&auth, raw));

  /* A sound pin is authoritative. */
  auth.est[Q_VIRT_IMAGE_BASE].lo = pinned;
  auth.est[Q_VIRT_IMAGE_BASE].hi = pinned;
  TH_CHECK(virt_base_is(&auth, pinned));
}

/* The page size the evidence proves is the grain the model counts a
 * page-granular base on. One below the sound floor is not used: the count
 * belongs to the guaranteed window, and too large a page would count too few.
 *
 * Asserted against the architecture's largest page, so it says something only
 * where more than one is admitted. */
static void test_report_resolution_page_size_reaches_the_model(void) {
  static const struct {
    enum kasld_confidence conf;
    unsigned long grain;
  } cases[] = {
      {CONF_PARSED, PAGE_SIZE_MAX},
      {CONF_HEURISTIC, PAGE_SIZE_MIN},
  };
  struct engine auth;

  reset_results();
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct kasld_report rep;
    const struct kasld_report_quantity *it;

    start_unresolved(&auth);
    auth.ev.obs[0].valid = 1;
    auth.ev.obs[0].id = 1;
    auth.ev.obs[0].value_kind = OBS_SCALAR;
    auth.ev.obs[0].scalar_fact = SF_PAGE_SIZE;
    auth.ev.obs[0].scalar_value = PAGE_SIZE_MAX;
    auth.ev.obs[0].conf = cases[i].conf;
    auth.ev.n_obs = 1;

    report_from(&auth, NULL, &rep);
    it = kasld_report_find(&rep, Q_MODULE_BASE);
    TH_CHECK(it != NULL);
#ifdef MODULES_BASE_RANDOM_STEP
    TH_CHECK(it->align_min == (unsigned long)MODULES_BASE_RANDOM_STEP);
#else
    TH_CHECK(it->align_min == cases[i].grain);
#endif
  }
}

static void test_report_resolution_likely_window_reaches_the_model(void) {
  struct engine auth;
  struct estimate likely[Q__COUNT];
  unsigned long lo = FX_WIN_LO + FX_STEP;
  unsigned long hi = FX_WIN_LO + 3 * FX_STEP;

  if (FX_WIN_HI <= hi)
    return; /* arch bracket too narrow to hold a strictly tighter sub-window */

  reset_results();
  start_unresolved(&auth);
  memset(likely, 0, sizeof(likely));
  auth.est[Q_VIRT_IMAGE_BASE].lo = FX_WIN_LO;
  auth.est[Q_VIRT_IMAGE_BASE].hi = FX_WIN_HI;

  /* A speculative window appears only when one was resolved, and lies inside
   * the proven one. */
  {
    struct kasld_report rep;
    const struct kasld_report_quantity *it;

    /* No likely snapshot: nothing speculative is reported. */
    report_from(&auth, NULL, &rep);
    it = kasld_report_find(&rep, Q_VIRT_IMAGE_BASE);
    TH_CHECK(it != NULL);
    TH_CHECK(!kasld_report_likely_is_tighter(it));

    /* A strictly tighter likely window surfaces, clamped into the guaranteed
     * one. */
    likely[Q_VIRT_IMAGE_BASE].lo = lo;
    likely[Q_VIRT_IMAGE_BASE].hi = hi;
    report_from(&auth, likely, &rep);
    it = kasld_report_find(&rep, Q_VIRT_IMAGE_BASE);
    TH_CHECK(it != NULL);
    TH_CHECK(kasld_report_likely_is_tighter(it));
    TH_CHECK(it->likely.has_lo && it->likely.lo >= it->guaranteed.lo);
    TH_CHECK(it->likely.has_hi && it->likely.hi <= it->guaranteed.hi);
  }
}

/* The leak-free resolution is the denominator of the residual, and only where
 * one was run. Asserted where the image base is counted at all. */
static void test_report_resolution_leak_free_reaches_the_model(void) {
  struct engine auth;
  struct estimate allowed[Q__COUNT];
  struct kasld_report rep;
  const struct kasld_report_quantity *it;
  unsigned long without;

  reset_results();
  memset(&auth, 0, sizeof(auth));
  memset(allowed, 0, sizeof(allowed));
  for (int q = 0; q < Q__COUNT; q++) {
    quantities[q].init_top(&auth.est[q]);
    quantities[q].init_top(&allowed[q]);
  }
  /* Half of what the architecture admits. */
  allowed[Q_VIRT_IMAGE_BASE].hi -=
      (allowed[Q_VIRT_IMAGE_BASE].hi - allowed[Q_VIRT_IMAGE_BASE].lo) / 2;

  struct kasld_resolutions res = resolutions_from(&auth, NULL);
  kasld_report_resolution_build(&res, &module_band, &rep);
  it = kasld_report_find(&rep, Q_VIRT_IMAGE_BASE);
  TH_CHECK(it != NULL);
  without = it->entropy_top;

  res.leak_free.est = allowed;
  kasld_report_resolution_build(&res, &module_band, &rep);
  it = kasld_report_find(&rep, Q_VIRT_IMAGE_BASE);
  TH_CHECK(it != NULL);
#if KASLR_SUPPORTED
  TH_CHECK(it->entropy_top > 0);
  TH_CHECK(it->entropy_top < without);
#else
  TH_CHECK(it->entropy_top == without);
#endif
}

static void test_report_resolution_falls_back_to_kernel_text(void) {
  reset_results();
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_TEXT;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = FX_WIN_LO + 2 * FX_STEP;
  r->set_mask = LO_SET;

  /* A KERNEL_TEXT (_stext) fallback resolves to the image base, i.e. down
   * by the head gap (STEXT_OFFSET): 0 on most arches, nonzero on arm64
   * (0x10000) and loongarch64 (0x20000). */
  unsigned long stext = FX_WIN_LO + 2 * FX_STEP;
  TH_CHECK(virt_base_is(unresolved(), kasld_image_base_from(stext, 1)));
}

/* =========================================================================
 * Round-trip: emit via helper → parse → struct equality
 * ========================================================================= */

/* Capture helper output by redirecting stdout to a pipe. Returns the line
 * the helper emitted (without trailing newline). Caller passes a buffer. */
static int capture_helper(int (*emit)(void), char *buf, size_t buflen) {
  int pipefd[2];
  if (pipe(pipefd) != 0)
    return -1;
  int saved_stdout = dup(fileno(stdout));
  fflush(stdout);
  dup2(pipefd[1], fileno(stdout));
  close(pipefd[1]);
  int ok = emit();
  fflush(stdout);
  dup2(saved_stdout, fileno(stdout));
  close(saved_stdout);
  ssize_t n = read(pipefd[0], buf, buflen - 1);
  close(pipefd[0]);
  if (n < 0)
    return -1;
  buf[n] = '\0';
  /* Strip trailing newline for parser. */
  if (n > 0 && buf[n - 1] == '\n')
    buf[n - 1] = '\0';
  return ok;
}

static int emit_base_helper(void) {
  return kasld_result_base(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, FX_TEXT,
                           "test_sym", CONF_PARSED);
}
static int emit_range_helper(void) {
  return kasld_result_range(KASLD_TYPE_PHYS, REGION_INITRD, 0x33000000ul,
                            0x333ffffful, NULL, CONF_PARSED);
}
static int emit_top_helper(void) {
  return kasld_result_top(KASLD_TYPE_PHYS, REGION_RAM, 0xf0000000ul, NULL,
                          CONF_PARSED);
}
static int emit_sample_helper(void) {
  return kasld_result_sample(KASLD_TYPE_VIRT, REGION_VMALLOC,
                             fx_region_addr(REGION_VMALLOC), NULL,
                             CONF_HEURISTIC);
}
static int emit_sized_helper(void) {
  return kasld_result_sized(KASLD_TYPE_PHYS, REGION_INITRD, 0x100000ul,
                            0x10000ul, NULL, CONF_PARSED);
}

static void test_roundtrip_base(void) {
  char buf[512];
  reset_results();
  TH_CHECK(capture_helper(emit_base_helper, buf, sizeof(buf)) == 1);
  TH_CHECK(capture_line(buf, test_source("test", "parsed"), NULL, NULL) == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_VIRT);
  TH_CHECK(r->region == REGION_KERNEL_TEXT);
  TH_CHECK(strcmp(r->name, "test_sym") == 0);
  TH_CHECK(r->pos == POS_BASE);
  TH_CHECK(r->conf == CONF_PARSED);
  TH_CHECK(HAS_LO(r) && r->lo == FX_TEXT);
}

static void test_roundtrip_range(void) {
  char buf[512];
  reset_results();
  TH_CHECK(capture_helper(emit_range_helper, buf, sizeof(buf)) == 1);
  TH_CHECK(capture_line(buf, test_source("test", "parsed"), NULL, NULL) == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_PHYS);
  TH_CHECK(r->region == REGION_INITRD);
  TH_CHECK(r->name[0] == '\0');
  TH_CHECK(HAS_LO(r) && r->lo == 0x33000000ul);
  TH_CHECK(HAS_HI(r) && r->hi == 0x333ffffful);
}

static void test_roundtrip_top(void) {
  char buf[512];
  reset_results();
  TH_CHECK(capture_helper(emit_top_helper, buf, sizeof(buf)) == 1);
  TH_CHECK(capture_line(buf, test_source("test", "parsed"), NULL, NULL) == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_PHYS);
  TH_CHECK(r->region == REGION_RAM);
  TH_CHECK(r->pos == POS_TOP);
  TH_CHECK(!HAS_LO(r) && HAS_HI(r));
  TH_CHECK(r->hi == 0xf0000000ul);
}

static void test_roundtrip_sample(void) {
  char buf[512];
  reset_results();
  TH_CHECK(capture_helper(emit_sample_helper, buf, sizeof(buf)) == 1);
  TH_CHECK(capture_line(buf, test_source("test", "heuristic"), NULL, NULL) ==
           1);
  struct result *r = &filed_results[0];
  TH_CHECK(r->type == KASLD_TYPE_VIRT);
  TH_CHECK(r->region == REGION_VMALLOC);
  TH_CHECK(r->pos == POS_INTERIOR);
  TH_CHECK(r->conf == CONF_HEURISTIC);
  TH_CHECK(HAS_SAMPLE(r) && r->sample == fx_region_addr(REGION_VMALLOC));
}

static void test_roundtrip_sized(void) {
  char buf[512];
  reset_results();
  TH_CHECK(capture_helper(emit_sized_helper, buf, sizeof(buf)) == 1);
  TH_CHECK(capture_line(buf, test_source("test", "parsed"), NULL, NULL) == 1);
  struct result *r = &filed_results[0];
  TH_CHECK(HAS_LO(r) && HAS_HI(r));
  TH_CHECK(r->lo == 0x100000ul);
  TH_CHECK(r->hi == 0x10ffffu); /* lo + sz - 1 */
}

static int emit_mitigation_helper(void) {
  return kasld_disp_mitigation("kpti", "KPTI enabled");
}
static int emit_absent_helper(void) {
  return kasld_disp_absent("not an Intel CPU");
}
static int emit_inconclusive_helper(void) {
  return kasld_disp_inconclusive("noisy");
}
static int emit_mitigation_nogate_helper(void) {
  /* A mitigation with no gate is a bug: the emitter must print nothing. */
  kasld_disposition(DISP_MITIGATION, NULL, "should not emit");
  return 0;
}

/* How the lines the tests hand over are reported: neither shown nor kept, until
 * a test says otherwise. */
static struct runner_options reporting;

/* Hand one whole line of component output to the reader. */
static int take_line(struct component_log *log,
                     const struct capture_source *src, const char *line) {
  const struct component_run run = {.log = log, .src = src, .opts = &reporting};
  return handle_component_line(&run, LINE_WHOLE, line, strlen(line));
}

/* An `R` disposition line is parsed onto the per-component log (always, not
 * only under --verbose) and tags no address record; the typed emitters return
 * the exit code the category implies and round-trip through the parser;
 * malformed dispositions leave the category at DISP_NONE; a wire result line
 * tags a record and leaves the disposition empty. */
static void test_disposition_capture(void) {
  char buf[512];
  struct component_log cl;
  /* Each case starts from a cleared log, so one source serves for all. */
  const struct capture_source src = {0, "c", "timing"};

  /* mitigation: emitter returns UNAVAILABLE and the gate round-trips. */
  TH_CHECK(capture_helper(emit_mitigation_helper, buf, sizeof(buf)) ==
           KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(strcmp(buf, "R cat=mitigation gate=kpti msg=\"KPTI enabled\"") == 0);
  memset(&cl, 0, sizeof(cl));
  TH_CHECK(take_line(&cl, &src, buf) == 0);
  TH_CHECK(cl.disposition.category == DISP_MITIGATION);
  TH_CHECK(strcmp(cl.disposition.gate, "kpti") == 0);
  TH_CHECK(strcmp(cl.disposition.message, "KPTI enabled") == 0);

  /* absent: UNAVAILABLE, no gate. */
  TH_CHECK(capture_helper(emit_absent_helper, buf, sizeof(buf)) ==
           KASLD_EXIT_UNAVAILABLE);
  memset(&cl, 0, sizeof(cl));
  take_line(&cl, &src, buf);
  TH_CHECK(cl.disposition.category == DISP_ABSENT);
  TH_CHECK(cl.disposition.gate[0] == '\0');
  TH_CHECK(strcmp(cl.disposition.message, "not an Intel CPU") == 0);

  /* inconclusive: exit 0. */
  TH_CHECK(capture_helper(emit_inconclusive_helper, buf, sizeof(buf)) == 0);
  memset(&cl, 0, sizeof(cl));
  take_line(&cl, &src, buf);
  TH_CHECK(cl.disposition.category == DISP_INCONCLUSIVE);

  /* mitigation with no gate: emitter prints nothing (bug), and a hand-built
   * gate-less mitigation line parses to DISP_NONE rather than a bogus claim. */
  TH_CHECK(capture_helper(emit_mitigation_nogate_helper, buf, sizeof(buf)) ==
           0);
  TH_CHECK(buf[0] == '\0');
  memset(&cl, 0, sizeof(cl));
  const char *nogate = "R cat=mitigation msg=\"x\"";
  take_line(&cl, &src, nogate);
  TH_CHECK(cl.disposition.category == DISP_NONE);

  /* Unknown category is dropped. */
  memset(&cl, 0, sizeof(cl));
  const char *bogus = "R cat=bogus msg=\"x\"";
  take_line(&cl, &src, bogus);
  TH_CHECK(cl.disposition.category == DISP_NONE);

  /* A `gate=`/`cat=` substring inside the quoted message is not mistaken for a
   * field: fields come from parsed keys, so message text supplies none. */
  memset(&cl, 0, sizeof(cl));
  const char *tricky = "R cat=absent msg=\"weird cat=x gate=y text\"";
  take_line(&cl, &src, tricky);
  TH_CHECK(cl.disposition.category == DISP_ABSENT);
  TH_CHECK(cl.disposition.gate[0] == '\0');
  TH_CHECK(strcmp(cl.disposition.message, "weird cat=x gate=y text") == 0);

  /* A wire result line tags a record and leaves the disposition empty. */
  reset_results();
  memset(&cl, 0, sizeof(cl));
  TH_CHECK(capture_helper(emit_base_helper, buf, sizeof(buf)) == 1);
  TH_CHECK(take_line(&cl, &src, buf) == 1);
  TH_CHECK(cl.disposition.category == DISP_NONE);
}

/* The disposition parser commits only a record it has fully validated, and is
 * as strict about its key set as the address and scalar parsers are about
 * theirs. kasld_disposition() cannot emit any of the lines below, and
 * check-component-output stops a component hand-writing one — so these hold the
 * parser to its own contract rather than relying on either of those. */
static void test_disposition_rejects_malformed(void) {
  const struct capture_source src = {0, "c", "timing"};
  struct component_log cl;

  /* A rejected line leaves an established record untouched. Components are
   * contracted to emit at most one R line; the captured record does not depend
   * on every component honouring that. */
  memset(&cl, 0, sizeof(cl));
  const char *good = "R cat=mitigation gate=kpti msg=\"KPTI active\"";
  take_line(&cl, &src, good);
  TH_CHECK(cl.disposition.category == DISP_MITIGATION);
  const char *junk = "R garbage with no category at all";
  take_line(&cl, &src, junk);
  TH_CHECK(cl.disposition.category == DISP_MITIGATION); /* survived */
  TH_CHECK(strcmp(cl.disposition.gate, "kpti") == 0);

  /* Each of these rejects the whole line. `cat` is read from a parsed key, so
   * neither a message body nor a key merely ending in "cat" can supply one. */
  static const char *const bad[] = {
      "R xcat=mitigation gate=kpti msg=\"m\"",  /* key ending in "cat" */
      "R gate=x msg=\"see cat=absent detail\"", /* category only in prose */
      "R cat=absent bogus=1 msg=\"m\"",         /* unknown key */
      "R cat=absent cat=disabled",              /* repeated key */
      "R cat=absent msg=\"unterminated",        /* no closing quote */
      "R cat=absent msg=bare",                  /* message not quoted */
      "R cat=mitigation gate= msg=\"m\"",       /* gate naming nothing */
      "R cat=absent extra",                     /* bare token, not key=value */
  };
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    memset(&cl, 0, sizeof(cl));
    take_line(&cl, &src, bad[i]);
    TH_CHECK(cl.disposition.category == DISP_NONE);
  }

  /* Over-length gate and message reject rather than truncate — the same
   * no-silent-narrowing rule the region/name parser follows. */
  char big[MAX_LINE_LEN];
  memset(&cl, 0, sizeof(cl));
  int n = snprintf(big, sizeof(big), "R cat=mitigation gate=");
  memset(big + n, 'G', DISP_GATE_LEN);
  big[n + DISP_GATE_LEN] = '\0';
  take_line(&cl, &src, big);
  TH_CHECK(cl.disposition.category == DISP_NONE);

  memset(&cl, 0, sizeof(cl));
  n = snprintf(big, sizeof(big), "R cat=absent msg=\"");
  memset(big + n, 'M', DISP_MSG_LEN);
  big[n + DISP_MSG_LEN] = '"';
  big[n + DISP_MSG_LEN + 1] = '\0';
  take_line(&cl, &src, big);
  TH_CHECK(cl.disposition.category == DISP_NONE);

  /* Well-formed records still parse, including a message carrying text that
   * looks like other fields, and fields given in either order. */
  memset(&cl, 0, sizeof(cl));
  const char *tricky = "R cat=absent msg=\"weird cat=x gate=y text\"";
  take_line(&cl, &src, tricky);
  TH_CHECK(cl.disposition.category == DISP_ABSENT);
  TH_CHECK(cl.disposition.gate[0] == '\0');
  TH_CHECK(strcmp(cl.disposition.message, "weird cat=x gate=y text") == 0);

  memset(&cl, 0, sizeof(cl));
  const char *reordered = "R msg=\"m\" gate=kpti cat=mitigation";
  take_line(&cl, &src, reordered);
  TH_CHECK(cl.disposition.category == DISP_MITIGATION);
  TH_CHECK(strcmp(cl.disposition.gate, "kpti") == 0);
  TH_CHECK(strcmp(cl.disposition.message, "m") == 0);
}

/* =========================================================================
 * CONF_UNKNOWN rejection at helpers
 * ========================================================================= */
static int emit_with_conf_unknown_base(void) {
  return kasld_result_base(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT, FX_TEXT, NULL,
                           CONF_UNKNOWN);
}
static int emit_with_conf_unknown_sample(void) {
  return kasld_result_sample(KASLD_TYPE_PHYS, REGION_RAM, 0x1000, NULL,
                             CONF_UNKNOWN);
}

static int emit_with_invalid_type(void) {
  return kasld_result_base(KASLD_TYPE_UNKNOWN, REGION_KERNEL_TEXT, FX_TEXT,
                           NULL, CONF_PARSED);
}

static int emit_with_region_unknown(void) {
  return kasld_result_base(KASLD_TYPE_VIRT, REGION_UNKNOWN, 0x1000, NULL,
                           CONF_PARSED);
}

static void test_helpers_reject_conf_unknown(void) {
  char buf[512];
  /* Redirect stderr to /dev/null so the warning doesn't pollute test output. */
  int saved = dup(fileno(stderr));
  FILE *devnull = fopen("/dev/null", "w");
  dup2(fileno(devnull), fileno(stderr));

  /* All five helpers must reject CONF_UNKNOWN. */
  TH_CHECK(capture_helper(emit_with_conf_unknown_base, buf, sizeof(buf)) == 0);
  TH_CHECK(buf[0] == '\0'); /* no wire output */
  TH_CHECK(capture_helper(emit_with_conf_unknown_sample, buf, sizeof(buf)) ==
           0);
  TH_CHECK(buf[0] == '\0');

  /* Same for invalid type and REGION_UNKNOWN. */
  TH_CHECK(capture_helper(emit_with_invalid_type, buf, sizeof(buf)) == 0);
  TH_CHECK(buf[0] == '\0');
  TH_CHECK(capture_helper(emit_with_region_unknown, buf, sizeof(buf)) == 0);
  TH_CHECK(buf[0] == '\0');

  dup2(saved, fileno(stderr));
  close(saved);
  fclose(devnull);
}

/* =========================================================================
 * Provenance dedup + full retention (the cap no longer binds)
 * ========================================================================= */
static void test_merge_dedups_provenance(void) {
  reset_results();
  /* Three base contributors at the SAME lo (so lo_only_conflict permits
   * merging) but with one origin duplicated. After merge the duplicate
   * origin must appear only once. Use HAS_LO records (not HAS_SAMPLE) so
   * samples_conflict doesn't prevent merging. */
  for (int i = 0; i < 3; i++) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_VIRT;
    r->region = REGION_KERNEL_IMAGE;
    r->pos = POS_BASE;
    r->conf = CONF_HEURISTIC;
    r->lo = FX_TEXT;
    r->set_mask = LO_SET;
    add_origin(r, i == 1 ? "src-b" : "src-a");
    r->method_set = 1u << KM_HEURISTIC;
  }
  merge_pushed();
  TH_CHECK(num_results == 1);
  struct result *r = &results[0];
  /* "src-a" appears twice in the contributors but only once in the merged
   * origin list. */
  TH_CHECK(origin_set_count(&r->origins) == 2);
  TH_CHECK(origin_set_has(&r->origins, test_origin("src-a")));
  TH_CHECK(origin_set_has(&r->origins, test_origin("src-b")));
}

static void test_merge_keeps_all_contributors(void) {
  reset_results();
  /* Many distinct-origin contributors at the same lo. Provenance is a bitset
   * over the whole discovery table, so the merged record keeps every one and no
   * contributor count below MAX_COMPONENTS can truncate. */
  const int n = 40;
  for (int i = 0; i < n; i++) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_VIRT;
    r->region = REGION_KERNEL_IMAGE;
    r->pos = POS_BASE;
    r->conf = CONF_HEURISTIC;
    r->lo = FX_TEXT; /* same lo so lo_only_conflict permits merge */
    r->set_mask = LO_SET;
    char nm[32];
    snprintf(nm, sizeof(nm), "src-%d", i);
    add_origin(r, nm);
  }
  merge_pushed();

  TH_CHECK(num_results == 1);
  TH_CHECK(origin_set_count(&results[0].origins) ==
           n); /* all kept, none truncated */
}

/* =========================================================================
 * Phys/virt linkage: P and V records with same region+name stay separate
 * ========================================================================= */
static void test_phys_virt_linkage_stays_two_records(void) {
  reset_results();
  /* P initrd extent */
  struct result *p = push_result();
  p->type = KASLD_TYPE_PHYS;
  p->region = REGION_INITRD;
  p->pos = POS_BASE;
  p->conf = CONF_PARSED;
  p->lo = 0x33000000;
  p->hi = 0x333fffff;
  p->set_mask = LO_SET | HI_SET;

  /* V initrd extent — same region+name as the P extent above, different type.
   * This fixture exercises the merge invariant (PHYS and VIRT of the same
   * region+name must not collapse). No in-tree component currently emits
   * VIRT/REGION_INITRD via a directmap projection — components project to
   * REGION_DIRECTMAP — but a direct virt leak of the initrd region (e.g. a
   * kernel-logged initrd virt) would still land here. */
  struct result *v = push_result();
  v->type = KASLD_TYPE_VIRT;
  v->region = REGION_INITRD;
  v->pos = POS_BASE;
  v->conf = CONF_DERIVED;
  v->lo = (unsigned long)PAGE_OFFSET + 0x33000000ul;
  v->hi = (unsigned long)PAGE_OFFSET + 0x333ffffful;
  v->set_mask = LO_SET | HI_SET;

  merge_pushed();
  /* Must stay two records — type discriminates. */
  TH_CHECK(num_results == 2);
  /* select_anchor returns the right one per type. */
  const struct result *picked_p =
      select_anchor(KASLD_TYPE_PHYS, REGION_INITRD, &module_band);
  const struct result *picked_v =
      select_anchor(KASLD_TYPE_VIRT, REGION_INITRD, &module_band);
  TH_CHECK(picked_p && picked_p->type == KASLD_TYPE_PHYS);
  TH_CHECK(picked_v && picked_v->type == KASLD_TYPE_VIRT);
}

/* =========================================================================
 * result_in_bounds against the module band
 * ========================================================================= */
static void test_result_in_bounds_follows_the_module_band(void) {
  /* A module address the band covers is accepted. Once the band has moved off
   * it the address is rejected where the module region moves with PAGE_OFFSET,
   * and still accepted where the architecture's own range is what bounds it. */
  const unsigned long va = (unsigned long)MODULES_START + 0x2000ul;
  const struct kasld_module_band covers = {va - 0x1000ul, va + 0x1000ul};
  const struct kasld_module_band above = {va + 0x1000ul, va + 0x2000ul};
  struct result r;
  result_init(&r);
  r.type = KASLD_TYPE_VIRT;
  r.region = REGION_MODULE;
  r.pos = POS_INTERIOR;
  r.conf = CONF_PARSED;
  r.sample = va;
  r.set_mask = SAMPLE_SET;
  TH_CHECK(result_in_bounds(&r, &covers) == 1);
  TH_CHECK(result_in_bounds(&r, &above) == !TEXT_TRACKS_DIRECTMAP);
  /* A range is in the band only where both its ends are. */
  r.pos = POS_BASE;
  r.lo = va;
  r.hi = covers.hi;
  r.set_mask = LO_SET | HI_SET;
  TH_CHECK(result_in_bounds(&r, &covers) == 1);
  r.hi = covers.hi + 1;
  TH_CHECK(result_in_bounds(&r, &covers) == !TEXT_TRACKS_DIRECTMAP);
}

/* =========================================================================
 * Synthesized result: a producer constructs one via result_init()
 * ========================================================================= */
static void test_synthesized_result_sets_fields_correctly(void) {
  reset_results();
  /* Simulate what a derived-result-emitting component does. */
  struct result *r = &results[num_results++];
  result_init(r);
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_INITRD;
  /* name stays "" — canonical region anchor */
  r->pos = POS_BASE;
  r->conf = CONF_DERIVED;
  r->lo = (unsigned long)PAGE_OFFSET + 0x33000000ul;
  r->hi = (unsigned long)PAGE_OFFSET + 0x333ffffful;
  r->set_mask = LO_SET | HI_SET;
  add_origin(r, "inference:my_plugin");
  r->method_set = 1u << KM_DERIVED;

  /* Round-trip through result_in_bounds and select_anchor. */
  TH_CHECK(result_in_bounds(r, &module_band) == 1);
  const struct result *picked =
      select_anchor(KASLD_TYPE_VIRT, REGION_INITRD, &module_band);
  TH_CHECK(picked == r);
  /* set_mask correctly reflects what was set. */
  TH_CHECK(HAS_LO(picked) && HAS_HI(picked));
  TH_CHECK(!HAS_SAMPLE(picked));
}

/* Each image base is stated on its own axis, with the _stext seen on that axis
 * beside it. */
static void test_report_resolution_gives_each_base_its_axis(void) {
  static const struct {
    enum kasld_addr_type type;
    enum kasld_quantity q;
    unsigned long base;
  } axes[] = {
      {KASLD_TYPE_VIRT, Q_VIRT_IMAGE_BASE,
       (unsigned long)KERNEL_VIRT_TEXT_DEFAULT},
      {KASLD_TYPE_PHYS, Q_PHYS_IMAGE_BASE, (unsigned long)KERNEL_PHYS_DEFAULT},
  };
  struct engine e;
  struct kasld_report rep;

  reset_results();
  start_unresolved(&e);
  for (unsigned long i = 0; i < 2; i++) {
    struct result *r = push_result();
    r->type = axes[i].type;
    r->region = REGION_KERNEL_TEXT;
    r->pos = POS_BASE;
    r->conf = CONF_PARSED;
    r->lo = axes[i].base + 0x1000ul * (i + 1);
    r->set_mask = LO_SET;
    e.est[axes[i].q].lo = e.est[axes[i].q].hi = axes[i].base;
  }
  report_from(&e, NULL, &rep);
  for (unsigned long i = 0; i < 2; i++) {
    const struct kasld_report_quantity *it = kasld_report_find(&rep, axes[i].q);
    TH_CHECK(it != NULL && it->has_point && it->point == axes[i].base);
    TH_CHECK(it->has_stext && it->stext == axes[i].base + 0x1000ul * (i + 1));
  }
}

/* Where nothing proven names the base, the all-signals resolution does; and a
 * reported base outside that resolution's window is not stated. */
static void test_report_resolution_weighs_the_likely_window(void) {
  struct estimate likely[Q__COUNT];
  memset(likely, 0, sizeof(likely));
  const struct kasld_resolutions res = resolutions_from(unresolved(), likely);

  reset_results();
  likely[Q_VIRT_IMAGE_BASE].lo = likely[Q_VIRT_IMAGE_BASE].hi = FX_TEXT;
  TH_CHECK(base_is(KASLD_TYPE_VIRT, &res, FX_TEXT));

  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_KERNEL_IMAGE;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = FX_TEXT;
  r->set_mask = LO_SET;
  likely[Q_VIRT_IMAGE_BASE].hi = FX_TEXT + FX_STEP;
  TH_CHECK(base_is(KASLD_TYPE_VIRT, &res, FX_TEXT));
  likely[Q_VIRT_IMAGE_BASE].lo = FX_TEXT + FX_STEP;
  likely[Q_VIRT_IMAGE_BASE].hi = FX_TEXT + 2 * FX_STEP;
  TH_CHECK(!base_located(KASLD_TYPE_VIRT, &res));
}

/* An image can be at physical address 0: that is where ppc64 runs its kernel.
 * It is a located base like any other, whether a resolution pins it or a record
 * names it, and no base is a different answer. */
static void test_report_resolution_locates_a_base_at_zero(void) {
  struct engine e;
  struct kasld_report rep;
  const struct kasld_report_quantity *it;

  reset_results();
  start_unresolved(&e);
  const struct kasld_resolutions res = resolutions_from(&e, NULL);
  e.est[Q_PHYS_IMAGE_BASE].lo = 0;
  e.est[Q_PHYS_IMAGE_BASE].hi = 0x4000000ul;
  TH_CHECK(!base_located(KASLD_TYPE_PHYS, &res));
  report_from(&e, NULL, &rep);
  it = kasld_report_find(&rep, Q_PHYS_IMAGE_BASE);
  TH_CHECK(it != NULL && !it->has_point);

  struct result *r = push_result();
  r->type = KASLD_TYPE_PHYS;
  r->region = REGION_KERNEL_IMAGE;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = 0;
  r->set_mask = LO_SET;
  TH_CHECK(base_is(KASLD_TYPE_PHYS, &res, 0));

  reset_results();
  e.est[Q_PHYS_IMAGE_BASE].hi = 0;
  TH_CHECK(base_is(KASLD_TYPE_PHYS, &res, 0));
  report_from(&e, NULL, &rep);
  it = kasld_report_find(&rep, Q_PHYS_IMAGE_BASE);
  TH_CHECK(it != NULL && it->has_point && it->point == 0);
}

static void add_scalar(struct engine *e, enum kasld_scalar_fact fact,
                       unsigned long value, enum kasld_confidence conf) {
  struct observation *o = &e->ev.obs[e->ev.n_obs++];
  o->valid = 1;
  o->id = (uint32_t)e->ev.n_obs;
  o->value_kind = OBS_SCALAR;
  o->scalar_fact = fact;
  o->scalar_value = value;
  o->conf = conf;
}

/* The slide is measured from the address the evidence says the image was linked
 * at, and is only likely where that evidence is below the sound floor. */
static void test_report_resolution_slide_is_from_the_link_address(void) {
#if IMAGE_LINK_BASE == LINK_BASE_LOAD_PHYSICAL_ADDR ||                         \
    IMAGE_LINK_BASE == LINK_BASE_CONSTANT
#if IMAGE_LINK_BASE == LINK_BASE_CONSTANT
  static const enum kasld_confidence confs[] = {CONF_PARSED};
  const enum kasld_quantity q = Q_VIRT_IMAGE_BASE;
  const unsigned long link = (unsigned long)LINK_BASE_VIRT;
  const unsigned long moved = 4 * (unsigned long)KASLR_VIRT_ALIGN;
#else
  static const enum kasld_confidence confs[] = {CONF_PARSED, CONF_HEURISTIC};
  const enum kasld_quantity q = Q_PHYS_IMAGE_BASE;
  const unsigned long link = 0x1000000ul;
  const unsigned long moved = 0x4000000ul;
#endif
  reset_results();
  num_scalar_facts = 0;
  for (size_t i = 0; i < sizeof(confs) / sizeof(confs[0]); i++) {
    struct engine e;
    struct kasld_report rep;
    const struct kasld_report_quantity *it;
    start_unresolved(&e);
#if IMAGE_LINK_BASE == LINK_BASE_LOAD_PHYSICAL_ADDR
    add_scalar(&e, SF_PHYSICAL_START, link, confs[i]);
    add_scalar(&e, SF_PHYS_KERNEL_ALIGN, 0x200000ul, CONF_PARSED);
#endif
    e.est[q].lo = e.est[q].hi = link + moved;
    report_from(&e, NULL, &rep);
    it = kasld_report_find(&rep, q);
    TH_CHECK(it != NULL && it->has_slide == KASLR_SUPPORTED);
#if KASLR_SUPPORTED
    TH_CHECK(it->slide == (long)moved && it->link == link);
    TH_CHECK(it->link_likely == (confs[i] < KASLD_SOUND_FLOOR));
#endif
  }
#endif
}

/* The direct map and vmalloc are counted against the window the kernel draws
 * their bases from. It is sized from the amount of memory, and one known only
 * from evidence below the sound floor sizes nothing. */
static void test_report_resolution_region_tops_follow_the_memory(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  const unsigned long step = (unsigned long)RANDOMIZE_MEMORY_ALIGN;
  unsigned long direct[2], vmalloc[2];
  struct kasld_rm_budget b;

  reset_results();
  for (int weak = 0; weak < 2; weak++) {
    struct engine e;
    struct kasld_report rep;
    struct constraint c;
    const struct kasld_report_quantity *it;
    memset(&e, 0, sizeof(e));
    memset(&c, 0, sizeof(c));
    for (int q = 0; q < Q__COUNT; q++)
      quantities[q].init_top(&e.est[q]);
    c.q = Q_VA_BITS;
    c.op = C_EQUALS;
    c.value = 48;
    c.conf = CONF_PARSED;
    c.id = 1;
    estimate_meet(&e.est[Q_VA_BITS], &quantities[Q_VA_BITS], &c);
    add_scalar(&e, SF_PHYS_MAX_PFN, 0x400000ul,
               weak ? CONF_HEURISTIC : CONF_PARSED);
    TH_CHECK(kasld_rm_budget_from_evidence(&e.ev, e.est, &b));

    report_from(&e, NULL, &rep);
    it = kasld_report_find(&rep, Q_PAGE_OFFSET);
    TH_CHECK(it != NULL);
    direct[weak] = it->entropy_top;
    it = kasld_report_find(&rep, Q_VMALLOC_BASE);
    TH_CHECK(it != NULL);
    vmalloc[weak] = it->entropy_top;
  }
  TH_CHECK(direct[0] == (b.hi - b.lv.vaddr_min) / step + 1);
  TH_CHECK(vmalloc[0] == (b.vmalloc_hi - b.vmalloc_lo) / step + 1);
  TH_CHECK(direct[1] != direct[0]);
  TH_CHECK(vmalloc[1] != vmalloc[0]);
#endif
}

/* The report gives the KASLR state the facts settle, or the architecture's own
 * where it has no KASLR, and says when the facts came from a capture -- which
 * is what this suite stages. */
static void test_report_resolution_gives_the_kaslr_state(void) {
  struct kasld_report rep;

  reset_results();
  num_scalar_facts = 0;
  report_from(unresolved(), NULL, &rep);
  TH_CHECK(rep.posture ==
           (KASLR_SUPPORTED ? RPOSTURE_RANDOMIZED : RPOSTURE_UNSUPPORTED));
  TH_CHECK(rep.replay == 1);

  memset(&scalar_facts[0], 0, sizeof(scalar_facts[0]));
  scalar_facts[0].fact = SF_VIRT_KASLR_DISABLED;
  scalar_facts[0].value = 1;
  scalar_facts[0].conf = CONF_PARSED;
  num_scalar_facts = 1;
  report_from(unresolved(), NULL, &rep);
  TH_CHECK(rep.posture ==
           (KASLR_SUPPORTED ? RPOSTURE_DISABLED : RPOSTURE_UNSUPPORTED));
  num_scalar_facts = 0;
}

/* =========================================================================
 * What the report states from a resolution: no record of a base
 * ========================================================================= */

static void test_report_resolution_locates_no_base_without_a_record(void) {
  reset_results();
  TH_CHECK(!virt_base_located(unresolved()));
}

/* =========================================================================
 * is_phys_dram_region predicate
 *
 * Used by evidence_lowest_address_in_dram(), mmio_floor_phys_ceiling and
 * phys_virt_synth. A kernel-image region classed as not-DRAM is silently left
 * out of what they infer.
 * ========================================================================= */
static void test_is_phys_dram_region_includes_ram_landmarks(void) {
  TH_CHECK(is_phys_dram_region(REGION_RAM));
  TH_CHECK(is_phys_dram_region(REGION_DMA32));
  TH_CHECK(is_phys_dram_region(REGION_INITRD));
  TH_CHECK(is_phys_dram_region(REGION_RESERVED_MEM));
  TH_CHECK(is_phys_dram_region(REGION_SWIOTLB));
  TH_CHECK(is_phys_dram_region(REGION_VMCOREINFO));
  TH_CHECK(is_phys_dram_region(REGION_CRASHKERNEL));
  TH_CHECK(is_phys_dram_region(REGION_PMEM));
  TH_CHECK(is_phys_dram_region(REGION_ACPI_TABLE));
  TH_CHECK(is_phys_dram_region(REGION_ACPI_NVS));
  TH_CHECK(is_phys_dram_region(REGION_NUMA_NODE));
}

static void test_is_phys_dram_region_includes_kernel_image(void) {
  /* The kernel is loaded into physical RAM, so its phys leaks live in
   * DRAM. The regression that triggered the virt_page_offset-derivation hunt
   * was caused by this predicate excluding kernel_image regions. */
  TH_CHECK(is_phys_dram_region(REGION_KERNEL_TEXT));
  TH_CHECK(is_phys_dram_region(REGION_KERNEL_DATA));
  TH_CHECK(is_phys_dram_region(REGION_KERNEL_BSS));
  TH_CHECK(is_phys_dram_region(REGION_KERNEL_IMAGE));
}

static void test_is_phys_dram_region_excludes_non_dram(void) {
  /* MMIO is physical but not DRAM. */
  TH_CHECK(!is_phys_dram_region(REGION_MMIO));
  TH_CHECK(!is_phys_dram_region(REGION_PCI_MMIO));
  /* EFI_MEMMAP is structurally a descriptor, not necessarily DRAM-resident. */
  TH_CHECK(!is_phys_dram_region(REGION_EFI_MEMMAP));
  /* Virtual-only abstract regions. */
  TH_CHECK(!is_phys_dram_region(REGION_DIRECTMAP));
  TH_CHECK(!is_phys_dram_region(REGION_PAGE_OFFSET));
  TH_CHECK(!is_phys_dram_region(REGION_VMALLOC));
  TH_CHECK(!is_phys_dram_region(REGION_VMEMMAP));
  TH_CHECK(!is_phys_dram_region(REGION_MODULE));
  TH_CHECK(!is_phys_dram_region(REGION_MODULE_BAND));
  /* Sentinel. */
  TH_CHECK(!is_phys_dram_region(REGION_UNKNOWN));
}

/* =========================================================================
 * result_in_bounds: PHYS records in kernel-image regions
 *
 * Kernel-image regions (KERNEL_TEXT, KERNEL_DATA, KERNEL_BSS, KERNEL_IMAGE)
 * legitimately carry PHYS leaks (the kernel is loaded into RAM). The
 * regression hunt found that virt-only static_vas for these regions
 * rejected every PHYS leak — costing us the kernel_bss:cr3 record that
 * was needed to derive virt_page_offset via phys_virt_synth.
 * ========================================================================= */
static void test_result_in_bounds_accepts_phys_kernel_image(void) {
  struct result r;
  result_init(&r);
  r.type = KASLD_TYPE_PHYS;
  /* A physical kernel-image leak at a plausible load address (kept within
   * 32-bit so the fixture is valid on 32-bit arches too). */
  r.sample = 0x19446000ul;
  r.set_mask = SAMPLE_SET;

  /* All four kernel-image regions must accept a phys sample. */
  r.region = REGION_KERNEL_TEXT;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
  r.region = REGION_KERNEL_DATA;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
  r.region = REGION_KERNEL_BSS;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
  r.region = REGION_KERNEL_IMAGE;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
}

/* =========================================================================
 * PAGE_OFFSET records are checked against the arch's own bounds
 *
 * Checking one against anything the run resolved would be circular: inference
 * over one record could tighten the bound that then rejects another.
 * ========================================================================= */
static void test_page_offset_in_bounds_ignores_the_module_band(void) {
  const struct kasld_module_band elsewhere = {0, 0};
  struct result r;
  result_init(&r);
  r.type = KASLD_TYPE_VIRT;
  r.region = REGION_PAGE_OFFSET;
  r.pos = POS_BASE;
  r.conf = CONF_PARSED;
  r.lo = (unsigned long)PAGE_OFFSET;
  r.set_mask = LO_SET;
  TH_CHECK(result_in_bounds(&r, &module_band) == 1);
  TH_CHECK(result_in_bounds(&r, &elsewhere) == 1);
}

/* =========================================================================
 * select_anchor skips out-of-bounds records
 *
 * If a record is rendered out-of-bounds by inference-tightened layout,
 * select_anchor must not return it. Verifies the select_anchor →
 * result_in_bounds gating wired correctly.
 * ========================================================================= */
static void test_select_anchor_skips_out_of_bounds(void) {
  reset_results();
  /* A record in a region whose VAS is static and bounded, with an
   * address outside that VAS. */
  struct result *r = push_result();
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_VMALLOC; /* has static_vas = {KERNEL_VIRT_VAS_START,
                                 KERNEL_VIRT_VAS_END} */
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  /* An address just outside the region's VAS window for the current arch.
   * Prefer one above the ceiling (some arches put the floor at 0, so
   * "below the floor" is not always available). */
  {
    unsigned long vlo = region_info[REGION_VMALLOC].static_vas.lo;
    unsigned long vhi = region_info[REGION_VMALLOC].static_vas.hi;
    r->lo = (vhi < ULONG_MAX) ? vhi + 1 : vlo - 1;
  }
  r->set_mask = LO_SET;

  TH_CHECK(result_in_bounds(r, &module_band) == 0);
  /* select_anchor must skip it. */
  TH_CHECK(select_anchor(KASLD_TYPE_VIRT, REGION_VMALLOC, &module_band) ==
           NULL);
}

/* =========================================================================
 * Merging a sample that lies above an extent
 * ========================================================================= */
/* Symmetric to test_merge_keeps_sample_outside_extent_separate: a sample
 * above the extent's hi is a distinct witness, not a refinement. */
static void test_merge_keeps_sample_above_hi_separate(void) {
  reset_results();
  struct result *base = push_result();
  base->type = KASLD_TYPE_PHYS;
  base->region = REGION_INITRD;
  base->pos = POS_BASE;
  base->conf = CONF_PARSED;
  base->lo = 0x1000;
  base->hi = 0x1fff;
  base->set_mask = LO_SET | HI_SET;

  struct result *sample = push_result();
  sample->type = KASLD_TYPE_PHYS;
  sample->region = REGION_INITRD;
  sample->pos = POS_INTERIOR;
  sample->conf = CONF_HEURISTIC;
  sample->sample = 0x5000; /* ABOVE hi */
  sample->set_mask = SAMPLE_SET;

  merge_pushed();
  TH_CHECK(num_results == 2);
}

/* =========================================================================
 * Merge is idempotent: a merged set merges to itself
 * ========================================================================= */
static void test_merge_is_idempotent(void) {
  reset_results();
  /* Four contributors to a single (PHYS, RAM) record at the same lo so
   * lo_only_conflict permits merging. */
  for (int i = 0; i < 4; i++) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_PHYS;
    r->region = REGION_RAM;
    r->pos = POS_BASE;
    r->conf = CONF_PARSED;
    r->lo = 0x1000ul;
    r->set_mask = LO_SET;
    char nm[32];
    snprintf(nm, sizeof(nm), "src-%d", i);
    add_origin(r, nm);
  }
  merge_pushed();
  TH_CHECK(num_results == 1);
  unsigned long lo_after_first = results[0].lo;
  uint32_t mask_after_first = results[0].set_mask;
  int prov_after_first = origin_set_count(&results[0].origins);

  /* Run again — must be a no-op. */
  merge_pushed();
  TH_CHECK(num_results == 1);
  TH_CHECK(results[0].lo == lo_after_first);
  TH_CHECK(results[0].set_mask == mask_after_first);
  TH_CHECK(origin_set_count(&results[0].origins) == prov_after_first);
}

/* The merged set is computed from the filed records and nothing else: filing
 * one more and merging again gives what merging them all at once does, and the
 * filed records stay as their components stated them. */
static void file_base(unsigned long lo, enum kasld_confidence conf,
                      const char *by) {
  struct result *r = push_filed();
  r->type = KASLD_TYPE_PHYS;
  r->region = REGION_RAM;
  r->pos = POS_BASE;
  r->conf = conf;
  r->lo = lo;
  r->set_mask = LO_SET;
  add_origin(r, by);
}

static void test_merged_set_comes_from_the_filed_records(void) {
  reset_results();
  file_base(0x1000ul, CONF_TIMING, "src-weak");
  merge_results();
  TH_CHECK(num_results == 1 && results[0].conf == CONF_TIMING);

  file_base(0x1000ul, CONF_PARSED, "src-strong");
  file_base(0x9000ul, CONF_PARSED, "src-elsewhere");
  for (int again = 0; again < 2; again++) {
    merge_results();
    TH_CHECK(num_results == 2);
    TH_CHECK(results[0].lo == 0x1000ul && results[0].conf == CONF_PARSED);
    TH_CHECK(origin_set_count(&results[0].origins) == 2);
    TH_CHECK(results[1].lo == 0x9000ul);
  }

  TH_CHECK(num_filed_results == 3);
  TH_CHECK(filed_results[0].conf == CONF_TIMING);
  TH_CHECK(filed_results[1].conf == CONF_PARSED);
  for (int i = 0; i < num_filed_results; i++)
    TH_CHECK(origin_set_count(&filed_results[i].origins) == 1);

  /* Nothing filed leaves nothing merged. */
  num_filed_results = 0;
  merge_results();
  TH_CHECK(num_results == 0);
  reset_results();
}

/* =========================================================================
 * Merge: capture order is irrelevant
 *
 * Records are filed in component completion order, which the worker pool
 * makes vary between runs. merge_records() opens by sorting into a canonical
 * content order so the merged set is a pure function of the record SET.
 *
 * The scenario below is the one that makes this load-bearing rather than
 * cosmetic: the refusal predicates are NOT transitive. A record carrying no
 * sample is sample-compatible with every other, so an unsorted pass could
 * anchor a group on it and admit a candidate that the canonically-first
 * record would have refused — a different grouping from the same evidence.
 * ========================================================================= */
static void seed_merge_permutation(const int *order, int n) {
  reset_results();
  for (int k = 0; k < n; k++) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_PHYS;
    r->region = REGION_RAM;
    r->conf = CONF_PARSED;
    switch (order[k]) {
    case 0: /* bare bound, no sample: compatible with both samples below */
      r->pos = POS_BASE;
      r->lo = 0x1000ul;
      r->set_mask = LO_SET;
      add_origin(r, "src-bound");
      break;
    case 1: /* sample witness A */
      r->pos = POS_INTERIOR;
      r->sample = 0x2000ul;
      r->set_mask = SAMPLE_SET;
      add_origin(r, "src-sample-a");
      break;
    default: /* sample witness B — conflicts with A, not with the bound */
      r->pos = POS_INTERIOR;
      r->sample = 0x3000ul;
      r->set_mask = SAMPLE_SET;
      add_origin(r, "src-sample-b");
      break;
    }
  }
  merge_pushed();
}

static void test_merge_is_capture_order_independent(void) {
  const int forward[3] = {0, 1, 2};
  const int reverse[3] = {2, 1, 0};
  const int middle[3] = {1, 0, 2};

  seed_merge_permutation(forward, 3);
  int n_ref = num_results;
  struct result ref[3];
  TH_CHECK(n_ref <= (int)(sizeof(ref) / sizeof(ref[0])));
  for (int i = 0; i < n_ref; i++)
    ref[i] = results[i];

  const int *perms[2] = {reverse, middle};
  for (int p = 0; p < 2; p++) {
    seed_merge_permutation(perms[p], 3);
    TH_CHECK(num_results == n_ref);
    for (int i = 0; i < n_ref; i++) {
      /* Same records, in the same slots — not merely the same set. */
      TH_CHECK(results[i].type == ref[i].type);
      TH_CHECK(results[i].region == ref[i].region);
      TH_CHECK(results[i].pos == ref[i].pos);
      TH_CHECK(results[i].conf == ref[i].conf);
      TH_CHECK(results[i].set_mask == ref[i].set_mask);
      TH_CHECK(results[i].lo == ref[i].lo);
      TH_CHECK(results[i].hi == ref[i].hi);
      TH_CHECK(results[i].sample == ref[i].sample);
      TH_CHECK(memcmp(&results[i].origins, &ref[i].origins,
                      sizeof(ref[i].origins)) == 0);
    }
  }
}

/* Two components publishing the same extent leave two records equal in every
 * value field: covering extents never merge. Their slots are decided by the
 * contributors, so the order they were captured in cannot change them. */
static void seed_shared_extent(int reverse) {
  static const char *const src[2] = {"src-extent-a", "src-extent-b"};
  reset_results();
  for (int k = 0; k < 2; k++) {
    struct result *r = push_result();
    r->type = KASLD_TYPE_PHYS;
    r->region = REGION_RAM;
    r->conf = CONF_PARSED;
    r->pos = POS_EXTENT;
    r->lo = 0x100000ul;
    r->hi = 0x1ffffffful;
    r->set_mask = LO_SET | HI_SET;
    add_origin(r, src[reverse ? 1 - k : k]);
  }
  merge_pushed();
}

static void test_merge_orders_shared_extents_by_contributor(void) {
  seed_shared_extent(0);
  TH_CHECK(num_results == 2);
  struct origin_set first = results[0].origins;
  struct origin_set second = results[1].origins;

  seed_shared_extent(1);
  TH_CHECK(num_results == 2);
  TH_CHECK(memcmp(&results[0].origins, &first, sizeof(first)) == 0);
  TH_CHECK(memcmp(&results[1].origins, &second, sizeof(second)) == 0);
  /* The lower discovery slot sorts first. */
  TH_CHECK(origin_set_has(&results[0].origins, test_origin("src-extent-a")));
}

/* =========================================================================
 * Parser: key order is irrelevant
 *
 * Spec rule: tail keys may appear in any order. The two-stage parser
 * collects all keys before sz→hi normalization, so `sz` before `lo` must
 * work the same as `lo` before `sz`.
 * ========================================================================= */
static void test_parse_key_order_independent(void) {
  reset_results();
  /* Canonical order. */
  TH_CHECK(parse_line("P initrd pos=base conf=parsed lo=0x100000 hi=0x1fffff",
                      NULL, NULL) == 1);
  struct result a = filed_results[0];

  reset_results();
  /* Permuted order. */
  TH_CHECK(parse_line("P initrd hi=0x1fffff lo=0x100000 conf=parsed pos=base",
                      NULL, NULL) == 1);
  struct result b = filed_results[0];

  TH_CHECK(a.lo == b.lo);
  TH_CHECK(a.hi == b.hi);
  TH_CHECK(a.pos == b.pos);
  TH_CHECK(a.conf == b.conf);
  TH_CHECK(a.set_mask == b.set_mask);
}

static void test_parse_sz_before_lo_normalizes(void) {
  /* Critical: sz needs lo to compute hi. If the parser were streaming, sz
   * before lo would fail (lo unknown yet). The two-stage design must
   * collect both keys before normalizing. */
  reset_results();
  TH_CHECK(parse_line("P initrd pos=base conf=parsed sz=0x10000 lo=0x100000",
                      NULL, NULL) == 1);
  TH_CHECK(num_filed_results == 1);
  TH_CHECK(HAS_LO(&filed_results[0]) && HAS_HI(&filed_results[0]));
  TH_CHECK(filed_results[0].lo == 0x100000ul);
  TH_CHECK(filed_results[0].hi == 0x10ffffu); /* lo + sz - 1 */
}

/* =========================================================================
 * region_info: every region has a non-empty wire_name and a section_name
 *
 * The render layer reads region_info[r->region].section_name and the
 * parser reads region_info[].wire_name. A NULL wire_name would skip
 * the region in the parser's linear scan; a NULL section_name would
 * crash the renderer.
 * ========================================================================= */
static void test_region_info_table_completeness(void) {
  for (int i = 1; i < REGION__COUNT; i++) {
    TH_CHECK(region_info[i].wire_name != NULL);
    TH_CHECK(region_info[i].wire_name[0] != '\0');
    TH_CHECK(region_info[i].section_name != NULL);
    /* wire_name in region_info must match the wire-token table in vocabulary.h.
     * */
    TH_CHECK(strcmp(region_info[i].wire_name, kasld_region_wire_table[i]) == 0);
  }
}

static void test_region_info_static_vas_or_derive_vas_set(void) {
  /* Every non-UNKNOWN region must provide a VAS resolver: either
   * derive_vas non-NULL, or static_vas with a meaningful range. An
   * all-zero VAS is the "no constraint" form (open VAS) — explicitly
   * checked by result_in_bounds. Any region with neither yields no
   * validation, which would silently accept any address. */
  for (int i = 1; i < REGION__COUNT; i++) {
    const struct region_info *ri = &region_info[i];
    int has_derive = (ri->derive_vas != NULL);
    int has_static = (ri->static_vas.lo != 0 || ri->static_vas.hi != 0);
    /* Either derive_vas or static_vas must be set (or, for fully
     * open regions, both .lo and .hi being literal zero is rejected
     * by the open-VAS short-circuit — that's deliberate, so this
     * assertion just guards against accidental all-zero entries
     * paired with a NULL derive_vas, which would silently accept
     * any address with no recorded intent). */
    TH_CHECK(has_derive || has_static);
  }
}

/* =========================================================================
 * What the report states from a resolution: phys_only
 *
 * On decoupled arches (x86_64, arm64, riscv64, s390), when phys leaks exist but
 * no virt text leak does, phys_only is set, so the output can say that physical
 * leaks do not reveal the virtual text.
 * ========================================================================= */
#if !TEXT_TRACKS_DIRECTMAP
static void test_report_resolution_notes_physical_only(void) {
  reset_results();
  /* PHYS leak in a DRAM region, no VIRT text leak. */
  struct result *r = push_result();
  r->type = KASLD_TYPE_PHYS;
  r->region = REGION_RAM;
  r->pos = POS_BASE;
  r->conf = CONF_PARSED;
  r->lo = 0x100000;
  r->set_mask = LO_SET;

  struct kasld_report rep;
  TH_CHECK(!virt_base_located(unresolved()));
  report_from(unresolved(), NULL, &rep);
  TH_CHECK(rep.phys_only == 1);
}

/* A located physical image base is enough, with no record of RAM. */
static void test_report_resolution_notes_a_physical_base_alone(void) {
  struct engine e;
  struct kasld_report rep;

  reset_results();
  start_unresolved(&e);
  e.est[Q_PHYS_IMAGE_BASE].lo = e.est[Q_PHYS_IMAGE_BASE].hi = 0x4000000ul;
  report_from(&e, NULL, &rep);
  TH_CHECK(rep.phys_only == 1);
}

static void test_report_resolution_no_note_when_virtual_base_located(void) {
  reset_results();
  /* Both phys landmark AND virt text — no decoupling-explanation needed. */
  struct result *p = push_result();
  p->type = KASLD_TYPE_PHYS;
  p->region = REGION_RAM;
  p->pos = POS_BASE;
  p->conf = CONF_PARSED;
  p->lo = 0x100000;
  p->set_mask = LO_SET;

  struct result *v = push_result();
  v->type = KASLD_TYPE_VIRT;
  v->region = REGION_KERNEL_IMAGE;
  v->pos = POS_BASE;
  v->conf = CONF_PARSED;
  v->lo = FX_WIN_LO + FX_STEP;
  v->set_mask = LO_SET;

  struct kasld_report rep;
  TH_CHECK(virt_base_located(unresolved()));
  report_from(unresolved(), NULL, &rep);
  TH_CHECK(rep.phys_only == 0);
}

static void test_report_resolution_no_note_without_phys_landmark(void) {
  reset_results();
  /* No phys leaks at all — note shouldn't fire (there's nothing to
   * explain). */
  struct kasld_report rep;
  report_from(unresolved(), NULL, &rep);
  TH_CHECK(rep.phys_only == 0);
}
#endif /* !TEXT_TRACKS_DIRECTMAP */

/* =========================================================================
 * Main
 * ========================================================================= */

/* Every window the engine resolved reaches the report model, which is where the
 * output reads it. The windows are distinct per quantity, so one wired to the
 * wrong estimate is caught as well as one never copied. */
static void test_report_resolution_windows_reach_the_model(void) {
  struct kasld_report rep;
  struct engine e;
  start_unresolved(&e);

  /* Synthetic resolved windows — distinct, recognizable values per quantity so
   * a mis-wired field (writing the wrong source) is caught, not just a missing
   * write. */
  e.est[Q_VIRT_IMAGE_BASE].lo = FX_TEXT;
  e.est[Q_VIRT_IMAGE_BASE].hi = (FX_TEXT + 0x0e000000ul);
  e.est[Q_VIRT_KASLR_ALIGN].lo = 0x200000ul;
  /* Build Q_PAGE_OFFSET through the quantity's own top and narrow it with a
   * constraint rather than assigning .lo / .hi, so the fixture states a window
   * and lets the lattice decide how to hold it. */
  unsigned long fx_po_lo = 0, fx_po_hi = 0;
  {
    const struct quantity_def *qd = &quantities[Q_PAGE_OFFSET];
    struct estimate *po = &e.est[Q_PAGE_OFFSET];
    unsigned long t_lo = 0, t_hi = 0;
    qd->init_top(po);
    quantity_window(Q_PAGE_OFFSET, po, &t_lo, &t_hi);
    /* Lift the floor so the projected window is narrower than the top — a
     * field that is never written would otherwise still compare equal. On a
     * decoupled arch the assertion below also wants the base ABOVE the
     * compile-time default, which is what that branch is about. */
#if !TEXT_TRACKS_DIRECTMAP
    unsigned long want_floor = (unsigned long)PAGE_OFFSET + 1;
#else
    unsigned long want_floor = t_lo + 1;
#endif
    if (t_lo < t_hi) {
      struct constraint c;
      memset(&c, 0, sizeof(c));
      c.q = Q_PAGE_OFFSET;
      c.op = C_LOWER_BOUND;
      c.value = want_floor;
      c.conf = CONF_PARSED;
      c.id = 1;
      estimate_meet(po, qd, &c);
    }
    quantity_window(Q_PAGE_OFFSET, po, &fx_po_lo, &fx_po_hi);
  }
  e.est[Q_PHYS_IMAGE_BASE].lo = 0x4000000ul;
  e.est[Q_PHYS_IMAGE_BASE].hi = 0x3c000000ul;
  e.est[Q_PHYS_KASLR_ALIGN].lo = 0x200000ul;
  e.est[Q_VMALLOC_BASE].lo = (unsigned long)PAGE_OFFSET + 0x11000000ul;
  e.est[Q_VMALLOC_BASE].lo_binding = 1;
  e.est[Q_VMALLOC_BASE].hi = (unsigned long)PAGE_OFFSET + 0x12000000ul;
  e.est[Q_VMALLOC_BASE].hi_binding = 1;
  e.est[Q_VMEMMAP_BASE].lo = (unsigned long)PAGE_OFFSET + 0x13000000ul;
  e.est[Q_VMEMMAP_BASE].lo_binding = 1;
  e.est[Q_VMEMMAP_BASE].hi = (unsigned long)PAGE_OFFSET + 0x14000000ul;
  e.est[Q_VMEMMAP_BASE].hi_binding = 1;

  const struct {
    enum kasld_quantity q;
    unsigned long lo, hi;
  } want[] = {
      {Q_VIRT_IMAGE_BASE, FX_TEXT, FX_TEXT + 0x0e000000ul},
      {Q_PHYS_IMAGE_BASE, 0x4000000ul, 0x3c000000ul},
      {Q_PAGE_OFFSET, fx_po_lo, fx_po_hi},
      {Q_VMALLOC_BASE, (unsigned long)PAGE_OFFSET + 0x11000000ul,
       (unsigned long)PAGE_OFFSET + 0x12000000ul},
      {Q_VMEMMAP_BASE, (unsigned long)PAGE_OFFSET + 0x13000000ul,
       (unsigned long)PAGE_OFFSET + 0x14000000ul},
  };

  reset_results();
  report_from(&e, NULL, &rep);
  for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
    const struct kasld_report_quantity *it = kasld_report_find(&rep, want[i].q);
    /* An architecture that does not randomize the region states no window. */
    if (!it && (want[i].q == Q_VMALLOC_BASE || want[i].q == Q_VMEMMAP_BASE))
      continue;
    TH_CHECK(it != NULL);
    TH_CHECK(it->guaranteed.lo == want[i].lo);
    TH_CHECK(it->guaranteed.hi == want[i].hi);
  }
}

/* The candidate COUNTS the report model states for a resolution handed to
 * the report's builder. A count answers a different question than a window
 * edge: was it taken at the resolved alignment, over evidence at the sound
 * floor, with interior holes removed.
 *
 * Those three are independent, and each has a wrong answer that a window
 * assertion cannot see -- counting at PAGE_SIZE rather than the resolved
 * KASLR granularity, ignoring the constraint set so interior holes survive, or
 * carving at CONF_BRUTE so a heuristic claim narrows the GUARANTEED window.
 * The fixture is built so all three land on different totals and one exact
 * assertion separates them. */
static void test_report_resolution_counts_reach_the_model(void) {
  struct kasld_report rep;
  const struct kasld_report_quantity *it;
  /* Coarser than any architecture's own minimum: the model counts on the
   * coarser of the two, so a finer step here would go unread on some. */
  const unsigned long step = 0x800000ul;
  struct engine e;
  start_unresolved(&e);

  e.est[Q_VIRT_IMAGE_BASE].lo = FX_TEXT;
  e.est[Q_VIRT_IMAGE_BASE].hi = FX_TEXT + 0x0e000000ul;
  e.est[Q_VIRT_KASLR_ALIGN].lo = step;
  e.est[Q_PHYS_IMAGE_BASE].lo = 0x4000000ul;
  e.est[Q_PHYS_IMAGE_BASE].hi = 0x3c000000ul;
  e.est[Q_PHYS_KASLR_ALIGN].lo = step;
  e.est[Q_VMALLOC_BASE].lo = (unsigned long)PAGE_OFFSET + 0x11000000ul;
  e.est[Q_VMALLOC_BASE].lo_binding = 1;
  e.est[Q_VMALLOC_BASE].hi = (unsigned long)PAGE_OFFSET + 0x12000000ul;
  e.est[Q_VMALLOC_BASE].hi_binding = 1;

  /* A proven hole over one aligned candidate. Excluding a single point rather
   * than a span is what shows up in the total: splitting a range removes the
   * excluded candidate but the new range contributes its own floor, so a
   * point exclude nets exactly -1 while a span nets its own width. */
  e.constraints[0].q = Q_VIRT_IMAGE_BASE;
  e.constraints[0].op = C_EXCLUDE;
  e.constraints[0].value = FX_TEXT + 0x02000000ul;
  e.constraints[0].value2 = FX_TEXT + 0x02000000ul;
  e.constraints[0].conf = CONF_PARSED;
  e.constraints[0].id = 1;

  /* A heuristic hole below the sound floor: the guaranteed count must ignore
   * it. Deliberately wide -- a below-floor hole that happened to leave the
   * total unchanged would make the assertion pass for the wrong reason. */
  e.constraints[1].q = Q_VIRT_IMAGE_BASE;
  e.constraints[1].op = C_EXCLUDE;
  e.constraints[1].value = FX_TEXT + 0x04000000ul;
  e.constraints[1].value2 = FX_TEXT + 0x06000000ul - 1;
  e.constraints[1].conf = CONF_HEURISTIC;
  e.constraints[1].id = 2;
  e.n_constraints = 2;

  reset_results();
  report_from(&e, NULL, &rep);

  /* 0x0e000000 of window at 8 MiB granularity is 28 whole strides plus the
   * floor itself, less the one proven hole. Counting at PAGE_SIZE, dropping
   * the constraint set, or carving at CONF_BRUTE each lands elsewhere. */
  it = kasld_report_find(&rep, Q_VIRT_IMAGE_BASE);
  TH_CHECK(it != NULL);
  TH_CHECK(it->align_min == step);
  TH_CHECK(it->guaranteed.candidates == 28);

  /* 0x38000000 at the same granularity, no holes. */
  it = kasld_report_find(&rep, Q_PHYS_IMAGE_BASE);
  TH_CHECK(it != NULL);
  TH_CHECK(it->align_min == step);
  TH_CHECK(it->guaranteed.candidates == 113);

#if RANDOMIZE_MEMORY_ALIGN
  /* Memory KASLR moves the direct map, vmalloc and vmemmap bases on a coarser
   * pitch than the image base: 16 MiB of window at that pitch is the floor and
   * nothing above it. */
  it = kasld_report_find(&rep, Q_VMALLOC_BASE);
  TH_CHECK(it != NULL);
  TH_CHECK(it->guaranteed.candidates ==
           0x1000000ul / RANDOMIZE_MEMORY_ALIGN + 1);
#endif
}

/* The model's un-randomized direct-map base is selected by the paging level the
 * engine resolved, so the rendered RANDOMIZE_MEMORY offset is measured from the
 * base the target kernel actually slid away from.
 *
 * The two bases are 59.6 PiB apart, and the level is knowable at run time but
 * never at build time, so naming either one in the source is wrong on the
 * other. Driving both levels through one projection is what a fixed constant
 * cannot satisfy. Asserting against PAGE_OFFSET_BASE_L4/_L5 also holds the arch
 * header and the paging-level table to the same pair of addresses, which are
 * separate definitions of the same upstream constants.
 *
 * The unresolved case is the one that decides what an unknown level costs: no
 * base, so downstream states no offset rather than measuring from a default. */
static void test_report_resolution_directmap_base_by_level(void) {
#if RANDOMIZE_MEMORY_ALIGN > 0
  const struct quantity_def *qd = &quantities[Q_VA_BITS];
  const struct kasld_report_quantity *it;
  struct kasld_report rep;
  const struct {
    unsigned long bits;
    unsigned long base;
  } want[2] = {{48ul, (unsigned long)PAGE_OFFSET_BASE_L4},
               {57ul, (unsigned long)PAGE_OFFSET_BASE_L5}};

  for (int i = 0; i < 2; i++) {
    struct engine e;
    memset(&e, 0, sizeof(e));
    qd->init_top(&e.est[Q_VA_BITS]);

    struct constraint c;
    memset(&c, 0, sizeof(c));
    c.q = Q_VA_BITS;
    c.op = C_EQUALS;
    c.value = want[i].bits;
    c.conf = CONF_PARSED;
    c.id = 1;
    estimate_meet(&e.est[Q_VA_BITS], qd, &c);

    report_from(&e, NULL, &rep);
    it = kasld_report_find(&rep, Q_PAGE_OFFSET);
    TH_CHECK(it != NULL && it->has_unrandomized);
    TH_CHECK(it->unrandomized == want[i].base);
  }

  /* Every candidate still live: the level is not resolved, so no base. */
  {
    struct engine e;
    memset(&e, 0, sizeof(e));
    qd->init_top(&e.est[Q_VA_BITS]);

    report_from(&e, NULL, &rep);
    it = kasld_report_find(&rep, Q_PAGE_OFFSET);
    TH_CHECK(it != NULL && !it->has_unrandomized);
  }
#endif
}

/* The report's band for modules is the one it was given, whole, and it is the
 * one its records are checked against. Were the two to part, the map could
 * leave out part of the span an address was accepted from. */
static void test_report_checks_records_against_its_own_band(void) {
  const unsigned long va = (unsigned long)MODULES_START + 0x2000ul;
  const struct kasld_module_band covers = {va - 0x1000ul, va + 0x7000ul};
  const struct kasld_module_band above = {va + 0x1000ul, va + 0x2000ul};
  struct kasld_report_facts f;
  reset_results();
  struct result *r = &results[num_results++];
  result_init(r);
  r->type = KASLD_TYPE_VIRT;
  r->region = REGION_MODULE;
  r->pos = POS_INTERIOR;
  r->conf = CONF_PARSED;
  r->sample = va;
  r->set_mask = SAMPLE_SET;

  kasld_report_facts_build(NULL, &covers, &f);
  TH_CHECK(f.modules.lo == covers.lo && f.modules.hi == covers.hi);
  TH_CHECK(in_bounds(&f, r));
  TH_CHECK(section_consensus(&f, KASLD_TYPE_VIRT, "module", REGION_MODULE) ==
           va);
  /* As with the check itself, a band elsewhere turns the record away only where
   * modules follow the direct map. */
  kasld_report_facts_build(NULL, &above, &f);
  TH_CHECK(in_bounds(&f, r) == !TEXT_TRACKS_DIRECTMAP);
  TH_CHECK(section_consensus(&f, KASLD_TYPE_VIRT, "module", REGION_MODULE) ==
           (TEXT_TRACKS_DIRECTMAP ? 0 : va));
  reset_results();
}

/* The module band covers every address a module may occupy. Modules
 * seen inside that range do not narrow it: others may lie on either side. */
static void test_module_band_keeps_its_range(void) {
  struct engine e;
  memset(&e, 0, sizeof(e));

  /* Pick addresses inside the arch's static MODULES_* union. Two
   * observations form a [lo, hi] band a few MiB wide. */
  unsigned long obs_lo = (unsigned long)MODULES_START + 0x1000ul;
  unsigned long obs_hi = (unsigned long)MODULES_START + 0x100000ul;
  if (obs_hi > (unsigned long)MODULES_END)
    obs_hi = (unsigned long)MODULES_END;

  struct observation o1;
  memset(&o1, 0, sizeof(o1));
  o1.id = 1;
  o1.valid = 1;
  o1.value_kind = OBS_ADDRESS;
  o1.type = KASLD_TYPE_VIRT;
  o1.region = REGION_MODULE_BAND;
  o1.pos = POS_INTERIOR;
  o1.sample = obs_lo;
  o1.set_mask = SAMPLE_SET;
  o1.conf = CONF_PARSED;
  e.ev.obs[e.ev.n_obs++] = o1;

  struct observation o2 = o1;
  o2.id = 2;
  o2.sample = obs_hi;
  e.ev.obs[e.ev.n_obs++] = o2;

  e.est[Q_VIRT_IMAGE_BASE].lo = FX_WIN_LO;
  e.est[Q_VIRT_IMAGE_BASE].hi = FX_WIN_HI;

  struct kasld_module_band with = engine_module_band(&e);
  e.ev.n_obs = 0;
  struct kasld_module_band without = engine_module_band(&e);

  TH_CHECK(with.lo == without.lo && with.hi == without.hi);
  TH_CHECK(with.hi - with.lo > obs_hi - obs_lo);
}

/* Where kernels have used several ranges, the band spans those above the image
 * until the region's base is resolved, and is then the one that base opens --
 * including one below the image, which the span does not reach. */
static void test_module_band_follows_the_resolved_range(void) {
#ifdef MODULES_PLACES
  static const unsigned long places[][2] = MODULES_PLACES;
  const size_t n = sizeof(places) / sizeof(places[0]);
  struct engine e;
  memset(&e, 0, sizeof(e));

  /* What the header promises: ascending, disjoint, and spanned by the pair. */
  int starts = 0;
  for (size_t i = 0; i < n; i++) {
    TH_CHECK(places[i][0] < places[i][1]);
    TH_CHECK(i == 0 || places[i - 1][1] < places[i][0]);
    starts += places[i][0] == (unsigned long)MODULES_START;
  }
  TH_CHECK(starts == 1);
  TH_CHECK(places[n - 1][1] == (unsigned long)MODULES_END);
  TH_CHECK(kasld_module_lowest() == places[0][0]);
  /* A range that pins the base is the highest one, so every other bounds it
   * from below. */
  if (MODULES_BAND_STRENGTH == MOD_BAND_PINNED)
    TH_CHECK(places[n - 1][0] == (unsigned long)MODULES_START);

  e.est[Q_MODULE_BASE].lo = places[0][0];
  e.est[Q_MODULE_BASE].hi = places[n - 1][0];
  struct kasld_module_band band = engine_module_band(&e);
  TH_CHECK(band.lo == (unsigned long)MODULES_START);
  TH_CHECK(band.hi == (unsigned long)MODULES_END);

  /* The base itself, or a window that lies in one range. */
  for (size_t i = 0; i < n; i++) {
    for (unsigned long width = 0; width <= 0x270000ul; width += 0x270000ul) {
      e.est[Q_MODULE_BASE].lo = places[i][0];
      e.est[Q_MODULE_BASE].hi = places[i][0] + width;
      band = engine_module_band(&e);
      TH_CHECK(band.lo == places[i][0] && band.hi == places[i][1]);
    }
  }
#endif
}

/* An out-of-union module observation must never be adopted as the rendered
 * band. This holds on every arch: static-module arches keep the validation
 * window; text-relative arches (riscv64/s390) project the band onto the
 * resolved text window. Neither commits to the bogus single point. */
static void test_module_band_rejects_out_of_union(void) {
  struct engine e;
  memset(&e, 0, sizeof(e));

  struct observation o;
  memset(&o, 0, sizeof(o));
  o.id = 1;
  o.valid = 1;
  o.value_kind = OBS_ADDRESS;
  o.type = KASLD_TYPE_VIRT;
  o.region = REGION_MODULE_BAND;
  o.pos = POS_INTERIOR;
  /* Just below the union floor — out of the validation union on every arch
   * (module unions never start at 0). A fixed sentinel like ULONG_MAX is not
   * portable: on some arches MODULES_END == ULONG_MAX, so ~0ul would be a
   * legitimate in-union address. */
  unsigned long oob = (unsigned long)MODULES_START - 0x1000ul;
  o.sample = oob;
  o.set_mask = SAMPLE_SET;
  o.conf = CONF_PARSED;
  e.ev.obs[e.ev.n_obs++] = o;

  e.est[Q_VIRT_IMAGE_BASE].lo = FX_WIN_LO;
  e.est[Q_VIRT_IMAGE_BASE].hi = FX_WIN_HI;

  struct kasld_module_band band = engine_module_band(&e);

  /* The bogus sample is not adopted, and the band stays well-ordered. */
  TH_CHECK(band.lo != oob);
  TH_CHECK(band.hi != oob);
  TH_CHECK(band.lo <= band.hi);
}

/* A projected module band must never collapse. On MODULES_MAY_TRACK_TEXT
 * arches the band is derived by subtracting from the resolved text window; with
 * nothing yet proven the window sits at its honest top, and on an arch whose
 * IMAGE_BASE_OFFSET equals that floor (s390) both subtractions saturate and the
 * projection degenerates to start == end == 0. Adopting that publishes a pin at
 * an address nothing was proven about -- the map drew `modules (pinned)` at 0
 * -- and hands region_info a validation range that rejects every real module
 * leak. A degenerate projection must be rejected and the static band kept.
 *
 * Live on every arch: static-module arches assert their union stays intact,
 * text-relative arches assert the projection is well-formed. */
static void test_module_band_never_degenerate(void) {
  struct engine e;
  memset(&e, 0, sizeof(e));

  /* The honest top of Q_VIRT_IMAGE_BASE: the state before any evidence lands.
   * Derived from the arch's own widened window so it is exact on every arch and
   * cannot overflow a 32-bit word. */
  e.est[Q_VIRT_IMAGE_BASE].lo = (unsigned long)VIRT_TEXT_MIN_ANY_CONFIG;
  e.est[Q_VIRT_IMAGE_BASE].hi = (unsigned long)VIRT_TEXT_MAX_ANY_CONFIG;

  struct kasld_module_band band = engine_module_band(&e);

  /* Non-empty and well-ordered: a band that starts where it ends is a pin
   * claim, and 0/0 is a pin claim about nothing. */
  TH_CHECK(band.hi > band.lo);

  /* A window reaching the bottom of the address space proves no floor to
   * measure the band from, so the static one stands. */
  e.est[Q_VIRT_IMAGE_BASE].lo = 0;
  band = engine_module_band(&e);
  TH_CHECK(band.lo == (unsigned long)MODULES_START);
}

/* Where modules sit relative to the image, an unresolved text base leaves the
 * band holding their place for every base still possible -- the lowest as well
 * as the highest. Measured from the highest alone, the band excludes every
 * module of a kernel that booted lower. */
#if MODULES_MAY_TRACK_TEXT && !MODULES_ANCHOR_IS_RUNTIME
static void test_module_band_spans_text_window(void) {
  struct engine e;
  unsigned long hi = (unsigned long)VIRT_TEXT_MAX_ANY_CONFIG;
  unsigned long lo = hi - 0x40000000ul;

  memset(&e, 0, sizeof(e));
  e.est[Q_VIRT_IMAGE_BASE].lo = lo;
  e.est[Q_VIRT_IMAGE_BASE].hi = hi;
  struct kasld_module_band band = engine_module_band(&e);
  TH_CHECK(band.lo == lo - (unsigned long)MODULES_END_TO_TEXT_OFFSET);
  TH_CHECK(band.hi >= lo && band.hi <= hi);
}
#endif

/* Where the arch defines its module band as a delta from PAGE_OFFSET, the band
 * must follow the PAGE_OFFSET the engine resolves, not the one this binary was
 * compiled against. arm32 picks PAGE_OFFSET by VMSPLIT, so on a kernel built
 * with a 2 GiB split the compile-time band sits a full gigabyte above the real
 * one -- the map drew modules inside the stretch it labels user space, and
 * region_info, which validates module addresses against the same band, threw
 * away every genuine module leak that kernel produced.
 *
 * Both shapes of engine knowledge are asserted, because they differ in kind:
 * a pin gives the exact band; a window that has merely excluded the
 * compile-time value gives the union over that window -- wider, still
 * containing the truth, and never the disproved compile-time placement. */
static void test_module_band_follows_page_offset(void) {
  struct engine e;

  /* A split the architecture actually admits, and where it offers more than
   * one, not the compile-time default. An invented address cannot serve here:
   * where the architecture fixes the linear-map base, pinning to anything but
   * that value empties the estimate instead of moving it. */
  unsigned long moved = po_admissible(1);

  memset(&e, 0, sizeof(e));
  e.est[Q_VIRT_IMAGE_BASE].lo = FX_WIN_LO;
  e.est[Q_VIRT_IMAGE_BASE].hi = FX_WIN_HI;
  po_set(&e.est[Q_PAGE_OFFSET], moved, moved); /* pinned: the split is proven */

  struct kasld_module_band band = engine_module_band(&e);
  TH_CHECK(band.hi > band.lo);

#if MODULES_RELATIVE_TO_PAGE_OFFSET
  /* The projected floor is the relation's own value, NOT clamped up to
   * KERNEL_VIRT_VAS_START. Arches that carve the module band out of vmalloc
   * put it below PAGE_OFFSET, and on those KERNEL_VIRT_VAS_START *is*
   * PAGE_OFFSET -- clamping there would collapse the band and reject every
   * genuine module leak. Only a wrapped floor is rejected, and `moved` sits
   * well inside the address space, so the relation cannot wrap here whether it
   * adds to PAGE_OFFSET or subtracts from it. */
  unsigned long want_lo = MODULES_START_FOR(moved);
  unsigned long want_hi = MODULES_END_FOR(moved);
  TH_CHECK(kasld_module_band_floor_sane(moved, want_lo)); /* no wrap here */
  TH_CHECK(want_hi > want_lo);
  TH_CHECK(band.lo == want_lo);
  TH_CHECK(band.hi == want_hi);

  /* A floor on the module base above the relation's raises the band's. */
  e.est[Q_MODULE_BASE].lo = want_lo + 0x1000000ul;
  e.est[Q_MODULE_BASE].hi = want_hi;
  TH_CHECK(engine_module_band(&e).lo == want_lo + 0x1000000ul);
  TH_CHECK(engine_module_band(&e).hi == want_hi);

  /* It really moved off the compile-time placement — only askable of an arch
   * whose split can move. Where exactly one value is admissible the band IS
   * the compile-time one, and reproducing it faithfully is the property. */
  if (po_is_fixed()) {
    TH_CHECK(band.lo == (unsigned long)MODULES_START);
    TH_CHECK(band.hi == (unsigned long)MODULES_END);
  } else {
    TH_CHECK(band.lo != (unsigned long)MODULES_START ||
             band.hi != (unsigned long)MODULES_END);
  }

  if (!po_is_fixed()) {

    /* Unpinned, but the compile-time PAGE_OFFSET is excluded: the band inherits
     * the window's uncertainty as width rather than being drawn as located. */
    unsigned long win_hi = po_admissible(1);
    unsigned long win_lo = po_admissible(2);
    memset(&e, 0, sizeof(e));
    e.est[Q_VIRT_IMAGE_BASE].lo = FX_WIN_LO;
    e.est[Q_VIRT_IMAGE_BASE].hi = FX_WIN_HI;
    po_set(&e.est[Q_PAGE_OFFSET], win_lo, win_hi);
    band = engine_module_band(&e);
    /* Contains the band for every PAGE_OFFSET the window still admits. */
    TH_CHECK(band.lo <= want_lo);
    TH_CHECK(band.hi >= MODULES_END_FOR(win_hi));
    TH_CHECK(band.hi > band.lo);
  }
#elif !MODULES_MAY_TRACK_TEXT
  /* A fixed band does not move with the linear map, and must not be touched.
   * Not asked of an arch whose band MAY track the image: there the band is
   * kept static only while the arrangement is unestablished, which is a
   * different property from being fixed and is not what this case is checking.
   */
  TH_CHECK(band.lo == (unsigned long)MODULES_START);
  TH_CHECK(band.hi == (unsigned long)MODULES_END);
#endif
}

/* =========================================================================
 * Progress bar
 *
 * The bar only draws when stderr is a TTY, so a live run is the only place it
 * is ever seen — and every defect in it (a stale tail left by a narrower
 * frame, an in-flight counter that could only count down) built cleanly and
 * passed every architecture. These drive bar_paint() and the in-flight
 * accounting directly and read back what was written.
 * ========================================================================= */

/* Replay a byte stream onto a single terminal line: '\r' homes the cursor,
 * printable bytes overwrite at the cursor, CSI escapes (colour) consume no
 * columns. Returns the visible width, trailing blanks trimmed — i.e. exactly
 * what a reader would see, which is the property the bar's own width
 * bookkeeping has to match. */
static size_t replay_tty_line(const char *in, char *out, size_t outsz) {
  size_t cur = 0, len = 0;
  memset(out, ' ', outsz);
  for (const char *p = in; *p; p++) {
    if (*p == '\033') { /* CSI: ESC [ params final */
      if (p[1] != '[')
        continue;
      p += 2;
      while (*p && !(*p >= '@' && *p <= '~'))
        p++;
      if (!*p)
        break;
      continue;
    }
    if (*p == '\r' || *p == '\n') {
      cur = 0;
      continue;
    }
    if (cur < outsz - 1) {
      out[cur++] = *p;
      if (cur > len)
        len = cur;
    }
  }
  while (len > 0 && out[len - 1] == ' ')
    len--;
  out[len] = '\0';
  return len;
}

/* Start a bar as the program does, but drawn whatever stderr is. */
static void bar_for(int total) {
  static const struct kasld_style plain;
  memset(&progress, 0, sizeof(progress));
  progress_begin(total, &plain);
  progress.drawn = 1;
}

static int pb_wide_width, pb_narrow_width;

/* A frame with an in-flight figure is wider than one without. */
static void pb_paint_wide_then_narrow(void) {
  progress.done = 5, progress.inflight = 3;
  bar_paint();
  pb_wide_width = progress.width;
  progress.done = 6, progress.inflight = 0;
  bar_paint();
  pb_narrow_width = progress.width;
}

/* \r rewinds the cursor but clears nothing, so a frame narrower than the one
 * it replaces leaves the old frame's tail on screen; bar_erase() then blanks
 * only the NEW (shorter) width and the tail survives the bar. The frame
 * has to blank the difference itself, so that the recorded width is always the
 * full extent of what is visible. */
static void test_progress_paint_no_stale_tail(void) {
  char raw[1024], line[256];
  bar_for(10);

  capture_stderr(pb_paint_wide_then_narrow, raw, sizeof(raw));

  /* The premise: the second frame really is the narrower one. */
  TH_CHECK(pb_wide_width > pb_narrow_width);
  size_t visible = replay_tty_line(raw, line, sizeof(line));
  /* What is on screen is what the bar thinks it drew — no stale tail beyond
   * the width bar_erase() will blank. */
  TH_CHECK(visible == (size_t)pb_narrow_width);
  /* And the surviving text is the new frame, not a splice of both. */
  TH_CHECK(strstr(line, "running") == NULL);
  TH_CHECK(line[0] == '[');
  memset(&progress, 0, sizeof(progress));
}

/* The in-flight count is claimed by progress_enter_component() and released by
 * progress_leave_component(), on EVERY path that runs a component, including
 * the sequential phases — a release without its claim floors the count at zero
 * and leaves it there for the rest of the run. */
static void test_progress_inflight_balances(void) {
  memset(&progress, 0,
         sizeof(progress)); /* never begun, so counting without drawing */

  /* Parallel phase: two components claimed at once, both reaped. */
  progress_enter_component();
  progress_enter_component();
  TH_CHECK(progress.inflight == 2);
  progress_leave_component();
  TH_CHECK(progress.inflight == 1);
  progress_leave_component();
  TH_CHECK(progress.inflight == 0);

  /* Sequential phase: claim and release strictly alternating. The claim must
   * register here too, and the pair must return to zero. */
  for (int i = 0; i < 3; i++) {
    progress_enter_component();
    TH_CHECK(progress.inflight == 1);
    progress_leave_component();
    TH_CHECK(progress.inflight == 0);
  }

  /* An unmatched release never drives the count negative. */
  progress_leave_component();
  TH_CHECK(progress.inflight == 0);
  TH_CHECK(progress.done == 6);
  TH_CHECK(!progress.live);
  memset(&progress, 0, sizeof(progress));
}

static void pb_first_of_two(void) {
  progress_tick(); /* no frame yet, so nothing to repaint */
  progress_enter_component();
  progress_enter_component();
  progress_leave_component();
}
static void pb_note(void) { progress_note("[-] %s", "a message"); }
static void pb_frame_then_note(void) {
  progress_tick();
  pb_note();
}

/* A message takes the bar's line, and the bar comes back under it as it was. A
 * finished bar leaves nothing behind, and a late tick does not bring it back.
 */
static void test_progress_note_keeps_the_bar(void) {
  char raw[1024], line[256];
  bar_for(2);

  capture_stderr(pb_first_of_two, raw, sizeof(raw));
  replay_tty_line(raw, line, sizeof(line));
  TH_CHECK(strncmp(raw, "\r[", 2) == 0);
  TH_CHECK(strstr(line, "50%  1/2  1 running") != NULL);

  capture_stderr(pb_frame_then_note, raw, sizeof(raw));
  char *nl = strchr(raw, '\n');
  TH_CHECK(nl != NULL);
  if (nl) {
    replay_tty_line(nl + 1, line, sizeof(line));
    TH_CHECK(strstr(line, "50%  1/2  1 running") != NULL);
    *nl = '\0';
    TH_CHECK(replay_tty_line(raw, line, sizeof(line)) ==
             strlen("[-] a message"));
    TH_CHECK(strcmp(line, "[-] a message") == 0);
  }

  capture_stderr(progress_finish, raw, sizeof(raw));
  TH_CHECK(replay_tty_line(raw, line, sizeof(line)) == 0);
  capture_stderr(progress_tick, raw, sizeof(raw));
  TH_CHECK(raw[0] == '\0');

  /* With no bar, a message is a line and nothing more. */
  capture_stderr(pb_note, raw, sizeof(raw));
  TH_CHECK(strcmp(raw, "[-] a message\n") == 0);
  memset(&progress, 0, sizeof(progress));
}

/* -------------------------------------------------------------------------
 * Component discovery and selection
 * -------------------------------------------------------------------------
 */

/* Run `fn` over an empty component table, then put back the one the other tests
 * register their components in. */
static void with_empty_table(void (*fn)(void)) {
  static struct component kept[MAX_COMPONENTS];
  const int n_kept = num_components;
  memcpy(kept, components, sizeof(kept));
  memset(components, 0, sizeof(components));
  num_components = 0;
  fn();
  memcpy(components, kept, sizeof(kept));
  num_components = n_kept;
}

static const struct component *discovered(const char *name) {
  static const struct component none;
  const struct component *c = component_at(component_slot(name));
  TH_CHECK(c != NULL);
  return c ? c : &none;
}

static int discover_rc;
static void discover_once(void) { discover_rc = discover_components(); }

static void check_discovered(void) {
  char err[1024];
  capture_stderr(discover_once, err, sizeof(err));
  TH_CHECK(discover_rc == 0);
  TH_CHECK(component_count() == kasld_builtin_component_count);
  for (int i = 1; i < component_count(); i++)
    TH_CHECK(strcmp(component_at(i - 1)->name, component_at(i)->name) < 0);

  TH_CHECK(component_at(-1) == NULL);
  TH_CHECK(component_at(component_count()) == NULL);
  TH_CHECK(component_slot("no_such_component") == -1);

  /* What each declared, and the default where it declared nothing. */
  TH_CHECK(strcmp(discovered("stand_in_live")->phase, "probing") == 0);
  TH_CHECK(discovered("stand_in_live")->source == CSRC_LIVE);
  TH_CHECK(strcmp(discovered("stand_in_trial")->phase, "inference") == 0);
  TH_CHECK(discovered("stand_in_trial")->is_experimental);
  TH_CHECK(!discovered("stand_in_files")->is_experimental);

  /* A phase no row names would leave the component out of every phase: it runs
   * in the first one, and the operator is told. */
  TH_CHECK(strcmp(discovered("stand_in_adrift")->phase,
                  component_phases[0].key) == 0);
  TH_CHECK(strstr(err, "'stand_in_adrift' has unknown phase 'somewhen'") !=
           NULL);

  char *text = component_text(discovered("stand_in_files"), CTEXT_EXPLAIN);
  TH_CHECK(text && strcmp(text, "Reads a file.") == 0);
  free(text);
  TH_CHECK(component_text(discovered("stand_in_live"), CTEXT_EXPLAIN) == NULL);
}

static void test_discovery_reads_what_components_declare(void) {
  with_empty_table(check_discovered);
}

/* The suite reads its facts from a staged tree, so the run is a replay and a
 * live component is held back from it. */
static void check_selected(void) {
  static const struct component_selection none;
  static struct component_selection asked;
  char err[1024];
  capture_stderr(discover_once, err, sizeof(err));
  unsetenv("KASLD_EXPERIMENTAL");

  select_components(&none);
  TH_CHECK(discovered("stand_in_files")->exclusion == CEX_NONE);
  TH_CHECK(discovered("stand_in_adrift")->exclusion == CEX_NONE);
  TH_CHECK(discovered("stand_in_live")->exclusion == CEX_LIVE_UNDER_CAPTURE);
  TH_CHECK(discovered("stand_in_trial")->exclusion == CEX_EXPERIMENTAL);

  /* -x lets the experimental one in, and nothing else. */
  for (int i = 0; i < num_components; i++)
    components[i].exclusion = CEX_NONE;
  asked.experimental = 1;
  select_components(&asked);
  TH_CHECK(discovered("stand_in_trial")->exclusion == CEX_NONE);
  TH_CHECK(discovered("stand_in_live")->exclusion == CEX_LIVE_UNDER_CAPTURE);

  /* Named by the operator, a component keeps that as its reason where another
   * applies too. */
  for (int i = 0; i < num_components; i++)
    components[i].exclusion = CEX_NONE;
  snprintf(asked.skip[0], sizeof(asked.skip[0]), "*_live");
  snprintf(asked.skip[1], sizeof(asked.skip[1]), "*_trial");
  asked.n_skip = 2;
  asked.experimental = 0;
  select_components(&asked);
  TH_CHECK(discovered("stand_in_files")->exclusion == CEX_NONE);
  TH_CHECK(discovered("stand_in_live")->exclusion == CEX_SKIP_PATTERN);
  TH_CHECK(discovered("stand_in_trial")->exclusion == CEX_SKIP_PATTERN);
}

static void test_selection_gives_the_first_reason(void) {
  with_empty_table(check_selected);
}

/* Components as an operator's own directory supplies them: scripts, which are
 * run as they stand whatever architecture this test was built for. */
static const struct {
  const char *name, *body;
} stubs[] = {
    {"asks_leave", "exit 77\n"},
    {"dies", "kill -KILL $$\n"},
    {"finds_ram", "echo 'P ram pos=base conf=parsed lo=0x100000'\n"
                  "echo 'a remark'\n"},
    {"finds_ram_too", "echo 'P ram pos=base conf=parsed lo=0x100000'\n"},
    {"hangs", "sleep 20 &\nexec sleep 20\n"},
    {"is_skipped", "echo 'P ram pos=base conf=parsed lo=0x200000'\n"},
};
#define N_STUBS (sizeof(stubs) / sizeof(stubs[0]))

/* The descriptors a component would inherit if another worker started one at
 * the moment this one is forked. It would hold them for as long as it ran, and
 * the end of the output they carry would not be seen before that. */
#define WATCHED_FDS 256
static struct {
  int on;
  int forks;
  int inherited; /* over all the forks, those the run itself opened */
  char open_before[WATCHED_FDS];
} fork_watch;

static int is_inherited(int fd) {
  int flags = fcntl(fd, F_GETFD);
  return flags >= 0 && !(flags & FD_CLOEXEC);
}

static void at_fork(void) {
  if (!fork_watch.on)
    return;
  fork_watch.forks++;
  for (int fd = 0; fd < WATCHED_FDS; fd++)
    if (is_inherited(fd) && !fork_watch.open_before[fd])
      fork_watch.inherited++;
}

static void run_as_asked(void) {
  for (int fd = 0; fd < WATCHED_FDS; fd++)
    fork_watch.open_before[fd] = (char)is_inherited(fd);
  run_components(&reporting);
}

static const struct component_log *log_of(const char *name) {
  return &component_logs()[component_slot(name)];
}

/* Run the stubs with `asked`, from an empty log and store. */
static void run_stubs(struct runner_options asked, char *err, size_t errsz) {
  for (int i = 0; i < component_count(); i++) {
    for (int l = 0; l < comp_logs[i].num_lines; l++)
      free(comp_logs[i].lines[l]);
    free(comp_logs[i].lines);
  }
  reset_results();
  reset_comp_logs();
  reporting = asked;
  capture_stderr(run_as_asked, err, errsz);
}

/* What the runner tells a narrator, in the order it does. */
static char told[1024];
static void tell(const char *what, const char *text) {
  size_t n = strlen(told);
  snprintf(told + n, sizeof(told) - n, "%s%s\n", what, text);
}
static void told_begin(const char *name, const char *method,
                       const char *explain) {
  tell("begin ", name);
  tell("method ", method);
  if (explain)
    tell("explain ", explain);
}
static void told_line(const char *text) { tell("line ", text); }
static void told_end(void) { tell("end", ""); }

/* A component that declares its method and explanation, which a script cannot,
 * is introduced with them, and with the explanation only where one was asked
 * for. It is built in, so what runs is this program. The wrapper stands in for
 * that: it is what executes, whatever it is handed. */
static void check_introduction(const struct run_narrator *teller) {
  static const struct kasld_builtin_component declared = {
      .name = "asks_leave", .meta = "method:timing\n", .explain = "Why."};
  const int slot = component_slot("asks_leave");
  char wrapper[KASLD_PATH_MAX];
  TH_CHECK(component_path(component_at(component_slot("finds_ram")), wrapper,
                          sizeof(wrapper)) != NULL);
  setenv("KASLD_EXEC_WRAPPER", wrapper, 1);
  components[slot].builtin = &declared;
  for (int explain = 0; explain < 2; explain++) {
    const struct runner_options opts = {
        .timeout_secs = 5, .explain = explain, .narrator = teller};
    told[0] = '\0';
    TH_CHECK(run_component(slot, &opts) == 0);
    TH_CHECK(strcmp(told, explain
                              ? "begin asks_leave\nmethod timing\n"
                                "explain Why.\n"
                                "line P ram pos=base conf=parsed lo=0x100000\n"
                                "line a remark\n"
                              : "begin asks_leave\nmethod timing\n"
                                "line P ram pos=base conf=parsed lo=0x100000\n"
                                "line a remark\n") == 0);
    free(comp_logs[slot].meta_raw);
    free(comp_logs[slot].explain);
    comp_logs[slot].meta_raw = NULL;
    comp_logs[slot].explain = NULL;
  }
  components[slot].builtin = NULL;
  unsetenv("KASLD_EXEC_WRAPPER");
}

static void check_run(void) {
  static struct component_selection sel;
  char err[1024];
  capture_stderr(discover_once, err, sizeof(err));
  TH_CHECK(discover_rc == 0 && component_count() == (int)N_STUBS);
  /* One of them in the other phase, which a script has no way to ask for. */
  snprintf(components[component_slot("finds_ram_too")].phase,
           sizeof(components[0].phase), "probing");
  snprintf(sel.skip[0], sizeof(sel.skip[0]), "is_*");
  sel.n_skip = 1;
  select_components(&sel);

  /* Every process a stub leaves behind holds the writing end of this. */
  int held[2];
  TH_CHECK(pipe(held) == 0);
#ifdef HAVE_PTHREAD
  TH_CHECK(pthread_atfork(at_fork, NULL, NULL) == 0);
  fork_watch.on = 1;
#endif
  run_stubs(
      (struct runner_options){.workers = 1, .timeout_secs = 1, .verbose = 1},
      err, sizeof(err));
#ifdef HAVE_PTHREAD
  fork_watch.on = 0;
  TH_CHECK(fork_watch.forks == (int)N_STUBS - 1); /* all but the skipped one */
  TH_CHECK(fork_watch.inherited == 0);
#endif
  close(held[1]);
  struct pollfd left = {.fd = held[0], .events = POLLIN};
  TH_CHECK(poll(&left, 1, 5000) == 1);
  close(held[0]);

  /* One held back keeps its name and reason, and never runs. */
  TH_CHECK(!log_of("is_skipped")->ran);
  TH_CHECK(log_of("is_skipped")->exclusion == CEX_SKIP_PATTERN);
  TH_CHECK(strcmp(log_of("is_skipped")->name, "is_skipped") == 0);

  /* How each of the rest ended, and that the one killed was said to be. */
  TH_CHECK(log_of("asks_leave")->ran);
  TH_CHECK(log_of("asks_leave")->outcome == OUTCOME_ACCESS_DENIED);
  TH_CHECK(log_of("asks_leave")->exit_code == 77);
  TH_CHECK(log_of("dies")->outcome == OUTCOME_CRASHED);
  TH_CHECK(log_of("dies")->exit_code == -1);
  TH_CHECK(log_of("finds_ram")->outcome == OUTCOME_SUCCESS);
  TH_CHECK(strcmp(log_of("finds_ram")->name, "finds_ram") == 0);
  TH_CHECK(log_of("hangs")->outcome == OUTCOME_TIMEOUT);
  TH_CHECK(log_of("hangs")->elapsed_ms >= 900);
  TH_CHECK(strcmp(err, "[-] component 'hangs' timed out after 1s, killing\n") ==
           0);

  /* What each printed is kept, and the record two of them made is one record
   * from both. */
  TH_CHECK(log_of("finds_ram")->num_lines == 2);
  TH_CHECK(strcmp(log_of("finds_ram")->lines[1], "a remark") == 0);
  TH_CHECK(num_results == 1);
  TH_CHECK(origin_set_has(&results[0].origins, component_slot("finds_ram")));
  TH_CHECK(
      origin_set_has(&results[0].origins, component_slot("finds_ram_too")));

  /* A narrator is told of each component that runs, one block at a time, and of
   * every line in the block of the component that printed it. The scripts
   * declare no method, which reads as the default. */
  static const struct run_narrator teller = {told_begin, told_line, told_end};
  told[0] = '\0';
  run_stubs((struct runner_options){.workers = 4,
                                    .timeout_secs = 1,
                                    .verbose = 1,
                                    .explain = 1,
                                    .narrator = &teller},
            err, sizeof(err));
  TH_CHECK(strcmp(told,
                  "begin asks_leave\nmethod parsed\nend\n"
                  "begin dies\nmethod parsed\nend\n"
                  "begin finds_ram\nmethod parsed\n"
                  "line P ram pos=base conf=parsed lo=0x100000\n"
                  "line a remark\nend\n"
                  "begin hangs\nmethod parsed\nend\n"
                  "begin finds_ram_too\nmethod parsed\n"
                  "line P ram pos=base conf=parsed lo=0x100000\nend\n") == 0);

  check_introduction(&teller);

  /* Side by side and quiet: the same record, nothing said, no line kept. */
  run_stubs(
      (struct runner_options){.workers = 4, .timeout_secs = 1, .quiet = 1}, err,
      sizeof(err));
  TH_CHECK(err[0] == '\0');
  TH_CHECK(log_of("hangs")->outcome == OUTCOME_TIMEOUT);
  TH_CHECK(log_of("finds_ram")->num_lines == 0);
  TH_CHECK(num_results == 1);
  TH_CHECK(origin_set_has(&results[0].origins, component_slot("finds_ram")));
  TH_CHECK(
      origin_set_has(&results[0].origins, component_slot("finds_ram_too")));

  reporting = (struct runner_options){0};
  reset_comp_logs();
  reset_results();
}

static void test_components_run_and_are_logged(void) {
  char path[TH_SYSROOT_MAX];
  for (size_t i = 0; i < N_STUBS; i++) {
    char abs[64], text[128];
    snprintf(abs, sizeof(abs), "/stubs/%s", stubs[i].name);
    snprintf(text, sizeof(text), "#!/bin/sh\n%s", stubs[i].body);
    th_sysroot_write(abs, text);
    th_sysroot_path(abs, path, sizeof(path));
    TH_CHECK(chmod(path, 0755) == 0);
  }
  if (access(path, X_OK) != 0) {
    fprintf(stderr, "[no program can be run from the staged tree: errno %d] ",
            errno);
    return;
  }
  *strrchr(path, '/') = '\0';
  setenv("KASLD_COMPONENT_DIR", path, 1);
  unsetenv("KASLD_EXEC_WRAPPER");
  with_empty_table(check_run);
  unsetenv("KASLD_COMPONENT_DIR");
  th_sysroot_clear();
}

/* The discard ledger aggregates by (reason, source), keeps a truthful total
 * past its own cap, and says when the breakdown stopped being complete.
 *
 * The cap matters more than it looks: the ledger exists so a run cannot quietly
 * lose evidence, and a ledger that quietly lost ENTRIES would reproduce that
 * failure one level up. So the total counts every recorded item whether or not
 * a slot was free, and truncation is stated rather than inferred from a
 * suspiciously round number of kinds. */
static void test_discard_ledger_aggregates_and_reports_truncation(void) {
  kasld_discard_reset();
  TH_CHECK(kasld_discard_count() == 0);
  TH_CHECK(kasld_discard_total() == 0);
  TH_CHECK(!kasld_discard_truncated());

  /* Same (reason, source) folds into one entry with a count. */
  kasld_discard_record(DISCARD_PARSE, "alpha");
  kasld_discard_record(DISCARD_PARSE, "alpha");
  kasld_discard_record(DISCARD_PARSE, "alpha");
  TH_CHECK(kasld_discard_count() == 1);
  TH_CHECK(kasld_discard_total() == 3);
  TH_CHECK(kasld_discard_at(0)->count == 3);
  TH_CHECK(kasld_discard_at(0)->reason == DISCARD_PARSE);

  /* Same source, different reason is a different entry -- the pair is the key,
   * not either half. */
  kasld_discard_record(DISCARD_BOUNDS, "alpha");
  TH_CHECK(kasld_discard_count() == 2);

  /* A NULL source is legal and distinct from a named one. */
  kasld_discard_record(DISCARD_CURATED, NULL);
  TH_CHECK(kasld_discard_count() == 3);
  TH_CHECK(kasld_discard_at(0)->reason == DISCARD_CURATED &&
           kasld_discard_at(0)->source[0] == '\0');

  /* Out-of-range indices report absence rather than reading past the array. */
  TH_CHECK(kasld_discard_at(-1) == NULL);
  TH_CHECK(kasld_discard_at(kasld_discard_count()) == NULL);

  /* Fill past the cap with distinct pairs. */
  for (int i = 0; i < MAX_DISCARDS + 8; i++) {
    char src[ORIGIN_LEN];
    snprintf(src, sizeof(src), "src%d", i);
    kasld_discard_record(DISCARD_CAPACITY, src);
  }
  TH_CHECK(kasld_discard_count() == MAX_DISCARDS);
  TH_CHECK(kasld_discard_truncated());
  /* The breakdown stopped growing; the total did not. */
  TH_CHECK(kasld_discard_total() == 3 + 1 + 1 + (unsigned)(MAX_DISCARDS + 8));

  /* An out-of-range reason is refused rather than indexed with. */
  unsigned int before = kasld_discard_total();
  kasld_discard_record(DISCARD__COUNT, "bogus");
  TH_CHECK(kasld_discard_total() == before);

  /* Every reason has a wire name, and they are distinct. */
  for (int a = 0; a < DISCARD__COUNT; a++) {
    const char *na = kasld_discard_reason_name((enum kasld_discard_reason)a);
    TH_CHECK(na && *na && strcmp(na, "unknown") != 0);
    for (int b = a + 1; b < DISCARD__COUNT; b++)
      TH_CHECK(strcmp(na, kasld_discard_reason_name(
                              (enum kasld_discard_reason)b)) != 0);
  }

  kasld_discard_reset();
  TH_CHECK(kasld_discard_count() == 0 && kasld_discard_total() == 0 &&
           !kasld_discard_truncated());
}

/* Record `n` numbered losses, the i-th of them i % 3 + 1 times, in an order
 * `seed` picks. */
#define MAX_LOSSES (2 * MAX_DISCARDS)
static void record_losses(int n, unsigned int seed) {
  int order[3 * MAX_LOSSES];
  int n_records = 0;

  for (int i = 0; i < n; i++)
    for (int k = 0; k <= i % 3; k++)
      order[n_records++] = i;
  for (int i = n_records - 1; i > 0; i--) {
    seed = seed * 1103515245u + 12345u;
    const int j = (int)((seed >> 16) % (unsigned int)(i + 1));
    const int swap = order[i];
    order[i] = order[j];
    order[j] = swap;
  }
  for (int i = 0; i < n_records; i++) {
    char src[ORIGIN_LEN];
    snprintf(src, sizeof(src), "c%03d", order[i] / DISCARD__COUNT);
    kasld_discard_record((enum kasld_discard_reason)(order[i] % DISCARD__COUNT),
                         src);
  }
}

/* The ledger depends on what was lost and not on when. Components finish in any
 * order, so the same losses in another order give the same entries, and where
 * they do not all fit, the same ones are kept with the same counts. */
static void test_discard_ledger_ignores_arrival_order(void) {
  static const char *const names[] = {"capacity", "conflict", "curated",
                                      "bounds", "parse"};
  _Static_assert(sizeof(names) / sizeof(names[0]) == DISCARD__COUNT,
                 "every reason is listed");
  static const int sizes[] = {MAX_DISCARDS / 2, MAX_DISCARDS, MAX_LOSSES};

  for (size_t c = 0; c < sizeof(sizes) / sizeof(sizes[0]); c++) {
    const int n = sizes[c];
    const int kept = n < MAX_DISCARDS ? n : MAX_DISCARDS;
    struct kasld_discard first[MAX_DISCARDS];
    for (unsigned int s = 0; s < 20; s++) {
      kasld_discard_reset();
      record_losses(n, s);
      TH_CHECK(kasld_discard_count() == kept);
      TH_CHECK(kasld_discard_truncated() == (n > MAX_DISCARDS));
      for (int i = 0; i < kept; i++) {
        const struct kasld_discard *d = kasld_discard_at(i);
        if (s == 0) {
          first[i] = *d;
          /* Every pair kept has its full count. */
          int num = atoi(d->source + 1) * DISCARD__COUNT + (int)d->reason;
          TH_CHECK(d->count == (unsigned)(num % 3 + 1));
          /* Strictly rising, by reason and then by source. */
          if (i > 0)
            TH_CHECK(first[i - 1].reason < d->reason ||
                     (first[i - 1].reason == d->reason &&
                      strcmp(first[i - 1].source, d->source) < 0));
          continue;
        }
        TH_CHECK(d->reason == first[i].reason && d->count == first[i].count &&
                 strcmp(d->source, first[i].source) == 0);
      }
    }
  }

  /* The reasons are listed in the order the schema gives. */
  for (int r = 0; r < DISCARD__COUNT; r++)
    TH_CHECK(strcmp(kasld_discard_reason_name((enum kasld_discard_reason)r),
                    names[r]) == 0);

  /* A store that filled is still named after every other pair has been taken by
   * components whose lines were refused. */
  kasld_discard_reset();
  for (int i = 0; i < 2 * MAX_DISCARDS; i++) {
    char src[ORIGIN_LEN];
    snprintf(src, sizeof(src), "c%03d", i);
    kasld_discard_record(DISCARD_PARSE, src);
  }
  kasld_discard_record(DISCARD_CAPACITY, DSRC_RESULTS);
  TH_CHECK(kasld_discard_count() == MAX_DISCARDS);
  TH_CHECK(kasld_discard_at(0)->reason == DISCARD_CAPACITY);
  TH_CHECK(strcmp(kasld_discard_at(0)->source, DSRC_RESULTS) == 0);

  /* A name too long to hold is cut, and still counted as one source. */
  char longer[2 * ORIGIN_LEN];
  memset(longer, 'x', sizeof(longer) - 1);
  longer[sizeof(longer) - 1] = '\0';
  kasld_discard_reset();
  kasld_discard_record(DISCARD_PARSE, longer);
  kasld_discard_record(DISCARD_PARSE, longer);
  TH_CHECK(kasld_discard_count() == 1 && kasld_discard_at(0)->count == 2);
  TH_CHECK(strlen(kasld_discard_at(0)->source) == ORIGIN_LEN - 1);
  kasld_discard_reset();
}

/* =========================================================================
 * Vantage gathering
 *
 * kasld_gather_vantage() turns a dozen filesystem sources into the confinement
 * picture every renderer reports. Until these tests it was constrained by
 * nothing: the function could be replaced by a memset and the suite passed. The
 * vantage tests that existed filled the struct by hand and asserted on the
 * FORMATTERS -- a different seam, which would pass just as well against a
 * gatherer that never set a field.
 *
 * So these assert on the struct, and in both directions per source. The
 * negative direction alone is what the suite already had by accident, and it is
 * the direction a broken gatherer satisfies for free.
 *
 * The identity fields (uid/euid/gid/groups) come from the same staged status
 * file as the rest, so they are asserted here too. They are asserted against
 * ids DERIVED from the live ones, so a gatherer answering from
 * getuid()/getgroups() -- which no staging can reach -- fails here on any host,
 * rather than passing on the ones whose real identity happens to match a
 * fixture.
 * ========================================================================= */

/* A /proc/self/status carrying the fields the gatherer reads, in the kernel's
 * own layout (tab after the colon, hex capability masks, the identity ids in
 * real/effective/saved/fs order). */
#define TH_STATUS_BODY                                                         \
  "Name:\tkasld\n"                                                             \
  "Uid:\t2000\t2000\t2000\t2000\n"                                             \
  "Gid:\t2000\t2000\t2000\t2000\n"                                             \
  "Groups:\t1007 3009 3012 \n"                                                 \
  "Seccomp:\t2\n"                                                              \
  "NoNewPrivs:\t1\n"                                                           \
  "CapEff:\t000001ffffffffff\n"                                                \
  "CapBnd:\t0000003fffffffff\n"

static void test_vantage_container_absent_then_present(void) {
  struct kasld_vantage v;

  /* Nothing staged: not a container, and every oracle unreadable. */
  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container == NULL);
  /* A staged tree answers UNKNOWN rather than ABSENT for what it does not
   * hold: the tree is a capture, and a capture cannot tell an absent source
   * from one it could not read. */
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    TH_CHECK(v.oracle_access[i] == ORACLE_UNKNOWN);

  /* The docker marker is an empty file -- its existence is the signal. */
  th_sysroot_clear();
  th_sysroot_write("/.dockerenv", NULL);
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container != NULL && strcmp(v.container, "docker") == 0);

  th_sysroot_clear();
  th_sysroot_write("/run/.containerenv", NULL);
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container != NULL && strcmp(v.container, "podman") == 0);

  /* No marker file, but a cgroup naming the runtime. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/cgroup", "0::/kubepods/besteffort/podabc\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container != NULL && strcmp(v.container, "kubernetes") == 0);

  /* /proc/1/cgroup is consulted when /proc/self/cgroup says nothing. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/cgroup", "0::/\n");
  th_sysroot_write("/proc/1/cgroup", "0::/lxc/ct1\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container != NULL && strcmp(v.container, "lxc") == 0);

  th_sysroot_clear();
}

/* detect_container() calls its order deliberate: marker files before cgroup
 * contents, most-specific runtime first. An order asserted only by a comment is
 * the kind that changes without anyone deciding to change it, so stage a
 * disagreement and pin which side wins. */
static void test_vantage_container_precedence(void) {
  struct kasld_vantage v;

  /* Marker file vs a cgroup naming something else: the file wins. */
  th_sysroot_clear();
  th_sysroot_write("/.dockerenv", NULL);
  th_sysroot_write("/proc/self/cgroup", "0::/kubepods/besteffort/podabc\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container != NULL && strcmp(v.container, "docker") == 0);

  /* Within the cgroup scan, kubepods outranks a docker substring -- a
   * kubernetes pod's cgroup path routinely contains both. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/cgroup", "0::/kubepods/docker-abc.scope\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.container != NULL && strcmp(v.container, "kubernetes") == 0);

  th_sysroot_clear();
}

static void test_vantage_status_fields_absent_then_present(void) {
  struct kasld_vantage v;

  /* No /proc/self/status: unknown, not "none". The distinction is the whole
   * point of the -1 sentinel -- a reader must be able to tell an unreadable
   * source from a permissive one. */
  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.seccomp == -1);
  TH_CHECK(v.no_new_privs == -1);
  TH_CHECK(v.have_caps == 0);

  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", TH_STATUS_BODY);
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.seccomp == 2); /* filter mode */
  TH_CHECK(v.no_new_privs == 1);
  TH_CHECK(v.have_caps == 1);
  TH_CHECK(v.cap_eff == 0x000001ffffffffffULL); /* hex, not decimal */
  TH_CHECK(v.cap_bnd == 0x0000003fffffffffULL);
  TH_CHECK(v.have_ids == 1);
  TH_CHECK(v.uid == 2000 && v.euid == 2000);
  TH_CHECK(v.gid == 2000 && v.egid == 2000);
  TH_CHECK(v.ngroups == 3 && v.groups[0] == 1007 && v.groups[2] == 3012);

  /* CapEff present, CapBnd missing: caps are still valid, the bounding set
   * reads 0 rather than the file being discarded whole. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", "CapEff:\t00000000000000ff\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.have_caps == 1);
  TH_CHECK(v.cap_eff == 0xffULL);
  TH_CHECK(v.cap_bnd == 0);

  th_sysroot_clear();
}

/* The identity comes out of the staged tree, never out of the running process.
 *
 * The staged ids are derived from the live ones, so they cannot coincide with
 * them on any host: a gatherer that fell back to getuid()/getgroups() fails
 * here wherever it runs, instead of passing on the machines whose real identity
 * happens to match a hardcoded fixture. */
static void test_vantage_identity_is_staged_not_live(void) {
  struct kasld_vantage v;
  char body[256];
  unsigned long live_uid = (unsigned long)getuid();
  unsigned long live_gid = (unsigned long)getgid();

  snprintf(body, sizeof(body),
           "Uid:\t%lu\t%lu\t%lu\t%lu\n"
           "Gid:\t%lu\t%lu\t%lu\t%lu\n"
           "Groups:\t3009 3012 \n",
           live_uid + 1, live_uid + 2, live_uid + 1, live_uid + 1, live_gid + 3,
           live_gid + 4, live_gid + 3, live_gid + 3);

  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", body);
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.have_ids == 1);
  TH_CHECK(v.uid == live_uid + 1 && v.euid == live_uid + 2);
  TH_CHECK(v.gid == live_gid + 3 && v.egid == live_gid + 4);
  TH_CHECK(v.ngroups == 2 && v.groups[0] == 3009 && v.groups[1] == 3012);
  TH_CHECK(!v.groups_truncated);

  /* A status file with no identity in it: unknown, and still not the live ids.
   * The other fields it does carry are unaffected. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", "Seccomp:\t2\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.have_ids == 0);
  TH_CHECK(v.ngroups == -1);
  TH_CHECK(v.seccomp == 2);

  /* A malformed id line yields no identity rather than half of one: the
   * effective id is what several gates are actually checked against, so a
   * record naming a real uid beside a missing euid would be worse than none. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", "Uid:\t7\nGid:\tnotanumber\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.have_ids == 0);

  /* No status file at all under a sysroot: unknown. 0 is a real uid, so the
   * absence has to be carried by have_ids and not by a value in the field. */
  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.have_ids == 0);
  TH_CHECK(v.ngroups == -1);

  th_sysroot_clear();
}

/* Group naming, resolved when the vantage is taken. The tree being analysed is
 * the authority, so an offline replay names ITS groups; the gate table covers
 * the ids kasld knows gate one of its own sources, which is the set a tree with
 * an empty /etc/group cannot name -- the Android shape. Neither source knowing
 * an id is not an error: the number alone is what the kernel checks.
 *
 * Driven over a staged tree, never the host's own /etc/group: the ids in the
 * gate table are Android's, and whether a given machine happens to use one of
 * them for something else is not a property of the code under test. gid 1001 is
 * staged deliberately, because it is also AID_RADIO -- the one id where the two
 * sources disagree, and so the only one that can show which wins. */
static void test_vantage_group_names(void) {
  struct kasld_vantage v;

  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", "Uid:\t0\t0\t0\t0\n"
                                        "Gid:\t0\t0\t0\t0\n"
                                        "Groups:\t1001 3009 4242424 \n");
  /* 1001 collides with AID_RADIO on purpose; 3009 is left out so the gate
   * table has something to answer for. */
  th_sysroot_write("/etc/group", "root:x:0:\n"
                                 "staff:x:1001:\n"
                                 "operators:x:1500:alice,bob\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.ngroups == 3);
  /* Both sources name 1001. The analysed tree is the authority, so its name
   * must be the answer and the table's must not surface. */
  TH_CHECK(strcmp(kasld_group_name(&v, 0), "staff") == 0);
  /* An id the tree does not name falls back to the gate table. */
  TH_CHECK(strcmp(kasld_group_name(&v, 1), "readproc") == 0);
  /* An id neither source knows resolves to nothing rather than to a guess. */
  TH_CHECK(kasld_group_name(&v, 2) == NULL);
  /* Nothing is named beyond the membership. */
  TH_CHECK(kasld_group_name(&v, 3) == NULL);

  /* No group database at all: the gate table still names what it knows, and
   * the rest report by number. This is the Android shape, where /etc/group
   * exists but is empty. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", "Uid:\t0\t0\t0\t0\n"
                                        "Gid:\t0\t0\t0\t0\n"
                                        "Groups:\t1001 3012 \n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(strcmp(kasld_group_name(&v, 0), "radio") == 0);
  TH_CHECK(strcmp(kasld_group_name(&v, 1), "readtracefs") == 0);

  th_sysroot_clear();
}

/* A gid the gate table carries only by convention must not be named from the
 * table. The table is keyed by number, and the gate is claimed only where the
 * tree's own name for the number matches the table's -- so naming an unnamed
 * number from the table would manufacture that agreement. adm's 4 is such a
 * number: every Linux tree names it, but no ABI fixes it and Android assigns
 * nothing there. The bionic ids are the ABI, and are still named on a tree
 * whose /etc/group is empty.
 *
 * Asserted in all three shapes, because only the middle one distinguishes the
 * guard from a table that simply lacks the row. */
static void test_vantage_conventional_gid_not_named_from_table(void) {
  struct kasld_vantage v;
  const char *status = "Uid:\t0\t0\t0\t0\n"
                       "Gid:\t0\t0\t0\t0\n"
                       "Groups:\t4 1007 \n";

  /* The tree names 4 for a group that gates nothing: its name is the answer. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", status);
  th_sysroot_write("/etc/group", "staff:x:4:\nlog:x:1007:\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(strcmp(kasld_group_name(&v, 0), "staff") == 0);

  /* No group database: the bionic id is named from the table, the convention
   * is left to report by number. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", status);
  kasld_gather_vantage(&v, "");
  TH_CHECK(kasld_group_name(&v, 0) == NULL);
  TH_CHECK(strcmp(kasld_group_name(&v, 1), "log") == 0);

  /* The tree names 4 as the group the row is for, which is the one shape that
   * licenses the gate. */
  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", status);
  th_sysroot_write("/etc/group", "adm:x:4:\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(strcmp(kasld_group_name(&v, 0), "adm") == 0);

  /* Every row is reachable this way or the guard above is vacuous, and a
   * repeated gid would make the first-match rule decide which gate a
   * membership answers for. */
  for (int i = 0; i < KASLD_N_GROUP_GATES; i++) {
    TH_CHECK(kasld_group_gates[i].name != NULL &&
             kasld_group_gates[i].name[0] != '\0');
    for (int j = i + 1; j < KASLD_N_GROUP_GATES; j++)
      TH_CHECK(kasld_group_gates[i].gid != kasld_group_gates[j].gid);
  }

  th_sysroot_clear();
}

/* A refused read of a hardening source is not an absent one. Every source read
 * through the environment module is world-readable, so EACCES/EPERM there is a
 * policy withholding it — and under a MAC policy a denied path can fail lookup
 * exactly as a missing one does, leaving errno as the only thing that tells
 * them apart. The advisor acts on the difference: a denial it can attribute to
 * policy versus one it must leave unexplained.
 *
 * Asserted on the decision itself rather than through a mode-0000 file, which
 * would answer differently for a root test runner and prove nothing there. */
static void test_unread_marker_separates_denial_from_absence(void) {
  errno = EACCES;
  TH_CHECK(unread_marker() == KASLD_SYSCTL_DENIED);
  errno = EPERM;
  TH_CHECK(unread_marker() == KASLD_SYSCTL_DENIED);

  errno = ENOENT;
  TH_CHECK(unread_marker() == KASLD_SYSCTL_UNREAD);
  errno = 0;
  TH_CHECK(unread_marker() == KASLD_SYSCTL_UNREAD);

  /* Both are unknown to a reader asking only whether a value was observed. */
  TH_CHECK(!kasld_hardening_known(KASLD_SYSCTL_DENIED));
  TH_CHECK(!kasld_hardening_known(KASLD_SYSCTL_UNREAD));
}

/* An environment nobody took reads as unobserved, never as unhardened. Zeroed
 * storage would say the opposite in two fields at once -- SELINUX_PERMISSIVE
 * and LOCKDOWN_NONE are both 0 -- and "could not look" presented as "nothing
 * there" is the direction that licenses a wrong conclusion. */
static void test_environment_defaults_to_unknown(void) {
  const struct kasld_environment fresh = KASLD_ENV_UNKNOWN;

  TH_CHECK(!kasld_hardening_known(fresh.hardening.kptr_restrict));
  TH_CHECK(!kasld_hardening_known(fresh.hardening.dmesg_restrict));
  TH_CHECK(!kasld_hardening_known(fresh.hardening.perf_event_paranoid));
  TH_CHECK(!kasld_hardening_known(fresh.hardening.unprivileged_bpf_disabled));
  TH_CHECK(!kasld_hardening_known(fresh.hardening.panic_on_oops));
  TH_CHECK(fresh.hardening.lockdown == LOCKDOWN_UNAVAILABLE);
  /* -1 is a real setting for perf_event_paranoid ("unrestricted"), so the
   * unread marker must not be it -- otherwise the most permissive value the
   * kernel reports would be indistinguishable from never having looked. */
  TH_CHECK(kasld_hardening_known(-1));

  TH_CHECK(fresh.vantage.seccomp == -1);
  TH_CHECK(fresh.vantage.no_new_privs == -1);
  TH_CHECK(fresh.vantage.selinux == SELINUX_UNAVAILABLE);
  TH_CHECK(fresh.vantage.ngroups == -1);
  TH_CHECK(fresh.vantage.have_ids == 0);
  TH_CHECK(fresh.vantage.have_caps == 0);
  TH_CHECK(fresh.vantage.container == NULL);
  /* No source reads as readable before anything probed it: the hardening
   * report names readable copies of the kernel log as ones to restrict, and
   * zeroed storage would hand it every row. */
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    TH_CHECK(fresh.vantage.oracle_access[i] == ORACLE_UNKNOWN);
    TH_CHECK(fresh.vantage.oracle_reach[i].route == ORACLE_ROUTE_UNKNOWN);
  }
  /* The two that would invert: an unobserved environment must not read as
   * MAC-free or as confined. */
  TH_CHECK(!kasld_vantage_mac_enforcing(&fresh.vantage));
  TH_CHECK(!kasld_vantage_confined(&fresh.vantage));
}

/* A membership longer than the report keeps is reported as truncated, not as a
 * short list: which groups are held is the point of the field, and a silently
 * dropped one is a gate the reader cannot account for. */
static void test_vantage_groups_over_cap(void) {
  struct kasld_vantage v;
  char body[1024];
  int n = snprintf(body, sizeof(body),
                   "Uid:\t0\t0\t0\t0\n"
                   "Gid:\t0\t0\t0\t0\n"
                   "Groups:\t");
  for (int i = 0; i < KASLD_N_GROUPS + 6; i++)
    n += snprintf(body + n, sizeof(body) - (size_t)n, "%d ", 100 + i);
  snprintf(body + n, sizeof(body) - (size_t)n, "\n");

  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", body);
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.ngroups == KASLD_N_GROUPS);
  TH_CHECK(v.groups_truncated == 1);
  TH_CHECK(v.groups[0] == 100);
  TH_CHECK(v.groups[KASLD_N_GROUPS - 1] ==
           (unsigned long)(100 + KASLD_N_GROUPS - 1));

  /* Exactly the cap is not truncation. */
  n = snprintf(body, sizeof(body),
               "Uid:\t0\t0\t0\t0\n"
               "Gid:\t0\t0\t0\t0\n"
               "Groups:\t");
  for (int i = 0; i < KASLD_N_GROUPS; i++)
    n += snprintf(body + n, sizeof(body) - (size_t)n, "%d ", 100 + i);
  snprintf(body + n, sizeof(body) - (size_t)n, "\n");

  th_sysroot_clear();
  th_sysroot_write("/proc/self/status", body);
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.ngroups == KASLD_N_GROUPS);
  TH_CHECK(v.groups_truncated == 0);

  th_sysroot_clear();
}

static void test_vantage_mac_absent_then_present(void) {
  struct kasld_vantage v;

  /* Unreadable securityfs is UNKNOWN, never "no LSM": the list is unreachable
   * under some policies, and reporting that as unconfined would invert the
   * finding. */
  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.lsm_list[0] == '\0');
  TH_CHECK(v.sec_context[0] == '\0');
  TH_CHECK(v.selinux == SELINUX_UNAVAILABLE);

  th_sysroot_clear();
  th_sysroot_write("/sys/kernel/security/lsm",
                   "lockdown,capability,yama,apparmor\n");
  th_sysroot_write("/proc/self/attr/current", "u:r:shell:s0\n");
  th_sysroot_write("/sys/fs/selinux/enforce", "1\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(strcmp(v.lsm_list, "lockdown,capability,yama,apparmor") == 0);
  TH_CHECK(strcmp(v.sec_context, "u:r:shell:s0") == 0);
  TH_CHECK(v.selinux == SELINUX_ENFORCING);
  TH_CHECK(kasld_vantage_mac_enforcing(&v));

  /* Present but permissive: readable, and not enforcing. A source that exists
   * and says "off" is a different answer from one that is missing. */
  th_sysroot_clear();
  th_sysroot_write("/sys/fs/selinux/enforce", "0\n");
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.selinux == SELINUX_PERMISSIVE);
  TH_CHECK(!kasld_vantage_mac_enforcing(&v));

  th_sysroot_clear();
}

/* The oracle probes are the readable-source row of every report. Each is staged
 * on its own so a gatherer that filled the array from a single probe -- or off
 * by one against the table -- fails rather than averaging out.
 *
 * Staged by the path the gatherer resolved, not by the table's template: two
 * entries carry the kernel release, and a test staging the template would
 * probe one file and assert on another. */
static void test_vantage_oracle_readable_each_path(void) {
  struct kasld_vantage v;
  char probed[KASLD_N_ORACLES][KASLD_ORACLE_PATH_MAX];
  const char *mid = "0123456789abcdef0123456789abcdef\n";

  th_sysroot_clear();
  th_sysroot_write("/etc/machine-id", mid);
  kasld_gather_vantage(&v, "");
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    TH_CHECK(v.oracle_probe[i][0] != '\0');
    snprintf(probed[i], sizeof probed[i], "%s", v.oracle_probe[i]);
  }

  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    th_sysroot_clear();
    th_sysroot_write("/etc/machine-id", mid);
    th_sysroot_write(probed[i], "x\n");
    kasld_gather_vantage(&v, "");
    for (int j = 0; j < KASLD_N_ORACLES; j++)
      TH_CHECK((v.oracle_access[j] == ORACLE_READABLE) == (i == j));
  }

  /* All of them at once, so "exactly one readable" cannot be what passes. */
  th_sysroot_clear();
  th_sysroot_write("/etc/machine-id", mid);
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    th_sysroot_write(probed[i], "x\n");
  kasld_gather_vantage(&v, "");
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    TH_CHECK(v.oracle_access[i] == ORACLE_READABLE);

  th_sysroot_clear();
}

/* A capture answers the oracle rows it can, and claims nothing for the rest.
 *
 * The tree cannot carry the difference on its own: a source that was absent on
 * the target and one that was refused are both simply not in it. One of the
 * capture's notes settles it and the other does not -- "unreadable" means the
 * path was there and the read failed, while "absent" means the stat failed,
 * which a policy that will not describe a path produces just as readily as a
 * path that is not there. So DENIED comes from the first, and the second is
 * held to no claim at all.
 *
 * Staged with each note for a different path, so "every row takes the same
 * value" cannot be what passes. */
static void test_vantage_oracle_capture_notes(void) {
  struct kasld_vantage v;
  char probed[KASLD_N_ORACLES][KASLD_ORACLE_PATH_MAX];
  char notes[512];

  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    snprintf(probed[i], sizeof probed[i], "%s", v.oracle_probe[i]);

  /* One absent, one refused, one readable, and the rest unrecorded. */
  snprintf(notes, sizeof notes,
           "absent: %s\n"
           "unreadable: %s\n"
           "absent: %s\n"
           "anonymized: host identity redacted\n",
           probed[0], probed[1], probed[2]);
  th_sysroot_clear();
  th_sysroot_write("/.collect-notes", notes);
  th_sysroot_write(probed[2], "x\n");
  kasld_gather_vantage(&v, "");

  /* "absent" cannot separate a missing path from a policy-hidden one. */
  TH_CHECK(v.oracle_access[0] == ORACLE_UNKNOWN);
  TH_CHECK(v.oracle_access[1] == ORACLE_DENIED);
  /* Present in the tree, so it is readable whatever the notes claim. */
  TH_CHECK(v.oracle_access[2] == ORACLE_READABLE);
  for (int i = 3; i < KASLD_N_ORACLES; i++)
    TH_CHECK(v.oracle_access[i] == ORACLE_UNKNOWN);

  /* No notes at all: nothing is claimed about any of them. */
  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    TH_CHECK(v.oracle_access[i] == ORACLE_UNKNOWN);

  th_sysroot_clear();
}

/* A release-suffixed oracle is probed as the file it is, and the path the
 * report names is the one that was opened.
 *
 * The release is staged rather than taken from this host, so the assertion
 * cannot pass because the host's own release happens to appear. The staged
 * value collides with nothing: no real kernel is called this. */
static void test_vantage_oracle_release_suffixed_paths(void) {
  struct kasld_vantage v;
  const char *release = "9.9.9-kasld-test";
  int checked = 0;
  char staged[KASLD_ORACLE_PATH_MAX];

  th_sysroot_clear();
  kasld_gather_vantage(&v, release);
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    if (kasld_oracles[i].probe != ORACLE_PROBE_RELEASE) {
      /* An unsuffixed entry must not acquire the release. */
      TH_CHECK(strstr(v.oracle_path[i], release) == NULL);
      TH_CHECK(strcmp(v.oracle_path[i], kasld_oracles[i].path) == 0);
      continue;
    }
    snprintf(staged, sizeof staged, "%s%s", kasld_oracles[i].path, release);
    TH_CHECK(strcmp(v.oracle_path[i], staged) == 0);
    checked++;

    /* Readable only when the suffixed file is the one staged: a gatherer
     * probing the bare template would read the wrong path. */
    th_sysroot_clear();
    th_sysroot_write(kasld_oracles[i].path, "x\n");
    kasld_gather_vantage(&v, release);
    TH_CHECK(v.oracle_access[i] != ORACLE_READABLE);

    th_sysroot_clear();
    th_sysroot_write(staged, "x\n");
    kasld_gather_vantage(&v, release);
    TH_CHECK(v.oracle_access[i] == ORACLE_READABLE);
  }
  TH_CHECK(checked == 2);

  th_sysroot_clear();
}

/* The snapshot fills the environment it is given, and probes the paths named
 * for the kernel under the release that same snapshot took. */
static void test_env_snapshot_is_of_one_kernel(void) {
  struct kasld_environment env = KASLD_ENV_UNKNOWN;
  int checked = 0;
  unsetenv("KASLD_UNAME_RELEASE");

  th_sysroot_clear();
  th_sysroot_write("/proc/version",
                   "Linux version 9.9.9-kasld-test (a@b) #1\n");
  th_sysroot_write("/proc/sys/kernel/kptr_restrict", "2\n");
  kasld_env_snapshot(&env);
  TH_CHECK(env.have_uts);
  TH_CHECK(strcmp(env.uts.release, "9.9.9-kasld-test") == 0);
  TH_CHECK(env.hardening.kptr_restrict == 2);
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    if (kasld_oracles[i].probe == ORACLE_PROBE_RELEASE) {
      TH_CHECK(strstr(env.vantage.oracle_path[i], "9.9.9-kasld-test") != NULL);
      checked++;
    }
  TH_CHECK(checked == 2);

  /* With no identity there is no release to name a path with. */
  th_sysroot_clear();
  kasld_env_snapshot(&env);
  TH_CHECK(!env.have_uts);
  TH_CHECK(!kasld_hardening_known(env.hardening.kptr_restrict));
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    TH_CHECK(strcmp(env.vantage.oracle_path[i], kasld_oracles[i].path) == 0);
}

/* A journal row opens the active system journal in the machine's directory,
 * and is named by its tree. A probe of the tree answers for the wrong thing:
 * its directories are listable by every account by design, so such a row says
 * yes for an account that can read none of the records in it. The file's path
 * carries the machine ID, a host identifier, which no format may print. */
static void test_vantage_journal_probe_names_tree(void) {
  static const char *const id = "0123456789abcdef0123456789abcdef";
  static const char *const bad[] = {"uninitialized\n",
                                    "0123456789ABCDEF0123456789ABCDEF\n",
                                    "0123456789abcdef0123456789abcde\n"};
  struct kasld_vantage v;
  char want[KASLD_ORACLE_PATH_MAX], mid[40];
  int checked = 0;

  snprintf(mid, sizeof mid, "%s\n", id);
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    if (kasld_oracles[i].probe != ORACLE_PROBE_SYSTEM_JOURNAL)
      continue;
    const char *tree = kasld_oracles[i].path;
    snprintf(want, sizeof want, "%s/%s/system.journal", tree, id);

    th_sysroot_clear();
    th_sysroot_write("/etc/machine-id", mid);
    kasld_gather_vantage(&v, "");
    TH_CHECK(strcmp(v.oracle_path[i], tree) == 0);
    TH_CHECK(strcmp(v.oracle_probe[i], want) == 0);
    TH_CHECK(strstr(v.oracle_path[i], id) == NULL);
    TH_CHECK(v.oracle_access[i] != ORACLE_READABLE);

    /* Something listable in the tree is not a readable journal. */
    th_sysroot_clear();
    th_sysroot_write("/etc/machine-id", mid);
    snprintf(want, sizeof want, "%s/elsewhere/x", tree);
    th_sysroot_write(want, "x\n");
    kasld_gather_vantage(&v, "");
    TH_CHECK(v.oracle_access[i] != ORACLE_READABLE);

    th_sysroot_clear();
    th_sysroot_write("/etc/machine-id", mid);
    snprintf(want, sizeof want, "%s/%s/system.journal", tree, id);
    th_sysroot_write(want, "x\n");
    kasld_gather_vantage(&v, "");
    TH_CHECK(v.oracle_access[i] == ORACLE_READABLE);

    /* A machine ID that is not one names no file, so nothing is claimed. */
    for (size_t b = 0; b < sizeof bad / sizeof bad[0]; b++) {
      th_sysroot_clear();
      th_sysroot_write("/etc/machine-id", bad[b]);
      th_sysroot_write(want, "x\n");
      kasld_gather_vantage(&v, "");
      TH_CHECK(v.oracle_probe[i][0] == '\0');
      TH_CHECK(v.oracle_access[i] == ORACLE_UNKNOWN);
    }
    checked++;
  }
  TH_CHECK(checked == 2);
  th_sysroot_clear();
}

/* The route follows the kernel's own check order, including the two places it
 * differs from "whichever class grants": a group the account holds that
 * denies is final -- the other class is never consulted -- and the ACL mask
 * limits every group entry. Each case is a mode/owner/ACL the analysis can
 * meet; the account is uid 1000 holding gid 1000 and adm (4). */
static void test_route_from_dac_follows_kernel_order(void) {
  struct kasld_vantage v;
  struct kasld_oracle_reach r;
  memset(&v, 0, sizeof v);
  v.euid = 1000;
  v.egid = 1000;
  v.ngroups = 1;
  v.groups[0] = 4;

  /* 0640 root:adm, the Debian-family log file. */
  route_from_dac(&v, 0100640, 0, 4, NULL, 0, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_GROUP && r.ngrant == 1 && r.grant[0] == 4 &&
           !r.world);

  /* 0644 root:adm: through adm, and readable by every account besides. */
  route_from_dac(&v, 0100644, 0, 4, NULL, 0, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_GROUP && r.world);

  /* 0644 root:root, nothing held: the other class. */
  route_from_dac(&v, 0100644, 0, 0, NULL, 0, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_WORLD && r.world && r.ngrant == 0);

  /* The same file under a directory every account cannot search: not
   * readable by any account, and this one got there some other way. */
  route_from_dac(&v, 0100644, 0, 0, NULL, 0, 0, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_SELF && !r.world);

  /* 0604 root:adm: adm matches and denies, which is final. */
  route_from_dac(&v, 0100604, 0, 4, NULL, 0, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_SELF && r.ngrant == 0 && r.world);

  /* The account's own file. */
  route_from_dac(&v, 0100400, 1000, 4, NULL, 0, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_SELF);

  /* The journal: 0640 root:systemd-journal(101) with adm granted by ACL. */
  struct acl_entry acl[] = {{0x01, 6, 0},
                            {KASLD_ACL_GROUP_OBJ, 4, 0},
                            {KASLD_ACL_GROUP, 4, 4},
                            {KASLD_ACL_MASK, 4, 0},
                            {0x20, 0, 0}};
  int nacl = (int)(sizeof acl / sizeof acl[0]);
  route_from_dac(&v, 0100640, 0, 101, acl, nacl, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_GROUP && r.ngrant == 1 && r.grant[0] == 4);

  /* Holding the owning group too: both grant, and both are named. */
  v.groups[1] = 101;
  v.ngroups = 2;
  route_from_dac(&v, 0100640, 0, 101, acl, nacl, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_GROUP && r.ngrant == 2);
  v.ngroups = 1;

  /* A mask without read: adm matches, nothing grants. */
  acl[3].perm = 0;
  route_from_dac(&v, 0100600, 0, 101, acl, nacl, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_SELF && r.ngrant == 0);
  acl[3].perm = 4;

  /* An entry naming the account decides for it. */
  acl[2].tag = KASLD_ACL_USER;
  acl[2].id = 1000;
  route_from_dac(&v, 0100640, 0, 101, acl, nacl, 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_SELF);
}

/* The access ACL is little-endian whatever the host, so a big-endian target
 * must decode the same bytes to the same entries. */
static void test_acl_decode_is_little_endian(void) {
  static const unsigned char one[] = {2,    0, 0,    0,    0x08, 0,
                                      0x04, 0, 0x04, 0x03, 0x02, 0x01};
  struct acl_entry e[2];
  TH_CHECK(acl_decode(one, sizeof one, e, 2) == 1);
  TH_CHECK(e[0].tag == KASLD_ACL_GROUP && e[0].perm == KASLD_ACL_READ &&
           e[0].id == 0x01020304ul);

  unsigned char bad[sizeof one];
  memcpy(bad, one, sizeof one);
  bad[0] = 1; /* not version 2 */
  TH_CHECK(acl_decode(bad, sizeof bad, e, 2) == -1);
  TH_CHECK(acl_decode(one, sizeof one - 1, e, 2) == -1); /* torn entry */
  TH_CHECK(acl_decode(one, sizeof one, e, 0) == -1);     /* no room */
}

/* Every directory above a file must grant search to every account for the
 * file to be readable by every account. Modes are set on the staged tree and
 * read back through stat(), never access(), so the answer is the same for a
 * root test runner. The top of the tree is a directory like any other, and a
 * missing one is a refusal to answer rather than a no. */
static void ancestors_mode(const char *abs, mode_t mode) {
  char real[TH_SYSROOT_MAX];
  if (abs[0] == '/' && abs[1] == '\0')
    snprintf(real, sizeof real, "%s", th_sysroot_root);
  else
    th_sysroot_path(abs, real, sizeof real);
  TH_CHECK(chmod(real, mode) == 0);
}

static void test_ancestors_world(void) {
  struct stat top;
  TH_CHECK(stat(th_sysroot_root, &top) == 0);

  th_sysroot_clear();
  th_sysroot_write("/a/b/f", "x\n");
  th_sysroot_write("/g", "x\n");
  ancestors_mode("/", 0755);
  ancestors_mode("/a", 0755);
  ancestors_mode("/a/b", 0755);
  TH_CHECK(ancestors_world("/a/b/f") == 1);
  TH_CHECK(ancestors_world("/g") == 1);

  /* One directory the other class cannot search, anywhere on the way. */
  ancestors_mode("/a/b", 0750);
  TH_CHECK(ancestors_world("/a/b/f") == 0);
  ancestors_mode("/a/b", 0755);
  ancestors_mode("/a", 0754);
  TH_CHECK(ancestors_world("/a/b/f") == 0);
  ancestors_mode("/a", 0755);

  /* The top of the tree alone, for a file directly beneath it. */
  ancestors_mode("/", 0750);
  TH_CHECK(ancestors_world("/g") == 0);
  TH_CHECK(ancestors_world("/a/b/f") == 0);
  ancestors_mode("/", 0755);

  TH_CHECK(ancestors_world("/missing/f") == -1);

  TH_CHECK(chmod(th_sysroot_root, top.st_mode & 07777) == 0);
  th_sysroot_clear();
}

/* oracle_route reads a readable source's own metadata. Its two early exits and
 * the reach it settles without the account's identity are asserted first,
 * since those need no extended-attribute support of the staging filesystem.
 *
 * `world` is deliberately settled even where the identity is not: it is a
 * property of the file and its ancestors alone, and it is what the hardening
 * report flags. The route needs the identity and stays unsettled without it.
 *
 * The identity-known half reads the access ACL, so it runs only where this
 * filesystem answers getxattr for a file carrying none in a way the reader
 * handles -- ENODATA or ENOTSUP. Anything else is a staging limitation rather
 * than a defect, and is reported rather than asserted through. */
static void test_oracle_route_reads_file_metadata(void) {
  struct kasld_vantage v;
  struct kasld_oracle_reach r;
  struct stat st, top;
  char real[TH_SYSROOT_MAX];

  /* The staged root's own mode is read back and restored: every directory
   * above the file decides whether any account can read it, so a test that
   * left it open would hand the next one a tree it did not stage. */
  TH_CHECK(stat(th_sysroot_root, &top) == 0);
  th_sysroot_clear();
  th_sysroot_write("/a/b/f", "x\n");
  ancestors_mode("/", 0755);
  ancestors_mode("/a", 0755);
  ancestors_mode("/a/b", 0755);
  th_sysroot_path("/a/b/f", real, sizeof real);
  TH_CHECK(stat(real, &st) == 0);

  memset(&v, 0, sizeof v);
  /* Neither the owner nor in the owning group, so neither decides. */
  v.euid = (unsigned long)st.st_uid + 1;
  v.egid = (unsigned long)st.st_gid + 1;
  v.ngroups = 0;

  /* A path that is not there, and one that was never resolved: no claim. */
  memset(&r, 0xff, sizeof r);
  oracle_route(&v, "/a/b/missing", 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_UNKNOWN && r.world == 0 && r.ngrant == 0);
  memset(&r, 0xff, sizeof r);
  oracle_route(&v, "", 1, &r);
  TH_CHECK(r.route == ORACLE_ROUTE_UNKNOWN && r.world == 0 && r.ngrant == 0);

  /* Identity unknown: the file still says whether every account can read it,
   * and the route stays unsettled. */
  TH_CHECK(chmod(real, 0644) == 0);
  oracle_route(&v, "/a/b/f", 0, &r);
  TH_CHECK(r.world == 1 && r.route == ORACLE_ROUTE_UNKNOWN && r.ngrant == 0);

  TH_CHECK(chmod(real, 0640) == 0);
  oracle_route(&v, "/a/b/f", 0, &r);
  TH_CHECK(r.world == 0 && r.route == ORACLE_ROUTE_UNKNOWN);

  /* A directory above that the other class cannot search closes it whatever
   * the file's own mode says. */
  TH_CHECK(chmod(real, 0644) == 0);
  ancestors_mode("/a/b", 0750);
  oracle_route(&v, "/a/b/f", 0, &r);
  TH_CHECK(r.world == 0);
  ancestors_mode("/a/b", 0755);

  errno = 0;
  if (kasld_getxattr("/a/b/f", "system.posix_acl_access", NULL, 0) < 0 &&
      errno != ENODATA && errno != ENOTSUP) {
    fprintf(stderr, "[acl xattr unavailable: errno %d] ", errno);
  } else {
    /* Identity known and no ACL on the file: the mode decides, and the route
     * is the class the kernel's check lands in. */
    oracle_route(&v, "/a/b/f", 1, &r);
    TH_CHECK(r.route == ORACLE_ROUTE_WORLD && r.world == 1 && r.ngrant == 0);

    /* In the owning group, which grants read: the group is named. */
    v.egid = (unsigned long)st.st_gid;
    TH_CHECK(chmod(real, 0640) == 0);
    oracle_route(&v, "/a/b/f", 1, &r);
    TH_CHECK(r.route == ORACLE_ROUTE_GROUP && r.world == 0 && r.ngrant == 1 &&
             r.grant[0] == (unsigned long)st.st_gid);

    /* The owner reads it as itself. */
    v.euid = (unsigned long)st.st_uid;
    oracle_route(&v, "/a/b/f", 1, &r);
    TH_CHECK(r.route == ORACLE_ROUTE_SELF);
  }

  TH_CHECK(chmod(th_sysroot_root, top.st_mode & 07777) == 0);
  th_sysroot_clear();
}

/* The capability set a process reports is effective in its own user namespace,
 * and the checks that gate these sources resolve against the initial one, so
 * the two must be told apart before any capability is credited.
 * /proc/self/uid_map is the one world-readable line that does it: the initial
 * namespace maps the whole range through, a namespace made from it maps a
 * window. Anything that is not plainly the identity map is held to the
 * conservative reading, which reports a bypass rather than an exemption.
 *
 * A nested namespace also counts as confinement, since that is what makes a
 * full-looking capability set mean nothing here. */
static void test_vantage_user_namespace(void) {
  static const struct {
    const char *map;
    enum kasld_userns want;
  } cases[] = {
      {"         0          0 4294967295\n", KASLD_USERNS_INITIAL},
      {"0 0 4294967295\n", KASLD_USERNS_INITIAL},
      {"         0       1000          1\n", KASLD_USERNS_NESTED},
      {"         0          0      65536\n", KASLD_USERNS_NESTED},
      {"      1000          0          1\n", KASLD_USERNS_NESTED},
      {"not a map\n", KASLD_USERNS_UNKNOWN},
      {"0 0\n", KASLD_USERNS_UNKNOWN},
  };
  struct kasld_vantage v;

  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    th_sysroot_clear();
    th_sysroot_write("/proc/self/uid_map", cases[i].map);
    kasld_gather_vantage(&v, "");
    TH_CHECK(v.userns == cases[i].want);
  }

  /* No map at all: unknown, never the initial namespace. */
  th_sysroot_clear();
  kasld_gather_vantage(&v, "");
  TH_CHECK(v.userns == KASLD_USERNS_UNKNOWN);

  /* Storage nobody filled reads as unknown too. */
  const struct kasld_environment fresh = KASLD_ENV_UNKNOWN;
  TH_CHECK(fresh.vantage.userns == KASLD_USERNS_UNKNOWN);

  /* A nested namespace is confinement; the initial one is not, on its own. */
  memset(&v, 0, sizeof v);
  v.selinux = SELINUX_PERMISSIVE;
  v.userns = KASLD_USERNS_NESTED;
  TH_CHECK(kasld_vantage_confined(&v));
  v.userns = KASLD_USERNS_INITIAL;
  TH_CHECK(!kasld_vantage_confined(&v));

  /* No route may be named from ids a namespace map has rewritten: the kernel
   * compares its own, and every id outside the mapped window reads as the
   * overflow id on both the file and the account, so unrelated groups read
   * alike. The mode-based question is unaffected and still answered -- which is
   * what oracle_route does with an identity it cannot compare. */
  memset(&v, 0, sizeof v);
  v.have_ids = 1;
  v.ngroups = 1;
  v.userns = KASLD_USERNS_INITIAL;
  TH_CHECK(identity_is_comparable(&v));
  v.userns = KASLD_USERNS_NESTED;
  TH_CHECK(!identity_is_comparable(&v));
  v.userns = KASLD_USERNS_UNKNOWN;
  TH_CHECK(!identity_is_comparable(&v));
  /* The conditions that predate the namespace one still hold. */
  v.userns = KASLD_USERNS_INITIAL;
  v.have_ids = 0;
  TH_CHECK(!identity_is_comparable(&v));
  v.have_ids = 1;
  v.ngroups = -1;
  TH_CHECK(!identity_is_comparable(&v));
  v.ngroups = 1;
  v.groups_truncated = 1;
  TH_CHECK(!identity_is_comparable(&v));
  v.groups_truncated = 0;
  TH_CHECK(identity_is_comparable(&v));

  /* The capability string says where the set is effective, so a reader is not
   * told "full" without being told it counts for nothing here. */
  char buf[56];
  v.have_caps = 1;
  v.cap_eff = v.cap_bnd = 0x1ffffffffffull;
  v.userns = KASLD_USERNS_NESTED;
  TH_CHECK(strcmp(kasld_vantage_caps(&v, buf, sizeof buf),
                  "full (user namespace only)") == 0);
  v.userns = KASLD_USERNS_INITIAL;
  TH_CHECK(strcmp(kasld_vantage_caps(&v, buf, sizeof buf), "full") == 0);
  v.userns = KASLD_USERNS_UNKNOWN;
  TH_CHECK(strcmp(kasld_vantage_caps(&v, buf, sizeof buf),
                  "full (namespace unknown)") == 0);
  /* An empty set needs no qualifier: it claims nothing to qualify. */
  v.cap_eff = 0;
  TH_CHECK(strcmp(kasld_vantage_caps(&v, buf, sizeof buf), "none") == 0);

  th_sysroot_clear();
}

/* The removal half of the privilege-gaining environment guard. The detection
 * half is not exercisable here: this process gained no privilege at exec, and
 * making one that did needs a set-uid install.
 *
 * A synthetic prefix is used rather than the real KASLD_ one. Dropping that
 * prefix in-process would take the staged KASLD_SYSROOT with it and send every
 * later test to the live host — which is the hazard, not an inconvenience. */
static void test_env_drop_prefix_removes_only_the_prefix(void) {
  setenv("KASLDTEST_ALPHA", "1", 1);
  setenv("KASLDTEST_BETA", "2", 1);
  setenv("KASLDTESTNOUNDERSCORE", "keep", 1);
  setenv("PATH_KASLDTEST_MIDDLE", "keep", 1);

  TH_CHECK(getenv("KASLDTEST_ALPHA") != NULL);
  TH_CHECK(getenv("PATH") != NULL);

  kasld_env_drop_prefix("KASLDTEST_");

  /* Every name carrying the prefix goes, including one no read site knows
   * about — the property that keeps a variable added later covered. */
  TH_CHECK(getenv("KASLDTEST_ALPHA") == NULL);
  TH_CHECK(getenv("KASLDTEST_BETA") == NULL);

  /* A name merely beginning with the same letters, or carrying them in the
   * middle, is not the prefix and stays. */
  TH_CHECK(getenv("KASLDTESTNOUNDERSCORE") != NULL);
  TH_CHECK(getenv("PATH_KASLDTEST_MIDDLE") != NULL);

  /* Unrelated entries survive, the staged sysroot among them, and the block is
   * still a well-formed environment that setenv and getenv work over.
   * The sysroot is read from the array because the claim is about the array;
   * the cached accessor would answer either way. */
  TH_CHECK(getenv("PATH") != NULL);
  TH_CHECK(getenv("KASLD_SYSROOT") != NULL); /* KASLD_ENV_BLOCK */
  setenv("KASLDTEST_GAMMA", "3", 1);
  TH_CHECK(getenv("KASLDTEST_GAMMA") != NULL);

  kasld_env_drop_prefix("KASLDTEST_");
  TH_CHECK(getenv("KASLDTEST_GAMMA") == NULL);
  TH_CHECK(getenv("KASLDTESTNOUNDERSCORE") != NULL);
}

/* An ordinary run must not lose its environment: the constructor has already
 * run by the time any test does, and it must have changed nothing. */
static void test_unprivileged_exec_keeps_its_environment(void) {
  /* What survived the constructor is the environment array itself, which is
   * what these read. */
  TH_CHECK(kasld_exec_gained_privilege() == 0);
  TH_CHECK(getenv("PATH") != NULL);
  TH_CHECK(getenv("KASLD_SYSROOT") != NULL); /* KASLD_ENV_BLOCK */
}

/* =========================================================================
 * Wire-record REJECTION
 *
 * capture_result/_scalar/_constraint are the only code that consumes component
 * stdout, which is attacker-influenced: a component is a separate binary whose
 * output this process parses. The acceptance paths are covered above; the
 * refusals were not, and they are where a malformed record is supposed to stop.
 *
 * Each refusal is also an entry in the discard ledger, and that is the half
 * worth asserting. A bare "returned 0" cannot tell a rejected record from one
 * that was never a record at all -- and the parsers draw exactly that
 * distinction: a line that does not begin with the tag is prose off the shared
 * pipe and is passed over silently, while a line that claimed to be a record
 * and failed validation is a component reporting something this build does not
 * accept, and is counted. Asserting the reason and the source pins which of the
 * two happened.
 * ========================================================================= */

/* How many times (reason, source) has been recorded; 0 if never. The ledger
 * aggregates by that pair, so this reads the count rather than the position. */
static unsigned int discards_for(enum kasld_discard_reason reason,
                                 const char *source) {
  for (int i = 0; i < kasld_discard_count(); i++) {
    const struct kasld_discard *d = kasld_discard_at(i);
    if (d->reason == reason && strcmp(d->source, source) == 0)
      return d->count;
  }
  return 0;
}

/* A line that is not a record at all is passed over, not counted. Prose shares
 * the pipe with records, so counting it would report every component that logs
 * as having emitted something invalid. */
static void test_prose_is_not_a_rejection(void) {
  kasld_discard_reset();
  TH_CHECK(capture_scalar("checking /proc/meminfo ...",
                          test_source("t", NULL)) == 0);
  TH_CHECK(capture_constraint("found nothing", test_source("t", NULL)) == 0);
  TH_CHECK(kasld_discard_total() == 0);
}

/* A line that claimed to be a scalar record and failed validation is counted
 * against the component that produced it. */
static void test_scalar_rejections_are_recorded(void) {
  static const char *const bad[] = {
      "S ",                                      /* no fields */
      "S phys_memtotal conf=parsed",             /* no value */
      "S not_a_real_fact conf=parsed value=0x1", /* unknown fact */
      "S phys_memtotal conf=nonsense value=0x1", /* unknown confidence */
      "S phys_memtotal conf=parsed value=zz",    /* unparsable value */
  };
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
    kasld_discard_reset();
    TH_CHECK(capture_scalar(bad[i], test_source("scal", NULL)) == 0);
    TH_CHECK(discards_for(DISCARD_PARSE, "scal") == 1);
  }
  /* The well-formed line is accepted, so the refusals above are the validation
   * firing rather than the whole parser declining. */
  kasld_discard_reset();
  num_scalar_facts = 0;
  TH_CHECK(capture_scalar("S phys_memtotal conf=parsed value=0x1000",
                          test_source("scal", NULL)) == 1);
  TH_CHECK(kasld_discard_total() == 0);
}

/* Same for the constraint channel, which additionally carries inequality bounds
 * only: an exact op is well formed and still not accepted here. */
static void test_constraint_rejections_are_recorded(void) {
  static const char *const bad[] = {
      "C ",                                            /* no fields */
      "C virt_page_offset >=",                         /* no value */
      "C not_a_quantity >= conf=parsed value=0x1",     /* unknown quantity */
      "C virt_page_offset ?? conf=parsed value=0x1",   /* unknown op */
      "C virt_page_offset == conf=parsed value=0x1",   /* op not carried */
      "C virt_page_offset >= conf=nonsense value=0x1", /* unknown conf */
      "C virt_page_offset >= conf=parsed value=zz",    /* unparsable value */
  };
  for (unsigned i = 0; i < sizeof bad / sizeof *bad; i++) {
    kasld_discard_reset();
    TH_CHECK(capture_constraint(bad[i], test_source("cons", NULL)) == 0);
    TH_CHECK(discards_for(DISCARD_PARSE, "cons") == 1);
  }
  kasld_discard_reset();
  num_constraint_facts = 0;
  TH_CHECK(capture_constraint("C virt_page_offset >= conf=parsed value=0x1000",
                              test_source("cons", NULL)) == 1);
  TH_CHECK(kasld_discard_total() == 0);
}

/* A full store is not a parse failure, and is counted against the store rather
 * than the component: the record was valid and there was nowhere to put it. */
static void test_full_stores_are_recorded_against_the_store(void) {
  kasld_discard_reset();
  num_scalar_facts = 0;
  for (int i = 0; i < MAX_SCALAR_FACTS; i++)
    TH_CHECK(capture_scalar("S phys_memtotal conf=parsed value=0x1000",
                            test_source("fill", NULL)) == 1);
  TH_CHECK(capture_scalar("S phys_memtotal conf=parsed value=0x1000",
                          test_source("fill", NULL)) == 0);
  TH_CHECK(discards_for(DISCARD_CAPACITY, DSRC_SCALARS) == 1);
  TH_CHECK(discards_for(DISCARD_PARSE, "fill") == 0);

  kasld_discard_reset();
  num_constraint_facts = 0;
  for (int i = 0; i < MAX_CONSTRAINT_FACTS; i++)
    TH_CHECK(
        capture_constraint("C virt_page_offset >= conf=parsed value=0x1000",
                           test_source("fill", NULL)) == 1);
  TH_CHECK(capture_constraint("C virt_page_offset >= conf=parsed value=0x1000",
                              test_source("fill", NULL)) == 0);
  TH_CHECK(discards_for(DISCARD_CAPACITY, DSRC_CONSTRAINT_FACTS) == 1);
  num_scalar_facts = 0;
  num_constraint_facts = 0;
}

/* Each kind of record keeps the component it came from, and an address keeps
 * the component's method. */
static void test_records_keep_their_source(void) {
  test_source("first", NULL); /* so that the slot under test is not zero */
  const struct capture_source *src = test_source("second", "timing");
  TH_CHECK(src->slot > 0);
  num_filed_results = num_scalar_facts = num_constraint_facts = 0;
  TH_CHECK(
      capture_line("P ram pos=base conf=parsed lo=0x100000", src, NULL, NULL));
  TH_CHECK(capture_scalar("S phys_memtotal conf=parsed value=0x1000", src));
  TH_CHECK(capture_constraint("C virt_page_offset >= conf=parsed value=0x1000",
                              src));
  TH_CHECK(origin_set_next(&filed_results[0].origins, 0) == src->slot &&
           origin_set_count(&filed_results[0].origins) == 1);
  TH_CHECK(filed_results[0].method_set == 1u << KM_TIMING);
  TH_CHECK(scalar_facts[0].origin == src->slot);
  TH_CHECK(constraint_facts[0].origin == src->slot);
  num_filed_results = num_scalar_facts = num_constraint_facts = 0;
}

/* What was said of one line is not said again of the next. */
static void test_refusal_describes_one_line(void) {
  struct capture_refusal why;
  const struct capture_source *src = test_source("one", NULL);
  num_filed_results = MAX_RESULTS;
  TH_CHECK(
      !capture_line("P ram pos=base conf=parsed lo=0x100000", src, NULL, &why));
  TH_CHECK(why.reason == DISCARD_CAPACITY && why.detail[0] != '\0');
  num_filed_results = 0;
  TH_CHECK(!capture_line("Reading /proc/iomem", src, NULL, &why));
  TH_CHECK(why.detail[0] == '\0');
  kasld_discard_reset();
}

/* The letter a record starts with decides where it goes, and it goes nowhere
 * else. */
static void test_each_kind_of_record_has_one_place(void) {
  static const struct {
    const char *line;
    int addresses, facts, constraints;
    enum kasld_disp category;
  } kinds[] = {
      {"P ram:a pos=base conf=parsed lo=0x100000", 1, 0, 0, DISP_NONE},
      {"S phys_memtotal conf=parsed value=0x1000", 0, 1, 0, DISP_NONE},
      {"C virt_page_offset >= conf=parsed value=0x1000", 0, 0, 1, DISP_NONE},
      {"R cat=absent msg=\"none here\"", 0, 0, 0, DISP_ABSENT},
      /* Prose, whatever letter it starts with. */
      {"Reading /proc/iomem", 0, 0, 0, DISP_NONE},
      {"Segments: 4", 0, 0, 0, DISP_NONE},
      {"Could not open it", 0, 0, 0, DISP_NONE},
      {"Physical RAM found", 0, 0, 0, DISP_NONE},
      {"R ", 0, 0, 0, DISP_NONE},
      {"", 0, 0, 0, DISP_NONE},
  };
  const struct capture_source *src = test_source("kinds", "parsed");
  for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
    struct component_disposition disp;
    struct capture_refusal why;
    memset(&disp, 0, sizeof(disp));
    num_filed_results = num_scalar_facts = num_constraint_facts = 0;
    kasld_discard_reset();
    TH_CHECK(capture_line(kinds[i].line, src, &disp, &why) ==
             kinds[i].addresses + kinds[i].facts + kinds[i].constraints);
    TH_CHECK(num_filed_results == kinds[i].addresses);
    TH_CHECK(num_scalar_facts == kinds[i].facts);
    TH_CHECK(num_constraint_facts == kinds[i].constraints);
    TH_CHECK(disp.category == kinds[i].category);
    TH_CHECK(why.detail[0] == '\0');
    TH_CHECK(kasld_discard_total() == 0);
  }
  num_filed_results = num_scalar_facts = num_constraint_facts = 0;
}

/* A malformed disposition is described but not counted, having been no evidence
 * of an address, and one read earlier stands. */
static void test_malformed_disposition_is_described(void) {
  const struct capture_source *src = test_source("disp", NULL);
  struct component_disposition disp;
  struct capture_refusal why;
  memset(&disp, 0, sizeof(disp));
  kasld_discard_reset();
  TH_CHECK(!capture_line("R cat=absent", src, &disp, &why));
  TH_CHECK(!capture_line("R cat=nosuch", src, &disp, &why));
  TH_CHECK(why.reason == DISCARD_PARSE);
  TH_CHECK(strcmp(why.detail, "malformed R line") == 0);
  TH_CHECK(disp.category == DISP_ABSENT);
  TH_CHECK(!capture_line("R msg=\"no category\"", src, &disp, &why));
  TH_CHECK(why.detail[0] != '\0');
  TH_CHECK(disp.category == DISP_ABSENT && disp.message[0] == '\0');
  TH_CHECK(kasld_discard_total() == 0);
  /* Neither has to be wanted. */
  TH_CHECK(!capture_line("R cat=nosuch", src, NULL, &why));
  TH_CHECK(why.detail[0] == '\0');
  TH_CHECK(!capture_line("R cat=nosuch", src, &disp, NULL));
}

/* Hand `n` bytes of component output to a reader, `step` at a time as reads
 * might return them, and end it. Returns the number of records tagged. */
static int read_output(const char *out, size_t n, size_t step,
                       struct component_log *clog) {
  struct line_reader r = {.len = 0};
  const struct component_run run = {
      .log = clog, .src = test_source("reader", "parsed"), .opts = &reporting};
  int tagged = 0;
  num_filed_results = num_scalar_facts = num_constraint_facts = 0;
  kasld_discard_reset();
  while (n > 0) {
    size_t take = sizeof(r.buf) - r.len;
    TH_CHECK(take > 0); /* or a read would return nothing, and look like EOF */
    take = take < step ? take : step;
    take = take < n ? take : n;
    memcpy(r.buf + r.len, out, take);
    tagged += reader_take(&r, take, &run);
    out += take;
    n -= take;
  }
  reader_end(&r, &run);
  TH_CHECK(tagged ==
           num_filed_results + num_scalar_facts + num_constraint_facts);
  return tagged;
}

static const size_t read_steps[] = {1, 7, 100, MAX_LINE_LEN};
#define N_READ_STEPS (sizeof(read_steps) / sizeof(read_steps[0]))

/* Lines are the same however the output is divided between reads. */
static void test_reads_need_not_end_on_a_line(void) {
  static const char out[] = "Reading a file ...\n"
                            "P ram:a pos=base conf=parsed lo=0x14000000\n"
                            "\n"
                            "S phys_memtotal conf=parsed value=0x1000\n"
                            "C virt_page_offset >= conf=parsed value=0x1000\n";
  for (size_t i = 0; i < N_READ_STEPS; i++) {
    TH_CHECK(read_output(out, sizeof(out) - 1, read_steps[i], NULL) == 3);
    TH_CHECK(num_filed_results == 1 && num_scalar_facts == 1 &&
             num_constraint_facts == 1);
    TH_CHECK(filed_results[0].lo == 0x14000000);
    TH_CHECK(kasld_discard_total() == 0);
  }
}

/* Output that stops partway through a line: a component that crashed, or was
 * killed, while writing. Every line here but its newline is well formed, and
 * would be filed if that were not looked at. */
static void test_record_without_its_newline_is_lost(void) {
  static const char *const cut[] = {
      "P ram:cut pos=base conf=parsed lo=0x1400",
      "V nosuch pos=base conf=parsed lo=0x1400",
      "S phys_memtotal conf=parsed value=0x1000",
      "C virt_page_offset >= conf=parsed value=0x1000",
      "P r",
  };
  for (size_t i = 0; i < sizeof(cut) / sizeof(cut[0]); i++)
    for (size_t k = 0; k < N_READ_STEPS; k++) {
      TH_CHECK(read_output(cut[i], strlen(cut[i]), read_steps[k], NULL) == 0);
      TH_CHECK(discards_for(DISCARD_PARSE, "reader") == 1);
      TH_CHECK(kasld_discard_total() == 1);
    }
  /* A line before it is whole, and stands. */
  static const char after[] = "P ram:a pos=base conf=parsed lo=0x100000\n"
                              "P ram:b pos=base conf=parsed lo=0x1400";
  TH_CHECK(read_output(after, sizeof(after) - 1, 7, NULL) == 1);
  TH_CHECK(strcmp(filed_results[0].name, "a") == 0);
  TH_CHECK(kasld_discard_total() == 1);
  /* Prose claims nothing, so nothing is lost with it. Neither is evidence lost
   * with a disposition, but none is taken from a piece of one. */
  struct component_log cl;
  memset(&cl, 0, sizeof(cl));
  TH_CHECK(read_output("Reading a fi", 12, 1, &cl) == 0);
  TH_CHECK(read_output("R cat=absent", 12, 1, &cl) == 0);
  TH_CHECK(cl.disposition.category == DISP_NONE);
  TH_CHECK(kasld_discard_total() == 0);
}

/* A line of `width` characters: `head`, spaces, `tail`. */
static size_t wide_line(char *out, size_t width, const char *head,
                        const char *tail) {
  size_t h = strlen(head), l = strlen(tail);
  TH_CHECK(h + l <= width);
  memset(out, ' ', width);
  memcpy(out, head, h);
  memcpy(out + width - l, tail, l);
  out[width] = '\n';
  return width + 1;
}

/* A line too long to hold is lost once, whatever is in it, and the line after
 * it is read as usual. */
static void test_line_longer_than_the_buffer(void) {
  static const char next[] = "P ram:next pos=base conf=parsed lo=0x200000\n";
  static const char head[] = "P ram:wide pos=base conf=parsed";
  static char out[4 * MAX_LINE_LEN + sizeof(next)];
  static const struct {
    size_t width;
    int filed;
  } at[] = {
      {MAX_LINE_LEN - 1, 1}, /* the widest there is room for */
      {MAX_LINE_LEN, 0},     {MAX_LINE_LEN + 1, 0},
      {3 * MAX_LINE_LEN, 0}, {3 * MAX_LINE_LEN + 9, 0},
  };
  for (size_t i = 0; i < sizeof(at) / sizeof(at[0]); i++)
    for (size_t k = 0; k < N_READ_STEPS; k++) {
      size_t n = wide_line(out, at[i].width, head, " lo=0x100000");
      memcpy(out + n, next, sizeof(next) - 1);
      n += sizeof(next) - 1;
      TH_CHECK(read_output(out, n, read_steps[k], NULL) == 1 + at[i].filed);
      TH_CHECK(strcmp(filed_results[num_filed_results - 1].name, "next") == 0);
      TH_CHECK(kasld_discard_total() == (at[i].filed ? 0u : 1u));
    }

  /* Text a component quotes, with something like a record in the piece that
   * starts the buffer again. */
  static const char quoted[] = "P ram:quoted pos=base conf=parsed lo=0x7000";
  for (int laps = 1; laps <= 3; laps++) {
    size_t n = wide_line(out, (size_t)laps * MAX_LINE_LEN + sizeof(quoted) - 1,
                         "found:", quoted);
    for (size_t k = 0; k < N_READ_STEPS; k++) {
      TH_CHECK(read_output(out, n, read_steps[k], NULL) == 0);
      TH_CHECK(read_output(out, n - 1, read_steps[k], NULL) == 0);
      TH_CHECK(kasld_discard_total() == 0);
    }
  }
}

/* What follows a NUL is never read, so the line is not whole. */
static void test_line_with_a_nul_is_not_whole(void) {
  static const char out[] = "P ram pos=base conf=parsed lo=0x14\00000000\n"
                            "R cat=absent\0 msg=\"none\"\n";
  struct component_log cl;
  memset(&cl, 0, sizeof(cl));
  TH_CHECK(read_output(out, sizeof(out) - 1, 7, &cl) == 0);
  TH_CHECK(discards_for(DISCARD_PARSE, "reader") == 1);
  TH_CHECK(cl.disposition.category == DISP_NONE);
}

/* A piece of a line is still shown: every byte of it is kept in the log. */
static void test_pieces_of_a_line_are_logged(void) {
  reporting.verbose = 1;
  static char out[2 * MAX_LINE_LEN + 32];
  size_t n = wide_line(out, MAX_LINE_LEN + 5, "P start", "[end]");
  memcpy(out + n, "P cut", 5);
  n += 5;
  struct component_log cl;
  memset(&cl, 0, sizeof(cl));
  TH_CHECK(read_output(out, n, 100, &cl) == 0);
  TH_CHECK(cl.num_lines == 3);
  TH_CHECK(strlen(cl.lines[0]) == MAX_LINE_LEN);
  TH_CHECK(strcmp(cl.lines[1], "[end]") == 0);
  TH_CHECK(strcmp(cl.lines[2], "P cut") == 0);
  TH_CHECK(kasld_discard_total() == 2);
  for (int i = 0; i < cl.num_lines; i++)
    free(cl.lines[i]);
  free(cl.lines);
  reporting.verbose = 0;
}

static const struct capture_source *refused_src;
static struct component_log *refused_log;
static char refused_line[MAX_LINE_LEN];
static void capture_refused_line(void) {
  TH_CHECK(take_line(refused_log, refused_src, refused_line) == 0);
}

static void test_malformed_disposition_is_shown_under_verbose(void) {
  struct component_log cl;
  memset(&cl, 0, sizeof(cl));
  refused_log = &cl;
  refused_src = test_source("disp", NULL);
  snprintf(refused_line, sizeof(refused_line), "R cat=nosuch");
  char err[512];
  reporting.verbose = 1, reporting.quiet = 0;
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(strcmp(err, "[parser] dropped malformed R line (origin=disp)\n") ==
           0);
  reporting.verbose = 0;
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(err[0] == '\0');
  for (int i = 0; i < cl.num_lines; i++)
    free(cl.lines[i]);
  free(cl.lines);
  refused_log = NULL;
  reporting = (struct runner_options){0};
}

/* A refusal is counted against the component whether or not it is shown, and
 * shown where the run asks for detail: naming the record, the field and the
 * range it missed. */
static void test_out_of_range_refusal_is_shown_under_verbose(void) {
  int region = 0;
  for (int i = 1; i < REGION__COUNT && !region; i++)
    if (!region_info[i].derive_vas && region_info[i].wire_name &&
        region_info[i].static_vas.lo > 1)
      region = i;
  if (!region)
    return; /* no region is bounded from below here, so nothing is refused */
  refused_src = test_source("oob", "parsed");
  snprintf(refused_line, sizeof(refused_line),
           "V %s:it pos=base conf=parsed lo=0x1",
           region_info[region].wire_name);
  char want[128], err[512];
  snprintf(want, sizeof(want),
           "[parser] dropped V %s:it: lo=0x1 out of VAS [%#lx, %#lx]"
           " (origin=oob)\n",
           region_info[region].wire_name, region_info[region].static_vas.lo,
           region_info[region].static_vas.hi);

  kasld_discard_reset();
  reporting.verbose = 1, reporting.quiet = 0;
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(strcmp(err, want) == 0);
  reporting.verbose = 0;
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(err[0] == '\0');
  reporting.verbose = 1, reporting.quiet = 1;
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(err[0] == '\0');
  TH_CHECK(discards_for(DISCARD_BOUNDS, "oob") == 3);
  TH_CHECK(discards_for(DISCARD_PARSE, "oob") == 0);

  reporting = (struct runner_options){0};
}

/* A full results store is said once, though every record after it is refused
 * and counted, and a run that is not verbose says it too. */
static void test_full_result_store_is_said_once(void) {
  refused_src = test_source("full", "parsed");
  snprintf(refused_line, sizeof(refused_line),
           "P ram pos=base conf=parsed lo=0x100000");
  num_filed_results = MAX_RESULTS;
  kasld_discard_reset();
  char err[512];
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(strstr(err, "result limit") != NULL);
  capture_stderr(capture_refused_line, err, sizeof(err));
  TH_CHECK(err[0] == '\0');
  TH_CHECK(discards_for(DISCARD_CAPACITY, DSRC_RESULTS) == 2);
  TH_CHECK(discards_for(DISCARD_PARSE, "full") == 0);
  num_filed_results = 0;
}

#ifdef HAVE_PTHREAD
#define FILERS 4
#define FILED_EACH 1000
static void *file_records(void *arg) {
  const int id = *(const int *)arg;
  const struct capture_source src = {id, "filer", "parsed"};
  for (int i = 0; i < FILED_EACH; i++) {
    char line[96];
    snprintf(line, sizeof(line), "P ram pos=base conf=parsed lo=%#x",
             (unsigned int)(id * FILED_EACH + i + 1) * 0x1000);
    if (!capture_line(line, &src, NULL, NULL))
      return arg;
  }
  return NULL;
}

/* Component workers file at the same time. Each record keeps a slot of its own
 * and the source it came with. */
static void test_records_filed_at_once_are_all_kept(void) {
  static char seen[FILERS * FILED_EACH];
  pthread_t th[FILERS];
  int ids[FILERS];
  memset(seen, 0, sizeof(seen));
  num_filed_results = 0;
  for (int i = 0; i < FILERS; i++) {
    ids[i] = i;
    TH_CHECK(pthread_create(&th[i], NULL, file_records, &ids[i]) == 0);
  }
  for (int i = 0; i < FILERS; i++) {
    void *refused;
    TH_CHECK(pthread_join(th[i], &refused) == 0 && refused == NULL);
  }
  TH_CHECK(num_filed_results == FILERS * FILED_EACH);
  for (int i = 0; i < num_filed_results; i++) {
    unsigned long n = (unsigned long)filed_results[i].lo / 0x1000 - 1;
    TH_CHECK(n < sizeof(seen) && !seen[n]);
    seen[n] = 1;
    TH_CHECK(origin_set_next(&filed_results[i].origins, 0) ==
             (int)(n / FILED_EACH));
  }
  num_filed_results = 0;
}
#endif

/* Scalar facts are read in an order that does not depend on which component
 * finished first, and a better source is read before a worse one. */
static void test_scalar_facts_order_ignores_arrival(void) {
  static const struct {
    const char *line, *from;
  } in[] = {
      {"S phys_kernel_align conf=heuristic value=0x1000000", "stale"},
      {"S phys_kernel_align conf=parsed value=0x200000", "header"},
      {"S page_size conf=parsed value=0x1000", "header"},
      {"S phys_kernel_align conf=parsed value=0x400000", "config"},
  };
  const int n = (int)(sizeof(in) / sizeof(in[0]));
  struct scalar_fact_record want[4];

  for (int i = 0; i < n; i++)
    (void)test_origin(in[i].from); /* discovery order is fixed before a run */

  for (int start = 0; start < n; start++) {
    num_scalar_facts = 0;
    for (int i = 0; i < n; i++) {
      const int at = (start + i) % n;
      TH_CHECK(capture_scalar(in[at].line, test_source(in[at].from, NULL)) ==
               1);
    }
    order_scalar_facts();
    TH_CHECK(num_scalar_facts == n);

    int seen = 0;
    for (int i = 0; i < n; i++)
      if (scalar_facts[i].fact == SF_PHYS_KERNEL_ALIGN) {
        static const unsigned long by_trust[] = {0x200000ul, 0x400000ul,
                                                 0x1000000ul};
        TH_CHECK(scalar_facts[i].value == by_trust[seen]);
        seen++;
      }
    TH_CHECK(seen == 3);

    for (int i = 0; i < n; i++) {
      if (start == 0)
        want[i] = scalar_facts[i];
      TH_CHECK(scalar_facts[i].fact == want[i].fact &&
               scalar_facts[i].value == want[i].value &&
               scalar_facts[i].conf == want[i].conf &&
               scalar_facts[i].origin == want[i].origin);
    }
  }
  num_scalar_facts = 0;
}

static void test_fast_tightens_default_timeout(void) {
  fast_mode = 1;
  timeout_explicit = 0;
  component_timeout = DEFAULT_TIMEOUT_SECS;
  apply_fast_timeout();
  TH_CHECK(component_timeout == FAST_TIMEOUT_SECS);

  /* Without --fast the default stands. */
  fast_mode = 0;
  timeout_explicit = 0;
  component_timeout = DEFAULT_TIMEOUT_SECS;
  apply_fast_timeout();
  TH_CHECK(component_timeout == DEFAULT_TIMEOUT_SECS);

  component_timeout = DEFAULT_TIMEOUT_SECS;
}

static void test_fast_respects_explicit_timeout(void) {
  /* The value colliding with the default is the only one that can show which
   * source won; a non-colliding one passes whichever way the test is read. */
  fast_mode = 1;
  timeout_explicit = 0;
  component_timeout = DEFAULT_TIMEOUT_SECS;
  TH_CHECK(set_timeout("30") == 0);
  TH_CHECK(timeout_explicit == 1);
  apply_fast_timeout();
  TH_CHECK(component_timeout == 30);

  fast_mode = 1;
  timeout_explicit = 0;
  TH_CHECK(set_timeout("7") == 0);
  apply_fast_timeout();
  TH_CHECK(component_timeout == 7);

  fast_mode = 0;
  timeout_explicit = 0;
  component_timeout = DEFAULT_TIMEOUT_SECS;
}

int main(void) {
  th_sysroot_init("kasld");
  TEST_SUITE("test_kasld");

  BEGIN_CATEGORY("Result model");
  RUN(test_result_init_zeroes_everything);
  RUN(test_anchor_addr_base);
  RUN(test_anchor_addr_interior_sample);
  RUN(test_anchor_addr_null);
  RUN(test_synthesized_result_sets_fields_correctly);

  BEGIN_CATEGORY("Wire vocabulary");
  RUN(test_conf_from_wire_maps_every_rung);
  RUN(test_conf_from_wire_rejects_off_vocabulary);
  RUN(test_conf_from_wire_is_ordered_by_trust);
  RUN(test_method_bit_maps_every_value);
  RUN(test_method_bit_rejects_off_vocabulary);
  RUN(test_method_bits_are_distinct);

  BEGIN_CATEGORY("Wire parser");
  RUN(test_prose_is_not_a_rejection);
  RUN(test_scalar_rejections_are_recorded);
  RUN(test_constraint_rejections_are_recorded);
  RUN(test_reads_need_not_end_on_a_line);
  RUN(test_record_without_its_newline_is_lost);
  RUN(test_line_longer_than_the_buffer);
  RUN(test_line_with_a_nul_is_not_whole);
  RUN(test_pieces_of_a_line_are_logged);
  RUN(test_records_keep_their_source);
  RUN(test_refusal_describes_one_line);
  RUN(test_each_kind_of_record_has_one_place);
  RUN(test_malformed_disposition_is_described);
  RUN(test_malformed_disposition_is_shown_under_verbose);
  RUN(test_out_of_range_refusal_is_shown_under_verbose);
  RUN(test_full_result_store_is_said_once);
#ifdef HAVE_PTHREAD
  RUN(test_records_filed_at_once_are_all_kept);
#endif
  RUN(test_full_stores_are_recorded_against_the_store);
  RUN(test_scalar_facts_order_ignores_arrival);
  RUN(test_parse_base_record);
  RUN(test_parse_interior_sample);
  RUN(test_parse_pos_extent);
  RUN(test_parse_extent_requires_both_edges);
  RUN(test_parse_named_record);
  RUN(test_parse_name_with_colons);
  RUN(test_parse_sz_normalizes_to_hi);
  RUN(test_parse_rejects_unknown_key);
  RUN(test_parse_rejects_missing_pos);
  RUN(test_parse_rejects_missing_conf);
  RUN(test_parse_rejects_pos_base_without_lo);
  RUN(test_parse_rejects_pos_top_without_hi);
  RUN(test_parse_rejects_lo_above_hi);
  RUN(test_parse_rejects_sample_outside_extent);
  RUN(test_parse_rejects_sz_overflow);
  RUN(test_parse_genuine_zero_lo);
  RUN(test_parse_key_order_independent);
  RUN(test_parse_sz_before_lo_normalizes);

  BEGIN_CATEGORY("Emit-helper round-trip");
  RUN(test_roundtrip_base);
  RUN(test_roundtrip_range);
  RUN(test_roundtrip_top);
  RUN(test_roundtrip_sample);
  RUN(test_roundtrip_sized);
  RUN(test_disposition_capture);
  RUN(test_disposition_rejects_malformed);
  RUN(test_helpers_reject_conf_unknown);

  BEGIN_CATEGORY("result_in_bounds");
  RUN(test_result_in_bounds_rejects_region_unknown);
  RUN(test_result_in_bounds_open_vas_accepts_anything);
  RUN(test_result_in_bounds_no_set_bits_passes);
  RUN(test_result_in_bounds_follows_the_module_band);
  RUN(test_result_in_bounds_accepts_phys_kernel_image);
  RUN(test_page_offset_in_bounds_ignores_the_module_band);

  BEGIN_CATEGORY("select_anchor");
  RUN(test_select_anchor_prefers_no_name);
  RUN(test_select_anchor_falls_back_to_named);
  RUN(test_select_anchor_returns_null_on_miss);
  RUN(test_select_anchor_skips_out_of_bounds);

  BEGIN_CATEGORY("Merge pass");
  RUN(test_merge_collapses_same_key);
  RUN(test_merge_keeps_conflicting_records);
  RUN(test_merge_does_not_cross_types);
  RUN(test_merge_keeps_sample_outside_extent_separate);
  RUN(test_merge_sample_inside_extent_collapses);
  RUN(test_merge_keeps_lo_only_witnesses_separate);
  RUN(test_merge_keeps_sample_above_hi_separate);
  RUN(test_merge_picks_highest_conf_sample);
  RUN(test_merge_promotes_pos_to_base_from_later_contributor);
  RUN(test_merge_samples_conflict_kept_separate);
  RUN(test_merge_weaker_tightening_edge_kept_separate);
  RUN(test_merge_weaker_agreeing_still_merges);
  RUN(test_merge_dedups_provenance);
  RUN(test_merge_keeps_all_contributors);
  RUN(test_merge_is_idempotent);
  RUN(test_merged_set_comes_from_the_filed_records);
  RUN(test_merge_is_capture_order_independent);
  RUN(test_merge_orders_shared_extents_by_contributor);
  RUN(test_phys_virt_linkage_stays_two_records);

  BEGIN_CATEGORY("Component discovery");
  RUN(test_discovery_reads_what_components_declare);
  RUN(test_selection_gives_the_first_reason);
  RUN(test_components_run_and_are_logged);

  BEGIN_CATEGORY("Confidence");
  RUN(test_confidences_are_in_trust_order);

  BEGIN_CATEGORY("Region info");
  RUN(test_is_phys_dram_region_includes_ram_landmarks);
  RUN(test_is_phys_dram_region_includes_kernel_image);
  RUN(test_is_phys_dram_region_excludes_non_dram);
  RUN(test_region_info_table_completeness);
  RUN(test_region_info_static_vas_or_derive_vas_set);

  BEGIN_CATEGORY("What the report states from a resolution");
  RUN(test_report_resolution_uses_kernel_image_anchor);
  RUN(test_report_resolution_engine_pin_overrides_raw_anchor);
  RUN(test_report_resolution_page_size_reaches_the_model);
  RUN(test_report_resolution_counts_reach_the_model);
  RUN(test_report_checks_records_against_its_own_band);
  RUN(test_report_resolution_likely_window_reaches_the_model);
  RUN(test_report_resolution_leak_free_reaches_the_model);
  RUN(test_report_resolution_falls_back_to_kernel_text);
  RUN(test_report_resolution_gives_each_base_its_axis);
  RUN(test_report_resolution_weighs_the_likely_window);
  RUN(test_report_resolution_locates_a_base_at_zero);
  RUN(test_report_resolution_slide_is_from_the_link_address);
  RUN(test_report_resolution_region_tops_follow_the_memory);
  RUN(test_report_resolution_gives_the_kaslr_state);
  RUN(test_report_resolution_locates_no_base_without_a_record);
#if !TEXT_TRACKS_DIRECTMAP
  RUN(test_report_resolution_notes_physical_only);
  RUN(test_report_resolution_notes_a_physical_base_alone);
  RUN(test_report_resolution_no_note_when_virtual_base_located);
  RUN(test_report_resolution_no_note_without_phys_landmark);
#endif

  BEGIN_CATEGORY("--fast timeout");
  RUN(test_fast_tightens_default_timeout);
  RUN(test_fast_respects_explicit_timeout);

  BEGIN_CATEGORY("Progress bar");
  RUN(test_progress_paint_no_stale_tail);
  RUN(test_progress_inflight_balances);
  RUN(test_progress_note_keeps_the_bar);

  BEGIN_CATEGORY("Resolved windows");
  RUN(test_report_resolution_windows_reach_the_model);
  RUN(test_vantage_container_absent_then_present);
  RUN(test_vantage_container_precedence);
  RUN(test_vantage_status_fields_absent_then_present);
  RUN(test_vantage_identity_is_staged_not_live);
  RUN(test_vantage_groups_over_cap);
  RUN(test_vantage_group_names);
  RUN(test_vantage_conventional_gid_not_named_from_table);
  RUN(test_unread_marker_separates_denial_from_absence);
  RUN(test_environment_defaults_to_unknown);
  RUN(test_env_drop_prefix_removes_only_the_prefix);
  RUN(test_unprivileged_exec_keeps_its_environment);
  RUN(test_vantage_mac_absent_then_present);
  RUN(test_vantage_oracle_readable_each_path);
  RUN(test_vantage_oracle_capture_notes);
  RUN(test_vantage_oracle_release_suffixed_paths);
  RUN(test_env_snapshot_is_of_one_kernel);
  RUN(test_vantage_journal_probe_names_tree);
  RUN(test_route_from_dac_follows_kernel_order);
  RUN(test_acl_decode_is_little_endian);
  RUN(test_ancestors_world);
  RUN(test_oracle_route_reads_file_metadata);
  RUN(test_vantage_user_namespace);
  RUN(test_discard_ledger_aggregates_and_reports_truncation);
  RUN(test_discard_ledger_ignores_arrival_order);
  RUN(test_report_resolution_directmap_base_by_level);
  RUN(test_module_band_keeps_its_range);
  RUN(test_module_band_follows_the_resolved_range);
  RUN(test_module_band_rejects_out_of_union);
  RUN(test_module_band_never_degenerate);
#if MODULES_MAY_TRACK_TEXT && !MODULES_ANCHOR_IS_RUNTIME
  RUN(test_module_band_spans_text_window);
#endif
  RUN(test_module_band_follows_page_offset);

  th_sysroot_fini();
  return TEST_DONE();
}
