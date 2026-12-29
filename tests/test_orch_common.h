// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Result-collection helpers shared by the test binaries that #include the
// program's own sources directly (test_kasld, test_render, test_resolve).
// Factored out so the suites don't keep drifting copies — the same rationale as
// test_harness.h.
//
// MUST be included AFTER "../src/capture.c", "../src/discover.c" and
// "../src/runner.c": these reference results[] / filed_results[] /
// result_init() / MAX_RESULTS / struct result, and write the component table
// and the run log, each private to the file that holds it.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_TEST_ORCH_COMMON_H
#define KASLD_TEST_ORCH_COMMON_H

/* Each includer uses a subset, so the rest are unused in any one translation
 * unit. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"

/* TH_CHECK, and the suite state the helpers below report through.
 * Guarded against double inclusion, so an includer that pulls the
 * harness in first is unaffected. */
#include "test_harness.h"

#include <assert.h>
#include <limits.h>

/* The components a test binary carries. The program's own table is generated
 * from the component sources and links them all; these stand in for it. Listed
 * out of name order, and declaring between them each thing discovery reads. */
static int stand_in_entry(int argc, char **argv) {
  (void)argc;
  (void)argv;
  return 0;
}
const struct kasld_builtin_component kasld_builtin_components[] = {
    {"stand_in_trial", stand_in_entry, "source:files\nstatus:experimental\n",
     NULL},
    {"stand_in_live", stand_in_entry, "phase:probing\nsource:live\n", NULL},
    {"stand_in_files", stand_in_entry, "phase:inference\nsource:files\n",
     "Reads a file."},
    {"stand_in_adrift", stand_in_entry, "phase:somewhen\nsource:hybrid\n",
     NULL},
};
const int kasld_builtin_component_count =
    (int)(sizeof(kasld_builtin_components) /
          sizeof(kasld_builtin_components[0]));

/* Where modules may lie, for a check that takes it. A test that moves it puts
 * it back. */
static struct kasld_module_band module_band = {MODULES_START, MODULES_END};

/* Reset the filed and the merged records to empty + zeroed slots. */
static void reset_results(void) {
  num_results = 0;
  num_filed_results = 0;
  for (int i = 0; i < MAX_RESULTS; i++) {
    result_init(&results[i]);
    result_init(&filed_results[i]);
  }
}

/* Append a fresh zeroed record to the merged set and return it for the caller
 * to populate. */
static struct result *push_result(void) {
  struct result *r = &results[num_results++];
  result_init(r);
  return r;
}

/* The same, as a component files one: read once merge_results() has run. */
static struct result *push_filed(void) {
  struct result *r = &filed_results[num_filed_results++];
  result_init(r);
  return r;
}

/* Reset the per-component execution log. The array is indexed by discovery
 * slot, so clearing it means clearing every slot's `ran` marker. */
static void reset_comp_logs(void) {
  for (int i = 0; i < MAX_COMPONENTS; i++)
    memset(&comp_logs[i], 0, sizeof(comp_logs[i]));
}

/* Register `name` in the discovery table and return its slot, so a synthetic
 * result can carry provenance that resolves back to a component name the way a
 * real run's does. The slot's log is named too, as it is once a component has
 * run; it is not marked as run. Idempotent: registering the same name twice
 * returns the slot it already holds. */
static int test_origin(const char *name) {
  if (!name || !*name)
    return ORIGIN_NONE;
  int slot = 0;
  while (slot < num_components && strcmp(components[slot].name, name) != 0)
    slot++;
  if (slot == num_components) {
    TH_CHECK(num_components < MAX_COMPONENTS);
    num_components++;
    memset(&components[slot], 0, sizeof(components[slot]));
    snprintf(components[slot].name, sizeof(components[slot].name), "%s", name);
  }
  snprintf(comp_logs[slot].name, sizeof(comp_logs[slot].name), "%s", name);
  return slot;
}

/* Credit `name` as a contributor to `r`. */
static void add_origin(struct result *r, const char *name) {
  origin_set_add(&r->origins, test_origin(name));
}

/* Seed the execution-log slot belonging to `name`, registering the component
 * if this is its first mention. Returns the zeroed, marked-as-run slot for the
 * caller to populate. */
static struct component_log *seed_comp_log(const char *name) {
  struct component_log *cl = &comp_logs[test_origin(name)];
  memset(cl, 0, sizeof(*cl));
  cl->ran = 1;
  snprintf(cl->name, sizeof(cl->name), "%s", name);
  return cl;
}

/* The source a line of component `name` is captured from. One at a time: each
 * call replaces the last. */
static const struct capture_source *test_source(const char *name,
                                                const char *method) {
  static struct capture_source src;
  src.slot = test_origin(name);
  src.name = src.slot >= 0 ? components[src.slot].name : "";
  src.method = method;
  return &src;
}

/* The name of a result's first contributor, or "" when it has none. */
static const char *first_origin(const struct result *r) {
  int slot = origin_set_next(&r->origins, 0);
  return slot >= 0 && slot < num_components ? components[slot].name : "";
}

/* Redirect stderr to a tmpfile for the duration of `fn`, then read what was
 * written into `buf`. A tmpfile rather than a pipe, so that what is written can
 * never block on a full pipe buffer.
 * Single-threaded (matches the harness). */
static void capture_stderr(void (*fn)(void), char *buf, size_t buflen) {
  fflush(stderr);
  int saved = dup(fileno(stderr));
  FILE *tmp = tmpfile();
  TH_CHECK(saved >= 0 && tmp != NULL);
  fflush(stderr);
  dup2(fileno(tmp), fileno(stderr));
  fn();
  fflush(stderr);
  /* Restore stderr BEFORE reading so the harness can report a failure. */
  dup2(saved, fileno(stderr));
  close(saved);
  rewind(tmp);
  size_t n = fread(buf, 1, buflen - 1, tmp);
  buf[n] = '\0';
  fclose(tmp);
}

#pragma GCC diagnostic pop

#endif /* KASLD_TEST_ORCH_COMMON_H */
