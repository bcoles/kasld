// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Component discovery: which components there are, what each declares about
// itself, and which of them this run leaves out.
//
// The table belongs to discover.c. Everything else reads it through the calls
// below, so a component's phase, source and exclusion are decided in one place
// and are settled before the first component runs.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_DISCOVER_H
#define KASLD_DISCOVER_H

#include "component_table.h"
#include "internal.h"

#include <stddef.h>

/* Where a component's own inputs come from, read from "source:" in its
 * metadata. Against a captured tree a CSRC_LIVE component would describe the
 * analysing host rather than the target, so it does not run at all.
 *
 * CSRC_LIVE is deliberately the zero value, so a component that declares
 * metadata and does not name its source — an older build, a misspelt value, a
 * classification path added later that forgets to set the field — is kept away
 * from a capture rather than run against one. Losing a result is the cheap
 * failure; reporting the analysing host as the target is not.
 *
 * A binary carrying no .kasld_meta at all is a different case and is set
 * CSRC_FILES explicitly where that is established: nothing this build produced
 * lacks the section (check-component-meta), so what remains is an executable
 * the operator put in the component directory, which the orchestrator runs for
 * its wire lines and classifies by default throughout. The axis describes
 * components; it does not decide whether a stranger runs. */
enum component_source {
  CSRC_LIVE,  /* live runtime state of the executing kernel/CPU */
  CSRC_FILES, /* fact files, which the sysroot wrappers redirect */
  CSRC_HYBRID /* a live step and a captured-file read */
};

struct component {
  char name[256];
  char phase[32];      /* scheduling phase: "inference" or "probing".
                        * Set from "phase:" in its metadata; falls back to
                        * method-based inference when "phase:" is absent. */
  int is_experimental; /* set from status:experimental in its metadata */
  enum component_source source; /* from "source:" in its metadata */
  /* Its entry in the table of components linked into this binary, or NULL for
   * a component file in a directory. */
  const struct kasld_builtin_component *builtin;
  /* Why it will not run, or CEX_NONE. Set by select_components(); read by
   * the scheduler and by every site that reports the run, so no reader has to
   * work the reason out again. */
  enum component_exclusion exclusion;
};

/* A scheduling phase. Every component belongs to one, by its "phase:" key. */
struct phase {
  const char *key; /* matches component.phase (non-NULL on every row) */
  int parallel;    /* 1 = use worker pool (inference); 0 = sequential */
};

/* The phases, in the order they run. */
extern const struct phase component_phases[];
extern const int component_phase_count;

/* What the operator asked to be left out, or let in. */
#define MAX_SKIP_PATTERNS 64
struct component_selection {
  char skip[MAX_SKIP_PATTERNS][256]; /* --skip globs */
  int n_skip;
  int experimental; /* -x: run the components marked experimental */
};

/* Find the components and read what each declares about itself: the ones linked
 * into this binary, or those in KASLD_COMPONENT_DIR where it is set. Returns 0,
 * or -1 where there is nothing to run, having said why on stderr. Called once,
 * before anything below. */
int discover_components(void);

/* Settle which components run, giving each one held back its reason. Called
 * once, after discover_components(). */
void select_components(const struct component_selection *sel);

/* The table, by discovery slot: 0 to component_count() - 1, in name order. The
 * slot is the component's identity for the run, and the provenance recorded on
 * every result it emits. component_at() returns NULL outside that range, and
 * component_slot() -1 for a name no component has. */
int component_count(void);
const struct component *component_at(int slot);
int component_slot(const char *name);

/* Compose a component's executable path. Returns buf, or NULL if the composed
 * path would not fit (the caller then skips the component rather than acting on
 * a truncated path). */
const char *component_path(const struct component *c, char *buf, size_t bufsz);

/* What a component declares about itself: its metadata or its explanation,
 * as a copy the caller owns and parse_meta() may split in place. A built-in
 * component's comes from the table; a component file's from the ELF section in
 * the file. NULL where the component declares none. */
enum component_text { CTEXT_META, CTEXT_EXPLAIN };
char *component_text(const struct component *c, enum component_text which);

/* Display name of a discovered component or of an origin sentinel; "" for an
 * index outside both. */
const char *kasld_origin_name(int idx);

#endif /* KASLD_DISCOVER_H */
