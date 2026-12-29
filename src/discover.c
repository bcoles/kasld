// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Component discovery and selection. The interface, and why the table is
// private to this file, are in kasld/discover.h.
// ---
// <bcoles@gmail.com>

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "include/kasld/discover.h"
#include "include/kasld/discard.h"
#include "include/kasld/meta.h"
#include "include/kasld/self_exec.h"
#include "include/kasld/sysroot.h"

#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Each row is one phase, naming its execution mode. Adding a phase means adding
 * a row here. */
const struct phase component_phases[] = {
    {"inference", 1},
    {"probing", 0},
};
const int component_phase_count =
    (int)(sizeof(component_phases) / sizeof(component_phases[0]));

/* Every component lives in the one directory discovery settled on, so a full
 * path is that directory plus the name — held once here rather than repeated
 * per component. Set by discover_components() before any component runs. */
static char component_dir[KASLD_PATH_MAX];

static struct component components[MAX_COMPONENTS];
static int num_components;

int component_count(void) { return num_components; }

const struct component *component_at(int slot) {
  return slot >= 0 && slot < num_components ? &components[slot] : NULL;
}

int component_slot(const char *name) {
  for (int i = 0; i < num_components; i++)
    if (strcmp(components[i].name, name) == 0)
      return i;
  return -1;
}

const char *component_path(const struct component *c, char *buf, size_t bufsz) {
  int n = snprintf(buf, bufsz, "%s/%s", component_dir, c->name);
  if (n < 0 || (size_t)n >= bufsz)
    return NULL;
  return buf;
}

char *component_text(const struct component *c, enum component_text which) {
  if (c->builtin) {
    const char *t =
        which == CTEXT_META ? c->builtin->meta : c->builtin->explain;
    return t ? strdup(t) : NULL;
  }
  char cpath[KASLD_PATH_MAX];
  const char *cp = component_path(c, cpath, sizeof(cpath));
  if (!cp)
    return NULL;
  return extract_elf_section(cp, which == CTEXT_META ? ".kasld_meta"
                                                     : ".kasld_explain");
}

const char *kasld_origin_name(int idx) {
  if (idx == ORIGIN_ARCH_SYNTH)
    return "arch-no-kaslr";
  if (idx < 0 || idx >= num_components)
    return "";
  return components[idx].name;
}

/* -------------------------------------------------------------------------
 * Finding them
 * -------------------------------------------------------------------------
 */

static int component_cmp(const void *a, const void *b) {
  const struct component *ca = (const struct component *)a;
  const struct component *cb = (const struct component *)b;
  return strcmp(ca->name, cb->name);
}

/* Read the regular executables in comp_dir, open as d, into components[], and
 * close d. */
static int scan_component_dir(DIR *d, const char *comp_dir) {
  snprintf(component_dir, sizeof(component_dir), "%s", comp_dir);

  /* Scan directory for executables */
  struct dirent *ent;
  int truncated = 0;
  while ((ent = readdir(d)) != NULL) {
    /* Skip dotfiles */
    if (ent->d_name[0] == '.')
      continue;

    char path[KASLD_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", comp_dir, ent->d_name);
    if (n < 0 || (size_t)n >= sizeof(path))
      continue;

    /* Must be a regular executable file */
    struct stat st;
    if (stat(path, &st) < 0)
      continue;
    if (!S_ISREG(st.st_mode))
      continue;
    if (!(st.st_mode & S_IXUSR))
      continue;

    struct component *c;
    if (num_components < MAX_COMPONENTS) {
      c = &components[num_components++];
    } else {
      /* Full: keep the alphabetically-first MAX_COMPONENTS entries by evicting
       * the current maximum when this name sorts below it. Which components a
       * too-large directory drops is then a property of the directory, not of
       * readdir order — the same set on every filesystem and every run. */
      truncated = 1;
      int max_i = 0;
      for (int i = 1; i < num_components; i++)
        if (strcmp(components[i].name, components[max_i].name) > 0)
          max_i = i;
      if (strcmp(ent->d_name, components[max_i].name) >= 0)
        continue;
      c = &components[max_i];
      memset(c, 0, sizeof(*c));
    }
    snprintf(c->name, sizeof(c->name), "%s", ent->d_name);
  }
  closedir(d);

  /* Truncation means the run gathered a subset of the available evidence, so
   * its residual-entropy figure overstates what KASLR retains. Report it on
   * both channels — the ledger entry reaches --verbose and the JSON `discarded`
   * block, and the warning below is printed even under --quiet, which
   * suppresses progress noise rather than a caveat on the answer. */
  if (truncated) {
    kasld_discard_record(DISCARD_CAPACITY, DSRC_COMPONENTS);
    fprintf(stderr,
            "warning: component limit (%d) reached in %s; ran the first %d by "
            "name and skipped the rest\n",
            MAX_COMPONENTS, comp_dir, MAX_COMPONENTS);
  }

  if (num_components == 0) {
    fprintf(stderr, "error: no components found in %s\n", comp_dir);
    return -1;
  }

  /* Sort alphabetically for deterministic default ordering */
  qsort(components, (size_t)num_components, sizeof(struct component),
        component_cmp);

  return 0;
}

/* The components linked into this binary. The table cannot hold more than
 * MAX_COMPONENTS entries; the build fails if it would. */
static int discover_builtin_components(void) {
  if (kasld_self_locate() < 0) {
    fprintf(stderr,
            "error: cannot find this binary to run its components: %s\n",
            strerror(errno));
    return -1;
  }
  for (int i = 0; i < kasld_builtin_component_count; i++) {
    struct component *c = &components[num_components++];
    snprintf(c->name, sizeof(c->name), "%s", kasld_builtin_components[i].name);
    c->builtin = &kasld_builtin_components[i];
  }
  if (num_components == 0) {
    fprintf(stderr, "error: no components are built into this binary\n");
    return -1;
  }
  qsort(components, (size_t)num_components, sizeof(struct component),
        component_cmp);
  return 0;
}

/* KASLD_COMPONENT_DIR replaces the built-in set rather than adding to it, so a
 * directory that cannot be opened is an error: running the built-in set instead
 * would run components the operator did not ask for. */
static int find_components(void) {
  const char *env = getenv("KASLD_COMPONENT_DIR");
  if (!env || !env[0])
    return discover_builtin_components();

  DIR *d = opendir(env);
  if (!d) {
    fprintf(stderr, "error: cannot open component directory %s: %s\n", env,
            strerror(errno));
    return -1;
  }
  return scan_component_dir(d, env);
}

/* -------------------------------------------------------------------------
 * What each declares
 * -------------------------------------------------------------------------
 */

/* Map the "source:" value to the axis. Any other answer — the key absent from
 * a metadata block that exists, or a value this build does not know — is
 * CSRC_LIVE, so a component that declares metadata without stating where its
 * inputs come from is not run against a captured tree. */
static enum component_source component_source_from_meta(const char *v) {
  if (v && strcmp(v, "files") == 0)
    return CSRC_FILES;
  if (v && strcmp(v, "hybrid") == 0)
    return CSRC_HYBRID;
  return CSRC_LIVE;
}

/* Classify components by reading each one's metadata.
 * Sets phase to the value of the "phase:" key ("inference" or "probing").
 * Defaults to "inference" when the key is absent or the component declares no
 * metadata. */
static void classify_components(void) {
  for (int i = 0; i < num_components; i++) {
    char *meta_raw = component_text(&components[i], CTEXT_META);
    if (!meta_raw) {
      snprintf(components[i].phase, sizeof(components[i].phase), "inference");
      /* No metadata section: not a component this build produced, so the
       * source: axis says nothing about it. Defaulted like phase above rather
       * than by the fail-closed reading, which answers for a component that
       * declares metadata and omits the key — an executable the operator put
       * in the component directory is run for its wire lines either way. */
      components[i].source = CSRC_FILES;
      continue;
    }
    /* Read here and discard: this pass keeps only the fields below, so the
     * section is freed once they are copied out. The entries point into
     * meta_raw, so every read must precede the free. */
    struct component_meta m = {0};
    if (parse_meta(meta_raw, &m))
      kasld_discard_record(DISCARD_CAPACITY, DSRC_META);

    const char *phase = meta_get(&m, "phase");
    snprintf(components[i].phase, sizeof(components[i].phase), "%s",
             phase ? phase : "inference");

    /* status: is an opt-in gate, so presence gates and absence does not. A
     * value this build does not recognise gates too: holding back a component
     * whose declaration cannot be read costs a result, where running it means
     * running something its author marked as not ready. -x reaches both, and
     * a component that declares no status at all is unaffected. */
    if (meta_get(&m, "status") != NULL)
      components[i].is_experimental = 1;

    components[i].source = component_source_from_meta(meta_get(&m, "source"));

    free(meta_raw);
  }
}

/* A component runs only if its `phase` matches some row's key; a typo or
 * unknown phase value would otherwise drop it silently from every phase. Warn
 * loudly and reassign it to the first (inference) phase so a misconfigured
 * component still runs rather than vanishing. Validated against
 * component_phases[] so a newly added phase needs no second list to update. */
static void validate_component_phases(void) {
  for (int i = 0; i < num_components; i++) {
    int known = 0;
    for (int p = 0; p < component_phase_count; p++)
      if (strcmp(components[i].phase, component_phases[p].key) == 0) {
        known = 1;
        break;
      }
    if (!known) {
      fprintf(stderr,
              "[!] component '%s' has unknown phase '%s'; running it as '%s' "
              "(check the phase: key in its metadata)\n",
              components[i].name, components[i].phase, component_phases[0].key);
      snprintf(components[i].phase, sizeof(components[i].phase), "%s",
               component_phases[0].key);
    }
  }
}

int discover_components(void) {
  if (find_components() < 0)
    return -1;
  classify_components();
  validate_component_phases();
  return 0;
}

/* -------------------------------------------------------------------------
 * Which of them run
 * -------------------------------------------------------------------------
 */

/* Mark components matching any --skip pattern. First of the three filters, so
 * a component the operator named keeps that as its reason even where a later
 * one would have held it back anyway. */
static void apply_skip_filter(const struct component_selection *sel) {
  for (int i = 0; i < num_components; i++) {
    for (int j = 0; j < sel->n_skip; j++) {
      if (fnmatch(sel->skip[j], components[i].name, 0) == 0) {
        components[i].exclusion = CEX_SKIP_PATTERN;
        break;
      }
    }
  }
}

/* Against a captured tree, drop the components whose inputs are live runtime
 * state of the executing kernel/CPU — a syscall, a CPU instruction, a timing
 * measurement, a setuid helper, or a self-referential /proc/self pseudo-file.
 * Such a result describes the analysing host, not the captured target, or
 * cannot be produced at all. A CSRC_HYBRID component keeps running: its live
 * step is one it suppresses itself, and what remains is a captured-file read.
 *
 * No-op on a live run. The skip filter's reason stands where both apply. */
static void apply_sysroot_filter(void) {
  if (kasld_fact_source() != KASLD_FACTS_CAPTURE)
    return;
  for (int i = 0; i < num_components; i++) {
    if (components[i].source == CSRC_LIVE &&
        components[i].exclusion == CEX_NONE)
      components[i].exclusion = CEX_LIVE_UNDER_CAPTURE;
  }
}

/* Hold back the opt-in components unless -x or KASLD_EXPERIMENTAL asked for
 * them. Last of the three filters, so the two explicit reasons above stand
 * where they also apply.
 *
 * A filter pass rather than a condition in the scheduler: it is the same kind
 * of decision the other two make, and holding it here leaves the scheduler one
 * question to ask and every reporting site one field to read. */
static void apply_experimental_filter(const struct component_selection *sel) {
  if (sel->experimental || kasld_env_enabled("KASLD_EXPERIMENTAL"))
    return;
  for (int i = 0; i < num_components; i++) {
    if (components[i].is_experimental && components[i].exclusion == CEX_NONE)
      components[i].exclusion = CEX_EXPERIMENTAL;
  }
}

void select_components(const struct component_selection *sel) {
  apply_skip_filter(sel);
  apply_sysroot_filter();
  apply_experimental_filter(sel);
}
