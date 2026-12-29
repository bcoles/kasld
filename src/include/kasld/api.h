// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The component API: everything a component includes. The shared vocabulary
// (kasld/vocabulary.h) and the file-reading layer (kasld/sysroot.h), plus what
// only a component does: emit records, say why it found nothing, and carry its
// KASLD_EXPLAIN and KASLD_META text.
//
// Not for kasld's own files. They read what a component prints and never print
// a record themselves, so they include kasld/vocabulary.h.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_API_H
#define KASLD_API_H

#include "constraint.h" /* the quantities and operators a `C` record names */
#include "sysroot.h"
#include "vocabulary.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A component built into kasld runs in a process that has already started. */
#ifndef KASLD_BUILTIN_NAME
#include "startup.h"
#endif

/* =========================================================================
 * Emitter helpers
 *
 * All helpers return 1 on emit, 0 on rejection (with a stderr warning).
 * Rejection happens for: CONF_UNKNOWN, invalid type, invalid region,
 * helper-specific preconditions (e.g. _sized overflow).
 * `name = NULL` or `""` means no specific instance (the wire form omits
 * the `:name` suffix).
 *
 * The character set is not checked here; the parser at ingest enforces it, and
 * what it enforces is this: a name is made only of printable ASCII excluding
 * space, 0x21..0x7E, and a record carrying anything else is rejected whole
 * rather than truncated or scrubbed. The same rule governs a disposition's
 * `gate`, while its quoted `msg` additionally admits the space. Every source
 * these fields draw on is ASCII by its own specification, so a byte outside
 * the set is an artefact; and since all three reach a terminal, a control byte
 * among them is an escape sequence rather than a cosmetic flaw.
 * ========================================================================= */

static inline int kasld__emit_check(enum kasld_addr_type t, enum kasld_region r,
                                    enum kasld_confidence c, const char *who) {
  if (t == KASLD_TYPE_UNKNOWN) {
    fprintf(stderr, "%s: KASLD_TYPE_UNKNOWN rejected; no result emitted\n",
            who);
    return 0;
  }
  if ((unsigned)r >= REGION__COUNT || r == REGION_UNKNOWN) {
    fprintf(stderr, "%s: invalid region %u rejected; no result emitted\n", who,
            (unsigned)r);
    return 0;
  }
  if (c == CONF_UNKNOWN) {
    fprintf(stderr, "%s: CONF_UNKNOWN rejected; no result emitted\n", who);
    return 0;
  }
  return 1;
}

static inline void kasld__emit_prefix(enum kasld_addr_type t,
                                      enum kasld_region r, const char *name) {
  if (name && *name)
    printf("%c %s:%s", kasld_type_wire(t), kasld_region_wire(r), name);
  else
    printf("%c %s", kasld_type_wire(t), kasld_region_wire(r));
}

/* `lo`+`hi` known (extent fully bounded). pos=base, addr=lo. */
static inline int kasld_result_range(enum kasld_addr_type t,
                                     enum kasld_region r, unsigned long lo,
                                     unsigned long hi, const char *name,
                                     enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_range"))
    return 0;
  if (lo > hi) {
    fprintf(stderr,
            "kasld_result_range: lo=0x%lx > hi=0x%lx; no result emitted\n", lo,
            hi);
    return 0;
  }
  kasld__emit_prefix(t, r, name);
  printf(" pos=base conf=%s lo=0x%lx hi=0x%lx\n", kasld_conf_wire(c), lo, hi);
  return 1;
}

/* One [lo, hi] member of a COMPLETE, single-source covering of the region — a
 * map. CONTRACT: the caller emits its WHOLE map (every extent); the gaps
 * between extents are then known-empty, which is what gap-carving rules rely
 * on. Emit pos=extent, never base/top: it makes no positional claim (the lowest
 * online hotplug block can sit above reserved low RAM, so pos=base would
 * wrongly pin the floor), and its value is in the SET, not any one edge.
 *
 * These records are NOT merged with other sources' evidence: the orchestrator
 * routes them out-of-band into the engine's coverings[], keeping each source's
 * map faithful and attributable (a partial map would make gap-carving unsound,
 * which is why a make-test guard reviews every new caller of this helper). */
static inline int kasld_result_extent(enum kasld_addr_type t,
                                      enum kasld_region r, unsigned long lo,
                                      unsigned long hi, const char *name,
                                      enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_extent"))
    return 0;
  if (lo > hi) {
    fprintf(stderr,
            "kasld_result_extent: lo=0x%lx > hi=0x%lx; no result emitted\n", lo,
            hi);
    return 0;
  }
  kasld__emit_prefix(t, r, name);
  printf(" pos=extent conf=%s lo=0x%lx hi=0x%lx\n", kasld_conf_wire(c), lo, hi);
  return 1;
}

/* `lo`+`size` known. Normalises to inclusive hi = lo + sz - 1. */
static inline int kasld_result_sized(enum kasld_addr_type t,
                                     enum kasld_region r, unsigned long lo,
                                     unsigned long sz, const char *name,
                                     enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_sized"))
    return 0;
  if (sz == 0 || sz - 1 > ULONG_MAX - lo) {
    fprintf(stderr,
            "kasld_result_sized: invalid sz=0x%lx lo=0x%lx "
            "(would overflow lo+sz-1); no result emitted\n",
            sz, lo);
    return 0;
  }
  unsigned long hi = lo + sz - 1;
  kasld__emit_prefix(t, r, name);
  printf(" pos=base conf=%s lo=0x%lx hi=0x%lx\n", kasld_conf_wire(c), lo, hi);
  return 1;
}

/* Base only — `lo` known, `hi` unknown. pos=base, addr=lo. */
static inline int kasld_result_base(enum kasld_addr_type t, enum kasld_region r,
                                    unsigned long lo, const char *name,
                                    enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_base"))
    return 0;
  kasld__emit_prefix(t, r, name);
  printf(" pos=base conf=%s lo=0x%lx\n", kasld_conf_wire(c), lo);
  return 1;
}

/* Top only — `hi` known, `lo` unknown. pos=top, addr=hi. */
static inline int kasld_result_top(enum kasld_addr_type t, enum kasld_region r,
                                   unsigned long hi, const char *name,
                                   enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_top"))
    return 0;
  kasld__emit_prefix(t, r, name);
  printf(" pos=top conf=%s hi=0x%lx\n", kasld_conf_wire(c), hi);
  return 1;
}

/* Interior sample — address known, position within extent unknown. */
static inline int kasld_result_sample(enum kasld_addr_type t,
                                      enum kasld_region r, unsigned long addr,
                                      const char *name,
                                      enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_sample"))
    return 0;
  kasld__emit_prefix(t, r, name);
  printf(" pos=interior conf=%s sample=0x%lx\n", kasld_conf_wire(c), addr);
  return 1;
}

/* Emit one scalar system fact: `S <fact> conf=<c> value=0x<hex>`. */
static inline int kasld_emit_scalar(enum kasld_scalar_fact f,
                                    unsigned long value,
                                    enum kasld_confidence c) {
  const char *w = kasld_scalar_fact_wire(f);
  if (f == SF_NONE || !w) {
    fprintf(stderr, "kasld_emit_scalar: invalid fact %d; nothing emitted\n",
            (int)f);
    return 0;
  }
  if (c == CONF_UNKNOWN) {
    fprintf(stderr, "kasld_emit_scalar: CONF_UNKNOWN for %s; nothing emitted\n",
            w);
    return 0;
  }
  printf("S %s conf=%s value=0x%lx\n", w, kasld_conf_wire(c), value);
  return 1;
}

/* Emit one direct constraint on a quantity:
 *   C <quantity> <op> conf=<c> value=0x<hex>
 *
 * For a component that has *computed a bound on a known quantity* but cannot
 * state it as a located address (the motivating case is perf's lowest sampled
 * IP, a lower bound on the text base that lands below _text). The channel
 * carries inequality bounds only (>=, <=); the orchestrator turns each into
 * that C_* constraint for the meet. It is not an address, so the anchor rules
 * never read it — a below-base bound cannot be misread as a text anchor. An
 * exact value is deliberately NOT on this channel: a located address uses the
 * positional emitters (kasld_result_base/sample/...), where it also
 * corroborates and classifies; an exact non-address measurement uses the scalar
 * channel. This channel is for a computed bound and nothing else. */
static inline int kasld_emit_constraint(enum kasld_quantity q,
                                        enum constraint_op op,
                                        unsigned long value,
                                        enum kasld_confidence c) {
  const char *qw = kasld_quantity_wire(q);
  const char *ow = kasld_constraint_op_wire(op);
  if (!qw) {
    fprintf(stderr,
            "kasld_emit_constraint: invalid quantity %d; nothing "
            "emitted\n",
            (int)q);
    return 0;
  }
  if (op != C_LOWER_BOUND && op != C_UPPER_BOUND) {
    fprintf(stderr,
            "kasld_emit_constraint: op %s not carried on this channel "
            "(inequality bounds only); nothing emitted\n",
            ow ? ow : "?");
    return 0;
  }
  if (c == CONF_UNKNOWN) {
    fprintf(stderr,
            "kasld_emit_constraint: CONF_UNKNOWN for %s; nothing "
            "emitted\n",
            qw);
    return 0;
  }
  printf("C %s %s conf=%s value=0x%lx\n", qw, ow, kasld_conf_wire(c), value);
  return 1;
}

/* Emit one disposition line:
 *   R cat=<category> [gate=<token>] [msg="<text>"]
 * A leak or probe component that ends without a tagged result reports why here.
 * The orchestrator records it on the per-component log; renderers surface the
 * mitigation category (a confirmed defensive control) in the hardening report
 * and in text/JSON output. Emit at most once.
 *
 * `gate` names the specific control and is REQUIRED for DISP_MITIGATION (e.g.
 * "kpti", a CONFIG_ id, or a CVE id) and ignored for every other category; a
 * mitigation with no gate is a bug and emits nothing. Newlines fold to spaces
 * and a `"` in `msg` folds to `'` so the record stays one trivially-parsed
 * line. Prefer the typed wrappers below, which also return the exit code the
 * category implies, so the two channels cannot disagree. */
static inline void kasld_disposition(enum kasld_disp cat, const char *gate,
                                     const char *msg) {
  const char *cw = kasld_disp_wire(cat);
  if (!cw) {
    fprintf(stderr, "kasld_disposition: invalid category %d; nothing emitted\n",
            (int)cat);
    return;
  }
  int want_gate = (cat == DISP_MITIGATION);
  int have_gate = gate && *gate;
  if (want_gate && !have_gate) {
    fprintf(stderr, "kasld_disposition: %s requires a gate; nothing emitted\n",
            cw);
    return;
  }
  fputs("R cat=", stdout);
  fputs(cw, stdout);
  if (want_gate) {
    fputs(" gate=", stdout);
    for (const char *p = gate; *p; p++) {
      unsigned char ch = (unsigned char)*p;
      int sep = (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' ||
                 ch == '"' || ch == '=');
      putchar(sep ? '_' : ch);
    }
  }
  if (msg && *msg) {
    fputs(" msg=\"", stdout);
    for (const char *p = msg; *p; p++) {
      unsigned char ch = (unsigned char)*p;
      if (ch == '\n' || ch == '\r')
        ch = ' ';
      else if (ch == '"')
        ch = '\'';
      putchar(ch);
    }
    putchar('"');
  }
  putchar('\n');
}

/* The exit class a failed probe implies, read from errno.
 *
 * A denial and an absence are different facts about the target — one is its
 * hardening, the other its build — and open()/access()/stat() report both by
 * returning the same failure. Deciding UNAVAILABLE without looking records a
 * mandatory-access-control denial as a missing prerequisite, which says nothing
 * about the target while looking like it says something.
 *
 * Call it immediately after the failed probe, before any other library call has
 * a chance to overwrite errno, and only where a SINGLE candidate path was
 * tried: after a helper that walks several, errno belongs to the last one
 * attempted rather than to the most informative. */
static inline int kasld_exit_for_errno(void) {
  return (errno == EACCES || errno == EPERM) ? KASLD_EXIT_NOPERM
                                             : KASLD_EXIT_UNAVAILABLE;
}

/* Typed disposition wrappers: emit the `R` line (see kasld_disposition above)
 * and return the exit code the category implies, so a component ends a gated
 * path with a single expression — `return kasld_disp_absent("no RTM");` or
 * `exit(kasld_disp_mitigation("kpti", "KPTI active"));` — and the disposition
 * and exit code cannot disagree. A mitigation is UNAVAILABLE when a control is
 * present (kasld_disp_mitigation) or NOPERM when a control denied the source
 * (kasld_disp_mitigation_denied); an inconclusive run is always exit 0. Where
 * the exit code is decided elsewhere (a helper, a loop break), call the untyped
 * kasld_disposition() directly.
 *
 * An exit 0 that emits nothing and states no disposition is read as the target
 * answering: the technique ran against this kernel and found nothing, which for
 * a component tagged `patch:` or `cve:` is counted as likely patched. A
 * component that DID recover a value and then could not use it has shown the
 * opposite, so it states kasld_disp_inconclusive() rather than returning 0
 * bare. */
static inline int kasld_disp_mitigation(const char *gate, const char *msg) {
  kasld_disposition(DISP_MITIGATION, gate, msg);
  return KASLD_EXIT_UNAVAILABLE;
}
static inline int kasld_disp_mitigation_denied(const char *gate,
                                               const char *msg) {
  kasld_disposition(DISP_MITIGATION, gate, msg);
  return KASLD_EXIT_NOPERM;
}
/* Only for a prerequisite that is provably not there. An access()/stat()
 * failure alone does not establish that: a path denied by DAC or by a MAC
 * policy fails identically to a missing one, and reporting a denial as an
 * absence blames the target's build for what its configuration did. Split on
 * errno — ENOENT is absence, EACCES/EPERM are a denial and belong on the
 * KASLD_EXIT_NOPERM path. */
static inline int kasld_disp_absent(const char *msg) {
  kasld_disposition(DISP_ABSENT, NULL, msg);
  return KASLD_EXIT_UNAVAILABLE;
}
static inline int kasld_disp_disabled(const char *msg) {
  kasld_disposition(DISP_DISABLED, NULL, msg);
  return KASLD_EXIT_UNAVAILABLE;
}
static inline int kasld_disp_inconclusive(const char *msg) {
  kasld_disposition(DISP_INCONCLUSIVE, NULL, msg);
  return 0;
}

/* Suppress -Wpedantic "ISO C forbids an empty translation unit". */
typedef int make_iso_compilers_happy;

/* A component compiled into the orchestrator rather than as its own binary
 * (KASLD_BUILTIN_NAME=<name>, set by the build) defines its explanation and
 * metadata as comp_<name>_explain and comp_<name>_meta, which the generated
 * component table points at. As ELF sections they would concatenate in one
 * link, with nothing marking where one component's text ends. */
#ifdef KASLD_BUILTIN_NAME
#define KASLD_BUILTIN_SYM_(name, what) comp_##name##_##what
#define KASLD_BUILTIN_SYM(name, what) KASLD_BUILTIN_SYM_(name, what)
#endif

/* Plain-text technique explanation, for --explain. Built in, it is an array the
 * dispatch table points at; in a standalone binary it is a dedicated ELF
 * section, which the orchestrator reads without executing the binary. */
#ifdef KASLD_BUILTIN_NAME
#define KASLD_EXPLAIN(text)                                                    \
  const char KASLD_BUILTIN_SYM(KASLD_BUILTIN_NAME, explain)[] = text
#else
#define KASLD_EXPLAIN(text)                                                    \
  __attribute__((                                                              \
      used, section(".kasld_explain"))) static const char kasld_explain[] =    \
      text
#endif

/* Machine-readable metadata, stored as KASLD_EXPLAIN's text is.
 * Newline-delimited key:value pairs. Recognised keys:
 *   method:  Technique category for the hardening report. Values: parsed,
 *            heuristic, inferred, timing, brute, detection.
 *   phase:   "inference" (default) or "probing".
 *   discloses: what the component reveals — "virtual", "physical" or "both"
 *            (a kernel address of that kind), or "facts" (scalar system facts
 *            only, no address).
 *   source:  Where the technique's own inputs come from. Mandatory, one of
 *            "files", "live" or "hybrid" — a closed axis, and the one the
 *            orchestrator schedules on when the run reads a captured tree
 *            rather than the running kernel.
 *              "files"  — every input is a fact file, so the technique
 *                         replays against a capture unchanged.
 *              "live"   — the result derives from live runtime state of the
 *                         executing kernel/CPU (a syscall, a CPU instruction,
 *                         a timing measurement, a setuid helper, or a
 *                         self-referential /proc/self pseudo-file), which no
 *                         captured tree carries. The orchestrator drops it
 *                         against a capture, and the component run directly
 *                         skips itself (kasld_skip_live_probe).
 *              "hybrid" — a live step AND a captured-file read, so it runs in
 *                         either mode with the live step suppressed. Such a
 *                         component branches on kasld_fact_source().
 *            It names what the COMPONENT'S OWN code needs: where a shared
 *            header answers the same question from a file under a capture
 *            (the kernel log, the process identity), the component is
 *            "files" — the abstraction, not the component, holds the branch.
 *            Absent from a metadata block, or unrecognised, reads as "live" —
 *            the safe direction: a component that does not say is not run
 *            against a capture.
 *   status:  "experimental" — opt-in via -x. Optional, and the only key here
 *            whose mere presence is the signal: a value this build does not
 *            recognise gates the component rather than running it.
 *
 * Hardening-report inputs — a technique names what would neutralise it:
 *   sysctl:  Mitigating sysctl.
 *   config:  Kernel config the technique depends on (may repeat).
 *   patch:   Kernel version that closed the bug.
 *   cve:     Associated CVE.
 *   lockdown: Lockdown mode that blocks the technique.
 *   hardware: Hardware requirement -- the positive condition the leak needs
 *            (e.g. "TSX required", "prefetch side-channel"). A feature that
 *            disables the leak goes in a trailing "(mitigated by <feature>)",
 *            never as the bare value: KPTI, UMIP and the like name the
 *            mitigation, not the requirement.
 *   bypass:  Capability that bypasses the mitigation.
 *   fallback: Path of the alternative source (e.g. /var/log/dmesg); the report
 *            reads only whether the key is present. The technique also reads a
 *            log-file fallback, not only a restricted syscall, so the report
 *            can distinguish a syscall restriction (dmesg_restrict) from a
 *            file-permission fix. A technique that read this path past an
 *            active dmesg_restrict is credited as exempt where the account's
 *            own access granted it, and as a bypass where every account can
 *            read it.
 */
#ifdef KASLD_BUILTIN_NAME
#define KASLD_META(text)                                                       \
  const char KASLD_BUILTIN_SYM(KASLD_BUILTIN_NAME, meta)[] = text
#else
#define KASLD_META(text)                                                       \
  __attribute__((                                                              \
      used, section(".kasld_meta"))) static const char kasld_meta[] = text
#endif

#endif /* KASLD_API_H */
