// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Which end of .text the x86_64 entry block sits at, read from /proc/kallsyms.
//
// The entry stubs were moved from above the bulk of .text to the front of it.
// On a front-of-text build the whole entry block lies within one KASLR slot of
// the image base, so flooring ANY entry-text address to the slot grid yields
// _text with no per-build offset. On a tail build the block sits megabytes
// above the base and a floored address says nothing about it.
//
// The placement is `arch/x86/kernel/vmlinux.lds.S`, which opens .text with
// `_text`, `__pi__text` and `_stext` at one address and emits `ENTRY_TEXT`
// immediately after on a front-of-text build. `__entry_text_start` and
// `__entry_text_end` close around `*(.entry.text)` inside the `ENTRY_TEXT`
// macro itself (`include/asm-generic/vmlinux.lds.h`), so they bracket the
// stubs and nothing else -- in particular not the SRSO location-counter
// adjustment that follows them in the script.
//
// Two reasons this is worth reading at runtime rather than tabulating. The
// front-of-text builds are the newest ones, which is exactly the population a
// uname-keyed offset table can never cover. And the tell survives
// kptr_restrict: /proc/kallsyms keeps symbol names and their order when it
// zeroes the addresses, so the ORDER of the four landmarks answers the question
// with no readable address anywhere.
//
// Nothing here emits a result, exits, or holds state. It answers one question
// and hands the caller an era to map onto its own wire contract.
//
// Deliberately NOT a version comparison. Distributions backport across their
// own version strings, so a release number does not say which layout a build
// has; the symbols do.
// ---
// <bcoles@gmail.com>
#ifndef KASLD_ENTRY_TEXT_ERA_H
#define KASLD_ENTRY_TEXT_ERA_H

#if !defined(__x86_64__) && !defined(__amd64__)
#error "entry_text_era.h: x86_64 only"
#endif

#include "include/kasld/api.h"

#include <stdio.h>
#include <string.h>

enum kasld_entry_text_era {
  /* No trustworthy tell: kallsyms unreadable, a landmark missing, or the
   * symbol order failed a guard below. The caller emits nothing. */
  ENTRY_TEXT_ERA_UNKNOWN = 0,
  /* The entry block lies within one KASLR slot of _text, so a floored
   * entry-text address IS the image base. */
  ENTRY_TEXT_ERA_FRONT,
  /* The entry block sits above the bulk of .text. A floored entry-text address
   * is megabytes above the base and must not be read as one. */
  ENTRY_TEXT_ERA_TAIL,
};

/* `_text` opens .text, so in address order only absolute symbols and earlier
 * sections precede it -- a fraction of a percent of the table in practice. A
 * reader handed a shuffled index finds it anywhere, so requiring it near the
 * front separates a table in address order from one that merely lists the same
 * names. Expressed as a fraction rather than a count because the table's length
 * varies by an order of magnitude across builds.
 *
 * One twentieth is loose on purpose. Across the kernels this was measured
 * against `_text` sat in the first third of one percent, so the bound is more
 * than an order of magnitude above the worst case and is not tuned to it; a
 * shuffled table put it past half way. The gap between those is what the guard
 * reads, and widening the bound costs nothing until something lands inside it.
 */
#define ENTRY_TEXT_ERA_HEAD_NUM 1
#define ENTRY_TEXT_ERA_HEAD_DEN 20

/* The four landmarks, with their addresses and 1-based positions in the table.
 * A position of 0 means the symbol was not seen. */
struct kasld_entry_text_marks {
  unsigned long text, entry_start, entry_end, etext;
  long rank_text, rank_entry_start, rank_entry_end, rank_etext;
  long lines;
};

/* Collect the landmarks from an open kallsyms stream. Separated from the
 * classification so the decision below is a pure function of what was read. */
static inline void kasld_entry_text_collect(FILE *ks,
                                            struct kasld_entry_text_marks *m) {
  char line[512], type, sym[256];
  unsigned long a;

  memset(m, 0, sizeof(*m));
  while (fgets(line, sizeof(line), ks)) {
    const char *e, *name;
    /* Module symbols carry a trailing "[module]". The landmarks are all
     * core-kernel, and counting module lines would make a position depend on
     * how many modules happen to be loaded. */
    if (strchr(line, '['))
      continue;
    /* Line-wise rather than a "%lx" field: an address wider than this build's
     * word must be refused, not silently truncated into a plausible one. */
    if (!kasld_addr_parse(line, 16, &a, &e))
      continue;
    if (sscanf(e, " %c %255s", &type, sym) != 2)
      continue;
    m->lines++;
    /* Some builds publish the position-independent aliases of the boundary
     * symbols under a __pi_ prefix; both name the same address. */
    name = strncmp(sym, "__pi_", 5) == 0 ? sym + 5 : sym;
    if (!m->rank_text && strcmp(name, "_text") == 0) {
      m->text = a;
      m->rank_text = m->lines;
    } else if (!m->rank_entry_start &&
               strcmp(name, "__entry_text_start") == 0) {
      m->entry_start = a;
      m->rank_entry_start = m->lines;
    } else if (!m->rank_entry_end && strcmp(name, "__entry_text_end") == 0) {
      m->entry_end = a;
      m->rank_entry_end = m->lines;
    } else if (!m->rank_etext && strcmp(name, "_etext") == 0) {
      m->etext = a;
      m->rank_etext = m->lines;
    }
  }
}

/* Classify the era from collected landmarks. Pure; no I/O. */
static inline enum kasld_entry_text_era
kasld_entry_text_classify(const struct kasld_entry_text_marks *m) {
  if (!m->rank_text || !m->rank_entry_start || !m->rank_entry_end ||
      !m->rank_etext)
    return ENTRY_TEXT_ERA_UNKNOWN;

  /* Where the addresses are readable they answer directly, and the answer is
   * exact. Preferred over the order test unconditionally: a build whose entry
   * block sits one slot above a sparsely-populated image head reads as
   * front-of-text by order while the bytes say otherwise, and the bytes are
   * right. An order can state which symbol comes first; it cannot state how
   * far apart they are.
   *
   * Asked by flooring both ends of the block, which is exactly what the caller
   * does to its leaked address, rather than by measuring the span against the
   * slot size. The two agree only while `_text` sits on the floor's own
   * lattice: kasld_floor_text_base() lands on a slot boundary plus a fixed
   * sub-offset, so with a `_text` off that lattice a sub-slot span can still
   * floor into the next slot and the pin would be a slot high. Flooring makes
   * the test independent of that, and monotonicity carries the ends to
   * everything between them. */
  if (m->text && m->entry_end > m->text) {
    if (kasld_floor_text_base(m->entry_start) == m->text &&
        kasld_floor_text_base(m->entry_end) == m->text)
      return ENTRY_TEXT_ERA_FRONT;
    /* A block wider than a slot is a tail build. One that fits yet does not
     * floor onto `_text` says the image base is off the lattice, which is a
     * statement about neither end of .text -- so the era is unestablished
     * rather than misreported as tail. */
    return (m->entry_end - m->text) >= (unsigned long)KASLR_VIRT_ALIGN
               ? ENTRY_TEXT_ERA_TAIL
               : ENTRY_TEXT_ERA_UNKNOWN;
  }

  /* Addresses withheld, so the order is all there is. Two guards before
   * trusting it, because nothing in a position says whether the table is in
   * address order: a reader that shuffles the index publishes the same names
   * in an order that means nothing.
   *
   * First, the four must appear in the order the image is built in. The entry
   * block lies inside [_text, _etext] whichever end it sits at, so this holds
   * for both eras and fails on a shuffle. */
  if (!(m->rank_text <= m->rank_entry_start &&
        m->rank_entry_start < m->rank_entry_end &&
        m->rank_entry_end <= m->rank_etext))
    return ENTRY_TEXT_ERA_UNKNOWN;

  /* Second, _text must sit near the front of the table. Four points fall into
   * the order above by chance often enough that the first guard alone is thin.
   */
  if (m->rank_text * ENTRY_TEXT_ERA_HEAD_DEN >
      m->lines * ENTRY_TEXT_ERA_HEAD_NUM)
    return ENTRY_TEXT_ERA_UNKNOWN;

  /* Nearer the opening of .text than the close of it. */
  return (m->rank_entry_end - m->rank_text) <
                 (m->rank_etext - m->rank_entry_end)
             ? ENTRY_TEXT_ERA_FRONT
             : ENTRY_TEXT_ERA_TAIL;
}

/* Read the era from /proc/kallsyms. UNKNOWN whenever it cannot be established,
 * which is the caller's signal to emit nothing and leave its offset table
 * load-bearing. */
static inline enum kasld_entry_text_era kasld_entry_text_era(void) {
  struct kasld_entry_text_marks m;
  FILE *ks = kasld_fopen("/proc/kallsyms", "r");

  if (!ks)
    return ENTRY_TEXT_ERA_UNKNOWN;
  kasld_entry_text_collect(ks, &m);
  fclose(ks);
  return kasld_entry_text_classify(&m);
}

#endif /* KASLD_ENTRY_TEXT_ERA_H */
