// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for the x86_64 entry-text era reader (entry_text_era.h):
// kasld_entry_text_collect() gathers four landmarks from a kallsyms stream and
// kasld_entry_text_classify() maps them to an era.
//
// The dangerous failure is a FRONT verdict on a build whose entry block is not
// at the front: the caller then floors an entry-text address and publishes the
// result as the image base, which lands a slot high. Two cases pin that shut,
// and both are shapes real kernels produce rather than constructions --
//
//   - a build whose entry block sits one slot up while its image head holds few
//     symbols, so the ORDER reads front-of-text while the bytes do not. The
//     addresses decide, because an order cannot state a distance.
//   - a reader that publishes the landmark names in an order that is not
//     address order, which the positions cannot distinguish from a real layout
//     on their own.
//
// The stream is built in memory, so nothing here reads a fact source and the
// test is independent of the host it runs on. entry_text_era.h is x86_64-only,
// so the suite is inert elsewhere.
// ---
// <bcoles@gmail.com>
#if defined(__x86_64__) || defined(__amd64__)

#define _GNU_SOURCE /* fmemopen */

#include "include/entry_text_era.h"
#include "test_harness.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Classify an in-memory kallsyms stream. */
static enum kasld_entry_text_era era(const char *ks) {
  char buf[65536];
  size_t n = strlen(ks);
  struct kasld_entry_text_marks m;
  TH_CHECK(n < sizeof(buf));
  memcpy(buf, ks, n);
  FILE *f = fmemopen(buf, n, "r");
  TH_CHECK(f);
  kasld_entry_text_collect(f, &m);
  fclose(f);
  return kasld_entry_text_classify(&m);
}

/* Build a kallsyms stream. `filler` lines of padding go before `_text`, then
 * the four landmarks at the given addresses, then enough padding after
 * __entry_text_end to place _etext at `tail` lines beyond it. Addresses of 0
 * stand for a kptr_restrict-zeroed table. */
static void build(char *out, size_t cap, int filler, unsigned long text,
                  unsigned long estart, unsigned long eend, unsigned long etext,
                  int gap, int tail) {
  size_t n = 0;
  int i;
  out[0] = '\0';
#define EMIT(...)                                                              \
  do {                                                                         \
    n += (size_t)snprintf(out + n, cap - n, __VA_ARGS__);                      \
    TH_CHECK(n < cap);                                                         \
  } while (0)
  for (i = 0; i < filler; i++)
    EMIT("%016lx A pad_before_%d\n", 0UL, i);
  EMIT("%016lx T _text\n", text);
  for (i = 0; i < gap; i++)
    EMIT("%016lx t head_%d\n", text, i);
  EMIT("%016lx T __entry_text_start\n", estart);
  EMIT("%016lx T __entry_text_end\n", eend);
  for (i = 0; i < tail; i++)
    EMIT("%016lx t body_%d\n", eend, i);
  EMIT("%016lx T _etext\n", etext);
#undef EMIT
}

#define TEXT 0xffffffff81000000UL

/* Addresses readable, entry block inside the first slot: front of .text. The
 * shape built mainline and every current distro produces. */
static void test_front_by_bytes(void) {
  char ks[65536];
  build(ks, sizeof(ks), 2, TEXT, TEXT + 0x10, TEXT + 0x1f8b, TEXT + 0x3946dc8,
        0, 200);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_FRONT);
}

/* Addresses readable, entry block tens of MiB up: above the bulk of .text. */
static void test_tail_by_bytes(void) {
  char ks[65536];
  build(ks, sizeof(ks), 2, TEXT, TEXT + 0x3400010, TEXT + 0x3401fbb,
        TEXT + 0x3600000, 200, 2);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_TAIL);
}

/* The addresses override the order, which is the whole reason they are
 * preferred. Entry text one slot above _text with a sparse image head: the
 * positions read front-of-text (4 symbols in, against hundreds before _etext)
 * while the bytes put it a full slot away. A FRONT verdict here would floor the
 * sample one slot above the true base. */
static void test_bytes_override_a_front_looking_order(void) {
  char ks[65536];
  build(ks, sizeof(ks), 2, TEXT, TEXT + 0x200000, TEXT + 0x20176e,
        TEXT + 0xbe8000, 0, 400);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_TAIL);
}

/* A slot-sized block still counts as front only if it ends INSIDE the slot: one
 * byte past it is a tail build, since flooring would then cross the grid. */
static void test_slot_boundary_is_exclusive(void) {
  char ks[65536];
  build(ks, sizeof(ks), 2, TEXT, TEXT + 0x10,
        TEXT + (unsigned long)KASLR_VIRT_ALIGN - 1, TEXT + 0x3946dc8, 0, 200);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_FRONT);
  build(ks, sizeof(ks), 2, TEXT, TEXT + 0x10,
        TEXT + (unsigned long)KASLR_VIRT_ALIGN, TEXT + 0x3946dc8, 0, 200);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_TAIL);
}

/* A sub-slot block whose image base is off the floor's lattice does NOT read as
 * front-of-text. kasld_floor_text_base() lands on a slot boundary plus a fixed
 * sub-offset, so flooring an address in a block that fits inside a slot can
 * still cross into the next one -- and a FRONT verdict would then put the
 * caller's pin a slot high. Measuring the span against the slot size cannot see
 * this; flooring both ends of the block can. */
static void test_offlattice_base_does_not_read_as_front(void) {
  char ks[65536];
  unsigned long off = TEXT + (unsigned long)KASLR_VIRT_ALIGN / 2;
  build(ks, sizeof(ks), 2, off, off + 0x10, off + 0x1f8b, off + 0x3946dc8, 0,
        200);
  TH_CHECK(kasld_floor_text_base(off) != off); /* the premise of the case */
  TH_CHECK(era(ks) != ENTRY_TEXT_ERA_FRONT);
}

/* kptr_restrict zeroes the addresses and leaves the names and their order, so
 * the positions are the only signal. Front and tail both resolve. */
static void test_front_by_order_when_addresses_zeroed(void) {
  char ks[65536];
  build(ks, sizeof(ks), 2, 0, 0, 0, 0, 0, 400);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_FRONT);
}

static void test_tail_by_order_when_addresses_zeroed(void) {
  char ks[65536];
  build(ks, sizeof(ks), 2, 0, 0, 0, 0, 400, 2);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_TAIL);
}

/* A table whose names are not in address order says nothing, and nothing in a
 * position reveals that on its own -- so the landmarks are required to appear
 * in the order the image is built in. Here __entry_text_start precedes _text,
 * which no layout produces. */
static void test_shuffled_order_is_unknown(void) {
  char ks[4096];
  snprintf(ks, sizeof(ks),
           "%016lx T __entry_text_start\n"
           "%016lx T __entry_text_end\n"
           "%016lx T _text\n"
           "%016lx T _etext\n",
           0UL, 0UL, 0UL, 0UL);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_UNKNOWN);
}

/* The order guard alone is thin -- four points fall into it by chance often
 * enough -- so _text must also sit near the front of the table. A table
 * listing it well into the body is not in address order whatever the four
 * relative positions say. */
static void test_text_deep_in_the_table_is_unknown(void) {
  char ks[65536];
  build(ks, sizeof(ks), 400, 0, 0, 0, 0, 0, 20);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_UNKNOWN);
}

/* The head guard is a fraction of the table, not a fixed count: the same
 * absolute position is fine in a long table and not in a short one. */
static void test_head_guard_scales_with_the_table(void) {
  char ks[65536];
  build(ks, sizeof(ks), 20, 0, 0, 0, 0, 0, 600);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_FRONT);
  build(ks, sizeof(ks), 20, 0, 0, 0, 0, 0, 40);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_UNKNOWN);
}

/* Any landmark missing leaves the era unestablished; the caller then emits
 * nothing rather than guessing from three of four. */
static void test_missing_landmark_is_unknown(void) {
  char ks[4096];
  snprintf(ks, sizeof(ks),
           "%016lx T _text\n"
           "%016lx T __entry_text_start\n"
           "%016lx T _etext\n",
           TEXT, TEXT + 0x10, TEXT + 0x3946dc8);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_UNKNOWN);
}

/* Module symbols carry a trailing "[module]" and are skipped, so a position
 * does not depend on how many modules happen to be loaded. Enough of them to
 * push _text past the head guard if they were counted. */
static void test_module_lines_do_not_shift_positions(void) {
  char ks[65536];
  size_t n = 0;
  int i;
  for (i = 0; i < 400; i++)
    n += (size_t)snprintf(ks + n, sizeof(ks) - n, "%016lx t mod_%d\t[mod]\n",
                          0UL, i);
  snprintf(ks + n, sizeof(ks) - n,
           "%016lx T _text\n"
           "%016lx T __entry_text_start\n"
           "%016lx T __entry_text_end\n"
           "%016lx T _etext\n",
           0UL, 0UL, 0UL, 0UL);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_UNKNOWN); /* only 4 lines: tail by order */

  /* The same table with body symbols after the entry block reads FRONT, which
   * it could not if the 400 module lines had been counted into the head. */
  n = 0;
  for (i = 0; i < 400; i++)
    n += (size_t)snprintf(ks + n, sizeof(ks) - n, "%016lx t mod_%d\t[mod]\n",
                          0UL, i);
  n += (size_t)snprintf(ks + n, sizeof(ks) - n,
                        "%016lx T _text\n"
                        "%016lx T __entry_text_start\n"
                        "%016lx T __entry_text_end\n",
                        0UL, 0UL, 0UL);
  for (i = 0; i < 400; i++)
    n += (size_t)snprintf(ks + n, sizeof(ks) - n, "%016lx t body_%d\n", 0UL, i);
  snprintf(ks + n, sizeof(ks) - n, "%016lx T _etext\n", 0UL);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_FRONT);
}

/* An address this build cannot represent is refused rather than truncated into
 * a plausible one, so the line carrying it is not read as a landmark. */
static void test_overwide_address_is_not_a_landmark(void) {
  char ks[4096];
  snprintf(ks, sizeof(ks),
           "fffffffffffffffff T _text\n"
           "%016lx T __entry_text_start\n"
           "%016lx T __entry_text_end\n"
           "%016lx T _etext\n",
           TEXT + 0x10, TEXT + 0x1f8b, TEXT + 0x3946dc8);
  TH_CHECK(era(ks) == ENTRY_TEXT_ERA_UNKNOWN);
}

int main(void) {
  TEST_SUITE("x86_64 entry-text era (entry_text_era.h)");
  BEGIN_CATEGORY("addresses readable");
  RUN(test_front_by_bytes);
  RUN(test_tail_by_bytes);
  RUN(test_bytes_override_a_front_looking_order);
  RUN(test_slot_boundary_is_exclusive);
  RUN(test_offlattice_base_does_not_read_as_front);
  BEGIN_CATEGORY("addresses zeroed -> order");
  RUN(test_front_by_order_when_addresses_zeroed);
  RUN(test_tail_by_order_when_addresses_zeroed);
  RUN(test_shuffled_order_is_unknown);
  RUN(test_text_deep_in_the_table_is_unknown);
  RUN(test_head_guard_scales_with_the_table);
  BEGIN_CATEGORY("parsing and refusals");
  RUN(test_missing_landmark_is_unknown);
  RUN(test_module_lines_do_not_shift_positions);
  RUN(test_overwide_address_is_not_a_landmark);
  return TEST_DONE();
}

#else /* entry_text_era.h is x86_64-only */

#include "test_harness.h"

int main(void) {
  TEST_SUITE("x86_64 entry-text era (x86_64 only - inert here)");
  return TEST_DONE();
}

#endif
