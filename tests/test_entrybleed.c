// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for the EntryBleed window arithmetic (entrybleed.c):
// decide_from_profile() locates the cheapest slot of a timed window and
// converts it by the offset a build's row supplies.
//
// The timing loop itself cannot be driven from a test, so what is covered here
// is the arithmetic between a profile and an address: which slot the minimum
// names, and what that slot becomes with a row (the image base) and without
// one (the slot itself, which the caller emits as an interior sample). An
// off-by-one slot here is an off-by-STEP error in everything downstream.
//
// The profiles below are SYNTHETIC. Their shape -- an unmapped baseline with
// one slot well below it -- is what the technique looks for, but the specific
// cycle counts are chosen to make the arithmetic unambiguous and are not a
// record of any machine. Amplitudes that a part actually produces are not
// asserted anywhere, because nothing in this tree records them.
// ---
// <bcoles@gmail.com>

#if defined(__x86_64__) || defined(__amd64__)

#define _GNU_SOURCE

/* The component owns main(); rename it so the harness can own ours. */
int entrybleed_main(void);
#define main entrybleed_main
#include "../src/components/entrybleed.c"
#undef main

#include "test_harness.h"

/* A window with one slot standing below the baseline: `hit` is its index and
 * `hit_val` its timing. Returns the minimum, as the scan computes it. */
static unsigned eb_seed;
static unsigned eb_rand(void) {
  eb_seed = eb_seed * 1103515245u + 12345u;
  return eb_seed >> 16;
}

static uint64_t shape(uint64_t *t, unsigned long hit, uint64_t hit_val,
                      int outliers) {
  unsigned long i;
  uint64_t min = ~(uint64_t)0;
  eb_seed = 1;
  for (i = 0; i < ARR_SIZE; i++)
    t[i] = 182 + eb_rand() % 4; /* 182-185 */
  /* A band above the image that reads a little slower, as a region boundary
   * does; present so the baseline is not uniform. */
  for (i = ARR_SIZE - 14; i < ARR_SIZE; i++)
    t[i] = 199 + eb_rand() % 5;
  /* Scheduling outliers, all SLOWER than baseline: a scan measures how far a
   * translation got, so an interruption can only add time. */
  for (i = 0; (int)i < outliers; i++) {
    unsigned long at = eb_rand() % ARR_SIZE;
    t[at] = 240 + eb_rand() % 1030;
  }
  t[hit] = hit_val;
  if (hit + 1 < ARR_SIZE)
    t[hit + 1] = 231;
  for (i = 0; i < ARR_SIZE; i++)
    if (t[i] < min)
      min = t[i];
  return min;
}

/* The window the component sweeps, and a table offset taken from a real row. */
#define EB_SCAN_START (VIRT_TEXT_PLAUSIBLE_MIN + 0xe00000ul)
#define EB_OFFSET 0xe00000ul

/* With a row, the located slot converts to an image base: slot less offset. */
static void test_decision_converts_a_located_slot(void) {
  uint64_t t[ARR_SIZE];
  /* A slot two MiB-multiples into a window based at PLAUSIBLE_MIN + 0xe00000,
   * so the expected base is that slot less the row's own 0xe00000. */
  unsigned long hit = (0xffffffff92a00000ul - EB_SCAN_START) / STEP;
  uint64_t min = shape(t, hit, 82, 35);
  TH_CHECK(min == 82);
  TH_CHECK(decide_from_profile(t, EB_SCAN_START, EB_OFFSET) ==
           0xffffffff91c00000ul);
}

/* One-sided noise cannot displace the minimum, which is the property the whole
 * technique rests on: a scan measures how far an address translation got, so an
 * interruption can only ADD time. The window below carries a slower band above
 * the image, a slower slot adjacent to the hit, and far more scheduling
 * outliers than any measured run, and still names the same slot. */
static void test_slow_noise_does_not_displace_the_minimum(void) {
  uint64_t t[ARR_SIZE];
  unsigned long hit = (0xffffffff92a00000ul - EB_SCAN_START) / STEP;
  TH_CHECK(shape(t, hit, 82, 400) == 82);
  TH_CHECK(decide_from_profile(t, EB_SCAN_START, EB_OFFSET) ==
           0xffffffff91c00000ul);
}

/* Without a row the offset is zero and the decision returns the located slot
 * itself -- an entry-text address, which the caller emits as an interior
 * sample rather than as a base. */
static void test_decision_without_a_row_returns_the_slot(void) {
  uint64_t t[ARR_SIZE];
  unsigned long hit = (0xffffffff92a00000ul - VIRT_TEXT_PLAUSIBLE_MIN) / STEP;
  shape(t, hit, 82, 35);
  TH_CHECK(decide_from_profile(t, VIRT_TEXT_PLAUSIBLE_MIN, 0) ==
           0xffffffff92a00000ul);
}

int main(void) {
  TEST_SUITE("EntryBleed window arithmetic (entrybleed.c)");
  BEGIN_CATEGORY("profile -> address");
  RUN(test_decision_converts_a_located_slot);
  RUN(test_decision_without_a_row_returns_the_slot);
  RUN(test_slow_noise_does_not_displace_the_minimum);
  return TEST_DONE();
}

#else /* entrybleed.c is x86_64-only */

#include "test_harness.h"

int main(void) {
  TEST_SUITE("EntryBleed window arithmetic (x86_64 only - inert here)");
  return TEST_DONE();
}

#endif
