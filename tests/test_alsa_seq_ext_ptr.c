// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit test for alsa_seq_ext_ptr's publication gate. The component is #included
// with its main() renamed and seq_addr_usable() called directly: the leak
// itself needs a live /dev/snd/seq client, so the round trip cannot be staged,
// but the gate deciding whether a read-back pointer is published is pure.
//
// The behaviour under test: a pool cell's region is not established, so only
// the direct-map band admits it. A zero pointer (patched kernel) is refused,
// and so is an address the text window, the module band or nothing at all
// claims; a linear-map address is published. Emitting the non-band
// REGION_DIRECTMAP would refuse every address, since kasld_addr_classify()
// never returns it.
//
// Addresses are derived from the architecture's own windows, so the suite runs
// unchanged on each. Which region a refused address lands in therefore varies:
// where the text window starts below the module band, or at 0, the classifier
// answers with the text band and the refusal is the same. Only x86_64, arm64
// and riscv64 have a direct-map window of their own, so the positive case
// names the other nine rather than passing in silence.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE

int alsa_seq_test_main(int argc, char **argv);
#define main alsa_seq_test_main
#include "../src/components/alsa_seq_ext_ptr.c"
#undef main

#include "test_harness.h"

/* A linear-map address from the architecture's own window, or 0 where the
 * linear map starts inside the kernel-text window and the direct-map window is
 * therefore empty. */
static unsigned long linear_map_probe(void) {
  unsigned long p = (unsigned long)PAGE_OFFSET + 0x2000;
  return p < (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN ? p : 0;
}

/* A patched kernel reads back NULL. */
static void test_null_pointer_refused(void) { TH_CHECK(!seq_addr_usable(0)); }

/* Published: an address the linear map claims and nothing else does. */
static void test_linear_map_published(void) {
  unsigned long p = linear_map_probe();
  if (!p) {
    if (!th_quiet())
      fprintf(stderr, "(no direct-map window on this arch) ");
    return;
  }
  TH_CHECK(seq_addr_usable(p));
}

/* Refused: the kernel-text window admits it, so the region is undecided. */
static void test_text_window_refused(void) {
  TH_CHECK(!seq_addr_usable((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x1000));
}

/* Refused: the foot of the module band. */
static void test_module_band_refused(void) {
  TH_CHECK(!seq_addr_usable((unsigned long)MODULES_START + 0x1000));
}

/* Refused: a low address, which no region claims on an architecture whose
 * windows start above it. */
static void test_low_address_refused(void) {
  TH_CHECK(!seq_addr_usable(0x1000));
}

int main(void) {
  TEST_SUITE("test_alsa_seq_ext_ptr");
  BEGIN_CATEGORY("publication gate");
  RUN(test_null_pointer_refused);
  RUN(test_linear_map_published);
  RUN(test_text_window_refused);
  RUN(test_module_band_refused);
  RUN(test_low_address_refused);
  return TEST_DONE();
}
