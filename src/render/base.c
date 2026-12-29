// This file is part of KASLD - https://github.com/bcoles/kasld
//
// --base: the recovered kernel image base as one bare address, for a consumer
// that should not have to parse anything.
//
// This is the BEST-GUESS channel. What it prints is the all-signals answer and
// it may be wrong; the proven claim is the guaranteed window, which on most
// hosts is not a single address and so cannot be printed as one.
//
// "Best guess" still has a floor, and two things sit below it:
//
//   A window's edge. A ceiling bounds the base, it does not place it.
//
//   A raw leak consensus. An interior sample is an address INSIDE the image,
//   not its base; rebasing a symbol map off one yields a map that is wrong
//   everywhere rather than approximately right.
//
// Both are excluded by asking kasld_report_value() rather than by testing the
// windows here: it answers only where a resolution admits exactly one address.
// Testing the windows here would duplicate that judgement and could drift from
// the one every other format uses. The value printed here is byte-identical to
// the `text=` field of --oneline for the same run, which tests/test_render.c
// asserts.
//
// Nothing is printed when no single base resolved. An `na` placeholder would
// flow onward into whatever consumed it, so the exit status reports the
// outcome instead.
// ---
// <bcoles@gmail.com>

#include "include/kasld/internal.h"
#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"
#include "include/kasld/vocabulary.h"

#include <stdio.h>

int render_base(const struct kasld_report *rep) {
  const struct kasld_report_quantity *q =
      kasld_report_find(rep, Q_VIRT_IMAGE_BASE);
  unsigned long base;

  if (!kasld_report_value(q, &base))
    return 0;

  printf("0x%lx\n", base);
  return 1;
}
