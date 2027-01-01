// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for dmesg_last_pfn. The component is #included with its main renamed
// and driven over a staged KASLD_SYSROOT /var/log/dmesg.
//
// The end of RAM and the end of RAM below 4 GiB are printed in the same words,
// in an order and a number that depend on the machine. The tests pin that each
// is recognised by its value. The low one taken for the end of RAM would be a
// ceiling beneath memory the kernel can be placed in.
//
// The component builds on x86 alone, so the suite is empty elsewhere.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#if defined(__x86_64__) || defined(__i386__)

int dmesg_last_pfn_main(void);
#define main dmesg_last_pfn_main
#include "../src/components/dmesg_last_pfn.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <stdio.h>
#include <string.h>

/* Page frame numbers: the end of 6 GiB of RAM above 4 GiB, and of the 2 GiB
 * below the PCI hole on the same machine. */
#define HIGH_PFN 0x280000ul
#define LOW_PFN 0x7ffdful
#define LOW_LAST "0x7ffdefff"

#define RAM_TOP "P ram pos=top conf=parsed hi="
#define RAM_TOP_GUESS "P ram pos=top conf=heuristic hi="
#define DMA32_TOP "P dma32 pos=top conf=parsed hi="

/* What a build states for the end of 10 GiB: nothing, where the address does
 * not fit its word. */
#if defined(__x86_64__)
#define HIGH_RAM_TOP RAM_TOP "0x27fffffff\n"
#else
#define HIGH_RAM_TOP ""
#endif

static int run_pfns(const unsigned long *pfns, int n) {
  char text[1024];
  size_t len = 0;
  int rc;

  len += (size_t)snprintf(text, sizeof(text),
                          "[    0.000000] e820: remove [mem 0x000a0000-"
                          "0x000fffff] usable\n");
  for (int i = 0; i < n; i++)
    len += (size_t)snprintf(text + len, sizeof(text) - len,
                            "[    0.00%d000] last_pfn = 0x%lx max_arch_pfn = "
                            "0x400000000\n",
                            i, pfns[i]);
  th_sysroot_write("/var/log/dmesg", text);
  TH_RUN_COMPONENT(rc, dmesg_last_pfn_main());
  return rc;
}

/* The records stated, and nothing besides. */
static int stated(const char *ram, const char *dma32) {
  char want[256];
  snprintf(want, sizeof(want), "%s%s", ram, dma32);
  return strcmp(th_cap, want) == 0;
}

static void test_overall_then_low(void) {
  static const unsigned long pfns[] = {HIGH_PFN, LOW_PFN};
  TH_CHECK(run_pfns(pfns, 2) == 0);
  TH_CHECK(stated(HIGH_RAM_TOP, DMA32_TOP LOW_LAST "\n"));
}

/* A KVM guest asks for the low ceiling first. */
static void test_low_line_first(void) {
  static const unsigned long pfns[] = {LOW_PFN, HIGH_PFN, LOW_PFN};
  TH_CHECK(run_pfns(pfns, 3) == 0);
  TH_CHECK(stated(HIGH_RAM_TOP, DMA32_TOP LOW_LAST "\n"));
}

/* MTRRs that leave RAM uncovered have the overall ceiling worked out twice. */
static void test_overall_line_repeated(void) {
  static const unsigned long pfns[] = {HIGH_PFN, HIGH_PFN - 0x1000, LOW_PFN};
  TH_CHECK(run_pfns(pfns, 3) == 0);
  TH_CHECK(stated(HIGH_RAM_TOP, DMA32_TOP LOW_LAST "\n"));
  /* With no low line there is nothing to say of RAM below 4 GiB. */
  TH_CHECK(run_pfns(pfns, 2) == 0);
  TH_CHECK(stated(HIGH_RAM_TOP, ""));
}

static void test_all_ram_below_4g(void) {
  static const unsigned long pfns[] = {LOW_PFN, LOW_PFN};
  TH_CHECK(run_pfns(pfns, 2) == 0);
  TH_CHECK(stated(RAM_TOP LOW_LAST "\n", DMA32_TOP LOW_LAST "\n"));
}

/* Alone, a line below 4 GiB can be the low one, left by a log that lost its
 * beginning. A line above 4 GiB cannot. */
static void test_single_line(void) {
  static const unsigned long low[] = {LOW_PFN}, high[] = {HIGH_PFN};
  static const unsigned long full[] = {0x100000ul};
  TH_CHECK(run_pfns(low, 1) == 0);
  TH_CHECK(stated(RAM_TOP_GUESS LOW_LAST "\n", ""));
  TH_CHECK(run_pfns(full, 1) == 0);
  TH_CHECK(stated(RAM_TOP_GUESS "0xffffffff\n", ""));
  TH_CHECK(run_pfns(high, 1) == 0);
  TH_CHECK(stated(HIGH_RAM_TOP, ""));
}

static void test_no_lines(void) {
  static const unsigned long zero[] = {0};
  TH_CHECK(run_pfns(NULL, 0) == 0);
  TH_CHECK(th_cap[0] == '\0');
  TH_CHECK(run_pfns(zero, 1) == 0);
  TH_CHECK(th_cap[0] == '\0');
}

int main(void) {
  th_sysroot_init("dmesg_last_pfn");
  TEST_SUITE("test_dmesg_last_pfn");
  BEGIN_CATEGORY("telling the lines apart");
  RUN(test_overall_then_low);
  RUN(test_low_line_first);
  RUN(test_overall_line_repeated);
  RUN(test_all_ram_below_4g);
  RUN(test_single_line);
  BEGIN_CATEGORY("reading the log");
  RUN(test_no_lines);
  return TEST_DONE();
}

#else

#include "test_harness.h"

int main(void) {
  TEST_SUITE("test_dmesg_last_pfn");
  return TEST_DONE();
}

#endif
