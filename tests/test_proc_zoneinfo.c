// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for proc_zoneinfo. The component is #included with its main renamed,
// then driven over a staged KASLD_SYSROOT /proc/zoneinfo.
//
// The decision worth guarding is which POSITION each edge takes. The zones span
// the RAM the kernel took at boot, and it can leave out some below the lowest
// zone. So the lowest zone start is not always where RAM begins, and it is
// emitted as an interior sample: a base also says where the linear map starts
// on some architectures. The highest zone END is a sound top bound, and
// reaching it needs the spanned count: without it the top understates RAM by
// everything above the last zone's start.
//
// Addresses are derived from the architecture's own PAGE_SIZE_MIN. Where the
// page size is not a build constant the component declines under a captured
// tree rather than guessing, and the tests assert that decline instead — see
// the branch on PAGE_SIZE_KNOWN_AT_BUILD below.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int proc_zoneinfo_main(void);
#define main proc_zoneinfo_main
#include "../src/components/proc_zoneinfo.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <ctype.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Two zones, in the shape /proc/zoneinfo prints them: the spanned count
 * precedes the start_pfn it belongs to. They end at 2 GiB with 4 KiB pages, an
 * address a 32-bit word holds. */
static const char *const ZONES_TWO = "Node 0, zone      DMA\n"
                                     "  pages free     3968\n"
                                     "        spanned  4095\n"
                                     "        present  3993\n"
                                     "  start_pfn:           1\n"
                                     "Node 0, zone   Normal\n"
                                     "  pages free     100000\n"
                                     "        spanned  520192\n"
                                     "        present  520192\n"
                                     "  start_pfn:           4096\n";

#if PAGE_SIZE_KNOWN_AT_BUILD
static unsigned long phys_of(unsigned long pfn) {
  return pfn * (unsigned long)PAGE_SIZE_MIN;
}
#else
/* No build-constant page size and a captured tree: page numbers cannot be
 * converted. The component states that as its reason and states no address. */
static void check_page_size_declined(int rc) {
  TH_CHECK(rc == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(strstr(th_cap, "R cat=absent") != NULL);
  TH_CHECK(strstr(th_cap, "P ") == NULL);
}
#endif

/* The lowest zone start reaches the wire as an interior SAMPLE. A base would
 * claim RAM starts there, and RAM the kernel left out below the lowest zone is
 * exactly what zoneinfo cannot see. */
static void test_lowest_zone_start_is_a_sample_not_a_base(void) {
  th_sysroot_write("/proc/zoneinfo", ZONES_TWO);
  int rc;
  TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
#if !PAGE_SIZE_KNOWN_AT_BUILD
  check_page_size_declined(rc);
#else
  TH_CHECK(rc == 0);
  TH_CHECK(th_cap_field_is("sample", phys_of(1)));
  /* Never as a base: pos=base would carry lo= for this value. */
  TH_CHECK(!th_cap_field_is("lo", phys_of(1)));
  TH_CHECK(strstr(th_cap, "conf=parsed") != NULL);
#endif
}

/* The top bound uses start_pfn + spanned, not the highest start. Reporting the
 * start alone would place the top of RAM at the beginning of the last zone and
 * lose everything the zone spans. */
static void test_top_bound_uses_the_spanned_count(void) {
  th_sysroot_write("/proc/zoneinfo", ZONES_TWO);
  int rc;
  TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
#if !PAGE_SIZE_KNOWN_AT_BUILD
  check_page_size_declined(rc);
#else
  TH_CHECK(rc == 0);
  /* end_pfn = 4096 + 520192; the emitted top is the last byte before it. */
  TH_CHECK(th_cap_field_is("hi", phys_of(4096UL + 520192UL) - 1));
  /* And not the bare highest start. */
  TH_CHECK(!th_cap_field_is("hi", phys_of(4096) - 1));
#endif
}

/* A spanned count belongs to the zone whose start_pfn follows it. Carrying one
 * into the next zone would inflate that zone's end. */
static void test_spanned_does_not_leak_into_the_next_zone(void) {
  th_sysroot_write("/proc/zoneinfo", "Node 0, zone      DMA\n"
                                     "        spanned  1000\n"
                                     "  start_pfn:           1\n"
                                     "Node 0, zone   Normal\n"
                                     "  start_pfn:           4096\n");
  int rc;
  TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
#if !PAGE_SIZE_KNOWN_AT_BUILD
  check_page_size_declined(rc);
#else
  TH_CHECK(rc == 0);
  /* The second zone has no spanned count, so its end is its start, and that is
   * the highest end. Carrying the first zone's 1000 over would add to it. */
  TH_CHECK(th_cap_field_is("hi", phys_of(4096) - 1));
#endif
}

/* A zone genuinely starting at PFN 0 is admissible on some hot-plug and
 * embedded boots. The "no zones yet" sentinel is a count, so PFN 0 is taken as
 * the lowest start rather than mistaken for the uninitialised value. */
static void test_zone_at_pfn_zero_is_the_lowest(void) {
  th_sysroot_write("/proc/zoneinfo", "Node 0, zone      DMA\n"
                                     "        spanned  16\n"
                                     "  start_pfn:           0\n"
                                     "Node 0, zone   Normal\n"
                                     "        spanned  4096\n"
                                     "  start_pfn:           4096\n");
  int rc;
  TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
#if !PAGE_SIZE_KNOWN_AT_BUILD
  check_page_size_declined(rc);
#else
  TH_CHECK(rc == 0);
  TH_CHECK(th_cap_field_is("sample", 0));
#endif
}

/* A 32-bit kernel can have RAM up to 4 GiB and above it, so a page number can
 * fit the word and its address not. The top is then the word's last byte. A
 * wrapped product would put it below RAM that is there, and so would leaving
 * out the last page. */
static void test_top_beyond_the_word_does_not_wrap(void) {
  const unsigned long last = ULONG_MAX / (unsigned long)PAGE_SIZE_MIN;
  const struct {
    unsigned long end_pfn, hi;
  } cases[] = {
      {last - 1, ULONG_MAX - 2 * (unsigned long)PAGE_SIZE_MIN},
      {last, ULONG_MAX - (unsigned long)PAGE_SIZE_MIN},
      {last + 1, ULONG_MAX},
      {last + 2, ULONG_MAX},
      {last + 4096, ULONG_MAX},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char zones[256];
    snprintf(zones, sizeof(zones),
             "Node 0, zone   Normal\n"
             "        spanned  %lu\n"
             "  start_pfn:           4096\n",
             cases[i].end_pfn - 4096);
    th_sysroot_write("/proc/zoneinfo", zones);
    int rc;
    TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
#if !PAGE_SIZE_KNOWN_AT_BUILD
    check_page_size_declined(rc);
#else
    TH_CHECK(rc == 0);
    TH_CHECK(th_cap_field_is("sample", phys_of(4096)));
    TH_CHECK(th_cap_field_is("hi", cases[i].hi));
#endif
  }
}

/* All of a 32-bit kernel's RAM can lie above 4 GiB, and then no address the
 * word holds is in RAM. The last page the word does hold is still stated: its
 * start as the sample and its end as the top. */
static void test_ram_wholly_beyond_the_word_states_nothing(void) {
  const unsigned long last = ULONG_MAX / (unsigned long)PAGE_SIZE_MIN;
  for (unsigned long beyond = 0; beyond < 2; beyond++) {
    char zones[256];
    snprintf(zones, sizeof(zones),
             "Node 0, zone      DMA\n"
             "        spanned  4096\n"
             "  start_pfn:           %lu\n"
             "Node 0, zone  HighMem\n"
             "        spanned  4096\n"
             "  start_pfn:           %lu\n",
             last + beyond, last + beyond + 4096);
    th_sysroot_write("/proc/zoneinfo", zones);
    int rc;
    TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
#if !PAGE_SIZE_KNOWN_AT_BUILD
    check_page_size_declined(rc);
#else
    TH_CHECK(rc == 0);
    if (beyond)
      TH_CHECK(th_cap[0] == '\0');
    else {
      TH_CHECK(th_cap_field_is("sample", phys_of(last)));
      TH_CHECK(th_cap_field_is("hi", ULONG_MAX));
    }
#endif
  }
}

/* A file carrying no start_pfn at all: the technique applied and found nothing,
 * so exit 0 with no result rather than a claim the source is absent. */
static void test_no_zones_emits_nothing(void) {
  th_sysroot_write("/proc/zoneinfo", "Node 0, zone      DMA\n"
                                     "  pages free     3968\n");
  int rc;
  TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
  TH_CHECK(rc == 0);
  TH_CHECK(th_cap[0] == '\0');
}

/* No file is a source this kernel does not publish. */
static void test_absent_file_is_unavailable(void) {
  char full[TH_SYSROOT_MAX];
  th_sysroot_path("/proc/zoneinfo", full, sizeof(full));
  unlink(full);
  int rc;
  TH_RUN_COMPONENT(rc, proc_zoneinfo_main());
  TH_CHECK(rc == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(th_cap[0] == '\0');
}

int main(void) {
  th_sysroot_init("proc_zoneinfo");
  TEST_SUITE("proc_zoneinfo");

  BEGIN_CATEGORY("Zone extents");
  RUN(test_lowest_zone_start_is_a_sample_not_a_base);
  RUN(test_top_bound_uses_the_spanned_count);
  RUN(test_spanned_does_not_leak_into_the_next_zone);
  RUN(test_zone_at_pfn_zero_is_the_lowest);
  RUN(test_top_beyond_the_word_does_not_wrap);
  RUN(test_ram_wholly_beyond_the_word_states_nothing);

  BEGIN_CATEGORY("Absence");
  RUN(test_no_zones_emits_nothing);
  RUN(test_absent_file_is_unavailable);

  return TEST_DONE();
}
