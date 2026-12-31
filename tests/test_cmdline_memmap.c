// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for cmdline_memmap. The component is #included with its main renamed
// and driven over a staged KASLD_SYSROOT /proc/cmdline.
//
// The kernel takes `memmap=` as a comma-separated list and takes the option
// more than once. The tests pin that every reservation is stated however it was
// passed, that usable RAM is not, and that what surrounds the option is not
// read as part of it.
//
// The component builds on x86 alone, so the suite is empty elsewhere.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#if defined(__x86_64__) || defined(__i386__)

int cmdline_memmap_main(void);
#define main cmdline_memmap_main
#include "../src/components/cmdline_memmap.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <stdio.h>
#include <string.h>

static int run_cmdline(const char *cmdline) {
  int rc;
  th_sysroot_write("/proc/cmdline", cmdline);
  TH_RUN_COMPONENT(rc, cmdline_memmap_main());
  return rc;
}

/* The number of reservations stated. */
static int areas(void) {
  int n = 0;
  for (const char *p = th_cap; (p = strstr(p, " cmdline_memmap:")) != NULL; p++)
    n++;
  return n;
}

/* Whether the reservation [lo, hi] is stated, under the name of its form. */
static int has_area(const char *name, unsigned long lo, unsigned long hi) {
  char want[160];
  snprintf(want, sizeof(want), " lo=0x%lx hi=0x%lx", lo, hi);
  for (const char *p = th_cap; (p = strstr(p, want)) != NULL; p++) {
    char after = p[strlen(want)];
    const char *line = p;
    char head[64];
    if (after != ' ' && after != '\n' && after != '\0')
      continue;
    while (line > th_cap && line[-1] != '\n')
      line--;
    snprintf(head, sizeof(head), "P cmdline_memmap:%s ", name);
    if (strncmp(line, head, strlen(head)) == 0)
      return 1;
  }
  return 0;
}

/* --- the forms ----------------------------------------------------------- */

static void test_each_reserving_form(void) {
  TH_CHECK(run_cmdline("quiet memmap=16M$0x10000000 ro\n") == 0);
  TH_CHECK(areas() == 1);
  TH_CHECK(has_area("memmap$", 0x10000000ul, 0x10fffffful));

  TH_CHECK(run_cmdline("memmap=64K!0x20000000\n") == 0);
  TH_CHECK(areas() == 1);
  TH_CHECK(has_area("memmap!", 0x20000000ul, 0x2000fffful));

  TH_CHECK(run_cmdline("memmap=0x1000#0x30000000") == 0);
  TH_CHECK(areas() == 1);
  TH_CHECK(has_area("memmap#", 0x30000000ul, 0x30000ffful));
}

/* `@` adds usable RAM, and a size alone limits it. Neither reserves an area. */
static void test_forms_that_reserve_nothing(void) {
  TH_CHECK(run_cmdline("memmap=16M@0x10000000\n") == 0);
  TH_CHECK(areas() == 0);
  TH_CHECK(run_cmdline("memmap=1G memmap=exactmap\n") == 0);
  TH_CHECK(areas() == 0);
}

/* --- several reservations ------------------------------------------------ */

static void test_comma_list(void) {
  TH_CHECK(run_cmdline("memmap=1M$0x10000000,2M!0x20000000,3M#0x30000000,"
                       "4M$0x40000000,5M$0x50000000 quiet\n") == 0);
  TH_CHECK(areas() == 5);
  TH_CHECK(has_area("memmap$", 0x10000000ul, 0x100ffffful));
  TH_CHECK(has_area("memmap!", 0x20000000ul, 0x201ffffful));
  TH_CHECK(has_area("memmap#", 0x30000000ul, 0x302ffffful));
  TH_CHECK(has_area("memmap$", 0x40000000ul, 0x403ffffful));
  TH_CHECK(has_area("memmap$", 0x50000000ul, 0x504ffffful));
}

static void test_repeated_option(void) {
  TH_CHECK(run_cmdline("memmap=1M$0x10000000 ro memmap=1M$0x20000000,"
                       "1M$0x30000000\n") == 0);
  TH_CHECK(areas() == 3);
  TH_CHECK(has_area("memmap$", 0x10000000ul, 0x100ffffful));
  TH_CHECK(has_area("memmap$", 0x20000000ul, 0x200ffffful));
  TH_CHECK(has_area("memmap$", 0x30000000ul, 0x300ffffful));
}

/* An entry of another form, or one that does not parse, does not end the
 * list. */
static void test_list_continues_past_an_entry(void) {
  TH_CHECK(run_cmdline("memmap=exactmap,640K@0,1M$0x10000000,bad,,"
                       "1M$,1M$0x20000000\n") == 0);
  TH_CHECK(areas() == 2);
  TH_CHECK(has_area("memmap$", 0x10000000ul, 0x100ffffful));
  TH_CHECK(has_area("memmap$", 0x20000000ul, 0x200ffffful));
}

/* An area above 4 GiB cannot be stated by a 32-bit build. It is left out, not
 * cut to the word, and the rest of the list is read. */
static void test_area_above_the_word(void) {
  TH_CHECK(run_cmdline("memmap=1M$0x110000000,1M$0x20000000\n") == 0);
#if defined(__x86_64__)
  TH_CHECK(areas() == 2);
  TH_CHECK(has_area("memmap$", 0x110000000ul, 0x1100ffffful));
#else
  TH_CHECK(areas() == 1);
#endif
  TH_CHECK(has_area("memmap$", 0x20000000ul, 0x200ffffful));
}

/* --- what surrounds the option ------------------------------------------- */

static void test_list_ends_with_the_word(void) {
  TH_CHECK(run_cmdline("memmap=1M$0x10000000 console=ttyS0,1M$0x20000000\n") ==
           0);
  TH_CHECK(areas() == 1);
  TH_CHECK(has_area("memmap$", 0x10000000ul, 0x100ffffful));
}

static void test_other_option_with_the_same_ending(void) {
  TH_CHECK(run_cmdline("foo.memmap=1M$0x10000000,1M$0x20000000\n") == 0);
  TH_CHECK(areas() == 0);
}

static void test_no_command_line(void) {
  th_sysroot_rm("/proc/cmdline");
  int rc;
  TH_RUN_COMPONENT(rc, cmdline_memmap_main());
  TH_CHECK(rc == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(areas() == 0);
}

int main(void) {
  th_sysroot_init("cmdline_memmap");

  TEST_SUITE("test_cmdline_memmap");
  BEGIN_CATEGORY("forms");
  RUN(test_each_reserving_form);
  RUN(test_forms_that_reserve_nothing);
  BEGIN_CATEGORY("several reservations");
  RUN(test_comma_list);
  RUN(test_repeated_option);
  RUN(test_list_continues_past_an_entry);
  RUN(test_area_above_the_word);
  BEGIN_CATEGORY("reading the command line");
  RUN(test_list_ends_with_the_word);
  RUN(test_other_option_with_the_same_ending);
  RUN(test_no_command_line);
  return TEST_DONE();
}

#else

#include "test_harness.h"

int main(void) {
  TEST_SUITE("test_cmdline_memmap");
  return TEST_DONE();
}

#endif
