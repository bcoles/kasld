// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for proc_stat_wchan. The component is #included with its main renamed.
//
// The field it reads has held an address, a 0/1 flag, or all ones for a reader
// the kernel refuses, and its neighbours in the line are plain numbers. Where
// the text window starts low, a neighbour or a flag passes for an address, so
// the tests pin which field is read and what each kind of value is taken for.
//
// Addresses are built from this build's own windows.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int proc_stat_wchan_main(void);
#define main proc_stat_wchan_main
#include "../src/components/proc_stat_wchan.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <stdio.h>
#include <string.h>

/* An address in the image, as this build places it by default. */
#define IMAGE_ADDR ((unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x123450ul)

/* Whether that address can be told from a module's. Written out by
 * architecture, so that it is not the answer under test. */
#if defined(__x86_64__) || defined(__mips__) || defined(__loongarch__) ||      \
    defined(__powerpc64__) || (defined(__riscv) && __riscv_xlen == 32)
#define IMAGE_REGION REGION_KERNEL_TEXT
#else
#define IMAGE_REGION REGION_KERNEL_TEXT_BAND
#endif

/* A stat line for a process named `comm` in `state`, up to field `last`. Every
 * field after the state holds its own number. */
static char *stat_line(const char *comm, char state, int last) {
  static char line[1024];
  int n = snprintf(line, sizeof(line), "7 (%s) %c", comm, state);
  for (int field = 4; field <= last; field++)
    n += snprintf(line + n, sizeof(line) - (size_t)n, " %d", field);
  snprintf(line + n, sizeof(line) - (size_t)n, "\n");
  return line;
}

/* --- finding the field --------------------------------------------------- */

static void test_wchan_is_field_35(void) {
  char state = 0;
  const char *wchan = parse_stat(stat_line("kasld", 'S', 52), &state);
  TH_CHECK(wchan && strcmp(wchan, "35") == 0);
  TH_CHECK(state == 'S');
}

/* A process chooses its own name, which can look like the fields after it. */
static void test_name_with_spaces_and_parentheses(void) {
  char state = 0;
  const char *wchan = parse_stat(stat_line("a) R 1 (b", 'S', 52), &state);
  TH_CHECK(wchan && strcmp(wchan, "35") == 0);
  TH_CHECK(state == 'S');
}

static void test_wchan_as_the_last_field(void) {
  char state = 0;
  const char *wchan = parse_stat(stat_line("kasld", 'D', 35), &state);
  TH_CHECK(wchan && strcmp(wchan, "35") == 0);
  TH_CHECK(state == 'D');
}

static void test_line_without_the_field(void) {
  char state = 0;
  char *no_name = stat_line("kasld", 'S', 52);
  char empty[] = "";
  *strchr(no_name, ')') = ' ';
  TH_CHECK(parse_stat(no_name, &state) == NULL);
  TH_CHECK(parse_stat(stat_line("kasld", 'S', 34), &state) == NULL);
  TH_CHECK(parse_stat(empty, &state) == NULL);
}

/* --- what a value is taken for ------------------------------------------- */

static int report(const char *field) {
  int rc;
  TH_RUN_COMPONENT(rc, report_wchan(field));
  return rc;
}

static void test_address_is_stated(void) {
  char field[32], want[128];
  snprintf(field, sizeof(field), "%lu", IMAGE_ADDR);
  snprintf(want, sizeof(want), "V %s pos=interior conf=parsed sample=0x%lx\n",
           kasld_region_wire(IMAGE_REGION), IMAGE_ADDR);
  TH_CHECK(report(field) == 0);
  TH_CHECK(strcmp(th_cap, want) == 0);
}

/* The flag says the kernel does not disclose the address: an answer, so no
 * disposition is stated either. */
static void test_flag_is_not_an_address(void) {
  TH_CHECK(report("1") == 0);
  TH_CHECK(th_cap[0] == '\0');
}

/* Nought is printed by kernels that disclose the address and by those that do
 * not, so it settles nothing. */
static void test_nought_is_inconclusive(void) {
  TH_CHECK(report("0") == 0);
  TH_CHECK(strstr(th_cap, "inconclusive") != NULL);
  TH_CHECK(strstr(th_cap, "sample=") == NULL);
}

static void test_all_ones_is_a_refusal(void) {
  char field[32];
  snprintf(field, sizeof(field), "%lu", ULONG_MAX);
  TH_CHECK(report(field) == KASLD_EXIT_NOPERM);
  TH_CHECK(th_cap[0] == '\0');
}

/* Wider than any address, and not a number at all. */
static void test_unusable_value_is_inconclusive(void) {
  static const char *const fields[] = {"18446744073709551616", "-1", "x"};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    TH_CHECK(report(fields[i]) == 0);
    TH_CHECK(strstr(th_cap, "inconclusive") != NULL);
    TH_CHECK(strstr(th_cap, "sample=") == NULL);
  }
}

static void test_address_outside_kernel_text(void) {
  const unsigned long below = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN - 1;
  char field[32];
  if (below < 2 || below == ULONG_MAX)
    return; /* the window starts at the bottom of the address space */
  snprintf(field, sizeof(field), "%lu", below);
  TH_CHECK(report(field) == 0);
  TH_CHECK(strstr(th_cap, "inconclusive") != NULL);
  TH_CHECK(strstr(th_cap, "sample=") == NULL);
}

/* --- reading a process --------------------------------------------------- */

static int read_staged(char *line, size_t size, const char **wchan) {
  int rc;
  TH_RUN_COMPONENT(rc, read_sleeping_wchan(7, line, size, wchan));
  return rc;
}

static void test_sleeping_process_is_read(void) {
  char line[1024];
  const char *wchan = NULL;
  th_sysroot_write("/proc/7/stat", stat_line("kasld", 'S', 52));
  TH_CHECK(read_staged(line, sizeof(line), &wchan) == 0);
  TH_CHECK(wchan && strcmp(wchan, "35") == 0);
}

/* A running process has no wait channel, whatever the field holds. */
static void test_process_that_never_sleeps(void) {
  char line[1024];
  const char *wchan = NULL;
  th_sysroot_write("/proc/7/stat", stat_line("kasld", 'R', 52));
  TH_CHECK(read_staged(line, sizeof(line), &wchan) == KASLD_EXIT_UNAVAILABLE);
}

static void test_no_stat_file(void) {
  char line[1024], full[TH_SYSROOT_MAX];
  const char *wchan = NULL;
  th_sysroot_path("/proc/7/stat", full, sizeof(full));
  unlink(full);
  TH_CHECK(read_staged(line, sizeof(line), &wchan) == KASLD_EXIT_UNAVAILABLE);
}

/* The child waits to be released, and is gone afterwards. A child that kept
 * hold of the pipe it waits on would never wake; the alarm ends the suite. */
static void test_child_lives_until_released(void) {
  const struct timespec pause = {.tv_nsec = 50000000};
  int release = -1;
  alarm(30);
  pid_t child = start_sleeper(&release);
  TH_CHECK(child > 0);
  nanosleep(&pause, NULL);
  TH_CHECK(waitpid(child, NULL, WNOHANG) == 0);
  stop_sleeper(child, release);
  TH_CHECK(waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD);
  alarm(0);
}

/* Over a captured tree there is no child to read, so nothing is started. */
static void test_nothing_runs_over_a_capture(void) {
  int rc;
  TH_RUN_COMPONENT(rc, proc_stat_wchan_main());
  TH_CHECK(rc == 0);
  TH_CHECK(th_cap[0] == '\0');
}

int main(void) {
  th_sysroot_init("proc_stat_wchan");
  TEST_SUITE("proc_stat_wchan");

  BEGIN_CATEGORY("Finding the field");
  RUN(test_wchan_is_field_35);
  RUN(test_name_with_spaces_and_parentheses);
  RUN(test_wchan_as_the_last_field);
  RUN(test_line_without_the_field);

  BEGIN_CATEGORY("What a value is taken for");
  RUN(test_address_is_stated);
  RUN(test_flag_is_not_an_address);
  RUN(test_nought_is_inconclusive);
  RUN(test_all_ones_is_a_refusal);
  RUN(test_unusable_value_is_inconclusive);
  RUN(test_address_outside_kernel_text);

  BEGIN_CATEGORY("Reading a process");
  RUN(test_sleeping_process_is_read);
  RUN(test_process_that_never_sleeps);
  RUN(test_no_stat_file);
  RUN(test_child_lives_until_released);
  RUN(test_nothing_runs_over_a_capture);

  return TEST_DONE();
}
