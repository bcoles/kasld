// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for tracefs_available_filter_addrs, driven end-to-end over a
// staged KASLD_SYSROOT available_filter_functions_addrs with the component's
// main renamed.
//
// Pins three behaviours:
//   1. Bounding. From an unsorted table only the lowest and highest kernel-text
//      witnesses are emitted (interior samples); an intermediate one is not.
//   2. Invalid-record skip. A "__ftrace_invalid_address___<n>" line (an ip that
//      did not resolve to a symbol) is skipped even when its address would
//      otherwise be the extreme witness.
//   3. Address width. A 64-bit address read by a narrower build is refused, not
//      truncated to its plausible-looking low half (runs for real under
//      tests/test-cross on the 32-bit arches).
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int tracefs_available_filter_addrs_main(int argc, char **argv);
#define main tracefs_available_filter_addrs_main
#include "../src/components/tracefs_available_filter_addrs.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[8192];

/* An address that cannot be kernel text. 4 MiB is below the text window
 * everywhere but on s390, whose window starts at zero, so an address past its
 * end is used there. */
#ifdef __s390x__
#define NOT_TEXT_ADDR ((unsigned long)VIRT_TEXT_PLAUSIBLE_MAX + 0x1000ul)
#else
#define NOT_TEXT_ADDR 0x400000ul
#endif

static void stage(const char *text) {
  th_sysroot_write("/sys/kernel/tracing/available_filter_functions_addrs",
                   text);
}

static void run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_aff_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  static char a0[] = "test";
  static char *argv0[] = {a0, NULL};
  tracefs_available_filter_addrs_main(1, argv0);

  fflush(stdout);
  fflush(stderr);
  dup2(saved, 1);
  close(saved);
  dup2(saved_err, 2);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  lseek(fd, 0, SEEK_SET);
  ssize_t r = read(fd, cap, sizeof(cap) - 1);
  cap[r > 0 ? r : 0] = '\0';
  close(fd);
  unlink(tmpl);
}

/* From an unsorted table, only the lowest and highest text witnesses are
 * emitted; an intermediate address is not. */
static void test_text_bounds_emitted(void) {
  unsigned long T = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  unsigned long lo = T, mid = T + 0x40000, hi = T + 0x80000;
  char fx[512];
  snprintf(fx, sizeof(fx), "%lx func_hi\n%lx func_lo\n%lx func_mid\n", hi, lo,
           mid);
  stage(fx);
  run_capture();
  char want[64];
  snprintf(want, sizeof(want), "sample=0x%lx", lo);
  TH_CHECK(strstr(cap, want) != NULL);
  snprintf(want, sizeof(want), "sample=0x%lx", hi);
  TH_CHECK(strstr(cap, want) != NULL);
  snprintf(want, sizeof(want), "sample=0x%lx", mid);
  TH_CHECK(strstr(cap, want) == NULL);
}

/* A "__ftrace_invalid_address___<n>" record is skipped even when it is the
 * highest address in the table. */
static void test_invalid_address_skipped(void) {
  unsigned long T = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  unsigned long lo = T, hi = T + 0x80000, inv = T + 0xc0000; /* inv > hi */
  char fx[512];
  snprintf(fx, sizeof(fx),
           "%lx func_lo\n%lx func_hi\n%lx __ftrace_invalid_address___49152\n",
           lo, hi, inv);
  stage(fx);
  run_capture();
  char want[64];
  snprintf(want, sizeof(want), "sample=0x%lx", hi);
  TH_CHECK(strstr(cap, want) != NULL); /* hi is the emitted high witness */
  snprintf(want, sizeof(want), "sample=0x%lx", inv);
  TH_CHECK(strstr(cap, want) == NULL); /* invalid record skipped, not the max */
}

/* A bare hex with no name, a non-hex line, and an address outside the kernel's
 * text are all ignored: none is a kernel-text or module witness. */
static void test_non_text_and_malformed_ignored(void) {
  char fx[512];
  snprintf(fx, sizeof(fx),
           "deadbeef\n"
           "garbage line here\n"
           "%016lx other_func\n",
           NOT_TEXT_ADDR);
  stage(fx);
  run_capture();
  TH_CHECK(strstr(cap, "sample=") == NULL);
}

/* A 64-bit-wide address read by a narrower build must be refused, not truncated
 * to its low half (which is itself a plausible kernel-text value). */
static void test_addr_width_refusal(void) {
  stage("ffffffff81a00000 some_func\n");
  run_capture();
  if (sizeof(kasld_addr_t) < 8)
    TH_CHECK(strstr(cap, "81a00000") == NULL);
}

/* The distance between the lowest and highest kernel row bounds the image size
 * from below, since both endpoints are interior to it. */
static void test_text_span_bounds_image_size(void) {
  unsigned long T = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  unsigned long lo = T, hi = T + 0x800000; /* 8 MiB apart */
  char fx[512];
  snprintf(fx, sizeof(fx), "%lx func_lo\n%lx func_hi\n", lo, hi);
  stage(fx);
  run_capture();
  TH_CHECK(strstr(cap, "image_size_min conf=parsed value=0x800000") != NULL);
}

/* A module row above the highest kernel row must not stretch the span: a module
 * address lies outside the image, so counting one would put the bound over the
 * true footprint. ftrace's own tag is what separates them. */
static void test_module_row_does_not_inflate_span(void) {
  unsigned long T = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  unsigned long lo = T, hi = T + 0x800000, m = T + 0x900000;
  char fx[512];
  snprintf(fx, sizeof(fx), "%lx func_lo\n%lx func_hi\n%lx some_func [nfsd]\n",
           lo, hi, m);
  stage(fx);
  run_capture();
  TH_CHECK(strstr(cap, "image_size_min conf=parsed value=0x800000") != NULL);
}

/* Two adjacent call sites bound nothing: a span under the plausibility floor is
 * a sparse table, not a tiny kernel. */
static void test_span_below_floor_not_emitted(void) {
  unsigned long T = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  char fx[512];
  snprintf(fx, sizeof(fx), "%lx func_lo\n%lx func_hi\n", T, T + 0x1000);
  stage(fx);
  run_capture();
  TH_CHECK(strstr(cap, "image_size_min") == NULL);
}

/* One row is a single point, not an extent. */
static void test_single_row_emits_no_span(void) {
  unsigned long T = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  char fx[512];
  snprintf(fx, sizeof(fx), "%lx only_func\n", T);
  stage(fx);
  run_capture();
  TH_CHECK(strstr(cap, "image_size_min") == NULL);
}

int main(void) {
  th_sysroot_init("tracefs_aff_addrs");

  TEST_SUITE("tracefs_available_filter_addrs");
  BEGIN_CATEGORY("text bounding + record skip");
  RUN(test_text_bounds_emitted);
  RUN(test_invalid_address_skipped);
  RUN(test_non_text_and_malformed_ignored);
  BEGIN_CATEGORY("address width");
  RUN(test_addr_width_refusal);
  BEGIN_CATEGORY("image-size lower bound from the text span");
  RUN(test_text_span_bounds_image_size);
  RUN(test_module_row_does_not_inflate_span);
  RUN(test_span_below_floor_not_emitted);
  RUN(test_single_row_emits_no_span);
  return TEST_DONE();
}
