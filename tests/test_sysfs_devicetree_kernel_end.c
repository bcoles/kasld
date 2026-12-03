// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Extent test for sysfs_devicetree_kernel_end. The component is #included with
// its main renamed and driven over a staged KASLD_SYSROOT chosen node (a
// binary big-endian linux,kernel-end property).
//
// The behaviour under test is the convention boundary. A PowerPC kernel built
// with CONFIG_KEXEC_CORE publishes linux,kernel-end as __pa(_end), the byte
// AFTER the image, while an emitted extent is the inclusive last address. The
// one byte matters in both directions a consumer reads it:
// kernel_image_phys_bound takes the top as an upper bound on the base, where
// an overstated top is merely loose, and it also derives
// `base >= hi - MAX_KERNEL_IMAGE_SIZE + 1`, where an overstated top raises a
// FLOOR. A top one byte high lifts that floor one byte above the true base
// once the image size reaches the cap, dropping the truth out of the
// guaranteed window.
//
// The staged values are round (0x1000, 0x200000) so the emitted hi can only be
// read one way.
//
// Also covered: an absent property is unavailable rather than a null result,
// since the technique provably cannot apply without it, and a zero property
// publishes nothing rather than wrapping the subtraction.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int sysfs_devicetree_kernel_end_main(void);
#define main sysfs_devicetree_kernel_end_main
#include "../src/components/sysfs_devicetree_kernel_end.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_chosen[400]; /* <root>/sys/firmware/devicetree/base/chosen */
static char cap[8192];
static int g_rc;

/* Big-endian encode `v` into `cells` 4-byte words at p. */
static void wr_be(unsigned char *p, unsigned long long v, int cells) {
  int bytes = cells * 4;
  for (int i = 0; i < bytes; i++)
    p[bytes - 1 - i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

static void write_prop(const char *name, unsigned long long v, int cells) {
  char path[600];
  unsigned char b[8];
  wr_be(b, v, cells);
  snprintf(path, sizeof(path), "%s/%s", g_chosen, name);
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  TH_CHECK(fd >= 0);
  TH_CHECK(write(fd, b, (size_t)cells * 4) == (ssize_t)cells * 4);
  close(fd);
}

static void rm_prop(const char *name) {
  char path[600];
  snprintf(path, sizeof(path), "%s/%s", g_chosen, name);
  unlink(path);
}

static void run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_dtke_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  g_rc = sysfs_devicetree_kernel_end_main();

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

/* A kernel ending at 0x1000 occupies up to 0x0fff, so the inclusive top is
 * one below the property. Published verbatim it would name a byte outside the
 * image. */
static void test_property_is_one_past_the_end(void) {
  write_prop("linux,kernel-end", 0x00001000ull, 1);
  run_capture();
  TH_CHECK(strstr(cap, "kernel_image pos=top conf=parsed hi=0xfff") != NULL);
  TH_CHECK(g_rc == 0);
}

/* The same boundary at a size no plausible off-by-one could round away, and
 * through the 64-bit (2-cell) property path. */
static void test_two_cell_property(void) {
  write_prop("linux,kernel-end", 0x0000000840200000ull, 2);
  run_capture();
  if (sizeof(unsigned long) < 8) {
    printf("      (skipped: 64-bit properties exceed this build's word)\n");
    return;
  }
  TH_CHECK(strstr(cap, "kernel_image pos=top conf=parsed hi=0x8401fffff") !=
           NULL);
}

/* No property: the technique provably cannot apply, which is UNAVAILABLE
 * rather than a run that found nothing. */
static void test_absent_property_is_unavailable(void) {
  rm_prop("linux,kernel-end");
  run_capture();
  TH_CHECK(g_rc == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(strstr(cap, "hi=") == NULL);
}

/* A zero property names no image. Emitting it would publish a top of
 * ULONG_MAX through the step back, so nothing is published at all. */
static void test_zero_property_publishes_nothing(void) {
  write_prop("linux,kernel-end", 0x0ull, 1);
  run_capture();
  TH_CHECK(strstr(cap, "hi=") == NULL);
  TH_CHECK(strstr(cap, "ffffffff") == NULL);
}

int main(void) {
  th_sysroot_init("sysfs_devicetree_kernel_end");
  th_sysroot_stage_path("/sys/firmware/devicetree/base/chosen", g_chosen,
                        sizeof(g_chosen));
  TH_CHECK(mkdir(g_chosen, 0755) == 0 || errno == EEXIST);

  TEST_SUITE("test_sysfs_devicetree_kernel_end");
  BEGIN_CATEGORY("device-tree kernel-end extent");
  RUN(test_property_is_one_past_the_end);
  RUN(test_two_cell_property);
  BEGIN_CATEGORY("absent and zero property");
  RUN(test_absent_property_is_unavailable);
  RUN(test_zero_property_publishes_nothing);
  return TEST_DONE();
}
