// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Address-kind tests for sysfs_uio_map. /sys/class/uio/*/maps/*/addr does not
// say what kind of address it holds: uio_mem.addr carries a logical, virtual
// or physical value according to the map's memtype, and the sysfs attribute
// set exposes no memtype. The component therefore decides the kind from the
// value, and these cover both regimes it can be compiled into.
//
// Where a physical address cannot reach the kernel's virtual address space,
// a value inside it is virtual and a value below it is physical, and both are
// classified. Where the two share a numeric range, only "below the floor"
// still proves anything, and a value at or above it is declined rather than
// asserted as either kind.
//
// The classifier is exercised directly so the kind decision is deterministic;
// only the wire behaviour goes through a staged sysroot. The arch bounds are
// read from the same macros the component reads, so no case assumes the host.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int sysfs_uio_map_main(void);
#define main sysfs_uio_map_main
#include "../src/components/sysfs_uio_map.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <fcntl.h>
#include <limits.h>
#include <unistd.h>

static char cap[4096];

/* Stage one map under uio0 and return the component's exit status, with the
 * wire channel captured into `cap` and the diagnostics silenced. */
static int run_one_map(const char *addr_text, const char *name_text) {
  th_sysroot_write("/sys/class/uio/uio0/maps/map0/addr", addr_text);
  th_sysroot_write("/sys/class/uio/uio0/maps/map0/name", name_text);

  fflush(stdout);
  char tmpl[] = "/tmp/kasld_uio_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  int rc = sysfs_uio_map_main();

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
  return rc;
}

/* The threshold the compiled regime actually discriminates on, and a probe
 * placed safely below it -- 0 where this build has no usable one, which is
 * what a measurement landing at either end of the word produces. Choosing the
 * probe from the wrong regime's threshold proves nothing about the other. */
static unsigned long uio_threshold(void) {
  return UIO_VAS_EXCLUDES_PHYS ? (unsigned long)KERNEL_VIRT_VAS_START
                               : kasld_kernel_pointer_floor();
}

static unsigned long sub_threshold_probe(void) {
  unsigned long t = uio_threshold();
  if (t < 0x2000000UL || t > ULONG_MAX - 0x1000000UL)
    return 0;
  return t - 0x1000000UL;
}

/* The decision table, driven directly so both regimes are covered wherever the
 * tests run. A value that cannot be a kernel pointer is physical in either
 * regime; one that could be is virtual only where that proves it, and is
 * declined otherwise. */
static void test_decision_table(void) {
  /* Cannot be a kernel pointer: physical, both regimes. */
  TH_CHECK(uio_kind_decide(0, 1, 0).type == KASLD_TYPE_PHYS);
  TH_CHECK(uio_kind_decide(0, 0, 0).type == KASLD_TYPE_PHYS);
  /* The direct-map window does not make a sub-floor value virtual. */
  TH_CHECK(uio_kind_decide(0, 1, 1).type == KASLD_TYPE_PHYS);

  /* Could be a kernel pointer, and the target can prove it: virtual. */
  TH_CHECK(uio_kind_decide(1, 1, 0).type == KASLD_TYPE_VIRT);
  TH_CHECK(uio_kind_decide(1, 1, 1).type == KASLD_TYPE_VIRT);

  /* Could be, but the target cannot prove it: declined, not asserted. */
  TH_CHECK(uio_kind_decide(1, 0, 0).type == KASLD_TYPE_UNKNOWN);
  TH_CHECK(uio_kind_decide(1, 0, 1).type == KASLD_TYPE_UNKNOWN);
}

/* The virtual case names the band and never the linear map, since the window
 * also spans vmalloc and vmemmap and the memtype is not exposed. */
static void test_virtual_region_is_band_only(void) {
  TH_CHECK(uio_kind_decide(1, 1, 1).region == REGION_DIRECTMAP_BAND);
  TH_CHECK(uio_kind_decide(1, 1, 0).region == REGION_UNKNOWN);
  for (int v = 0; v < 2; v++)
    for (int d = 0; d < 2; d++)
      for (int w = 0; w < 2; w++)
        TH_CHECK(uio_kind_decide(v, d, w).region != REGION_DIRECTMAP);
}

/* The floor relation the live classifier rests on: below the discriminator a
 * value is physical, at or above it the regime decides. Swept rather than
 * probed at one point, so an inverted comparison cannot survive. */
static void test_live_classifier_follows_the_floor(void) {
  unsigned long floor = uio_threshold();
  /* The sweep needs room on both sides of the floor. A measurement that lands
   * near either end of the word leaves none -- which is what a build whose
   * target width does not match the running kernel produces -- and the probe
   * would wrap rather than straddle. */
  if (floor < 0x10000000UL || floor > ULONG_MAX - 0x1000000UL)
    return;

  for (unsigned long step = 0x100000UL; step <= 0x800000UL; step <<= 1) {
    TH_CHECK(classify_uio_addr(floor - step).type == KASLD_TYPE_PHYS);
    TH_CHECK(classify_uio_addr(floor + step).type != (unsigned)KASLD_TYPE_PHYS);
  }
}

/* A value the architecture says cannot be a kernel pointer is physical. The
 * floor is whatever the component measures, so the probe is placed relative to
 * it rather than at a fixed address; where the floor is at zero (an arch whose
 * linear map starts there) no such value exists and nothing is asserted. */
static void test_sub_floor_value_is_physical(void) {
  unsigned long probe = sub_threshold_probe();
  if (!probe)
    return;

  TH_CHECK(classify_uio_addr(probe).type == KASLD_TYPE_PHYS);
}

/* A value inside the kernel virtual address space is virtual where a physical
 * address cannot reach there, and undecidable where it can. The two regimes
 * are compiled, not chosen at runtime, so each build asserts its own. */
static void test_kernel_vas_value_follows_the_regime(void) {
  unsigned long va = (unsigned long)KERNEL_VIRT_VAS_START + 0x400000UL;
  if (!UIO_VAS_EXCLUDES_PHYS || !kasld_addr_is_kernel_vas(va))
    return;

  TH_CHECK(classify_uio_addr(va).type == KASLD_TYPE_VIRT);
}

/* The virtual case names the band, never the linear map itself. The window
 * kasld_addr_is_directmap() draws also spans vmalloc and vmemmap, and a map
 * with no exposed memtype cannot be known to hold a linear-map object:
 * UIO_MEM_LOGICAL does and UIO_MEM_VIRTUAL does not, and both land there. */
static void test_virtual_case_is_band_never_directmap(void) {
  unsigned long va = (unsigned long)KERNEL_VIRT_VAS_START + 0x400000UL;
  if (!UIO_VAS_EXCLUDES_PHYS || !kasld_addr_is_kernel_vas(va))
    return;

  struct uio_addr_kind k = classify_uio_addr(va);
  TH_CHECK(k.region != REGION_DIRECTMAP);
  TH_CHECK(k.region == REGION_DIRECTMAP_BAND || k.region == REGION_UNKNOWN);
  if (kasld_addr_is_directmap(va))
    TH_CHECK(k.region == REGION_DIRECTMAP_BAND);
}

/* An undecidable value reaches no wire row. Asserting it as physical is what
 * would bound a physical quantity with an address that may not be one. */
static void test_undecidable_value_is_not_emitted(void) {
  unsigned long t = uio_threshold();
  if (UIO_VAS_EXCLUDES_PHYS || t == 0 || t > ULONG_MAX - 0x1000000UL)
    return;

  char text[32];
  snprintf(text, sizeof(text), "0x%lx\n", t + 0x400000UL);
  int rc = run_one_map(text, "int_page\n");

  TH_CHECK(strstr(cap, " pos=interior") == NULL);
  TH_CHECK(rc == KASLD_EXIT_UNAVAILABLE);
}

/* A decided value reaches the wire as the kind that was decided, and the type
 * tag agrees with it: P for physical, V for virtual. */
static void test_decided_value_reaches_the_wire(void) {
  unsigned long probe = sub_threshold_probe();
  if (!probe)
    return;

  char text[32];
  snprintf(text, sizeof(text), "0x%lx\n", probe);
  TH_CHECK(run_one_map(text, "mixer\n") == 0);

  TH_CHECK(strstr(cap, "P ") != NULL);
  TH_CHECK(strstr(cap, "V ") == NULL);
  TH_CHECK(strstr(cap, "pos=interior conf=parsed") != NULL);
}

/* A zero address is not a map, and is skipped before classification. */
static void test_zero_address_is_skipped(void) {
  TH_CHECK(run_one_map("0x0\n", "unused\n") == KASLD_EXIT_UNAVAILABLE);
  TH_CHECK(strstr(cap, "pos=interior") == NULL);
}

int main(void) {
  th_sysroot_init("sysfs_uio_map");

  TEST_SUITE("test_sysfs_uio_map");
  BEGIN_CATEGORY("address-kind decision");
  RUN(test_decision_table);
  RUN(test_virtual_region_is_band_only);
  RUN(test_live_classifier_follows_the_floor);
  RUN(test_sub_floor_value_is_physical);
  RUN(test_kernel_vas_value_follows_the_regime);
  RUN(test_virtual_case_is_band_never_directmap);

  BEGIN_CATEGORY("wire behaviour");
  RUN(test_undecidable_value_is_not_emitted);
  RUN(test_decided_value_reaches_the_wire);
  RUN(test_zero_address_is_skipped);
  return TEST_DONE();
}
