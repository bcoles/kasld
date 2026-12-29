// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for dmesg_free_reserved_area. The component is #included with its main
// renamed, then driven over a staged KASLD_SYSROOT /var/log/dmesg.
//
// The decision worth guarding is which REGION a freed range is given. The
// kernel prints one message for every range it frees, and the name in it says
// whether the range was part of the kernel image. The address does not: on most
// architectures the text window also holds the linear map, so an initrd passes
// it, and stated as the image it bounds the image base by an unrelated address.
//
// Every address is derived from this build's own windows.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int dmesg_free_reserved_area_main(void);
#define main dmesg_free_reserved_area_main
#include "../src/components/dmesg_free_reserved_area.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <stdio.h>
#include <string.h>

/* An address the text window admits. */
#define IN_WINDOW ((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x500000ul)

/* What a piece of the image is stated as. Where the image is part of the linear
 * map, or nothing else is in the window, it is the image; elsewhere the address
 * may be its alias in the linear map. */
#if TEXT_TRACKS_DIRECTMAP || TEXT_WINDOW_EXCLUSIVE
#define PIECE_REGION REGION_KERNEL_IMAGE
#else
#define PIECE_REGION REGION_KERNEL_TEXT_BAND
#endif

/* Run the component over one freed range, as the kernel prints it. */
static void run_freed(const char *name, unsigned long addr) {
  char log[256];
  int rc;
  snprintf(log, sizeof(log),
           "[    0.812345] Freeing %s memory: 1024K (%0*lx - %0*lx)\n", name,
           (int)(2 * sizeof(void *)), addr, (int)(2 * sizeof(void *)),
           addr + 0x100000ul);
  th_sysroot_write("/var/log/dmesg", log);
  TH_RUN_COMPONENT(rc, dmesg_free_reserved_area_main());
  TH_CHECK(rc == 0);
}

/* True if the run stated `addr` as `region`, and nothing else. */
static int stated(enum kasld_region region, unsigned long addr) {
  char want[128];
  snprintf(want, sizeof(want), "V %s pos=interior conf=parsed sample=0x%lx\n",
           kasld_region_wire(region), addr);
  return strcmp(th_cap, want) == 0;
}

static void test_piece_of_the_image(void) {
  static const char *const names[] = {"unused kernel", "SMP alternatives",
                                      "alternatives", "TCM link"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    run_freed(names[i], IN_WINDOW);
    TH_CHECK(stated(PIECE_REGION, IN_WINDOW));
  }
}

static void test_initrd_is_not_the_image(void) {
  run_freed("initrd", IN_WINDOW);
  TH_CHECK(stated(REGION_INITRD, IN_WINDOW));
}

/* A name that is not known to be a piece of the image proves nothing, and one
 * that merely starts or ends like a known name is not that name. */
static void test_unknown_name_is_not_the_image(void) {
  static const char *const names[] = {"secure", "unused kernel image",
                                      "old alternatives", "initrd copy", ""};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    run_freed(names[i], IN_WINDOW);
    TH_CHECK(stated(REGION_KERNEL_TEXT_BAND, IN_WINDOW));
  }
}

/* Below the text window is the linear map: a piece of the image is printed at
 * its alias there, and an initrd is where it always is. */
static void test_address_below_the_text_window(void) {
#if PAGE_OFFSET < VIRT_TEXT_PLAUSIBLE_MIN && !TEXT_TRACKS_DIRECTMAP
  const unsigned long addr = (unsigned long)PAGE_OFFSET + 0x500000ul;
  run_freed("unused kernel", addr);
  TH_CHECK(stated(REGION_DIRECTMAP, addr));
  run_freed("secure", addr);
  TH_CHECK(stated(REGION_DIRECTMAP, addr));
  run_freed("initrd", addr);
  TH_CHECK(stated(REGION_INITRD, addr));
#endif
}

static void test_every_line_is_read(void) {
  char log[512], want[256];
  int rc, w = (int)(2 * sizeof(void *));
  snprintf(log, sizeof(log),
           "[    0.7] Freeing initrd memory: 1024K (%0*lx - %0*lx)\n"
           "[    0.8] Freeing unused kernel memory: 1024K (%0*lx - %0*lx)\n",
           w, IN_WINDOW, w, IN_WINDOW + 0x100000ul, w, IN_WINDOW + 0x200000ul,
           w, IN_WINDOW + 0x300000ul);
  th_sysroot_write("/var/log/dmesg", log);
  TH_RUN_COMPONENT(rc, dmesg_free_reserved_area_main());
  TH_CHECK(rc == 0);
  snprintf(want, sizeof(want),
           "V initrd pos=interior conf=parsed sample=0x%lx\n"
           "V %s pos=interior conf=parsed sample=0x%lx\n",
           IN_WINDOW, kasld_region_wire(PIECE_REGION), IN_WINDOW + 0x200000ul);
  TH_CHECK(strcmp(th_cap, want) == 0);
}

/* The message without an address, as kernels print it now; an empty range; and
 * a line cut short. */
static void test_no_address_states_nothing(void) {
  static const char *const logs[] = {
      "[    0.8] Freeing unused kernel memory: 1476K\n",
      "[    0.8] Freeing unused kernel image (initmem) memory: 2048K\n",
      "[    0.8] Freeing unused kernel memory: 0K (00000000 - 00000000)\n",
      "[    0.8] Freeing unused kernel memory: 1476K (\n",
      "[    0.8] Freeing SMP alternatives: 24k freed\n",
  };
  for (size_t i = 0; i < sizeof(logs) / sizeof(logs[0]); i++) {
    int rc;
    th_sysroot_write("/var/log/dmesg", logs[i]);
    TH_RUN_COMPONENT(rc, dmesg_free_reserved_area_main());
    TH_CHECK(rc == 0);
    TH_CHECK(th_cap[0] == '\0');
  }
}

int main(void) {
  th_sysroot_init("dmesg_free_reserved_area");

  TEST_SUITE("test_dmesg_free_reserved_area");
  BEGIN_CATEGORY("region of a freed range");
  RUN(test_piece_of_the_image);
  RUN(test_initrd_is_not_the_image);
  RUN(test_unknown_name_is_not_the_image);
  RUN(test_address_below_the_text_window);
  RUN(test_every_line_is_read);
  RUN(test_no_address_states_nothing);
  return TEST_DONE();
}
