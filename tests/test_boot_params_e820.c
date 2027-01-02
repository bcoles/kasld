// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parser unit test for boot_params_e820's RAM covering. The component is
// #included with its main() renamed and driven over a staged KASLD_SYSROOT
// /sys/kernel/boot_params/data — a 4096-byte zero-page whose E820 table is
// hand-built here. Asserts the covering contract: every E820 type-RAM entry
// (including one at address 0) is emitted as a pos=extent RAM record, non-RAM
// entries are not, and the base/top envelope is emitted alongside, its base at
// address 0 when RAM begins there. A 32-bit build given RAM above 4 GiB states
// only what its word holds: neither the map nor the highest end, since both
// would be wrong.
//
// boot_params is x86-only (the component #errors elsewhere), so the body is
// gated to x86; on other hosts the suite is a trivial pass.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#if defined(__x86_64__) || defined(__i386__) || defined(__amd64__)

/* Pull in the public API once, then neutralise the ELF-section macros so the
 * component's KASLD_EXPLAIN/KASLD_META do not emit colliding section arrays. */
#include "../src/include/kasld/api.h"
#undef KASLD_EXPLAIN
#undef KASLD_META
#define KASLD_EXPLAIN(t) extern char kasld_explain_unused[]
#define KASLD_META(t) extern char kasld_meta_unused[]

int bpe820_main(void);
#define main bpe820_main
#include "../src/components/boot_params_e820.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void put_le(unsigned char *p, unsigned long long v, int n) {
  for (int i = 0; i < n; i++)
    p[i] = (unsigned char)(v >> (8 * i));
}

/* The 4096-byte zero-page, built entry-by-entry. Offsets mirror the component:
 * OFF_E820_ENTRIES=0x1e8 (u8 count), OFF_E820_TABLE=0x2d0, 20 bytes/entry
 * { u64 addr; u64 size; u32 type } little-endian. */
static unsigned char zp[4096];
static void e820_set(int idx, unsigned long long addr, unsigned long long size,
                     unsigned int type) {
  unsigned char *e = zp + 0x2d0 + (size_t)idx * 20;
  put_le(e + 0, addr, 8);
  put_le(e + 8, size, 8);
  put_le(e + 16, type, 4);
}

static void stage_zeropage(int nent) {
  zp[0x1e8] = (unsigned char)nent;
  th_sysroot_write_n("/sys/kernel/boot_params/data", zp, sizeof(zp));
}

static char cap[16384];
static void run_capture(int (*fn)(void)) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_bpe820_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);
  fn();
  fflush(stdout);
  fflush(stderr);
  dup2(saved, 1);
  close(saved);
  dup2(saved_err, 2);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  lseek(fd, 0, SEEK_SET);
  ssize_t n = read(fd, cap, sizeof(cap) - 1);
  cap[n > 0 ? n : 0] = '\0';
  close(fd);
  unlink(tmpl);
}

/* Three RAM regions (one at address 0) split by a PCI hole, with a reserved
 * entry in the hole. The covering must list every RAM extent — including the
 * one at address 0 — and must not list the reserved entry; the base/top
 * envelope runs from address 0 to the highest RAM end. */
static void test_boot_params_e820_covering(void) {
  memset(zp, 0, sizeof(zp));
  e820_set(0, 0x0, 0x100000, E820_TYPE_RAM);         /* [0, 0xfffff]        */
  e820_set(1, 0x100000, 0xbff00000, E820_TYPE_RAM);  /* [0x100000,0xbfffffff]*/
  e820_set(2, 0xe0000000, 0x1000, 2u);               /* reserved, in the hole*/
  e820_set(3, 0xf0000000, 0x8000000, E820_TYPE_RAM); /* to 0xf7ffffff     */
  stage_zeropage(4);
  run_capture(bpe820_main);

  /* covering: each RAM entry as a pos=extent record; the addr-0 entry included
   * (a skipped extent would fabricate a false gap). */
  TH_CHECK(strstr(cap, "ram pos=extent conf=parsed lo=0x0 hi=0xfffff") != NULL);
  TH_CHECK(
      strstr(cap, "ram pos=extent conf=parsed lo=0x100000 hi=0xbfffffff") !=
      NULL);
  TH_CHECK(strstr(cap, "ram pos=extent conf=parsed lo=0xf0000000 "
                       "hi=0xf7ffffff\n") != NULL);
  /* the reserved entry is not part of the RAM map */
  TH_CHECK(strstr(cap, "0xe0000000") == NULL);
  /* envelope: lowest RAM start + highest RAM end */
  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x0\n") != NULL);
  TH_CHECK(strstr(cap, "ram pos=top conf=parsed hi=0xf7ffffff\n") != NULL);
}

/* The map of a Xen PVH guest: one RAM entry from address 0 up to the MMIO hole,
 * which holds the kernel, and the rest of RAM from 4 GiB. The kernel appends
 * the reserved ISA range. The base is 0; 4 GiB is above the kernel, and stated
 * as the base it would exclude where the kernel is. */
static void test_boot_params_e820_xen_pvh(void) {
  const int wide_word = sizeof(unsigned long) > 4;

  memset(zp, 0, sizeof(zp));
  e820_set(0, 0x0, 0xfc000000, E820_TYPE_RAM);            /* to 0xfbffffff */
  e820_set(1, 0x100000000ULL, 0x44000000, E820_TYPE_RAM); /* above 4 GiB   */
  e820_set(2, 0xa0000, 0x60000, 2u);                      /* reserved      */
  stage_zeropage(3);
  run_capture(bpe820_main);
  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x0\n") != NULL);
  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x100000000") == NULL);
  TH_CHECK((strstr(cap, "ram pos=top conf=parsed hi=0x143ffffff\n") != NULL) ==
           wide_word);
  TH_CHECK((strstr(cap, "ram pos=extent") != NULL) == wide_word);
}

/* RAM above 4 GiB, as an entry of its own and as one that starts below. A
 * 32-bit build cannot hold those ends. The low half of each is an address
 * inside or below the RAM it does hold, so it states neither a highest end nor
 * a map, and keeps the lowest start. */
static void test_boot_params_e820_above_4g(void) {
  const int wide_word = sizeof(unsigned long) > 4;

  memset(zp, 0, sizeof(zp));
  e820_set(0, 0x100000, 0xbff00000, E820_TYPE_RAM);       /* below 4 GiB */
  e820_set(1, 0x100001000ULL, 0x3ffff000, E820_TYPE_RAM); /* above       */
  e820_set(2, 0x140000000ULL, 0x100000, E820_TYPE_ACPI);  /* above       */
  stage_zeropage(3);
  run_capture(bpe820_main);
  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x100000\n") != NULL);
  TH_CHECK((strstr(cap, "ram pos=extent conf=parsed lo=0x100001000 "
                        "hi=0x13fffffff\n") != NULL) == wide_word);
  TH_CHECK((strstr(cap, "ram pos=top conf=parsed hi=0x13fffffff\n") != NULL) ==
           wide_word);
  TH_CHECK((strstr(cap, "ram pos=extent") != NULL) == wide_word);
  TH_CHECK((strstr(cap, "ram pos=top") != NULL) == wide_word);
  TH_CHECK((strstr(cap, "acpi_table") != NULL) == wide_word);

  memset(zp, 0, sizeof(zp));
  e820_set(0, 0x100000, 0x13ff00000ULL, E820_TYPE_RAM); /* to 0x13fffffff */
  stage_zeropage(1);
  run_capture(bpe820_main);
  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x100000\n") != NULL);
  TH_CHECK((strstr(cap, "ram pos=top conf=parsed hi=0x13fffffff\n") != NULL) ==
           wide_word);
  TH_CHECK((strstr(cap, "ram pos=extent") != NULL) == wide_word);
  TH_CHECK((strstr(cap, "ram pos=top") != NULL) == wide_word);
}

/* The initrd's address and size are each stored as two 32-bit halves. */
static void test_boot_params_e820_initrd(void) {
  memset(zp, 0, sizeof(zp));
  e820_set(0, 0x100000, 0xbff00000, E820_TYPE_RAM);
  put_le(zp + 0x218, 0x36000000, 4);
  put_le(zp + 0x21c, 0x1000000, 4);
  stage_zeropage(1);
  run_capture(bpe820_main);
  TH_CHECK(strstr(cap, "initrd pos=base conf=parsed lo=0x36000000 "
                       "hi=0x36ffffff\n") != NULL);

  put_le(zp + 0x0c0, 1, 4); /* the same address, 4 GiB higher */
  stage_zeropage(1);
  run_capture(bpe820_main);
  TH_CHECK((strstr(cap, "initrd pos=base conf=parsed lo=0x136000000 "
                        "hi=0x136ffffff\n") != NULL) ==
           (sizeof(unsigned long) > 4));
  TH_CHECK((strstr(cap, "initrd") != NULL) == (sizeof(unsigned long) > 4));
}

/* The zero page holds 128 entries and a longer map continues elsewhere, so a
 * full table may lack the RAM that follows it: neither the map nor its highest
 * end is stated. One entry fewer and the table is the whole map. */
static void test_boot_params_e820_full_table(void) {
  for (int nent = 127; nent <= 128; nent++) {
    memset(zp, 0, sizeof(zp));
    for (int i = 0; i < nent; i++) /* 1 MiB of RAM in every 2 MiB */
      e820_set(i, 0x1000000ULL + (unsigned long long)i * 0x200000, 0x100000,
               E820_TYPE_RAM);
    stage_zeropage(nent);
    run_capture(bpe820_main);
    TH_CHECK((strstr(cap, "ram pos=extent") != NULL) == (nent < 128));
    TH_CHECK((strstr(cap, "ram pos=top") != NULL) == (nent < 128));
    TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x1000000") != NULL);
  }
}

/* ACPI data (type 3) and ACPI NVS (type 4) entries are emitted as forbidden
 * bands (REGION_ACPI_TABLE / REGION_ACPI_NVS). A band entirely below
 * KERNEL_PHYS_DEFAULT is skipped: the image is never placed that low, so it
 * would exclude nothing and is the only band that could perturb a DRAM floor.
 */
static void test_boot_params_e820_acpi_bands(void) {
  memset(zp, 0, sizeof(zp));
  e820_set(0, 0x1000, 0xbffdf000, E820_TYPE_RAM);   /* RAM low             */
  e820_set(1, 0xbffe0000, 0x20000, E820_TYPE_ACPI); /* -> ACPI_TABLE       */
  e820_set(2, 0xbf000000, 0x10000, E820_TYPE_NVS);  /* -> ACPI_NVS         */
  e820_set(3, 0x1000, 0x1000, E820_TYPE_ACPI);      /* below floor: skipped*/
  stage_zeropage(4);
  run_capture(bpe820_main);

  TH_CHECK(strstr(cap, "acpi_table pos=base conf=parsed lo=0xbffe0000 "
                       "hi=0xbfffffff") != NULL);
  TH_CHECK(
      strstr(cap,
             "acpi_nvs pos=base conf=parsed lo=0xbf000000 hi=0xbf00ffff") !=
      NULL);
  /* a band below KERNEL_PHYS_DEFAULT is not emitted; x86_32 declares none */
  TH_CHECK((strstr(cap, "lo=0x1000 hi=0x1fff") != NULL) ==
           ((unsigned long)KERNEL_PHYS_DEFAULT < 0x1fff));
}

int main(void) {
  th_sysroot_init("boot_params_e820");

  TEST_SUITE("test_boot_params_e820");
  BEGIN_CATEGORY("boot_params E820 map and initrd");
  RUN(test_boot_params_e820_covering);
  RUN(test_boot_params_e820_xen_pvh);
  RUN(test_boot_params_e820_above_4g);
  RUN(test_boot_params_e820_initrd);
  RUN(test_boot_params_e820_full_table);
  RUN(test_boot_params_e820_acpi_bands);
  return TEST_DONE();
}

#else /* non-x86 host: boot_params_e820 is x86-only (the component #errors) */
#include "test_harness.h"
int main(void) {
  TEST_SUITE("test_boot_params_e820");
  return TEST_DONE();
}
#endif
