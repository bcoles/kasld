// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parser test for dmesg_efi_memmap. The component is #included with its main
// renamed and driven over a staged KASLD_SYSROOT /var/log/dmesg.
//
// What each address may be reported as rests on the entry's type, so the cases
// cover every way the kernel has written one: with and without a printk
// timestamp, whose bracket comes before the type's; in the layout x86 prints
// and the one the other architectures share; under both spellings of the MMIO
// type; and as the bare number x86 printed before the types had names.
//
// The top of RAM reaches the guaranteed window, so the cases also cover the
// maps that do not show it: one without the memory the kernel allocates from,
// and one whose highest entry is too wide for a 32-bit build.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int dmesg_efi_memmap_main(void);
#define main dmesg_efi_memmap_main
#include "../src/components/dmesg_efi_memmap.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[8192];

#define TS "[    0.000000] "
#define ATTR "|   |  |  |  |  |  |  |  |   |WB|WT|WC|UC]\n"

static void stage_dmesg(const char *text) {
  th_sysroot_write("/var/log/dmesg", text);
}

static void run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_efi_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  dmesg_efi_memmap_main();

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

/* Whether a result line reports `region` with `field` ("sample=0x...",
 * "hi=0x..."). The value is matched to its end, so 0x4000000 does not match
 * 0x40000000. */
static int reported(const char *region, const char *field) {
  size_t flen = strlen(field);
  for (const char *line = cap; *line;) {
    const char *eol = strchr(line, '\n');
    size_t len = eol ? (size_t)(eol - line) : strlen(line);
    char buf[512];
    snprintf(buf, sizeof(buf), "%.*s", (int)len, line);
    const char *f = strstr(buf, field);
    if (strncmp(buf, "P ", 2) == 0 && strstr(buf, region) && f &&
        (f[flen] == '\0' || f[flen] == ' '))
      return 1;
    if (!eol)
      break;
    line = eol + 1;
  }
  return 0;
}

/* Device memory below RAM, as on an arm64 virtual machine: flash and a UART
 * under the first RAM entry, and an I/O window above the last. */
#define ARM_MAP(pre, mmio, conv)                                               \
  pre "efi: Processing EFI memory map:\n" pre                                  \
      "efi:   0x000004000000-0x000007ffffff [" mmio "|RUN" ATTR pre            \
      "efi:   0x000009010000-0x000009010fff [" mmio "|RUN" ATTR pre            \
      "efi:   0x000040000000-0x00005c2cffff [" conv "|   " ATTR pre            \
      "efi:   0x00005c2d0000-0x00005e4bffff [Loader Code  |   " ATTR pre       \
      "efi:   0x00005e4c0000-0x00007fffffff [" conv "|   " ATTR pre            \
      "efi:   0x0000f0000000-0x0000f000ffff [" mmio "|RUN" ATTR

static void check_arm_map(void) {
  run_capture();
  TH_CHECK(reported(" ram ", "sample=0x40000000"));
  TH_CHECK(reported(" ram ", "hi=0x7fffffff"));
  TH_CHECK(reported(" mmio ", "sample=0x4000000"));
  TH_CHECK(reported(" mmio ", "sample=0xf000ffff"));
}

static void test_types_without_timestamp(void) {
  stage_dmesg(ARM_MAP("", "MMIO         ", "Conventional "));
  check_arm_map();
}

/* The timestamp's bracket is the first on the line and is not the type's. */
static void test_types_after_timestamp(void) {
  stage_dmesg(ARM_MAP(TS, "MMIO         ", "Conventional "));
  check_arm_map();
}

/* CONFIG_PRINTK_CALLER adds a second bracket before the type's. */
static void test_types_after_caller_id(void) {
  stage_dmesg(ARM_MAP(TS "[    T0] ", "MMIO         ", "Conventional "));
  check_arm_map();
}

/* Kernels before v5.10 spell the same types differently. */
static void test_types_older_spelling(void) {
  stage_dmesg(ARM_MAP(TS, "Memory Mapped I/O  ", "Conventional Memory"));
  check_arm_map();
}

static void check_x86_map(void) {
  run_capture();
  TH_CHECK(reported(" ram ", "sample=0x1000"));
  TH_CHECK(reported(" ram ", "hi=0x7fefffff"));
  TH_CHECK(reported(" mmio ", "sample=0xe0000000"));
  TH_CHECK(reported(" mmio ", "sample=0xffffffff"));
}

static void test_x86_layout(void) {
  stage_dmesg(TS "efi: mem00: [Conventional |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000000001000-0x000000000009ffff] (0MB)\n" TS
                 "efi: mem01: [Loader Data  |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000000100000-0x000000007fefffff] (2046MB)\n" TS
                 "efi: mem02: [MMIO         |RUN|  |  |  |  |  |UC] "
                 "range=[0x00000000e0000000-0x00000000efffffff] (256MB)\n" TS
                 "efi: mem03: [MMIO         |RUN|  |  |  |  |  |UC] "
                 "range=[0x00000000ffc00000-0x00000000ffffffff] (4MB)\n");
  check_x86_map();
}

/* Before v3.18 x86 gave the type as a number, and printed the map on every EFI
 * boot rather than only under efi=debug. */
static void test_x86_numeric_types(void) {
  stage_dmesg(TS "efi: mem00: type=7, attr=0xf, "
                 "range=[0x0000000000001000-0x000000000009ffff) (0MB)\n" TS
                 "efi: mem01: type=2, attr=0xf, "
                 "range=[0x0000000000100000-0x000000007fefffff) (2046MB)\n" TS
                 "efi: mem02: type=11, attr=0x8000000000000001, "
                 "range=[0x00000000e0000000-0x00000000efffffff) (256MB)\n" TS
                 "efi: mem03: type=11, attr=0x8000000000000001, "
                 "range=[0x00000000ffc00000-0x00000000ffffffff) (4MB)\n");
  check_x86_map();
}

/* An entry the kernel rejects is dropped from its map, so it says nothing. */
static void test_x86_invalid_entry_is_ignored(void) {
  stage_dmesg(TS "efi: [Firmware Bug]: Invalid EFI memory map entries:\n" TS
                 "efi: mem00: [Conventional |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000000000800-0x00000000fffff7ff] (invalid)\n" TS
                 "efi: mem00: [Conventional |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000000001000-0x000000007fefffff] (2046MB)\n");
  run_capture();
  TH_CHECK(reported(" ram ", "sample=0x1000"));
  TH_CHECK(reported(" ram ", "hi=0x7fefffff"));
}

/* A reserved or vendor-defined entry may be device memory, so it is no evidence
 * of RAM. It still counts towards the top, where too high is the safe side. */
static void test_reserved_is_not_a_ram_sample(void) {
  stage_dmesg(TS
              "efi:   0x000020000000-0x00002000ffff [Reserved     |   " ATTR TS
              "efi:   0x000040000000-0x00007fffffff [Conventional |   " ATTR TS
              "efi:   0x000090000000-0x00009000ffff [type=2147483648|" ATTR);
  run_capture();
  TH_CHECK(!reported(" ram ", "sample=0x20000000"));
  TH_CHECK(reported(" ram ", "sample=0x40000000"));
  TH_CHECK(reported(" ram ", "hi=0x9000ffff"));
}

/* A kernel started by kexec on x86 is handed only the entries the firmware
 * needs at run time. The highest of those is not the top of RAM. */
static void test_runtime_only_map_has_no_top(void) {
  stage_dmesg(TS "efi: mem00: [Boot Data    |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000000001000-0x000000000009ffff] (0MB)\n" TS
                 "efi: mem01: [Runtime Data |RUN|  |  |WB|WT|WC|UC] "
                 "range=[0x000000007f000000-0x000000007fefffff] (15MB)\n");
  run_capture();
  TH_CHECK(reported(" ram ", "sample=0x1000"));
  TH_CHECK(!reported(" ram ", "hi=0x7fefffff"));
}

/* RAM above 4 GiB, which a 32-bit build cannot hold: the entries it can read
 * end below the top, so it must give none. */
static void check_wide_top(void) {
  run_capture();
  TH_CHECK(reported(" ram ", "sample=0x40000000"));
#if ULONG_MAX > 0xfffffffful
  TH_CHECK(reported(" ram ", "hi=0x17fffffff"));
#else
  TH_CHECK(strstr(cap, "hi=") == NULL);
#endif
}

static void test_entry_wider_than_the_word(void) {
  stage_dmesg(TS
              "efi:   0x000040000000-0x00007fffffff [Conventional |   " ATTR TS
              "efi:   0x000100000000-0x00017fffffff [Conventional |   " ATTR);
  check_wide_top();
  stage_dmesg(TS "efi: mem00: [Conventional |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000040000000-0x000000007fffffff] (1024MB)\n" TS
                 "efi: mem01: [Conventional |   |  |  |WB|WT|WC|UC] "
                 "range=[0x0000000100000000-0x000000017fffffff] (2048MB)\n");
  check_wide_top();
}

/* The entry holding a copy of the kernel is not told apart from the rest: the
 * map can list more than one, and does not say which is running. */
static void test_loader_code_is_only_ram(void) {
  stage_dmesg(ARM_MAP("", "MMIO         ", "Conventional "));
  run_capture();
  TH_CHECK(strstr(cap, "0x5c2d0000") == NULL);
}

/* RAM and device memory can each begin at 0. An entry that may be a device
 * still says nothing of where RAM begins, at 0 or anywhere else. */
static void test_entry_at_zero(void) {
  stage_dmesg(TS
              "efi:   0x000000000000-0x00003fffffff [Conventional |   " ATTR TS
              "efi:   0x000040000000-0x00007fffffff [Conventional |   " ATTR);
  run_capture();
  TH_CHECK(reported(" ram ", "sample=0x0"));
  TH_CHECK(!reported(" ram ", "sample=0x40000000"));

  stage_dmesg(TS
              "efi:   0x000000000000-0x000003ffffff [MMIO         |RUN" ATTR TS
              "efi:   0x000040000000-0x00007fffffff [Conventional |   " ATTR);
  run_capture();
  TH_CHECK(reported(" mmio ", "sample=0x0"));
  TH_CHECK(reported(" ram ", "sample=0x40000000"));

  stage_dmesg(TS
              "efi:   0x000000000000-0x00000000ffff [Reserved     |   " ATTR TS
              "efi:   0x000040000000-0x00007fffffff [Conventional |   " ATTR);
  run_capture();
  TH_CHECK(!reported(" ram ", "sample=0x0"));
  TH_CHECK(reported(" ram ", "sample=0x40000000"));
}

static void test_absent_map(void) {
  stage_dmesg(TS "efi: EFI v2.70 by EDK II\n");
  run_capture();
  TH_CHECK(cap[0] == '\0');
}

int main(void) {
  th_sysroot_init("dmesg_efi_memmap");

  TEST_SUITE("test_dmesg_efi_memmap");
  BEGIN_CATEGORY("entry types");
  RUN(test_types_without_timestamp);
  RUN(test_types_after_timestamp);
  RUN(test_types_after_caller_id);
  RUN(test_types_older_spelling);
  RUN(test_x86_layout);
  RUN(test_x86_numeric_types);
  RUN(test_x86_invalid_entry_is_ignored);
  RUN(test_reserved_is_not_a_ram_sample);
  RUN(test_loader_code_is_only_ram);
  RUN(test_entry_at_zero);
  BEGIN_CATEGORY("top of RAM");
  RUN(test_runtime_only_map_has_no_top);
  RUN(test_entry_wider_than_the_word);
  BEGIN_CATEGORY("no map");
  RUN(test_absent_map);
  return TEST_DONE();
}
