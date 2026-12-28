// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Covering-completeness test for sysfs_devicetree_memory. The component is
// #included with its main renamed and driven over a staged KASLD_SYSROOT
// device tree (binary #address-cells / #size-cells / memory@*/reg blobs).
//
// The behaviour under test: the /memory nodes are treated as the COMPLETE RAM
// map, so a possibly-truncated read must not fabricate a covering.
//   - a complete small map emits the RAM hull (base + top) and per-region
//     extents for the gap carver;
//   - a reg that fills the read buffer may be clipped mid-property, so the
//     whole map is withheld (no base/top/extents) rather than fake a gap past
//     the last bank seen;
//   - a reg that cannot be read withholds it for the same reason;
//   - more than 64 banks read in full is not truncation but exceeds the extent
//     buffer, so it falls back to the hull bounds alone (no gap covering);
//   - on an EFI boot, or where that cannot be told, nothing is stated: the
//     kernel took its RAM from the EFI map. On loongarch64 that is every boot.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* A path the caller may not reach. The system answers from the running user's
 * own rights, and root is refused nothing, so the refusal is supplied here: any
 * path containing `deny_path` is denied. */
static const char *deny_path;
static int test_access(const char *path, int mode) {
  if (deny_path && strstr(path, deny_path)) {
    errno = EACCES;
    return -1;
  }
  return access(path, mode);
}
static FILE *test_fopen(const char *path, const char *mode) {
  if (deny_path && strstr(path, deny_path)) {
    errno = EACCES;
    return NULL;
  }
  return fopen(path, mode);
}
#define access test_access
#define fopen test_fopen

int sysfs_devicetree_memory_main(void);
#define main sysfs_devicetree_memory_main
#include "../src/components/sysfs_devicetree_memory.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_base[400]; /* <root>/sys/firmware/devicetree/base */
static char cap[16384];
static int exit_code;

static void mkdirs(const char *path) {
  char tmp[512];
  snprintf(tmp, sizeof(tmp), "%s", path);
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      mkdir(tmp, 0755);
      *p = '/';
    }
  }
  mkdir(tmp, 0755);
}

static void write_bytes(const char *path, const unsigned char *b, size_t n) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  TH_CHECK(fd >= 0);
  TH_CHECK(write(fd, b, n) == (ssize_t)n);
  close(fd);
}

/* Big-endian encode `v` into `cells` 4-byte words at p. */
static void wr_be(unsigned char *p, unsigned long long v, int cells) {
  int bytes = cells * 4;
  for (int i = 0; i < bytes; i++)
    p[bytes - 1 - i] = (unsigned char)((v >> (8 * i)) & 0xff);
}

static void write_cell(const char *rel, unsigned long v) {
  char path[512];
  unsigned char b[4];
  wr_be(b, v, 1);
  snprintf(path, sizeof(path), "%s/%s", g_base, rel);
  write_bytes(path, b, 4);
}

/* Create <base>/<node>/reg holding `nbanks` (base,size) pairs, each starting at
 * start + i*stride with the given size (2 address cells + 2 size cells). */
static void write_memory_node(const char *node, int nbanks,
                              unsigned long long start,
                              unsigned long long stride,
                              unsigned long long size) {
  char dir[512], path[600];
  snprintf(dir, sizeof(dir), "%s/%s", g_base, node);
  mkdirs(dir);
  size_t entry = 16; /* (2+2) cells * 4 */
  size_t n = (size_t)nbanks * entry;
  unsigned char *buf = malloc(n);
  TH_CHECK(buf);
  for (int i = 0; i < nbanks; i++) {
    wr_be(buf + (size_t)i * entry, start + (unsigned long long)i * stride, 2);
    wr_be(buf + (size_t)i * entry + 8, size, 2);
  }
  snprintf(path, sizeof(path), "%s/reg", dir);
  write_bytes(path, buf, n);
  free(buf);
}

static void rm_memory_node(const char *node) {
  char path[600], dir[512];
  snprintf(path, sizeof(path), "%s/%s/reg", g_base, node);
  unlink(path);
  snprintf(dir, sizeof(dir), "%s/%s", g_base, node);
  rmdir(dir);
}

static void run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_dtm_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  exit_code = sysfs_devicetree_memory_main();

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

/* One complete bank, which every case below would state but for the boot. */
static void run_with_one_bank(void) {
  write_memory_node("memory@0", 1, 0x40000000ull, 0, 0x20000000ull);
  run_capture();
  rm_memory_node("memory@0");
}

static void check_nothing_stated(void) {
  TH_CHECK(strstr(cap, "ram pos=") == NULL);
}

#if defined(__loongarch__)

/* The kernel fills its RAM list from the EFI map on every boot and adds the
 * nodes to it, so they are never the whole of it. */
static void test_never_states_the_nodes(void) {
  run_with_one_bank();
  check_nothing_stated();
  TH_CHECK(exit_code == KASLD_EXIT_UNAVAILABLE);
}

#else

/* Each sign of an EFI boot silences the component on its own, and removing it
 * brings the map back. */
static void test_efi_boot_states_nothing(void) {
  static const char *const signs[] = {
      "/sys/firmware/efi/systab",
      "/sys/firmware/devicetree/base/chosen/linux,uefi-system-table",
      "/proc/device-tree/chosen/linux,uefi-system-table",
  };
  for (size_t i = 0; i < sizeof(signs) / sizeof(signs[0]); i++) {
    th_sysroot_write(signs[i], "x");
    run_with_one_bank();
    check_nothing_stated();
    TH_CHECK(exit_code == KASLD_EXIT_UNAVAILABLE);

    char dir[TH_SYSROOT_MAX];
    th_sysroot_rm(signs[i]);
    th_sysroot_stage_path(signs[i], dir, sizeof(dir));
    *strrchr(dir, '/') = '\0';
    TH_CHECK(rmdir(dir) == 0);
    run_with_one_bank();
    TH_CHECK(strstr(cap, "ram pos=base") != NULL);
    TH_CHECK(exit_code == 0);
  }
}

/* Where the signs cannot be looked for, the boot may have been an EFI one. */
static void test_undeterminable_boot_states_nothing(void) {
  deny_path = "/sys/firmware/efi";
  run_with_one_bank();
  deny_path = NULL;
  check_nothing_stated();
  TH_CHECK(exit_code == KASLD_EXIT_NOPERM);
}

/* A complete two-bank map: emits the RAM hull (base + top) and per-region
 * extents for the gap carver. */
static void test_complete_map_emits_hull_and_extents(void) {
  write_memory_node("memory@0", 1, 0x40000000ull, 0, 0x20000000ull);
  write_memory_node("memory@1", 1, 0x80000000ull, 0, 0x20000000ull);
  run_capture();
  rm_memory_node("memory@0");
  rm_memory_node("memory@1");

  /* Both edges known → a single bounded range (pos=base carrying lo and hi). */
  TH_CHECK(
      strstr(cap, "ram pos=base conf=parsed lo=0x40000000 hi=0x9fffffff") !=
      NULL);
  TH_CHECK(strstr(cap, "ram pos=extent") != NULL);
}

/* A reg that fills the read buffer (>= 1024 bytes) may be clipped, so the whole
 * map is withheld — no hull, no extents. 65 banks * 16 = 1040 bytes. */
static void test_truncated_reg_withholds_map(void) {
  write_memory_node("memory@0", 65, 0x40000000ull, 0x100000ull, 0x80000ull);
  run_capture();
  rm_memory_node("memory@0");

  TH_CHECK(strstr(cap, "ram pos=base") == NULL);
  TH_CHECK(strstr(cap, "ram pos=top") == NULL);
  TH_CHECK(strstr(cap, "ram pos=extent") == NULL);
}

/* A reg that is there and cannot be read hides RAM the kernel was given, below,
 * above or between the banks that did read, so the whole map is withheld. */
static void test_unreadable_node_withholds_map(void) {
  write_memory_node("memory@0", 1, 0x40000000ull, 0, 0x20000000ull);
  write_memory_node("memory@1", 1, 0x80000000ull, 0, 0x20000000ull);
  deny_path = "/memory@1/reg";
  run_capture();
  deny_path = NULL;
  rm_memory_node("memory@1");
  check_nothing_stated();
  TH_CHECK(exit_code == KASLD_EXIT_NOPERM);

  /* A node with no reg gives the kernel no RAM, so nothing is hidden. */
  char dir[512];
  snprintf(dir, sizeof(dir), "%s/memory@1", g_base);
  mkdirs(dir);
  run_capture();
  rmdir(dir);
  rm_memory_node("memory@0");
  TH_CHECK(strstr(cap, "lo=0x40000000 hi=0x5fffffff") != NULL);
  TH_CHECK(exit_code == 0);
}

/* More than 64 banks, each node read in full (no truncation): the extent buffer
 * overflows, so the covering is dropped but the hull stays (sound
 * floor/ceiling, since every node was read completely). Two nodes of 40 banks =
 * 80 total. */
static void test_overflow_emits_hull_only(void) {
  write_memory_node("memory@0", 40, 0x40000000ull, 0x100000ull, 0x80000ull);
  write_memory_node("memory@1", 40, 0x50000000ull, 0x100000ull, 0x80000ull);
  run_capture();
  rm_memory_node("memory@0");
  rm_memory_node("memory@1");

  /* Hull only, as a bounded range (pos=base with both edges); no covering. */
  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x40000000 hi=") != NULL);
  TH_CHECK(strstr(cap, "ram pos=extent") == NULL);
}

/* A bank based above every address this build's word holds. The representable
 * banks all lie below it, so the hull base stays exact while its top and the
 * gap covering would both understate, and the base is published alone. A build
 * whose word does hold the value has nothing to refuse and emits the complete
 * map, which is what the other half asserts -- the refusal itself only ever
 * executes on a 32-bit target. */
static void test_unrepresentable_bank_publishes_base_only(void) {
  write_memory_node("memory@0", 1, 0x40000000ull, 0, 0x20000000ull);
  write_memory_node("memory@1", 1, 0x120000000ull, 0, 0x10000000ull);
  run_capture();
  rm_memory_node("memory@0");
  rm_memory_node("memory@1");

  if (sizeof(unsigned long) == 4) {
    TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x40000000") != NULL);
    TH_CHECK(strstr(cap, "lo=0x40000000 hi=") == NULL);
    TH_CHECK(strstr(cap, "ram pos=extent") == NULL);
  } else {
    TH_CHECK(strstr(cap, "lo=0x40000000 hi=0x12fffffff") != NULL);
    TH_CHECK(strstr(cap, "ram pos=extent") != NULL);
  }
}

/* A bank that starts within this build's word and ends past it. Its end wraps
 * to an address below the bank, and the smaller bank beside it would then pass
 * for the top of RAM. The sizes follow the word, so every target runs this
 * case. */
static void test_bank_ending_past_the_word_publishes_base_only(void) {
  const unsigned long quarter = ~0ul / 4 + 1;
  char base[64];
  snprintf(base, sizeof(base), "ram pos=base conf=parsed lo=0x%lx", quarter);

  write_memory_node("memory@0", 1, quarter, 0, 0x10000000ull);
  write_memory_node("memory@1", 1, quarter * 2, 0, quarter * 3);
  run_capture();
  rm_memory_node("memory@1");
  TH_CHECK(strstr(cap, base) != NULL);
  TH_CHECK(strstr(cap, " hi=") == NULL);
  TH_CHECK(strstr(cap, "ram pos=extent") == NULL);

  /* Alone, it still says where RAM starts. */
  write_memory_node("memory@0", 1, quarter, 0, quarter * 3 + 0x1000);
  run_capture();
  rm_memory_node("memory@0");
  TH_CHECK(strstr(cap, base) != NULL);
  TH_CHECK(strstr(cap, " hi=") == NULL);
}

/* The same where the size itself is wider than a 32-bit word. */
static void test_bank_size_wider_than_the_word(void) {
  write_memory_node("memory@0", 1, 0x40000000ull, 0, 0x100000000ull);
  run_capture();
  rm_memory_node("memory@0");

  TH_CHECK(strstr(cap, "ram pos=base conf=parsed lo=0x40000000") != NULL);
  if (sizeof(unsigned long) == 4)
    TH_CHECK(strstr(cap, " hi=") == NULL);
  else
    TH_CHECK(strstr(cap, "lo=0x40000000 hi=0x13fffffff") != NULL);
}

#endif

int main(void) {
  th_sysroot_init("sysfs_devicetree_memory");
  /* stage_path makes the parents; the base node itself is a directory. */
  th_sysroot_stage_path("/sys/firmware/devicetree/base", g_base,
                        sizeof(g_base));
  mkdirs(g_base);

  /* 2 address cells + 2 size cells (typical 64-bit DT). */
  write_cell("#address-cells", 2);
  write_cell("#size-cells", 2);

  TEST_SUITE("test_sysfs_devicetree_memory");
  BEGIN_CATEGORY("device-tree RAM map covering completeness");
#if defined(__loongarch__)
  RUN(test_never_states_the_nodes);
#else
  RUN(test_efi_boot_states_nothing);
  RUN(test_undeterminable_boot_states_nothing);
  RUN(test_complete_map_emits_hull_and_extents);
  RUN(test_truncated_reg_withholds_map);
  RUN(test_unreadable_node_withholds_map);
  RUN(test_overflow_emits_hull_only);
  RUN(test_unrepresentable_bank_publishes_base_only);
  RUN(test_bank_ending_past_the_word_publishes_base_only);
  RUN(test_bank_size_wider_than_the_word);
#endif
  return TEST_DONE();
}
