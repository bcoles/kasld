// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Physical address 0 is an address. RAM begins there on many machines, and a
// reader that takes 0 to mean "nothing read" either loses what lies there or
// states the next address up in its place.
//
// Each component here reads an address out of a kernel message or a device tree
// property, and is driven over a staged KASLD_SYSROOT that puts 0 in it. Beside
// that, each is shown to state an ordinary address, and nothing where the
// source holds none. Components with a suite of their own have these cases
// there.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

/* Pull in the public API once, then neutralise the two ELF-section macros so
 * the per-component KASLD_EXPLAIN/KASLD_META definitions do not collide when
 * several components are included into this single translation unit. */
#include "../src/include/kasld/api.h"
#undef KASLD_EXPLAIN
#undef KASLD_META
#define KASLD_CAT_(a, b) a##b
#define KASLD_CAT(a, b) KASLD_CAT_(a, b)
#define KASLD_EXPLAIN(t)                                                       \
  extern char KASLD_CAT(kasld_explain_unused_, __COUNTER__)[]
#define KASLD_META(t) extern char KASLD_CAT(kasld_meta_unused_, __COUNTER__)[]

int fake_numa_main(void);
int ignored_range_main(void);
int node_ranges_main(void);
int idmap_main(void);
int node_data_main(void);
int uefi_mmap_main(void);

/* Each log reader names its callback on_match. */
#define main fake_numa_main
#define on_match fake_numa_on_match
#include "../src/components/dmesg_fake_numa_init.c"
#undef main
#undef on_match

#define main ignored_range_main
#define on_match ignored_range_on_match
#include "../src/components/dmesg_early_init_dt_add_memory_arch.c"
#undef main
#undef on_match

#define main node_ranges_main
#include "../src/components/dmesg_free_area_init_node.c"
#undef main

#define main idmap_main
#define on_match idmap_on_match
#include "../src/components/dmesg_mmu_idmap.c"
#undef main
#undef on_match

#define main node_data_main
#define on_match node_data_on_match
#include "../src/components/dmesg_node_data.c"
#undef main
#undef on_match

#define main uefi_mmap_main
#include "../src/components/sysfs_devicetree_uefi_mmap.c"
#undef main

#if defined(__i386__) || defined(__x86_64__) || defined(__amd64__)
#define HAVE_RAMDISK 1
int ramdisk_main(void);
#define main ramdisk_main
#define on_match ramdisk_on_match
#include "../src/components/dmesg_ramdisk.c"
#undef main
#undef on_match
#endif

#if defined(__riscv) || defined(__riscv__)
#define HAVE_OPENSBI 1
int opensbi_main(void);
#define main opensbi_main
#define on_match opensbi_on_match
#define needle opensbi_needle
#include "../src/components/dmesg_reserved_mem_opensbi.c"
#undef main
#undef on_match
#undef needle
#endif

#include "test_harness.h"
#include "test_sysroot.h"

#include "test_component.h"

/* Stage `log` as the kernel log and run a component over it. */
static void run_log(int (*component)(void), const char *log) {
  int rc;
  th_sysroot_write("/var/log/dmesg", log);
  TH_RUN_COMPONENT(rc, component());
  TH_CHECK(rc == 0);
}

static int stated(const char *record) { return strstr(th_cap, record) != NULL; }

static void test_fake_numa_node(void) {
  run_log(fake_numa_main, "NUMA: Faking a node at [mem "
                          "0x0000000000000000-0x000000003fffffff]\n");
  TH_CHECK(stated("P ram pos=base conf=parsed lo=0x0\n"));
  run_log(fake_numa_main, "NUMA: Faking a node at [mem "
                          "0x0000000040000000-0x000000007fffffff]\n");
  TH_CHECK(stated("P ram pos=base conf=parsed lo=0x40000000\n"));
  run_log(fake_numa_main, "NUMA: disabled\n");
  TH_CHECK(th_cap[0] == '\0');
}

/* The second figure is the one read: where the range left out of RAM ends. */
static void test_ignored_range(void) {
  run_log(ignored_range_main, "OF: fdt: Ignoring memory range 0x0 - 0x0\n");
  TH_CHECK(stated("P ram pos=base conf=heuristic lo=0x0\n"));
  run_log(ignored_range_main,
          "OF: fdt: Ignoring memory range 0x40000000 - 0x40200000\n");
  TH_CHECK(stated("P ram pos=base conf=heuristic lo=0x40200000\n"));
  run_log(ignored_range_main, "OF: fdt: Machine model: none\n");
  TH_CHECK(th_cap[0] == '\0');
}

/* The lowest of several, whichever order they are printed in. */
static void test_node_ranges(void) {
  static const char *const logs[] = {
      "Initmem setup node 0 [mem 0x0000000000000000-0x000000001fffffff]\n"
      "Initmem setup node 1 [mem 0x0000000040000000-0x000000005fffffff]\n",
      "Initmem setup node 1 [mem 0x0000000040000000-0x000000005fffffff]\n"
      "Initmem setup node 0 [mem 0x0000000000000000-0x000000001fffffff]\n",
  };
  for (size_t i = 0; i < sizeof(logs) / sizeof(logs[0]); i++) {
    run_log(node_ranges_main, logs[i]);
    TH_CHECK(stated("P ram pos=interior conf=parsed sample=0x0\n"));
    TH_CHECK(stated("P ram pos=top conf=parsed hi=0x5fffffff\n"));
  }
  run_log(node_ranges_main, "Zone ranges:\n");
  TH_CHECK(th_cap[0] == '\0');
}

static void test_identity_map(void) {
  run_log(idmap_main, "Setting up static identity map for 0x0 - 0x60\n");
  TH_CHECK(th_cap_field_is("sample", 0));
  run_log(idmap_main,
          "Setting up static identity map for 0x40100000 - 0x40100060\n");
  TH_CHECK(th_cap_field_is("sample", 0x40100000ul));
  run_log(idmap_main, "CPU: Testing write buffer coherency: ok\n");
  TH_CHECK(th_cap[0] == '\0');
}

static void test_node_data(void) {
  run_log(node_data_main,
          "NODE_DATA(0) allocated [mem 0x00000000-0x00001fff]\n");
  TH_CHECK(th_cap_field_is("sample", 0x1ffful));
  run_log(node_data_main,
          "NODE_DATA(0) allocated [mem 0x3ffd5000-0x3fffffff]\n");
  TH_CHECK(th_cap_field_is("sample", 0x3ffffffful));
  /* An end below the start describes no range. */
  run_log(node_data_main,
          "NODE_DATA(0) allocated [mem 0x3ffd5000-0x00000000]\n");
  TH_CHECK(th_cap[0] == '\0');
}

static void test_uefi_memory_map(void) {
  static const char prop[] =
      "/sys/firmware/devicetree/base/chosen/linux,uefi-mmap-start";
  unsigned char cell[8] = {0};
  int rc;

  th_sysroot_write_n(prop, cell, sizeof(cell));
  TH_RUN_COMPONENT(rc, uefi_mmap_main());
  TH_CHECK(rc == 0 && th_cap_field_is("sample", 0));

  cell[4] = 0x40; /* 0x40000000, big-endian */
  th_sysroot_write_n(prop, cell, sizeof(cell));
  TH_RUN_COMPONENT(rc, uefi_mmap_main());
  TH_CHECK(rc == 0 && th_cap_field_is("sample", 0x40000000ul));
}

#ifdef HAVE_RAMDISK
static void test_ramdisk(void) {
  run_log(ramdisk_main, "RAMDISK: [mem 0x00000000-0x00ffffff]\n");
  TH_CHECK(stated("P initrd pos=interior conf=parsed sample=0x0\n"));
  /* A move states both ranges, and the second is where it went. */
  run_log(ramdisk_main, "Move RAMDISK from [mem 0x7e000000-0x7effffff] to "
                        "[mem 0x36000000-0x36ffffff]\n");
  TH_CHECK(stated("P initrd pos=interior conf=parsed sample=0x36000000\n"));
  run_log(ramdisk_main, "RAMDISK: none\n");
  TH_CHECK(th_cap[0] == '\0');
}
#endif

#ifdef HAVE_OPENSBI
/* RAM and the firmware's reservation both begin at 0 on some boards. */
static void test_opensbi_reservation(void) {
  run_log(opensbi_main, "OF: reserved mem: initialized node mmode_resv0@0\n");
  TH_CHECK(stated("P dram_carveout pos=interior conf=parsed sample=0x0\n"));
  TH_CHECK(th_cap_field_is("sample", (unsigned long)RISCV_PHYS_LOAD_OFFSET));
  run_log(opensbi_main,
          "OF: reserved mem: initialized node mmode_resv0@80000000\n");
  TH_CHECK(
      stated("P dram_carveout pos=interior conf=parsed sample=0x80000000\n"));
  run_log(opensbi_main, "OF: reserved mem: initialized node linux,cma\n");
  TH_CHECK(th_cap[0] == '\0');
}
#endif

/* The tracker several readers share. 0 counts at either edge, and an edge not
 * read stays apart from one read as 0. */
static void test_shared_range(void) {
  struct addr_range r = {0};
  TH_CHECK(!r.has_lo && !r.has_hi);
  addr_range_raise(&r, 0);
  TH_CHECK(!r.has_lo && r.has_hi && r.hi == 0);
  addr_range_lower(&r, 0x2000);
  TH_CHECK(r.has_lo && r.lo == 0x2000);
  addr_range_add(&r, 0, 0x1000);
  TH_CHECK(r.lo == 0 && r.hi == 0x1000);
  addr_range_add(&r, 0x3000, 0x4000);
  TH_CHECK(r.lo == 0 && r.hi == 0x4000);
}

int main(void) {
  th_sysroot_init("zero_address");

  TEST_SUITE("test_zero_address");
  BEGIN_CATEGORY("shared range");
  RUN(test_shared_range);
  BEGIN_CATEGORY("kernel log");
  RUN(test_fake_numa_node);
  RUN(test_ignored_range);
  RUN(test_node_ranges);
  RUN(test_identity_map);
  RUN(test_node_data);
#ifdef HAVE_RAMDISK
  RUN(test_ramdisk);
#endif
#ifdef HAVE_OPENSBI
  RUN(test_opensbi_reservation);
#endif
  BEGIN_CATEGORY("device tree");
  RUN(test_uefi_memory_map);
  return TEST_DONE();
}
