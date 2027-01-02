// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parser unit tests for the sysfs / ACPI / device-tree leak components. Each
// component is #included with its main() (and its static read_file_line, where
// present) renamed so the parser is in scope, then driven over a staged
// KASLD_SYSROOT tree of hand-built fixture files. The fixtures reproduce the
// exact text/byte format the kernel exposes for each interface, so a test
// failing here means the parser no longer matches the kernel ABI it targets:
//
//   acpi_mrrm                 /sys/firmware/acpi/memory_ranges/rangeN/base
//   sysfs_cbmem_address       /sys/bus/coreboot/devices/cbmem-*/address
//   sysfs_cxl_region          /sys/bus/cxl/devices/regionN/resource
//   sysfs_qcom_rmtfs_mem      /sys/class/rmtfs/qcom_rmtfs_memN/phys_addr
//   sysfs_iommu_reserved_..   /sys/kernel/iommu_groups/N/reserved_regions
//   sysfs_efi_runtime_map     /sys/firmware/efi/runtime-map/N/{virt,phys}_addr
//   sysfs_devicetree_elf..    /sys/firmware/devicetree/base/chosen/...
//   efi_present               /sys/firmware/efi, .../chosen/linux,uefi-*
//
// The components route their directory and file reads through the KASLD_SYSROOT
// wrappers, so the fixture tree is read in place of the live system. Each
// parser's main() is captured on stdout (the wire channel) and the emitted
// P/V record is checked.
//
// An address above 4 GiB is stated by a 64-bit build only. A 32-bit one cannot
// hold it, and its low half is the address of something else, so each reader
// of physical addresses is also given one of those.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#include <errno.h>
#include <string.h>
#include <unistd.h>

/* A path the caller may not reach. access() answers from the running user's own
 * rights, and root is refused nothing, so the refusal is supplied here: any
 * path containing `deny_path` is denied. */
static const char *deny_path;
static int test_access(const char *path, int mode) {
  if (deny_path && strstr(path, deny_path)) {
    errno = EACCES;
    return -1;
  }
  return access(path, mode);
}
#define access test_access

/* Pull in the public API once, then neutralise the two ELF-section macros so
 * the per-component KASLD_EXPLAIN/KASLD_META definitions do not collide when
 * several components are included into this single translation unit. */
#include "../src/include/kasld/api.h"
#undef KASLD_EXPLAIN
#undef KASLD_META
/* Expand to a uniquely-named file-scope declaration (not a definition) so
 * several components coexist in one TU without colliding ELF-section arrays or
 * redundant redeclarations, and the trailing ';' after each KASLD_EXPLAIN(...)
 * / KASLD_META(...) is absorbed. __COUNTER__ makes every name distinct. */
#define KASLD_CAT_(a, b) a##b
#define KASLD_CAT(a, b) KASLD_CAT_(a, b)
#define KASLD_EXPLAIN(t)                                                       \
  extern char KASLD_CAT(kasld_explain_unused_, __COUNTER__)[]
#define KASLD_META(t) extern char KASLD_CAT(kasld_meta_unused_, __COUNTER__)[]

/* Forward declarations for the renamed component entry points (avoids
 * -Wmissing-prototypes; the includes below define them). */
int efi_main(void);
int acpi_main(void);
int cbmem_main(void);
int cxl_main(void);
int qcom_main(void);
int iommu_main(void);
int dt_main(void);
int nd_main(void);
int uio_main(void);
int iscsi_main(void);
int mmio_main(int argc, char **argv); /* this one parses CLI; see mmio_run() */
int pci_main(void);
int printk_main(int argc, char **argv); /* parses CLI; see printk_run() */
int rm_main(void); /* reserved-memory; (void) main, called directly */
int efi_present_main(void);

#define main efi_main
#define read_file_line efi_read_file_line
#include "../src/components/sysfs_efi_runtime_map.c"
#undef read_file_line
#undef main

#define main efi_present_main
#include "../src/components/efi_present.c"
#undef main

#define main acpi_main
#define read_file_line acpi_read_file_line
#include "../src/components/acpi_mrrm.c"
#undef read_file_line
#undef main

#define main cbmem_main
#define read_file_line cbmem_read_file_line
#include "../src/components/sysfs_cbmem_address.c"
#undef read_file_line
#undef main

#define main cxl_main
#define read_file_line cxl_read_file_line
#include "../src/components/sysfs_cxl_region.c"
#undef read_file_line
#undef main

#define main qcom_main
#define read_file_line qcom_read_file_line
#include "../src/components/sysfs_qcom_rmtfs_mem.c"
#undef read_file_line
#undef main

#define main iommu_main
#include "../src/components/sysfs_iommu_reserved_regions.c"
#undef main

#define main dt_main
#include "../src/components/sysfs_devicetree_elfcorehdr.c"
#undef main

#define main nd_main
#include "../src/components/sysfs_nd_region.c"
#undef main

#define main uio_main
#define read_file_line uio_read_file_line
#include "../src/components/sysfs_uio_map.c"
#undef read_file_line
#undef main

#define main iscsi_main
#include "../src/components/sysfs_iscsi_transport_handle.c"
#undef main

#define main mmio_main
#include "../src/components/sysfs_devicetree_mmio.c"
#undef main

#define main printk_main
#include "../src/components/tracefs_printk_formats.c"
#undef main

#define main pci_main
#include "../src/components/sysfs_pci_resource.c"
#undef main

/* reserved_memory shares read_be32/read_cells names with the mmio component
 * already in this TU; rename on include to avoid static-symbol collisions. */
#define main rm_main
#define read_be32 rm_read_be32
#define read_cells rm_read_cells
#define read_binary rm_read_binary
#include "../src/components/sysfs_devicetree_reserved_memory.c"
#undef read_binary
#undef read_cells
#undef read_be32
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Write `len` bytes to the sysroot-relative path. */
static void stage(const char *rel, const void *data, size_t len) {
  th_sysroot_write_n(rel, data, len);
}

static void stage_text(const char *rel, const char *text) {
  stage(rel, text, strlen(text));
}

static void put_be64(unsigned char *p, uint64_t v) {
  for (int i = 0; i < 8; i++)
    p[i] = (unsigned char)(v >> (56 - 8 * i));
}

/* Stage a device-tree property holding `n` big-endian 32-bit cells. */
static void stage_cells(const char *rel, const uint32_t *cells, int n) {
  unsigned char b[64];
  TH_CHECK(n * 4 <= (int)sizeof(b));
  for (int i = 0; i < n; i++) {
    b[i * 4 + 0] = (unsigned char)(cells[i] >> 24);
    b[i * 4 + 1] = (unsigned char)(cells[i] >> 16);
    b[i * 4 + 2] = (unsigned char)(cells[i] >> 8);
    b[i * 4 + 3] = (unsigned char)(cells[i]);
  }
  stage(rel, b, (size_t)n * 4);
}

/* mmio_main parses CLI (-v etc.); the harness invokes parsers as fn(void), so
 * wrap it with a safe argv (argc=1 => no option parsing). */
static int mmio_run(void) {
  char arg0[] = "sysfs_devicetree_mmio";
  char *av[] = {arg0, NULL};
  return mmio_main(1, av);
}

static int printk_run(void) {
  char arg0[] = "tracefs_printk_formats";
  char *av[] = {arg0, NULL};
  return printk_main(1, av);
}

/* Run a renamed component main(), capturing its stdout (the wire channel) into
 * `cap`. Diagnostics go to stderr and are left alone. */
static char cap[16384];
static void run_capture(int (*fn)(void)) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_parser_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  /* Silence the component's stderr diagnostics (kasld_info / kasld_err /
   * kasld_found) so they do not bleed into the test harness output. */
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

/* `record` states an address above 4 GiB, and `source` names what it was read
 * from. A build whose word is too narrow for the address says nothing about
 * that source. */
static void check_above_4g(const char *source, const char *record) {
  if (sizeof(unsigned long) > 4)
    TH_CHECK(strstr(cap, record) != NULL);
  else
    TH_CHECK(strstr(cap, source) == NULL);
}

/* --- ACPI MRRM: base is "0x%llx" text. MRRM ranges are addressable system
 * memory (the image can live there), so they are a RAM landmark, never a
 * forbidden region. ------------------------------------------------------- */
static void test_acpi_mrrm_base(void) {
  stage_text("/sys/firmware/acpi/memory_ranges/range0/base", "0x40000000\n");
  stage_text("/sys/firmware/acpi/memory_ranges/range1/base", "0x150000000\n");
  stage_text("/sys/firmware/acpi/memory_ranges/range2/base", "0x0\n");
  run_capture(acpi_main);
  TH_CHECK(strstr(cap, "P ram:range2 pos=interior conf=parsed sample=0x0\n") !=
           NULL);
  TH_CHECK(strstr(cap, "P ram:range0 pos=interior conf=parsed "
                       "sample=0x40000000\n") != NULL);
  check_above_4g("range1", "P ram:range1 pos=interior conf=parsed "
                           "sample=0x150000000\n");
}

/* --- coreboot CBMEM: address + sibling size ("0x%llx") -> reserved range. */
static void test_cbmem_address(void) {
  stage_text("/sys/bus/coreboot/devices/cbmem-00000abc/address",
             "0x7f000000\n");
  stage_text("/sys/bus/coreboot/devices/cbmem-00000abc/size", "0x10000\n");
  stage_text("/sys/bus/coreboot/devices/cbmem-00000def/address",
             "0x17f000000\n");
  stage_text("/sys/bus/coreboot/devices/cbmem-00000def/size", "0x10000\n");
  /* Starts below 4 GiB and ends above it: a 32-bit build states the start. */
  stage_text("/sys/bus/coreboot/devices/cbmem-00000fed/address",
             "0xffff0000\n");
  stage_text("/sys/bus/coreboot/devices/cbmem-00000fed/size", "0x20000\n");
  stage_text("/sys/bus/coreboot/devices/cbmem-00000000/address", "0x0\n");
  stage_text("/sys/bus/coreboot/devices/cbmem-00000000/size", "0x1000\n");
  run_capture(cbmem_main);
  TH_CHECK(strstr(cap, "dram_carveout:cbmem-00000000 pos=base conf=parsed "
                       "lo=0x0 hi=0xfff\n") != NULL);
  TH_CHECK(strstr(cap, "dram_carveout:cbmem-00000abc pos=base conf=parsed "
                       "lo=0x7f000000 hi=0x7f00ffff\n") != NULL);
  check_above_4g("cbmem-00000def",
                 "dram_carveout:cbmem-00000def pos=base conf=parsed "
                 "lo=0x17f000000 hi=0x17f00ffff\n");
  TH_CHECK(strstr(cap, sizeof(unsigned long) > 4
                           ? "cbmem-00000fed pos=base conf=parsed "
                             "lo=0xffff0000 hi=0x10000ffff\n"
                           : "cbmem-00000fed pos=interior conf=parsed "
                             "sample=0xffff0000\n") != NULL);
}

/* --- CXL region: resource + sibling size ("%#llx") -> pmem range; -1 means
 * unallocated and is skipped. ------------------------------------------------
 */
static void test_cxl_region(void) {
  stage_text("/sys/bus/cxl/devices/region0/resource", "0x40000000\n");
  stage_text("/sys/bus/cxl/devices/region0/size", "0x40000000\n");
  stage_text("/sys/bus/cxl/devices/region2/resource", "0x150000000\n");
  stage_text("/sys/bus/cxl/devices/region2/size", "0x10000000\n");
  /* An unallocated region reports 0xff..ff and must be skipped. */
  stage_text("/sys/bus/cxl/devices/region1/resource", "0xffffffffffffffff\n");
  /* 0 does not mean that. */
  stage_text("/sys/bus/cxl/devices/region3/resource", "0x0\n");
  stage_text("/sys/bus/cxl/devices/region3/size", "0x10000000\n");
  run_capture(cxl_main);
  TH_CHECK(strstr(cap, "pmem:region3 pos=base conf=parsed lo=0x0 "
                       "hi=0xfffffff\n") != NULL);
  TH_CHECK(strstr(cap, "pmem:region0 pos=base conf=parsed lo=0x40000000 "
                       "hi=0x7fffffff\n") != NULL);
  check_above_4g("region2", "pmem:region2 pos=base conf=parsed lo=0x150000000 "
                            "hi=0x15fffffff\n");
  TH_CHECK(strstr(cap, "region1") == NULL);
}

/* --- Qualcomm RMTFS: phys_addr + sibling size ("%pa" = "0x%llx") -> reserved
 * range; a region with no size attribute falls back to a base-only sample. --
 */
static void test_qcom_rmtfs(void) {
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem0/phys_addr", "0x9c800000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem0/size", "0x200000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem1/phys_addr", "0x9d000000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem2/phys_addr", "0x19c800000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem2/size", "0x200000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem3/phys_addr", "0x19d000000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem4/phys_addr", "0x00000000\n");
  stage_text("/sys/class/rmtfs/qcom_rmtfs_mem4/size", "0x200000\n");
  run_capture(qcom_main);
  TH_CHECK(strstr(cap, "dram_carveout:qcom_rmtfs_mem4 pos=base conf=parsed "
                       "lo=0x0 hi=0x1fffff\n") != NULL);
  TH_CHECK(strstr(cap, "dram_carveout:qcom_rmtfs_mem0 pos=base conf=parsed "
                       "lo=0x9c800000 hi=0x9c9fffff\n") != NULL);
  /* no size sibling -> base-only sample */
  TH_CHECK(strstr(cap, "dram_carveout:qcom_rmtfs_mem1 pos=interior conf=parsed "
                       "sample=0x9d000000\n") != NULL);
  check_above_4g("qcom_rmtfs_mem2",
                 "dram_carveout:qcom_rmtfs_mem2 pos=base conf=parsed "
                 "lo=0x19c800000 hi=0x19c9fffff\n");
  check_above_4g("qcom_rmtfs_mem3",
                 "dram_carveout:qcom_rmtfs_mem3 pos=interior conf=parsed "
                 "sample=0x19d000000\n");
}

/* --- IOMMU reserved_regions: "0x%016llx 0x%016llx <type>" lines.
 * "msi" entries are skipped by type (even at a DRAM address); a "reserved"
 * entry in plausible DRAM is emitted as a single bounded range over its whole
 * contiguous span (each line is one fully-reserved region). --------------- */
static void test_iommu_reserved_regions(void) {
  stage_text("/sys/kernel/iommu_groups/0/reserved_regions",
             "0x0000000080000000 0x000000008000ffff msi\n"
             "0x0000000090000000 0x000000009000ffff reserved\n");
  stage_text("/sys/kernel/iommu_groups/1/reserved_regions",
             "0x00000001a0000000 0x00000001a000ffff reserved\n");
  /* Starts below 4 GiB and ends above it: a 32-bit build states the start. */
  stage_text("/sys/kernel/iommu_groups/2/reserved_regions",
             "0x00000000b0000000 0x00000001b000ffff direct\n");
  run_capture(iommu_main);
  /* the reserved range is emitted as one bounded range [start, end], not two
   * disconnected interior points */
  TH_CHECK(strstr(cap, "P dram_carveout:0 pos=base conf=parsed lo=0x90000000 "
                       "hi=0x9000ffff\n") != NULL);
  /* the msi range is skipped despite its DRAM address */
  TH_CHECK(strstr(cap, "0x80000000") == NULL);
  check_above_4g("dram_carveout:1 ",
                 "P dram_carveout:1 pos=base conf=parsed lo=0x1a0000000 "
                 "hi=0x1a000ffff\n");
  TH_CHECK(strstr(cap, sizeof(unsigned long) > 4
                           ? "P dram_carveout:2 pos=base conf=parsed "
                             "lo=0xb0000000 hi=0x1b000ffff\n"
                           : "P dram_carveout:2 pos=interior conf=parsed "
                             "sample=0xb0000000\n") != NULL);
}

/* --- device-tree elfcorehdr: two big-endian u64 (address, size) --------- */
static void test_devicetree_elfcorehdr(void) {
  unsigned char blob[16];
  put_be64(blob + 0, 0x90000000ULL); /* address */
  put_be64(blob + 8, 0x10000ULL);    /* size    */
  stage("/sys/firmware/devicetree/base/chosen/linux,elfcorehdr", blob,
        sizeof(blob));
  run_capture(dt_main);
  /* dram_carveout, not crashkernel: fdt_reserve_elfcorehdr() skips the
   * reservation on overlap while /chosen keeps publishing the property, so
   * seeing it does not prove the kernel reserved the range. */
  TH_CHECK(strstr(cap, "P dram_carveout:elfcorehdr") != NULL);
  TH_CHECK(strstr(cap, "P crashkernel:elfcorehdr") == NULL);
  /* big-endian decode: address 0x90000000, hi = addr + size - 1 */
  TH_CHECK(strstr(cap, "lo=0x90000000 hi=0x9000ffff\n") != NULL);

  put_be64(blob + 0, 0x190000000ULL);
  stage("/sys/firmware/devicetree/base/chosen/linux,elfcorehdr", blob,
        sizeof(blob));
  run_capture(dt_main);
  check_above_4g("elfcorehdr", "P dram_carveout:elfcorehdr pos=base "
                               "conf=parsed lo=0x190000000 hi=0x19000ffff\n");

  /* The size says whether there is a header, and the address does not. */
  put_be64(blob + 0, 0);
  stage("/sys/firmware/devicetree/base/chosen/linux,elfcorehdr", blob,
        sizeof(blob));
  run_capture(dt_main);
  TH_CHECK(strstr(cap, "P dram_carveout:elfcorehdr pos=base conf=parsed lo=0x0 "
                       "hi=0xffff\n") != NULL);
  put_be64(blob + 8, 0);
  stage("/sys/firmware/devicetree/base/chosen/linux,elfcorehdr", blob,
        sizeof(blob));
  run_capture(dt_main);
  TH_CHECK(strstr(cap, "elfcorehdr") == NULL);
}

/* --- device-tree usable-memory-range: (address, size) pairs, each RAM the
 * crash kernel may use. The lowest stands as where RAM begins, so a range at
 * address 0 is stated: without it the next one up is a floor above a kernel
 * that was placed in the first. ------------------------------------------- */
static void test_devicetree_usable_memory_range(void) {
  unsigned char blob[48];
  put_be64(blob + 0, 0);
  put_be64(blob + 8, 0x10000000ULL);
  put_be64(blob + 16, 0x40000000ULL);
  put_be64(blob + 24, 0x10000000ULL);
  put_be64(blob + 32, 0); /* a size of 0 is an unused entry */
  put_be64(blob + 40, 0);
  stage("/sys/firmware/devicetree/base/chosen/linux,usable-memory-range", blob,
        sizeof(blob));
  run_capture(dt_main);
  TH_CHECK(strstr(cap, "P ram:usable-memory pos=base conf=parsed lo=0x0 "
                       "hi=0xfffffff\n") != NULL);
  TH_CHECK(strstr(cap, "P ram:usable-memory pos=base conf=parsed "
                       "lo=0x40000000 hi=0x4fffffff\n") != NULL);
  const char *first = strstr(cap, "P ram:usable-memory");
  const char *second = first ? strstr(first + 1, "P ram:usable-memory") : NULL;
  TH_CHECK(second != NULL && strstr(second + 1, "P ram:usable-memory") == NULL);
}

/* --- EFI runtime-map: virt_addr / phys_addr "0x%llx" text; the parser
 * derives virt_page_offset = virt - phys for a direct-map virtual address.
 * Uses host-arch direct-map constants (this interface is x86-only). ------- */
static void test_efi_runtime_map(void) {
  /* Skipped where virt - phys cannot be the linear-map base at all: the arch
   * anchors the linear map somewhere other than physical zero, so the component
   * declines by construction and there is nothing to assert. */
#if EFI_VIRT_MINUS_PHYS_IS_PAGE_OFFSET
  const unsigned long off = (unsigned long)PAGE_OFFSET;
  /* Only meaningful where the chosen virt is in the direct-map window and
   * virt - phys lands in the page-offset window: not where the text shares the
   * direct map's addresses. */
  if (!kasld_addr_is_directmap(off + 0x1000UL) ||
      off >= (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN)
    return;
  char want[64], virt[3][32];
  snprintf(want, sizeof(want), "sample=0x%lx", off);
  snprintf(virt[0], sizeof(virt[0]), "0x%lx\n", off + 0x1000UL);
  snprintf(virt[1], sizeof(virt[1]), "0x%lx\n", off + 0x2000UL);
  snprintf(virt[2], sizeof(virt[2]), "0x%lx\n", off + 0x9000UL);

  /* One entry establishes nothing. A single virt/phys pair is one subtraction;
   * it cannot show that the mapping it came from is linear, and believing it
   * pinned the guaranteed direct-map base to a wrong value on every UEFI x86_64
   * machine, where the EFI runtime mapping is a dedicated region rather than
   * the linear map. */
  stage_text("/sys/firmware/efi/runtime-map/0/virt_addr", virt[0]);
  stage_text("/sys/firmware/efi/runtime-map/0/phys_addr", "0x1000\n");
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V virt_page_offset") == NULL);

  /* A second entry at the SAME offset does establish it: one constant offset
   * shared by independent entries is what being a linear map means. */
  stage_text("/sys/firmware/efi/runtime-map/1/virt_addr", virt[1]);
  stage_text("/sys/firmware/efi/runtime-map/1/phys_addr", "0x2000\n");
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V virt_page_offset") != NULL);
  TH_CHECK(strstr(cap, want) != NULL);

  /* Entries that all disagree establish nothing, however many there are — the
   * shape a real EFI runtime mapping produces, since its virtual addresses
   * descend while physical addresses ascend. Entry 1's phys is rewritten so no
   * two of the three share an offset. */
  stage_text("/sys/firmware/efi/runtime-map/1/phys_addr", "0x3000\n");
  stage_text("/sys/firmware/efi/runtime-map/2/virt_addr", virt[2]);
  stage_text("/sys/firmware/efi/runtime-map/2/phys_addr", "0x4000\n");
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V virt_page_offset") == NULL);
#endif
}

#if defined(__x86_64__) || defined(__amd64__)
static void stage_efi_entry(int n, unsigned long virt, unsigned long phys) {
  char path[96], val[32];
  snprintf(path, sizeof(path), "/sys/firmware/efi/runtime-map/%d/virt_addr", n);
  snprintf(val, sizeof(val), "0x%lx\n", virt);
  stage_text(path, val);
  snprintf(path, sizeof(path), "/sys/firmware/efi/runtime-map/%d/phys_addr", n);
  snprintf(val, sizeof(val), "0x%lx\n", phys);
  stage_text(path, val);
}

/* The dedicated EFI region, [-68 GiB, -4 GiB). Its entries are mapped one below
 * another, so neighbours share a virt - phys offset exactly as a linear map's
 * would, and where they end at physical 4 GiB that offset is 1 GiB-aligned as
 * well. Nothing in the region is the direct map, so nothing is published. */
static void test_efi_runtime_region_is_not_directmap(void) {
  /* One RAM entry and a flash device described in two halves, at the addresses
   * the default path gives them. Both halves are at offset
   * 0xfffffffe00000000. */
  th_sysroot_clear();
  stage_efi_entry(0, 0xfffffffefee00000ul, 0x7e800000ul);
  stage_efi_entry(1, 0xfffffffeff000000ul, 0xff000000ul);
  stage_efi_entry(2, 0xfffffffeff800000ul, 0xff800000ul);
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V virt_page_offset") == NULL);
  TH_CHECK(strstr(cap, "V directmap") == NULL);

  /* The same map under efi=old_map: RAM through a randomized linear map, the
   * flash halves through ioremap(). The RAM entries carry the base. */
  th_sysroot_clear();
  stage_efi_entry(0, 0xffff9a5bbe800000ul, 0x7e800000ul);
  stage_efi_entry(1, 0xffff9a5bbe980000ul, 0x7e980000ul);
  stage_efi_entry(2, 0xffffb2c100c00000ul, 0xff000000ul);
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V virt_page_offset") != NULL);
  TH_CHECK(strstr(cap, "sample=0xffff9a5b40000000") != NULL);

  /* Both flash halves through ioremap(), one after the other, with a single RAM
   * entry to outvote: they share an offset, but no linear map begins there. */
  th_sysroot_clear();
  stage_efi_entry(0, 0xffff9a5bbe800000ul, 0x7e800000ul);
  stage_efi_entry(1, 0xffffb2c100c00000ul, 0xff000000ul);
  stage_efi_entry(2, 0xffffb2c101400000ul, 0xff800000ul);
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V virt_page_offset") == NULL);

  /* The region starts at exactly -68 GiB. */
  th_sysroot_clear();
  stage_efi_entry(0, 0xffffffef00000000ul, 0x1000ul);
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V directmap") == NULL);
  th_sysroot_clear();
  stage_efi_entry(0, 0xffffffeefffff000ul, 0x1000ul);
  run_capture(efi_main);
  TH_CHECK(strstr(cap, "V directmap") != NULL);
  th_sysroot_clear();
}
#endif

/* --- EFI boot: either sign is enough, a denied path is not an absent one, and
 * a sign that is seen outweighs one that is denied. "Not an EFI boot" is said
 * only where a sign could have been seen: a container covers /sys/firmware with
 * an empty directory. ------------------------------------------------------ */
static void test_efi_present(void) {
  static const char *const signs[] = {
      "/sys/firmware/efi/systab",
      "/sys/firmware/devicetree/base/chosen/linux,uefi-system-table",
      "/proc/device-tree/chosen/linux,uefi-system-table",
  };
  const size_t n = sizeof(signs) / sizeof(signs[0]);
  /* What the kernel lists on a boot that was not through EFI. */
  static const char *const others[] = {
      "/sys/firmware/memmap/0/start",
      "/sys/firmware/acpi/tables/APIC",
      "/sys/firmware/devicetree/base/model",
      "/proc/device-tree/model",
  };

  for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
    th_sysroot_clear();
    stage_text(others[i], "x");
    run_capture(efi_present_main);
    TH_CHECK(strstr(cap, "S efi_present conf=parsed value=0x0\n") != NULL);
  }

  /* No /sys/firmware, then an empty one. */
  th_sysroot_clear();
  run_capture(efi_present_main);
  TH_CHECK(strstr(cap, "efi_present") == NULL);
  stage_text("/sys/firmware/x", "x");
  th_sysroot_rm("/sys/firmware/x");
  run_capture(efi_present_main);
  TH_CHECK(strstr(cap, "efi_present") == NULL);

  for (size_t i = 0; i < n; i++) {
    th_sysroot_clear();
    stage_text(signs[i], "x");
    run_capture(efi_present_main);
    TH_CHECK(strstr(cap, "S efi_present conf=parsed value=0x1\n") != NULL);
  }

  th_sysroot_clear();
  stage_text(others[1], "x");
  deny_path = "/sys/firmware/efi";
  run_capture(efi_present_main);
  TH_CHECK(strstr(cap, "efi_present") == NULL);

  stage_text(signs[n - 1], "x");
  run_capture(efi_present_main);
  deny_path = NULL;
  TH_CHECK(strstr(cap, "S efi_present conf=parsed value=0x1\n") != NULL);
  th_sysroot_clear();
}

/* --- libnvdimm nd_region: resource is "%#llx" text, size is decimal. The
 * pair bounds the region at both edges; size alone carries no capability gate
 * but is useless without the base. ---------------------------------------- */
static void test_nd_region(void) {
  stage_text("/sys/bus/nd/devices/ndregion0/resource", "0x40000000\n");
  stage_text("/sys/bus/nd/devices/ndregion0/size", "1073741824\n"); /* 1G */
  stage_text("/sys/bus/nd/devices/ndregion2/resource", "0x4040000000\n");
  stage_text("/sys/bus/nd/devices/ndregion2/size", "137438953472\n"); /* 128G */
  stage_text("/sys/bus/nd/devices/ndregion4/resource", "0x0\n");
  stage_text("/sys/bus/nd/devices/ndregion4/size", "268435456\n"); /* 256M */
  run_capture(nd_main);
  TH_CHECK(strstr(cap, "P pmem:ndregion4 pos=base conf=parsed lo=0x0 "
                       "hi=0xfffffff\n") != NULL);
  /* 1 GiB: 0x40000000 + 0x40000000 - 1 = 0x7fffffff */
  TH_CHECK(strstr(cap, "P pmem:ndregion0 pos=base conf=parsed lo=0x40000000 "
                       "hi=0x7fffffff\n") != NULL);
  /* 128 GiB: 0x4040000000 + 0x2000000000 - 1 = 0x603fffffff */
  check_above_4g("ndregion2", "P pmem:ndregion2 pos=base conf=parsed "
                              "lo=0x4040000000 hi=0x603fffffff\n");
}

/* With no readable size, the base alone is reported rather than an invented
 * extent. */
static void test_nd_region_size_absent_fallback(void) {
  stage_text("/sys/bus/nd/devices/ndregion1/resource", "0x50000000\n");
  stage_text("/sys/bus/nd/devices/ndregion3/resource", "0x4050000000\n");
  run_capture(nd_main);
  TH_CHECK(strstr(cap, "P pmem:ndregion1 pos=interior conf=parsed "
                       "sample=0x50000000\n") != NULL);
  check_above_4g("ndregion3", "P pmem:ndregion3 pos=interior conf=parsed "
                              "sample=0x4050000000\n");
}

/* --- UIO map: maps/mapN/addr is "%pa" text ("0x%llx"); region defaults to
 * mmio when /proc/iomem does not place the address in System RAM. ---------- */
static void test_uio_map(void) {
  stage_text("/sys/class/uio/uio0/maps/map0/addr", "0x10000000\n");
  stage_text("/sys/class/uio/uio0/maps/map0/name", "uio-mem\n");
  /* Its low half is map0's address. */
  stage_text("/sys/class/uio/uio0/maps/map1/addr", "0x110000000\n");
  run_capture(uio_main);

  /* Where kernel pointers start at zero, any value may be one, and the
   * attribute does not say which kind it holds. */
  if ((unsigned long)KERNEL_VIRT_VAS_START == 0) {
    TH_CHECK(cap[0] == '\0');
    return;
  }

  /* No /proc/iomem staged: the map cannot place the address, and the MMIO
   * label stands. Calling true MMIO "DRAM" would feed a device window to the
   * DRAM bounds, so an unreadable map must not reclassify. */
  TH_CHECK(strstr(cap, "P mmio:uio0/map0 pos=interior conf=parsed "
                       "sample=0x10000000\n") != NULL);
  check_above_4g("map1", "P mmio:uio0/map1 pos=interior conf=parsed "
                         "sample=0x110000000\n");

  /* With the map readable, the outermost containing range decides. A UIO map
   * the kernel places inside System RAM is DRAM the driver exposed, not a
   * device window; one in a device range stays MMIO. Entries nest, so the
   * "System RAM" parent must win over the child listed under it. */
  stage_text("/proc/iomem", "00000000-1fffffff : System RAM\n"
                            "  10000000-1000ffff : uio-mem\n"
                            "20000000-20ffffff : PCI Bus 0000:00\n");
  run_capture(uio_main);
  /* dram_carveout, not reserved_mem: the map is DRAM, but a driver buffer was
   * not allocated over free memblock after the image was placed, so it carries
   * no claim about where the image is not. */
  TH_CHECK(strstr(cap, "P dram_carveout:uio0/map0") != NULL);
  TH_CHECK(strstr(cap, "P mmio:uio0/map0") == NULL);
  TH_CHECK(strstr(cap, "P reserved_mem:uio0/map0") == NULL);

  stage_text("/sys/class/uio/uio0/maps/map0/addr", "0x20800000\n");
  run_capture(uio_main);
  TH_CHECK(strstr(cap, "P mmio:uio0/map0 pos=interior conf=parsed "
                       "sample=0x20800000\n") != NULL);
}

/* --- iSCSI transport handle (CVE-2021-27363): the "handle" attribute is a
 * decimal kernel pointer. KASLD_SYSROOT short-circuits the netlink autoload,
 * so the fixture is read directly. Uses addresses at the architecture's own
 * default image base, which some architectures share with their modules.
 *
 * The class directory is enumerated, so any registered transport is read —
 * including the HBA drivers (be2iscsi, bnx2i, qedi, qla4xxx, cxgb3i/cxgb4i)
 * alongside tcp and iser. Each handle points into its own driver's module data,
 * so each is emitted as a separate named sample. ------------------------- */
static void test_iscsi_transport_handle(void) {
  const unsigned long iser = (unsigned long)KERNEL_VIRT_TEXT_DEFAULT;
  const unsigned long tcp = iser + 0x1000UL;
  const unsigned long hba = iser + 0x2000UL;
  const char *region =
      kasld_region_wire(kasld_addr_is_module_band(iser) ? REGION_MODULE_BAND
                                                        : REGION_KERNEL_DATA);
  char dec[32];
  snprintf(dec, sizeof(dec), "%lu\n", iser);
  stage_text("/sys/class/iscsi_transport/iser/handle", dec);
  snprintf(dec, sizeof(dec), "%lu\n", tcp);
  stage_text("/sys/class/iscsi_transport/tcp/handle", dec);
  snprintf(dec, sizeof(dec), "%lu\n", hba);
  stage_text("/sys/class/iscsi_transport/be2iscsi/handle", dec);
  run_capture(iscsi_main);

  /* Every registered transport is emitted under its own name, each carrying
   * its own address — not one record collapsed from the set. */
  char want[96];
  snprintf(want, sizeof(want),
           "V %s:iser pos=interior conf=parsed sample=0x%lx\n", region, iser);
  TH_CHECK(strstr(cap, want) != NULL);
  snprintf(want, sizeof(want),
           "V %s:tcp pos=interior conf=parsed sample=0x%lx\n", region, tcp);
  TH_CHECK(strstr(cap, want) != NULL);
  snprintf(want, sizeof(want),
           "V %s:be2iscsi pos=interior conf=parsed sample=0x%lx\n", region,
           hba);
  TH_CHECK(strstr(cap, want) != NULL);
}

/* --- device-tree MMIO harvester: per-device "reg" (address+size cells)
 * decoded in CPU-physical space. Verifies the four soundness paths on one tree:
 * real MMIO below DRAM is emitted; a carveout inside the /memory range, an i2c
 * child (non-CPU child address space), and a CPU hartid (#size-cells 0) are all
 * excluded. -------------------------------------------------------------- */
static void test_devicetree_mmio(void) {
#define DTB "/sys/firmware/devicetree/base"
  uint32_t two = 2, one = 1, zero = 0;
  stage_cells(DTB "/#address-cells", &two, 1);
  stage_cells(DTB "/#size-cells", &two, 1);

  /* /memory@80000000 device_type=memory reg=0x80000000 size 0x20000000 */
  stage_text(DTB "/memory@80000000/device_type", "memory");
  uint32_t mem[] = {0, 0x80000000u, 0, 0x20000000u};
  stage_cells(DTB "/memory@80000000/reg", mem, 4);

  /* /soc: identity bus (empty ranges), 2/2 child cells */
  stage(DTB "/soc/ranges", "", 0);
  stage_cells(DTB "/soc/#address-cells", &two, 1);
  stage_cells(DTB "/soc/#size-cells", &two, 1);

  /* real MMIO below DRAM -> MUST emit */
  uint32_t uart[] = {0, 0x10000000u, 0, 0x1000u};
  stage_cells(DTB "/soc/uart@10000000/reg", uart, 4);

  /* so is a device at address 0, as flash often is */
  uint32_t flash[] = {0, 0, 0, 0x4000000u};
  stage_cells(DTB "/soc/flash@0/reg", flash, 4);

  /* i2c controller (own MMIO emitted) with a child in i2c address space */
  uint32_t i2c[] = {0, 0x10010000u, 0, 0x1000u};
  stage_cells(DTB "/soc/i2c@10010000/reg", i2c, 4);
  stage_cells(DTB "/soc/i2c@10010000/#address-cells", &one, 1);
  stage_cells(DTB "/soc/i2c@10010000/#size-cells", &zero, 1); /* no ranges */
  uint32_t eep[] = {0x50};
  stage_cells(DTB "/soc/i2c@10010000/eeprom@50/reg", eep, 1);

  /* carveout INSIDE the DRAM range -> MUST be excluded */
  uint32_t cz[] = {0, 0x90000000u, 0, 0x1000u};
  stage_cells(DTB "/carveout@90000000/reg", cz, 4);

  /* /cpus: hartids (#size-cells 0, no ranges) -> MUST be excluded */
  stage_cells(DTB "/cpus/#address-cells", &one, 1);
  stage_cells(DTB "/cpus/#size-cells", &zero, 1);
  uint32_t hart0[] = {0};
  stage_cells(DTB "/cpus/cpu@0/reg", hart0, 1);

  run_capture(mmio_run);

  /* emitted: real device MMIO (controller reg included) */
  TH_CHECK(strstr(cap, "P mmio:uart@10000000") != NULL);
  TH_CHECK(strstr(cap, "lo=0x10000000 hi=0x10000fff") != NULL);
  TH_CHECK(strstr(cap, "P mmio:i2c@10010000") != NULL);
  TH_CHECK(strstr(cap, "P mmio:flash@0 pos=base conf=parsed lo=0x0 "
                       "hi=0x3ffffff\n") != NULL);
  /* excluded: i2c child, in-DRAM carveout, CPU hartid */
  TH_CHECK(strstr(cap, "eeprom") == NULL);
  TH_CHECK(strstr(cap, "carveout") == NULL);
  TH_CHECK(strstr(cap, "0x90000000") == NULL);
  TH_CHECK(strstr(cap, "cpu@0") == NULL);
#undef DTB
}

/* --- device-tree reserved-memory: each /reserved-memory child's reg is emitted
 * as a [base, base+size-1] RESERVED_MEM range (an in-RAM forbidden hole), not a
 * bare base point — so phys_reservation_exclude can carve it. -------------- */
static void test_devicetree_reserved_memory(void) {
#define RMB "/sys/firmware/devicetree/base"
  uint32_t two = 2;
  stage_cells(RMB "/#address-cells", &two, 1);
  stage_cells(RMB "/#size-cells", &two, 1);
  stage_cells(RMB "/reserved-memory/#address-cells", &two, 1);
  stage_cells(RMB "/reserved-memory/#size-cells", &two, 1);
  stage(RMB "/reserved-memory/ranges", "", 0);
  uint32_t reg[] = {0, 0x80000000u, 0, 0x40000u}; /* base 0x80000000, 256 KiB */
  stage_cells(RMB "/reserved-memory/mmode_resv0@80000000/reg", reg, 4);
  uint32_t at_zero[] = {0, 0, 0, 0x80000u};
  stage_cells(RMB "/reserved-memory/mmode_resv1@0/reg", at_zero, 4);
  uint32_t empty[] = {0, 0, 0, 0};
  stage_cells(RMB "/reserved-memory/unused@0/reg", empty, 4);
  run_capture(rm_main);
  TH_CHECK(strstr(cap, "P dram_carveout:mmode_resv1@0 pos=base conf=parsed "
                       "lo=0x0 hi=0x7ffff\n") != NULL);
  TH_CHECK(strstr(cap, "unused@0") == NULL);
  /* dram_carveout, not reserved_mem: a node carrying a `reg` names a fixed
   * address the blob chose. memblock_reserve() merges it silently where it
   * overlaps the loaded image, so it bounds DRAM and says nothing about where
   * the image is not. */
  TH_CHECK(strstr(cap, "P dram_carveout:mmode_resv0@80000000") != NULL);
  TH_CHECK(strstr(cap, "P reserved_mem:mmode_resv0@80000000") == NULL);
  /* full extent, not just the base point */
  TH_CHECK(strstr(cap, "lo=0x80000000 hi=0x8003ffff") != NULL);
#undef RMB
}

/* --- tracefs printk_formats: "0x<addr> : \"<fmt>\"" lines, with a bare 0x%lx
 * (no kptr_restrict gate). The kernel prints its own entries first and the
 * modules' after them, and a module's is a heap address. The name of the RCU
 * flavour is one of the kernel's own, so the lines down to it are in the image.
 */
#define PRINTK_LOW ((unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x200040ul)
#define PRINTK_HIGH (PRINTK_LOW + 0x234520ul)

/* What an entry that nothing identifies is stated as. On x86_64 the text window
 * holds no heap, so an address there needs no name. */
#if defined(__x86_64__)
#define PRINTK_UNNAMED "kernel_text"
#else
#define PRINTK_UNNAMED "kernel_text_band"
#endif

static int printk_status;
static int printk_run_status(void) {
  printk_status = printk_run();
  return printk_status;
}

static void run_printk(const char *table) {
  stage_text("/sys/kernel/tracing/printk_formats", table);
  run_capture(printk_run_status);
}

/* True if the run stated exactly `lo` and `hi` as `region`. */
static int printk_stated(const char *region, unsigned long lo,
                         unsigned long hi) {
  char want[192];
  int n = snprintf(want, sizeof(want),
                   "V %s:printk_fmt pos=interior conf=parsed sample=0x%lx\n",
                   region, lo);
  if (hi != lo)
    snprintf(want + n, sizeof(want) - (size_t)n,
             "V %s:printk_fmt pos=interior conf=parsed sample=0x%lx\n", region,
             hi);
  return strcmp(cap, want) == 0;
}

static void test_tracefs_printk_formats(void) {
  static const char *const names[] = {"rcu_sched", "rcu_preempt", "rcu_bh"};
  char table[512];
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    snprintf(table, sizeof(table),
             "0x%lx : \"alloc %%d bytes\\n\"\n"
             "0x%lx : \"Start\"\n"
             "0x%lx : \"%s\"\n",
             PRINTK_LOW + 0x100, PRINTK_LOW, PRINTK_HIGH, names[i]);
    run_printk(table);
    TH_CHECK(printk_stated("kernel_text", PRINTK_LOW, PRINTK_HIGH));
    TH_CHECK(printk_status == 0);
  }
}

/* What follows the last RCU name may be a module's, wherever it points. */
static void test_tracefs_printk_formats_modules(void) {
  char table[512];
  snprintf(table, sizeof(table),
           "0x%lx : \"rcu_sched\"\n"
           "0x%lx : \"End\"\n"
           "0x%lx : \"rcu_bh\"\n"
           "0x%lx : \"module: rcu_sched\\n\"\n"
           "0x%lx : \"module %%s\\n\"\n",
           PRINTK_LOW + 0x40, PRINTK_LOW, PRINTK_HIGH, PRINTK_LOW - 0x100000,
           PRINTK_HIGH + 0x100000);
  run_printk(table);
#if defined(__x86_64__)
  TH_CHECK(printk_stated("kernel_text", PRINTK_LOW - 0x100000,
                         PRINTK_HIGH + 0x100000));
#else
  TH_CHECK(printk_stated("kernel_text", PRINTK_LOW, PRINTK_HIGH));
#endif
}

/* Without the name nothing says whose the entries are. A string that contains
 * the name, or that it contains, is not the name. */
static void test_tracefs_printk_formats_unnamed(void) {
  static const char *const strings[] = {"rcu_sched\\n", "rcu_schedule", "rcu",
                                        "x rcu_preempt", ""};
  char table[512];
  for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++) {
    snprintf(table, sizeof(table), "0x%lx : \"hello\"\n0x%lx : \"%s\"\n",
             PRINTK_HIGH, PRINTK_LOW, strings[i]);
    run_printk(table);
    TH_CHECK(printk_stated(PRINTK_UNNAMED, PRINTK_LOW, PRINTK_HIGH));
  }
}

/* An address outside the text window is not the image's, whatever it is listed
 * with, and a table with nothing else states nothing. */
static void test_tracefs_printk_formats_outside(void) {
  char table[512];
  if ((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN > 0x10000ul) {
    snprintf(table, sizeof(table), "0x10000 : \"low\"\n0x%lx : \"rcu_sched\"\n",
             PRINTK_LOW);
    run_printk(table);
    TH_CHECK(printk_stated("kernel_text", PRINTK_LOW, PRINTK_LOW));

    run_printk("0x10000 : \"low\"\n0x10000 : \"rcu_sched\"\n");
    TH_CHECK(cap[0] == '\0');
    TH_CHECK(printk_status == KASLD_EXIT_UNAVAILABLE);
  }
  run_printk("");
  TH_CHECK(cap[0] == '\0');
  TH_CHECK(printk_status == KASLD_EXIT_UNAVAILABLE);
}

/* A format longer than any buffer is one line, so an address inside its text is
 * not read as an entry. */
static void test_tracefs_printk_formats_long_line(void) {
  static char table[8192];
  size_t n = (size_t)snprintf(table, sizeof(table), "0x%lx : \"", PRINTK_HIGH);
  while (n < 5000)
    n += (size_t)snprintf(table + n, sizeof(table) - n, "0x%lx : ", PRINTK_LOW);
  snprintf(table + n, sizeof(table) - n, "\"\n0x%lx : \"rcu_sched\"\n",
           PRINTK_HIGH + 0x10);
  run_printk(table);
  TH_CHECK(printk_stated("kernel_text", PRINTK_HIGH, PRINTK_HIGH + 0x10));
}

/* --- PCI BARs: /sys/bus/pci/devices/<BDF>/resource — "start end flags" per
 * line. Each memory BAR is emitted as its own PCI_MMIO range named by BDF; the
 * BARs are scattered, so they must stay per-BAR ranges (never one [min,max]
 * span). Only live memory windows count: a line must carry IORESOURCE_MEM
 * (0x200) and neither IORESOURCE_UNSET (0x20000000) nor IORESOURCE_DISABLED
 * (0x10000000). I/O-port BARs and unallocated (0/0) BARs are skipped.
 */
static void test_pci_resource_per_bar(void) {
  /* dev A: one 8 MiB memory BAR + an unallocated BAR (0 0 0, skipped) */
  stage_text("/sys/bus/pci/devices/0000:00:02.0/resource",
             "0x00000000fb000000 0x00000000fb7fffff 0x0000000000040200\n"
             "0x0000000000000000 0x0000000000000000 0x0000000000000000\n");
  /* dev B: one 64 KiB memory BAR + an I/O-port BAR (flag 0x...101, skipped) */
  stage_text("/sys/bus/pci/devices/0000:00:14.0/resource",
             "0x00000000fe000000 0x00000000fe00ffff 0x0000000000040200\n"
             "0x000000000000c000 0x000000000000c0ff 0x0000000000040101\n");
  /* dev C: one 64 KiB memory BAR above 4 GiB */
  stage_text("/sys/bus/pci/devices/0000:01:00.0/resource",
             "0x0000004040000000 0x000000404000ffff 0x0000000000140204\n");
  run_capture(pci_main);
  /* each memory BAR -> its own BDF-named PCI_MMIO range */
  TH_CHECK(strstr(cap,
                  "pci_mmio:0000:00:02.0 pos=base conf=parsed lo=0xfb000000 "
                  "hi=0xfb7fffff") != NULL);
  TH_CHECK(strstr(cap,
                  "pci_mmio:0000:00:14.0 pos=base conf=parsed lo=0xfe000000 "
                  "hi=0xfe00ffff") != NULL);
  /* the I/O-port BAR is skipped (not emitted as a band) */
  TH_CHECK(strstr(cap, "0xc000") == NULL);
  check_above_4g("0000:01:00.0",
                 "pci_mmio:0000:01:00.0 pos=base conf=parsed lo=0x4040000000 "
                 "hi=0x404000ffff\n");
}

/* A BAR the kernel never accepted is still published at its raw address:
 * resource_show() prints dev->resource[] verbatim for a plain BAR, and
 * pci_claim_resource() leaves start/end intact when it refuses one, setting
 * only IORESOURCE_UNSET. The refusal is typically an address conflict with
 * System RAM, so taking such a line would carve a forbidden band out of real
 * RAM. The flags are the kernel's own verdict, so they decide. */
static void test_pci_resource_skips_dead_windows(void) {
  stage_text("/sys/bus/pci/devices/0000:00:03.0/resource",
             /* live memory BAR: taken */
             "0x00000000fd000000 0x00000000fd0fffff 0x0000000000040200\n"
             /* unclaimed BAR overlapping System RAM: IORESOURCE_UNSET */
             "0x0000000040000000 0x00000000400fffff 0x0000000020040200\n"
             /* decoded off: IORESOURCE_DISABLED */
             "0x00000000fd200000 0x00000000fd2fffff 0x0000000010040200\n"
             /* neither MEM nor IO (a bus-number style resource): no window */
             "0x0000000000000001 0x00000000000000ff 0x0000000000000000\n");
  run_capture(pci_main);
  TH_CHECK(strstr(cap,
                  "pci_mmio:0000:00:03.0 pos=base conf=parsed lo=0xfd000000 "
                  "hi=0xfd0fffff") != NULL);
  TH_CHECK(strstr(cap, "0x40000000") == NULL); /* unclaimed, in RAM */
  TH_CHECK(strstr(cap, "0xfd200000") == NULL); /* disabled */
}

int main(void) {
  th_sysroot_init("sysfs_parsers");

  TEST_SUITE("test_sysfs_parsers");
  BEGIN_CATEGORY("sysfs / ACPI / DT leak parsers");
  RUN(test_acpi_mrrm_base);
  RUN(test_cbmem_address);
  RUN(test_cxl_region);
  RUN(test_qcom_rmtfs);
  RUN(test_iommu_reserved_regions);
  RUN(test_devicetree_elfcorehdr);
  RUN(test_devicetree_usable_memory_range);
  RUN(test_efi_runtime_map);
#if defined(__x86_64__) || defined(__amd64__)
  RUN(test_efi_runtime_region_is_not_directmap);
#endif
  RUN(test_efi_present);
  RUN(test_nd_region);
  RUN(test_nd_region_size_absent_fallback);
  RUN(test_uio_map);
  RUN(test_iscsi_transport_handle);
  RUN(test_devicetree_mmio);
  RUN(test_devicetree_reserved_memory);
  RUN(test_pci_resource_per_bar);
  RUN(test_pci_resource_skips_dead_windows);
  RUN(test_tracefs_printk_formats);
  RUN(test_tracefs_printk_formats_modules);
  RUN(test_tracefs_printk_formats_unnamed);
  RUN(test_tracefs_printk_formats_outside);
  RUN(test_tracefs_printk_formats_long_line);
  return TEST_DONE();
}
