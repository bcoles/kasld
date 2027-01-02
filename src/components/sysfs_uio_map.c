// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Read physical memory map addresses from UIO (Userspace I/O) sysfs.
// The UIO subsystem exposes world-readable memory map attributes for
// every registered UIO device:
//
//   /sys/class/uio/uioN/maps/mapN/addr  (map address, %pa format)
//   /sys/class/uio/uioN/maps/mapN/size  (region size)
//   /sys/class/uio/uioN/maps/mapN/name  (optional region name)
//
// The %pa format specifier is NOT gated by kptr_restrict: it prints
// phys_addr_t values unconditionally. All map attributes are created
// with S_IRUGO (0444, world-readable) via __ATTR().
//
// The attribute does not always hold a physical address. uio_mem.addr is
// documented as carrying a logical, virtual or physical value according to
// the map's memtype (UIO_MEM_PHYS, UIO_MEM_LOGICAL, UIO_MEM_VIRTUAL,
// UIO_MEM_IOVA, UIO_MEM_DMA_COHERENT), and the sysfs map attribute set is
// name, addr, size and offset only: the memtype is not exposed, so the kind
// cannot be read from the interface. A driver that registers memory obtained
// from __get_free_page() or vzalloc() puts a direct-map or vmalloc kernel
// virtual address in the same file a device-MMIO map fills with a physical
// one. The portio attribute set does expose porttype; the memory maps never
// gained the equivalent.
//
// UIO maps of type UIO_MEM_PHYS contain physical addresses of device
// memory (MMIO regions or DMA buffers). On architectures where the
// physical-to-virtual mapping is trivial and fixed, this directly
// yields a linear-map kernel virtual address:
//
//   arm32 / MIPS:  va = phys + PAGE_OFFSET - PHYS_OFFSET
//   arm64 (no CONFIG_RANDOMIZE_MEMORY):  va = phys + linear_offset
//   x86_64 (no CONFIG_RANDOMIZE_MEMORY): va = phys + 0xffff888000000000
//
// On x86_64 with CONFIG_RANDOMIZE_MEMORY enabled, the physical and
// virtual offsets are independently randomized, so physical addresses
// alone cannot derive the virtual text base.
//
// UIO is commonly deployed on embedded/industrial systems using
// arm32 and MIPS, where KASLR is absent and physical-to-virtual
// translation is fixed — making this a reliable direct-map leak.
//
// Leak primitive:
//   Data leaked:      UIO device physical map addresses
//   Kernel subsystem: drivers/uio — /sys/class/uio/*/maps/*/addr
//   Data structure:   struct uio_mem → addr (phys_addr_t)
//   Address type:     physical or kernel virtual, decided from the value
//   Method:           parsed (sysfs text attribute)
//   Status:           unfixed (information exposure by design)
//   Access check:     none (world-readable via S_IRUGO / __ATTR)
//   Source:
//   https://elixir.bootlin.com/linux/latest/source/drivers/uio/uio.c#L57
//
// Mitigations:
//   CONFIG_UIO=n removes the subsystem entirely. Individual device
//   permissions could be tightened, but the kernel default is 0444.
//   On x86_64 with CONFIG_RANDOMIZE_MEMORY, physical addresses do not
//   directly reveal the virtual text base.
//
// Requires:
// - CONFIG_UIO
// - At least one UIO device registered with a non-zero map address
//
// References:
// https://elixir.bootlin.com/linux/latest/source/drivers/uio/uio.c#L57
// https://www.kernel.org/doc/html/latest/driver-api/uio-howto.html
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE /* kernel_floor.h uses MAP_ANONYMOUS */
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/iomem.h"
#include "include/kasld/kernel_floor.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

KASLD_EXPLAIN(
    "Reads physical memory map addresses from UIO (Userspace I/O) sysfs. "
    "Each UIO device exposes world-readable (0444) map attributes at "
    "/sys/class/uio/uioN/maps/mapN/addr using the %pa format specifier, "
    "which is NOT gated by kptr_restrict. On architectures with a fixed "
    "physical-to-virtual mapping (arm32, MIPS, arm64 without "
    "CONFIG_RANDOMIZE_MEMORY), the physical address directly yields a "
    "linear-map kernel virtual address. Requires CONFIG_UIO.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "config:CONFIG_UIO\n");

/* UIO maps can back onto either true device MMIO (PCI BAR space) or DRAM
 * the driver has exposed for userspace (DMA-coherent buffers, reserved
 * memory, hugepages, ...). The sysfs interface exposes the address but
 * NOT the kernel's underlying memtype (UIO_MEM_PHYS vs UIO_MEM_LOGICAL/
 * UIO_MEM_DMA_COHERENT/...), so resolution goes via /proc/iomem.
 *
 * A map the kernel places inside System RAM is DRAM the driver exposed, which
 * REGION_DRAM_CARVEOUT names exactly: a DRAM landmark, and no claim that the
 * kernel image avoided the address. REGION_RESERVED_MEM would be the stronger
 * claim that the region was allocated over free memblock after the image was
 * placed, which a driver buffer does not satisfy -- a late one can sit in the
 * __init pages free_initmem() returned to the allocator, inside the very span
 * an image-base exclusion subtracts.
 *
 * REGION_MMIO is the default whenever the map cannot positively place the
 * address in System RAM (it is absent, or masked to 0-0 without
 * CAP_SYS_ADMIN). Misclassifying a DRAM-backed UIO map as MMIO only affects
 * the renderer's text-window filter, while misclassifying true MMIO as DRAM
 * (which is_phys_dram_region() accepts) would have the rules take a device
 * address for one in RAM. */
/* Can a physical address reach the kernel's virtual address space on this
 * target? Where the arch header states the widest physical address any
 * configuration can produce, the comparison decides it; where it does not, the
 * answer is taken as no. Declaring PHYS_ADDR_TOP on an arch that lacks it is
 * what would turn an undecidable value there into a classified one. */
#if defined(PHYS_ADDR_TOP)
#define UIO_VAS_EXCLUDES_PHYS                                                  \
  ((unsigned long long)KERNEL_VIRT_VAS_START >                                 \
   (unsigned long long)PHYS_ADDR_TOP)
#else
#define UIO_VAS_EXCLUDES_PHYS 0
#endif

struct uio_addr_kind {
  enum kasld_addr_type type;
  enum kasld_region region;
};

/* Decide what kind of address a map attribute holds from the value, since the
 * interface does not say.
 *
 * Where a physical address cannot reach the kernel virtual address space, a
 * value inside it is a kernel virtual address and a value below it is
 * physical, and both are classified. Where the two share a numeric range --
 * every 32-bit target, and s390 whose linear map starts at zero -- only one
 * direction still proves anything: below the measured user/kernel boundary no
 * kernel pointer exists, so the value is physical, while at or above it a
 * device's own physical address and a linear-map or vmalloc pointer are
 * indistinguishable.
 * Such a value is declined. Emitting it as physical is what would bound a
 * physical quantity with an address that may not be one, and emitting it as
 * virtual would do the same to the linear map. */
/* The decision itself, with the target's facts passed in rather than read, so
 * both regimes are exercisable wherever the tests run and not only on a build
 * whose own architecture happens to select one.
 *
 * `may_be_virt` is whether the value could be a kernel pointer at all;
 * `decidable` is whether being so proves it, which holds only where a physical
 * address cannot reach the kernel's virtual address space. A value that may be
 * virtual on a target that cannot prove it is declined: KASLD_TYPE_UNKNOWN,
 * which main() does not emit.
 *
 * The virtual case names DIRECTMAP_BAND, never DIRECTMAP. The window
 * kasld_addr_is_directmap() draws is "below the text window", which also spans
 * vmalloc and vmemmap, and a map whose memtype is not exposed cannot be known
 * to hold a linear-map object: UIO_MEM_LOGICAL does and UIO_MEM_VIRTUAL does
 * not, and both land in the same window. */
static struct uio_addr_kind uio_kind_decide(int may_be_virt, int decidable,
                                            int in_directmap_window) {
  struct uio_addr_kind kind;

  if (!may_be_virt) {
    kind.type = KASLD_TYPE_PHYS;
    kind.region = REGION_UNKNOWN;
    return kind;
  }
  if (!decidable) {
    kind.type = KASLD_TYPE_UNKNOWN;
    kind.region = REGION_UNKNOWN;
    return kind;
  }
  kind.type = KASLD_TYPE_VIRT;
  kind.region = in_directmap_window ? REGION_DIRECTMAP_BAND : REGION_UNKNOWN;
  return kind;
}

static struct uio_addr_kind classify_uio_addr(unsigned long addr) {
  int may_be_virt = UIO_VAS_EXCLUDES_PHYS
                        ? kasld_addr_is_kernel_vas(addr)
                        : addr >= kasld_kernel_pointer_floor();
  struct uio_addr_kind kind = uio_kind_decide(
      may_be_virt, UIO_VAS_EXCLUDES_PHYS, kasld_addr_is_directmap(addr));

  /* Only the physical case needs the iomem map, and only for its region: a
   * map the kernel places inside System RAM is DRAM the driver exposed. */
  if (kind.type == KASLD_TYPE_PHYS)
    kind.region = kasld_iomem_classify(addr) == KASLD_IOMEM_SYSTEM_RAM
                      ? REGION_DRAM_CARVEOUT
                      : REGION_MMIO;
  return kind;
}

int main(void) {
  const char *base = "/sys/class/uio";
  DIR *d_uio, *d_maps;
  struct dirent *ent_uio, *ent_map;
  char path[1024];
  char buf[256];
  char name[128];
  char label[512];
  int device_count = 0;
  int map_count = 0;
  int declined_count = 0;

  kasld_info("searching %s for UIO device map addresses ...", base);

  d_uio = kasld_opendir(base);
  if (!d_uio) {
    if (errno == EACCES || errno == EPERM)
      return KASLD_EXIT_NOPERM;
    /* /sys/class/uio doesn't exist if CONFIG_UIO is not enabled */
    return KASLD_EXIT_UNAVAILABLE;
  }

  while ((ent_uio = readdir(d_uio)) != NULL) {
    if (ent_uio->d_name[0] == '.')
      continue;

    /* Each UIO device has a maps/ subdirectory */
    snprintf(path, sizeof(path), "%s/%s/maps", base, ent_uio->d_name);

    d_maps = kasld_opendir(path);
    if (!d_maps)
      continue;

    device_count++;

    while ((ent_map = readdir(d_maps)) != NULL) {
      if (ent_map->d_name[0] == '.')
        continue;

      /* Read the physical address */
      snprintf(path, sizeof(path), "%s/%s/maps/%s/addr", base, ent_uio->d_name,
               ent_map->d_name);

      if (kasld_read_file_line(path, buf, sizeof(buf)) < 0)
        continue;

      unsigned long long addr = 0;
      if (sscanf(buf, "0x%llx", &addr) != 1 && sscanf(buf, "%llu", &addr) != 1)
        continue;

      if (!addr)
        continue;

      /* Read optional region name for the label */
      snprintf(path, sizeof(path), "%s/%s/maps/%s/name", base, ent_uio->d_name,
               ent_map->d_name);
      if (kasld_read_file_line(path, name, sizeof(name)) < 0 ||
          name[0] == '\0') {
        memcpy(name, ent_map->d_name, sizeof(name) - 1);
        name[sizeof(name) - 1] = '\0';
      }

      /* Encode the device + map identity in the result name so the
       * compact column reads "mmio:uio0/map0" or similar — distinguishes
       * multiple UIO mappings on the same machine. The optional human
       * region name (if present in maps/<n>/name) goes in the stderr log
       * for context. */
      snprintf(label, sizeof(label), "%.32s/%.32s", ent_uio->d_name,
               ent_map->d_name);

      if (!kasld_addr_fits(addr)) {
        kasld_err("sysfs_uio_map %s [%.64s]: 0x%016llx is wider than this "
                  "build's word; not emitted",
                  label, name, addr);
        declined_count++;
        continue;
      }

      struct uio_addr_kind kind = classify_uio_addr((unsigned long)addr);

      if (kind.type == KASLD_TYPE_UNKNOWN) {
        kasld_err("sysfs_uio_map %s [%.64s]: 0x%016llx is at or above the "
                  "kernel-pointer floor, where a device's physical address "
                  "and a kernel pointer are indistinguishable on this "
                  "target; not emitted",
                  label, name, addr);
        declined_count++;
        continue;
      }

      kasld_found("sysfs_uio_map %s [%.64s]: %s = 0x%016llx (region=%s)", label,
                  name, kind.type == KASLD_TYPE_VIRT ? "virt" : "phys", addr,
                  kasld_region_wire(kind.region));
      kasld_result_sample(kind.type, kind.region, (unsigned long)addr, label,
                          CONF_PARSED);

      map_count++;
    }
    closedir(d_maps);
  }
  closedir(d_uio);

  if (!map_count) {
    if (!device_count)
      kasld_err("no UIO devices found in %s", base);
    else if (declined_count)
      kasld_err("%d UIO device(s) found; %d map address(es) read, none of "
                "which this build can state",
                device_count, declined_count);
    else
      kasld_err("%d UIO device(s) found but no non-zero map addresses",
                device_count);
    return KASLD_EXIT_UNAVAILABLE;
  }

  return 0;
}
