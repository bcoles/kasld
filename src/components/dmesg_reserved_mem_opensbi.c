// This file is part of KASLD - https://github.com/bcoles/kasld
//
// On RISC-V systems, the OpenSBI firmware runs in M-mode (machine mode) and
// reserves physical memory at the DRAM base for its own use before handing
// off to the S-mode kernel. These reserved regions are exposed in dmesg via
// the device tree reserved memory infrastructure.
//
// For example:
//
// [    0.000000] OF: reserved mem: 0x0000000080000000..0x000000008001ffff
//   (128 KiB) nomap non-reusable mmode_resv0@80000000
// [    0.000000] OF: reserved mem: 0x0000000080020000..0x000000008003ffff
//   (128 KiB) nomap non-reusable mmode_resv1@80020000
//
// The physical address of mmode_resv0 reveals the DRAM base address.
// On RISC-V, the kernel is conventionally loaded at DRAM_BASE + 2MB
// (after the OpenSBI firmware reservation).
//
// The kernel virtual address does not follow from it: neither riscv32 nor
// riscv64 decides where to map the image from where it was loaded.
//
// Leak primitive:
//   Data leaked:      physical DRAM base address (OpenSBI M-mode reservation)
//   Kernel subsystem: drivers/of/of_reserved_mem — mmode_resv0 DT node
//   Data structure:   reserved memory node (physical address of DRAM base)
//   Address type:     physical (DRAM)
//   Method:           parsed (dmesg string)
//   Status:           unfixed (printed unconditionally on RISC-V with OpenSBI)
//   Access check:     do_syslog() → check_syslog_permissions(); gated by
//                     dmesg_restrict
//   Source:
//   https://elixir.bootlin.com/linux/v6.1.1/source/drivers/of/of_reserved_mem.c
//
// Mitigations:
//   Access gated by dmesg_restrict (see dmesg.h for shared access gate
//   details). RISC-V only.
//
// Requires:
// - kernel.dmesg_restrict = 0; or CAP_SYSLOG capabilities; or
//   readable /var/log/dmesg.
//
// References:
// https://elixir.bootlin.com/linux/v6.1.1/source/drivers/of/of_reserved_mem.c
// https://github.com/riscv-software-src/opensbi
// ---
// <bcoles@gmail.com>

#if !defined(__riscv) && !defined(__riscv__)
#error "Architecture is not supported"
#endif

#define _GNU_SOURCE
#include "include/dmesg.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Searches dmesg for OpenSBI M-mode reserved memory (mmode_resv0@) "
    "messages on RISC-V. The reservation address is typically at the "
    "start of physical DRAM, revealing the DRAM base. RISC-V only. "
    "Access is gated by dmesg_restrict.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "sysctl:dmesg_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "fallback:/var/log/dmesg\n");

static const char *needle = "mmode_resv0@";

static int on_match(const char *line, void *ctx) {
  struct addr_range *r = ctx;

  const char *p = strstr(line, needle);
  if (!p)
    return 1;

  /* mmode_resv0@80000000 */
  unsigned long addr;
  if (!kasld_addr_parse(p + strlen(needle), 16, &addr, NULL) ||
      addr >= KERNEL_VIRT_VAS_END)
    return 1;

  kasld_found("leaked OpenSBI DRAM physical address: 0x%016lx", addr);
  addr_range_lower(r, addr);
  return 0;
}

int main(void) {
  struct addr_range r = {0};

  kasld_info("searching dmesg for OpenSBI reserved memory regions ...");
  int ds = dmesg_search("mmode_resv0@", on_match, &r);

  if (!r.has_lo) {
    if (ds < 0)
      return KASLD_EXIT_NOPERM;
    kasld_err("OpenSBI reserved memory not found in dmesg");
    return 0;
  }

  unsigned long phys_addr = r.lo;
  kasld_result_sample(KASLD_TYPE_PHYS, REGION_DRAM_CARVEOUT, phys_addr, NULL,
                      CONF_PARSED);

  /* On older firmware, mmode_resv0 started at DRAM_BASE and the kernel
   * loaded at DRAM_BASE + RISCV_PHYS_LOAD_OFFSET. On newer firmware, the
   * reservation may be placed at an arbitrary offset within DRAM. Only derive
   * the kernel text address if the reservation appears DRAM-base-aligned (i.e.
   * aligned to at least KASLR_PHYS_ALIGN). */
  if ((phys_addr & (KASLR_PHYS_ALIGN - 1)) != 0) {
    kasld_info("note: mmode_resv0 at 0x%016lx is not %lu MiB aligned; "
               "skipping text derivation",
               phys_addr, KASLR_PHYS_ALIGN / MB);
    return 0;
  }

  unsigned long kernel_phys = phys_addr + RISCV_PHYS_LOAD_OFFSET;

  kasld_info("possible kernel physical address: 0x%016lx", kernel_phys);
  /* kernel_phys is a firmware CONVENTION (reservation + fixed load offset), not
   * an observed image address. It holds only when mmode_resv0 sits at the DRAM
   * base and the kernel is loaded immediately above it; on firmware that places
   * the reservation at an arbitrary DRAM offset, or where the physical load
   * address is randomized independently of the reservation, the true image base
   * can lie ABOVE kernel_phys. A kernel-image PHYS witness bounds the physical
   * base from above (kernel_image_phys_bound), so promoting this convention to
   * the guaranteed floor (CONF_INFERRED+) would forge a C_UPPER_BOUND that can
   * exclude the true base. Emit at CONF_HEURISTIC: it shapes the likely window
   * but the engine's floor gate keeps it out of the guaranteed one. */
  kasld_result_sample(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, kernel_phys, NULL,
                      CONF_HEURISTIC);

  kasld_info("note: the kernel virtual address cannot be derived from a "
             "physical one on RISC-V");

  return 0;
}
