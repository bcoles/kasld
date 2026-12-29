// This file is part of KASLD - https://github.com/bcoles/kasld
//
// free_reserved_area() printed virtual memory layout information to dmesg
// for SMP kernels. The kernel prints one line per freed section:
//
//   pr_info("Freeing %s memory: %ldK (%p - %p)\n", s, ..., start, end);
//
// x86:
// Freeing unused kernel memory: 872K (c19b4000 - c1a8e000)
//
// x86_64:
// Freeing unused kernel memory: 1476K (ffffffff81f41000 - ffffffff820b2000)
//
// arm64:
// Freeing unused kernel memory: 1024K (ffff000008d90000 - ffff000008e90000)
// Freeing initrd memory: 16776K (ffff80005745b000 - ffff8000584bd000)
//
// ppc64:
// Freeing unused kernel memory: 960K (c000000000920000 - c000000000a10000)
//
// Removed in kernel v4.10-rc1 on 2016-10-26:
// https://github.com/torvalds/linux/commit/adb1fe9ae2ee6ef6bc10f3d5a588020e7664dfa7
//
// Leak primitive:
//   Data leaked:      kernel virtual addresses (freed memory section
//   boundaries) Kernel subsystem: mm — free_reserved_area() (pr_info with %p)
//   Data structure:   freed section start/end virtual addresses
//   Address type:     virtual (kernel text / initrd)
//   Method:           parsed (dmesg string)
//   Status:           removed in v4.10 (commit adb1fe9ae2ee)
//   Access check:     do_syslog() → check_syslog_permissions(); gated by
//                     dmesg_restrict
//   Source:
//   https://elixir.bootlin.com/linux/v4.9/source/mm/page_alloc.c
//
// Mitigations:
//   Removed in v4.10 (pr_info with raw %p replaced). Access gated by
//   dmesg_restrict (see dmesg.h for shared access gate details).
//
// Requires:
// - kernel.dmesg_restrict = 0; or CAP_SYSLOG capabilities; or
//   readable /var/log/dmesg.
//
// References:
// https://web.archive.org/web/20171029060939/http://www.blackbunny.io/linux-kernel-x86-64-bypass-smep-kaslr-kptr_restric/
// https://github.com/torvalds/linux/commit/adb1fe9ae2ee6ef6bc10f3d5a588020e7664dfa7
// https://github.com/xairy/kernel-exploits/blob/master/CVE-2017-1000112/poc.c
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/dmesg.h"
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN("Searches dmesg for 'Freeing ... memory' messages from "
              "free_reserved_area() that print kernel virtual addresses. These "
              "messages were removed in v4.10. On older kernels, they reveal "
              "kernel text and init section virtual addresses. Access is gated "
              "by dmesg_restrict.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:virtual\n"
           "source:files\n"
           "sysctl:dmesg_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "fallback:/var/log/dmesg\n"
           "patch:v4.10\n");

/* The pieces of the kernel image a kernel frees once it has booted: the init
 * section and the gaps around .rodata, two tables of instruction patches, and
 * the arm32 code copied to tightly coupled memory. */
static const char *const image_names[] = {
    "unused kernel",
    "SMP alternatives",
    "alternatives",
    "TCM link",
};

static int name_is(const char *name, size_t len, const char *want) {
  return len == strlen(want) && strncmp(name, want, len) == 0;
}

/* The region a freed range belongs to. The text window alone does not say: on
 * most architectures it also holds the linear map, where the initrd is, and an
 * initrd taken for the image bounds the image base by an unrelated address.
 *
 * Nor does the name alone, for a piece of the image. Some kernels print the
 * address of its alias in the linear map: arm64 for the init section, x86_64
 * for the gaps around .rodata. That is the image's own address where the image
 * is part of the linear map, and lies outside the window on x86_64. Elsewhere
 * the alias can lie in the window too, far from the image, so the address may
 * be either. */
static enum kasld_region freed_region(const char *name, size_t len,
                                      unsigned long addr) {
  if (name_is(name, len, "initrd"))
    return REGION_INITRD;
  if (!kasld_addr_is_kernel_text(addr))
    return REGION_DIRECTMAP;
  if (TEXT_TRACKS_DIRECTMAP || TEXT_WINDOW_EXCLUSIVE)
    for (size_t i = 0; i < sizeof(image_names) / sizeof(image_names[0]); i++)
      if (name_is(name, len, image_names[i]))
        return REGION_KERNEL_IMAGE;
  return REGION_KERNEL_TEXT_BAND;
}

/* Parse a "Freeing <name> memory: <size>K (<start> - <end>)" line.
 * Emits a kasld_result_sample() for the start address. Returns 1 on success. */
static int on_match(const char *line, void *ctx) {
  (void)ctx;
  const char *name;
  const char *name_end;
  const char *paren;
  unsigned long addr;

  name = strstr(line, "Freeing ");
  if (name == NULL)
    return 1;
  name += 8; /* skip "Freeing " */

  name_end = strstr(name, " memory:");
  if (name_end == NULL)
    return 1;

  paren = strchr(name_end, '(');
  if (paren == NULL)
    return 1;

  if (!kasld_addr_parse(paren + 1, 16, &addr, NULL) || addr == 0)
    return 1;

  if (!kasld_addr_is_kernel_vas(addr))
    return 1;

  kasld_found("leaked address: %lx", addr);
  kasld_result_sample(KASLD_TYPE_VIRT,
                      freed_region(name, (size_t)(name_end - name), addr), addr,
                      NULL, CONF_PARSED);

  return 1; /* keep scanning for more sections */
}

int main(void) {
  kasld_info("searching dmesg for free_reserved_area() info ...");
  int found = dmesg_search("Freeing ", on_match, NULL);
  if (found < 0)
    return KASLD_EXIT_NOPERM;
  if (!found)
    kasld_err("free_reserved_area info not found in dmesg");
  return 0;
}
