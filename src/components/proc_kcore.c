// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Leak the kernel virtual image base (_text) — and, where recoverable, the
// direct-map base (page_offset_base) — from /proc/kcore's ELF program headers.
//
// /proc/kcore is the ELF core image of kernel virtual memory. It carries one
// PT_LOAD program header per kernel VA region (direct/linear map, vmalloc,
// vmemmap, and — on architectures where the kernel text has its own high
// mapping — the text). The header for the text region is built from _text
// verbatim (fs/proc/kcore.c: kclist_add(&kcore_text, _text, _end - _text,
// KCORE_TEXT)), so its p_vaddr is the randomized IMAGE base, not _stext: it is
// the start of .head.text, which on an architecture declaring a head gap sits
// below _stext by that gap. Only the ELF header + program headers are read —
// never the (huge, sparse) segment data — so this touches a few kilobytes,
// not gigabytes of kernel memory.
//
// The headers carry no label, so the image's has to be recognised. An address
// inside the text window is not enough by itself: that window is where the
// image MAY be, and on arm64, riscv64 and s390 it also admits the module
// region, vmalloc or the linear map, any of which can lie below the image. The
// image is recognised there by being mapped twice (is_second_mapping()). On
// x86_64 nothing but the image and, above it, modules can be in the window
// (TEXT_WINDOW_EXCLUSIVE), so its lowest header is the image's.
//
// A kernel built without CONFIG_ARCH_PROC_KCORE_TEXT has no header for the
// image, and no base is reported.
//
// The linear-map (KCORE_RAM) headers additionally carry both the direct-map VA
// (p_vaddr) and the physical base (p_paddr) of each RAM region. The linear map
// satisfies __va(p) = page_offset_base + (p - PHYS_OFFSET), so for any RAM
// segment page_offset_base = p_vaddr - p_paddr + PHYS_OFFSET — exact, and equal
// across every RAM segment. This recovers the randomized direct-map base
// directly (a parsed pin), where existing direct-map leaks only bound it. It is
// emitted only where PHYS_OFFSET is the true runtime physical base of the map
// (PHYS_OFFSET_EXACT — x86_64); a p_paddr of 0/-1, an implausible result, or
// disagreement across segments is rejected rather than pinned.
//
//   Data leaked:      _text (virtual image base); page_offset_base (direct-map
//                     base, where PHYS_OFFSET_EXACT)
//   Kernel subsystem: fs/proc/kcore — ELF program headers
//   Address type:     virtual (kernel text; direct map)
//   Method:           parsed (Elf phdr p_vaddr / p_paddr)
//   Gate:             opening /proc/kcore needs CAP_SYS_RAWIO (init_user_ns);
//                     reads are additionally blocked by kernel lockdown
//                     (confidentiality). The file is mode 0400 root, so an
//                     unprivileged process cannot open it — but a container
//                     granted CAP_SYS_RAWIO (e.g. docker --cap-add=SYS_RAWIO)
//                     runs as init-ns root for this check and can. This
//                     component does not test the capability: it simply tries
//                     the open, so it also fires if the file is readable for
//                     any other reason.
//
// Applies only where the kernel text has a mapping of its own, distinct from
// the direct map (TEXT_TRACKS_DIRECTMAP == 0: x86_64, arm64, riscv64, s390).
// On coupled architectures the text lives inside the direct map and is mapped
// once, so there is no header to recognise and the component is inert.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Reads the ELF program headers of /proc/kcore, the core image of kernel "
    "virtual memory. The text region's PT_LOAD header is built from _text, so "
    "its p_vaddr is the randomized kernel image base; the headers are "
    "unlabelled, so it is recognised by its place in the text window or by a "
    "physical range the linear map also covers. "
    "Only the headers are read, never the segment data. On x86_64 the "
    "linear-map headers also carry each RAM segment's virtual and physical "
    "base, recovering page_offset_base exactly. Opening /proc/kcore needs "
    "CAP_SYS_RAWIO and is blocked by kernel lockdown; the file is mode 0400 "
    "root.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:virtual\n"
           "source:files\n"
           "lockdown:confidentiality\n"
           "bypass:CAP_SYS_RAWIO\n");

#if !TEXT_TRACKS_DIRECTMAP

/* Whether a header states a physical base. Regions made of scattered pages
 * (vmalloc, vmemmap, modules) have none and carry -1. */
static int has_phys(const Elf64_Phdr *h) {
  return h->p_type == PT_LOAD && h->p_paddr != (Elf64_Addr)-1;
}

/* Whether header `i` is a second mapping of RAM that the linear map covers.
 *
 * Every RAM header belongs to the linear map, so all of them keep one distance
 * between virtual and physical address. A second mapping has a distance no
 * other header shares, and a physical range inside a RAM header's. The kernel
 * image is one, and some x86_64 kernels list per-CPU entry code as others.
 *
 * A physical base of 0 is not accepted. Kernels that do not fill the field in
 * leave 0 in every header, where it says nothing about the mapping. */
static int is_second_mapping(const Elf64_Phdr *ph, int n, int i) {
  const Elf64_Phdr *h = &ph[i];
  int in_ram = 0;

  if (!has_phys(h) || h->p_paddr == 0)
    return 0;
  for (int j = 0; j < n; j++) {
    const Elf64_Phdr *r = &ph[j];
    if (j == i || !has_phys(r))
      continue;
    if (r->p_vaddr - r->p_paddr == h->p_vaddr - h->p_paddr)
      return 0;
    if (h->p_paddr >= r->p_paddr &&
        h->p_paddr + h->p_memsz <= r->p_paddr + r->p_memsz)
      in_ram = 1;
  }
  return in_ram;
}

/* The image base, or 0 where no header is certain to be the image's. */
static unsigned long find_image_base(const Elf64_Phdr *ph, int n) {
  unsigned long base = 0;

  for (int i = 0; i < n; i++) {
    unsigned long va = (unsigned long)ph[i].p_vaddr;
    if (ph[i].p_type != PT_LOAD || !kasld_addr_is_kernel_text(va))
      continue;
    if (TEXT_WINDOW_EXCLUSIVE) {
      if (base == 0 || va < base)
        base = va;
    } else if (is_second_mapping(ph, n, i)) {
      if (base != 0)
        return 0; /* two candidates: neither can be preferred */
      base = va;
    }
  }
  return base;
}

#if PHYS_OFFSET_EXACT
/* The direct-map base, or 0 where the headers state none or disagree.
 *
 * A linear-map header's p_vaddr is a direct-map VA and p_paddr its physical
 * base. A header without a physical base (0 or -1), or a value that does not
 * land at a plausible linear-map base, is skipped. So is a second mapping: it
 * lies in the same range of addresses but outside the linear map. */
static unsigned long find_directmap_base(const Elf64_Phdr *ph, int n) {
  unsigned long base = 0;

  for (int i = 0; i < n; i++) {
    unsigned long va = (unsigned long)ph[i].p_vaddr;
    unsigned long pa = (unsigned long)ph[i].p_paddr;
    if (!has_phys(&ph[i]) || pa == 0 || pa >= va ||
        !kasld_addr_is_directmap(va) || is_second_mapping(ph, n, i))
      continue;
    unsigned long cand = va - pa + (unsigned long)PHYS_OFFSET;
    if (!kasld_addr_is_directmap(cand))
      continue;
    if (base != 0 && cand != base)
      return 0;
    base = cand;
  }
  return base;
}
#endif

/* Read the whole program header table into a new allocation. Returns the number
 * of headers, or 0 where the file is not a complete 64-bit ELF core. */
static int read_phdrs(int fd, Elf64_Phdr **out) {
  /* All decoupled-text arches are LP64, so kcore is a 64-bit ELF core. */
  Elf64_Ehdr eh;
  if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh) ||
      memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
      eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_type != ET_CORE ||
      eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 ||
      eh.e_phnum == PN_XNUM)
    return 0;

  size_t len = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
  Elf64_Phdr *ph = malloc(len);
  if (!ph)
    return 0;
  if (pread(fd, ph, len, (off_t)eh.e_phoff) != (ssize_t)len) {
    free(ph);
    return 0;
  }
  *out = ph;
  return eh.e_phnum;
}

int main(int argc, char **argv) {
  kasld_cli(argc, argv);

  kasld_info("reading /proc/kcore program headers for the kernel text and "
             "direct-map segments ...");
  int fd = kasld_open("/proc/kcore", O_RDONLY);
  if (fd < 0)
    return (errno == EACCES || errno == EPERM) ? KASLD_EXIT_NOPERM
                                               : KASLD_EXIT_UNAVAILABLE;

  Elf64_Phdr *ph = NULL;
  int n = read_phdrs(fd, &ph);
  close(fd);
  if (n == 0) {
    kasld_err("/proc/kcore is not a parseable 64-bit ELF core");
    return KASLD_EXIT_UNAVAILABLE;
  }
  unsigned long image_base = find_image_base(ph, n);
#if PHYS_OFFSET_EXACT
  unsigned long directmap_base = find_directmap_base(ph, n);
#endif
  free(ph);

  int found = 0;
  if (image_base != 0) {
    kasld_found("kernel image base (_text) from /proc/kcore program headers: "
                "0x%lx",
                image_base);
    /* REGION_KERNEL_IMAGE, because the value IS the image base. A KERNEL_TEXT
     * base is read as _stext and normalised down by the head gap, which on an
     * arch declaring one lands below _text and excludes the true base. */
    kasld_result_base(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, image_base, "_text",
                      CONF_PARSED);
    found = 1;
  }
#if PHYS_OFFSET_EXACT
  if (directmap_base != 0) {
    kasld_found("direct-map base (page_offset_base) from /proc/kcore program "
                "headers: 0x%lx",
                directmap_base);
    /* The exact left edge of the linear map, not merely a directmap address:
     * emit it as the SF_VIRT_PAGE_OFFSET scalar so the engine pins
     * Q_PAGE_OFFSET outright, rather than as a REGION_DIRECTMAP base (which
     * memory-map projections use for __va(lowest_RAM) — an upper bound on the
     * base). */
    kasld_emit_scalar(SF_VIRT_PAGE_OFFSET, directmap_base, CONF_PARSED);
    found = 1;
  }
#endif

  if (!found)
    kasld_err("no kernel-text or direct-map PT_LOAD segment identified in "
              "/proc/kcore");
  return 0;
}

#else /* TEXT_TRACKS_DIRECTMAP: the image has no mapping of its own */

int main(void) { return 0; }

#endif
