// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Read kernel-image extents from /proc/iomem ("Kernel code/data/bss").
//
// Parsed physical kernel-image leak — emits the extents the kernel published.
//   Purpose: x86 /proc/iomem nests three top-level "System RAM" sub-entries
//   labeled "Kernel code", "Kernel data", and "Kernel bss". Each is the
//   exact physical range the corresponding ELF section was loaded at.
//   "Kernel code" starts at __pa_symbol(_text) (the image base) except on
//   arm64, so it is emitted as PHYS REGION_KERNEL_IMAGE; "Kernel data"/"Kernel
//   bss" as KERNEL_DATA / KERNEL_BSS. This gives the engine the tightest
//   possible bound on Q_PHYS_IMAGE_BASE (pinned exactly by
//   text_pin_from_observation when the KERNEL_IMAGE range arrives as a POS_BASE
//   record; the upper edge of the image is absorbed by
//   kernel_image_phys_bound's image-size constraints) — much tighter than the
//   wide arch ceiling.
//
//   On arm64 the line starts at _text on some kernels and at _stext, 64 KiB
//   above it, on others. It bounds the base to those two addresses there (see
//   emit_kernel_code).
//
// Access: /proc/iomem is world-readable but the physical addresses are masked
//   to 0 unless the caller has CAP_SYS_ADMIN (file_ns_capable(CAP_SYS_ADMIN) in
//   the kernel's r_show()). This is independent of kptr_restrict — the
//   addresses stay masked for an unprivileged reader even at kptr_restrict = 0.
//   Detect masking (first valid line reads as 00000000-00000000) and emit
//   nothing in that case — the alternative would be to emit a "phys text at 0"
//   bound, which is harmful nonsense.
//
// Format (one line per range, indentation indicates nesting):
//   80000000-bfffffff : System RAM
//     1bc00000-1d336cef : Kernel code
//     1e600000-1ead557f : Kernel data
//     1f047000-1f5fffff : Kernel bss
//
// Scope: arches that publish kernel-image extents via the generic
// iomem_resource path (setup.c of x86, s390, arm, arm64, riscv, mips and
// loongarch). The detection is label-driven (`Kernel code` etc.), so the
// component is harmless on arches that don't emit these labels: the parser
// finds no matching line and emits nothing.
//
// References:
// arch/x86/kernel/setup.c reserve_real_mode() +
// insert_resource(&iomem_resource, &code_resource);
// ---
// <bcoles@gmail.com>

#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kasld/constraint.h"
#include "include/kasld/sysroot.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

KASLD_EXPLAIN(
    "Parses /proc/iomem for the kernel-image sub-entries (\"Kernel code\", "
    "\"Kernel data\", \"Kernel bss\") and emits each as a PHYS extent on "
    "REGION_KERNEL_IMAGE / KERNEL_DATA / KERNEL_BSS. These are the "
    "authoritative physical placement of the running kernel image. On arm64 "
    "the code line starts at either _text or _stext, so it bounds the image "
    "base to two addresses instead of naming it. x86 and s390 emit these "
    "labels in their setup code; harmless on arches that don't (no matching "
    "line -> no emission). /proc/iomem requires CAP_SYS_ADMIN for unmasked "
    "addresses; emits nothing under masking.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:physical\n"
           "source:files\n"
           "bypass:CAP_SYS_ADMIN\n");

/* Map one of the kernel-image iomem labels to its KASLD region.
 *
 * "Kernel code" is REGION_KERNEL_IMAGE and not REGION_KERNEL_TEXT: a
 * KERNEL_TEXT base is read as _stext, and the line starts at _text on every
 * arch but arm64. There it is one of the two, and emit_kernel_code claims
 * neither. */
static int region_from_label(const char *label, enum kasld_region *r,
                             const char **wire) {
  if (strcmp(label, "Kernel code") == 0) {
    *r = REGION_KERNEL_IMAGE;
    *wire = "kernel_code";
    return 1;
  }
  if (strcmp(label, "Kernel data") == 0) {
    *r = REGION_KERNEL_DATA;
    *wire = "kernel_data";
    return 1;
  }
  if (strcmp(label, "Kernel bss") == 0) {
    *r = REGION_KERNEL_BSS;
    *wire = "kernel_bss";
    return 1;
  }
  return 0;
}

#if defined(__aarch64__)
/* The distance from _text to _stext on the arm64 kernels whose "Kernel code"
 * starts at _stext. e2a073dde921 made that change and, in the same commit,
 * aligned .text to SEGMENT_ALIGN (64 KiB); the head section below it holds only
 * the boot and EFI headers, which fit in that size. This is not
 * STEXT_OFFSET_MAX, which also covers kernels whose line starts at _text. */
#define ARM64_CODE_HEAD_GAP 0x10000ul
#endif

/* Emit the "Kernel code" extent.
 *
 * Its start is the image base, __pa_symbol(_text), on every arch but arm64.
 * There setup.c used _text, then _stext from e2a073dde921 (v5.11), then _text
 * again from 5973a62efa34 (v6.18, and stable kernels that carry it). Nothing in
 * the file says which, so the base is either the start or 64 KiB below it. The
 * start is emitted as a point inside the image, which bounds the base from
 * above, with the lower of the two as a direct lower bound. */
static void emit_kernel_code(unsigned long lo, unsigned long hi,
                             const char *name) {
#if defined(__aarch64__)
  (void)hi;
  kasld_result_sample(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, lo, name,
                      CONF_PARSED);
  if (lo > ARM64_CODE_HEAD_GAP)
    kasld_emit_constraint(Q_PHYS_IMAGE_BASE, C_LOWER_BOUND,
                          lo - ARM64_CODE_HEAD_GAP, CONF_PARSED);
#else
  kasld_result_range(KASLD_TYPE_PHYS, REGION_KERNEL_IMAGE, lo, hi, name,
                     CONF_PARSED);
#endif
}

int main(void) {
  kasld_info("reading /proc/iomem for Kernel code/data/bss entries ...");

  FILE *f = kasld_fopen("/proc/iomem", "r");
  if (!f) {
    kasld_err("/proc/iomem unavailable");
    return (errno == EACCES || errno == EPERM) ? KASLD_EXIT_NOPERM
                                               : KASLD_EXIT_UNAVAILABLE;
  }

  /* Detect CAP_SYS_ADMIN masking by scanning a few lines for a real address.
   * If every line up to a small cap reads as 00000000-00000000, the file is
   * masked and unusable. */
  int saw_real_addr = 0;
  char line[256];
  long start_pos = ftell(f);
  for (int i = 0; i < 32 && fgets(line, sizeof(line), f); i++) {
    unsigned long lo = 0, hi = 0;
    const char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    const char *e;
    if (kasld_addr_parse(p, 16, &lo, &e) && *e == '-' &&
        kasld_addr_parse(e + 1, 16, &hi, NULL) && (lo != 0 || hi != 0)) {
      saw_real_addr = 1;
      break;
    }
  }
  if (!saw_real_addr) {
    kasld_err("/proc/iomem appears masked (needs CAP_SYS_ADMIN); "
              "addresses read as 0");
    fclose(f);
    /* Masking is an access restriction (CAP_SYS_ADMIN), not a missing source —
     * report it as access-denied, mirroring proc_kallsyms's kptr_restrict
     * all-zero path. */
    return KASLD_EXIT_NOPERM;
  }
  fseek(f, start_pos, SEEK_SET);

  int emitted = 0;
  while (fgets(line, sizeof(line), f)) {
    const char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    unsigned long lo = 0, hi = 0;
    char label[128] = {0};
    /* Both edges must be representable: a PAE map names physical addresses
     * above the word on a 32-bit build, and half-parsing one would emit a
     * region the kernel never reported. */
    const char *e;
    if (!kasld_addr_parse(p, 16, &lo, &e) || *e != '-' ||
        !kasld_addr_parse(e + 1, 16, &hi, &e))
      continue;
    if (sscanf(e, " : %127[^\n]", label) != 1)
      continue;
    if (hi < lo)
      continue;
    enum kasld_region region;
    const char *name_wire;
    if (!region_from_label(label, &region, &name_wire))
      continue;
    kasld_found("iomem %s -> phys [%#lx, %#lx]", label, lo, hi);
    if (region == REGION_KERNEL_IMAGE)
      emit_kernel_code(lo, hi, name_wire);
    else
      kasld_result_range(KASLD_TYPE_PHYS, region, lo, hi, name_wire,
                         CONF_PARSED);
    emitted++;
  }
  fclose(f);
  if (emitted == 0)
    kasld_err("no Kernel code/data/bss entries found in /proc/iomem");
  return 0;
}
