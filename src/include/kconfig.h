// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Shared kernel config parsing helpers.
//
// Provides is_kconfig_set(), get_kconfig_page_offset(), and
// kconfig_has_kaslr() for use by boot_config.c and proc_config.c.
//
// All functions operate on an already-opened seekable FILE* — the caller
// is responsible for opening the config source (boot file, /proc/config.gz,
// etc.) and closing it afterwards.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_KCONFIG_H
#define KASLD_KCONFIG_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The running kernel's own config, where it was built with
 * CONFIG_IKCONFIG_PROC. */
#define PROC_CONFIG_GZ "/proc/config.gz"

/* Check if a kernel config option is set (CONFIG_FOO=y).
 * Rewinds fp before searching. Returns 1 if set, 0 otherwise. */
__attribute__((unused)) static int is_kconfig_set(FILE *fp,
                                                  const char *config) {
  char pattern[BUFSIZ], buf[BUFSIZ];

  snprintf(pattern, sizeof(pattern), "%s=y", config);
  rewind(fp);

  printf("[.] checking for %s... \n", config);

  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, pattern, strlen(pattern)) == 0)
      return 1;
  }

  return 0;
}

/* What a config says of a yes/no option: 1 for "=y", 0 for "is not set", and -1
 * where neither line is in it. */
__attribute__((unused)) static int kconfig_bool(FILE *fp, const char *option) {
  const size_t len = strlen(option);
  char buf[BUFSIZ];

  rewind(fp);
  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, option, len) == 0 && strncmp(buf + len, "=y", 2) == 0)
      return 1;
    if (strncmp(buf, "# ", 2) == 0 && strncmp(buf + 2, option, len) == 0 &&
        strncmp(buf + 2 + len, " is not set", 11) == 0)
      return 0;
  }
  return -1;
}

/* Value of a "CONFIG_<KEY>=<number>" option (strtoul base 0, so decimal or
 * 0x-hex), or 0 if the option is absent or malformed. `key` must include the
 * trailing '=' (e.g. "CONFIG_PAGE_OFFSET="). */
__attribute__((unused)) static unsigned long
kconfig_get_ulong(FILE *fp, const char *key) {
  const size_t keylen = strlen(key);
  char buf[BUFSIZ];

  rewind(fp);

  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, key, keylen) == 0) {
      char *end;
      unsigned long val = strtoul(buf + keylen, &end, 0);
      if (end != buf + keylen && val > 0)
        return val;
    }
  }
  return 0;
}

/* Search for CONFIG_PAGE_OFFSET=0x... in the kernel config.
 * Falls back to CONFIG_VMSPLIT_* choices (x86_32, arm32).
 * Returns the value, or 0 if not found.
 * __attribute__((unused)): callers gate use on PAGE_OFFSET_FROM_CONFIG, so this
 * is unreferenced on arches where CONFIG_PAGE_OFFSET != runtime page_offset. */
__attribute__((unused)) static unsigned long get_kconfig_page_offset(FILE *fp) {
  const char *key = "CONFIG_PAGE_OFFSET=";
  size_t keylen = strlen(key);
  char buf[BUFSIZ];

  rewind(fp);

  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, key, keylen) == 0) {
      unsigned long val = strtoul(buf + keylen, NULL, 0);
      if (val)
        return val;
    }
  }

  /* Fallback: check CONFIG_VMSPLIT_* choices (x86_32, arm32) */
  const struct {
    const char *config;
    unsigned long virt_page_offset;
  } vmsplit_map[] = {
      {"CONFIG_VMSPLIT_1G", 0x40000000ul},
      {"CONFIG_VMSPLIT_2G", 0x80000000ul},
      {"CONFIG_VMSPLIT_2G_OPT", 0x78000000ul},
      {"CONFIG_VMSPLIT_3G", 0xc0000000ul},
      {"CONFIG_VMSPLIT_3G_OPT", 0xb0000000ul},
      {NULL, 0},
  };

  for (int i = 0; vmsplit_map[i].config; i++) {
    if (is_kconfig_set(fp, vmsplit_map[i].config))
      return vmsplit_map[i].virt_page_offset;
  }

  return 0;
}

/* Search for CONFIG_PHYSICAL_START=0x... in the kernel config.
 * Returns the value, or 0 if not found. x86 only — other arches don't
 * have this knob (riscv64 has CONFIG_RISCV_BASE_ADDRESS, arm64 doesn't
 * have one at all; defer arch-specific siblings until needed). */
static unsigned long __attribute__((unused))
get_kconfig_physical_start(FILE *fp) {
  const char *key = "CONFIG_PHYSICAL_START=";
  size_t keylen = strlen(key);
  char buf[BUFSIZ];

  rewind(fp);

  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, key, keylen) == 0)
      return strtoul(buf + keylen, NULL, 0);
  }
  return 0;
}

/* Search for CONFIG_PHYSICAL_ALIGN=0x... in the kernel config — the x86
 * KASLR slot granularity (= boot_params.hdr.kernel_alignment). x86 only;
 * Kconfig minimum is 0x2000 on X86_32 and 0x200000 on X86_64, up to
 * 0x1000000. Returns the value, or 0 if not
 * found. Fallback for systems where /sys/kernel/boot_params/data is
 * unreadable; boot_params_kaslr_align consumes the value identically via
 * SF_PHYS_KERNEL_ALIGN regardless of source. */
static unsigned long __attribute__((unused))
get_kconfig_physical_align(FILE *fp) {
  const char *key = "CONFIG_PHYSICAL_ALIGN=";
  size_t keylen = strlen(key);
  char buf[BUFSIZ];

  rewind(fp);

  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, key, keylen) == 0)
      return strtoul(buf + keylen, NULL, 0);
  }
  return 0;
}

/* CONFIG_KERNEL_IMAGE_BASE on s390, as far as a kernel config settles it.
 * Returns 1 and writes the address, or 0 where the config does not say.
 *
 * The option came in v6.10 with the separate kernel mapping, and a kernel
 * without it runs in the identity mapping, at the address it was loaded at. For
 * that one the address written is 0 -- if the file is whole. CONFIG_CCW is set
 * in every s390 kernel and comes after the option, so its line shows the file
 * was read past the place. */
static int __attribute__((unused))
kconfig_s390_image_base(FILE *fp, unsigned long *base) {
  static const char key[] = "CONFIG_KERNEL_IMAGE_BASE=";
  static const char later[] = "CONFIG_CCW=y";
  char buf[BUFSIZ];
  int past = 0;

  *base = 0;
  if (!is_kconfig_set(fp, "CONFIG_S390"))
    return 0;

  rewind(fp);
  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, key, sizeof(key) - 1) == 0) {
      *base = strtoul(buf + sizeof(key) - 1, NULL, 0);
      return 1;
    }
    if (strncmp(buf, later, sizeof(later) - 1) == 0)
      past = 1;
  }
  return past;
}

/* The virtual address a kernel config says the image was linked at, or 0 where
 * it does not say.
 *
 * powerpc names it: CONFIG_KERNEL_START is KERNELBASE.
 *
 * mips names it in a crash-dump kernel alone, as CONFIG_PHYSICAL_START, which
 * holds a virtual address there and overrides the board's. Otherwise the board
 * decides (load-y in arch/mips/Makefile and arch/mips/<board>/Platform). Two
 * are known here, both at the same address: Malta and the generic board, and
 * Malta only without CONFIG_KVM_GUEST, which moved it. Any other board is
 * declined. CONFIG_MIPS_GENERIC does not name the generic board, because others
 * select it.
 *
 * mips writes these addresses sign-extended to 64 bits whatever the kernel's
 * width, so the value is narrowed for a 32-bit kernel, and a kernel of the
 * other width than this build is declined. */
static unsigned long __attribute__((unused)) kconfig_link_base(FILE *fp) {
  static const char ppc_start[] = "CONFIG_KERNEL_START=";
  static const char mips_start[] = "CONFIG_PHYSICAL_START=";
  unsigned long long ppc = 0, crash = 0;
  int mips = 0, known_board = 0, kvm_guest = 0, is64 = 0;
  char buf[BUFSIZ];

  rewind(fp);

  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strncmp(buf, ppc_start, sizeof(ppc_start) - 1) == 0)
      ppc = strtoull(buf + sizeof(ppc_start) - 1, NULL, 0);
    else if (strncmp(buf, mips_start, sizeof(mips_start) - 1) == 0)
      crash = strtoull(buf + sizeof(mips_start) - 1, NULL, 0);
    else if (strcmp(buf, "CONFIG_MIPS=y\n") == 0)
      mips = 1;
    else if (strcmp(buf, "CONFIG_MIPS_MALTA=y\n") == 0 ||
             strcmp(buf, "CONFIG_MIPS_GENERIC_KERNEL=y\n") == 0)
      known_board = 1;
    else if (strcmp(buf, "CONFIG_KVM_GUEST=y\n") == 0)
      kvm_guest = 1;
    else if (strcmp(buf, "CONFIG_64BIT=y\n") == 0)
      is64 = 1;
  }

  if (!mips)
    return ppc == (unsigned long)ppc ? (unsigned long)ppc : 0;

  if (is64 != (sizeof(unsigned long) == 8))
    return 0;
  if (!crash && known_board && !kvm_guest)
    crash = 0xffffffff80100000ull;
  return (unsigned long)(is64 ? crash : crash & 0xffffffffull);
}

/* TEXT_OFFSET on arm64, as far as a kernel config settles it. Returns 1 and
 * writes the offset, or 0 where the config does not say.
 *
 * CONFIG_ARM64_RANDOMIZE_TEXT_OFFSET existed for as long as the constant was
 * nonzero and had no dependencies, so a config from such a kernel always names
 * it: "not set" states the default. "=y" gives the image a random offset this
 * file does not record. A config that never names it belongs to a kernel with
 * no offset -- if the file is whole. CONFIG_ARM64_RELOC_TEST ends the menu the
 * option was in, so its line shows the file was read past the place. */
static int __attribute__((unused))
kconfig_arm64_text_offset(FILE *fp, unsigned long *offset) {
  static const char opt[] = "CONFIG_ARM64_RANDOMIZE_TEXT_OFFSET";
  static const char last[] = "CONFIG_ARM64_RELOC_TEST";
  char buf[BUFSIZ];
  int past = 0;

  *offset = 0;
  if (!is_kconfig_set(fp, "CONFIG_ARM64"))
    return 0;

  rewind(fp);
  while (fgets(buf, sizeof(buf), fp) != NULL) {
    const char *name = strncmp(buf, "# ", 2) == 0 ? buf + 2 : buf;
    if (strncmp(name, opt, sizeof(opt) - 1) == 0) {
      if (strncmp(name + sizeof(opt) - 1, " is not set", 11) != 0)
        return 0;
      *offset = 0x80000ul;
      return 1;
    }
    if (strncmp(name, last, sizeof(last) - 1) == 0)
      past = 1;
  }
  return past;
}

/* The page size a kernel config names, in bytes, or 0 where it names none.
 *
 * Each size a kernel can be built with is an option of its own. arm64 and
 * powerpc have their own spelling, and the others share one. */
static unsigned long __attribute__((unused)) kconfig_page_size(FILE *fp) {
  char buf[BUFSIZ];

  rewind(fp);
  while (fgets(buf, sizeof(buf), fp) != NULL) {
    unsigned long kib = 0;
    char set = 0;
    if ((sscanf(buf, "CONFIG_PAGE_SIZE_%luKB=%c", &kib, &set) == 2 ||
         sscanf(buf, "CONFIG_ARM64_%luK_PAGES=%c", &kib, &set) == 2 ||
         sscanf(buf, "CONFIG_PPC_%luK_PAGES=%c", &kib, &set) == 2) &&
        set == 'y')
      return kib * 1024;
  }
  return 0;
}

/* The width of an arm64 kernel's own addresses, or 0 where its config does not
 * settle it. A kernel built for 52 bits uses fewer on a CPU without them. */
static unsigned long __attribute__((unused)) kconfig_arm64_va_bits(FILE *fp) {
  const unsigned long bits = kconfig_get_ulong(fp, "CONFIG_ARM64_VA_BITS=");
  return bits == 52 ? 0 : bits;
}

/* Whether a config is from a riscv64 kernel that has no CONFIG_PAGE_OFFSET.
 *
 * Up to v6.14 the option had a value in every riscv config, so a whole file
 * that does not name it is from a later kernel. It stood between CONFIG_MMU and
 * CONFIG_PGTABLE_LEVELS, which every one of these configs names, so a file with
 * both was read past the place. A kernel without an MMU has no direct map to
 * place. */
static int __attribute__((unused)) kconfig_riscv64_no_page_offset(FILE *fp) {
  static const char mmu[] = "CONFIG_MMU=y";
  static const char levels[] = "CONFIG_PGTABLE_LEVELS=";
  char buf[BUFSIZ];
  int seen_mmu = 0, past = 0;

  if (!is_kconfig_set(fp, "CONFIG_RISCV") ||
      !is_kconfig_set(fp, "CONFIG_64BIT"))
    return 0;

  rewind(fp);
  while (fgets(buf, sizeof(buf), fp) != NULL) {
    if (strstr(buf, "CONFIG_PAGE_OFFSET") != NULL)
      return 0;
    if (strncmp(buf, mmu, sizeof(mmu) - 1) == 0)
      seen_mmu = 1;
    else if (seen_mmu && strncmp(buf, levels, sizeof(levels) - 1) == 0)
      past = 1;
  }
  return past;
}

/* Check if the kernel was compiled with KASLR support
 * (CONFIG_RANDOMIZE_BASE=y).
 *
 * CONFIG_RANDOMIZE_BASE alone is the signal on every architecture, though not
 * for one reason: x86 makes CONFIG_RELOCATABLE a hard Kconfig dependency of it,
 * arm64 has RANDOMIZE_BASE `select RELOCATABLE`, and on s390 the two are
 * unrelated. Either way a set RANDOMIZE_BASE settles it, and no arch needs
 * RELOCATABLE read alongside. Several arches that do define RELOCATABLE use it
 * for purposes of their own (powerpc for kdump, for one), so its state answers
 * a different question.
 *
 * Returns 1 when CONFIG_RANDOMIZE_BASE=y is present (KASLR compiled in), 0 when
 * "# CONFIG_RANDOMIZE_BASE is not set" is present (compiled out), and -1 when
 * neither line is seen. Those are the only two forms a generated .config can
 * carry for this bool -- Kconfig writes an unset bool as the "is not set"
 * comment, never "=n", and the build re-normalizes .config before compiling, so
 * /proc/config.gz and /boot/config never show "=n". The -1 case is
 * load-bearing for soundness: a truncated
 * decompression (a zcat killed mid-stream leaves a non-empty but partial
 * prefix), a mid-scan read error, or a config from an arch without the option
 * all leave neither token — and the KASLR-disabled pin must NOT be asserted
 * from the mere absence of "=y", which would pin the base to the compile-time
 * default on an incompletely read config. Keying on the positive "is not set"
 * token instead means absence-of-evidence never narrows the window. A
 * caller treats a non-zero return (1 or -1) as "not off" and asserts disabled
 * only on 0. */
__attribute__((unused)) static int kconfig_has_kaslr(FILE *fp) {
  return kconfig_bool(fp, "CONFIG_RANDOMIZE_BASE");
}

#endif /* KASLD_KCONFIG_H */
