// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Kernel boot_config reader (/boot/config-*, /lib/modules/*/...), no
// privileges.
//
// Every component that reads a config from disk opens it here. Reads route
// through the kasld_* wrappers, so it is KASLD_SYSROOT-aware. Release-keyed
// paths are tried first (bound to the running kernel), the unkeyed /boot/config
// last. That one is flagged as weak, and so is any file beside a kernel that
// publishes its own config, so callers can hold its facts below the guaranteed
// floor. A file that the boot stub's record proves to be another kernel's is
// passed over.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_BOOTCONFIG_H
#define KASLD_BOOTCONFIG_H

#include "../kconfig.h"
#include "boot_params.h"
#include "cli.h"
#include "sysroot.h"

#include <errno.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

/* Whether an open config is proven to describe a kernel other than the running
 * one.
 *
 * A release-keyed path is no proof that it describes this one: a build tree can
 * be reconfigured after its kernel was installed, a kernel rebuilt under the
 * same release, and a container image can hold any file. The x86 boot stub sets
 * its KASLR flag only in code built under CONFIG_RANDOMIZE_BASE, so where the
 * flag is set and the config has that option unset, the file is not this
 * kernel's. Every other answer in it is then as foreign as that one.
 *
 * 0 is no proof that the file is this kernel's. The record is read on x86
 * alone, and a clear flag is what `nokaslr` leaves too. */
__attribute__((unused)) static int kasld_config_is_foreign(FILE *fp) {
  return kasld_read_boot_kaslr_randomized() == 1 && kconfig_has_kaslr(fp) == 0;
}

/* Set when a candidate config existed but could not be read. /boot is mode
 * 0700 root on a number of distributions, so a denied config is a routine
 * outcome and a different fact from a kernel built without one. Read it after
 * kasld_open_boot_config returns NULL. */
__attribute__((unused)) static int kasld_boot_config_denied;

/* Open one candidate, or NULL where it is absent, denied or another kernel's.
 * The stream is at its start: a caller may scan it without rewinding. */
__attribute__((unused)) static FILE *kasld_open_config_at(const char *path) {
  FILE *fp = kasld_fopen(path, "r");
  if (!fp) {
    if (errno == EACCES || errno == EPERM)
      kasld_boot_config_denied = 1;
    return NULL;
  }
  if (kasld_config_is_foreign(fp)) {
    kasld_err(
        "%s has CONFIG_RANDOMIZE_BASE unset, but the boot stub randomized "
        "this kernel: ignoring the file",
        path);
    fclose(fp);
    return NULL;
  }
  rewind(fp);
  return fp;
}

/* Whether the running kernel publishes its own config. Being able to open it is
 * the whole question: what it says is proc_config's to read. */
__attribute__((unused)) static int kasld_kernel_publishes_config(void) {
  int fd = kasld_open(PROC_CONFIG_GZ, O_RDONLY);
  if (fd < 0)
    return 0;
  close(fd);
  return 1;
}

/* Open the kernel config file. Release-keyed paths are tried FIRST — they are
 * installed by the running kernel's own package for this exact uname release,
 * so their Kconfig answers describe the running kernel. The unkeyed
 * /boot/config is tried LAST as a best-effort fallback: it carries no release
 * binding (it may be a leftover from another kernel or a rescue image). A file
 * proven foreign is passed over at either kind of path, and the next one tried.
 *
 * *is_weak (if non-NULL) is set to 1 where the file proves nothing about the
 * running kernel, and callers demote its facts below the guaranteed floor. That
 * is the unkeyed file, and any file where the kernel publishes its own config:
 * the one on disk is then a copy, which can be stale at any path, and where the
 * two differ the kernel's own is right. */
__attribute__((unused)) static FILE *kasld_open_boot_config(int *is_weak) {
  const int own = kasld_kernel_publishes_config();
  if (is_weak)
    *is_weak = own;
  kasld_boot_config_denied = 0;

  struct utsname uts;
  if (kasld_uname(&uts) == 0) {
    /* Split either side of the release rather than held as three format
     * strings: a format reaching snprintf through an array cannot be checked
     * against its argument, while one literal with the varying parts passed as
     * arguments is checked in full. */
    static const struct {
      const char *pre, *post;
    } cand[] = {
        {"/boot/config-", ""},
        {"/lib/modules/", "/build/.config"},
        {"/lib/modules/", "/config"},
    };
    char path[256];
    for (unsigned i = 0; i < sizeof(cand) / sizeof(cand[0]); i++) {
      snprintf(path, sizeof(path), "%s%s%s", cand[i].pre, uts.release,
               cand[i].post);
      FILE *fp = kasld_open_config_at(path);
      if (fp)
        return fp;
    }
  }

  /* Last resort: the unkeyed /boot/config (no release binding). */
  FILE *fp = kasld_open_config_at("/boot/config");
  if (fp && is_weak)
    *is_weak = 1;
  return fp;
}

/* Value of a "CONFIG_<KEY>=<number>" option (strtoul base 0, so decimal or
 * 0x-hex), or 0 if the config is unreadable or the option is absent/malformed.
 * `key` must include the trailing '=' (e.g. "CONFIG_PAGE_OFFSET="). Sets
 * *is_weak per kasld_open_boot_config. */
__attribute__((unused)) static unsigned long
kasld_config_get_ulong(const char *key, int *is_weak) {
  FILE *fp = kasld_open_boot_config(is_weak);
  if (!fp)
    return 0;

  unsigned long out = kconfig_get_ulong(fp, key);
  fclose(fp);
  return out;
}

/* CONFIG_RANDOMIZE_BASE_MAX_OFFSET (MIPS/LoongArch KASLR offset mask), or 0. */
__attribute__((unused)) static unsigned long
kasld_read_randomize_max_offset(int *is_weak) {
  return kasld_config_get_ulong("CONFIG_RANDOMIZE_BASE_MAX_OFFSET=", is_weak);
}

/* CONFIG_PAGE_OFFSET (the configured virt_page_offset / VMSPLIT on arches where
 * it is a compile-time constant), or 0. Authoritative only on arches where
 * virt_page_offset cannot be overridden at runtime — the consuming rule gates
 * on PAGE_OFFSET_FROM_CONFIG, NOT this reader. */
__attribute__((unused)) static unsigned long
kasld_read_config_page_offset(int *is_weak) {
  return kasld_config_get_ulong("CONFIG_PAGE_OFFSET=", is_weak);
}

#endif /* KASLD_BOOTCONFIG_H */
