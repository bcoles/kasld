// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Retrieve virtual address for loadable kernel modules from
// /sys/module/*/sections/.text
//
// Kernel module section offsets were exposed world-readable in SysFS from 2004.
// Two controls now apply. The attribute files are mode 0400 owned by root, so
// an unprivileged open fails with EACCES. Kernel 4.15-rc1 made that change on
// 2017-11-12 ("modules: make sysfs attribute files readable by owner only"):
// https://github.com/torvalds/linux/commit/277642dcca765a1955d4c753a5a315ff7f2eb09d
// module_sect_read() then prints the address only if
// kallsyms_show_value(file->f_cred) is true, and a NULL pointer otherwise.
// Lowering kptr_restrict does not expose the file; the mode denies the open
// first.
//
// Leak primitive:
//   Data leaked:      kernel module section virtual addresses (.text, etc.)
//   Kernel subsystem: kernel/module — /sys/module/*/sections/.text
//   Data structure:   struct module_sect_attr → address
//   Address type:     virtual (kernel module text)
//   Method:           parsed (sysfs file read)
//   Patched:          v4.15 (commit 277642dcca76; mode 0444 -> 0400)
//   Status:           gated since v4.15 (file mode, then kptr_restrict)
//   Access check:     mode 0400 root-owned, so the open needs uid 0 or
//                     CAP_DAC_READ_SEARCH / CAP_DAC_OVERRIDE;
//                     module_sect_read() then needs kallsyms_show_value():
//                     kptr_restrict=0 with perf_event_paranoid<=1, or
//                     CAP_SYSLOG with kptr_restrict<=1
//   Source:
//   https://elixir.bootlin.com/linux/v6.12/source/kernel/module/sysfs.c
//
// Mitigations:
//   Before v4.15: world-readable (0444), value gate only. Since v4.15: mode
//   0400 denies the open, and the value gate applies to the owner.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Reads kernel module section addresses from "
    "/sys/module/*/sections/.text. Each loaded module exposes its .text "
    "virtual address. Two controls apply since v4.15. The files are mode 0400 "
    "owned by root, so an unprivileged open fails. A reader that can open one "
    "gets a NULL pointer unless kptr_restrict=0 with perf_event_paranoid<=1, "
    "or CAP_SYSLOG, so lowering kptr_restrict alone exposes nothing. Module "
    "addresses constrain the modules region and, on coupled architectures, "
    "the kernel text base.");

KASLD_META("method:parsed\n"
           "phase:inference\n"
           "discloses:virtual\n"
           "source:files\n"
           "sysctl:kptr_restrict>=1\n"
           "bypass:CAP_SYSLOG\n"
           "patch:v4.15\n");

/* Results of a scan over the section files. `denied` counts opens that failed
 * with EACCES/EPERM (the 0400 mode); `zeroed` counts files that read back a
 * NULL pointer (the kallsyms_show_value gate). A run that found no address
 * reports whichever applies. */
struct sect_scan {
  unsigned long lo, hi;
  int opened;
  int denied;
  int zeroed;
};

static unsigned long read_module_text(char *path, struct sect_scan *scan) {
  FILE *f;
  /* Fixed 64-byte cookie line — one hex address plus "\n". Constant-sized
   * to keep -Wvla / -Wstack-protector silent (no runtime-sized stack). */
  enum { buff_len = 64 };
  char buff[buff_len];
  const int addr_len = sizeof(long *) * 2;
  unsigned long addr = 0;

  // kasld_info("checking %s ...", path);

  f = kasld_fopen(path, "rb");
  if (f == NULL) {
    if (errno == EACCES || errno == EPERM)
      scan->denied++;
    return 0;
  }
  scan->opened++;

  if (fgets(buff, buff_len, f) == NULL) {
    fclose(f);
    return 0;
  }

  fclose(f);

  // pointer hex string length + "0x" prefix + "\n" line feed
  if (strlen(buff) != (size_t)(addr_len + 3))
    return 0;

  if (!kasld_addr_parse(buff, 16, &addr, NULL))
    return 0;

  /* module_sect_read() prints a NULL pointer when kallsyms_show_value() is
   * false, so a well-formed line carrying zero is the value gate. */
  if (!addr) {
    scan->zeroed++;
    return 0;
  }

  if (kasld_addr_is_module_band(addr))
    return addr;

  return 0;
}

static void get_module_text_sysfs(struct sect_scan *scan) {
  char d_path[1024];
  unsigned long text_addr = 0;
  const char *path = "/sys/module/";
  struct dirent *dir;
  DIR *d;

  kasld_info("trying /sys/module/*/sections/.text ...");

  d = kasld_opendir(path);
  if (d == NULL) {
    kasld_errno("opendir");
    return;
  }

  while ((dir = readdir(d)) != NULL) {
    if (dir->d_type != DT_DIR)
      continue;

    snprintf(d_path, sizeof(d_path), "%s%s/sections/.text", path, dir->d_name);
    text_addr = read_module_text(d_path, scan);

    if (!text_addr)
      continue;

    if (!scan->lo || text_addr < scan->lo)
      scan->lo = text_addr;
    if (text_addr > scan->hi)
      scan->hi = text_addr;
  }

  closedir(d);
}

int main(void) {
  kasld_info("reading /sys/module section addresses ...");
  /* Pre-check: is /sys/module/ readable? */
  if (kasld_access("/sys/module/", R_OK) != 0)
    return (errno == EACCES || errno == EPERM) ? KASLD_EXIT_NOPERM
                                               : KASLD_EXIT_UNAVAILABLE;

  struct sect_scan scan = {0, 0, 0, 0, 0};
  get_module_text_sysfs(&scan);
  if (!scan.lo) {
    /* A zeroed value takes precedence: reading one means the open succeeded,
     * so the value gate is what withheld the address. */
    if (scan.zeroed)
      return kasld_disp_mitigation(
          "kptr_restrict", "section addresses read back as a NULL pointer");
    if (scan.denied)
      return kasld_disp_mitigation_denied(
          "sysfs_mode", "/sys/module/*/sections/.text is root-readable only");
    kasld_err("no kernel address found in /sys/module sections");
    return 0;
  }
  /* REGION_MODULE, not REGION_MODULE_BAND: these are section addresses read
   * from a named module's own sysfs directory, so the region is known
   * structurally rather than inferred from the address falling in a band —
   * the provenance module_text_bracket requires (see vocabulary.h). */
  kasld_found("lowest leaked module text address:  %lx", scan.lo);
  if (scan.hi != scan.lo) {
    kasld_found("highest leaked module text address: %lx", scan.hi);
    /* Emit the lowest and highest section addresses as a single bounded
     * MODULE range. */
    kasld_result_range(KASLD_TYPE_VIRT, REGION_MODULE, scan.lo, scan.hi, NULL,
                       CONF_PARSED);
  } else {
    kasld_result_sample(KASLD_TYPE_VIRT, REGION_MODULE, scan.lo, NULL,
                        CONF_PARSED);
  }

  return 0;
}
