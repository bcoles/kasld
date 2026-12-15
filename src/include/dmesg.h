// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Shared dmesg / kernel log search framework.
//
// Provides dmesg_search(): a dual-source (klogctl + /var/log/dmesg) line
// iterator that deduplicates the search infrastructure shared across all
// dmesg_*.c components.
//
// Callback receives each matched line (null-terminated, mutable).
// Return 1 from the callback to continue, 0 to stop.
//
// Shared access gate for all dmesg-based components:
//
//   All dmesg_*.c components share the same access restrictions. The
//   kernel log is accessed via klogctl(SYSLOG_ACTION_READ_ALL), falling
//   back to reading /var/log/dmesg if klogctl fails.
//
//   Gate                              Effect                        Since
//   ----                              ------                        -----
//   kernel.dmesg_restrict = 1         klogctl requires CAP_SYSLOG   v2.6.37
//   CAP_SYSLOG                        Overrides dmesg_restrict      v2.6.37
//   Kernel lockdown (integrity mode)  Blocks klogctl entirely       v5.4
//   /var/log/dmesg                    Fallback if klogctl fails     distro
//
//   On most modern distros, dmesg_restrict defaults to 1. The
//   /var/log/dmesg fallback is distro-dependent (Debian/Ubuntu write
//   the boot log there; others may not).
//
//   A systemd journal holds the same kernel records under a third gate
//   neither source reaches: an ACL that systemd-tmpfiles grants by group
//   name, which dmesg_restrict does not govern. Where no /var/log/dmesg is
//   written, these components report denial while an account the journal
//   grants read to can read the whole log; the vantage reports whether
//   either journal tree was readable, which is the row that separates the
//   two. Reading it would take more than opening it: the journal retains
//   prior boots, each of which drew its own KASLR offset, so every read
//   would have to be scoped to the current boot. The /var/log/dmesg
//   fallback needs no such scoping because it is rewritten per boot.
//
//   Individual dmesg components may have additional CONFIG_ or boot
//   parameter requirements that control whether the leaked data
//   appears in the kernel log at all — see each component's header.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_DMESG_H
#define KASLD_DMESG_H

#include "include/kasld/cli.h"
#include "syslog.h"
#include <stdio.h>
#include <string.h>

/* Callback type: receives a null-terminated line containing the needle.
 * Return 1 to continue searching, 0 to stop. */
typedef int (*dmesg_match_fn)(const char *line, void *ctx);

/* Search klogctl syslog buffer, then fall back to /var/log/dmesg log file,
 * for lines containing `needle`. For each match, call fn(line, ctx).
 * Returns the number of times fn() was called, or -1 if neither source
 * could be accessed. */
static int dmesg_search(const char *needle, dmesg_match_fn fn, void *ctx) {
  char *syslog;
  int size;
  size_t alloc = 0;
  int calls = 0;
  int had_source = 0;

  /* --- Source 1: klogctl syslog ring buffer --- */
  if (!mmap_syslog(&syslog, &size, &alloc)) {
    had_source = 1;
    char *ptr = syslog;
    while ((ptr = strstr(ptr, needle)) != NULL) {
      /* Walk back to start of this line */
      char *sol = ptr;
      while (sol > syslog && sol[-1] != '\n')
        sol--;

      /* Find end of line and null-terminate temporarily */
      char *eol = strchr(ptr, '\n');
      char saved = 0;
      if (eol) {
        saved = *eol;
        *eol = '\0';
      }

      calls++;
      int cont = fn(sol, ctx);

      if (eol) {
        *eol = saved;
        ptr = eol + 1;
      } else {
        break;
      }

      if (!cont)
        break;
    }

    /* The callback has returned and nothing below reads the buffer, so the
     * mapping goes back here: a component scanning several needles calls this
     * once per needle, and each call would otherwise hold a copy of the log
     * until the process exits. */
    syslog_release(syslog, alloc);
  }

  if (calls > 0)
    return calls;

  /* --- Source 2: /var/log/dmesg log file fallback --- */
  {
    FILE *f;
    char buf[BUFSIZ];
    const char *path = "/var/log/dmesg";

    f = kasld_fopen(path, "rb");
    if (f == NULL) {
      if (!had_source) {
        kasld_err("dmesg: access denied "
                  "(klogctl and /var/log/dmesg both inaccessible)");
        return -1;
      }
      return 0;
    }

    while (fgets(buf, sizeof(buf), f) != NULL) {
      if (strstr(buf, needle) == NULL)
        continue;

      /* Strip trailing newline */
      char *nl = strchr(buf, '\n');
      if (nl)
        *nl = '\0';

      calls++;
      if (!fn(buf, ctx))
        break;
    }

    fclose(f);
  }

  return calls;
}

#endif /* KASLD_DMESG_H */
