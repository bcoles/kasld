// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Questions asked of the observing environment, shared by every output format.
// See report_environment.c.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REPORT_ENVIRONMENT_H
#define KASLD_REPORT_ENVIRONMENT_H

#include "environment.h"

#include <stddef.h>

/* Confined = the confinement detail is meaningful (else the values are the
 * unprivileged defaults). Renderers use this to suppress a misleading block. */
int kasld_vantage_confined(const struct kasld_vantage *v);
/* Format cap_eff as "none"/"full"/"0x…", qualified where the set is not known
 * to be effective in the initial user namespace. NULL where it was not read.
 * `out` must hold 41 bytes. */
const char *kasld_vantage_caps(const struct kasld_vantage *v, char *out,
                               size_t outsz);
/* 1 when a mandatory access control policy is actively confining this process:
 * SELinux enforcing, or an AppArmor profile in enforce mode. A permissive
 * policy logs but does not deny, so it is not confinement. Unknown reads as 0 —
 * the tool never claims a denial came from an LSM it could not observe. */
int kasld_vantage_mac_enforcing(const struct kasld_vantage *v);
/* Format the MAC posture for display: the securityfs LSM list when readable,
 * else the SELinux mode, else "unknown" — never "none", which an unprivileged
 * vantage cannot establish. Returns out. */
const char *kasld_vantage_lsm_str(const struct kasld_vantage *v, char *out,
                                  size_t outsz);
/* seccomp mode 0/1/2 → "none"/"strict"/"filter" (else "unknown"). */
const char *kasld_vantage_seccomp_str(int seccomp);

/* The name of the vantage's `i`th supplementary group, or NULL when nothing
 * could name it and the caller should print the number alone. Resolved when the
 * vantage was taken — from /etc/group in the tree being analysed (so an offline
 * replay names THAT tree's groups, which getgrgid would not), falling back to
 * kasld_group_gates for the ids kasld knows gate one of its own sources, the
 * set Android cannot name with its /etc/group empty. Shared so the text and
 * markdown documents cannot drift apart on what they name. */
const char *kasld_group_name(const struct kasld_vantage *v, int i);

/* The source the vantage's `i`th supplementary group gates, or NULL where it
 * gates none kasld knows.
 *
 * A matching number does not make a group the one that gates the source. The
 * Android ids sit in the range a distro hands to its first user accounts, so a
 * tree whose /etc/group calls 1001 `user` holds no `radio` membership and gates
 * nothing. The gate is claimed only where the group's resolved name agrees,
 * which keeps it from contradicting a format that names the same group. */
const struct kasld_group_gate *
kasld_vantage_group_gate(const struct kasld_vantage *v, int i);

/* A short name for the `i`th source of the vantage's oracle rows, to head a
 * field where a path may not fit. It is the path the row reports on, so that it
 * cannot come to name one source while answering for another, except where the
 * table gives a label: the release-suffixed paths, which are too long, and
 * debugfs, which is named after the filesystem rather than its mount point. */
const char *kasld_vantage_oracle_name(const struct kasld_vantage *v, int i);

/* A capability, and the kasld source holding it opens: the recon complement to
 * the readable sources, covering the leaks that are no file (perf, bpf) too.
 * `bit` is the capability number (linux/capability.h, stable ABI). */
struct kasld_cap_leak {
  int bit;
  const char *cap;    /* "CAP_SYS_RAWIO" */
  const char *source; /* the kasld source it grants */
};
#define KASLD_N_CAP_LEAKS 5

/* The sources this vantage's effective capabilities open, into `out`, which
 * holds KASLD_N_CAP_LEAKS. Returns how many: whether or not the process is
 * confined, a held capability is a fact about what it can reach.
 *
 * 0 unless the set is known and effective in the initial user namespace. Every
 * source listed checks that one, so a set held in a nested namespace opens none
 * of them, and an unknown namespace is not shown to be the one they check. */
int kasld_vantage_cap_leaks(const struct kasld_vantage *v,
                            const struct kasld_cap_leak *out[]);

#endif /* KASLD_REPORT_ENVIRONMENT_H */
