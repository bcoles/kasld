// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The observing environment: the hardening settings in force on the host, the
// confinement and identity this process runs under, and which of kasld's
// sources it can read. Taken once, before any component runs, by
// src/environment.c.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_ENVIRONMENT_H
#define KASLD_ENVIRONMENT_H

#include <limits.h>
#include <stddef.h>
#include <sys/utsname.h>

/* A hardening value that could not be read, and one whose read was refused.
 * The refusal is kept apart because these knobs are world-readable: a refusal
 * is not ordinary file permissions, but something above DAC withholding the
 * system's own settings.
 *
 * Both are the extreme low ints rather than small negatives, because a small
 * negative is a real setting: kernel.perf_event_paranoid reports -1 for
 * "unrestricted", and a marker colliding with it would present the most
 * permissive value the kernel has as "unknown" — the two conclusions this
 * file works to keep apart. Nothing the kernel reports can reach either.
 *
 * Both stay negative, so a `>= threshold` test still reads them as inactive. */
#define KASLD_SYSCTL_UNREAD (INT_MIN)
#define KASLD_SYSCTL_DENIED (INT_MIN + 1)

/* 1 when a hardening value was actually observed, whatever it turned out to
 * be. Prefer this to a sign test: a negative value is not necessarily an
 * unread one. */
static inline int kasld_hardening_known(int v) {
  return v != KASLD_SYSCTL_UNREAD && v != KASLD_SYSCTL_DENIED;
}

enum lockdown_mode {
  LOCKDOWN_UNAVAILABLE = -1,
  LOCKDOWN_NONE = 0,
  LOCKDOWN_INTEGRITY,
  LOCKDOWN_CONFIDENTIALITY,
};

/* Runtime hardening state: system-wide settings that gate what any process can
 * read, whoever it is. Every value carries an "unread" state distinct from a
 * permissive one, because the two are opposite conclusions and only one of them
 * was observed. `panic_on_oops` is reported but gates nothing; which of these
 * are gates is stated by the hardening advisor's own table, not by which
 * happen to be here. */
struct kasld_hardening {
  int kptr_restrict;
  int dmesg_restrict;
  /* -1 is a real value here ("unrestricted"), which is why the unread markers
   * above are not small negatives. */
  int perf_event_paranoid;
  /* 0 = unprivileged bpf() allowed, >= 1 = disabled, which blocks the
   * unprivileged bpf leak components. */
  int unprivileged_bpf_disabled;
  int panic_on_oops; /* reported only; gates nothing */
  /* 1 = %p/%pK print a hashed id (the default, and mitigating); 0 =
   * no_hash_pointers / hash_pointers=never on the boot cmdline, so pointers
   * print raw. */
  int hashed_pointers;
  enum lockdown_mode lockdown;
};

/* Supplementary groups kept for the report. A process with more than this is
 * far outside anything the vantage model reasons about; the overflow is
 * reported as a count rather than silently dropped. */
#define KASLD_N_GROUPS 24
#define KASLD_N_ORACLES 12
/* A resolved oracle path: the longest template plus a kernel release, which
 * utsname bounds at 65 bytes. */
#define KASLD_ORACLE_PATH_MAX 128

/* What a row's probe opens, given its `path`. One axis, since the kinds are
 * alternatives.
 *
 * A journal tree is not probed as itself: its directories are searchable and
 * listable by every account by design, so a probe of the tree answers yes for
 * an account that can read none of the records in it. The records' gate is on
 * the files, and the active system journal is the one journald keeps in the
 * machine's own directory. That directory is named by the machine ID, which
 * identifies the host, so the row is reported by its tree and never by the
 * file it opened. */
enum oracle_probe {
  ORACLE_PROBE_PATH = 0,       /* `path` as it stands */
  ORACLE_PROBE_RELEASE,        /* `path` with the kernel release appended */
  ORACLE_PROBE_SYSTEM_JOURNAL, /* `path`/<machine-id>/system.journal */
};

/* A source kasld may read, named once so no output format can report a
 * different set from another. `probe` says what is opened for it. `label`
 * heads the readout's row; NULL heads it with the path, which is the safer
 * default -- a row cannot come to name one source while answering for another
 * -- and is what every entry whose path is already short enough to print uses.
 *
 * `kernel_log` marks a row that holds a copy of the kernel log: the dmesg
 * fallback file, the files a syslog daemon writes the kernel facility to, and
 * the two trees systemd-journald keeps. dmesg_restrict governs none of them,
 * only the ring buffer, so the hardening report flags any of them that every
 * account can read. */
struct kasld_oracle {
  const char *path;
  const char *label;
  enum oracle_probe probe;
  int kernel_log;
};
extern const struct kasld_oracle kasld_oracles[KASLD_N_ORACLES];

/* Why a source is or is not readable from this vantage. One axis rather than a
 * flag plus a reason, so a state cannot be half-set: a probe that fails is
 * DENIED or ABSENT or neither, never "not readable" with nothing said.
 *
 * The distinction is the point. A refusal is the target's hardening; a missing
 * file says nothing about it, and reporting one as the other credits a policy
 * that is not there or blames a build for a policy that is. errno separates
 * them on a live probe: EACCES/EPERM is a refusal, ENOENT/ENOTDIR is an
 * absence, and anything else is neither, which is what ORACLE_UNKNOWN carries.
 *
 * A captured tree cannot answer from errno at all. Capture stores an
 * unreadable source and an absent one the same way -- as a file that is not in
 * the tree -- so ENOENT there means "the capture does not have it", which is a
 * fact about the capture and not about the target. A capture that recorded
 * which of the two it hit is read for the answer; without one the honest
 * verdict is ORACLE_UNKNOWN.
 *
 * ORACLE_UNKNOWN is the zero value, so a row nobody probed -- a vantage never
 * taken, or storage merely cleared -- reads as unobserved and never as
 * readable. A readable row is advice the hardening report acts on. */
enum oracle_access {
  ORACLE_UNKNOWN = 0,
  ORACLE_READABLE,
  ORACLE_DENIED,
  ORACLE_ABSENT,
};

/* The permission class through which this account reads a readable source --
 * the one the kernel's own check settles on, which takes the owner first, then
 * an ACL entry naming the account, then the groups, then everyone else. It
 * separates a read the system grants this account on purpose from one every
 * account has. Established on a live run only, since a capture carries neither
 * the target's modes nor its ACLs, and only where the account's whole group
 * list is known, since a group the analysis cannot see could be the one
 * granting it. */
enum oracle_route {
  ORACLE_ROUTE_UNKNOWN = 0, /* not readable, or not established */
  ORACLE_ROUTE_WORLD,       /* the other class, every ancestor included */
  ORACLE_ROUTE_GROUP,       /* one or more of this account's groups */
  ORACLE_ROUTE_SELF,        /* owner, a named ACL entry, or a capability */
};

/* A readable source's reach. A source this account reads through a group can
 * be readable by every account as well, and the two have different
 * consequences -- the first is access the system grants on purpose, the second
 * is open to anything on the host -- so `world` is kept apart from `route`
 * rather than being one of its values. */
struct kasld_oracle_reach {
  enum oracle_route route;
  int world; /* the other class reads it too, every ancestor included */
  int ngrant;
  unsigned long grant[KASLD_N_GROUPS + 1]; /* this account's granting gids */
};

/* Whether the capability set this process reports is the one the kernel's own
 * checks consult.
 *
 * Those checks resolve against the initial user namespace -- capable() is
 * ns_capable(&init_user_ns, ...), kallsyms_show_value() names it outright, and
 * bpf_token_capable() falls back to it -- so a set held only in a nested
 * namespace grants none of them, however full CapEff looks. A rootless
 * container reports every capability and holds none that these checks accept.
 *
 * /proc/self/uid_map tells the two apart: the initial namespace maps the whole
 * range through, a nested one maps a window. UNKNOWN is the zero value, so an
 * unread map never reads as the initial namespace. */
enum kasld_userns {
  KASLD_USERNS_UNKNOWN = 0,
  KASLD_USERNS_INITIAL, /* identity map: capabilities are what they say */
  KASLD_USERNS_NESTED,  /* a mapped window: effective only in here */
};

/* SELinux runtime mode, read from /sys/fs/selinux/enforce. Absent covers both
 * "SELinux is not built in" and "selinuxfs is not reachable from here" — which
 * are indistinguishable from an unprivileged vantage, so the value never
 * asserts that no LSM is present. */
enum selinux_mode {
  SELINUX_UNAVAILABLE = -1,
  SELINUX_PERMISSIVE = 0,
  SELINUX_ENFORCING = 1,
};

/* Recon vantage / container-confinement facts, shared by the text (verbose
 * system-config block), JSON, and markdown renderers so they can't diverge.
 * All fields come from unprivileged reads through the SYSROOT layer. */
struct kasld_vantage {
  const char *container; /* runtime name, or NULL if not containerized */
  int seccomp;           /* -1 unknown; 0 none, 1 strict, 2 filter */
  int no_new_privs;      /* -1 unknown; 0/1 */
  int have_caps;         /* 1 if cap_eff/cap_bnd are valid */
  unsigned long long cap_eff, cap_bnd;
  enum kasld_userns userns; /* whose namespace cap_eff is effective in */
  enum oracle_access oracle_access[KASLD_N_ORACLES]; /* per kasld_oracles[] */
  /* The path every format names for a row, resolved once at snapshot time:
   * the file the probe opened, so a release-suffixed source is reported as the
   * file it was -- except a journal row, which is named by its tree (see
   * enum oracle_probe). */
  char oracle_path[KASLD_N_ORACLES][KASLD_ORACLE_PATH_MAX];
  /* The file each probe opened, or "" where none could be resolved. Never
   * printed: for a journal row it carries the machine ID. */
  char oracle_probe[KASLD_N_ORACLES][KASLD_ORACLE_PATH_MAX];
  struct kasld_oracle_reach oracle_reach[KASLD_N_ORACLES];
  /* Mandatory access control. `lsm_list` is securityfs's active-LSM list when
   * readable and "" otherwise (it is unreachable under some policies, so an
   * empty list is "unknown", never "no LSM"). `sec_context` is this process's
   * own label — an SELinux context or an AppArmor profile, from the one path
   * both expose. */
  enum selinux_mode selinux;
  char lsm_list[160];    /* "lockdown,capability,yama,apparmor" or "" */
  char sec_context[192]; /* "u:r:shell:s0", "vscode (unconfined)", or "" */
  /* Discretionary identity. Between the MAC label above and the capability set
   * below sits the plainest gate of all, and several sources answer only to it:
   * /proc/cmdline is 0440 root:radio on Android, the /sys/module section files
   * are 0400, and /proc mounted hidepid=invisible,gid=N hides every other
   * task's entry from a process outside that group. A reader cannot tell why
   * such a source was denied without seeing the identity that was refused.
   *
   * Read from /proc/self/status alongside the capability sets above, not from
   * getuid()/getgroups(): the file resolves through the sysroot layer, so a
   * captured tree reports the identity it was collected under. The syscalls
   * answer for the machine running the analysis, and being syscalls they are
   * invisible to anything that watches which paths a fact came from. They
   * remain the fallback for a live run whose status file cannot be read. */
  int have_ids; /* 1 if uid/euid/gid/egid are valid */
  unsigned long uid, euid, gid, egid;
  int ngroups; /* -1 unknown; else count in `groups` */
  unsigned long groups[KASLD_N_GROUPS];
  int groups_truncated; /* more groups than the array holds */
  /* Each held group's name, resolved when the vantage is taken so no renderer
   * has to reach for the group database while formatting — and so the database
   * is walked once for the whole membership rather than once per member. An
   * entry is empty when nothing could name that id; the number alone is then
   * reported, which is what the kernel checks anyway. */
  char group_names[KASLD_N_GROUPS][64];
};
/* Group → the kasld leak source it gates. The discretionary complement to the
 * sources a capability opens (report_environment.h): several sources answer to
 * group membership alone, and on Android the ids that matter cannot be named by
 * a name lookup at all — /etc/group is present but EMPTY there, the ids being
 * compiled into bionic, so a build against any other libc resolves nothing.
 * This table names the ones whose absence or presence changes what kasld can
 * read; every other group is reported by number, which is what the kernel
 * checks anyway. */
struct kasld_group_gate {
  unsigned long gid;
  const char *name;
  /* Whether this row's number may name the group where nothing else could.
   * Set where the number is the ABI: root, and the ids bionic compiles in.
   * Clear where the number is a convention: adm's 4 is one, and Android
   * assigns nothing there. A tree that cannot name such a number leaves it
   * unnamed, and the gate is claimed only where /etc/group agrees -- naming it
   * from here would manufacture the agreement the claim is tested against. */
  int gid_is_abi;
  const char *gates;
};
#define KASLD_N_GROUP_GATES 6
extern const struct kasld_group_gate kasld_group_gates[KASLD_N_GROUP_GATES];

/* The observing environment, taken once before the first component runs.
 *
 * One instant for both halves. The advisor attributes a component's denial by
 * weighing the hardening settings that were in force against the confinement
 * the process was under, and those have to describe the same moment for the
 * attribution to mean anything. Reading them at the two ends of a scan — the
 * settings before it, the confinement after — describes two.
 *
 * Taking it once is also what lets a renderer read it: formatting reaches for
 * no file, so no output depends on the filesystem still answering the way it
 * did when the analysis ran. */
struct kasld_environment {
  struct kasld_hardening hardening;
  struct kasld_vantage vantage;
  /* The target's identity, taken once with everything else in this struct: one
   * acquisition per run, so no two output formats can name a different kernel
   * and no renderer reaches for a fact of its own. */
  struct utsname uts;
  int have_uts;
};

/* Unknown in every field that has an unknown, so an environment that was never
 * taken reports as unobserved rather than as unconfined. Zeroed storage would
 * not: SELINUX_PERMISSIVE and LOCKDOWN_NONE are both 0, and a permissive
 * default is the dangerous direction — it asserts an absence of confinement
 * that nothing established, which is how "could not look" becomes "nothing
 * there". */
#define KASLD_ENV_UNKNOWN                                                      \
  {                                                                            \
      .hardening = {.kptr_restrict = KASLD_SYSCTL_UNREAD,                      \
                    .dmesg_restrict = KASLD_SYSCTL_UNREAD,                     \
                    .perf_event_paranoid = KASLD_SYSCTL_UNREAD,                \
                    .unprivileged_bpf_disabled = KASLD_SYSCTL_UNREAD,          \
                    .panic_on_oops = KASLD_SYSCTL_UNREAD,                      \
                    .hashed_pointers = KASLD_SYSCTL_UNREAD,                    \
                    .lockdown = LOCKDOWN_UNAVAILABLE},                         \
      .vantage = {.seccomp = -1,                                               \
                  .no_new_privs = -1,                                          \
                  .selinux = SELINUX_UNAVAILABLE,                              \
                  .ngroups = -1},                                              \
  }

/* Take the environment into `env`: the hardening settings and this process's
 * vantage within them, at one instant. Called once, before any component runs.
 */
void kasld_env_snapshot(struct kasld_environment *env);

#endif /* KASLD_ENVIRONMENT_H */
