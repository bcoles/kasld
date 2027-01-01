// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's hardening assessment: which defenses stood in the way of the
// components that ran, how those that succeeded got past them, and what each
// setting left open would have taken away. Built once, so every format that
// carries it states the same conclusions; see report_hardening.c.
//
// Each format still chooses how to present it, and which fields to show. Names
// are stored as given (empty allowed), so each applies its own "(unknown)"
// fallback.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REPORT_HARDENING_H
#define KASLD_REPORT_HARDENING_H

#include "environment.h"
#include "meta.h"
#include "origin_set.h"
#include "report.h"

/* An axis whose candidate set the engine could not count. A window with no
 * count is an unknown residual, and 0 would state it as a base pinned exactly
 * -- the strongest claim the advisor can make, from the least evidence.
 * Negative so that an unguarded read is visibly wrong rather than plausibly
 * zero. */
#define KASLD_POSTURE_BITS_UNKNOWN (-1)
#define KASLD_POSTURE_BITS_KNOWN(b) ((b) >= 0)

/* Counterfactual "projected posture" for the hardening advisor: the residual
 * KASLR entropy the guaranteed window would have if a set of components' leaks
 * were removed (e.g. those a sysctl would silence). Computed by re-resolving
 * the engine over the collected evidence minus the excluded components — a pure
 * fixpoint re-run, no component re-execution. `available` is 0 where no
 * resolution could be run; readers must gate on it. */
struct projected_posture {
  int available;
  /* Guaranteed residual entropy, bits (virt / phys base), or
   * KASLD_POSTURE_BITS_UNKNOWN where the window admits no candidate count. */
  int vbits, pbits;
};

/* Resolve the guaranteed window again with the observations of the named
 * components excluded, and report the posture that leaves. `exclude` may be
 * NULL (`n_exclude` 0), which gives the current one. */
typedef void (*kasld_posture_projector)(const char *const *exclude,
                                        int n_exclude,
                                        struct projected_posture *out);

/* The disclosure phrases, named so a caller that needs to TEST one compares
 * against the same definition the producer returns. A bare literal at the
 * comparison drifts silently the day the wording changes. */
#define DISCLOSE_VIRT "virtual addresses"
#define DISCLOSE_PHYS "physical addresses"
#define DISCLOSE_BOTH "virtual and physical addresses"
#define DISCLOSE_FACTS "system facts"

/* The file the dmesg components fall back to when the ring buffer refuses
 * them: what an exemption or a bypass of dmesg_restrict went through. */
#define HR_DMESG_FALLBACK_PATH "/var/log/dmesg"

/* A row for each setting in the assessment's table, one for the syscall filter
 * and one for the mandatory access control policy. */
#define HR_GATES_MAX 6
/* At most one suggestion for each of those rows. */
#define HR_SUGG_MAX HR_GATES_MAX

/* Every list of components below holds a component at most once, and a run
 * holds at most MAX_COMPONENTS of them. A list of that size therefore has room
 * for all of them, and its count is the full count.
 *
 * The compile-time surface holds a row for each config option a component
 * declares, and META_MAX_ENTRIES bounds what one can declare. */
#define HR_SURFACE_MAX (MAX_COMPONENTS * META_MAX_ENTRIES)

/* The levers of the two suggestions no gate stands behind: kernel lockdown is
 * an LSM, and a log copy every account can read is a matter of file
 * permissions. */
#define HR_SURFACE_LOCKDOWN "lsm"
#define HR_SURFACE_WORLD_LOG "file_permissions"

/* A group this account reads a file through. `name` is NULL where nothing named
 * the gid, as for a group served by a directory service rather than /etc/group,
 * or a tree with no group database. */
struct hr_group {
  unsigned long gid;
  const char *name;
};

/* What a gate's exemption was owed to: a privilege the account holds that the
 * gate's own check accepts, rather than the gate having been got around. */
enum hr_exempt_kind {
  HR_EXEMPT_NONE = 0,
  HR_EXEMPT_CAPABILITY, /* a capability the gate's own check accepts */
  HR_EXEMPT_GROUP,      /* a group granting read to a copy of the source */
  HR_EXEMPT_ACCOUNT,    /* the account's own access to that copy */
};

struct hr_gate {
  const char *display;
  const char *surface; /* enforcement lever: "sysctl" / "seccomp" / "mac" —
                        * routes a report to the owning team */
  int value, threshold, active;
  const char *gated_names[MAX_COMPONENTS];
  int gated;
  const char *blocked_names[MAX_COMPONENTS];
  int blocked;
  const char *bypassed_names[MAX_COMPONENTS];
  int bypassed;
  int fallback; /* of `bypassed`, those declaring a fallback source */
  /* Succeeded through a privilege this account holds that the gate does not
   * restrict -- a capability the gate's check accepts, or, for dmesg_restrict,
   * a group the log copies grant read to -- so neither blocked nor a way around
   * it.
   *
   * The reason is a property of the gate and the vantage rather than of any one
   * component, so it is settled once per gate and held here: `exempt_source`
   * names what was read where the gate has a source worth naming, `exempt_cap`
   * the capability, `exempt_group` the groups. Each gate carries its own
   * because a vantage can be exempt from several through different privileges.
   */
  const char *exempt_names[MAX_COMPONENTS];
  int exempt;
  enum hr_exempt_kind exempt_kind;
  const char *exempt_cap;
  const char *exempt_source;
  struct hr_group exempt_group[KASLD_N_GROUPS + 1];
  int n_exempt_group;
  /* Components enabling this gate would actually SILENCE: succeeded and gated
   * with no fallback source (a fallback-bypassing leak survives the sysctl).
   * The exclude set for the counterfactual posture projection. */
  const char *silenced_names[MAX_COMPONENTS];
  int n_silenced;
};

/* What one suggestion is worth, leave-one-out.
 *
 * `silences` is how many succeeded base-leaks it removes; 0 where what it
 * governs leaks no base. skip_* is the guaranteed residual entropy with every
 * suggestion applied EXCEPT this one, and forfeit_* the bits that leaves off
 * the fully hardened posture, KASLD_POSTURE_BITS_UNKNOWN where either was
 * uncounted: a difference from an unknown is unknown, not zero. Tested with `>
 * 0`, an uncounted axis therefore reads as nothing shown to be forfeited.
 * has_projection is 0 where no resolution could be run, and the figures after
 * it then say nothing. */
struct hr_worth {
  int silences;
  int has_projection;
  int skip_vbits, skip_pbits;
  int forfeit_vbits, forfeit_pbits;
};

struct hr_suggestion {
  const char *display;
  const char *surface; /* enforcement lever (see hr_gate.surface) */
  int threshold;
  int impact; /* components this gate governs (gated count) */
  struct hr_worth worth;
};
struct hr_vuln {
  const char *name, *cve, *patch;
};
/* `discloses` on these two is observed where the component produced something
 * and falls back to its declaration otherwise: both sections list a component
 * whether or not it ran to a result, so there is not always anything to
 * observe. NULL means neither answered -- render nothing, never a default. */
struct hr_surface {
  const char *name, *config, *discloses;
};
struct hr_hw {
  const char *name, *hardware, *discloses;
  int succeeded;
};
struct hr_nomit {
  const char *name;
  /* Observed, not declared: what the component's own records disclosed this
   * run. NULL only if it somehow disclosed nothing, which OUTCOME_SUCCESS
   * rules out for every row in this list. */
  const char *discloses;
};

/* How this run read the kernel log while dmesg_restrict was active.
 *
 * The sysctl governs the ring buffer and nothing else. An account holding
 * CAP_SYSLOG is not subject to it, and the copies of the log on disk answer to
 * their own modes and ACLs, which grant root and the log-reader groups read by
 * design. So only a copy every account can read is a way around the sysctl;
 * reading through the account's own privilege is an exemption it was meant to
 * leave. */
enum hr_log_route {
  HR_LOG_UNSETTLED = 0, /* not established, so not credited either way */
  HR_LOG_CAPABILITY,    /* the ring buffer, through a capability held */
  HR_LOG_GROUP,         /* /var/log/dmesg, through this account's groups */
  HR_LOG_SELF,          /* /var/log/dmesg, through this account's own access */
  HR_LOG_WORLD,         /* /var/log/dmesg, which every account can read */
};

struct hardening_report {
  int succeeded, total; /* exposure: non-detection components */
  /* Of `succeeded`, those that went through a privilege this account holds
   * rather than past a defense (hr_gate.exempt, summed over the gates). */
  int exempt;

  struct hr_gate gates[HR_GATES_MAX];
  int n_gates; /* gates with a readable value and >= 1 gated component */
  /* The gates left out of gates[] because their value could not be read, by
   * display name. Nothing is known about them, so nothing may be concluded from
   * their absence. */
  const char *unread[HR_GATES_MAX];
  int n_unread;
  int lockdown; /* enum lockdown_state */

  struct hr_suggestion gate_suggestions[HR_SUGG_MAX];
  int n_gate_suggestions;
  int suggest_lockdown, lockdown_impact;
  int lockdown_suggest_mode; /* enum lockdown_mode the suggestion recommends */

  /* How the dmesg components read the log past an active dmesg_restrict, and
   * what it went through: the capability, or the groups granting
   * /var/log/dmesg. */
  enum hr_log_route log_route;
  const char *log_route_cap;
  struct hr_group log_route_group[KASLD_N_GROUPS + 1];
  int n_log_route_group;

  /* Copies of the kernel log every account can read, by the path each was read
   * at. dmesg_restrict governs only the ring buffer, so such a copy opens the
   * records to every account whatever the sysctl says. It is flagged from any
   * vantage; it silences only the leaks this run took through it. */
  int suggest_world_log;
  const char *world_log_copy[KASLD_N_ORACLES];
  int n_world_log_copies;

  /* Projected posture: current guaranteed residual entropy, and the
   * ceiling if ALL suggestions are applied together. has_projection is 0 when
   * the engine is compiled out (projected rows are then suppressed). */
  int has_projection;
  int cur_vbits, cur_pbits;
  int all_vbits, all_pbits;
  int all_impact; /* distinct components silenced by applying every suggestion
                   */
  /* The lockdown and world-readable-log suggestions, which are not
   * gate_suggestions[] entries. */
  struct hr_worth lockdown_worth;
  struct hr_worth world_log_worth;

  /* Vulnerability-based components that ran, split by what their outcome says
   * about the target. `vuln_quiet`: the technique ran against this kernel and
   * found nothing, or a control was confirmed to stop it -- the only subset
   * the "likely patched or blocked" line covers. `vuln_na`: an absent
   * prerequisite, a denial, a crash, a timeout, or an inconclusive run, which
   * say nothing either way. The three sum to `vuln_total`. */
  int vuln_total;
  struct hr_vuln vulns[MAX_COMPONENTS]; /* succeeded (possibly unpatched) */
  int vuln_succeeded;                   /* entries in vulns[] */
  int vuln_quiet, vuln_na;

  struct hr_surface surface[HR_SURFACE_MAX];
  int n_surface;

  struct hr_hw hw[MAX_COMPONENTS]; /* side-channels */
  int n_hw, hw_succeeded;

  struct hr_nomit nomit[MAX_COMPONENTS];
  int n_nomit;

  /* Controls a component positively observed to defeat it at runtime (a
   * `mitigation` disposition). Distinct from `gates`, which are sysctl levers
   * read from their values: these are confirmed by a leak being foiled, and
   * name controls no sysctl reports (KPTI, an MDS hardware fix, a hardening
   * CONFIG). Pointers alias the owning component's log, which outlives the
   * report. */
  struct hr_confirmed {
    const char *component;
    const char *gate;
    const char *message;
  } confirmed[MAX_COMPONENTS];
  int n_confirmed;

  /* Kernel-text function ordering, as the report's facts state it.
   * text_order == 0 means undetermined. Gates whether a generic System.map can
   * resolve symbols from the slide (see render of the two rows). */
  enum kasld_text_order text_order;
  enum kasld_confidence text_order_conf;
};

/* Fill the assessment from the report's components, facts and environment.
 * `project` is the caller's, because resolving again takes the engine and the
 * rules, neither of which this reaches for. It is called for the current
 * posture, for every suggestion applied together, and for all of them but one
 * in turn. */
void kasld_report_hardening_build(const struct kasld_report *rep,
                                  kasld_posture_projector project,
                                  struct hardening_report *r);

#endif /* KASLD_REPORT_HARDENING_H */
