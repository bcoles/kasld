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

#include "internal.h"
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
 * fixpoint re-run, no component re-execution. `available` is 0 when the engine
 * is compiled out (KASLD_TESTING); readers must gate on it. */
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

#define HR_NAME_MAX 64
#define HR_GATES_MAX                                                           \
  6 /* 5 sysctl gates + the synthetic seccomp filter gate                      \
     */
#define HR_VULNS_MAX 16
#define HR_SURFACE_MAX 64
#define HR_HW_MAX 64
#define HR_NOMIT_MAX 128
#define HR_SUGG_MAX 8

enum hr_posture {
  HR_POSTURE_ACTIVE = 0,
  HR_POSTURE_RANDOMIZATION_FAILED,
  HR_POSTURE_DISABLED,
  HR_POSTURE_UNSUPPORTED,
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
  const char *surface; /* enforcement lever: "sysctl" / "boot_param" /
                        * "seccomp" — routes a report to the owning team */
  int value, threshold, active;
  int gated, blocked, bypassed, fallback; /* full counts (names may be fewer) */
  const char *gated_names[HR_NAME_MAX];
  int n_gated_names;
  const char *blocked_names[HR_NAME_MAX];
  int n_blocked_names;
  const char *bypassed_names[HR_NAME_MAX];
  int n_bypassed_names;
  /* Succeeded through a privilege this account holds that the gate does not
   * restrict -- a capability the gate's check accepts, or, for dmesg_restrict,
   * a group the log copies grant read to -- so neither blocked nor a way around
   * it.
   *
   * The reason is a property of the gate and the vantage rather than of any one
   * component, so it is settled once per gate and held here: `exempt_source`
   * names what was read where the gate has a source worth naming, `exempt_cap`
   * the capability, `exempt_gid` the groups. Each gate carries its own because
   * a vantage can be exempt from several through different privileges. */
  int exempt;
  const char *exempt_names[HR_NAME_MAX];
  int n_exempt_names;
  enum hr_exempt_kind exempt_kind;
  const char *exempt_cap;
  const char *exempt_source;
  unsigned long exempt_gid[KASLD_N_GROUPS + 1];
  int n_exempt_gid;
  /* Components enabling this gate would actually SILENCE: succeeded and gated
   * with no fallback source (a fallback-bypassing leak survives the sysctl).
   * The exclude set for the counterfactual posture projection. */
  const char *silenced_names[HR_NAME_MAX];
  int n_silenced;
};

struct hr_suggestion {
  const char *display;
  const char *surface; /* enforcement lever (see hr_gate.surface) */
  int threshold;
  int impact; /* components this gate governs (gated count) */
  /* Projected posture, leave-one-out framing: skip_* is the guaranteed
   * residual entropy with EVERY suggestion applied EXCEPT this one, so the bits
   * forfeited by omitting it are (report.all_vbits - skip_vbits). silences is
   * how many succeeded base-leaks this suggestion actually removes (0 => the
   * gate governs components but none leak the base). has_projection is 0 when
   * the engine is compiled out. */
  int has_projection;
  int silences;
  int skip_vbits, skip_pbits;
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

  /* KASLR posture. rand_detectors[] is the raw set of randomization-failure
   * witnesses, kept whatever `posture` resolved to. A format describes the
   * state from `posture` and lists these beside it. */
  enum hr_posture posture;
  int slot_entropy_zero, kernel_at_default;
  const char *rand_detectors[HR_NAME_MAX];
  int n_rand_detectors;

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
  unsigned long log_route_gid[KASLD_N_GROUPS + 1];
  int n_log_route_gid;

  /* Copies of the kernel log every account can read, as indices into
   * kasld_oracles[]. dmesg_restrict governs only the ring buffer, so such a
   * copy opens the records to every account whatever the sysctl says. It is
   * flagged from any vantage; it silences only the leaks this run took
   * through it. */
  int suggest_world_log;
  int world_log_copy[KASLD_N_ORACLES];
  int n_world_log_copies;

  /* Projected posture: current guaranteed residual entropy, and the
   * ceiling if ALL suggestions are applied together. has_projection is 0 when
   * the engine is compiled out (projected rows are then suppressed). The
   * lockdown and world-readable-log suggestions carry their own projected pair
   * because they are not gate_suggestions[] entries. */
  int has_projection;
  int cur_vbits, cur_pbits;
  int all_vbits, all_pbits;
  int all_impact; /* distinct components silenced by applying every suggestion
                   */
  /* Leave-one-out for the lockdown and world-readable-log suggestions (they
   * are not gate_suggestions[] entries). skip_* / silences mirror
   * hr_suggestion. */
  int lockdown_has_projection, lockdown_silences;
  int lockdown_skip_vbits, lockdown_skip_pbits;
  int world_log_has_projection, world_log_silences;
  int world_log_skip_vbits, world_log_skip_pbits;

  /* Vulnerability-based components that ran, split by what their outcome says
   * about the target. `vuln_quiet`: the technique ran against this kernel and
   * found nothing, or a control was confirmed to stop it -- the only subset
   * the "likely patched or blocked" line covers. `vuln_na`: an absent
   * prerequisite, a denial, a crash, a timeout, or an inconclusive run, which
   * say nothing either way. The three sum to `vuln_total`. `vuln_succeeded` is
   * the uncapped tally; `vulns[]` holds the first HR_VULNS_MAX for display, so
   * do not compute counts from the array length. */
  int vuln_total;
  struct hr_vuln vulns[HR_VULNS_MAX]; /* succeeded (possibly unpatched) */
  int n_vulns;                        /* entries in vulns[], capped */
  int vuln_succeeded, vuln_quiet, vuln_na;

  struct hr_surface surface[HR_SURFACE_MAX];
  int n_surface;

  struct hr_hw hw[HR_HW_MAX]; /* side-channels */
  int n_hw, hw_succeeded;

  struct hr_nomit nomit[HR_NOMIT_MAX];
  int n_nomit;

  /* Controls a component positively observed to defeat it at runtime (a
   * `mitigation` disposition). Distinct from `gates`, which are sysctl levers
   * read from their values: these are confirmed by a leak being foiled, and
   * name controls no sysctl reports (KPTI, an MDS hardware fix, a hardening
   * CONFIG). Pointers alias the owning comp_logs entry, which outlives the
   * report. */
  struct hr_confirmed {
    const char *component;
    const char *gate;
    const char *message;
  } confirmed[HR_NAME_MAX];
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
