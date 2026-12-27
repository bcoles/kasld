// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Hardening assessment renderer (--hardening / -H), in its text, JSON and
// markdown flavours. All three draw one assessment, so they live together
// rather than be split across the mode files.
//
// json_print_escaped() and the cross-file helpers are declared in
// include/kasld/render_internal.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/internal.h"
#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"
#include "include/kasld/report_components.h"
#include "include/kasld/report_environment.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Enforcement surfaces for the two suggestions that are not gate_suggestions[]
 * entries (those carry their own .surface): kernel lockdown is an LSM, and a
 * kernel log copy every account can read is a filesystem-permissions fix.
 * Named once here so the text, JSON, and markdown renderers agree on the
 * label. */
#define HR_SURFACE_LOCKDOWN "lsm"
#define HR_SURFACE_WORLD_LOG "file_permissions"
#define HR_ACTION_WORLD_LOG "Remove world read from kernel log copies"
/* Why such a copy matters whatever dmesg_restrict is set to, said the same way
 * in every format. */
#define HR_WORLD_LOG_WHY "dmesg_restrict does not govern log files"
/* Kernel lockdown and a MAC policy are both LSMs but are different levers —
 * one is a boot-time mode, the other a policy an administrator writes — so
 * they carry distinct surfaces rather than sharing "lsm". */
#define HR_SURFACE_MAC "mac"

/* The file the dmesg components fall back to when the ring buffer refuses
 * them: what an exemption or a bypass of dmesg_restrict went through. */
#define HR_DMESG_FALLBACK_PATH "/var/log/dmesg"

/* Whether a capability this process reports is one the gate checks will
 * accept. They resolve against the initial user namespace, so a set held in a
 * nested one grants none of them -- and a namespace that could not be
 * established is not shown to be the initial one. Declining here reports a
 * bypass, which overstates exposure, where crediting would claim an exemption
 * the kernel refused. */
static int hr_caps_count(const struct kasld_vantage *v) {
  return v->have_caps && v->userns == KASLD_USERNS_INITIAL;
}

/* Capability bits (linux/capability.h) that let an account read the ring
 * buffer past dmesg_restrict. CAP_SYS_ADMIN did too until the kernel stopped
 * accepting it, which no version number can be trusted to say. */
#define HR_CAP_SYS_ADMIN 21
#define HR_CAP_SYSLOG 34
#define HR_CAP_PERFMON 38
#define HR_CAP_BPF 39

static int hr_oracle_index(const char *path) {
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    if (strcmp(kasld_oracles[i].path, path) == 0)
      return i;
  return -1;
}

/* The name the vantage resolved for `gid`, or NULL where nothing named it --
 * as for a group served by a directory service rather than /etc/group, or a
 * tree with no group database. */
static const char *hr_group_name(const struct kasld_vantage *v,
                                 unsigned long gid) {
  for (int i = 0; i < v->ngroups; i++)
    if (v->groups[i] == gid)
      return kasld_group_name(v, i);
  return NULL;
}

/* Append "adm", "adm and wheel" or "adm, wheel and gid 1234" for these gids:
 * each by the name the vantage resolved for it, by number where nothing named
 * it. */
static void hr_append_groups(const struct kasld_vantage *v, char *out,
                             size_t sz, const unsigned long *gid, int n) {
  for (int k = 0; k < n; k++) {
    const char *name = hr_group_name(v, gid[k]);
    size_t len = strlen(out);
    const char *sep = k == 0 ? "" : k == n - 1 ? " and " : ", ";
    if (name)
      snprintf(out + len, sz - len, "%s%s", sep, name);
    else
      snprintf(out + len, sz - len, "%sgid %lu", sep, gid[k]);
  }
}

/* Room for a group list: every group the account holds, each by its name or
 * as "gid N", with its separator. */
#define HR_GROUPS_TEXT_MAX (72 * (KASLD_N_GROUPS + 1))

/* Settle how the dmesg components read the log past an active dmesg_restrict.
 *
 * A capability that exempts the account settles it outright: the components
 * try the ring buffer first. Otherwise the buffer refused them and they read
 * the fallback file, so its reach decides -- and a copy every account can read
 * is a way around the sysctl even for an account that also holds a group
 * granting it, because every other account reads it too. CAP_SYS_ADMIN is
 * credited only where the file was not readable, leaving the buffer as the one
 * way the reads could have gone; elsewhere the kernel decides whether it still
 * counts, and the file's reach is what can be observed. */
static void hr_settle_log_route(const struct kasld_vantage *v,
                                struct hardening_report *r) {
  int f = hr_oracle_index(HR_DMESG_FALLBACK_PATH);

  r->log_route = HR_LOG_UNSETTLED;
  if (hr_caps_count(v) && (v->cap_eff >> HR_CAP_SYSLOG & 1)) {
    r->log_route = HR_LOG_CAPABILITY;
    r->log_route_cap = "CAP_SYSLOG";
    return;
  }
  if (f >= 0 && v->oracle_access[f] == ORACLE_READABLE) {
    const struct kasld_oracle_reach *rc = &v->oracle_reach[f];
    if (rc->world) {
      r->log_route = HR_LOG_WORLD;
    } else if (rc->route == ORACLE_ROUTE_GROUP) {
      r->log_route = HR_LOG_GROUP;
      memcpy(r->log_route_gid, rc->grant,
             sizeof rc->grant[0] * (size_t)rc->ngrant);
      r->n_log_route_gid = rc->ngrant;
    } else if (rc->route == ORACLE_ROUTE_SELF) {
      r->log_route = HR_LOG_SELF;
    }
    return;
  }
  if (hr_caps_count(v) && (v->cap_eff >> HR_CAP_SYS_ADMIN & 1)) {
    r->log_route = HR_LOG_CAPABILITY;
    r->log_route_cap = "CAP_SYS_ADMIN";
  }
}

/* A gate row's bypassed count, with what those that could have read the
 * fallback file went through. Only the dmesg components declare one, so any
 * other gate prints the bare count. */
static void hr_print_bypassed(const struct hardening_report *r, int bypassed,
                              int nfallback) {
  if (nfallback == 0)
    printf("%d bypassed", bypassed);
  else if (r->log_route == HR_LOG_WORLD && nfallback == bypassed)
    printf("%d bypassed: read %s, which any account can read", bypassed,
           HR_DMESG_FALLBACK_PATH);
  else if (r->log_route == HR_LOG_WORLD)
    printf("%d bypassed (%d read %s, which any account can read)", bypassed,
           nfallback, HR_DMESG_FALLBACK_PATH);
  else if (nfallback == bypassed)
    printf("%d bypassed; how could not be established", bypassed);
  else
    printf("%d bypassed (%d by a route not established)", bypassed, nfallback);
}

/* Whether a component counts toward the exposure the report measures: it
 * carries metadata, and what it discloses is an address rather than a fact
 * about the target.
 *
 * Keyed on `discloses`, not `method`. `method` says how a technique works, so
 * a component that parses a configuration value reads `parsed` just as one
 * that parses a leaked address does, and four `detection` components do
 * disclose an address. Keying on `method` admitted fact-only components and
 * excluded those four.
 *
 * Only an explicit `facts` excludes a component. `discloses` is mandatory, so
 * its absence means metadata missing a required field; counting it keeps the
 * exposure from being understated.
 *
 * Named once because these figures are shares of it: the headline count, the
 * part reached through a privilege this account holds, the unmitigated-leak
 * listing, and each silenced set a projection measures against it. */
static int hr_in_exposure(const struct component_log *cl) {
  const char *method = meta_get(&cl->meta, "method");
  const char *discloses = meta_get(&cl->meta, "discloses");
  return method != NULL &&
         (discloses == NULL || strcmp(discloses, "facts") != 0);
}

/* The component-name column the text renderer's listings align to, and the
 * column the field after it starts in. Named once because two sections draw
 * the same grid and a reader reads them as one table. */
#define HR_COMPONENT_COL_W 28
#define HR_COMPONENT_COL_NEXT (4 + HR_COMPONENT_COL_W + 1)

/* A capability a gate's own check accepts, by its stable bit in
 * linux/capability.h. */
struct gate_cap {
  int bit;
  const char *name; /* NULL terminates a gate's list */
};

/* `max_value` where the capability lifts the gate at every value it is active
 * at. A gate whose check accepts no capability leaves `cap` empty. */
#define HR_EXEMPT_ANY_VALUE (-1)

/* Known sysctl gates */
struct sysctl_gate {
  const char *name;    /* meta value prefix, e.g. "dmesg_restrict" */
  const char *display; /* display string, e.g. "kernel.dmesg_restrict" */
  const char *surface; /* enforcement lever, e.g. "sysctl" / "boot_param" */
  size_t value_at;     /* where the settings hold its value */
  int threshold;       /* blocking threshold (value >= threshold blocks) */
  /* What the gate's own check lets past, which is not what it restricts: a
   * holder of one of these capabilities was never subject to it. `max_value` is
   * the highest value at which that still holds, and `unelevated_ids` carries a
   * gate whose check also compares the reader's ids. Each entry cites the
   * kernel code it was read from, because crediting an exemption the kernel
   * does not grant understates exposure. */
  struct {
    struct gate_cap cap[2];
    int max_value;
    int unelevated_ids;
  } exempt;
};

/* Single source of truth for the gate table, shared by the text and JSON
 * renderers. Named indices below let callers refer to a specific gate
 * without relying on the row order. */
enum {
  GATE_KPTR_RESTRICT = 0,
  GATE_DMESG_RESTRICT,
  GATE_PERF_EVENT_PARANOID,
  GATE_UNPRIVILEGED_BPF,
  GATE_HASHED_POINTERS,
  GATE__COUNT,
};
static const struct sysctl_gate gates[GATE__COUNT] = {
    /* kallsyms_show_value() (kernel/ksyms_common.c) returns true for a
     * CAP_SYSLOG holder at 0 and 1 and false from 2 up, and %pK's
     * restricted_pointer() (lib/vsprintf.c) adds that the reader's effective
     * ids must equal its real ones, since a binary may open a %pK file and
     * elevate before reading it. The id test is applied to the whole gate: one
     * of the mechanisms it gates requires it, and withholding the exemption
     * from the others in that case reports a bypass that did not happen rather
     * than an exemption the kernel might not have granted. */
    [GATE_KPTR_RESTRICT] = {"kptr_restrict",
                            "kernel.kptr_restrict",
                            "sysctl",
                            offsetof(struct kasld_hardening, kptr_restrict),
                            1,
                            {{{HR_CAP_SYSLOG, "CAP_SYSLOG"}, {0, NULL}}, 1, 1}},
    /* The kernel log is the one gated source with copies on disk, so its
     * exemption can be owed to a file's reach as well as to a capability, and
     * the capability it accepts depends on the kernel. hr_settle_log_route()
     * settles both from what was observed; no entry here. */
    [GATE_DMESG_RESTRICT] = {"dmesg_restrict",
                             "kernel.dmesg_restrict",
                             "sysctl",
                             offsetof(struct kasld_hardening, dmesg_restrict),
                             1,
                             {{{0, NULL}, {0, NULL}}, 0, 0}},
    /* perf_allow_kernel() (include/linux/perf_event.h) is
     * perfmon_capable() ? 0 : -EACCES, and perfmon_capable()
     * (include/linux/capability.h) is CAP_PERFMON || CAP_SYS_ADMIN. Either
     * lifts the gate at any value: kernels that also tested the level denied
     * only a caller holding neither, so a holder is exempt on both shapes and
     * nothing here reads a version. */
    [GATE_PERF_EVENT_PARANOID] = {"perf_event_paranoid",
                                  "kernel.perf_event_paranoid",
                                  "sysctl",
                                  offsetof(struct kasld_hardening,
                                           perf_event_paranoid),
                                  2,
                                  {{{HR_CAP_PERFMON, "CAP_PERFMON"},
                                    {HR_CAP_SYS_ADMIN, "CAP_SYS_ADMIN"}},
                                   HR_EXEMPT_ANY_VALUE,
                                   0}},
    /* 0 = unprivileged bpf() allowed, >=1 disables it (blocks the unprivileged
     * bpf leak components), so the "value >= threshold blocks" model fits with
     * threshold 1. */
    /* Program load (kernel/bpf/syscall.c) denies when the sysctl is nonzero
     * and bpf_token_capable(token, CAP_BPF) is false, and bpf_ns_capable()
     * (kernel/bpf/token.c) accepts CAP_SYS_ADMIN for any capability asked of
     * it, so either bit lifts the gate at every value it is active at. */
    [GATE_UNPRIVILEGED_BPF] = {"unprivileged_bpf_disabled",
                               "kernel.unprivileged_bpf_disabled",
                               "sysctl",
                               offsetof(struct kasld_hardening,
                                        unprivileged_bpf_disabled),
                               1,
                               {{{HR_CAP_BPF, "CAP_BPF"},
                                 {HR_CAP_SYS_ADMIN, "CAP_SYS_ADMIN"}},
                                HR_EXEMPT_ANY_VALUE,
                                0}},
    /* Not a /proc/sys knob — boot-time (no_hash_pointers) — but the same gate
     * plumbing fits: a runtime-readable mitigation that gates %pK address
     * leaks (hashed by default => low-priv readers get an id, not the addr).
     * No capability lifts it: %p hashing is applied to every reader alike. */
    [GATE_HASHED_POINTERS] = {"hashed_pointers",
                              "kernel pointer hashing (%pK)",
                              "boot_param",
                              offsetof(struct kasld_hardening, hashed_pointers),
                              1,
                              {{{0, NULL}, {0, NULL}}, 0, 0}},
};

/* The value a gate was read at, or one of the unread markers. */
static int gate_value(const struct kasld_hardening *h,
                      const struct sysctl_gate *g) {
  int value;
  memcpy(&value, (const char *)h + g->value_at, sizeof value);
  return value;
}

/* The capability this account holds that the gate's own check accepts at its
 * observed value, or NULL where the gate restricts this account after all.
 *
 * A gate asking for unelevated ids is answered only where the identity was
 * read: an account whose real and effective ids cannot be compared is not one
 * the check can be shown to pass. */
static const char *hr_gate_cap(const struct kasld_vantage *v,
                               const struct sysctl_gate *g, int value) {
  if (!hr_caps_count(v))
    return NULL;
  if (g->exempt.max_value != HR_EXEMPT_ANY_VALUE && value > g->exempt.max_value)
    return NULL;
  if (g->exempt.unelevated_ids &&
      (!v->have_ids || v->euid != v->uid || v->egid != v->gid))
    return NULL;
  for (size_t k = 0; k < sizeof g->exempt.cap / sizeof g->exempt.cap[0]; k++) {
    if (!g->exempt.cap[k].name)
      break;
    if (v->cap_eff >> g->exempt.cap[k].bit & 1)
      return g->exempt.cap[k].name;
  }
  return NULL;
}

/* Whether this component's success is owed to a privilege the account holds
 * rather than to the gate having been got around, recording on the gate what
 * it was owed to.
 *
 * A component is credited only where it declares the capability that bypasses
 * it. The declaration is what separates a technique the capability explains
 * from one that reached the same data another way: pppd_kallsyms leaks through
 * a set-uid helper rather than through anything the account holds, declares no
 * bypass, and must not be credited to a capability it never needed. */
static int hr_gate_exempt(const struct kasld_vantage *v,
                          const struct hardening_report *r, int g,
                          struct hr_gate *hg, const struct component_log *cl) {
  if (g == GATE_DMESG_RESTRICT) {
    switch (r->log_route) {
    case HR_LOG_CAPABILITY:
      if (!meta_get(&cl->meta, "bypass"))
        return 0;
      hg->exempt_kind = HR_EXEMPT_CAPABILITY;
      hg->exempt_cap = r->log_route_cap;
      hg->exempt_source = "the ring buffer";
      return 1;
    case HR_LOG_GROUP:
    case HR_LOG_SELF:
      /* Only a component that reads the file can have been exempted by its
       * reach; one that reads only the ring buffer was refused. */
      if (!meta_get(&cl->meta, "fallback"))
        return 0;
      hg->exempt_source = HR_DMESG_FALLBACK_PATH;
      if (r->log_route == HR_LOG_SELF) {
        hg->exempt_kind = HR_EXEMPT_ACCOUNT;
      } else {
        hg->exempt_kind = HR_EXEMPT_GROUP;
        memcpy(hg->exempt_gid, r->log_route_gid,
               sizeof r->log_route_gid[0] * (size_t)r->n_log_route_gid);
        hg->n_exempt_gid = r->n_log_route_gid;
      }
      return 1;
    default:
      return 0;
    }
  }

  const char *cap = hr_gate_cap(v, &gates[g], hg->value);
  if (!cap || !meta_get(&cl->meta, "bypass"))
    return 0;
  hg->exempt_kind = HR_EXEMPT_CAPABILITY;
  hg->exempt_cap = cap;
  /* Only the kernel log has a source worth naming: the others are reached by
   * the one call the technique makes, which the gate cannot name for it. */
  hg->exempt_source = NULL;
  return 1;
}

/* Why a gate exempted the components it did: "read the ring buffer with
 * CAP_SYSLOG", "read /var/log/dmesg as a member of adm", "this account holds
 * CAP_PERFMON". */
static void hr_exemption_text(const struct kasld_vantage *v,
                              const struct hr_gate *hg, char *out, size_t sz) {
  out[0] = '\0';
  switch (hg->exempt_kind) {
  case HR_EXEMPT_CAPABILITY:
    if (hg->exempt_source)
      snprintf(out, sz, "read %s with %s", hg->exempt_source, hg->exempt_cap);
    else
      snprintf(out, sz, "this account holds %s", hg->exempt_cap);
    break;
  case HR_EXEMPT_GROUP:
    snprintf(out, sz, "read %s as a member of ", hg->exempt_source);
    hr_append_groups(v, out, sz, hg->exempt_gid, hg->n_exempt_gid);
    break;
  case HR_EXEMPT_ACCOUNT:
    snprintf(out, sz, "read %s by this account's own access",
             hg->exempt_source);
    break;
  case HR_EXEMPT_NONE:
    break;
  }
}

static const int ngates = GATE__COUNT;

/* Check if a component's sysctl meta matches a given gate */
static int component_has_gate(const struct component_log *cl,
                              const struct sysctl_gate *g) {
  const char *vals[8];
  int nvals = meta_get_all(&cl->meta, "sysctl", vals, 8);
  for (int v = 0; v < nvals; v++) {
    /* meta value is like "dmesg_restrict>=1" — match the name prefix */
    size_t nlen = strlen(g->name);
    if (strncmp(vals[v], g->name, nlen) == 0 && vals[v][nlen] == '>')
      return 1;
  }
  return 0;
}

/* Check if a component has any mitigation key — a known way the leak is gated.
 * "bypass" (a required capability, e.g. bypass:CAP_SYS_ADMIN) counts: a
 * capability-gated leak is mitigated by not granting that capability, so it is
 * not a "no known mitigation" vector even though no sysctl blocks it. */
/* Two disclosure kinds are the same group when both are absent or both name the
 * same thing. An absent kind groups only with other absent ones -- it is not a
 * wildcard, which is how "not physical" once came to mean "virtual". Shared by
 * the two sections that group by disclosure, so they cannot split or order
 * their groups differently. */
static int disclosure_eq(const char *a, const char *b) {
  if (!a || !b)
    return a == b;
  return strcmp(a, b) == 0;
}

static int has_mitigation_keys(const struct component_meta *m) {
  static const char *mitigation_keys[] = {"sysctl", "config",   "patch",
                                          "cve",    "hardware", "lockdown",
                                          "bypass", NULL};
  for (int k = 0; mitigation_keys[k]; k++) {
    if (meta_get(m, mitigation_keys[k]))
      return 1;
  }
  return 0;
}

/* Walk the report's components and the sysctl gates once and populate the
 * hardening model. The text/json/markdown renderers below all consume this, so
 * the section-derivation logic lives here only. The collection order matches
 * the source arrays (discovery order, gate order) so each renderer's output
 * order is preserved. */
/* Attribute a perf denial to a seccomp filter rather than perf_event_paranoid:
 * the component was access-denied and declares a `perf_event_paranoid>=N` gate,
 * a seccomp filter is active, and the host paranoid value is below N — so
 * paranoid would NOT have blocked it (the filter did). Uses the real host
 * paranoid value because each perf component has its own threshold (>=1 / >=2),
 * finer than the gate's single "active" level. */
static int seccomp_blocked_perf(const struct component_log *cl, int seccomp,
                                int host_paranoid) {
  if (cl->outcome != OUTCOME_ACCESS_DENIED || seccomp <= 0 ||
      !kasld_hardening_known(host_paranoid))
    return 0;
  const char *vals[8];
  int n = meta_get_all(&cl->meta, "sysctl", vals, 8);
  for (int i = 0; i < n; i++) {
    int thr;
    if (sscanf(vals[i], "perf_event_paranoid>=%d", &thr) == 1)
      return host_paranoid < thr;
  }
  return 0;
}

/* True when the component declares at least one sysctl knob and none of them
 * was at a blocking level on this host — so whatever denied it, the knobs it
 * knows about did not.
 *
 * A component declaring no knob returns 0: nothing is known about what should
 * have gated it, so its denial is not attributable. That exclusion keeps an
 * ordinary DAC denial — a file whose mode or group excludes this uid — from
 * being credited to a policy. */
static int declared_sysctl_gates_permit(const struct kasld_hardening *h,
                                        const struct component_log *cl) {
  const char *vals[8];
  int n = meta_get_all(&cl->meta, "sysctl", vals, 8);
  if (n == 0)
    return 0;
  int checked = 0;
  for (int i = 0; i < n; i++) {
    for (int g = 0; g < ngates; g++) {
      size_t nlen = strlen(gates[g].name);
      if (strncmp(vals[i], gates[g].name, nlen) != 0 || vals[i][nlen] != '>')
        continue;
      int thr;
      if (sscanf(vals[i] + nlen, ">=%d", &thr) != 1)
        continue;
      const int value = gate_value(h, &gates[g]);
      /* A knob that is merely absent leaves the denial unexplained, so nothing
       * can be attributed. A knob whose read was REFUSED is different: these
       * files are world-readable, so the refusal is itself the policy acting on
       * this vantage — the knob's value stays unknown, but the mechanism no
       * longer is. */
      if (value == KASLD_SYSCTL_DENIED) {
        checked++;
        continue;
      }
      if (!kasld_hardening_known(value))
        return 0;
      if (value >= thr)
        return 0; /* this knob was blocking — it explains the denial */
      checked++;
    }
  }
  return checked > 0;
}

/* Attribute an access denial to mandatory access control: the component was
 * denied, a MAC policy is enforcing, none of the sysctls it declares was at a
 * blocking level, and a seccomp filter has not already claimed it (a syscall
 * filter is the more specific answer). A denial is credited to the policy only
 * when nothing the component declares explains it; an unobservable LSM is
 * never credited. */
static int mac_blocked(const struct component_log *cl,
                       const struct kasld_environment *env) {
  return cl->outcome == OUTCOME_ACCESS_DENIED &&
         kasld_vantage_mac_enforcing(&env->vantage) &&
         !seccomp_blocked_perf(cl, env->vantage.seccomp,
                               env->hardening.perf_event_paranoid) &&
         declared_sysctl_gates_permit(&env->hardening, cl);
}

/* Leave-one-out projection: re-resolve the guaranteed window with every
 * suggestion's silenced leaks removed EXCEPT this one's (i.e. exclude the full
 * hardened union `all` minus this suggestion's set `sub`). The bits forfeited
 * by omitting the suggestion are then (all_vbits - out->vbits). */
static void project_skipping(const char *const *all, int nall,
                             const char *const *sub, int nsub,
                             struct projected_posture *out) {
  const char *ex[MAX_COMPONENTS];
  int n = 0;
  for (int i = 0; i < nall; i++) {
    int in_sub = 0;
    for (int j = 0; j < nsub; j++)
      if (strcmp(all[i], sub[j]) == 0) {
        in_sub = 1;
        break;
      }
    if (!in_sub && n < MAX_COMPONENTS)
      ex[n++] = all[i];
  }
  kasld_project_posture(ex, n, out);
}

void build_hardening_report(const struct kasld_report *rep,
                            struct hardening_report *r) {
  /* The snapshot was taken before the components ran, so the settings and the
   * confinement weighed here are those they ran under. */
  const struct kasld_environment *env = rep->environment;
  const struct kasld_vantage *vant = &env->vantage;
  const int host_paranoid = env->hardening.perf_event_paranoid;
  const struct component_log *logs = rep->components->slots;
  const int n_logs = rep->components->n_slots;

  memset(r, 0, sizeof(*r));
  hr_settle_log_route(vant, r);

  /* Exposure: the components the report's counts are shares of. */
  for (int i = 0; i < n_logs; i++) {
    if (!logs[i].ran)
      continue;
    if (!hr_in_exposure(&logs[i]))
      continue;
    r->total++;
    if (logs[i].outcome == OUTCOME_SUCCESS)
      r->succeeded++;
  }

  /* KASLR posture: the witnesses to a failed randomization, then the
   * prioritised state (unsupported > disabled > randomization_failed >
   * active). */
  for (int i = 0; i < rep->components->n_kaslr_failed_by &&
                  r->n_rand_detectors < HR_NAME_MAX;
       i++)
    r->rand_detectors[r->n_rand_detectors++] =
        rep->components->kaslr_failed_by[i];
  if (!KASLR_SUPPORTED) {
    r->posture = HR_POSTURE_UNSUPPORTED;
    r->slot_entropy_zero = 1;
    r->kernel_at_default = 0;
  } else if (rep->components->n_kaslr_off_by > 0) {
    r->posture = HR_POSTURE_DISABLED;
    r->slot_entropy_zero = 1;
    r->kernel_at_default = 1;
  } else if (r->n_rand_detectors > 0) {
    r->posture = HR_POSTURE_RANDOMIZATION_FAILED;
    r->slot_entropy_zero = 1;
    r->kernel_at_default = 0;
  } else {
    r->posture = HR_POSTURE_ACTIVE;
    r->slot_entropy_zero = 0;
    r->kernel_at_default = 0;
  }

  r->text_order = rep->facts.text_order;
  r->text_order_conf = rep->facts.text_order_conf;

  /* Active defenses: one row per readable gate with >= 1 gated component.
   * Full counts and the (capped) name lists are kept separately so text can
   * say "blocked N of M" while json dumps the arrays. */
  for (int g = 0; g < ngates; g++) {
    const int value = gate_value(&env->hardening, &gates[g]);
    if (!kasld_hardening_known(value)) {
      for (int i = 0; i < n_logs && r->n_unread < HR_GATES_MAX; i++) {
        if (logs[i].ran && component_has_gate(&logs[i], &gates[g])) {
          r->unread[r->n_unread++] = gates[g].display;
          break;
        }
      }
      continue;
    }
    struct hr_gate hg;
    memset(&hg, 0, sizeof(hg));
    hg.display = gates[g].display;
    hg.surface = gates[g].surface;
    hg.value = value;
    hg.threshold = gates[g].threshold;
    hg.active = value >= gates[g].threshold;
    for (int i = 0; i < n_logs; i++) {
      if (!logs[i].ran)
        continue;
      if (!component_has_gate(&logs[i], &gates[g]))
        continue;
      hg.gated++;
      if (hg.n_gated_names < HR_NAME_MAX)
        hg.gated_names[hg.n_gated_names++] = logs[i].name;
      if (logs[i].outcome == OUTCOME_ACCESS_DENIED &&
          !(g == GATE_PERF_EVENT_PARANOID &&
            seccomp_blocked_perf(&logs[i], vant->seccomp, host_paranoid)) &&
          !mac_blocked(&logs[i], env)) {
        /* Credit a knob only when it actually blocked the component. A
         * seccomp-blocked perf denial goes to the seccomp gate below, and a
         * denial no declared knob explains goes to the MAC gate, rather than
         * either being blamed on a knob that was not at a blocking level. */
        hg.blocked++;
        if (hg.n_blocked_names < HR_NAME_MAX)
          hg.blocked_names[hg.n_blocked_names++] = logs[i].name;
      } else if (logs[i].outcome == OUTCOME_SUCCESS) {
        if (hg.active && hr_gate_exempt(vant, r, g, &hg, &logs[i])) {
          hg.exempt++;
          if (hg.n_exempt_names < HR_NAME_MAX)
            hg.exempt_names[hg.n_exempt_names++] = logs[i].name;
          /* The gate's own row counts every component it gates, as its gated,
           * blocked and bypassed totals do. The report-level figure is a share
           * of the exposure instead, since that is what the headline states it
           * against. Accumulated here rather than summed from the rows
           * afterwards, which could not tell which of them to leave out; only
           * this gate credits an exemption, so no component is counted twice.
           */
          if (hr_in_exposure(&logs[i]))
            r->exempt++;
          continue;
        }
        hg.bypassed++;
        if (hg.n_bypassed_names < HR_NAME_MAX)
          hg.bypassed_names[hg.n_bypassed_names++] = logs[i].name;
        if (meta_get(&logs[i].meta, "fallback")) {
          hg.fallback++;
        } else if (hg.n_silenced < HR_NAME_MAX && hr_in_exposure(&logs[i])) {
          /* No fallback source, so enabling the gate actually removes this leak
           * — the exclude set for the counterfactual projection. */
          hg.silenced_names[hg.n_silenced++] = logs[i].name;
        }
      }
    }
    if (hg.gated == 0)
      continue;
    if (r->n_gates < HR_GATES_MAX)
      r->gates[r->n_gates++] = hg;
  }

  /* Seccomp: credit the syscall filter for each perf component it (not a
   * permissive perf_event_paranoid) blocked — the honest "what blocked this
   * here" that the report otherwise lacks. Raising perf_event_paranoid stays a
   * valid *host*-hardening suggestion; only the current-run attribution was
   * wrong. Such a component is still counted in the paranoid gate's `gated`
   * total (so the "set perf_event_paranoid=2" impact includes it) — intended:
   * on the host, raising paranoid would also block it. It is only omitted from
   * the paranoid gate's *blocked* credit (above), so no component is double-
   * counted as blocked. */
  if (vant->seccomp > 0) {
    struct hr_gate sg;
    memset(&sg, 0, sizeof(sg));
    sg.display = "seccomp syscall filter";
    sg.surface = "seccomp";
    sg.active = 1;
    sg.value = vant->seccomp;
    for (int i = 0; i < n_logs; i++) {
      if (!logs[i].ran)
        continue;
      if (!seccomp_blocked_perf(&logs[i], vant->seccomp, host_paranoid))
        continue;
      sg.gated++;
      sg.blocked++;
      if (sg.n_gated_names < HR_NAME_MAX)
        sg.gated_names[sg.n_gated_names++] = logs[i].name;
      if (sg.n_blocked_names < HR_NAME_MAX)
        sg.blocked_names[sg.n_blocked_names++] = logs[i].name;
    }
    if (sg.gated > 0 && r->n_gates < HR_GATES_MAX)
      r->gates[r->n_gates++] = sg;
  }

  /* Mandatory access control, on the same synthetic-gate footing as seccomp.
   * Its members are exactly the denials no declared sysctl accounts for, so
   * `gated` and `blocked` are the same set: the report claims a policy denial
   * only where it can rule the alternatives out. */
  if (kasld_vantage_mac_enforcing(vant)) {
    struct hr_gate mg;
    memset(&mg, 0, sizeof(mg));
    mg.display = vant->selinux == SELINUX_ENFORCING ? "SELinux policy"
                                                    : "AppArmor profile";
    mg.surface = HR_SURFACE_MAC;
    mg.active = 1;
    mg.value = 1;
    for (int i = 0; i < n_logs; i++) {
      if (!logs[i].ran)
        continue;
      if (!mac_blocked(&logs[i], env))
        continue;
      mg.gated++;
      mg.blocked++;
      if (mg.n_gated_names < HR_NAME_MAX)
        mg.gated_names[mg.n_gated_names++] = logs[i].name;
      if (mg.n_blocked_names < HR_NAME_MAX)
        mg.blocked_names[mg.n_blocked_names++] = logs[i].name;
    }
    if (mg.gated > 0 && r->n_gates < HR_GATES_MAX)
      r->gates[r->n_gates++] = mg;
  }

  r->lockdown = env->hardening.lockdown;

  /* Available hardening. Gate suggestions (inactive gate with gated
   * components), the lockdown suggestion, and the world-readable-log
   * suggestion.
   *
   * Projected posture uses a leave-one-out framing: first resolve the
   * current posture and the fully-hardened ceiling (every suggestion's leaks
   * removed), then re-resolve for each suggestion with all-but-itself removed.
   * The bits it is worth are (all_vbits - skip_vbits) — how much of the fully-
   * hardened entropy is forfeited by omitting it. This exposes leaks that are
   * masked by another (a marginal-from-current delta would read them as 0). */
  {
    struct projected_posture cur;
    kasld_project_posture(NULL, 0, &cur);
    if (cur.available) {
      r->has_projection = 1;
      r->cur_vbits = cur.vbits;
      r->cur_pbits = cur.pbits;
    }
  }

  /* Each suggestion's silenced set is accumulated into the hardened union `all`
   * (deduped below); the lockdown/dmesg sets are kept for the leave-one-out
   * pass. All sets are bounded by the component count. */
  /* Only the first nall entries carry a name, and only the first nuniq of those
   * survive the dedup below -- but the whole array is handed to
   * kasld_project_posture as a pointer, where the count is the only thing
   * bounding the read. Defined in full so the call is well-formed at any count,
   * including the empty one. */
  const char *all[MAX_COMPONENTS] = {0};
  int nall = 0;
  const char *ld_sil[MAX_COMPONENTS];
  int n_ld = 0;
  const char *dm_sil[MAX_COMPONENTS];
  int n_dm = 0;

  for (int i = 0; i < r->n_gates; i++) {
    if (r->gates[i].active)
      continue;
    if (r->n_gate_suggestions < HR_SUGG_MAX) {
      struct hr_suggestion *sg = &r->gate_suggestions[r->n_gate_suggestions++];
      sg->display = r->gates[i].display;
      sg->surface = r->gates[i].surface;
      sg->threshold = r->gates[i].threshold;
      sg->impact = r->gates[i].gated;
      sg->silences = r->gates[i].n_silenced;
    }
    for (int k = 0; k < r->gates[i].n_silenced; k++)
      if (nall < MAX_COMPONENTS)
        all[nall++] = r->gates[i].silenced_names[k];
  }

  /* Lockdown suggestion. A lockdown-gated leak reads a kernel-memory interface
   * kernel lockdown closes, such as /proc/kcore (LOCKDOWN_KCORE, a
   * confidentiality-level restriction). Recommend the strongest mode the gated
   * leaks require, from the level each declares -- so the mode and the impact
   * count below rest on the same set, and a gated leak that ran without
   * succeeding still names the mode that would close it. */
  if (env->hardening.lockdown < LOCKDOWN_INTEGRITY) {
    int lockdown_gated = 0;
    int suggest_mode = LOCKDOWN_INTEGRITY;
    for (int i = 0; i < n_logs; i++) {
      if (!logs[i].ran)
        continue;
      const char *ld = meta_get(&logs[i].meta, "lockdown");
      if (!ld)
        continue;
      lockdown_gated++;
      if (strcmp(ld, "confidentiality") == 0)
        suggest_mode = LOCKDOWN_CONFIDENTIALITY;
      if (logs[i].outcome == OUTCOME_SUCCESS &&
          !meta_get(&logs[i].meta, "fallback") && n_ld < MAX_COMPONENTS &&
          hr_in_exposure(&logs[i]))
        ld_sil[n_ld++] = logs[i].name;
    }
    if (lockdown_gated > 0) {
      r->suggest_lockdown = 1;
      r->lockdown_suggest_mode = suggest_mode;
      r->lockdown_impact = lockdown_gated;
      r->lockdown_silences = n_ld;
      for (int k = 0; k < n_ld; k++)
        if (nall < MAX_COMPONENTS)
          all[nall++] = ld_sil[k];
    }
  }

  /* World-readable-log suggestion. Raised from any vantage, root included, and
   * whatever dmesg_restrict is set to: a copy of the log every account can read
   * is a misconfiguration for all of them, and with the sysctl off it is what
   * would keep turning it on from closing anything. It silences only the leaks
   * this run took through such a copy; a run that read the log some other way
   * forfeits nothing by it, and says so by carrying no projection. */
  for (int i = 0; i < KASLD_N_ORACLES; i++)
    if (kasld_oracles[i].kernel_log && env->vantage.oracle_reach[i].world)
      r->world_log_copy[r->n_world_log_copies++] = i;
  if (r->n_world_log_copies > 0) {
    r->suggest_world_log = 1;
    if (env->hardening.dmesg_restrict >= 1 && r->log_route == HR_LOG_WORLD) {
      for (int i = 0; i < n_logs; i++) {
        if (!logs[i].ran || logs[i].outcome != OUTCOME_SUCCESS)
          continue;
        if (!component_has_gate(&logs[i], &gates[GATE_DMESG_RESTRICT]))
          continue;
        if (!meta_get(&logs[i].meta, "fallback"))
          continue;
        if (!hr_in_exposure(&logs[i]))
          continue;
        if (n_dm < MAX_COMPONENTS)
          dm_sil[n_dm++] = logs[i].name;
      }
    }
    r->world_log_silences = n_dm;
    for (int k = 0; k < n_dm; k++)
      if (nall < MAX_COMPONENTS)
        all[nall++] = dm_sil[k];
  }

  /* Ceiling posture: re-resolve with the deduped union of every suggestion's
   * silenced set removed at once. */
  int nuniq = 0;
  if (r->has_projection) {
    for (int i = 0; i < nall; i++) {
      int dup = 0;
      for (int m = 0; m < nuniq; m++)
        if (strcmp(all[m], all[i]) == 0) {
          dup = 1;
          break;
        }
      if (!dup)
        all[nuniq++] = all[i];
    }
    struct projected_posture pa;
    kasld_project_posture(all, nuniq, &pa);
    if (pa.available) {
      r->all_vbits = pa.vbits;
      r->all_pbits = pa.pbits;
      r->all_impact = nuniq;
    }
  }

  /* Leave-one-out pass: for each suggestion, the posture with all OTHER
   * suggestions applied. skip_vbits < all_vbits means this suggestion is
   * load-bearing (its leaks are not fully covered by the rest). */
  if (r->has_projection) {
    int k = 0; /* gate_suggestions[] are the inactive gates, in order */
    for (int i = 0; i < r->n_gates && k < r->n_gate_suggestions; i++) {
      if (r->gates[i].active)
        continue;
      struct hr_suggestion *sg = &r->gate_suggestions[k++];
      struct projected_posture pp;
      project_skipping(all, nuniq, r->gates[i].silenced_names,
                       r->gates[i].n_silenced, &pp);
      if (pp.available) {
        sg->has_projection = 1;
        sg->skip_vbits = pp.vbits;
        sg->skip_pbits = pp.pbits;
      }
    }
    if (r->suggest_lockdown) {
      struct projected_posture pp;
      project_skipping(all, nuniq, ld_sil, n_ld, &pp);
      if (pp.available) {
        r->lockdown_has_projection = 1;
        r->lockdown_skip_vbits = pp.vbits;
        r->lockdown_skip_pbits = pp.pbits;
      }
    }
    if (r->suggest_world_log && n_dm > 0) {
      struct projected_posture pp;
      project_skipping(all, nuniq, dm_sil, n_dm, &pp);
      if (pp.available) {
        r->world_log_has_projection = 1;
        r->world_log_skip_vbits = pp.vbits;
        r->world_log_skip_pbits = pp.pbits;
      }
    }

    /* Rank the gate suggestions by their leave-one-out forfeit (all_vbits -
     * skip_vbits) so Available hardening reads as a prioritised plan — the most
     * load-bearing fix first. Effort is uniform across the sysctl gates (all
     * runtime), so bits alone order them. Stable insertion sort (equal forfeits
     * keep gate-table order); n <= HR_SUGG_MAX. */
    for (int i = 1; i < r->n_gate_suggestions; i++) {
      struct hr_suggestion key = r->gate_suggestions[i];
      int key_forfeit = r->all_vbits - key.skip_vbits;
      int j = i - 1;
      while (j >= 0 &&
             r->all_vbits - r->gate_suggestions[j].skip_vbits < key_forfeit) {
        r->gate_suggestions[j + 1] = r->gate_suggestions[j];
        j--;
      }
      r->gate_suggestions[j + 1] = key;
    }
  }

  /* Patched vulnerabilities: the vuln-tagged components that ran, split by
   * what their outcome says about the target.
   *
   * Not leaking is evidence about the target only where the technique reached
   * it. An absent CPU feature, device or mount point, a timeout, and a run
   * that cannot say why it found nothing are all facts about this host.
   * A confirmed mitigation is a fact about the target, and is what the claim's
   * "or blocked" covers; it arrives as either exit class depending on whether
   * the control denied the source or defeated the technique, so the
   * disposition decides it rather than the outcome. */
  for (int i = 0; i < n_logs; i++) {
    if (!logs[i].ran)
      continue;
    const char *patch = meta_get(&logs[i].meta, "patch");
    const char *cve = meta_get(&logs[i].meta, "cve");
    if (!patch && !cve)
      continue;
    r->vuln_total++;
    if (logs[i].outcome == OUTCOME_SUCCESS) {
      r->vuln_succeeded++;
      if (r->n_vulns < HR_VULNS_MAX) {
        r->vulns[r->n_vulns].name = logs[i].name;
        r->vulns[r->n_vulns].cve = cve;
        r->vulns[r->n_vulns].patch = patch;
        r->n_vulns++;
      }
      continue;
    }
    if (logs[i].disposition.category == DISP_MITIGATION)
      r->vuln_quiet++;
    else if (logs[i].outcome == OUTCOME_NO_RESULT &&
             logs[i].disposition.category != DISP_INCONCLUSIVE)
      r->vuln_quiet++;
    else
      r->vuln_na++;
  }

  /* Compile-time attack surface: succeeded components with config= keys. */
  for (int i = 0; i < n_logs; i++) {
    if (!logs[i].ran)
      continue;
    if (logs[i].outcome != OUTCOME_SUCCESS)
      continue;
    const char *configs[4];
    int ncfg = meta_get_all(&logs[i].meta, "config", configs, 4);
    if (ncfg == 0)
      continue;
    /* Observed only. The loop above already skipped everything that is not
     * OUTCOME_SUCCESS, and that outcome means the component emitted a record
     * the orchestrator attributed to it -- so there is always something to
     * read here and a `discloses:` fallback could never fire. NULL remains
     * possible in the type and the renderers handle it, rather than the report
     * depending on two loops agreeing forever. */
    const char *d = component_disclosed(i);
    for (int j = 0; j < ncfg && r->n_surface < HR_SURFACE_MAX; j++) {
      r->surface[r->n_surface].name = logs[i].name;
      r->surface[r->n_surface].config = configs[j];
      r->surface[r->n_surface].discloses = d;
      r->n_surface++;
    }
  }

  /* Hardware side-channels: non-detection components with a hardware= key.
   * Scoped by method on purpose, NOT by the exposure: this section is about
   * techniques that need a hardware feature, so one that reports only a fact
   * about the CPU belongs in it and carries its declared disclosure. */
  for (int i = 0; i < n_logs; i++) {
    if (!logs[i].ran)
      continue;
    const char *hw = meta_get(&logs[i].meta, "hardware");
    if (!hw)
      continue;
    const char *method = meta_get(&logs[i].meta, "method");
    if (!method || strcmp(method, "detection") == 0)
      continue;
    if (r->n_hw < HR_HW_MAX) {
      r->hw[r->n_hw].name = logs[i].name;
      r->hw[r->n_hw].hardware = hw;
      {
        const char *hd = component_disclosed(i);
        if (!hd)
          hd = disclosure_descr(meta_get(&logs[i].meta, "discloses"));
        r->hw[r->n_hw].discloses = hd;
      }
      r->hw[r->n_hw].succeeded = (logs[i].outcome == OUTCOME_SUCCESS);
      r->n_hw++;
      if (logs[i].outcome == OUTCOME_SUCCESS)
        r->hw_succeeded++;
    }
  }

  /* No known mitigation: succeeded components in the exposure with no
   * mitigation key. */
  for (int i = 0; i < n_logs; i++) {
    if (!logs[i].ran)
      continue;
    if (logs[i].outcome != OUTCOME_SUCCESS)
      continue;
    if (!hr_in_exposure(&logs[i]))
      continue;
    if (has_mitigation_keys(&logs[i].meta))
      continue;
    if (r->n_nomit < HR_NOMIT_MAX) {
      r->nomit[r->n_nomit].name = logs[i].name;
      /* Every component reaching here is OUTCOME_SUCCESS, so it disclosed
       * something the orchestrator parsed and attributed. Read the kind off
       * those records rather than off the component's own `addr:` claim, which
       * is optional and unvalidated: a missing one rendered as the section
       * heading repeated back ("no mitigation"), and `addr:none` rendered as
       * "leaks none addresses". */
      r->nomit[r->n_nomit].discloses = component_disclosed(i);
      r->n_nomit++;
    }
  }

  /* Confirmed active mitigations: controls a component observed to foil its
   * leak this run (a `mitigation` disposition). Runtime observation, not the
   * static "this leak could be gated by X" inference the sysctl gates and meta
   * carry. */
  for (int i = 0; i < n_logs && r->n_confirmed < HR_NAME_MAX; i++) {
    if (!logs[i].ran)
      continue;
    const struct component_disposition *d = &logs[i].disposition;
    if (d->category != DISP_MITIGATION)
      continue;
    r->confirmed[r->n_confirmed].component = logs[i].name;
    r->confirmed[r->n_confirmed].gate = d->gate;
    r->confirmed[r->n_confirmed].message = d->message[0] ? d->message : NULL;
    r->n_confirmed++;
  }
}

/* Kernel-text function-ordering labels (shared by the text/json renderers). */
static const char *text_order_label(enum kasld_text_order o) {
  switch (o) {
  case TEXT_ORDER_CANONICAL:
    return "canonical";
  case TEXT_ORDER_STATIC:
    return "reordered (static)";
  case TEXT_ORDER_DYNAMIC:
    return "reordered (per-boot)";
  default:
    return "unknown";
  }
}
/* The actionable consequence: whether a System.map resolves symbols from the
 * KASLR slide, and which map. This is what extra/ksymoff keys on. */
static const char *symbol_resolution_label(enum kasld_text_order o) {
  switch (o) {
  case TEXT_ORDER_CANONICAL:
    return "generic System.map OK";
  case TEXT_ORDER_STATIC:
    return "needs this build's System.map";
  case TEXT_ORDER_DYNAMIC:
    return "no static System.map resolves (one leak pins one symbol)";
  default:
    return "unknown";
  }
}
/* Provenance from the resolved confidence: config is definitive, the kallsyms
 * heuristic is the config-locked fallback. */
static const char *text_order_source(enum kasld_confidence c) {
  return c == CONF_HEURISTIC ? "kallsyms heuristic" : "config";
}
/* JSON-token forms of the two facts (machine consumers / extra/ksymoff). */
static const char *text_order_json_class(enum kasld_text_order o) {
  switch (o) {
  case TEXT_ORDER_CANONICAL:
    return "canonical";
  case TEXT_ORDER_STATIC:
    return "reordered_static";
  case TEXT_ORDER_DYNAMIC:
    return "reordered_dynamic";
  default:
    return "unknown";
  }
}
static const char *symbol_resolution_json(enum kasld_text_order o) {
  switch (o) {
  case TEXT_ORDER_CANONICAL:
    return "generic_ok";
  case TEXT_ORDER_STATIC:
    return "exact_build_only";
  case TEXT_ORDER_DYNAMIC:
    return "none";
  default:
    return "unknown";
  }
}

/* The entropy one omission forfeits on a single axis, or
 * KASLD_POSTURE_BITS_UNKNOWN where either posture was uncounted: a delta
 * against an unknown is unknown, not zero. Callers test it with `> 0`, so an
 * uncounted axis reads as "nothing shown to be forfeited" rather than as a
 * load-bearing leak. */
static int posture_forfeit(int all, int skip) {
  if (!KASLD_POSTURE_BITS_KNOWN(all) || !KASLD_POSTURE_BITS_KNOWN(skip))
    return KASLD_POSTURE_BITS_UNKNOWN;
  return all - skip;
}

/* Hardening recovers guaranteed bits on an axis only where both postures were
 * counted. An uncounted current posture is not a smaller number but no number,
 * and comparing the sentinel against a real figure would report a recoverable
 * base from the absence of evidence for one. */
static int posture_exposes(int all, int cur) {
  return KASLD_POSTURE_BITS_KNOWN(all) && KASLD_POSTURE_BITS_KNOWN(cur) &&
         all > cur;
}

/* A bit figure the engine did not count prints as null, exactly as an unstated
 * address edge does: a consumer keying on the number has to be able to tell an
 * uncounted window from a base pinned at zero bits. */
static void json_print_bits_value(int bits) {
  if (KASLD_POSTURE_BITS_KNOWN(bits))
    printf("%d", bits);
  else
    printf("null");
}

/* One suggestion's leave-one-out verdict row, indented under it. `silences` is
 * how many base-leaks it removes; skip_* is the posture with every OTHER
 * suggestion applied, so all_* - skip_* is the entropy forfeited by omitting
 * it. `exposure` is set when the guaranteed base is recoverable at all (all_*
 * beats the current posture) — when it is not, a forfeit of 0 means the
 * silenced leaks are speculative-window only, not that another change covers
 * them. */
static void print_necessity(int silences, int exposure, int all_v, int skip_v,
                            int all_p, int skip_p) {
  int fv = posture_forfeit(all_v, skip_v), fp = posture_forfeit(all_p, skip_p);
  if (silences == 0) {
    printf("    no base-leak behind this - recovers nothing\n");
  } else if (fv > 0 || fp > 0) {
    if (fp > 0 && fv > 0)
      printf(
          "    load-bearing - omitting forfeits %d bits virtual, %d physical\n",
          fv, fp);
    else
      printf("    load-bearing - omitting forfeits %d %s bits\n",
             fv > 0 ? fv : fp, fv > 0 ? "virtual" : "physical");
  } else if (!exposure) {
    printf("    silences %d leak%s - speculative window only, no guaranteed "
           "bits\n",
           silences, silences == 1 ? "" : "s");
  } else {
    printf("    silences %d leak%s but 0 guaranteed bits - not required (the "
           "rest reach the same posture)\n",
           silences, silences == 1 ? "" : "s");
  }
}

/* What a gate's exempt components went through, or null where none were, one
 * shape per kind: {"kind": "capability", "capability": "CAP_SYSLOG"};
 * {"kind": "group", "groups": [{"gid": 4, "name": "adm"}]}, `name` null where
 * nothing named the gid; {"kind": "account"} for the account's own access. */
static void json_print_exemption(const struct kasld_vantage *v,
                                 const struct hr_gate *hg) {
  switch (hg->exempt_kind) {
  case HR_EXEMPT_CAPABILITY:
    printf("{\"kind\": \"capability\", \"capability\": ");
    json_print_escaped(hg->exempt_cap);
    printf("}");
    break;
  case HR_EXEMPT_GROUP:
    printf("{\"kind\": \"group\", \"groups\": [");
    for (int k = 0; k < hg->n_exempt_gid; k++) {
      const char *name = hr_group_name(v, hg->exempt_gid[k]);
      printf("%s{\"gid\": %lu, \"name\": ", k ? ", " : "", hg->exempt_gid[k]);
      if (name)
        json_print_escaped(name);
      else
        printf("null");
      printf("}");
    }
    printf("]}");
    break;
  case HR_EXEMPT_ACCOUNT:
    printf("{\"kind\": \"account\"}");
    break;
  case HR_EXEMPT_NONE:
    printf("null");
    break;
  }
}

/* Emit the JSON "projected" object for one suggestion in the leave-one-out
 * framing: the posture with every other suggestion applied (skip_*), and the
 * bits forfeited by omitting this one (all_* - skip_*). Trailing content only,
 * so the caller adds the preceding comma. */
static void json_print_projected(int silences, int all_v, int skip_v, int all_p,
                                 int skip_p) {
  printf("        \"silences\": %d,\n", silences);
  printf("        \"projected\": {\n");
  printf("          \"virt_base_entropy_if_omitted_bits\": ");
  json_print_bits_value(skip_v);
  printf(",\n          \"virt_base_entropy_forfeited\": ");
  json_print_bits_value(posture_forfeit(all_v, skip_v));
  printf(",\n          \"phys_base_entropy_if_omitted_bits\": ");
  json_print_bits_value(skip_p);
  printf(",\n          \"phys_base_entropy_forfeited\": ");
  json_print_bits_value(posture_forfeit(all_p, skip_p));
  printf("\n");
  printf("        }\n");
}

static int hr_has_suggestions(const struct hardening_report *r) {
  return r->n_gate_suggestions > 0 || r->suggest_lockdown ||
         r->suggest_world_log;
}

/* What stands in for the suggestion list when it is empty. A setting that could
 * not be read raises no suggestion, and that is no evidence that it is set. */
static void print_no_suggestions(const struct hardening_report *r,
                                 const char *indent, const char *list_sep,
                                 const char *quote) {
  if (r->n_unread == 0) {
    printf("%sAll available runtime hardening is active.\n", indent);
    return;
  }
  printf("%sNo change to suggest, but %d setting%s could not be read:%s",
         indent, r->n_unread, r->n_unread == 1 ? "" : "s", list_sep);
  for (int i = 0; i < r->n_unread; i++)
    printf("%s%s%s%s", i ? ", " : "", quote, r->unread[i], quote);
  printf("\n");
}

/* Markdown single-line leave-one-out verdict clause appended to a suggestion
 * bullet (no leading separator for the "recovers nothing" case, which reads as
 * a dash continuation). */
static void md_print_necessity(int silences, int exposure, int all_v,
                               int skip_v, int all_p, int skip_p) {
  int fv = posture_forfeit(all_v, skip_v), fp = posture_forfeit(all_p, skip_p);
  if (silences == 0)
    printf(" - recovers nothing (no base-leak behind it)");
  else if (fv > 0 || fp > 0)
    printf("; load-bearing - omitting forfeits %d %s bits", fv > 0 ? fv : fp,
           fv > 0 ? "virtual" : "physical");
  else if (!exposure)
    printf("; speculative window only (no guaranteed bits)");
  else
    printf(
        "; 0 guaranteed bits (not required - the rest reach the same posture)");
}

/* Whether row `i` of surface[] is the first one naming its component.
 *
 * surface[] carries one row per (component, config option) pair, so a component
 * that depends on two options occupies two rows. Every row of a component
 * carries the same disclosure -- that is read off the component, not off the
 * option -- so a component lies entirely within one disclosure group, and
 * deduplicating by name over the whole array deduplicates within a group too.
 */
static int surface_row_is_first(const struct hardening_report *rep, int i) {
  for (int j = 0; j < i; j++)
    if (strcmp(rep->surface[j].name, rep->surface[i].name) == 0)
      return 0;
  return 1;
}

/* Print every config option component `i` depends on, comma-joined, starting
 * at the column the caller has already reached.
 *
 * The options are a conjunction: the technique needs all of them. One row per
 * option would state the component once per option and invite counting it once
 * per option, which is the arithmetic this listing exists to state correctly.
 * Wraps rather than truncating, for the reason the vantage's group list does --
 * an option dropped for width is one the reader cannot account for. */
static void print_surface_configs(const struct hardening_report *rep, int i,
                                  int col) {
  int first = 1;
  for (int j = i; j < rep->n_surface; j++) {
    if (strcmp(rep->surface[j].name, rep->surface[i].name) != 0)
      continue;
    int w = (int)strlen(rep->surface[j].config) + (first ? 0 : 2);
    if (!first && col + w > KASLD_READOUT_COLS) {
      printf(",\n    %-*s ", HR_COMPONENT_COL_W, "");
      col = HR_COMPONENT_COL_NEXT + (int)strlen(rep->surface[j].config);
      printf("%s", rep->surface[j].config);
    } else {
      printf("%s%s", first ? "" : ", ", rep->surface[j].config);
      col += w;
    }
    first = 0;
  }
  printf("\n");
}

/* The kernel log copies every account can read, comma-joined after a fixed
 * lead and wrapped under the first rather than truncated, for the reason the
 * config listing wraps -- a copy dropped for width is one the reader leaves
 * open. */
static void print_world_log_copies(const struct kasld_vantage *v,
                                   const struct hardening_report *r) {
  static const char lead[] = "    readable by any account: ";
  const int indent = (int)sizeof lead - 1;
  int col = indent;
  printf("%s", lead);
  for (int k = 0; k < r->n_world_log_copies; k++) {
    const char *p = v->oracle_path[r->world_log_copy[k]];
    int w = (int)strlen(p) + (k ? 2 : 0);
    if (k && col + w > KASLD_READOUT_COLS) {
      printf(",\n%*s%s", indent, "", p);
      col = indent + (int)strlen(p);
    } else {
      printf("%s%s", k ? ", " : "", p);
      col += w;
    }
  }
  printf("\n");
}

/* The same copies as one run of prose, for the formats that carry the
 * suggestion's detail as a single string, each path wrapped in `quote`. */
static void append_world_log_copies(const struct kasld_vantage *v, char *out,
                                    size_t sz, const struct hardening_report *r,
                                    const char *quote) {
  for (int k = 0; k < r->n_world_log_copies; k++) {
    size_t len = strlen(out);
    snprintf(out + len, sz - len, "%s%s%s%s", k ? ", " : "", quote,
             v->oracle_path[r->world_log_copy[k]], quote);
  }
}

/* Room for the world-readable-log detail: fixed wording plus every kernel log
 * row's path, quoted. */
#define HR_WORLD_LOG_DETAIL_MAX                                                \
  (256 + KASLD_N_ORACLES * (KASLD_ORACLE_PATH_MAX + 4))

/* The world-readable-log detail as one string, the same in every format that
 * carries it as one: the copies, why they matter, and how many of this run's
 * leaks went through them. */
static void hr_world_log_detail(const struct kasld_vantage *v, char *out,
                                size_t sz, const struct hardening_report *r,
                                const char *quote) {
  snprintf(out, sz, "readable by any account: ");
  append_world_log_copies(v, out, sz, r, quote);
  size_t len = strlen(out);
  snprintf(out + len, sz - len, "; %s", HR_WORLD_LOG_WHY);
  if (r->world_log_silences > 0) {
    len = strlen(out);
    snprintf(out + len, sz - len,
             "; %d dmesg component%s read the log through it",
             r->world_log_silences, r->world_log_silences == 1 ? "" : "s");
  }
}

void render_hardening_text(const struct kasld_report *report,
                           const struct kasld_style *st) {
  const struct kasld_vantage *vant = &report->environment->vantage;

  printf("\n%s========================================%s\n",
         style_color(st, C_BOLD), style_color(st, C_RESET));
  printf("%s Hardening Assessment%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));
  printf("%s========================================%s\n\n",
         style_color(st, C_BOLD), style_color(st, C_RESET));

  struct hardening_report rep;
  build_hardening_report(report, &rep);

  /* A leak taken through the account's own privilege did not get past a
   * defense, so where there are any the headline says how many rather than
   * calling every success one against the defenses. */
  printf("Hardening assessment: %s%d of %d%s leak techniques succeeded",
         rep.succeeded > 0 ? style_color(st, C_YELLOW)
                           : style_color(st, C_GREEN),
         rep.succeeded, rep.total, style_color(st, C_RESET));
  if (rep.exempt > 0)
    printf(", %d of them through this account's own privileges.\n\n",
           rep.exempt);
  else
    printf(" against current defenses.\n\n");

  /* Confirmed active mitigations: controls a component observed to defeat its
   * leak this run (mitigation dispositions), keyed by the confirmed control.
   *
   * Drawn only from controls that stopped a technique AND named themselves, so
   * the list is never a survey of what the target has. Printed whether or not
   * it holds anything: suppressed when empty, it leaves that distinction to a
   * blank space, and a host whose every technique was denied before reaching a
   * control renders identically to one that defended nothing. */
  printf("%sConfirmed active mitigations%s (observed to defeat a leak):\n",
         style_color(st, C_BOLD), style_color(st, C_RESET));
  if (rep.n_confirmed == 0)
    printf("  %sNone observed - not evidence that no mitigation is active.%s\n",
           style_color(st, C_DIM), style_color(st, C_RESET));
  for (int i = 0; i < rep.n_confirmed; i++) {
    printf("  %s — %s", rep.confirmed[i].gate, rep.confirmed[i].component);
    if (rep.confirmed[i].message)
      printf(" %s(%s)%s", style_color(st, C_DIM), rep.confirmed[i].message,
             style_color(st, C_RESET));
    printf("\n");
  }
  printf("\n");

  /* ---- Section 0: KASLR posture downgrade ----
   *
   * Surfaces SF_VIRT_KASLR_RANDOMIZATION_FAILED: the kernel attempted
   * virtual KASLR at boot but could not produce a random offset (no
   * entropy seed, no PRNG, insufficient memory). The boot stub still
   * relocated the image but skipped the random component, leaving the
   * kernel at a firmware-/boot-stub-deterministic virt position.
   * Effective KASLR slot entropy is 0 bits — same address on every
   * boot of this (firmware, kernel build, hardware) tuple. Distinct from
   * SF_VIRT_KASLR_DISABLED (kernel at link-time default), shown by the main
   * results banner.
   *
   * Drawn from the resolved posture and not from the witnesses: one boot can
   * supply both signals -- a device-tree arm64 kernel with no seed logs the
   * failure and also runs unmoved -- and disabled outranks failed, so there the
   * statements below would be false. */
  if (rep.posture == HR_POSTURE_RANDOMIZATION_FAILED) {
    printf("%sKASLR posture:%s\n", style_color(st, C_BOLD),
           style_color(st, C_RESET));
    printf("  %s** KASLR randomization failed - random offset not applied "
           "at boot **%s\n",
           style_color(st, C_YELLOW), style_color(st, C_RESET));
    printf("  Detected by:\n");
    for (int i = 0; i < rep.n_rand_detectors; i++)
      printf("    %s\n",
             rep.rand_detectors[i][0] ? rep.rand_detectors[i] : "(unknown)");
    printf("  Effective KASLR slot entropy: %s0 bits%s "
           "(kernel at firmware-determined position).\n",
           style_color(st, C_YELLOW), style_color(st, C_RESET));
    printf("  %sNote: the kernel is NOT at the link-time default. The "
           "position is deterministic per (firmware, kernel build, "
           "hardware) - an operator with a previously-captured slide on "
           "this machine can re-use it on subsequent boots without "
           "re-leaking.%s\n",
           style_color(st, C_DIM), style_color(st, C_RESET));
    printf("\n");
  }

  /* Kernel-text function ordering + what it means for symbol resolution.
   * Shown only when determined; absence means "be conservative". */
  if (rep.text_order) {
    printf("%sFunction layout:%s\n", style_color(st, C_BOLD),
           style_color(st, C_RESET));
    printf("  text ordering:      %-30s [%s]\n",
           text_order_label(rep.text_order),
           text_order_source(rep.text_order_conf));
    printf("  symbol resolution:  %s\n",
           symbol_resolution_label(rep.text_order));
    printf("\n");
  }

  /* ---- Section 1: Active Defenses ---- */
  printf("%sActive defenses:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  int any_active = 0;

  for (int gi = 0; gi < rep.n_gates; gi++) {
    const struct hr_gate *hg = &rep.gates[gi];
    int blocked = hg->blocked, bypassed = hg->bypassed, gated = hg->gated;
    int nfallback = hg->fallback;

    if (hg->active) {
      any_active = 1;
      /* Active but every gated component still leaked = the control is set yet
       * fully circumvented (e.g. dmesg_restrict on, but a copy of the log every
       * account can read). Mark it ⚠, not ✓. A component this account was
       * exempt from the gate for did not circumvent it. */
      int circumvented = (blocked == 0 && bypassed > 0);
      /* Sysctl gates show "= N" (the knob value vs its threshold); the
       * synthetic seccomp gate has no such level (threshold 0) so its value
       * column is blank rather than a meaningless mode number. */
      char vcol[12];
      if (hg->threshold > 0)
        snprintf(vcol, sizeof(vcol), "= %-4d", hg->value);
      else
        snprintf(vcol, sizeof(vcol), "%-6s", "");
      printf("  %-34s %s %s%s%s  ", hg->display, vcol,
             circumvented ? style_color(st, C_YELLOW)
                          : style_color(st, C_GREEN),
             circumvented ? STYLE_WARN(st) : STYLE_OK(st),
             style_color(st, C_RESET));
      if (blocked > 0 && blocked <= 5) {
        printf("blocked ");
        for (int n = 0; n < hg->n_blocked_names; n++) {
          if (n > 0)
            printf(", ");
          printf("%s", hg->blocked_names[n]);
        }
      } else if (blocked > 0) {
        printf("blocked %d of %d gated components", blocked, gated);
      }
      if (bypassed > 0) {
        if (blocked > 0)
          printf("; ");
        hr_print_bypassed(&rep, bypassed, nfallback);
      }
      if (hg->exempt > 0) {
        char why[HR_GROUPS_TEXT_MAX + 64];
        hr_exemption_text(vant, hg, why, sizeof why);
        printf("%s%d exempt: %s", blocked > 0 || bypassed > 0 ? "; " : "",
               hg->exempt, why);
      }
      if (blocked == 0 && bypassed == 0 && hg->exempt == 0)
        printf("%d gated component%s", gated, gated == 1 ? "" : "s");
      printf("\n");
    } else if (bypassed > 0) {
      /* Permissive gate actively bypassed — the most actionable exposure, so
       * surface it here (as lockdown is shown even when inactive) rather than
       * silently omit it. */
      any_active = 1;
      printf("  %-34s = %-4d %s%s%s  permissive - ", hg->display, hg->value,
             style_color(st, C_YELLOW), STYLE_FAIL(st),
             style_color(st, C_RESET));
      if (hg->n_bypassed_names > 0 && bypassed <= 5) {
        for (int n = 0; n < hg->n_bypassed_names; n++) {
          if (n > 0)
            printf(", ");
          printf("%s", hg->bypassed_names[n]);
        }
        printf(" leak%s", bypassed == 1 ? "s" : "");
      } else {
        printf("%d component%s leak", bypassed, bypassed == 1 ? "" : "s");
      }
      printf(" (set >= %d)\n", hg->threshold);
    }
  }

  /* Lockdown status */
  const char *lockdown_str = NULL;
  switch (rep.lockdown) {
  case LOCKDOWN_INTEGRITY:
    lockdown_str = "integrity";
    break;
  case LOCKDOWN_CONFIDENTIALITY:
    lockdown_str = "confidentiality";
    break;
  default:
    break;
  }
  /* Listed only when active, as every other defense in this block is: a row
   * under this heading states that the defense is in force. An inactive
   * lockdown is reported where it bears on the result -- the suggestion below
   * names the mode to set and what it would silence, whenever a lockdown-gated
   * component ran -- and the JSON carries `hardening.lockdown` either way, so
   * nothing here is the only record of the state. */
  if (lockdown_str) {
    any_active = 1;
    printf("  %-34s        %s%s%s  %s mode\n", "Kernel lockdown",
           style_color(st, C_GREEN), STYLE_OK(st), style_color(st, C_RESET),
           lockdown_str);
  }

  if (!any_active)
    printf("  %s(no active runtime defenses)%s\n", style_color(st, C_DIM),
           style_color(st, C_RESET));

  printf("\n");

  /* ---- Section 2: Available Hardening ---- */
  printf("%sAvailable hardening:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  /* Anchor: the current vs fully-hardened guaranteed posture. Each suggestion
   * below is then scored by how much of that gap it is load-bearing for (its
   * leave-one-out forfeit), not a marginal-from-here delta. `exposure` is set
   * when hardening can recover any guaranteed bits at all. */
  int exposure = posture_exposes(rep.all_vbits, rep.cur_vbits) ||
                 posture_exposes(rep.all_pbits, rep.cur_pbits);
  /* Both lines state the virtual figure, so neither is printed where that axis
   * went uncounted -- suppressed exactly as an unavailable projection is,
   * rather than printed as 0 bits. The two figures stand or fall together: the
   * fully-hardened window is a widening of the current one, so a counted
   * `cur` is never paired with an uncounted `all`. */
  int vstated = rep.has_projection && KASLD_POSTURE_BITS_KNOWN(rep.cur_vbits) &&
                KASLD_POSTURE_BITS_KNOWN(rep.all_vbits);
  if (vstated && exposure)
    printf("  %sbase recoverable: %d bits now %s %d bits with all of "
           "the "
           "below applied%s\n",
           style_color(st, C_DIM), rep.cur_vbits, STYLE_ARROW(st),
           rep.all_vbits, style_color(st, C_RESET));
  else if (vstated)
    printf("  %sguaranteed base already at %d bits%s%s\n",
           style_color(st, C_DIM), rep.cur_vbits,
           hr_has_suggestions(&rep)
               ? "; the below silence speculative-only leaks"
               : "",
           style_color(st, C_RESET));

  for (int i = 0; i < rep.n_gate_suggestions; i++) {
    /* Enforcement surface trails the action, so a reader routes the change to
     * the lever it lives on (a sysctl differs from a boot parameter). */
    printf("  %s%s%s Set %s = %d", style_color(st, C_CYAN), STYLE_ARROW(st),
           style_color(st, C_RESET), rep.gate_suggestions[i].display,
           rep.gate_suggestions[i].threshold);
    if (rep.gate_suggestions[i].surface)
      printf("  [%s]", rep.gate_suggestions[i].surface);
    printf("\n");
    printf("    affects %d component%s\n", rep.gate_suggestions[i].impact,
           rep.gate_suggestions[i].impact == 1 ? "" : "s");
    if (rep.gate_suggestions[i].has_projection)
      print_necessity(rep.gate_suggestions[i].silences, exposure, rep.all_vbits,
                      rep.gate_suggestions[i].skip_vbits, rep.all_pbits,
                      rep.gate_suggestions[i].skip_pbits);
  }

  if (rep.suggest_lockdown) {
    printf("  %s%s%s Enable kernel lockdown (%s mode)  [%s]\n",
           style_color(st, C_CYAN), STYLE_ARROW(st), style_color(st, C_RESET),
           rep.lockdown_suggest_mode >= LOCKDOWN_CONFIDENTIALITY
               ? "confidentiality"
               : "integrity",
           HR_SURFACE_LOCKDOWN);
    printf("    blocks the kernel-memory interfaces these leaks read\n");
    if (rep.lockdown_has_projection)
      print_necessity(rep.lockdown_silences, exposure, rep.all_vbits,
                      rep.lockdown_skip_vbits, rep.all_pbits,
                      rep.lockdown_skip_pbits);
  }

  if (rep.suggest_world_log) {
    printf("  %s%s%s %s  [%s]\n", style_color(st, C_CYAN), STYLE_ARROW(st),
           style_color(st, C_RESET), HR_ACTION_WORLD_LOG, HR_SURFACE_WORLD_LOG);
    print_world_log_copies(vant, &rep);
    printf("    %s; set each mode where the file is written\n",
           HR_WORLD_LOG_WHY);
    if (rep.world_log_silences > 0)
      printf("    %d dmesg component%s read the log through it\n",
             rep.world_log_silences, rep.world_log_silences == 1 ? "" : "s");
    if (rep.world_log_has_projection)
      print_necessity(rep.world_log_silences, exposure, rep.all_vbits,
                      rep.world_log_skip_vbits, rep.all_pbits,
                      rep.world_log_skip_pbits);
  }

  if (!hr_has_suggestions(&rep))
    print_no_suggestions(&rep, "  ", "\n    ", "");

  printf("\n");

  /* ---- Section 3: Patched Vulnerabilities ---- */
  printf("%sPatched vulnerabilities:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (rep.vuln_total == 0) {
    printf("  No vulnerability-based components in metadata.\n");
  } else {
    printf("  %d of %d vulnerability-based components did not leak "
           "(likely patched or blocked).\n",
           rep.vuln_quiet, rep.vuln_total);
    if (rep.vuln_na > 0)
      printf("  %d did not apply on this host, so nothing follows about the "
             "target for %s.\n",
             rep.vuln_na, rep.vuln_na == 1 ? "it" : "them");
    if (rep.vuln_succeeded > 0) {
      printf("  %s%d component%s succeeded%s - kernel may lack fixes for:\n",
             style_color(st, C_YELLOW), rep.vuln_succeeded,
             rep.vuln_succeeded == 1 ? "" : "s", style_color(st, C_RESET));
      for (int i = 0; i < rep.n_vulns; i++) {
        printf("    %s", rep.vulns[i].name);
        if (rep.vulns[i].cve)
          printf(" (%s", rep.vulns[i].cve);
        if (rep.vulns[i].patch)
          printf("%sfixed %s", rep.vulns[i].cve ? ", " : " (",
                 rep.vulns[i].patch);
        if (rep.vulns[i].cve || rep.vulns[i].patch)
          printf(")");
        printf("\n");
      }
      if (rep.vuln_succeeded > rep.n_vulns)
        printf("    (%d more not listed)\n", rep.vuln_succeeded - rep.n_vulns);
    }
  }

  printf("\n");

  /* ---- Section 4: Compile-Time Attack Surface ---- */
  printf("%sCompile-time attack surface:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (rep.n_surface == 0) {
    printf("  No compile-time surface exposed.\n");
  } else {
    /* Group by what the components disclose, one heading per distinct kind in
     * first-appearance order. The split used to be "physical, or else virtual",
     * which put a component that disclosed no address -- or declared nothing at
     * all -- in the virtual bucket and told the operator it leaked virtual
     * addresses. A kind nothing states is now its own group, named as unstated
     * rather than folded into one of the others. */
    const char *kinds[HR_SURFACE_MAX];
    int nkinds = 0, any_phys = 0;
    for (int i = 0; i < rep.n_surface; i++) {
      const char *d = rep.surface[i].discloses;
      int seen = 0;
      for (int k = 0; k < nkinds; k++)
        if (disclosure_eq(kinds[k], d)) {
          seen = 1;
          break;
        }
      if (!seen && nkinds < HR_SURFACE_MAX)
        kinds[nkinds++] = d;
      /* Exact, as the physical/virtual split was before: this gates the note
       * about physical addresses ALONE, so a component disclosing both is not
       * one of them. A substring test would count it. */
      if (d && strcmp(d, DISCLOSE_PHYS) == 0)
        any_phys = 1;
    }
    for (int k = 0; k < nkinds; k++) {
      /* Distinct COMPONENTS, not rows: a component depending on two options
       * holds two rows, and counting rows reports it as two components. */
      int n = 0;
      for (int i = 0; i < rep.n_surface; i++)
        if (disclosure_eq(kinds[k], rep.surface[i].discloses) &&
            surface_row_is_first(&rep, i))
          n++;
      if (kinds[k])
        printf("  %d component%s disclose%s %s via compiled-in features:\n", n,
               n == 1 ? "" : "s", n == 1 ? "s" : "", kinds[k]);
      else
        printf("  %d component%s do%s not state what they disclose, via "
               "compiled-in features:\n",
               n, n == 1 ? "" : "s", n == 1 ? "es" : "");
      for (int i = 0; i < rep.n_surface; i++) {
        if (!disclosure_eq(kinds[k], rep.surface[i].discloses) ||
            !surface_row_is_first(&rep, i))
          continue;
        int name_w = (int)strlen(rep.surface[i].name);
        printf("    %-*s ", HR_COMPONENT_COL_W, rep.surface[i].name);
        /* A name wider than the column pushes the options right of it rather
         * than back to the column, so the wrap arithmetic follows what was
         * actually printed. */
        print_surface_configs(&rep, i,
                              name_w > HR_COMPONENT_COL_W
                                  ? 4 + name_w + 1
                                  : HR_COMPONENT_COL_NEXT);
      }
    }
    if (any_phys && sizeof(unsigned long) >= 8)
      printf("  %sNote: on 64-bit architectures with decoupled KASLR, "
             "physical addresses alone cannot derive the kernel virtual text "
             "base.%s\n",
             style_color(st, C_DIM), style_color(st, C_RESET));
  }

  printf("\n");

  /* ---- Section 5: Hardware Side-Channels ---- */
  printf("%sHardware side-channels:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (rep.n_hw == 0) {
    printf("  No hardware-mitigated components.\n");
  } else if (rep.hw_succeeded == 0) {
    printf("  %d hardware-gated component%s did not succeed (CPU mitigations "
           "active or attack not applicable).\n",
           rep.n_hw, rep.n_hw == 1 ? "" : "s");
  } else {
    printf("  %s%d of %d%s hardware-gated components succeeded:\n",
           style_color(st, C_YELLOW), rep.hw_succeeded, rep.n_hw,
           style_color(st, C_RESET));
    for (int i = 0; i < rep.n_hw; i++) {
      if (!rep.hw[i].succeeded)
        continue;
      /* Lead with the technique and what it leaks; the hardware field is the
       * requirement (e.g. "TSX required", "prefetch side-channel (mitigated by
       * KPTI)"), labelled so it does not read as the subject that leaks. */
      printf("    %-*s ", HR_COMPONENT_COL_W, rep.hw[i].name);
      if (rep.hw[i].discloses)
        printf("discloses %s; ", rep.hw[i].discloses);
      printf("hardware: %s\n", rep.hw[i].hardware);
    }
    if (rep.hw_succeeded < rep.n_hw) {
      printf("  %d of %d hardware-gated component%s did not succeed.\n",
             rep.n_hw - rep.hw_succeeded, rep.n_hw,
             rep.n_hw - rep.hw_succeeded == 1 ? "" : "s");
    }
  }

  printf("\n");

  /* ---- Section 6: No Known Mitigation ---- */
  printf("%sNo known mitigation:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (rep.n_nomit == 0) {
    printf("  All components have at least one mitigation key.\n");
  } else {
    /* Grouped by disclosure, the same shape the compile-time surface section
     * uses: the sentence carries the relationship and the rows carry only the
     * names. A bare "name  physical addresses" column leaves the reader to
     * guess what the two have to do with each other, and repeats the same
     * phrase once per row. */
    const char *kinds[HR_NOMIT_MAX];
    int nkinds = 0;
    for (int i = 0; i < rep.n_nomit; i++) {
      int seen = 0;
      for (int k = 0; k < nkinds; k++)
        if (disclosure_eq(kinds[k], rep.nomit[i].discloses)) {
          seen = 1;
          break;
        }
      if (!seen && nkinds < HR_NOMIT_MAX)
        kinds[nkinds++] = rep.nomit[i].discloses;
    }
    for (int k = 0; k < nkinds; k++) {
      int n = 0;
      for (int i = 0; i < rep.n_nomit; i++)
        if (disclosure_eq(kinds[k], rep.nomit[i].discloses))
          n++;
      if (kinds[k])
        printf("  %d component%s disclose%s %s:\n", n, n == 1 ? "" : "s",
               n == 1 ? "s" : "", kinds[k]);
      else
        printf("  %d component%s do%s not state what they disclose:\n", n,
               n == 1 ? "" : "s", n == 1 ? "es" : "");
      for (int i = 0; i < rep.n_nomit; i++)
        if (disclosure_eq(kinds[k], rep.nomit[i].discloses))
          printf("    %s\n", rep.nomit[i].name);
    }
  }

  printf("\n");
}

void render_hardening_json(const struct kasld_report *report) {
  const struct kasld_vantage *vant = &report->environment->vantage;

  printf("  \"hardening\": {\n");

  struct hardening_report rep;
  build_hardening_report(report, &rep);

  /* Exposure summary */
  printf("    \"exposure\": {\n");
  printf("      \"succeeded\": %d,\n", rep.succeeded);
  printf("      \"total\": %d,\n", rep.total);
  printf("      \"note\": \"Detection-only components excluded\"\n");
  printf("    },\n");

  /* Confirmed active mitigations: controls a component observed to defeat its
   * leak this run (mitigation dispositions). Runtime observation, distinct from
   * the gates below (sysctl levers read from their values). */
  printf("    \"confirmed_mitigations\": [");
  for (int i = 0; i < rep.n_confirmed; i++) {
    printf("%s\n      {\"gate\": ", i ? "," : "");
    json_print_escaped(rep.confirmed[i].gate);
    printf(", \"component\": ");
    json_print_escaped(rep.confirmed[i].component);
    if (rep.confirmed[i].message) {
      printf(", \"message\": ");
      json_print_escaped(rep.confirmed[i].message);
    }
    printf("}");
  }
  printf("%s],\n", rep.n_confirmed ? "\n    " : "");

  /* Kernel-text function ordering — gates System.map symbol resolution. */
  printf("    \"text_order\": {\n");
  printf("      \"class\": \"%s\",\n", text_order_json_class(rep.text_order));
  printf("      \"source\": \"%s\",\n",
         rep.text_order ? text_order_source(rep.text_order_conf) : "none");
  printf("      \"symbol_resolution\": \"%s\"\n",
         symbol_resolution_json(rep.text_order));
  printf("    },\n");

  /* KASLR posture: distinguishes randomization-failed from active /
   * disabled / unsupported. See render_hardening_text() Section 0 for
   * the rationale. The state field is mutually exclusive (priorities:
   * unsupported > disabled > randomization_failed > active) so JSON
   * consumers can switch on it directly. detected_by lists the
   * randomization-failure witnesses regardless of the resolved state. */
  const char *state;
  switch (rep.posture) {
  case HR_POSTURE_UNSUPPORTED:
    state = "unsupported";
    break;
  case HR_POSTURE_DISABLED:
    state = "disabled";
    break;
  case HR_POSTURE_RANDOMIZATION_FAILED:
    state = "randomization_failed";
    break;
  default:
    state = "active";
    break;
  }

  printf("    \"kaslr_posture\": {\n");
  printf("      \"state\": \"%s\",\n", state);
  printf("      \"slot_entropy_zero\": %s,\n",
         rep.slot_entropy_zero ? "true" : "false");
  printf("      \"kernel_at_link_time_default\": %s,\n",
         rep.kernel_at_default ? "true" : "false");
  printf("      \"detected_by\": [");
  for (int i = 0; i < rep.n_rand_detectors && i < 16; i++) {
    if (i > 0)
      printf(", ");
    json_print_escaped(rep.rand_detectors[i][0] ? rep.rand_detectors[i]
                                                : "unknown");
  }
  printf("]\n");
  printf("    },\n");

  /* Active defenses */
  printf("    \"active_defenses\": [\n");
  int first_def = 1;
  for (int gi = 0; gi < rep.n_gates; gi++) {
    const struct hr_gate *hg = &rep.gates[gi];

    if (!first_def)
      printf(",\n");
    first_def = 0;

    printf("      {\n");
    printf("        \"gate\": \"%s\",\n", hg->display);
    printf("        \"surface\": \"%s\",\n", hg->surface ? hg->surface : "");
    printf("        \"value\": %d,\n", hg->value);
    printf("        \"threshold\": %d,\n", hg->threshold);
    printf("        \"active\": %s,\n", hg->active ? "true" : "false");

    printf("        \"components_gated\": [");
    for (int i = 0; i < hg->n_gated_names; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->gated_names[i]);
    }
    printf("],\n");

    printf("        \"components_blocked\": [");
    for (int i = 0; i < hg->n_blocked_names; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->blocked_names[i]);
    }
    printf("],\n");

    printf("        \"components_bypassed\": [");
    for (int i = 0; i < hg->n_bypassed_names; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->bypassed_names[i]);
    }
    printf("],\n");

    printf("        \"components_exempt\": [");
    for (int i = 0; i < hg->n_exempt_names; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->exempt_names[i]);
    }
    printf("],\n");
    printf("        \"exemption\": ");
    json_print_exemption(vant, hg);
    printf("\n      }");
  }
  printf("\n    ],\n");

  /* Lockdown */
  const char *lockdown_str;
  switch (rep.lockdown) {
  case LOCKDOWN_INTEGRITY:
    lockdown_str = "integrity";
    break;
  case LOCKDOWN_CONFIDENTIALITY:
    lockdown_str = "confidentiality";
    break;
  case LOCKDOWN_NONE:
    lockdown_str = "none";
    break;
  default:
    lockdown_str = "unavailable";
    break;
  }
  printf("    \"lockdown\": {\n");
  printf("      \"mode\": \"%s\",\n", lockdown_str);
  printf("      \"active\": %s\n",
         rep.lockdown >= LOCKDOWN_INTEGRITY ? "true" : "false");
  printf("    },\n");

  /* Available hardening (all suggestions, incl. dmesg-fallback, for tooling) */
  printf("    \"available_hardening\": [\n");
  int first_sug = 1;
  for (int i = 0; i < rep.n_gate_suggestions; i++) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"Set %s = %d\",\n",
           rep.gate_suggestions[i].display, rep.gate_suggestions[i].threshold);
    printf("        \"surface\": \"%s\",\n",
           rep.gate_suggestions[i].surface ? rep.gate_suggestions[i].surface
                                           : "");
    printf("        \"impact\": %d,\n", rep.gate_suggestions[i].impact);
    printf("        \"detail\": \"Blocks unprivileged access for %d "
           "component%s\"%s\n",
           rep.gate_suggestions[i].impact,
           rep.gate_suggestions[i].impact == 1 ? "" : "s",
           rep.gate_suggestions[i].has_projection ? "," : "");
    if (rep.gate_suggestions[i].has_projection)
      json_print_projected(rep.gate_suggestions[i].silences, rep.all_vbits,
                           rep.gate_suggestions[i].skip_vbits, rep.all_pbits,
                           rep.gate_suggestions[i].skip_pbits);
    printf("      }");
  }

  if (rep.suggest_lockdown) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"Enable kernel lockdown (%s mode)\",\n",
           rep.lockdown_suggest_mode >= LOCKDOWN_CONFIDENTIALITY
               ? "confidentiality"
               : "integrity");
    printf("        \"surface\": \"%s\",\n", HR_SURFACE_LOCKDOWN);
    printf("        \"impact\": %d,\n", rep.lockdown_impact);
    printf("        \"detail\": \"Blocks the kernel-memory interfaces these "
           "leaks read\"%s\n",
           rep.lockdown_has_projection ? "," : "");
    if (rep.lockdown_has_projection)
      json_print_projected(rep.lockdown_silences, rep.all_vbits,
                           rep.lockdown_skip_vbits, rep.all_pbits,
                           rep.lockdown_skip_pbits);
    printf("      }");
  }

  if (rep.suggest_world_log) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"%s\",\n", HR_ACTION_WORLD_LOG);
    printf("        \"surface\": \"%s\",\n", HR_SURFACE_WORLD_LOG);
    printf("        \"impact\": %d,\n", rep.world_log_silences);
    /* Composed whole and escaped like every other oracle path the document
     * names. */
    char detail[HR_WORLD_LOG_DETAIL_MAX];
    hr_world_log_detail(vant, detail, sizeof detail, &rep, "");
    printf("        \"detail\": ");
    json_print_escaped(detail);
    printf("%s\n", rep.world_log_has_projection ? "," : "");
    if (rep.world_log_has_projection)
      json_print_projected(rep.world_log_silences, rep.all_vbits,
                           rep.world_log_skip_vbits, rep.all_pbits,
                           rep.world_log_skip_pbits);
    printf("      }");
  }
  printf("\n    ],\n");

  /* Projected posture: current guaranteed residual entropy and the ceiling with
   * every suggestion applied. Omitted entirely when the engine is compiled out.
   */
  if (rep.has_projection) {
    printf("    \"projected_posture\": {\n");
    printf("      \"current\": { \"virt_base_entropy_bits\": ");
    json_print_bits_value(rep.cur_vbits);
    printf(", \"phys_base_entropy_bits\": ");
    json_print_bits_value(rep.cur_pbits);
    printf(" },\n");
    printf("      \"all_suggestions_applied\": { \"virt_base_entropy_bits\": ");
    json_print_bits_value(rep.all_vbits);
    printf(", \"phys_base_entropy_bits\": ");
    json_print_bits_value(rep.all_pbits);
    printf(", \"components_silenced\": %d }\n", rep.all_impact);
    printf("    },\n");
  }

  /* Patched vulnerabilities. The three counts partition `total`, so a consumer
   * derives the succeeded tally exactly; `possibly_unpatched` is capped for
   * display and its length is not that tally. */
  printf("    \"patched_vulnerabilities\": {\n");
  printf("      \"total\": %d,\n", rep.vuln_total);
  printf("      \"likely_patched\": %d,\n", rep.vuln_quiet);
  printf("      \"did_not_apply\": %d,\n", rep.vuln_na);
  printf("      \"possibly_unpatched\": [\n");
  for (int i = 0; i < rep.n_vulns; i++) {
    if (i > 0)
      printf(",\n");
    printf("        {\"component\": ");
    json_print_escaped(rep.vulns[i].name);
    if (rep.vulns[i].cve) {
      printf(", \"cve\": ");
      json_print_escaped(rep.vulns[i].cve);
    }
    if (rep.vulns[i].patch) {
      printf(", \"patch\": ");
      json_print_escaped(rep.vulns[i].patch);
    }
    printf("}");
  }
  printf("\n      ]\n");
  printf("    },\n");

  /* Compile-time surface */
  printf("    \"compile_time_surface\": [\n");
  for (int i = 0; i < rep.n_surface; i++) {
    if (i > 0)
      printf(",\n");
    printf("      {\"component\": ");
    json_print_escaped(rep.surface[i].name);
    printf(", \"config\": ");
    json_print_escaped(rep.surface[i].config);
    printf(", \"discloses\": ");
    if (rep.surface[i].discloses)
      json_print_escaped(rep.surface[i].discloses);
    else
      printf("null");
    printf("}");
  }
  printf("\n    ],\n");

  /* Hardware side-channels: microarchitectural leaks (prefetch, EntryBleed,
   * etc.). succeeded marks the ones that fired on this CPU; the rest are gated
   * by an active CPU mitigation or an inapplicable attack. */
  printf("    \"hardware_side_channels\": [\n");
  for (int i = 0; i < rep.n_hw; i++) {
    if (i > 0)
      printf(",\n");
    printf("      {\"component\": ");
    json_print_escaped(rep.hw[i].name);
    printf(", \"hardware\": ");
    json_print_escaped(rep.hw[i].hardware);
    printf(", \"discloses\": ");
    if (rep.hw[i].discloses)
      json_print_escaped(rep.hw[i].discloses);
    else
      printf("null");
    printf(", \"succeeded\": %s}", rep.hw[i].succeeded ? "true" : "false");
  }
  printf("\n    ],\n");

  /* No mitigation */
  printf("    \"no_mitigation\": [\n");
  for (int i = 0; i < rep.n_nomit; i++) {
    if (i > 0)
      printf(",\n");
    printf("      {\"component\": ");
    json_print_escaped(rep.nomit[i].name);
    /* Always present, so a consumer reads the disclosure rather than inferring
     * it from a key's absence. `null` where the component disclosed nothing --
     * which OUTCOME_SUCCESS makes unreachable for this list, but the schema
     * should not depend on that holding. */
    printf(", \"discloses\": ");
    if (rep.nomit[i].discloses)
      json_print_escaped(rep.nomit[i].discloses);
    else
      printf("null");
    printf("}");
  }
  printf("\n    ]\n");

  printf("  }\n");
}

/* Markdown flavour of the hardening assessment (-H -m). Consumes the same
 * model as the text/json renderers; presents each section as a markdown
 * heading with a table or list. No ANSI colour (markdown is plain text);
 * status uses ✓ / ⚠ / ✗ glyphs as the text renderer does. */
void render_hardening_markdown(const struct kasld_report *report,
                               const struct kasld_style *st) {
  const struct kasld_vantage *vant = &report->environment->vantage;
  struct hardening_report rep;
  build_hardening_report(report, &rep);

  printf("## Hardening Assessment\n\n");
  printf("**%d of %d** leak techniques succeeded", rep.succeeded, rep.total);
  if (rep.exempt > 0)
    printf(", %d of them through this account's own privileges.\n\n",
           rep.exempt);
  else
    printf(" against current defenses.\n\n");

  /* Confirmed active mitigations: controls observed to defeat a leak this run
   * (mitigation dispositions). Printed whether or not any were confirmed, for
   * the reason given at the text renderer. */
  printf("### Confirmed active mitigations\n\n");
  if (rep.n_confirmed == 0) {
    printf("None observed - not evidence that no mitigation is active.\n\n");
  } else {
    printf("Controls observed to defeat a leak this run:\n\n");
    for (int i = 0; i < rep.n_confirmed; i++) {
      printf("- **%s** - %s", rep.confirmed[i].gate,
             rep.confirmed[i].component);
      if (rep.confirmed[i].message)
        printf(" (%s)", rep.confirmed[i].message);
      printf("\n");
    }
    printf("\n");
  }

  /* KASLR posture downgrade, from the resolved posture as in the plain
   * renderer. */
  if (rep.posture == HR_POSTURE_RANDOMIZATION_FAILED) {
    printf("### KASLR posture\n\n");
    printf("> **KASLR randomization failed - random offset not applied at "
           "boot.** Effective slot entropy: **0 bits** (kernel at a "
           "firmware-determined position).\n\n");
    printf("Detected by:\n\n");
    for (int i = 0; i < rep.n_rand_detectors; i++)
      printf("- %s\n",
             rep.rand_detectors[i][0] ? rep.rand_detectors[i] : "(unknown)");
    printf("\n");
  }

  /* Kernel-text function ordering + symbol-resolution consequence. */
  if (rep.text_order) {
    printf("### Function layout\n\n");
    printf("- **text ordering:** %s (%s)\n", text_order_label(rep.text_order),
           text_order_source(rep.text_order_conf));
    printf("- **symbol resolution:** %s\n\n",
           symbol_resolution_label(rep.text_order));
  }

  /* Active defenses */
  printf("### Active defenses\n\n");
  printf("| Gate | Value | Status | Detail |\n");
  printf("|:-----|------:|:------:|:-------|\n");
  for (int gi = 0; gi < rep.n_gates; gi++) {
    const struct hr_gate *hg = &rep.gates[gi];
    if (hg->active) {
      int circumvented = (hg->blocked == 0 && hg->bypassed > 0);
      /* Synthetic gate (threshold 0, e.g. seccomp) has no knob value. */
      char vcol[16];
      if (hg->threshold > 0)
        snprintf(vcol, sizeof(vcol), "%d", hg->value);
      else
        snprintf(vcol, sizeof(vcol), "-");
      printf("| `%s` | %s | %s | ", hg->display, vcol,
             circumvented ? STYLE_WARN(st) : STYLE_OK(st));
      int wrote = 0;
      if (hg->blocked > 0 && hg->blocked <= 5) {
        printf("blocked ");
        for (int n = 0; n < hg->n_blocked_names; n++)
          printf("%s%s", n ? ", " : "", hg->blocked_names[n]);
        wrote = 1;
      } else if (hg->blocked > 0) {
        printf("blocked %d of %d gated components", hg->blocked, hg->gated);
        wrote = 1;
      }
      if (hg->bypassed > 0) {
        if (wrote)
          printf("; ");
        hr_print_bypassed(&rep, hg->bypassed, hg->fallback);
        wrote = 1;
      }
      if (hg->exempt > 0) {
        char why[HR_GROUPS_TEXT_MAX + 64];
        hr_exemption_text(vant, hg, why, sizeof why);
        printf("%s%d exempt: %s", wrote ? "; " : "", hg->exempt, why);
        wrote = 1;
      }
      if (!wrote)
        printf("%d gated component%s", hg->gated, hg->gated == 1 ? "" : "s");
      printf(" |\n");
    } else if (hg->bypassed > 0) {
      printf("| `%s` | %d | %s | permissive - ", hg->display, hg->value,
             STYLE_FAIL(st));
      if (hg->n_bypassed_names > 0 && hg->bypassed <= 5) {
        for (int n = 0; n < hg->n_bypassed_names; n++)
          printf("%s%s", n ? ", " : "", hg->bypassed_names[n]);
        printf(" leak%s", hg->bypassed == 1 ? "s" : "");
      } else {
        printf("%d component%s leak", hg->bypassed,
               hg->bypassed == 1 ? "" : "s");
      }
      printf(" (set >= %d) |\n", hg->threshold);
    }
  }
  const char *lockdown_str = NULL;
  switch (rep.lockdown) {
  case LOCKDOWN_INTEGRITY:
    lockdown_str = "integrity";
    break;
  case LOCKDOWN_CONFIDENTIALITY:
    lockdown_str = "confidentiality";
    break;
  default:
    break;
  }
  if (lockdown_str)
    printf("| Kernel lockdown | | %s | %s mode |\n", STYLE_OK(st),
           lockdown_str);
  else if (rep.lockdown == LOCKDOWN_UNAVAILABLE)
    printf("| Kernel lockdown | | - | unavailable |\n");
  else
    printf("| Kernel lockdown | | %s | inactive |\n", STYLE_FAIL(st));
  printf("\n");

  /* Available hardening */
  printf("### Available hardening\n\n");
  int exposure = posture_exposes(rep.all_vbits, rep.cur_vbits) ||
                 posture_exposes(rep.all_pbits, rep.cur_pbits);
  /* Suppressed on an uncounted virtual axis, as in the plain renderer. */
  int vstated = rep.has_projection && KASLD_POSTURE_BITS_KNOWN(rep.cur_vbits) &&
                KASLD_POSTURE_BITS_KNOWN(rep.all_vbits);
  if (vstated && exposure)
    printf("Base recoverable: %d bits now %s %d bits with all of the "
           "below applied.\n\n",
           rep.cur_vbits, STYLE_ARROW(st), rep.all_vbits);
  else if (vstated)
    printf("Guaranteed base already at %d bits%s.\n\n", rep.cur_vbits,
           hr_has_suggestions(&rep)
               ? "; the below silence speculative-only leaks"
               : "");
  for (int i = 0; i < rep.n_gate_suggestions; i++) {
    printf("- Set `%s = %d` - affects %d component%s",
           rep.gate_suggestions[i].display, rep.gate_suggestions[i].threshold,
           rep.gate_suggestions[i].impact,
           rep.gate_suggestions[i].impact == 1 ? "" : "s");
    if (rep.gate_suggestions[i].has_projection)
      md_print_necessity(rep.gate_suggestions[i].silences, exposure,
                         rep.all_vbits, rep.gate_suggestions[i].skip_vbits,
                         rep.all_pbits, rep.gate_suggestions[i].skip_pbits);
    /* Enforcement surface — the lever this change lives on, so a report can
     * route it to the team that owns it (a `sysctl` differs from a
     * `file_permissions` chmod even when both close a leak). */
    if (rep.gate_suggestions[i].surface)
      printf(" [`%s`]", rep.gate_suggestions[i].surface);
    printf("\n");
  }
  if (rep.suggest_lockdown) {
    printf("- Enable kernel lockdown (%s mode) - blocks the kernel-memory "
           "interfaces these leaks read",
           rep.lockdown_suggest_mode >= LOCKDOWN_CONFIDENTIALITY
               ? "confidentiality"
               : "integrity");
    if (rep.lockdown_has_projection)
      md_print_necessity(rep.lockdown_silences, exposure, rep.all_vbits,
                         rep.lockdown_skip_vbits, rep.all_pbits,
                         rep.lockdown_skip_pbits);
    printf(" [`%s`]", HR_SURFACE_LOCKDOWN);
    printf("\n");
  }
  if (rep.suggest_world_log) {
    char detail[HR_WORLD_LOG_DETAIL_MAX];
    hr_world_log_detail(vant, detail, sizeof detail, &rep, "`");
    printf("- %s - %s", HR_ACTION_WORLD_LOG, detail);
    if (rep.world_log_has_projection)
      md_print_necessity(rep.world_log_silences, exposure, rep.all_vbits,
                         rep.world_log_skip_vbits, rep.all_pbits,
                         rep.world_log_skip_pbits);
    printf(" [`%s`]", HR_SURFACE_WORLD_LOG);
    printf("\n");
  }
  if (!hr_has_suggestions(&rep))
    print_no_suggestions(&rep, "", " ", "`");
  printf("\n");

  /* Patched vulnerabilities */
  printf("### Patched vulnerabilities\n\n");
  if (rep.vuln_total == 0) {
    printf("No vulnerability-based components in metadata.\n\n");
  } else {
    printf("%d of %d vulnerability-based components did not leak (likely "
           "patched or blocked).\n\n",
           rep.vuln_quiet, rep.vuln_total);
    if (rep.vuln_na > 0)
      printf("%d did not apply on this host, so nothing follows about the "
             "target for %s.\n\n",
             rep.vuln_na, rep.vuln_na == 1 ? "it" : "them");
    if (rep.vuln_succeeded > 0) {
      printf("**%d component%s succeeded** - kernel may lack fixes for:\n\n",
             rep.vuln_succeeded, rep.vuln_succeeded == 1 ? "" : "s");
      for (int i = 0; i < rep.n_vulns; i++) {
        printf("- %s", rep.vulns[i].name);
        if (rep.vulns[i].cve)
          printf(" (%s", rep.vulns[i].cve);
        if (rep.vulns[i].patch)
          printf("%sfixed %s", rep.vulns[i].cve ? ", " : " (",
                 rep.vulns[i].patch);
        if (rep.vulns[i].cve || rep.vulns[i].patch)
          printf(")");
        printf("\n");
      }
      if (rep.vuln_succeeded > rep.n_vulns)
        printf("- (%d more not listed)\n", rep.vuln_succeeded - rep.n_vulns);
      printf("\n");
    }
  }

  /* Compile-time attack surface */
  printf("### Compile-time attack surface\n\n");
  if (rep.n_surface == 0) {
    printf("No compile-time surface exposed.\n\n");
  } else {
    printf("| Component | Config | Discloses |\n");
    printf("|:---------|:-------|:----------|\n");
    for (int i = 0; i < rep.n_surface; i++)
      printf("| %s | %s | %s |\n", rep.surface[i].name, rep.surface[i].config,
             rep.surface[i].discloses ? rep.surface[i].discloses
                                      : "disclosure not stated");
    printf("\n");
  }

  /* Hardware side-channels */
  printf("### Hardware side-channels\n\n");
  if (rep.n_hw == 0) {
    printf("No hardware-mitigated components.\n\n");
  } else if (rep.hw_succeeded == 0) {
    printf("%d hardware-gated component%s did not succeed (CPU mitigations "
           "active or attack not applicable).\n\n",
           rep.n_hw, rep.n_hw == 1 ? "" : "s");
  } else {
    printf("**%d of %d** hardware-gated components succeeded:\n\n",
           rep.hw_succeeded, rep.n_hw);
    for (int i = 0; i < rep.n_hw; i++) {
      if (!rep.hw[i].succeeded)
        continue;
      printf("- %s - ", rep.hw[i].name);
      if (rep.hw[i].discloses)
        printf("discloses %s; ", rep.hw[i].discloses);
      printf("hardware: %s\n", rep.hw[i].hardware);
    }
    printf("\n");
  }

  /* No known mitigation */
  printf("### No known mitigation\n\n");
  if (rep.n_nomit == 0) {
    printf("All components have at least one mitigation key.\n\n");
  } else {
    /* A table rather than the text mode's grouped list: markdown labels a
     * column in its header, so the relationship is stated once without
     * restructuring the rows -- and it matches the tables the other markdown
     * sections already use. */
    printf("| Component | Discloses |\n");
    printf("|:----------|:----------|\n");
    for (int i = 0; i < rep.n_nomit; i++)
      printf("| %s | %s |\n", rep.nomit[i].name,
             rep.nomit[i].discloses ? rep.nomit[i].discloses : "not stated");
    printf("\n");
  }
}
