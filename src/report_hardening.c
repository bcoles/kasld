// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The report's hardening assessment. See include/kasld/report_hardening.h.
//
// Weighs what each component declares about itself -- the settings that gate
// it, what it needs, what it falls back to -- against how it ended and the
// settings and confinement it ran under. Nothing here prints, and nothing
// here is worded for one format.
// ---
// <bcoles@gmail.com>

#include "include/kasld/report_hardening.h"
#include "include/kasld/capture.h"
#include "include/kasld/report_components.h"
#include "include/kasld/report_environment.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Kernel lockdown and a MAC policy are both LSMs but are different levers —
 * one is a boot-time mode, the other a policy an administrator writes — so
 * they carry distinct surfaces rather than sharing "lsm". */
#define HR_SURFACE_MAC "mac"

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

/* The gate table. Named indices let callers refer to a specific gate without
 * relying on the row order. */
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

static const int ngates = GATE__COUNT;

/* The rows no setting stands behind: the syscall filter's and the mandatory
 * access control policy's. */
#define HR_POLICY_GATES 2

/* A row past the end is left out, and takes the denials it accounts for with
 * it, so the limit has to hold every row at once.
 * __extension__: _Static_assert is a C11 keyword gcc accepts in C99 mode. */
__extension__ _Static_assert(HR_GATES_MAX == GATE__COUNT + HR_POLICY_GATES,
                             "HR_GATES_MAX must hold every gate row");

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

/* What a component actually disclosed this run, read off the records the
 * orchestrator attributed to it rather than off a declaration.
 *
 * Both kinds carry their producer: an address record's origin_set is indexed by
 * discovery slot, and a scalar fact stores the slot outright. A component that
 * reached OUTCOME_SUCCESS emitted at least one of the two by construction --
 * kasld_classify_outcome() sets it from had_tagged, and handle_component_line()
 * counts only address and scalar records toward that, never an R disposition.
 * So for any succeeding component this answers exactly, and cannot drift from
 * what was actually observed the way a hand-declared field can.
 *
 * Returns NULL when the component disclosed nothing this run, which is the
 * caller's cue that it has nothing to say rather than an invitation to guess.
 */
static const char *component_disclosed(const struct kasld_report *rep,
                                       int slot) {
  int virt = 0, phys = 0, facts = 0;
  if (slot < 0)
    return NULL;
  for (int i = 0; i < rep->facts.n_results; i++) {
    const struct result *r = &rep->facts.results[i];
    if (!origin_set_has(&r->origins, slot))
      continue;
    if (r->type == KASLD_TYPE_VIRT)
      virt = 1;
    else if (r->type == KASLD_TYPE_PHYS)
      phys = 1;
  }
  for (int i = 0; i < num_scalar_facts; i++)
    if (scalar_facts[i].origin == slot)
      facts = 1;
  if (virt && phys)
    return DISCLOSE_BOTH;
  if (virt)
    return DISCLOSE_VIRT;
  if (phys)
    return DISCLOSE_PHYS;
  if (facts)
    return DISCLOSE_FACTS;
  return NULL;
}

/* The same phrase from a DECLARED `discloses:` value, for the report sections
 * that list a component whether or not it produced anything -- a side channel
 * that stayed flat, or a compiled-in surface that never ran. There is nothing
 * to observe there, so the technique's own claim is all there is.
 *
 * Returns NULL for an absent or unrecognised value. Callers must not substitute
 * a default: an unstated disclosure is unknown, and rendering it as one of the
 * kinds states something the component never claimed. */
static const char *disclosure_descr(const char *declared) {
  if (!declared)
    return NULL;
  if (strcmp(declared, "virtual") == 0)
    return DISCLOSE_VIRT;
  if (strcmp(declared, "physical") == 0)
    return DISCLOSE_PHYS;
  if (strcmp(declared, "both") == 0)
    return DISCLOSE_BOTH;
  if (strcmp(declared, "facts") == 0)
    return DISCLOSE_FACTS;
  return NULL;
}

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
static void project_skipping(kasld_posture_projector project,
                             const char *const *all, int nall,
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
  project(ex, n, out);
}

/* Walk the report's components and the sysctl gates once. Every list keeps the
 * order of its source, discovery order or gate order, which is the order the
 * formats print. */
void kasld_report_hardening_build(const struct kasld_report *rep,
                                  kasld_posture_projector project,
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
    project(NULL, 0, &cur);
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
   * the projector as a pointer, where the count is the only thing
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
    project(all, nuniq, &pa);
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
      project_skipping(project, all, nuniq, r->gates[i].silenced_names,
                       r->gates[i].n_silenced, &pp);
      if (pp.available) {
        sg->has_projection = 1;
        sg->skip_vbits = pp.vbits;
        sg->skip_pbits = pp.pbits;
      }
    }
    if (r->suggest_lockdown) {
      struct projected_posture pp;
      project_skipping(project, all, nuniq, ld_sil, n_ld, &pp);
      if (pp.available) {
        r->lockdown_has_projection = 1;
        r->lockdown_skip_vbits = pp.vbits;
        r->lockdown_skip_pbits = pp.pbits;
      }
    }
    if (r->suggest_world_log && n_dm > 0) {
      struct projected_posture pp;
      project_skipping(project, all, nuniq, dm_sil, n_dm, &pp);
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
    const char *d = component_disclosed(rep, i);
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
        const char *hd = component_disclosed(rep, i);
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
      r->nomit[r->n_nomit].discloses = component_disclosed(rep, i);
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
