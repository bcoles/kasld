// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the observing environment amounts to: whether this process is confined,
// how its identity and restrictions are worded, and which sources a capability
// it holds opens. Read from the snapshot environment.c takes, and from nothing
// else, so every format describes the same vantage the same way.
// ---
// <bcoles@gmail.com>

#include "include/kasld/report_environment.h"

#include <stdio.h>
#include <string.h>

const char *kasld_group_name(const struct kasld_vantage *v, int i) {
  if (i < 0 || i >= v->ngroups || !v->group_names[i][0])
    return NULL;
  return v->group_names[i];
}

const struct kasld_group_gate *
kasld_vantage_group_gate(const struct kasld_vantage *v, int i) {
  const char *name = kasld_group_name(v, i);
  if (!name)
    return NULL;
  for (int g = 0; g < KASLD_N_GROUP_GATES; g++)
    if (kasld_group_gates[g].gid == v->groups[i] &&
        strcmp(name, kasld_group_gates[g].name) == 0)
      return &kasld_group_gates[g];
  return NULL;
}

/* Bit numbers are the stable capability ABI (linux/capability.h):
 * CAP_SYS_RAWIO=17, CAP_SYS_ADMIN=21, CAP_SYSLOG=34, CAP_PERFMON=38,
 * CAP_BPF=39. Each source is a real component's. */
static const struct kasld_cap_leak cap_leaks[KASLD_N_CAP_LEAKS] = {
    {17, "CAP_SYS_RAWIO", "/proc/kcore image base and direct map"},
    {21, "CAP_SYS_ADMIN", "/proc/iomem physical addresses"},
    {34, "CAP_SYSLOG", "/proc/kallsyms (kptr_restrict unmasked)"},
    {38, "CAP_PERFMON", "perf_event_open kernel sampling"},
    {39, "CAP_BPF", "BPF verifier-log pointer"},
};

int kasld_vantage_cap_leaks(const struct kasld_vantage *v,
                            const struct kasld_cap_leak *out[]) {
  int n = 0;
  if (!v->have_caps || v->userns != KASLD_USERNS_INITIAL)
    return 0;
  for (int i = 0; i < KASLD_N_CAP_LEAKS; i++)
    if ((v->cap_eff >> cap_leaks[i].bit) & 1ull)
      out[n++] = &cap_leaks[i];
  return n;
}

/* An AppArmor profile is reported as "<profile> (<mode>)"; SELinux contexts
 * carry no parenthesised mode. Only enforce mode denies. */
static int apparmor_enforcing(const char *ctx) {
  return ctx[0] && strstr(ctx, "(enforce)") != NULL;
}

int kasld_vantage_mac_enforcing(const struct kasld_vantage *v) {
  return v->selinux == SELINUX_ENFORCING || apparmor_enforcing(v->sec_context);
}

const char *kasld_vantage_lsm_str(const struct kasld_vantage *v, char *out,
                                  size_t outsz) {
  const char *mode = v->selinux == SELINUX_ENFORCING    ? "enforcing"
                     : v->selinux == SELINUX_PERMISSIVE ? "permissive"
                                                        : NULL;
  if (v->lsm_list[0] && mode)
    snprintf(out, outsz, "%s (selinux %s)", v->lsm_list, mode);
  else if (v->lsm_list[0])
    snprintf(out, outsz, "%s", v->lsm_list);
  else if (mode)
    snprintf(out, outsz, "selinux (%s)", mode);
  else
    snprintf(out, outsz, "unknown");
  return out;
}

/* Confined = the confinement detail is meaningful; otherwise the values are
 * unprivileged defaults, not restrictions. */
int kasld_vantage_confined(const struct kasld_vantage *v) {
  return v->container != NULL || v->seccomp > 0 || v->no_new_privs == 1 ||
         v->userns == KASLD_USERNS_NESTED || kasld_vantage_mac_enforcing(v);
}

const char *kasld_vantage_caps(const struct kasld_vantage *v, char *out,
                               size_t outsz) {
  if (!v->have_caps)
    return NULL;
  /* A set held in a nested namespace is qualified where it is named, because
   * the kernel checks that gate these sources consult the initial one: the
   * difference is between holding a capability and holding one that counts. */
  const char *ns = v->userns == KASLD_USERNS_NESTED ? " (user namespace only)"
                   : v->userns == KASLD_USERNS_UNKNOWN && v->cap_eff
                       ? " (namespace unknown)"
                       : "";
  if (v->cap_eff == 0)
    snprintf(out, outsz, "none");
  else if (v->cap_eff == v->cap_bnd)
    snprintf(out, outsz, "full%s", ns);
  else
    snprintf(out, outsz, "0x%llx%s", v->cap_eff, ns);
  return out;
}

const char *kasld_vantage_seccomp_str(int seccomp) {
  return seccomp == 0   ? "none"
         : seccomp == 1 ? "strict"
         : seccomp == 2 ? "filter"
                        : "unknown";
}

const char *kasld_vantage_oracle_name(const struct kasld_vantage *v, int i) {
  return kasld_oracles[i].label ? kasld_oracles[i].label : v->oracle_path[i];
}
