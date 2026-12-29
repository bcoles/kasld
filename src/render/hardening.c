// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Hardening assessment renderer (--hardening / -H), in its text, JSON and
// markdown flavours. All three draw the report's one assessment
// (report_hardening.h), so they live together rather than be split across the
// mode files.
//
// json_print_escaped() and the cross-file helpers are declared in
// include/kasld/render_internal.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/region_info.h"
#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"
#include "include/kasld/report_components.h"
#include "include/kasld/report_environment.h"
#include "include/kasld/report_hardening.h"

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

/* The component-name column the text renderer's listings align to, and the
 * column the field after it starts in. Named once because two sections draw
 * the same grid and a reader reads them as one table. */
#define HR_COMPONENT_COL_W 28
#define HR_COMPONENT_COL_NEXT (4 + HR_COMPONENT_COL_W + 1)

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

void render_hardening_text(const struct kasld_report *rep,
                           const struct kasld_style *st) {
  const struct kasld_vantage *vant = &rep->environment->vantage;
  const struct hardening_report *hr = rep->hardening;

  printf("\n%s========================================%s\n",
         style_color(st, C_BOLD), style_color(st, C_RESET));
  printf("%s Hardening Assessment%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));
  printf("%s========================================%s\n\n",
         style_color(st, C_BOLD), style_color(st, C_RESET));

  /* A leak taken through the account's own privilege did not get past a
   * defense, so where there are any the headline says how many rather than
   * calling every success one against the defenses. */
  printf("Hardening assessment: %s%d of %d%s leak techniques succeeded",
         hr->succeeded > 0 ? style_color(st, C_YELLOW)
                           : style_color(st, C_GREEN),
         hr->succeeded, hr->total, style_color(st, C_RESET));
  if (hr->exempt > 0)
    printf(", %d of them through this account's own privileges.\n\n",
           hr->exempt);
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
  if (hr->n_confirmed == 0)
    printf("  %sNone observed - not evidence that no mitigation is active.%s\n",
           style_color(st, C_DIM), style_color(st, C_RESET));
  for (int i = 0; i < hr->n_confirmed; i++) {
    printf("  %s — %s", hr->confirmed[i].gate, hr->confirmed[i].component);
    if (hr->confirmed[i].message)
      printf(" %s(%s)%s", style_color(st, C_DIM), hr->confirmed[i].message,
             style_color(st, C_RESET));
    printf("\n");
  }
  printf("\n");

  /* ---- Section 0: KASLR posture downgrade ----
   *
   * Surfaces SF_VIRT_KASLR_RANDOMIZATION_FAILED: the kernel attempted
   * virtual KASLR at boot but could not produce a random offset (no PRNG,
   * insufficient memory). The boot stub can still have relocated the image,
   * but skipped the random component, leaving the kernel at a
   * firmware-/boot-stub-deterministic virt position.
   * Effective KASLR slot entropy is 0 bits — same address on every
   * boot of this (firmware, kernel build, hardware) tuple. Distinct from
   * SF_VIRT_KASLR_DISABLED (kernel at link-time default), shown by the main
   * results banner.
   *
   * Drawn from the resolved posture and not from the witnesses: a log that
   * spans two boots can supply both signals, and disabled outranks failed, so
   * there the statements below would be false. */
  if (rep->posture == RPOSTURE_FAILED) {
    const struct kasld_report_components *ran = rep->components;
    printf("%sKASLR posture:%s\n", style_color(st, C_BOLD),
           style_color(st, C_RESET));
    printf("  %s** KASLR randomization failed - random offset not applied "
           "at boot **%s\n",
           style_color(st, C_YELLOW), style_color(st, C_RESET));
    printf("  Detected by:\n");
    for (int i = 0; i < ran->n_kaslr_failed_by; i++)
      printf("    %s\n", ran->kaslr_failed_by[i][0] ? ran->kaslr_failed_by[i]
                                                    : "(unknown)");
    printf("  Effective KASLR slot entropy: %s0 bits%s "
           "(kernel at firmware-determined position).\n",
           style_color(st, C_YELLOW), style_color(st, C_RESET));
    printf("  %sNote: the kernel may not be at the link-time default. The "
           "position is deterministic per (firmware, kernel build, "
           "hardware) - an operator with a previously-captured slide on "
           "this machine can re-use it on subsequent boots without "
           "re-leaking.%s\n",
           style_color(st, C_DIM), style_color(st, C_RESET));
    printf("\n");
  }

  /* Kernel-text function ordering + what it means for symbol resolution.
   * Shown only when determined; absence means "be conservative". */
  if (hr->text_order) {
    printf("%sFunction layout:%s\n", style_color(st, C_BOLD),
           style_color(st, C_RESET));
    printf("  text ordering:      %-30s [%s]\n",
           text_order_label(hr->text_order),
           text_order_source(hr->text_order_conf));
    printf("  symbol resolution:  %s\n",
           symbol_resolution_label(hr->text_order));
    printf("\n");
  }

  /* ---- Section 1: Active Defenses ---- */
  printf("%sActive defenses:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  int any_active = 0;

  for (int gi = 0; gi < hr->n_gates; gi++) {
    const struct hr_gate *hg = &hr->gates[gi];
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
        hr_print_bypassed(hr, bypassed, nfallback);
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
  switch (hr->lockdown) {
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
  int exposure = posture_exposes(hr->all_vbits, hr->cur_vbits) ||
                 posture_exposes(hr->all_pbits, hr->cur_pbits);
  /* Both lines state the virtual figure, so neither is printed where that axis
   * went uncounted -- suppressed exactly as an unavailable projection is,
   * rather than printed as 0 bits. The two figures stand or fall together: the
   * fully-hardened window is a widening of the current one, so a counted
   * `cur` is never paired with an uncounted `all`. */
  int vstated = hr->has_projection && KASLD_POSTURE_BITS_KNOWN(hr->cur_vbits) &&
                KASLD_POSTURE_BITS_KNOWN(hr->all_vbits);
  if (vstated && exposure)
    printf("  %sbase recoverable: %d bits now %s %d bits with all of "
           "the "
           "below applied%s\n",
           style_color(st, C_DIM), hr->cur_vbits, STYLE_ARROW(st),
           hr->all_vbits, style_color(st, C_RESET));
  else if (vstated)
    printf("  %sguaranteed base already at %d bits%s%s\n",
           style_color(st, C_DIM), hr->cur_vbits,
           hr_has_suggestions(hr) ? "; the below silence speculative-only leaks"
                                  : "",
           style_color(st, C_RESET));

  for (int i = 0; i < hr->n_gate_suggestions; i++) {
    /* Enforcement surface trails the action, so a reader routes the change to
     * the lever it lives on (a sysctl differs from a boot parameter). */
    printf("  %s%s%s Set %s = %d", style_color(st, C_CYAN), STYLE_ARROW(st),
           style_color(st, C_RESET), hr->gate_suggestions[i].display,
           hr->gate_suggestions[i].threshold);
    if (hr->gate_suggestions[i].surface)
      printf("  [%s]", hr->gate_suggestions[i].surface);
    printf("\n");
    printf("    affects %d component%s\n", hr->gate_suggestions[i].impact,
           hr->gate_suggestions[i].impact == 1 ? "" : "s");
    if (hr->gate_suggestions[i].has_projection)
      print_necessity(hr->gate_suggestions[i].silences, exposure, hr->all_vbits,
                      hr->gate_suggestions[i].skip_vbits, hr->all_pbits,
                      hr->gate_suggestions[i].skip_pbits);
  }

  if (hr->suggest_lockdown) {
    printf("  %s%s%s Enable kernel lockdown (%s mode)  [%s]\n",
           style_color(st, C_CYAN), STYLE_ARROW(st), style_color(st, C_RESET),
           hr->lockdown_suggest_mode >= LOCKDOWN_CONFIDENTIALITY
               ? "confidentiality"
               : "integrity",
           HR_SURFACE_LOCKDOWN);
    printf("    blocks the kernel-memory interfaces these leaks read\n");
    if (hr->lockdown_has_projection)
      print_necessity(hr->lockdown_silences, exposure, hr->all_vbits,
                      hr->lockdown_skip_vbits, hr->all_pbits,
                      hr->lockdown_skip_pbits);
  }

  if (hr->suggest_world_log) {
    printf("  %s%s%s %s  [%s]\n", style_color(st, C_CYAN), STYLE_ARROW(st),
           style_color(st, C_RESET), HR_ACTION_WORLD_LOG, HR_SURFACE_WORLD_LOG);
    print_world_log_copies(vant, hr);
    printf("    %s; set each mode where the file is written\n",
           HR_WORLD_LOG_WHY);
    if (hr->world_log_silences > 0)
      printf("    %d dmesg component%s read the log through it\n",
             hr->world_log_silences, hr->world_log_silences == 1 ? "" : "s");
    if (hr->world_log_has_projection)
      print_necessity(hr->world_log_silences, exposure, hr->all_vbits,
                      hr->world_log_skip_vbits, hr->all_pbits,
                      hr->world_log_skip_pbits);
  }

  if (!hr_has_suggestions(hr))
    print_no_suggestions(hr, "  ", "\n    ", "");

  printf("\n");

  /* ---- Section 3: Patched Vulnerabilities ---- */
  printf("%sPatched vulnerabilities:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (hr->vuln_total == 0) {
    printf("  No vulnerability-based components in metadata.\n");
  } else {
    printf("  %d of %d vulnerability-based components did not leak "
           "(likely patched or blocked).\n",
           hr->vuln_quiet, hr->vuln_total);
    if (hr->vuln_na > 0)
      printf("  %d did not apply on this host, so nothing follows about the "
             "target for %s.\n",
             hr->vuln_na, hr->vuln_na == 1 ? "it" : "them");
    if (hr->vuln_succeeded > 0) {
      printf("  %s%d component%s succeeded%s - kernel may lack fixes for:\n",
             style_color(st, C_YELLOW), hr->vuln_succeeded,
             hr->vuln_succeeded == 1 ? "" : "s", style_color(st, C_RESET));
      for (int i = 0; i < hr->n_vulns; i++) {
        printf("    %s", hr->vulns[i].name);
        if (hr->vulns[i].cve)
          printf(" (%s", hr->vulns[i].cve);
        if (hr->vulns[i].patch)
          printf("%sfixed %s", hr->vulns[i].cve ? ", " : " (",
                 hr->vulns[i].patch);
        if (hr->vulns[i].cve || hr->vulns[i].patch)
          printf(")");
        printf("\n");
      }
      if (hr->vuln_succeeded > hr->n_vulns)
        printf("    (%d more not listed)\n", hr->vuln_succeeded - hr->n_vulns);
    }
  }

  printf("\n");

  /* ---- Section 4: Compile-Time Attack Surface ---- */
  printf("%sCompile-time attack surface:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (hr->n_surface == 0) {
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
    for (int i = 0; i < hr->n_surface; i++) {
      const char *d = hr->surface[i].discloses;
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
      for (int i = 0; i < hr->n_surface; i++)
        if (disclosure_eq(kinds[k], hr->surface[i].discloses) &&
            surface_row_is_first(hr, i))
          n++;
      if (kinds[k])
        printf("  %d component%s disclose%s %s via compiled-in features:\n", n,
               n == 1 ? "" : "s", n == 1 ? "s" : "", kinds[k]);
      else
        printf("  %d component%s do%s not state what they disclose, via "
               "compiled-in features:\n",
               n, n == 1 ? "" : "s", n == 1 ? "es" : "");
      for (int i = 0; i < hr->n_surface; i++) {
        if (!disclosure_eq(kinds[k], hr->surface[i].discloses) ||
            !surface_row_is_first(hr, i))
          continue;
        int name_w = (int)strlen(hr->surface[i].name);
        printf("    %-*s ", HR_COMPONENT_COL_W, hr->surface[i].name);
        /* A name wider than the column pushes the options right of it rather
         * than back to the column, so the wrap arithmetic follows what was
         * actually printed. */
        print_surface_configs(hr, i,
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

  if (hr->n_hw == 0) {
    printf("  No hardware-mitigated components.\n");
  } else if (hr->hw_succeeded == 0) {
    printf("  %d hardware-gated component%s did not succeed (CPU mitigations "
           "active or attack not applicable).\n",
           hr->n_hw, hr->n_hw == 1 ? "" : "s");
  } else {
    printf("  %s%d of %d%s hardware-gated components succeeded:\n",
           style_color(st, C_YELLOW), hr->hw_succeeded, hr->n_hw,
           style_color(st, C_RESET));
    for (int i = 0; i < hr->n_hw; i++) {
      if (!hr->hw[i].succeeded)
        continue;
      /* Lead with the technique and what it leaks; the hardware field is the
       * requirement (e.g. "TSX required", "prefetch side-channel (mitigated by
       * KPTI)"), labelled so it does not read as the subject that leaks. */
      printf("    %-*s ", HR_COMPONENT_COL_W, hr->hw[i].name);
      if (hr->hw[i].discloses)
        printf("discloses %s; ", hr->hw[i].discloses);
      printf("hardware: %s\n", hr->hw[i].hardware);
    }
    if (hr->hw_succeeded < hr->n_hw) {
      printf("  %d of %d hardware-gated component%s did not succeed.\n",
             hr->n_hw - hr->hw_succeeded, hr->n_hw,
             hr->n_hw - hr->hw_succeeded == 1 ? "" : "s");
    }
  }

  printf("\n");

  /* ---- Section 6: No Known Mitigation ---- */
  printf("%sNo known mitigation:%s\n", style_color(st, C_BOLD),
         style_color(st, C_RESET));

  if (hr->n_nomit == 0) {
    printf("  All components have at least one mitigation key.\n");
  } else {
    /* Grouped by disclosure, the same shape the compile-time surface section
     * uses: the sentence carries the relationship and the rows carry only the
     * names. A bare "name  physical addresses" column leaves the reader to
     * guess what the two have to do with each other, and repeats the same
     * phrase once per row. */
    const char *kinds[HR_NOMIT_MAX];
    int nkinds = 0;
    for (int i = 0; i < hr->n_nomit; i++) {
      int seen = 0;
      for (int k = 0; k < nkinds; k++)
        if (disclosure_eq(kinds[k], hr->nomit[i].discloses)) {
          seen = 1;
          break;
        }
      if (!seen && nkinds < HR_NOMIT_MAX)
        kinds[nkinds++] = hr->nomit[i].discloses;
    }
    for (int k = 0; k < nkinds; k++) {
      int n = 0;
      for (int i = 0; i < hr->n_nomit; i++)
        if (disclosure_eq(kinds[k], hr->nomit[i].discloses))
          n++;
      if (kinds[k])
        printf("  %d component%s disclose%s %s:\n", n, n == 1 ? "" : "s",
               n == 1 ? "s" : "", kinds[k]);
      else
        printf("  %d component%s do%s not state what they disclose:\n", n,
               n == 1 ? "" : "s", n == 1 ? "es" : "");
      for (int i = 0; i < hr->n_nomit; i++)
        if (disclosure_eq(kinds[k], hr->nomit[i].discloses))
          printf("    %s\n", hr->nomit[i].name);
    }
  }

  printf("\n");
}

void render_hardening_json(const struct kasld_report *rep) {
  const struct kasld_vantage *vant = &rep->environment->vantage;

  printf("  \"hardening\": {\n");

  const struct hardening_report *hr = rep->hardening;
  const struct kasld_report_components *ran = rep->components;

  /* Exposure summary */
  printf("    \"exposure\": {\n");
  printf("      \"succeeded\": %d,\n", hr->succeeded);
  printf("      \"total\": %d,\n", hr->total);
  printf("      \"note\": \"Detection-only components excluded\"\n");
  printf("    },\n");

  /* Confirmed active mitigations: controls a component observed to defeat its
   * leak this run (mitigation dispositions). Runtime observation, distinct from
   * the gates below (sysctl levers read from their values). */
  printf("    \"confirmed_mitigations\": [");
  for (int i = 0; i < hr->n_confirmed; i++) {
    printf("%s\n      {\"gate\": ", i ? "," : "");
    json_print_escaped(hr->confirmed[i].gate);
    printf(", \"component\": ");
    json_print_escaped(hr->confirmed[i].component);
    if (hr->confirmed[i].message) {
      printf(", \"message\": ");
      json_print_escaped(hr->confirmed[i].message);
    }
    printf("}");
  }
  printf("%s],\n", hr->n_confirmed ? "\n    " : "");

  /* Kernel-text function ordering — gates System.map symbol resolution. */
  printf("    \"text_order\": {\n");
  printf("      \"class\": \"%s\",\n", text_order_json_class(hr->text_order));
  printf("      \"source\": \"%s\",\n",
         hr->text_order ? text_order_source(hr->text_order_conf) : "none");
  printf("      \"symbol_resolution\": \"%s\"\n",
         symbol_resolution_json(hr->text_order));
  printf("    },\n");

  /* The report's KASLR state, as one value for a consumer to switch on. A
   * likely-disabled kernel reads "active", because nothing proves it is not;
   * the top-level `kaslr` object marks that state. detected_by lists those that
   * saw randomization fail, whatever state the run settled on. */
  const char *state = "active";
  int entropy_zero = 1, at_link_time_default = 0;
  switch (rep->posture) {
  case RPOSTURE_UNSUPPORTED:
    state = "unsupported";
    break;
  case RPOSTURE_DISABLED:
    state = "disabled";
    at_link_time_default = 1;
    break;
  case RPOSTURE_FAILED:
    state = "randomization_failed";
    break;
  case RPOSTURE_RANDOMIZED:
  case RPOSTURE_LIKELY_DISABLED:
    entropy_zero = 0;
    break;
  }

  printf("    \"kaslr_posture\": {\n");
  printf("      \"state\": \"%s\",\n", state);
  printf("      \"slot_entropy_zero\": %s,\n", entropy_zero ? "true" : "false");
  printf("      \"kernel_at_link_time_default\": %s,\n",
         at_link_time_default ? "true" : "false");
  printf("      \"detected_by\": [");
  for (int i = 0; i < ran->n_kaslr_failed_by; i++) {
    if (i > 0)
      printf(", ");
    json_print_escaped(ran->kaslr_failed_by[i][0] ? ran->kaslr_failed_by[i]
                                                  : "unknown");
  }
  printf("]\n");
  printf("    },\n");

  /* Active defenses */
  printf("    \"active_defenses\": [\n");
  int first_def = 1;
  for (int gi = 0; gi < hr->n_gates; gi++) {
    const struct hr_gate *hg = &hr->gates[gi];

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
  switch (hr->lockdown) {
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
         hr->lockdown >= LOCKDOWN_INTEGRITY ? "true" : "false");
  printf("    },\n");

  /* Available hardening (all suggestions, incl. dmesg-fallback, for tooling) */
  printf("    \"available_hardening\": [\n");
  int first_sug = 1;
  for (int i = 0; i < hr->n_gate_suggestions; i++) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"Set %s = %d\",\n",
           hr->gate_suggestions[i].display, hr->gate_suggestions[i].threshold);
    printf("        \"surface\": \"%s\",\n",
           hr->gate_suggestions[i].surface ? hr->gate_suggestions[i].surface
                                           : "");
    printf("        \"impact\": %d,\n", hr->gate_suggestions[i].impact);
    printf("        \"detail\": \"Blocks unprivileged access for %d "
           "component%s\"%s\n",
           hr->gate_suggestions[i].impact,
           hr->gate_suggestions[i].impact == 1 ? "" : "s",
           hr->gate_suggestions[i].has_projection ? "," : "");
    if (hr->gate_suggestions[i].has_projection)
      json_print_projected(hr->gate_suggestions[i].silences, hr->all_vbits,
                           hr->gate_suggestions[i].skip_vbits, hr->all_pbits,
                           hr->gate_suggestions[i].skip_pbits);
    printf("      }");
  }

  if (hr->suggest_lockdown) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"Enable kernel lockdown (%s mode)\",\n",
           hr->lockdown_suggest_mode >= LOCKDOWN_CONFIDENTIALITY
               ? "confidentiality"
               : "integrity");
    printf("        \"surface\": \"%s\",\n", HR_SURFACE_LOCKDOWN);
    printf("        \"impact\": %d,\n", hr->lockdown_impact);
    printf("        \"detail\": \"Blocks the kernel-memory interfaces these "
           "leaks read\"%s\n",
           hr->lockdown_has_projection ? "," : "");
    if (hr->lockdown_has_projection)
      json_print_projected(hr->lockdown_silences, hr->all_vbits,
                           hr->lockdown_skip_vbits, hr->all_pbits,
                           hr->lockdown_skip_pbits);
    printf("      }");
  }

  if (hr->suggest_world_log) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"%s\",\n", HR_ACTION_WORLD_LOG);
    printf("        \"surface\": \"%s\",\n", HR_SURFACE_WORLD_LOG);
    printf("        \"impact\": %d,\n", hr->world_log_silences);
    /* Composed whole and escaped like every other oracle path the document
     * names. */
    char detail[HR_WORLD_LOG_DETAIL_MAX];
    hr_world_log_detail(vant, detail, sizeof detail, hr, "");
    printf("        \"detail\": ");
    json_print_escaped(detail);
    printf("%s\n", hr->world_log_has_projection ? "," : "");
    if (hr->world_log_has_projection)
      json_print_projected(hr->world_log_silences, hr->all_vbits,
                           hr->world_log_skip_vbits, hr->all_pbits,
                           hr->world_log_skip_pbits);
    printf("      }");
  }
  printf("\n    ],\n");

  /* Projected posture: current guaranteed residual entropy and the ceiling with
   * every suggestion applied. Omitted entirely when the engine is compiled out.
   */
  if (hr->has_projection) {
    printf("    \"projected_posture\": {\n");
    printf("      \"current\": { \"virt_base_entropy_bits\": ");
    json_print_bits_value(hr->cur_vbits);
    printf(", \"phys_base_entropy_bits\": ");
    json_print_bits_value(hr->cur_pbits);
    printf(" },\n");
    printf("      \"all_suggestions_applied\": { \"virt_base_entropy_bits\": ");
    json_print_bits_value(hr->all_vbits);
    printf(", \"phys_base_entropy_bits\": ");
    json_print_bits_value(hr->all_pbits);
    printf(", \"components_silenced\": %d }\n", hr->all_impact);
    printf("    },\n");
  }

  /* Patched vulnerabilities. The three counts partition `total`, so a consumer
   * derives the succeeded tally exactly; `possibly_unpatched` is capped for
   * display and its length is not that tally. */
  printf("    \"patched_vulnerabilities\": {\n");
  printf("      \"total\": %d,\n", hr->vuln_total);
  printf("      \"likely_patched\": %d,\n", hr->vuln_quiet);
  printf("      \"did_not_apply\": %d,\n", hr->vuln_na);
  printf("      \"possibly_unpatched\": [\n");
  for (int i = 0; i < hr->n_vulns; i++) {
    if (i > 0)
      printf(",\n");
    printf("        {\"component\": ");
    json_print_escaped(hr->vulns[i].name);
    if (hr->vulns[i].cve) {
      printf(", \"cve\": ");
      json_print_escaped(hr->vulns[i].cve);
    }
    if (hr->vulns[i].patch) {
      printf(", \"patch\": ");
      json_print_escaped(hr->vulns[i].patch);
    }
    printf("}");
  }
  printf("\n      ]\n");
  printf("    },\n");

  /* Compile-time surface */
  printf("    \"compile_time_surface\": [\n");
  for (int i = 0; i < hr->n_surface; i++) {
    if (i > 0)
      printf(",\n");
    printf("      {\"component\": ");
    json_print_escaped(hr->surface[i].name);
    printf(", \"config\": ");
    json_print_escaped(hr->surface[i].config);
    printf(", \"discloses\": ");
    if (hr->surface[i].discloses)
      json_print_escaped(hr->surface[i].discloses);
    else
      printf("null");
    printf("}");
  }
  printf("\n    ],\n");

  /* Hardware side-channels: microarchitectural leaks (prefetch, EntryBleed,
   * etc.). succeeded marks the ones that fired on this CPU; the rest are gated
   * by an active CPU mitigation or an inapplicable attack. */
  printf("    \"hardware_side_channels\": [\n");
  for (int i = 0; i < hr->n_hw; i++) {
    if (i > 0)
      printf(",\n");
    printf("      {\"component\": ");
    json_print_escaped(hr->hw[i].name);
    printf(", \"hardware\": ");
    json_print_escaped(hr->hw[i].hardware);
    printf(", \"discloses\": ");
    if (hr->hw[i].discloses)
      json_print_escaped(hr->hw[i].discloses);
    else
      printf("null");
    printf(", \"succeeded\": %s}", hr->hw[i].succeeded ? "true" : "false");
  }
  printf("\n    ],\n");

  /* No mitigation */
  printf("    \"no_mitigation\": [\n");
  for (int i = 0; i < hr->n_nomit; i++) {
    if (i > 0)
      printf(",\n");
    printf("      {\"component\": ");
    json_print_escaped(hr->nomit[i].name);
    /* Always present, so a consumer reads the disclosure rather than inferring
     * it from a key's absence. `null` where the component disclosed nothing --
     * which OUTCOME_SUCCESS makes unreachable for this list, but the schema
     * should not depend on that holding. */
    printf(", \"discloses\": ");
    if (hr->nomit[i].discloses)
      json_print_escaped(hr->nomit[i].discloses);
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
void render_hardening_markdown(const struct kasld_report *rep,
                               const struct kasld_style *st) {
  const struct kasld_vantage *vant = &rep->environment->vantage;
  const struct hardening_report *hr = rep->hardening;

  printf("## Hardening Assessment\n\n");
  printf("**%d of %d** leak techniques succeeded", hr->succeeded, hr->total);
  if (hr->exempt > 0)
    printf(", %d of them through this account's own privileges.\n\n",
           hr->exempt);
  else
    printf(" against current defenses.\n\n");

  /* Confirmed active mitigations: controls observed to defeat a leak this run
   * (mitigation dispositions). Printed whether or not any were confirmed, for
   * the reason given at the text renderer. */
  printf("### Confirmed active mitigations\n\n");
  if (hr->n_confirmed == 0) {
    printf("None observed - not evidence that no mitigation is active.\n\n");
  } else {
    printf("Controls observed to defeat a leak this run:\n\n");
    for (int i = 0; i < hr->n_confirmed; i++) {
      printf("- **%s** - %s", hr->confirmed[i].gate,
             hr->confirmed[i].component);
      if (hr->confirmed[i].message)
        printf(" (%s)", hr->confirmed[i].message);
      printf("\n");
    }
    printf("\n");
  }

  /* KASLR posture downgrade, from the resolved posture as in the plain
   * renderer. */
  if (rep->posture == RPOSTURE_FAILED) {
    const struct kasld_report_components *ran = rep->components;
    printf("### KASLR posture\n\n");
    printf("> **KASLR randomization failed - random offset not applied at "
           "boot.** Effective slot entropy: **0 bits** (kernel at a "
           "firmware-determined position).\n\n");
    printf("Detected by:\n\n");
    for (int i = 0; i < ran->n_kaslr_failed_by; i++)
      printf("- %s\n", ran->kaslr_failed_by[i][0] ? ran->kaslr_failed_by[i]
                                                  : "(unknown)");
    printf("\n");
  }

  /* Kernel-text function ordering + symbol-resolution consequence. */
  if (hr->text_order) {
    printf("### Function layout\n\n");
    printf("- **text ordering:** %s (%s)\n", text_order_label(hr->text_order),
           text_order_source(hr->text_order_conf));
    printf("- **symbol resolution:** %s\n\n",
           symbol_resolution_label(hr->text_order));
  }

  /* Active defenses */
  printf("### Active defenses\n\n");
  printf("| Gate | Value | Status | Detail |\n");
  printf("|:-----|------:|:------:|:-------|\n");
  for (int gi = 0; gi < hr->n_gates; gi++) {
    const struct hr_gate *hg = &hr->gates[gi];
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
        hr_print_bypassed(hr, hg->bypassed, hg->fallback);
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
  switch (hr->lockdown) {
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
  else if (hr->lockdown == LOCKDOWN_UNAVAILABLE)
    printf("| Kernel lockdown | | - | unavailable |\n");
  else
    printf("| Kernel lockdown | | %s | inactive |\n", STYLE_FAIL(st));
  printf("\n");

  /* Available hardening */
  printf("### Available hardening\n\n");
  int exposure = posture_exposes(hr->all_vbits, hr->cur_vbits) ||
                 posture_exposes(hr->all_pbits, hr->cur_pbits);
  /* Suppressed on an uncounted virtual axis, as in the plain renderer. */
  int vstated = hr->has_projection && KASLD_POSTURE_BITS_KNOWN(hr->cur_vbits) &&
                KASLD_POSTURE_BITS_KNOWN(hr->all_vbits);
  if (vstated && exposure)
    printf("Base recoverable: %d bits now %s %d bits with all of the "
           "below applied.\n\n",
           hr->cur_vbits, STYLE_ARROW(st), hr->all_vbits);
  else if (vstated)
    printf("Guaranteed base already at %d bits%s.\n\n", hr->cur_vbits,
           hr_has_suggestions(hr) ? "; the below silence speculative-only leaks"
                                  : "");
  for (int i = 0; i < hr->n_gate_suggestions; i++) {
    printf("- Set `%s = %d` - affects %d component%s",
           hr->gate_suggestions[i].display, hr->gate_suggestions[i].threshold,
           hr->gate_suggestions[i].impact,
           hr->gate_suggestions[i].impact == 1 ? "" : "s");
    if (hr->gate_suggestions[i].has_projection)
      md_print_necessity(hr->gate_suggestions[i].silences, exposure,
                         hr->all_vbits, hr->gate_suggestions[i].skip_vbits,
                         hr->all_pbits, hr->gate_suggestions[i].skip_pbits);
    /* Enforcement surface — the lever this change lives on, so a report can
     * route it to the team that owns it (a `sysctl` differs from a
     * `file_permissions` chmod even when both close a leak). */
    if (hr->gate_suggestions[i].surface)
      printf(" [`%s`]", hr->gate_suggestions[i].surface);
    printf("\n");
  }
  if (hr->suggest_lockdown) {
    printf("- Enable kernel lockdown (%s mode) - blocks the kernel-memory "
           "interfaces these leaks read",
           hr->lockdown_suggest_mode >= LOCKDOWN_CONFIDENTIALITY
               ? "confidentiality"
               : "integrity");
    if (hr->lockdown_has_projection)
      md_print_necessity(hr->lockdown_silences, exposure, hr->all_vbits,
                         hr->lockdown_skip_vbits, hr->all_pbits,
                         hr->lockdown_skip_pbits);
    printf(" [`%s`]", HR_SURFACE_LOCKDOWN);
    printf("\n");
  }
  if (hr->suggest_world_log) {
    char detail[HR_WORLD_LOG_DETAIL_MAX];
    hr_world_log_detail(vant, detail, sizeof detail, hr, "`");
    printf("- %s - %s", HR_ACTION_WORLD_LOG, detail);
    if (hr->world_log_has_projection)
      md_print_necessity(hr->world_log_silences, exposure, hr->all_vbits,
                         hr->world_log_skip_vbits, hr->all_pbits,
                         hr->world_log_skip_pbits);
    printf(" [`%s`]", HR_SURFACE_WORLD_LOG);
    printf("\n");
  }
  if (!hr_has_suggestions(hr))
    print_no_suggestions(hr, "", " ", "`");
  printf("\n");

  /* Patched vulnerabilities */
  printf("### Patched vulnerabilities\n\n");
  if (hr->vuln_total == 0) {
    printf("No vulnerability-based components in metadata.\n\n");
  } else {
    printf("%d of %d vulnerability-based components did not leak (likely "
           "patched or blocked).\n\n",
           hr->vuln_quiet, hr->vuln_total);
    if (hr->vuln_na > 0)
      printf("%d did not apply on this host, so nothing follows about the "
             "target for %s.\n\n",
             hr->vuln_na, hr->vuln_na == 1 ? "it" : "them");
    if (hr->vuln_succeeded > 0) {
      printf("**%d component%s succeeded** - kernel may lack fixes for:\n\n",
             hr->vuln_succeeded, hr->vuln_succeeded == 1 ? "" : "s");
      for (int i = 0; i < hr->n_vulns; i++) {
        printf("- %s", hr->vulns[i].name);
        if (hr->vulns[i].cve)
          printf(" (%s", hr->vulns[i].cve);
        if (hr->vulns[i].patch)
          printf("%sfixed %s", hr->vulns[i].cve ? ", " : " (",
                 hr->vulns[i].patch);
        if (hr->vulns[i].cve || hr->vulns[i].patch)
          printf(")");
        printf("\n");
      }
      if (hr->vuln_succeeded > hr->n_vulns)
        printf("- (%d more not listed)\n", hr->vuln_succeeded - hr->n_vulns);
      printf("\n");
    }
  }

  /* Compile-time attack surface */
  printf("### Compile-time attack surface\n\n");
  if (hr->n_surface == 0) {
    printf("No compile-time surface exposed.\n\n");
  } else {
    printf("| Component | Config | Discloses |\n");
    printf("|:---------|:-------|:----------|\n");
    for (int i = 0; i < hr->n_surface; i++)
      printf("| %s | %s | %s |\n", hr->surface[i].name, hr->surface[i].config,
             hr->surface[i].discloses ? hr->surface[i].discloses
                                      : "disclosure not stated");
    printf("\n");
  }

  /* Hardware side-channels */
  printf("### Hardware side-channels\n\n");
  if (hr->n_hw == 0) {
    printf("No hardware-mitigated components.\n\n");
  } else if (hr->hw_succeeded == 0) {
    printf("%d hardware-gated component%s did not succeed (CPU mitigations "
           "active or attack not applicable).\n\n",
           hr->n_hw, hr->n_hw == 1 ? "" : "s");
  } else {
    printf("**%d of %d** hardware-gated components succeeded:\n\n",
           hr->hw_succeeded, hr->n_hw);
    for (int i = 0; i < hr->n_hw; i++) {
      if (!hr->hw[i].succeeded)
        continue;
      printf("- %s - ", hr->hw[i].name);
      if (hr->hw[i].discloses)
        printf("discloses %s; ", hr->hw[i].discloses);
      printf("hardware: %s\n", hr->hw[i].hardware);
    }
    printf("\n");
  }

  /* No known mitigation */
  printf("### No known mitigation\n\n");
  if (hr->n_nomit == 0) {
    printf("All components have at least one mitigation key.\n\n");
  } else {
    /* A table rather than the text mode's grouped list: markdown labels a
     * column in its header, so the relationship is stated once without
     * restructuring the rows -- and it matches the tables the other markdown
     * sections already use. */
    printf("| Component | Discloses |\n");
    printf("|:----------|:----------|\n");
    for (int i = 0; i < hr->n_nomit; i++)
      printf("| %s | %s |\n", hr->nomit[i].name,
             hr->nomit[i].discloses ? hr->nomit[i].discloses : "not stated");
    printf("\n");
  }
}
