// This file is part of KASLD - https://github.com/bcoles/kasld
//
// JSON renderer (--json) for the finished report.
//
// Cross-file helpers (section_consensus, in_bounds, result_*, etc.) are
// declared in include/kasld/render_internal.h and defined in render.c.
// ---
// <bcoles@gmail.com>

#include "include/kasld/memmap.h"
#include "include/kasld/region_info.h"
#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"
#include "include/kasld/report_components.h"
#include "include/kasld/report_discards.h"
#include "include/kasld/report_environment.h"
#include "include/kasld/report_hardening.h"

#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>

/* Format version of the `-j` document, as MAJOR.MINOR. Independent of VERSION:
 * the tool's version changes for reasons that leave the document shape alone,
 * so a consumer keying compatibility off it has to re-test against releases
 * that changed nothing it reads.
 *
 * MINOR increments are additive only -- a new key, a new member of an open
 * vocabulary, a conditional key becoming unconditional, or a value's type
 * widening to admit `null` where null states that no answer was reached. MAJOR
 * increments where a key is removed or renamed, a value's type narrows or its
 * meaning changes, or an unconditional key becomes conditional. A consumer
 * dispatches on MAJOR, ignores keys it does not know, and must not reject a
 * higher MINOR -- so a consumer that rejects an unexpected `null` validates
 * against the schema of the release that wrote the document, not an earlier
 * one.
 *
 * docs/kasld.schema.json describes exactly this version and pins it as a
 * `const`, so the two cannot disagree; tests/check-json-schema compares them.
 */
#define KASLD_JSON_SCHEMA_VERSION "1.8"

/* The length of the UTF-8 sequence `s` opens with, or 0 where its bytes are not
 * one: a stray or missing continuation byte, an overlong form, a surrogate, or
 * a value past U+10FFFF. The terminator is no continuation byte, so a sequence
 * cut short by the end of the string is refused without reading past it. */
static int utf8_len(const char *s) {
  const unsigned char *p = (const unsigned char *)s;
  unsigned char lo = 0x80, hi = 0xbf; /* what the second byte may be */
  int n;

  if (p[0] < 0x80)
    return 1;
  if (p[0] >= 0xc2 && p[0] <= 0xdf)
    n = 2;
  else if ((p[0] & 0xf0) == 0xe0)
    n = 3;
  else if (p[0] >= 0xf0 && p[0] <= 0xf4)
    n = 4;
  else
    return 0;

  if (p[0] == 0xe0)
    lo = 0xa0;
  else if (p[0] == 0xed)
    hi = 0x9f;
  else if (p[0] == 0xf0)
    lo = 0x90;
  else if (p[0] == 0xf4)
    hi = 0x8f;
  if (p[1] < lo || p[1] > hi)
    return 0;
  for (int i = 2; i < n; i++)
    if ((p[i] & 0xc0) != 0x80)
      return 0;
  return n;
}

/* A JSON document is UTF-8, and a parser may refuse all of it over one byte
 * that is not. Some strings here come from outside -- a host name, a line a
 * component echoed -- so a byte that is not UTF-8 is replaced with U+FFFD. */
static void json_print_escaped(const char *s) {
  putchar('"');
  for (; *s; s++) {
    switch (*s) {
    case '"':
      fputs("\\\"", stdout);
      break;
    case '\\':
      fputs("\\\\", stdout);
      break;
    case '\b':
      fputs("\\b", stdout);
      break;
    case '\f':
      fputs("\\f", stdout);
      break;
    case '\n':
      fputs("\\n", stdout);
      break;
    case '\r':
      fputs("\\r", stdout);
      break;
    case '\t':
      fputs("\\t", stdout);
      break;
    default:
      if ((unsigned char)*s < 0x20) {
        printf("\\u%04x", (unsigned char)*s);
      } else {
        int n = utf8_len(s);
        if (n == 0) {
          fputs("\\ufffd", stdout);
        } else {
          fwrite(s, 1, (size_t)n, stdout);
          s += n - 1;
        }
      }
    }
  }
  putchar('"');
}

static const char *outcome_name(enum component_outcome o) {
  switch (o) {
  case OUTCOME_SUCCESS:
    return "success";
  case OUTCOME_TIMEOUT:
    return "timeout";
  case OUTCOME_ACCESS_DENIED:
    return "access_denied";
  case OUTCOME_UNAVAILABLE:
    return "unavailable";
  case OUTCOME_NO_RESULT:
    return "no_result";
  case OUTCOME_CRASHED:
    return "crashed";
  case OUTCOME_NOT_STARTED:
    return "not_started";
  }
  return "unknown";
}

/* What a component declares about itself, each key once: a string where it has
 * one value, an array where the component repeated it. */
static void render_component_meta_json(const struct component_meta *m) {
  printf(",\n      \"meta\": {\n");
  for (int i = 0; i < m->num_entries; i++) {
    const char *key = m->entries[i].key;
    int before = 0, n = 0;
    for (int j = 0; j < m->num_entries; j++)
      if (strcmp(m->entries[j].key, key) == 0) {
        before += j < i;
        n++;
      }
    if (before) /* printed with the first of them */
      continue;

    printf("%s        ", i ? ",\n" : "");
    json_print_escaped(key);
    printf(": %s", n > 1 ? "[" : "");
    for (int j = i; j < m->num_entries; j++) {
      if (strcmp(m->entries[j].key, key) != 0)
        continue;
      if (j > i)
        printf(", ");
      json_print_escaped(m->entries[j].value);
    }
    if (n > 1)
      printf("]");
  }
  printf("\n      }");
}

/* One group per (type, section, region).
 *
 * The group aggregate — consensus, span, source and conflict counts — must
 * describe exactly the records the group carries, so it cannot span regions:
 * a single "dram" section spreads across ram, initrd, cmdline, acpi_table and
 * more, whose bases are unrelated, and an aggregate over their union answers
 * no question a consumer can ask. Everything below is therefore asked of `gr`
 * alone, matching the text renderer's per-region blocks.
 *
 * `display` is a label for people: groups that share a section usually share
 * it, and `region` is what distinguishes them. */
static void render_json_group(const struct kasld_report *rep,
                              enum kasld_addr_type gt, const char *gs,
                              enum kasld_region gr) {
  unsigned long consensus = section_consensus(&rep->facts, gt, gs, gr);
  unsigned long lo, hi;
  section_range(&rep->facts, gt, gs, gr, &lo, &hi);

  const char *bm;
  int ns, nc, io;
  section_consensus_info(&rep->facts, gt, gs, gr, &bm, &ns, &nc, &io);

  printf("    {\n");
  printf("      \"type\": \"%c\",\n", kasld_type_wire(gt));
  printf("      \"section\": \"%s\",\n", gs);
  printf("      \"region\": ");
  json_print_escaped(kasld_region_wire(gr));
  printf(",\n");
  printf("      \"display\": ");
  json_print_escaped(group_display_name(gt, gs, gr));
  printf(",\n");
  printf("      \"consensus\": \"0x%016lx\",\n", consensus);
  printf("      \"consensus_method\": ");
  json_print_escaped(bm);
  printf(",\n");
  printf("      \"consensus_sources\": %d,\n", ns);
  printf("      \"conflicts\": %d,\n", nc);
  /* interior_only: the group carries only interior samples (no edge). consensus
   * is then the lowest sample and lo/hi bound the corroborated span, not a
   * resolved base; consensus_sources counts distinct contributors and conflicts
   * is 0 (interior samples do not compete). */
  printf("      \"interior_only\": %s,\n", io ? "true" : "false");
  printf("      \"lo\": \"0x%016lx\"", lo);
  if (hi)
    printf(",\n      \"hi\": \"0x%016lx\"", hi);

  printf(",\n      \"results\": [\n");
  int first = 1;
  for (int i = 0; i < rep->facts.n_results; i++) {
    const struct result *r = &rep->facts.results[i];
    if (r->type != gt || r->region != gr)
      continue;
    if (!first)
      printf(",\n");
    first = 0;
    unsigned long a = anchor_addr(r);
    printf("        {\n");
    printf("          \"raw\": \"0x%016lx\",\n", a);
    printf("          \"aligned\": \"0x%016lx\",\n", a);
    printf("          \"pos\": \"%s\",\n", kasld_pos_wire(r->pos));
    printf("          \"region\": ");
    json_print_escaped(kasld_region_wire(r->region));
    printf(",\n");
    printf("          \"name\": ");
    json_print_escaped(r->name);
    printf(",\n");
    printf("          \"origins\": [");
    for (int j = origin_set_next(&r->origins, 0), k = 0; j >= 0;
         j = origin_set_next(&r->origins, j + 1), k++) {
      if (k)
        printf(", ");
      json_print_escaped(kasld_report_component_name(rep->components, j));
    }
    printf("],\n");
    printf("          \"method\": ");
    json_print_escaped(
        result_method(r)); /* single strongest, for compatibility */
    printf(",\n");
    printf("          \"methods\": [");
    {
      int firstm = 1;
      for (int m = 0; m < KM_COUNT; m++)
        if (r->method_set & (1u << m)) {
          printf(firstm ? "" : ", ");
          json_print_escaped(kasld_method_name((enum kasld_method)m));
          firstm = 0;
        }
    }
    printf("],\n");
    printf("          \"valid\": %s\n",
           in_bounds(&rep->facts, r) ? "true" : "false");
    printf("        }");
  }
  printf("\n      ]\n");
  printf("    }");
}

/* An address, or JSON `null` where the edge is unstated.
 *
 * `hi == 0` is not the address zero, it is "no bound claimed", and the two must
 * not render alike -- a consumer that reads a missing bound as 0x0 concludes
 * the window starts at the bottom of the address space. */
/* A window's two edges as a named pair, on the terms the model states them:
 * an unstated edge is JSON null, never the address zero. */
static void json_addr_pair(const char *lo_key, const char *hi_key,
                           const struct kasld_report_window *w);

static void json_addr_or_null(int has, unsigned long v) {
  if (has)
    printf("\"0x%016lx\"", v);
  else
    printf("null");
}

/* environment — the recon vantage: container / confinement / which /proc leak
 * oracles are readable here. The one snapshot the text and markdown renderers
 * read, so the three cannot describe different moments. */
static void json_addr_pair(const char *lo_key, const char *hi_key,
                           const struct kasld_report_window *w) {
  printf("      \"%s\": ", lo_key);
  json_addr_or_null(w->has_lo, w->lo);
  printf(",\n      \"%s\": ", hi_key);
  json_addr_or_null(w->has_hi, w->hi);
}

/* A base's slide: how far it is from the address the running kernel was linked
 * at, or null where that address is not known. Zero is an answer -- the kernel
 * runs where it was linked -- so it cannot stand for "unknown". */
static void json_slide(const struct kasld_report_quantity *it) {
  if (!it->has_slide) {
    printf("      \"slide_bytes\": null,\n");
    return;
  }
  printf("      \"slide_bytes\": %ld,\n", it->slide);
  if (it->slide_likely)
    printf("      \"slide_speculative\": true,\n");
}

/* The sub-ranges carved out of a window's interior, if any.
 *
 * The min/max above are the window's HULL, not its candidate set: the engine
 * excludes interior sub-ranges -- reserved physical memory, holes in the map --
 * and `slots` already counts what survives. So a consumer reading only the
 * edges brute-forces addresses the engine has already ruled out. On one x86_64
 * host that is 647 of 6616 physical placements, about a ninth of the search.
 *
 * `excluded_total` is how many were carved; the array holds as many as the
 * model retains, so a consumer can tell a complete list from a truncated one
 * rather than assuming the ranges it sees are all of them. */
/* `lead` is what precedes each field: a newline and the enclosing object's
 * field indent where that object is written one field per line, a single space
 * where it is written inline. Every windowed quantity carries the same two
 * fields, so the one that differs between them is the layout, not the content.
 */
static void json_excluded(const struct kasld_report_window *w,
                          const char *lead) {
  if (w->n_excluded <= 0)
    return;
  printf(",%s\"excluded_total\": %d", lead, w->n_excluded);
  printf(",%s\"excluded\": [", lead);
  for (int i = 0; i < w->excluded_listed; i++)
    printf("%s%s  { \"min\": \"0x%016lx\", \"max\": \"0x%016lx\" }",
           i ? "," : "", lead, w->excluded[i].lo, w->excluded[i].hi);
  printf("%s]", lead);
}

static void render_environment_json(const struct kasld_vantage *v) {
  printf("  \"environment\": {\n");

  printf("    \"container\": ");
  if (v->container)
    json_print_escaped(v->container);
  else
    printf("null");

  printf(",\n    \"seccomp\": ");
  if (v->seccomp < 0)
    printf("null");
  else
    json_print_escaped(kasld_vantage_seccomp_str(v->seccomp));

  /* Mandatory access control. `lsm` and `security_context` are null when this
   * vantage cannot read them, which is not the same as their being absent;
   * `mac_enforcing` is the only field that asserts anything. */
  printf(",\n    \"lsm\": ");
  if (v->lsm_list[0])
    json_print_escaped(v->lsm_list);
  else
    printf("null");

  printf(",\n    \"selinux\": ");
  if (v->selinux == SELINUX_UNAVAILABLE)
    printf("null");
  else
    json_print_escaped(v->selinux == SELINUX_ENFORCING ? "enforcing"
                                                       : "permissive");

  printf(",\n    \"security_context\": ");
  if (v->sec_context[0])
    json_print_escaped(v->sec_context);
  else
    printf("null");

  printf(",\n    \"mac_enforcing\": %s",
         kasld_vantage_mac_enforcing(v) ? "true" : "false");

  /* Discretionary identity. The four ids are null together when they could not
   * be read — 0 is a real uid, so no value in the field can say "unknown".
   * `groups` is null when it could not be read, and carries `truncated` when
   * the process holds more than the report keeps. */
  if (v->have_ids) {
    printf(",\n    \"uid\": %lu,\n    \"euid\": %lu", v->uid, v->euid);
    printf(",\n    \"gid\": %lu,\n    \"egid\": %lu", v->gid, v->egid);
  } else {
    printf(",\n    \"uid\": null,\n    \"euid\": null");
    printf(",\n    \"gid\": null,\n    \"egid\": null");
  }
  printf(",\n    \"groups\": ");
  if (v->ngroups < 0) {
    printf("null");
  } else {
    printf("[");
    for (int i = 0; i < v->ngroups; i++)
      printf("%s%lu", i ? ", " : "", v->groups[i]);
    printf("]");
  }
  /* The groups kasld knows gate a source, named. The numeric list above stays
   * the authority — this says which of them mean something to the analysis. */
  printf(",\n    \"group_gated_sources\": [");
  {
    int first = 1;
    for (int i = 0; i < v->ngroups; i++) {
      const struct kasld_group_gate *gate = kasld_vantage_group_gate(v, i);
      if (!gate)
        continue;
      printf("%s\n      {\"gid\": %lu, \"name\": ", first ? "" : ",",
             gate->gid);
      json_print_escaped(gate->name);
      printf(", \"gates\": ");
      json_print_escaped(gate->gates);
      printf("}");
      first = 0;
    }
    printf("%s]", first ? "" : "\n    ");
  }
  if (v->groups_truncated)
    printf(",\n    \"groups_truncated\": true");

  printf(",\n    \"user_namespace\": \"%s\"",
         v->userns == KASLD_USERNS_INITIAL  ? "initial"
         : v->userns == KASLD_USERNS_NESTED ? "nested"
                                            : "unknown");

  printf(",\n    \"capabilities\": ");
  char capbuf[56];
  const char *caps = kasld_vantage_caps(v, capbuf, sizeof(capbuf));
  if (caps)
    json_print_escaped(caps);
  else
    printf("null");

  printf(",\n    \"no_new_privs\": ");
  if (v->no_new_privs < 0)
    printf("null");
  else
    printf(v->no_new_privs ? "true" : "false");

  /* Each source carries the answer AND why: a refusal is the target's
   * hardening, a missing file says nothing about it, and "unknown" is where
   * nothing observed separates them. `readable` stays false for all three of
   * the non-readable states, so a consumer that only asks whether the source
   * can be read reads one field and ignores the rest. */
  printf(",\n    \"readable_oracles\": {\n");
  for (int i = 0; i < KASLD_N_ORACLES; i++) {
    printf("      ");
    json_print_escaped(v->oracle_path[i]);
    printf(": {\"readable\": %s, \"status\": \"%s\"}%s\n",
           v->oracle_access[i] == ORACLE_READABLE ? "true" : "false",
           kasld_oracle_status_name(v->oracle_access[i]),
           i + 1 < KASLD_N_ORACLES ? "," : "");
  }
  printf("    },\n");

  /* Cap-gated leaks the effective cap set unlocks — the recon complement to
   * readable_oracles (covers the non-file leaks too). Empty when none apply. */
  printf("    \"cap_reachable_leaks\": [");
  const struct kasld_cap_leak *open[KASLD_N_CAP_LEAKS];
  const int n_open = kasld_vantage_cap_leaks(v, open);
  for (int i = 0; i < n_open; i++) {
    printf("%s\n      {\"capability\": \"%s\", \"source\": ", i ? "," : "",
           open[i]->cap);
    json_print_escaped(open[i]->source);
    printf("}");
  }
  printf(n_open ? "\n    ]\n" : "]\n");
  printf("  },\n");
}

/* The envelope: who wrote this document, about what, and when. It precedes
 * everything the run measured, so a consumer can identify and route a stored
 * document without parsing the analysis it carries.
 *
 * Every field is unconditional. A key that appears only sometimes is the thing
 * an ingesting consumer has to write defensive code around, which is what
 * publishing an envelope at all is meant to spare it. */
static void render_envelope_json(const struct kasld_report *rep) {
  const struct kasld_environment *env = rep->environment;

  /* Format version first, so a consumer that dispatches on it can do so
   * without parsing the rest. Distinct from the tool's own version, which
   * changes for reasons that leave the document shape alone -- the
   * compatibility rule is stated at KASLD_JSON_SCHEMA_VERSION. */
  printf("  \"schema_version\": \"%s\",\n", KASLD_JSON_SCHEMA_VERSION);
  printf("  \"version\": \"%s\",\n", VERSION);
  /* Provenance, always present: a replay names the captured kernel throughout,
   * so nothing else in the document distinguishes it from a live snapshot. */
  printf("  \"replay\": %s,\n", rep->replay ? "true" : "false");

  /* The machine the facts describe, as it names itself -- inside a UTS
   * namespace that is the container's name, which is the right answer: the
   * document describes this vantage. A capture states no name of its own, so
   * kasld_uname() leaves it empty there and this is null; the analysing host's
   * name would name a machine that was never measured. */
  printf("  \"host\": ");
  if (env->have_uts && env->uts.nodename[0])
    json_print_escaped(env->uts.nodename);
  else
    printf("null");

  /* When this document was written, not when the facts were captured: on a
   * live run those are the same moment, and on a replay `replay` says the
   * facts are older while the capture's own time stays with its bundle.
   * null where the clock cannot be read -- whatever it says otherwise is
   * reported as it stands, since a wrong clock is a fact about the host. */
  printf(",\n  \"generated_utc\": ");
  {
    time_t now = time(NULL);
    const struct tm *tm_utc = (now == (time_t)-1) ? NULL : gmtime(&now);
    char stamp[sizeof("YYYY-MM-DDTHH:MM:SSZ")];
    if (tm_utc != NULL &&
        strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", tm_utc) > 0)
      json_print_escaped(stamp);
    else
      printf("null");
  }
  printf(",\n");
}

/* Kernel-text function ordering and what it means for symbol resolution, as the
 * tokens a consumer switches on. */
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

/* A bit figure the engine did not count prints as null, exactly as an unstated
 * address edge does: a consumer keying on the number has to be able to tell an
 * uncounted window from a base pinned at zero bits. */
static void json_print_bits_value(int bits) {
  if (KASLD_POSTURE_BITS_KNOWN(bits))
    printf("%d", bits);
  else
    printf("null");
}

/* What a gate's exempt components went through, or null where none were, one
 * shape per kind: {"kind": "capability", "capability": "CAP_SYSLOG"};
 * {"kind": "group", "groups": [{"gid": 4, "name": "adm"}]}, `name` null where
 * nothing named the gid; {"kind": "account"} for the account's own access. */
static void json_print_exemption(const struct hr_gate *hg) {
  switch (hg->exempt_kind) {
  case HR_EXEMPT_CAPABILITY:
    printf("{\"kind\": \"capability\", \"capability\": ");
    json_print_escaped(hg->exempt_cap);
    printf("}");
    break;
  case HR_EXEMPT_GROUP:
    printf("{\"kind\": \"group\", \"groups\": [");
    for (int k = 0; k < hg->n_exempt_group; k++) {
      const struct hr_group *group = &hg->exempt_group[k];
      printf("%s{\"gid\": %lu, \"name\": ", k ? ", " : "", group->gid);
      if (group->name)
        json_print_escaped(group->name);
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

/* Emit the "projected" object for one suggestion in the leave-one-out framing:
 * the posture with every other suggestion applied, and the bits forfeited by
 * omitting this one. Trailing content only, so the caller adds the preceding
 * comma. */
static void json_print_projected(const struct hr_worth *w) {
  printf("        \"silences\": %d,\n", w->silences);
  printf("        \"projected\": {\n");
  printf("          \"virt_base_entropy_if_omitted_bits\": ");
  json_print_bits_value(w->skip_vbits);
  printf(",\n          \"virt_base_entropy_forfeited\": ");
  json_print_bits_value(w->forfeit_vbits);
  printf(",\n          \"phys_base_entropy_if_omitted_bits\": ");
  json_print_bits_value(w->skip_pbits);
  printf(",\n          \"phys_base_entropy_forfeited\": ");
  json_print_bits_value(w->forfeit_pbits);
  printf("\n");
  printf("        }\n");
}

/* The hardening assessment (report_hardening.h). The document always carries
 * it; -H asks for the prose. */
static void render_hardening_json(const struct kasld_report *rep) {
  const struct hardening_report *hr = rep->hardening;
  const struct kasld_report_components *ran = rep->components;

  printf("  \"hardening\": {\n");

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
    for (int i = 0; i < hg->gated; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->gated_names[i]);
    }
    printf("],\n");

    printf("        \"components_blocked\": [");
    for (int i = 0; i < hg->blocked; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->blocked_names[i]);
    }
    printf("],\n");

    printf("        \"components_bypassed\": [");
    for (int i = 0; i < hg->bypassed; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->bypassed_names[i]);
    }
    printf("],\n");

    printf("        \"components_exempt\": [");
    for (int i = 0; i < hg->exempt; i++) {
      if (i > 0)
        printf(", ");
      json_print_escaped(hg->exempt_names[i]);
    }
    printf("],\n");
    printf("        \"exemption\": ");
    json_print_exemption(hg);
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
           hr->gate_suggestions[i].worth.has_projection ? "," : "");
    if (hr->gate_suggestions[i].worth.has_projection)
      json_print_projected(&hr->gate_suggestions[i].worth);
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
           hr->lockdown_worth.has_projection ? "," : "");
    if (hr->lockdown_worth.has_projection)
      json_print_projected(&hr->lockdown_worth);
    printf("      }");
  }

  if (hr->suggest_world_log) {
    if (!first_sug)
      printf(",\n");
    first_sug = 0;
    printf("      {\n");
    printf("        \"action\": \"%s\",\n", HR_ACTION_WORLD_LOG);
    printf("        \"surface\": \"%s\",\n", HR_SURFACE_WORLD_LOG);
    printf("        \"impact\": %d,\n", hr->world_log_worth.silences);
    /* Composed whole and escaped like every other oracle path the document
     * names. */
    char detail[HR_WORLD_LOG_DETAIL_MAX];
    hr_world_log_detail(detail, sizeof detail, hr, "");
    printf("        \"detail\": ");
    json_print_escaped(detail);
    printf("%s\n", hr->world_log_worth.has_projection ? "," : "");
    if (hr->world_log_worth.has_projection)
      json_print_projected(&hr->world_log_worth);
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

  /* Patched vulnerabilities. The two counts and the entries of
   * `possibly_unpatched`, which lists every component that succeeded, add up to
   * `total`. */
  printf("    \"patched_vulnerabilities\": {\n");
  printf("      \"total\": %d,\n", hr->vuln_total);
  printf("      \"likely_patched\": %d,\n", hr->vuln_quiet);
  printf("      \"did_not_apply\": %d,\n", hr->vuln_na);
  printf("      \"possibly_unpatched\": [\n");
  for (int i = 0; i < hr->vuln_succeeded; i++) {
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

void render_json(const struct kasld_report *rep,
                 const struct kasld_view *view) {
  const struct kasld_environment *env = rep->environment;
  const struct utsname *u = &env->uts;

  printf("{\n");
  render_envelope_json(rep);
  printf("  \"arch\": \"%s\",\n",
         rep->facts.machine ? rep->facts.machine : "unknown");

  /* kernel */
  printf("  \"kernel\": {\n");
  if (env->have_uts) {
    printf("    \"release\": ");
    json_print_escaped(u->release);
    printf(",\n    \"version\": ");
    /* A capture that states no version leaves it unknown; null says so, where
     * an empty string would read as a version that is genuinely empty. */
    if (u->version[0])
      json_print_escaped(u->version);
    else
      printf("null");
    printf(",\n    \"machine\": ");
    json_print_escaped(u->machine);
    printf("\n");
  }
  printf("  },\n");

  render_environment_json(&env->vantage);

  /* What this run threw away. Present unconditionally, empty array included, so
   * a consumer can tell "nothing was discarded" from "this build does not
   * report discards" -- the same distinction the tool draws between an absent
   * source and a denied one.
   *
   * It bears on every number below it: a run that discarded evidence resolved
   * from a subset of what was available, so its residual entropy is an upper
   * bound on what KASLR actually retained. `total` counts items, `kinds` counts
   * the distinct (reason, source) pairs the breakdown holds, and `truncated`
   * says the two disagree because the ledger filled. */
  printf("  \"discarded\": {\n");
  const struct kasld_report_discards *discards = rep->discards;
  printf("    \"total\": %u,\n", discards->total);
  printf("    \"kinds\": %d,\n", discards->n_entries);
  printf("    \"truncated\": %s,\n", discards->truncated ? "true" : "false");
  printf("    \"entries\": [");
  for (int i = 0; i < discards->n_entries; i++) {
    const struct kasld_report_discard *d = &discards->entries[i];
    printf("%s\n      {\"reason\": \"%s\", \"source\": ", i ? "," : "",
           d->reason);
    if (d->source[0])
      json_print_escaped(d->source);
    else
      printf("null");
    printf(", \"count\": %u}", d->count);
  }
  printf("%s]\n  },\n", discards->n_entries ? "\n    " : "");

  /* layout */
  printf("  \"layout\": {\n");
  /* The kernel address space the regions below sit in: compile-time bounds from
   * the arch header, wide enough to contain either x86_64 paging level rather
   * than naming the one in force. Without them a consumer can place every
   * region and every gap between them, but cannot bound the space itself: no
   * ceiling above the topmost region, no floor below the lowest. Which level is
   * actually in force is what virt_page_offset_unrandomized answers. */
  printf("    \"virt_kernel_vas_start\": \"0x%016lx\",\n",
         layout.virt_kernel_vas_start);
  printf("    \"virt_kernel_vas_end\": \"0x%016lx\",\n",
         layout.virt_kernel_vas_end);
  /* The direct map's base, where it is PROVEN: null while the guaranteed window
   * still admits more than one address. A floor, a likely value or this build's
   * own default would each read here as the base, and an address translated
   * through any of them is wrong rather than approximate. The window, and the
   * likely value where there is one, are in
   * kaslr.memory_kaslr.virt_page_offset_base. Zero is a base like any other:
   * s390 maps from there. */
  const struct kasld_report_quantity *po =
      kasld_report_find(rep, Q_PAGE_OFFSET);
  int po_proven = po && window_names_one(&po->guaranteed);
  printf("    \"virt_page_offset\": ");
  json_addr_or_null(po_proven, po_proven ? po->guaranteed.lo : 0ul);
  /* The base the direct map would sit at un-randomized -- __PAGE_OFFSET_BASE
   * for the paging level the engine resolved. virt_page_offset minus this is
   * the RANDOMIZE_MEMORY slide, which a consumer cannot otherwise recover:
   * range-testing virt_page_offset against the two known x86_64 bases misreads
   * a sufficiently slid 5-level map as 4-level, the 4-level base lying inside
   * the 5-level span. null where the level is unresolved, or where the
   * architecture randomizes no region bases at all. */
  printf(",\n    \"virt_page_offset_unrandomized\": ");
  json_addr_or_null(po && po->has_unrandomized, po ? po->unrandomized : 0ul);
  /* The proven windows on the two image bases: what the map draws. */
  const struct kasld_report_window *vbase =
      kasld_report_proven(kasld_report_find(rep, Q_VIRT_IMAGE_BASE));
  const struct kasld_report_quantity *phys =
      kasld_report_find(rep, Q_PHYS_IMAGE_BASE);
  const struct kasld_report_window *pbase = kasld_report_proven(phys);
  printf(",\n    \"virt_image_base_min\": \"0x%016lx\",\n", vbase->lo);
  printf("    \"virt_image_base_max\": \"0x%016lx\",\n", vbase->hi);
  printf("    \"image_align\": \"0x%lx\",\n", layout.image_align);
  /* The compile-time defaults: where a build of this architecture links the
   * kernel absent any relocation. Build constants, not findings, so they live
   * here among the other architectural constants rather than in the `kaslr`
   * object — and they are emitted unconditionally, since they are known
   * whether or not anything was resolved. A consumer that wants to know
   * whether the default survived compares it against the resolved window
   * (`kaslr.inferred.*`); containment is not corroboration, so the comparison
   * is the consumer's to make. `null` where the architecture defines no
   * physical default. */
  printf("    \"virt_image_base_default\": \"0x%016lx\",\n",
         layout.virt_image_base_default);
#ifdef KERNEL_PHYS_DEFAULT
  printf("    \"phys_image_base_default\": \"0x%016lx\",\n",
         (unsigned long)KERNEL_PHYS_DEFAULT);
#else
  printf("    \"phys_image_base_default\": null,\n");
#endif
  /* An edge at 0 is a bound like any other. null says there is no window. */
  printf("    \"phys_kaslr_text_min\": ");
  json_addr_or_null(pbase->has_lo, pbase->lo);
  printf(",\n    \"phys_kaslr_text_max\": ");
  json_addr_or_null(pbase->has_hi, pbase->hi);
  if (phys && phys->align_min)
    printf(",\n    \"phys_kaslr_align\": \"0x%lx\",\n", phys->align_min);
  else
    printf(",\n    \"phys_kaslr_align\": null,\n");
  /* The band covering every address a module may occupy, from the model the map
   * draws, so the two state one band. */
  const struct kasld_vregion *mods = &rep->map->virt.regions[VR_MODULES];
  printf("    \"modules_start\": \"0x%016lx\",\n", mods->start);
  printf("    \"modules_end\": \"0x%016lx\",\n", mods->end);
  printf("    \"text_tracks_directmap\": %s,\n",
         TEXT_TRACKS_DIRECTMAP ? "true" : "false");
  printf("    \"directmap_static\": %s\n", DIRECTMAP_STATIC ? "true" : "false");
  printf("  },\n");

  /* kaslr.
   *
   * Two-window vocabulary mapping (the SINGLE authoritative reference; text and
   * markdown render the same two concepts under different surface labels):
   *
   *   concept              JSON key(s)                  text label
   *   -------------------  ---------------------------  ---------------------
   *   guaranteed window    "inferred"/"inferred_phys-   "Virtual/Physical Image
   *   (sound floor; truth   ical"; range_min/max,        Base" (grade
   *    is contained)        slots, entropy_bits          "guaranteed")
   *   likely window        "likely"/"likely_physical";  "likely (speculative)"
   *   (all signals, subset  + "speculative": true
   *    of guaranteed, may
   *    be wrong)
   *   concrete base        "virtual"/"physical".        "Virtual/Physical
   *   (headline address)    image_base (+ "speculat-     image base"
   *                         ive": true when the sound
   *                         window is only a range)
   *
   * So a consumer reads: inferred* == guaranteed, likely* == speculative
   * best-guess (always ⊆ inferred*), virtual/physical == the single headline
   * base. memory_kaslr regions carry the same guaranteed min/max + optional
   * nested "likely" (see below). */
  printf("  \"kaslr\": {\n");
  printf("    \"disabled\": %s,\n",
         rep->components->n_kaslr_off_by ? "true" : "false");
  printf("    \"unsupported\": %s,\n",
         rep->posture == RPOSTURE_UNSUPPORTED ? "true" : "false");
  /* Distinct from `disabled`: the boot stub ran and relocated the image, only
   * the randomness was missing. Placement is firmware-determined, so it is
   * neither randomized nor at the link-time default — a consumer that treats
   * this as `disabled` would wrongly assume the latter. Carried here rather
   * than only in the `-H` posture block, so the default JSON can tell a failed
   * kernel from an active one. */
  printf("    \"randomization_failed\": %s",
         rep->components->n_kaslr_failed_by ? "true" : "false");
  /* The resolved state and not the bare claim: beside a proven state the weak
   * evidence changes nothing. `disabled` stays false, so a consumer that reads
   * only that field is told what is proven. */
  if (rep->posture == RPOSTURE_LIKELY_DISABLED)
    printf(",\n    \"likely_disabled\": true");

  /* A concrete vtext while the guaranteed window is still a RANGE means the
   * base came from a sub-sound-floor leak: it is a speculative best-guess, not
   * proven. Mark it, and ALSO emit the guaranteed range (inferred) so consumers
   * still get the sound window. */
  /* The concrete base comes from the MODEL, which records one only where a
   * resolution admits exactly that address. A bare pick from the observations
   * would publish an interior sample -- an address proven to lie inside the
   * image, hence an upper bound on its base -- as `image_base`, with a slide
   * measured from it, and marking it speculative would not make it a base.
   * Where the model withholds a point the block is omitted and `inferred`
   * carries the window, which is the honest answer. */
  const struct kasld_report_quantity *rv =
      kasld_report_find(rep, Q_VIRT_IMAGE_BASE);
  /* A concrete base shown while the proven window is still a range is a guess,
   * and both the base block and the window block key off that. */
  int v_spec = rv && rv->has_point && !window_names_one(&rv->guaranteed);
  if (rv && rv->has_point) {
    printf(",\n    \"virtual\": {\n");
    printf("      \"image_base\": \"0x%016lx\",\n", rv->point);
    if (rv->has_stext)
      printf("      \"stext\": \"0x%016lx\",\n", rv->stext);
    json_slide(rv);
    printf("      \"entropy_bits\": %d,\n", rv->guaranteed.bits);
    /* The set the residual is measured against, in BOTH units. Bits round up,
     * so that figure recovers the count only where that count happens to be
     * a power of two -- which it is on some architectures and not others, by
     * coincidence of where the window edges fall. A consumer wanting the ratio
     * needs the slots. Omitted entirely where no set is modelled, which is the
     * same thing a bare count says in the readout. */
    if (kasld_entropy_baseline(rv, &rv->guaranteed) > 0)
      printf("      \"slots_initial\": %lu,\n",
             kasld_entropy_baseline(rv, &rv->guaranteed));
    if (kasld_entropy_baseline_bits(rv, &rv->guaranteed) > 0)
      printf("      \"entropy_bits_initial\": %d,\n",
             kasld_entropy_baseline_bits(rv, &rv->guaranteed));
    /* Whether the counts above are exact or ceilings. The grain they stand on
     * is a lower bound wherever the engine resolves alignment with
     * C_AT_LEAST_ALIGN and nothing caps it, so a kernel built more coarsely
     * aligned sits on fewer placements than `slots` states. Emitted beside the
     * figures it qualifies rather than left for a consumer to infer from the
     * architecture. */
    printf("      \"slots\": %lu,\n", rv->guaranteed.candidates);
    printf("      \"slots_upper_bound\": %s",
           rv->align_exact ? "false" : "true");
    if (v_spec)
      printf(",\n      \"speculative\": true");
    printf("\n    }");
  }
  /* The proven window is worth emitting whenever the engine resolved one --
   * including on a KASLR-disabled or non-KASLR kernel, where it is often the
   * only thing known about the base. On a VMSPLIT_2G arm32 kernel the engine
   * proves a 2.8 GB window containing _text while the compile-time default is
   * simply wrong, so suppressing it left a machine consumer with nothing.
   * Slots and entropy stay gated on a live slot count: KASLR off means no
   * residual entropy, but it does not mean no window. */
  if (rv && rv->guaranteed.present && (v_spec || !rv->has_point)) {
    printf(",\n    \"inferred\": {\n");
    json_addr_pair("range_min", "range_max", &rv->guaranteed);
    if (rv->guaranteed.candidates > 0) {
      printf(",\n      \"slots\": %lu", rv->guaranteed.candidates);
      if (kasld_entropy_baseline(rv, &rv->guaranteed) > 0)
        printf(",\n      \"slots_initial\": %lu",
               kasld_entropy_baseline(rv, &rv->guaranteed));
      if (kasld_entropy_baseline_bits(rv, &rv->guaranteed) > 0)
        printf(",\n      \"entropy_bits_initial\": %d",
               kasld_entropy_baseline_bits(rv, &rv->guaranteed));
      printf(",\n      \"entropy_bits\": %d", rv->guaranteed.bits);
    }
    json_excluded(&rv->guaranteed, "\n      ");
    printf("\n    }");
  }

  /* Speculative "likely" window: a subset of the guaranteed (inferred/virtual)
   * window above, narrowed by sub-sound-floor signals; may be wrong. Emitted
   * only when actually tighter than guaranteed. */
  if (rv && kasld_report_likely_is_tighter(rv)) {
    printf(",\n    \"likely\": {\n");
    json_addr_pair("range_min", "range_max", &rv->likely);
    printf(",\n      \"slots\": %lu,\n", rv->likely.candidates);
    printf("      \"entropy_bits\": %d,\n", rv->likely.bits);
    printf("      \"speculative\": true\n");
    printf("    }");
  }

  const struct kasld_report_quantity *rp =
      kasld_report_find(rep, Q_PHYS_IMAGE_BASE);
  int p_spec = rp && rp->has_point && !window_names_one(&rp->guaranteed);
  if (rp && rp->has_point) {
    printf(",\n    \"physical\": {\n");
    printf("      \"image_base\": \"0x%016lx\",\n", rp->point);
    if (rp->has_stext)
      printf("      \"stext\": \"0x%016lx\",\n", rp->stext);
    json_slide(rp);
    printf("      \"entropy_bits\": %d,\n", rp->guaranteed.bits);
    if (kasld_entropy_baseline(rp, &rp->guaranteed) > 0)
      printf("      \"slots_initial\": %lu,\n",
             kasld_entropy_baseline(rp, &rp->guaranteed));
    if (kasld_entropy_baseline_bits(rp, &rp->guaranteed) > 0)
      printf("      \"entropy_bits_initial\": %d,\n",
             kasld_entropy_baseline_bits(rp, &rp->guaranteed));
    /* Whether the counts above are exact or ceilings. The grain they stand on
     * is a lower bound wherever the engine resolves alignment with
     * C_AT_LEAST_ALIGN and nothing caps it, so a kernel built more coarsely
     * aligned sits on fewer placements than `slots` states. Emitted beside the
     * figures it qualifies rather than left for a consumer to infer from the
     * architecture. */
    printf("      \"slots\": %lu,\n", rp->guaranteed.candidates);
    printf("      \"slots_upper_bound\": %s",
           rp->align_exact ? "false" : "true");
    if (p_spec)
      printf(",\n      \"speculative\": true");
    printf("\n    }");
  }
  /* The physical axis on the same terms as the virtual one above, and for the
   * same reason: a proven window is worth emitting whenever the engine resolved
   * one, including on a KASLR-disabled or non-KASLR kernel where it is often
   * the only thing known about the base. Gating this on the KASLR state while
   * the virtual axis was freed from it withheld a quantity the readout printed
   * -- arm32 and riscv32 draw a Physical Image Base row with a count while this
   * published nothing at all, so the two formats disagreed about whether the
   * unknown existed. Slots and entropy stay gated on a live count, exactly as
   * they are above: no randomization means no residual entropy, and it does not
   * mean no window. */
  if (rp && rp->guaranteed.present && (p_spec || !rp->has_point)) {
    printf(",\n    \"inferred_physical\": {\n");
    json_addr_pair("range_min", "range_max", &rp->guaranteed);
    if (rp->guaranteed.candidates > 0) {
      printf(",\n      \"slots\": %lu", rp->guaranteed.candidates);
      if (kasld_entropy_baseline(rp, &rp->guaranteed) > 0)
        printf(",\n      \"slots_initial\": %lu",
               kasld_entropy_baseline(rp, &rp->guaranteed));
      if (kasld_entropy_baseline_bits(rp, &rp->guaranteed) > 0)
        printf(",\n      \"entropy_bits_initial\": %d",
               kasld_entropy_baseline_bits(rp, &rp->guaranteed));
      printf(",\n      \"entropy_bits\": %d", rp->guaranteed.bits);
    }
    json_excluded(&rp->guaranteed, "\n      ");
    printf("\n");
    printf("    }");
  }

  if (rp && kasld_report_likely_is_tighter(rp)) {
    printf(",\n    \"likely_physical\": {\n");
    json_addr_pair("range_min", "range_max", &rp->likely);
    printf(",\n      \"slots\": %lu,\n", rp->likely.candidates);
    printf("      \"entropy_bits\": %d,\n", rp->likely.bits);
    printf("      \"speculative\": true\n");
    printf("    }");
  }

  /* Module region base (Q_MODULE_BASE): where the region can START, which is
   * NOT the `layout.modules_start` band above — that spans every address a
   * module may occupy, while this is bounded above by the lowest module seen.
   * A sibling of virtual/physical rather than a memory_kaslr member: the
   * module region exists on every architecture, whereas memory_kaslr is the
   * x86_64 CONFIG_RANDOMIZE_MEMORY chain.
   *
   * Emitted because the machine HAS the quantity, not because this run
   * narrowed it: the architectural window is itself an answer, and a consumer
   * that keys on presence-of-key cannot tell a region that does not exist from
   * one nothing was learned about if the key disappears in both cases. An
   * unstated edge emits null. */
  {
    const struct kasld_report_quantity *it =
        kasld_report_find(rep, Q_MODULE_BASE);
    if (it) {
      printf(",\n    \"module_base\": {\n");
      printf("      \"min\": ");
      json_addr_or_null(it->guaranteed.has_lo, it->guaranteed.lo);
      printf(",\n      \"max\": ");
      json_addr_or_null(it->guaranteed.has_hi, it->guaranteed.hi);
      /* The same figures its siblings in memory_kaslr carry, for the same
       * reason: a module region base is a window over an address like any
       * other, and withholding its residual entropy or its speculative
       * sub-window would report one quantity of a kind differently from the
       * rest. */
      if (it->guaranteed.candidates > 0)
        printf(",\n      \"slots\": %lu,\n      \"entropy_bits\": %d,\n"
               "      \"slots_upper_bound\": %s",
               it->guaranteed.candidates, it->guaranteed.bits,
               it->align_exact ? "false" : "true");
      /* And the set that count is measured against, where the architecture
       * declares one: the allocator draws this base from a span of its own.
       * Omitted where none is declared, as on every other quantity -- a format
       * that carried the readout's denominator and left it out of json would
       * have the two describing one run differently. */
      if (kasld_entropy_baseline(it, &it->guaranteed))
        printf(",\n      \"slots_initial\": %lu",
               kasld_entropy_baseline(it, &it->guaranteed));
      if (kasld_entropy_baseline_bits(it, &it->guaranteed))
        printf(",\n      \"entropy_bits_initial\": %d",
               kasld_entropy_baseline_bits(it, &it->guaranteed));
      /* And the sub-ranges carved out of its interior, for the same reason the
       * count above is carried: the edges alone do not say which placements
       * inside them survive. */
      json_excluded(&it->guaranteed, "\n      ");
      if (kasld_report_likely_is_tighter(it)) {
        printf(",\n      \"likely\": { \"min\": \"0x%016lx\", "
               "\"max\": \"0x%016lx\"",
               it->likely.lo, it->likely.hi);
        if (it->likely.candidates > 0)
          printf(", \"slots\": %lu", it->likely.candidates);
        printf(", \"speculative\": true }");
      }
      printf("\n    }");
    }
  }

  /* Memory KASLR (CONFIG_RANDOMIZE_MEMORY) — directmap / vmalloc / vmemmap
   * base bounds derived from the structural placement chain. Every region this
   * architecture randomizes is named, whether or not this run narrowed it. An
   * unstated edge emits JSON `null` so consumers can distinguish "no bound"
   * from "bound that happens to be zero". */
  {
    /* Which regions this machine has is the model's answer, not a per-format
     * list: an architecture that does not randomize a region carries no item
     * for it, so asking the model is what keeps the emitted set the same set
     * the other formats name. */
    static const enum kasld_quantity mem_q[] = {Q_PAGE_OFFSET, Q_VMALLOC_BASE,
                                                Q_VMEMMAP_BASE};
    static const char *const mem_key[] = {
        "virt_page_offset_base", "virt_vmalloc_base", "virt_vmemmap_base"};
    int any = 0;
    for (size_t i = 0; i < sizeof(mem_q) / sizeof(mem_q[0]); i++)
      if (kasld_report_find(rep, mem_q[i]))
        any = 1;
    if (any) {
      int first = 1;
      printf(",\n    \"memory_kaslr\": {\n");
      for (size_t i = 0; i < sizeof(mem_q) / sizeof(mem_q[0]); i++) {
        const struct kasld_report_quantity *it =
            kasld_report_find(rep, mem_q[i]);
        const struct kasld_report_window *g;
        if (!it)
          continue;
        g = &it->guaranteed;
        printf("%s      \"%s\": { \"min\": ", first ? "" : ",\n", mem_key[i]);
        json_addr_or_null(g->has_lo, g->lo);
        printf(", \"max\": ");
        json_addr_or_null(g->has_hi, g->hi);
        /* The hole-aware candidate count and its residual entropy. A consumer
         * cannot derive these from min/max: interior C_EXCLUDE holes are carved
         * at read time, so (max - min) / align is the hole-blind number, not
         * this one. The holes themselves follow, so the two agree. */
        if (g->candidates > 0) {
          printf(", \"slots\": %lu, \"entropy_bits\": %d, "
                 "\"slots_upper_bound\": %s",
                 g->candidates, g->bits, it->align_exact ? "false" : "true");
          if (kasld_entropy_baseline(it, g) > 0)
            printf(", \"slots_initial\": %lu", kasld_entropy_baseline(it, g));
          if (kasld_entropy_baseline_bits(it, g) > 0)
            printf(", \"entropy_bits_initial\": %d",
                   kasld_entropy_baseline_bits(it, g));
        }
        /* The sub-ranges carved out of this window's interior. A region base is
         * a window over an address like the image base, and a consumer given
         * only the edges brute-forces placements the engine already ruled out.
         * Withholding them also leaves a reader unable to tell whether a truth
         * inside the edges is inside the candidate SET, which is the question a
         * soundness check asks. */
        json_excluded(g, " ");
        /* Speculative sub-window from the all-signals snapshot; subset of
         * [min, max] and may be wrong. Emitted only where it says something the
         * proven window does not -- the same question every format asks, asked
         * once in the model so they cannot answer it differently. */
        if (kasld_report_likely_is_tighter(it)) {
          printf(", \"likely\": { \"min\": \"0x%016lx\", \"max\": \"0x%016lx\"",
                 it->likely.lo, it->likely.hi);
          if (it->likely.candidates > 0)
            printf(", \"slots\": %lu", it->likely.candidates);
          printf(", \"speculative\": true }");
        }
        printf(" }");
        first = 0;
      }
      printf("\n    }");
    }
  }

  /* Paging level (Q_VA_BITS): the address-space size, in bits. A finite set of
   * admissible sizes rather than a window, so it carries values instead of
   * endpoints -- and it is a member only where the architecture admits more
   * than one size. Where it admits exactly one there is nothing unknown, and a
   * key stating the sole possibility would read as a measurement.
   *
   * A resolved level is `values` holding a single entry; a consumer needs no
   * separate "resolved" flag, and none is emitted, because a count of one IS
   * the resolution. */
  {
    const struct kasld_report_quantity *it = kasld_report_find(rep, Q_VA_BITS);
    if (it) {
      printf(",\n    \"va_bits\": {\n      \"values\": [");
      for (int i = 0; i < it->guaranteed.n_values; i++)
        printf("%s%lu", i ? ", " : "", it->guaranteed.values[i]);
      printf("],\n      \"candidates\": %lu", it->guaranteed.candidates);
      /* The set the count is against: for a SET quantity that is the values
       * the architecture admits (`search_top`), not a randomization window --
       * "1 of 2" says one of the two paging levels this target could be
       * running. Named `candidates_initial` rather than `slots_initial`
       * because a paging level sits on no grid, keeping the distinction
       * `candidates` already draws. */
      if (it->search_top > 0)
        printf(",\n      \"candidates_initial\": %lu", it->search_top);
      printf(",\n      \"entropy_bits\": %d", it->guaranteed.bits);
      if (kasld_report_likely_is_tighter(it)) {
        printf(",\n      \"likely\": { \"values\": [");
        for (int i = 0; i < it->likely.n_values; i++)
          printf("%s%lu", i ? ", " : "", it->likely.values[i]);
        printf("], \"candidates\": %lu, \"speculative\": true }",
               it->likely.candidates);
      }
      printf("\n    }");
    }
  }

  printf("\n  },\n");

  /* Page geometry: facts about the target, not unknowns the run resolved.
   * Emitted as keys with an explicit null where unestablished, per this
   * format's rule that a machine consumer keys on presence-of-key. The page
   * size follows from the architecture where it admits a single size and from
   * a probe where it admits several; sizeof(struct page) comes from BTF alone,
   * so a kernel built without it reports null rather than the common value. */
  {
    unsigned long ps = rep->facts.page_size;
    unsigned long sp = rep->facts.struct_page_bytes;
    printf("  \"page_geometry\": {\n");
    if (ps)
      printf("    \"page_size\": %lu,\n", ps);
    else
      printf("    \"page_size\": null,\n");
    if (sp)
      printf("    \"struct_page_bytes\": %lu\n", sp);
    else
      printf("    \"struct_page_bytes\": null\n");
    printf("  },\n");
  }

  /* groups — in the canonical section order, each (type, section) split into
   * one group per region it carries. A region with no record in bounds has no
   * group. */
  const char *const *section_order = kasld_render_sections;
  static const enum kasld_addr_type type_order[] = {KASLD_TYPE_VIRT,
                                                    KASLD_TYPE_PHYS};
  printf("  \"groups\": [\n");
  int first_group = 1;
  for (size_t t = 0; t < sizeof(type_order) / sizeof(type_order[0]); t++) {
    for (int si = 0; section_order[si]; si++) {
      enum kasld_region in[REGION__COUNT];
      const int n =
          section_regions(&rep->facts, type_order[t], section_order[si], in);
      for (int k = 0; k < n; k++) {
        struct origin_set from;
        if (!section_sources(&rep->facts, type_order[t], section_order[si],
                             in[k], &from))
          continue;
        if (!first_group)
          printf(",\n");
        first_group = 0;
        render_json_group(rep, type_order[t], section_order[si], in[k]);
      }
    }
  }
  printf("\n  ],\n");

  /* derived — records with conf == CONF_DERIVED */
  printf("  \"derived\": [\n");
  int first_d = 1;
  for (int i = 0; i < rep->facts.n_results; i++) {
    const struct result *r = &rep->facts.results[i];
    if (r->conf != CONF_DERIVED)
      continue;
    if (!first_d)
      printf(",\n");
    first_d = 0;
    printf("    {\n");
    printf("      \"type\": \"%c\",\n", kasld_type_wire(r->type));
    printf("      \"section\": \"%s\",\n", result_section(r));
    if (HAS_LO(r) && HAS_HI(r)) {
      printf("      \"addr\": \"0x%016lx\"", r->lo);
      printf(",\n      \"addr_hi\": \"0x%016lx\"", r->hi);
    } else {
      printf("      \"addr\": \"0x%016lx\"", anchor_addr(r));
    }
    printf(",\n      \"label\": ");
    json_print_escaped(kasld_region_wire(r->region));
    printf(",\n      \"pos\": \"%s\"", kasld_pos_wire(r->pos));
    printf(",\n      \"via\": ");
    json_print_escaped(result_method(r));
    printf("\n    }");
  }

  /* Close derived array — with trailing comma if stats/components follow */
  printf("\n  ],\n");

  /* Component statistics — always present */
  const struct component_stats *ran = &rep->components->stats;
  printf("  \"component_stats\": {\n");
  printf("    \"total\": %d,\n", ran->total);
  printf("    \"succeeded\": %d,\n", ran->succeeded);
  printf("    \"unavailable\": %d,\n", ran->unavailable);
  printf("    \"access_denied\": %d,\n", ran->access_denied);
  printf("    \"timed_out\": %d,\n", ran->timed_out);
  printf("    \"crashed\": %d,\n", ran->crashed);
  printf("    \"not_started\": %d,\n", ran->not_started);
  printf("    \"no_result\": %d\n", ran->no_result);
  printf("  }");

  /* components — the complete per-component record: name, exit code, outcome,
   * and the parsed KASLD_META (method/addr/cve/patch/config/sysctl/…). This is
   * the machine-readable posture a fleet/CI layer diffs and aggregates, so it
   * is always present; the raw stdout lines (bulky, and the resolved values
   * already appear in groups/derived) are appended only under --verbose. */
  {
    printf(",\n");
    printf("  \"components\": [\n");
    int first = 1;
    for (int i = 0; i < rep->components->n_slots; i++) {
      const struct component_log *cl = &rep->components->slots[i];
      if (!cl->ran)
        continue;
      if (!first)
        printf(",\n");
      first = 0;
      printf("    {\n");
      printf("      \"name\": ");
      json_print_escaped(cl->name);
      printf(",\n");
      printf("      \"exit_code\": %d,\n", cl->exit_code);
      printf("      \"elapsed_ms\": %lld,\n", cl->elapsed_ms);
      printf("      \"outcome\": \"%s\"", outcome_name(cl->outcome));
      /* Disposition: the fine-grained reason a component produced no result,
       * refining the coarse outcome. Present only when the component reported
       * one. `gate` names the confirmed control for a mitigation. */
      if (cl->disposition.category != DISP_NONE) {
        printf(",\n      \"disposition\": {\n");
        printf("        \"category\": \"%s\"",
               kasld_disp_wire(cl->disposition.category));
        if (cl->disposition.gate[0]) {
          printf(",\n        \"gate\": ");
          json_print_escaped(cl->disposition.gate);
        }
        if (cl->disposition.message[0]) {
          printf(",\n        \"message\": ");
          json_print_escaped(cl->disposition.message);
        }
        printf("\n      }");
      }
      if (cl->explain) {
        printf(",\n      \"explain\": ");
        json_print_escaped(cl->explain);
      }
      if (cl->meta.num_entries > 0)
        render_component_meta_json(&cl->meta);
      if (view->verbose && cl->num_lines > 0) {
        printf(",\n      \"output\": [\n");
        for (int j = 0; j < cl->num_lines; j++) {
          printf("        ");
          json_print_escaped(cl->lines[j]);
          if (j < cl->num_lines - 1)
            printf(",");
          printf("\n");
        }
        printf("      ]");
      }
      printf("\n    }");
    }
    printf("\n  ],\n");
  }

  /* excluded_components — what the run held back, and why. A separate array
   * rather than entries in "components": every entry there carries an exit code
   * and an outcome, and a reason-only entry would change what a consumer of
   * that array may assume. Always present, empty when everything ran, so
   * "which components would -x add" is answerable from one document. */
  {
    printf("  \"excluded_components\": [");
    int first = 1;
    for (int i = 0; i < rep->components->n_slots; i++) {
      const struct component_log *cl = &rep->components->slots[i];
      if (cl->ran || cl->exclusion == CEX_NONE)
        continue;
      printf("%s\n    {\"name\": ", first ? "" : ",");
      json_print_escaped(cl->name);
      printf(", \"reason\": \"%s\"}", component_exclusion_name(cl->exclusion));
      first = 0;
    }
    printf("%s],\n", first ? "" : "\n  ");
  }

  render_hardening_json(rep);

  printf("}\n");
}
