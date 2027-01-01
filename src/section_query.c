// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Questions asked of the collected results: which section a record belongs to,
// whether it is in bounds, and what a (type, section, region) group of them
// says about where a region is and how far it reaches.
//
// Part of the report model, which holds the answers as functions rather than as
// fields: the address-space map and every output format ask these, and an
// answer worked out twice is one that can differ.
// ---
// <bcoles@gmail.com>

#include "include/kasld/section_query.h"
#include "include/kasld/region_info.h"

#include <string.h>

const char *result_method(const struct result *r) {
  if (!r)
    return "unknown";
  return kasld_method_set_strongest(r->method_set);
}

const char *result_section(const struct result *r) {
  if (!r)
    return "";
  return region_info[r->region].section_name;
}

int result_in_bounds(const struct result *r,
                     const struct kasld_module_band *mods) {
  if (!r || r->region == REGION_UNKNOWN || r->region >= REGION__COUNT)
    return 0;
  const struct region_info *ri = &region_info[r->region];
  unsigned long vlo, vhi;
  if (ri->derive_vas) {
    ri->derive_vas(mods, &vlo, &vhi);
  } else {
    vlo = ri->static_vas.lo;
    vhi = ri->static_vas.hi;
    /* Open VAS (0..ULONG_MAX) is "accept anything"; full-zero is "no
     * constraint" (used by regions whose VAS spans the whole address
     * space, like REGION_RAM). */
    if (vlo == 0 && vhi == 0)
      return 1;
  }
  if (HAS_LO(r) && (r->lo < vlo || r->lo > vhi))
    return 0;
  if (HAS_HI(r) && (r->hi < vlo || r->hi > vhi))
    return 0;
  if (HAS_SAMPLE(r) && (r->sample < vlo || r->sample > vhi))
    return 0;
  return 1;
}

int in_bounds(const struct kasld_report_facts *facts, const struct result *r) {
  return result_in_bounds(r, &facts->modules);
}

/* Span of the in-bounds results in a (type, section, optional region_filter).
 * The filter scope MUST match what the caller displays, so the reported span
 * describes the same records the consumer sees — the same requirement the
 * consensus helpers carry. */
void section_range(const struct kasld_report_facts *facts,
                   enum kasld_addr_type type, const char *section,
                   enum kasld_region region_filter, unsigned long *out_lo,
                   unsigned long *out_hi) {
  section_range_above(facts, type, section, region_filter, 0, out_lo, out_hi);
}

/* The same span, over the addresses at or above `floor`: a section proven to
 * start there holds nothing lower, whatever a record says. Of a record that
 * straddles the floor only the upper end counts, so both ends of the result are
 * addresses some record states. */
void section_range_above(const struct kasld_report_facts *facts,
                         enum kasld_addr_type type, const char *section,
                         enum kasld_region region_filter, unsigned long floor,
                         unsigned long *out_lo, unsigned long *out_hi) {
  unsigned long lo = 0, hi = 0;
  int found = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    if (!in_bounds(facts, r))
      continue;
    unsigned long rlo =
        HAS_LO(r) ? r->lo : (HAS_SAMPLE(r) ? r->sample : anchor_addr(r));
    unsigned long rhi =
        HAS_HI(r) ? r->hi : (HAS_SAMPLE(r) ? r->sample : anchor_addr(r));
    if (rhi < floor)
      continue;
    if (rlo < floor)
      rlo = rhi;
    if (!found || rlo < lo)
      lo = rlo;
    if (rhi > hi)
      hi = rhi;
    found = 1;
  }
  *out_lo = found ? lo : 0;
  *out_hi = found ? hi : 0;
}

/* Pick the most-base-like in-bounds record for a (type, section, optional
 * region_filter): every observation in a section satisfies
 *
 *     addr = region_base + non_negative_offset
 *
 * so the address closest to the base is the most informative consensus for
 * "where does this region start?" — true for every section the renderer
 * emits (text/data/bss start at their lowest address; directmap, dram,
 * mmio, module each have an offset-from-base interpretation per
 * observation). Address alone is fragile against a spurious low-confidence
 * outlier, and confidence alone leaves ties to the order the records arrived
 * in: of three CONF_PARSED dmesg observations, the direct map's consensus could
 * be a NUMA top instead of its base. The ordering is therefore layered:
 *
 *   1. Highest CONF (an exact landmark trumps a dmesg snippet).
 *   2. Prefer POS_BASE over POS_INTERIOR/POS_TOP at that confidence
 *      (an explicit "base of this region" observation trumps a sample
 *      that merely lives inside the region).
 *   3. Lowest anchor address (closest to the base — the tightest
 *      upper bound on the true base among same-grade observations).
 *
 * `region_filter`: REGION_UNKNOWN includes every region in the section;
 * any other value restricts to that exact region. Subgroup-displayed
 * blocks (e.g. "Physical DRAM / crashkernel") must pass the same filter
 * they use for the displayed records, otherwise the printed `==>` value
 * may not appear in the printed record list — exposed on ppc64 where the
 * section-wide DRAM consensus (the lowest initrd record) was being
 * displayed in the crashkernel subgroup's `==>` line.
 *
 * Returns NULL when no in-bounds record matches. Shared by
 * section_consensus and section_consensus_info so the printed value and
 * the printed source/conflict counts always describe the same record.
 */
static const struct result *
section_consensus_pick(const struct kasld_report_facts *facts,
                       enum kasld_addr_type type, const char *section,
                       enum kasld_region region_filter) {
  const struct result *anchor = NULL;
  int best_w = -1;
  int best_is_base = 0;
  unsigned long best_addr = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    if (!in_bounds(facts, r))
      continue;
    int w = (int)r->conf;
    int is_base = (r->pos == POS_BASE);
    unsigned long a = anchor_addr(r);
    int better = 0;
    if (w > best_w)
      better = 1; /* layer 1: higher confidence wins outright */
    else if (w == best_w && is_base && !best_is_base)
      better = 1; /* layer 2: prefer POS_BASE at this confidence */
    else if (w == best_w && is_base == best_is_base &&
             (!anchor || a < best_addr))
      better = 1; /* layer 3: prefer the lowest anchor (closest to base) */
    if (better) {
      best_w = w;
      best_is_base = is_base;
      best_addr = a;
      anchor = r;
    }
  }
  return anchor;
}

void section_evidence(const struct kasld_report_facts *facts,
                      enum kasld_addr_type type, const char *section,
                      enum kasld_region region_filter,
                      struct section_evidence *out) {
  int edge_w = -1, sample_w = -1;
  memset(out, 0, sizeof(*out));
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    if (!in_bounds(facts, r))
      continue;
    const int w = (int)r->conf;
    if (HAS_LO(r) || HAS_HI(r)) {
      origin_set_union(&out->edge_sources, &r->origins);
      if (w > edge_w) {
        edge_w = w;
        out->edge = r;
      }
      continue;
    }
    /* The span comes from the samples alone: with an edge among its endpoints
     * it would report a resolved base as the low end of an interior span. */
    const unsigned long a = anchor_addr(r);
    origin_set_union(&out->sample_sources, &r->origins);
    if (!out->sample || a < out->sample_lo)
      out->sample_lo = a;
    if (!out->sample || a > out->sample_hi)
      out->sample_hi = a;
    if (w > sample_w) {
      sample_w = w;
      out->sample = r;
    }
  }
}

/* The address that represents an edge-carrying group.
 *
 * NOT section_consensus(): that ranks confidence above position, so a
 * high-confidence interior sample outranks a base and the group is represented
 * by an address inside the region rather than the edge of it. Here only records
 * stating an edge are eligible, and the strongest of those wins -- the record
 * the readout's Evidence rows name, so two formats naming the same group name
 * the same address.
 *
 * Returns 0 when the group states no edge at all; the caller then has an extent
 * to report rather than a position. */
int section_edge_addr(const struct kasld_report_facts *facts,
                      enum kasld_addr_type type, const char *section,
                      enum kasld_region region_filter, unsigned long *out) {
  struct section_evidence ev;
  section_evidence(facts, type, section, region_filter, &ev);
  if (!ev.edge)
    return 0;
  *out = anchor_addr(ev.edge);
  return 1;
}

/* A record may credit several components (merged provenance), and several
 * records the same one: the set holds each once. */
int section_sources(const struct kasld_report_facts *facts,
                    enum kasld_addr_type type, const char *section,
                    enum kasld_region region_filter, struct origin_set *out) {
  int n = 0;
  memset(out, 0, sizeof(*out));
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    if (!in_bounds(facts, r))
      continue;
    origin_set_union(out, &r->origins);
    n++;
  }
  return n;
}

/* Distinct contributing components. */
static int section_source_count(const struct kasld_report_facts *facts,
                                enum kasld_addr_type type, const char *section,
                                enum kasld_region region_filter) {
  struct origin_set seen;
  section_sources(facts, type, section, region_filter, &seen);
  return origin_set_count(&seen);
}

int section_records(const struct kasld_report_facts *facts,
                    enum kasld_addr_type type, const char *section,
                    enum kasld_region region_filter,
                    const struct result **out) {
  int n = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    out[n++] = r;
  }
  for (int a = 0; a < n - 1; a++)
    for (int b = a + 1; b < n; b++)
      if (anchor_addr(out[a]) > anchor_addr(out[b])) {
        const struct result *tmp = out[a];
        out[a] = out[b];
        out[b] = tmp;
      }
  return n;
}

int section_regions(const struct kasld_report_facts *facts,
                    enum kasld_addr_type type, const char *section,
                    enum kasld_region *out) {
  int n = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    int seen = 0;
    for (int j = 0; j < n && !seen; j++)
      seen = out[j] == r->region;
    if (!seen)
      out[n++] = r->region;
  }
  return n;
}

/* True when a (type, section, optional region_filter) carries no edge (lo/hi)
 * record — every in-bounds record is a bare interior sample. Such a section
 * has no single "base": the samples corroborate an extent, they do not compete
 * for one address, so consensus/conflict counting does not apply to it. */
int section_is_interior_only(const struct kasld_report_facts *facts,
                             enum kasld_addr_type type, const char *section,
                             enum kasld_region region_filter) {
  int found = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    if (!in_bounds(facts, r))
      continue;
    if (HAS_LO(r) || HAS_HI(r))
      return 0; /* an edge claim exists → not interior-only */
    found = 1;
  }
  return found;
}

/* Scan results[] for (type, section, optional region_filter) and report:
 *   *best_method   — method of the consensus record
 *   *n_sources     — for an edge section, records whose anchor equals the
 *                    consensus anchor ("agreeing" sources); for an
 * interior-only section, the distinct contributing components *n_conflicts   —
 * records with a different anchor for an edge section; always 0 for an
 * interior-only section (interior samples corroborate an extent, they never
 * conflict) *interior_only — 1 when the section carries only interior samples
 * (no edge), so callers can present a span instead of a single "base"
 *
 * The filter scope MUST match what the displayed records use, so the
 * printed `==>` line is computed over the same set the user sees.
 */
void section_consensus_info(const struct kasld_report_facts *facts,
                            enum kasld_addr_type type, const char *section,
                            enum kasld_region region_filter,
                            const char **best_method, int *n_sources,
                            int *n_conflicts, int *interior_only) {
  const struct result *anchor =
      section_consensus_pick(facts, type, section, region_filter);
  if (!anchor) {
    *best_method = "unknown";
    *n_sources = 0;
    *n_conflicts = 0;
    *interior_only = 0;
    return;
  }
  *best_method = result_method(anchor);
  /* Sources are the distinct contributing components — the intuitive "how many
   * components found this region", not the records that happen to share the
   * winning address (which undercounts when they corroborate at different
   * points). */
  *n_sources = section_source_count(facts, type, section, region_filter);
  *interior_only =
      section_is_interior_only(facts, type, section, region_filter);

  /* Conflicts count genuine disagreements about the region's base: distinct
   * lo-edge (base) addresses beyond the first. Interior-only sections have no
   * base to disagree on, and dram/mmio are multi-segment coverings (every
   * segment carries its own base) rather than one contested base — both are 0.
   * Interior samples and top edges are never base claims, so they corroborate
   * the region rather than conflicting with it. */
  if (*interior_only || strcmp(section, "dram") == 0 ||
      strcmp(section, "mmio") == 0) {
    *n_conflicts = 0;
    return;
  }
  unsigned long bases[MAX_RESULTS];
  int nb = 0;
  for (int i = 0; i < facts->n_results; i++) {
    const struct result *r = &facts->results[i];
    if (r->type != type || strcmp(result_section(r), section) != 0)
      continue;
    if (region_filter != REGION_UNKNOWN && r->region != region_filter)
      continue;
    if (!in_bounds(facts, r) || !HAS_LO(r))
      continue;
    int dup = 0;
    for (int j = 0; j < nb; j++)
      if (bases[j] == r->lo) {
        dup = 1;
        break;
      }
    if (!dup && nb < MAX_RESULTS)
      bases[nb++] = r->lo;
  }
  *n_conflicts = nb > 1 ? nb - 1 : 0;
}

/* Anchor address for a (type, section, optional region_filter). See
 * section_consensus_pick for the selection rule; returns 0 when no
 * in-bounds record matches. */
unsigned long section_consensus(const struct kasld_report_facts *facts,
                                enum kasld_addr_type type, const char *section,
                                enum kasld_region region_filter) {
  const struct result *anchor =
      section_consensus_pick(facts, type, section, region_filter);
  return anchor ? anchor_addr(anchor) : 0;
}
