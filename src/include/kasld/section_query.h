// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Queries over the collected results, shared by the address-space model and the
// output formats. See section_query.c.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_SECTION_QUERY_H
#define KASLD_SECTION_QUERY_H

#include "internal.h"
#include "report.h"

/* Result-model helpers (mirror anchor_addr(). result_method returns the
 * strongest method in the record's method_set; contributors are walked with
 * origin_set_next() over r->origins at the consuming renderer). */
const char *result_method(const struct result *r);
const char *result_section(const struct result *r);

/* True iff every set bound on `r` lies within the region's runtime VAS
 * (resolved per region_info[r->region]). Returns false for REGION_UNKNOWN
 * (forgotten-region-assignment safe). */
int result_in_bounds(const struct result *r,
                     const struct kasld_module_band *mods);

/* Every query below is asked of the records in `facts`, and takes one to be in
 * bounds where result_in_bounds() does, given the module band stated there. */
int in_bounds(const struct kasld_report_facts *facts, const struct result *r);

/* Consensus over (type, section, optional region_filter). See the comment
 * on section_consensus_pick in section_query.c for the selection rule. */
unsigned long section_consensus(const struct kasld_report_facts *facts,
                                enum kasld_addr_type type, const char *section,
                                enum kasld_region region_filter);
void section_consensus_info(const struct kasld_report_facts *facts,
                            enum kasld_addr_type type, const char *section,
                            enum kasld_region region_filter,
                            const char **best_method, int *n_sources,
                            int *n_conflicts, int *interior_only);

/* What the in-bounds records of a (type, section, optional region_filter)
 * establish. A record that states an end of its region and a bare interior
 * sample answer different questions -- where the region starts or stops, and
 * how far it is known to reach -- and neither subsumes the other. Ranking them
 * against each other would discard one, and confidence cannot order them: a
 * sample as well attested as a base says nothing about position. So each kind
 * is kept apart, with its strongest record to stand for it and the components
 * behind all of it. */
struct section_evidence {
  const struct result *edge; /* NULL where no record states an end */
  struct origin_set edge_sources;
  const struct result *sample; /* NULL where none is a bare sample */
  struct origin_set sample_sources;
  unsigned long sample_lo, sample_hi; /* the samples' span, edges excluded */
};
void section_evidence(const struct kasld_report_facts *facts,
                      enum kasld_addr_type type, const char *section,
                      enum kasld_region region_filter,
                      struct section_evidence *out);

/* The regions a (type, section) holds a record for, in the order each was first
 * recorded, those with no record in bounds included. `out` holds REGION__COUNT.
 * Returns how many there are. */
int section_regions(const struct kasld_report_facts *facts,
                    enum kasld_addr_type type, const char *section,
                    enum kasld_region *out);

/* Distinct contributing components, and "no edge record, only interior samples"
 * predicate, for a (type, section, optional region_filter). */
int section_edge_addr(const struct kasld_report_facts *facts,
                      enum kasld_addr_type type, const char *section,
                      enum kasld_region region_filter, unsigned long *out);
int section_source_count(const struct kasld_report_facts *facts,
                         enum kasld_addr_type type, const char *section,
                         enum kasld_region region_filter);

/* The components behind a (type, section, optional region_filter), into `out`.
 * Returns the number of in-bounds records they stand behind: 0 for a group that
 * holds none. */
int section_sources(const struct kasld_report_facts *facts,
                    enum kasld_addr_type type, const char *section,
                    enum kasld_region region_filter, struct origin_set *out);

/* Every record of a (type, section, optional region_filter) by ascending anchor
 * address, those out of bounds included. `out` holds MAX_RESULTS. Returns how
 * many there are. */
int section_records(const struct kasld_report_facts *facts,
                    enum kasld_addr_type type, const char *section,
                    enum kasld_region region_filter, const struct result **out);

int section_is_interior_only(const struct kasld_report_facts *facts,
                             enum kasld_addr_type type, const char *section,
                             enum kasld_region region_filter);

/* Extent of the in-bounds results in a (type, section, optional
 * region_filter). lo/hi = 0 when none match. */
void section_range(const struct kasld_report_facts *facts,
                   enum kasld_addr_type type, const char *section,
                   enum kasld_region region_filter, unsigned long *out_lo,
                   unsigned long *out_hi);
void section_range_above(const struct kasld_report_facts *facts,
                         enum kasld_addr_type type, const char *section,
                         enum kasld_region region_filter, unsigned long floor,
                         unsigned long *out_lo, unsigned long *out_hi);

#endif /* KASLD_SECTION_QUERY_H */
