// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Queries over the collected results, shared by the address-space model and the
// output formats. See section_query.c.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_SECTION_QUERY_H
#define KASLD_SECTION_QUERY_H

#include "internal.h"

/* Result-model helpers (mirror anchor_addr(). result_method returns the
 * strongest method in the record's method_set; contributors are walked with
 * origin_set_next() over r->origins at the consuming renderer). */
const char *result_method(const struct result *r);
const char *result_section(const struct result *r);
int in_bounds(const struct result *r);

/* Consensus over (type, section, optional region_filter). See the comment
 * on section_consensus_pick in section_query.c for the selection rule. */
unsigned long section_consensus(enum kasld_addr_type type, const char *section,
                                enum kasld_region region_filter);
void section_consensus_info(enum kasld_addr_type type, const char *section,
                            enum kasld_region region_filter,
                            const char **best_method, int *n_sources,
                            int *n_conflicts, int *interior_only);

/* Distinct contributing components, and "no edge record, only interior samples"
 * predicate, for a (type, section, optional region_filter). */
int section_edge_addr(enum kasld_addr_type type, const char *section,
                      enum kasld_region region_filter, unsigned long *out);
int section_source_count(enum kasld_addr_type type, const char *section,
                         enum kasld_region region_filter);
int section_is_interior_only(enum kasld_addr_type type, const char *section,
                             enum kasld_region region_filter);

/* Extent of the in-bounds results in a (type, section, optional
 * region_filter). lo/hi = 0 when none match. */
void section_range(enum kasld_addr_type type, const char *section,
                   enum kasld_region region_filter, unsigned long *out_lo,
                   unsigned long *out_hi);
void section_range_above(enum kasld_addr_type type, const char *section,
                         enum kasld_region region_filter, unsigned long floor,
                         unsigned long *out_lo, unsigned long *out_hi);

#endif /* KASLD_SECTION_QUERY_H */
