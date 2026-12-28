// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What the report states from the resolutions: the bases an observation
// located, reconciled with what was proven; the entropy each region had to
// begin with; whether KASLR is in force; and where modules may lie.
//
// Everything it reads arrives as an argument or was captured from a component,
// so a test fills in a resolution by hand.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_REPORT_RESOLUTION_H
#define KASLD_REPORT_RESOLUTION_H

#include "internal.h"
#include "report.h"
#include "resolve.h"

/* The band of addresses modules may occupy, given what was resolved. The
 * architecture's own range where the resolutions do not place it. */
struct kasld_module_band
kasld_module_band_of(const struct kasld_resolutions *res);

/* The record best matching (type, region) among those that lie where their
 * region can be, given the module band.
 *
 * Preference: no-name first (canonical region anchor), then any name — within
 * each tier the highest-confidence record wins, ties broken by earliest record
 * index. NULL when no match. Safe before and after the merge. */
const struct result *select_anchor(enum kasld_addr_type type,
                                   enum kasld_region region,
                                   const struct kasld_module_band *modules);

/* Project the collected facts onto the summary's KASLR state. After the
 * components have run: it reads the whole table of facts. */
void summarize_kaslr_state(struct summary *s);

/* Settle the bases and denominators the summary carries, and build the report
 * model from them and the resolutions. After summarize_kaslr_state(), whose
 * state the model records.
 *
 * `res` may be NULL, which leaves the summary what the records alone give it
 * and builds no model. `report` may be NULL where only the summary is wanted.
 */
void compute_kaslr_info(struct summary *s, const struct kasld_resolutions *res,
                        const struct kasld_module_band *modules,
                        struct kasld_report *report);

#endif /* KASLD_REPORT_RESOLUTION_H */
