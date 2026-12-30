// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Evidence set: the observation store plus curation verdicts.
//
// What an observation states is immutable. Curation rules do NOT mutate
// observations — they emit *verdicts*. evidence_resolve() applies the verdicts
// each round to recompute the per-observation `valid` bit. This makes an
// invalidation traceable to the observation it removed and the rule that
// removed it, and keeps curation in the same pure-recompute shape as
// estimate resolution.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_EVIDENCE_H
#define KASLD_EVIDENCE_H

#include "constraint.h" /* ORIGIN_LEN */
#include "observation.h"
#include "regions.h"

#include <stdint.h>

/* Room for every record capture can hold: the addresses, the scalar facts and
 * the direct constraints. A fact lost here would be lost unreported, and it can
 * do more than widen a window: where two sources disagree, losing one leaves
 * the other looking agreed. engine_build_evidence() asserts the sum, because
 * the capture limits are not visible to the engine. */
#ifndef MAX_OBSERVATIONS
#define MAX_OBSERVATIONS (4096 + 64 + 64)
#endif
#ifndef MAX_VERDICTS
#define MAX_VERDICTS 256
#endif
/* Coverings are a projection of results[] (one per pos=extent result), so
 * MAX_OBSERVATIONS holds every one of them. A covering must never be truncated:
 * dropping a map extent would carve a false gap. */
#ifndef MAX_COVERINGS
#define MAX_COVERINGS MAX_OBSERVATIONS
#endif

/* Evidence ids are the untagged half of the id space (see KASLD_CONSTRAINT_ID
 * in constraint.h). Observations and coverings share one counter, so the two
 * stores together must never issue an ordinal that reaches the constraint tag;
 * past it an evidence id would read as a constraint id and the two spaces
 * would overlap again from the other end. */
__extension__ _Static_assert((unsigned long)MAX_OBSERVATIONS + MAX_COVERINGS <
                                 KASLD_CONSTRAINT_ID_BIT,
                             "evidence ids reach the constraint-id tag bit");

/* One extent of a COMPLETE, single-source covering of a region — an entry in a
 * whole RAM map (an E820 region, a device-tree /memory node, a hotplug block
 * run). A covering is a fundamentally different kind of evidence from an
 * observation:
 *   - NOT corroboratable / NOT merged. Two sources' maps must never be mixed:
 *     a runtime-offlined block is RAM in the boot E820 but a hole in a hotplug
 *     view, so unioning would melt a real gap or synthesize a false one. Each
 *     map is independently complete for its own substrate.
 *   - The VALUE is in the GAPS between extents, not at any single edge — which
 *     is why covering members carry no positional claim (pos=extent).
 * Observations flow through the cross-source merge (merge_records); coverings
 * bypass it entirely and live here, each naming the one map it belongs to: the
 * extents of one `source` are one whole map. */
struct covering {
  uint32_t id; /* lineage handle; shares the obs id space */
  int source;  /* slot of the component that stated this whole map */
  enum kasld_addr_type type;
  enum kasld_region region;
  unsigned long lo, hi; /* inclusive extent */
  enum kasld_confidence conf;
  /* 0 when conf is below the floor the run resolved at. Coverings are not
   * curated -- no verdict targets them -- so unlike an observation's `valid`
   * this carries only the floor gate. It exists so that gate is structural
   * here rather than a habit each consuming rule has to keep: a rule that
   * forgot to propagate covering confidence into what it emits would
   * otherwise admit a below-floor map into the guaranteed window. Read it
   * through covering_active(). */
  int valid;
};

/* Curation verdict. Currently only invalidation; the enum is kept so a future
 * curation kind is an additive change. (A region/type *relabel* was considered
 * — V_RECLASSIFY — but its only use, MIPS64 XKPHYS, is a value decode handled
 * at the observation boundary instead; see kasld_addr_is_xkphys.) */
enum verdict_kind {
  V_INVALID = 0, /* take the observation out of scope */
};

/* A verdict carries no confidence, deliberately. A retraction needs no floor
 * of its own because the floor is already applied to everything a curation rule
 * can read: resolve_evidence() gates observations and coverings before
 * curate_to_fixpoint() runs and again after every round, and a verdict_fn is
 * handed the evidence set and nothing else. So in a floored run every verdict
 * is derived purely from at-or-above-floor evidence by construction -- the same
 * argument that makes constraint rules sound, and the reason a rule cannot
 * label its way around either.
 *
 * The two windows do not share rulings: the caller clears n_verdicts between
 * them, so a verdict formed under the all-signals run never applies to the
 * guaranteed one. */
/* Target, kind, and the rule that ruled -- and nothing else. The pair
 * (observation_id, origin) IS the explanation: outside its region's VA band,
 * not in the firmware RAM map, an outlier from the text cluster, in conflict
 * with the vmalloc/vmemmap invariant. Each rule's own header says the rest.
 *
 * No set of contributing observations, as a constraint carries. A curation
 * ruling rarely rests on a few nameable observations: a map rule rules because
 * NONE of a firmware map's 7-12 extents contained the candidate, a cluster
 * filter on a group of five or more with no upper bound, a band predicate on an
 * architectural axiom and nothing observed at all. A bounded few of those would
 * assert that those few mattered.
 *
 * The limit that leaves: x86_64_vmalloc_vmemmap_invariant compares two
 * observations, cannot tell which is lying, and drops both. It emits the two
 * verdicts together under one origin, so the pairing is recoverable for a
 * single conflict and ambiguous when the rule fires on several at once. */
struct verdict {
  uint32_t observation_id; /* target observation */
  enum verdict_kind kind;
  char origin[ORIGIN_LEN]; /* emitting curation rule */
};

struct evidence_set {
  struct observation obs[MAX_OBSERVATIONS];
  int n_obs;
  struct verdict verdicts[MAX_VERDICTS];
  int n_verdicts;
  struct covering coverings[MAX_COVERINGS];
  int n_coverings;
  uint32_t next_id; /* monotonic id source; never recycles */
};

/* Reset to empty (next_id starts at 1; 0 is reserved "no observation"). */
void evidence_init(struct evidence_set *ev);

/* Append an observation (copied). Assigns and returns a fresh id, and sets
 * valid=1. Returns 0 if full. */
uint32_t evidence_add(struct evidence_set *ev, const struct observation *src);

/* Append a covering extent (copied). Assigns and returns a fresh id from the
 * same id space as observations, and sets valid=1. Coverings are not curated:
 * no verdict targets them, and map rules read them grouped by source. They do
 * take the floor gate. Returns 0 if full. */
uint32_t evidence_add_covering(struct evidence_set *ev,
                               const struct covering *src);

/* Append a verdict (copied). Returns 1 on success, 0 if full. */
int evidence_add_verdict(struct evidence_set *ev, const struct verdict *v);

/* Recompute every observation's `valid` bit from the verdict list. Idempotent:
 * removing a verdict and resolving again un-applies it. Verdicts targeting
 * unknown ids are ignored. */
void evidence_resolve(struct evidence_set *ev);

/* Is this covering in scope? Every rule reading coverings[] must ask before
 * using the extent, exactly as it reads `valid` on an observation: below the
 * run's floor, the map is out of scope. */
static inline int covering_active(const struct covering *c) { return c->valid; }

/* The kernel image footprint is a two-ended interval [size_min, size_max].
 * These two accessors are the ONLY sanctioned way for a rule to read size; the
 * raw SF_IMAGE_SIZE_MIN / SF_IMAGE_SIZE_MAX facts are never scanned in a rule
 * (enforced by tests/check-image-size). See kasld/kernel_image.h for the
 * sources and which end each one feeds.
 *
 * evidence_image_size_min — the tightest proven LOWER bound on the footprint
 * (max over SF_IMAGE_SIZE_MIN), or 0 if none. The ceiling / exclusion / match
 * rules subtract size from a window edge, so they need a value <= the true
 * footprint; the largest such value is tightest and still sound. *conf / *src
 * (each may be NULL) receive the winning observation's confidence and id. */
static inline unsigned long
evidence_image_size_min(const struct evidence_set *ev,
                        enum kasld_confidence *conf, uint32_t *src) {
  unsigned long best = 0;
  enum kasld_confidence c = CONF_UNKNOWN;
  uint32_t s = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR ||
        o->scalar_fact != SF_IMAGE_SIZE_MIN)
      continue;
    if (o->scalar_value > best) {
      best = o->scalar_value;
      c = o->conf;
      s = o->id;
    }
  }
  if (conf)
    *conf = c;
  if (src)
    *src = s;
  return best;
}

/* evidence_image_size_max — the tightest proven UPPER bound on the in-image
 * extent (min over SF_IMAGE_SIZE_MAX), or 0 if none. The image-base floor rule
 * needs a value no in-image leak can exceed (>= _end - _text); the smallest
 * such value gives the tightest sound floor. Only EXACT sources emit this. */
static inline unsigned long
evidence_image_size_max(const struct evidence_set *ev,
                        enum kasld_confidence *conf, uint32_t *src) {
  unsigned long best = 0;
  enum kasld_confidence c = CONF_UNKNOWN;
  uint32_t s = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR ||
        o->scalar_fact != SF_IMAGE_SIZE_MAX)
      continue;
    if (best == 0 || o->scalar_value < best) {
      best = o->scalar_value;
      c = o->conf;
      s = o->id;
    }
  }
  if (conf)
    *conf = c;
  if (src)
    *src = s;
  return best;
}

/* evidence_lowest_dram_base — the base of physical RAM: the LOWEST observed
 * phys REGION_RAM POS_BASE. Returns 1 and sets *out when one was observed, 0
 * otherwise.
 *
 * Found-ness is the RETURN value, not a sentinel in *out, because 0 is a
 * perfectly ordinary DRAM base — mips and ppc start RAM there. An accessor
 * returning 0 for "none" would read as "absent" on a machine that has one.
 *
 * The one sanctioned way for a rule to ask where DRAM starts. dram_floor_bound
 * trusts it as a physical floor and evidence_linear_map_anchor() reads it where
 * the kernel anchors the linear map on it. Two readers disagreeing about it
 * would shift a guaranteed window, so there is one scan rather than several
 * staying in step. A rule that wants the linear map's anchor asks for that
 * instead: on several architectures it is not where RAM begins.
 *
 * POS_BASE on REGION_RAM only: a source stating where RAM begins. The kernel's
 * account (/proc/iomem "System RAM") and the firmware's (the device tree) both
 * arrive that way, and the firmware's can start lower, at memory the kernel
 * never took. The lowest of them is still a floor on the image. *conf / *src
 * (each may be NULL) receive the winning observation's confidence and id, so a
 * caller can attribute a constraint to the witness that established the base.
 */
static inline int evidence_lowest_dram_base(const struct evidence_set *ev,
                                            unsigned long *out,
                                            enum kasld_confidence *conf,
                                            uint32_t *src) {
  unsigned long best = 0;
  int found = 0;
  enum kasld_confidence c = CONF_UNKNOWN;
  uint32_t s = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS || o->type != KASLD_TYPE_PHYS)
      continue;
    if (o->region != REGION_RAM || o->pos != POS_BASE)
      continue;
    unsigned long a = obs_anchor(o);
    if (!found || a < best) {
      best = a;
      found = 1;
      c = o->conf;
      s = o->id;
    }
  }
  if (!found)
    return 0;
  if (out)
    *out = best;
  if (conf)
    *conf = c;
  if (src)
    *src = s;
  return 1;
}

/* evidence_dram_top — the last address of physical RAM: the highest `hi` of any
 * phys REGION_RAM extent, or 0 if none. *conf / *src (each may be NULL) receive
 * the winning observation's confidence and id.
 *
 * It is the top of what RAM spans, so the holes and reservations below it make
 * no difference to a rule that asks where the image can end. REGION_RAM only:
 * another region known to lie in RAM says nothing of where RAM ends. */
static inline unsigned long evidence_dram_top(const struct evidence_set *ev,
                                              enum kasld_confidence *conf,
                                              uint32_t *src) {
  unsigned long best = 0;
  enum kasld_confidence c = CONF_UNKNOWN;
  uint32_t s = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->type != KASLD_TYPE_PHYS || o->region != REGION_RAM || !HAS_HI(o))
      continue;
    if (o->hi > best) {
      best = o->hi;
      c = o->conf;
      s = o->id;
    }
  }
  if (conf)
    *conf = c;
  if (src)
    *src = s;
  return best;
}

/* evidence_lowest_address_in_dram — the lowest physical address known to be in
 * RAM, whatever it was seen to hold. Returns 1 and sets the outputs when there
 * is one; 0, leaving them alone, when there is not.
 *
 * RAM starts at this address or below it. evidence_lowest_dram_base() is the
 * one that answers where: it takes only a source that states it. */
static inline int evidence_lowest_address_in_dram(const struct evidence_set *ev,
                                                  unsigned long *out,
                                                  enum kasld_confidence *conf,
                                                  uint32_t *src) {
  const struct observation *best = NULL;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->type != KASLD_TYPE_PHYS || !is_phys_dram_region(o->region))
      continue;
    if (!best || obs_anchor(o) < obs_anchor(best))
      best = o;
  }
  if (!best)
    return 0;
  *out = obs_anchor(best);
  *conf = best->conf;
  *src = best->id;
  return 1;
}

/* evidence_linear_map_anchor — the physical address the linear map sends to
 * PAGE_OFFSET, from wherever this architecture keeps it (LINEAR_MAP_ANCHOR in
 * vocabulary.h). Returns 1 and sets *out when it is available, 0 when the
 * caller must decline.
 *
 * The one sanctioned way for a rule to convert between a direct-map virtual
 * address and a physical one. Where RAM begins is not a substitute. x86_32 maps
 * physical 0 at PAGE_OFFSET, and its lowest usable RAM starts above that, so
 * anchoring on observed RAM shifts every projection by the difference. arm32
 * and riscv32 map the address the image was loaded at, which RAM can start
 * below. */
static inline int evidence_linear_map_anchor(const struct evidence_set *ev,
                                             unsigned long *out) {
#if LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
  (void)ev;
  *out = (unsigned long)PHYS_OFFSET;
  return 1;
#elif LINEAR_MAP_ANCHOR == LM_ANCHOR_DRAM_BASE
  return evidence_lowest_dram_base(ev, out, NULL, NULL);
#else
  (void)ev;
  (void)out;
  return 0;
#endif
}

/* evidence_module_place — the first address of the range the modules lie in, of
 * those the arch lists in MODULES_PLACES. A kernel uses one range, so an
 * address known to be a module's names it. *conf and *src are those of the
 * best-attested address.
 *
 * REGION_MODULE only: an address that merely fell in a range may belong to
 * something else there. Returns 0, leaving the outputs alone, when there is no
 * such address, and when they lie in more than one range: some address is then
 * not what it was reported to be, and there is no telling which. */
static inline int evidence_module_place(const struct evidence_set *ev,
                                        unsigned long *first,
                                        enum kasld_confidence *conf,
                                        uint32_t *src) {
  const struct observation *best = NULL;
  unsigned long place = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_ADDRESS ||
        o->type != KASLD_TYPE_VIRT || o->region != REGION_MODULE)
      continue;
    unsigned long lo, hi;
    if (!kasld_module_place(obs_anchor(o), &lo, &hi))
      continue;
    if (best && lo != place)
      return 0;
    place = lo;
    if (!best || o->conf > best->conf)
      best = o;
  }
  if (!best)
    return 0;
  *first = place;
  *conf = best->conf;
  *src = best->id;
  return 1;
}

/* Minimum plausible kernel image size in bytes: the conservative floor the
 * ceiling rules subtract when nothing tighter was observed.
 *
 * The value is deliberately far below the smallest image anyone ships. The
 * smallest build measured across many builds is Alpine `-virt` kernel whose
 * `_end - _text` spans 9.9 MiB, and the captures under tests/fixtures bottom
 * out at 17.8 MiB, so 1 MiB clears the observed minimum by roughly ten times.
 * That margin is the point: a survey of shipped kernels cannot bound a custom
 * minimal build, and the floor has to hold for configurations nobody
 * distributes.
 *
 * Too LARGE is the dangerous direction, not too small. A ceiling rule
 * subtracts this from a window edge, so a floor above the true image cuts the
 * bound below a base the kernel can reach. x86-32 is where that bites first
 * and hardest: its window is exactly KERNEL_IMAGE_SIZE and the placement code
 * runs to the end of it, leaving no headroom at all between the topmost base
 * and the limit -- unlike the RAM-derived ceilings, which sit well above any
 * image.
 *
 * Nothing is lost by keeping it small. On every window this floor reaches,
 * the published bit count is identical at 1 MiB and at 4 MiB: the difference
 * is 192 slots on a 16 KiB grid and one slot on a 2 MiB grid, which ceil(log2)
 * cannot see. A larger floor buys no narrowing and only moves the bound closer
 * to a reachable base. */
#define KASLD_MIN_IMAGE_SIZE (1UL * 1024 * 1024)

/* evidence_image_size_min(), floored at KASLD_MIN_IMAGE_SIZE. For ceiling rules
 * that subtract a kernel-size lower bound from a window edge: returns the
 * observed lower bound when present (tighter), the conservative floor
 * otherwise, so the rule fires soundly even with no size fact. Always
 * >= KASLD_MIN_IMAGE_SIZE, whose comment explains why that floor is set well
 * under the smallest image anyone ships rather than near it. Rules that must
 * distinguish observed-vs-assumed (for confidence or to skip entirely) call
 * evidence_image_size_min() instead. */
static inline unsigned long
evidence_image_size_min_or_floor(const struct evidence_set *ev) {
  unsigned long v = evidence_image_size_min(ev, NULL, NULL);
  return v > KASLD_MIN_IMAGE_SIZE ? v : KASLD_MIN_IMAGE_SIZE;
}

/* The highest base at which an image of `size` bytes still fits below an edge.
 * The two differ by one, and the name says which kind of edge is meant:
 *
 *   _excl  `end` is the first address the image may not use: an amount of
 *          memory counted from 0, 1 << bits, the start of another region.
 *   _incl  `last` is the last address the image may use: the `hi` of an
 *          extent.
 *
 * 0 when the image does not fit above address 0, which is no bound. A caller
 * that adds the result to a base tests for that first. */
static inline unsigned long kasld_image_ceiling_excl(unsigned long end,
                                                     unsigned long size) {
  return end > size ? end - size : 0;
}

static inline unsigned long kasld_image_ceiling_incl(unsigned long last,
                                                     unsigned long size) {
  return last > size ? last - size + 1 : 0;
}

/* The lowest base at which an image of `size` bytes reaches `lo`, the first
 * address of a region it cannot overlap: the bottom of the band of bases that
 * region forbids. One lower and the image ends flush below the region. 0 when
 * even an image based at 0 reaches it. */
static inline unsigned long kasld_image_hole_lo(unsigned long lo,
                                                unsigned long size) {
  return lo >= size ? lo - size + 1 : 0;
}

/* The counterpart ceiling: no kernel image spans more than this. Two distinct
 * uses rest on it, and they fail in opposite directions, which is why it is
 * set generously.
 *
 * A rule that rejects an observation set spanning more than one image, or that
 * clusters addresses claiming to share an image, treats the cap as a tolerance:
 * too large and a stray address survives curation. A rule deriving
 * `base >= hi - cap + 1` from an image top treats it as a hard bound: too
 * SMALL and that floor rises above the true base, dropping the truth out of a
 * window that is supposed to contain it. Soundness lives on the second side,
 * so the value errs high, and no narrowing is claimed from it.
 *
 * A capture that proves a tighter extent emits SF_IMAGE_SIZE_MAX; a rule
 * wanting that precision reads the fact rather than lowering this. */
#define KASLD_MAX_IMAGE_SIZE (256UL * 1024 * 1024)

#endif /* KASLD_EVIDENCE_H */
