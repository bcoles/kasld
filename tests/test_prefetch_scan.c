// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for the prefetch scan left-edge finder (prefetch_scan.h) and the
// probe decisions built on it (prefetch_probe.h).
//
// prefetch_scan_find_edge() locates the LEFT EDGE (base slot) of a contiguous
// mapped region in a per-slot timing array. These tests drive it with SYNTHETIC
// profiles — no real prefetch timing — so the pure edge-detection logic is
// checked deterministically on any host. They pin the property the live scan
// depends on: the base slot carries a weaker signal than the region body, and
// the edge walk must still recover it rather than reporting the base one slot
// high.
//
// The same approach covers the layer above it, which a host that does not
// exhibit the side-channel cannot exercise at all: the precondition ordering,
// the two corroboration rules that decide whether a located edge is committed,
// and the density verification that separates a real linear map from a scatter
// of noise the passes happen to agree on. Those are the decisions a false base
// comes through. prefetch_scan.h is x86_64-only, so the suite is inert
// elsewhere.
// ---
// <bcoles@gmail.com>

#if defined(__x86_64__) || defined(__amd64__)

#define _GNU_SOURCE /* cpu.h (via prefetch_probe.h) uses getline / sched       \
                       affinity */
#include "include/prefetch_probe.h"
#include "test_harness.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

#define N 256

/* Deterministic near-baseline fill (no rand: reproducible across runs/arches).
 */
static void fill_baseline(uint64_t *t, uint64_t base, uint64_t jitter) {
  size_t i;
  for (i = 0; i < N; i++)
    t[i] = base + (uint64_t)((i * 37) % (jitter ? jitter : 1));
}

/* AMD (sums, mapped reads HIGHER): a marginal base slot that still clears the
 * 1.5x-median threshold, a hot body, and two isolated outliers. The leftmost
 * confirmed cluster is the base; the outliers are rejected by K-of-M. */
static void test_amd_marginal_base(void) {
  uint64_t t[N];
  size_t B = 60, i;
  fill_baseline(t, 5000, 100); /* median ~5050, 1.5x ~7575, 1.25x ~6312 */
  t[B] = 7900;                 /* base slot: weaker than body, above strict */
  for (i = 1; i < 15; i++)
    t[B + i] = 8700; /* body */
  t[120] = 77000;    /* isolated scheduler outlier */
  t[200] = 25000;    /* isolated scheduler outlier */
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == (long)B);
}

/* AMD: the base slot sits BELOW the strict 1.5x threshold (a noisy pass) but
 * above the looser 1.25x edge bound. The strict cluster starts one slot high;
 * the left-edge walk must recover the base slot. This is the exact off-by-one
 * the edge walk fixes. */
static void test_amd_base_below_strict_walk_recovers(void) {
  uint64_t t[N];
  size_t B = 60, i;
  fill_baseline(t, 5000, 100);
  t[B] = 6800; /* below 1.5x (~7575), above 1.25x (~6312) */
  for (i = 1; i < 15; i++)
    t[B + i] = 8700;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == (long)B);
}

/* AMD low-amplitude fallback: a virtualized AMD guest can produce a mapped
 * plateau only a few percent above baseline — far below the strict 1.5x tier-1
 * threshold — yet spatially coherent across the whole kernel image. Tier 1
 * finds nothing; tier 2 (MAD-scaled threshold + minimum width) recovers the
 * plateau's left edge. A page-table boundary band is TALLER than the plateau
 * but only a few slots wide, so width — not amplitude — separates them. A dip
 * back to baseline and a steal-event spike inside the plateau are tolerated. */
static void test_amd_low_amplitude_wide_plateau(void) {
  uint64_t t[N];
  size_t B = 40, i;
  fill_baseline(t, 19800, 300); /* ~1.5x tier-1 threshold ~29900 */
  for (i = 0; i < 27; i++)
    t[B + i] = 21200; /* ~1.07x plateau: below tier-1, above median+4*MAD */
  t[B + 16] = 19850;  /* a baseline dip inside the plateau */
  t[B + 8] = 40000;   /* a vCPU steal-event spike inside the plateau */
  for (i = 0; i < 7; i++)
    t[100 + i] = 23800; /* boundary band: taller than the plateau, 7 wide */
  t[150] = 41000;       /* isolated spike */
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == (long)B);
}

/* AMD low-amplitude fallback: a boundary band and isolated spikes with NO wide
 * plateau must yield -1. The band clears the MAD-scaled threshold (it is taller
 * than baseline) but is narrower than PREFETCH_MIN_PLATEAU_SLOTS, so the width
 * requirement rejects it rather than reporting a false base. */
static void test_amd_low_amplitude_narrow_band_rejected(void) {
  uint64_t t[N];
  size_t i;
  fill_baseline(t, 19800, 300);
  for (i = 0; i < 7; i++)
    t[100 + i] = 23800;
  t[50] = 41000;
  t[200] = 39000;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == -1);
}

/* AMD low-amplitude fallback boundary: a plateau exactly PREFETCH_MIN_PLATEAU_
 * SLOTS wide is accepted (its left edge is the base). Locks the width knob. */
static void test_amd_low_amplitude_min_width_accepted(void) {
  uint64_t t[N];
  size_t B = 40, i;
  fill_baseline(t, 19800, 300);
  for (i = 0; i < (size_t)PREFETCH_MIN_PLATEAU_SLOTS; i++)
    t[B + i] = 21200;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == (long)B);
}

/* Batched finder: the batched collector amplifies the mapped/unmapped
 * differential to many-fold (an ~8x plateau) with a full-strength base slot.
 * The finder returns the leftmost slot of the plateau directly. A single
 * unmapped hole inside the image (a slot the kernel left unmapped) must not
 * split the cluster: K-of-M confirmation tolerates it. */
static void test_batched_plateau_with_hole(void) {
  uint64_t t[N];
  size_t B = 60, i;
  fill_baseline(t, 10000, 400); /* median ~10100, threshold 3x ~30300 */
  for (i = 0; i < 27; i++)
    t[B + i] = 80000; /* ~8x mapped plateau */
  t[B + 10] = 10200;  /* an unmapped hole mid-image, back at baseline */
  TH_CHECK(prefetch_scan_find_edge_batched(t, N, 5, 8) == (long)B);
}

/* Batched finder robustness: under CPU contention a run of baseline slots can
 * be perturbed to ~1.5x the median — enough to form a false cluster that the
 * summed collector's 1.5x threshold would wrongly take as the leftmost edge.
 * The batched threshold sits many-fold above the median (in the empty gap below
 * the plateau), so the perturbed baseline cannot qualify and the true plateau —
 * even though it lies to the RIGHT of the noise — is the only cluster returned.
 */
static void test_batched_rejects_loaded_baseline_false_cluster(void) {
  uint64_t t[N];
  size_t B = 120, i;
  fill_baseline(t, 10000, 400);
  for (i = 0; i < 10; i++)
    t[30 + i] = 15500; /* perturbed baseline ~1.55x: a false 1.5x cluster */
  for (i = 0; i < 27; i++)
    t[B + i] = 150000; /* the real ~15x plateau, to the right of the noise */
  TH_CHECK(prefetch_scan_find_edge_batched(t, N, 5, 8) == (long)B);
}

/* Batched finder: baseline plus a sub-threshold perturbation, no plateau -> -1
 * (reports no signal rather than guessing a base from noise). */
static void test_batched_no_plateau(void) {
  uint64_t t[N];
  size_t i;
  fill_baseline(t, 10000, 400);
  for (i = 0; i < 10; i++)
    t[30 + i] = 15500; /* ~1.55x: below the batched threshold */
  TH_CHECK(prefetch_scan_find_edge_batched(t, N, 5, 8) == -1);
}

/* AMD: baseline plus isolated outliers, no contiguous cluster -> -1. */
static void test_amd_no_cluster(void) {
  uint64_t t[N];
  fill_baseline(t, 5000, 100);
  t[50] = 60000;
  t[150] = 40000;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == -1);
}

/* AMD: a cluster whose left edge is slot 0. */
static void test_amd_edge_at_zero(void) {
  uint64_t t[N];
  size_t i;
  fill_baseline(t, 5000, 100);
  t[0] = 7900;
  for (i = 1; i < 15; i++)
    t[i] = 8700;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_AMD, 5, 8) == 0);
}

/* Intel (mins, mapped reads FASTER): the global minimum seeds inside the hot
 * body; the walk to the baseline midpoint recovers the weaker base slot. */
static void test_intel_weaker_base_walk(void) {
  uint64_t t[N];
  size_t B = 60, i;
  fill_baseline(t, 300, 20); /* median ~310, min 200 -> midpoint ~255 */
  t[B] = 240;                /* base slot: below the midpoint (mapped) */
  for (i = 1; i < 15; i++)
    t[B + i] = 200; /* body (fastest) */
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: a mapped run beginning at slot 0. */
static void test_intel_edge_at_zero(void) {
  uint64_t t[N];
  size_t i;
  fill_baseline(t, 300, 20);
  for (i = 0; i < 15; i++)
    t[i] = 200;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == 0);
}

/* Intel: a translation inside the image far hotter than the image body pulls
 * the midpoint bound inside the mapped run, so the walk halts on an interior
 * slot. The entry text is such a translation — PMD-aligned, and executed on
 * every syscall. Tier structure taken from a captured profile: an unmapped
 * band at 122-124, a mapped body at 116-118, and six hot slots at 75 scattered
 * through a 27-slot image. The midpoint falls at ~99, below every slot in the
 * body, so the walk cannot leave the hot slot it seeded from; the tier descent
 * reaches the slot the run begins at. Without the descent this reports the
 * base ten slots high. */
static void test_intel_hot_slot_inside_image(void) {
  uint64_t t[N];
  static const size_t hot[] = {10, 11, 14, 19, 20, 24};
  size_t B = 150, i;
  for (i = 0; i < N; i++)
    t[i] = 122 + (uint64_t)((i * 37) % 3);
  for (i = 0; i < 27; i++)
    t[B + i] = 116 + (uint64_t)((i * 37) % 3);
  for (i = 0; i < sizeof hot / sizeof hot[0]; i++)
    t[B + hot[i]] = 75;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: where the entry text sits at the image base, the hottest slot IS the
 * base. The tier descent has nothing below it to cross and must leave the
 * answer where the midpoint walk put it. */
static void test_intel_hot_slot_at_base(void) {
  uint64_t t[N];
  size_t B = 150, i;
  for (i = 0; i < N; i++)
    t[i] = 122 + (uint64_t)((i * 37) % 3);
  for (i = 0; i < 27; i++)
    t[B + i] = 116 + (uint64_t)((i * 37) % 3);
  t[B] = 75;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: a mapped plateau adjacent to the baseline band carries no tier gap.
 * There is no bound to descend on, and the midpoint walk's answer stands. */
static void test_intel_no_tier_gap_leaves_walk(void) {
  uint64_t t[N];
  size_t B = 150, i;
  for (i = 0; i < N; i++)
    t[i] = 123;
  for (i = 0; i < 27; i++)
    t[B + i] = 122;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: a baseline quantized to 2-cycle steps is one band, not a stack of
 * tiers. Were the gap threshold any smaller the bound would land on a baseline
 * value and the descent would cross the unmapped slot below the base. */
static void test_intel_coarse_baseline_not_split(void) {
  uint64_t t[N];
  size_t B = 150, i;
  for (i = 0; i < N; i++)
    t[i] = 300 + 2 * (uint64_t)((i * 37) % 10);
  for (i = 0; i < 27; i++)
    t[B + i] = 294;
  t[B + 10] = 200;
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: a baseline quantized to steps WIDER than the tier gap splits into
 * rungs of its own, so the tier below the band is a rung of unmapped slots
 * rather than the region. Those rungs are scattered across the window while a
 * region is one block, and the contiguity test is what tells them apart: the
 * bound is dropped and the midpoint walk stands. Without it the descent leaves
 * the base and reports it a slot low. */
static void test_intel_split_baseline_rung_not_a_tier(void) {
  uint64_t t[N];
  size_t B = 151, i;
  for (i = 0; i < N; i++)
    t[i] = 120 + 4 * (uint64_t)((i * 37) % 3);
  for (i = 0; i < 27; i++)
    t[B + i] = 112 + (uint64_t)((i * 37) % 3);
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: a band inside the image reads SLOWER than the unmapped baseline, where
 * a mapped page's translation is not cached. The base is a fast slot, a slow
 * band sits just above it, and the global minimum is deeper still, so the walk
 * must cross the slow band to reach the base. A one-sided walk crossing only
 * faster-than-baseline slots halts at the slow band and returns it as a block
 * floor three slots high; the two-sided walk crosses the band and reaches the
 * base. */
static void test_intel_slow_band_inside_image(void) {
  uint64_t t[N];
  size_t B = 150, i;
  for (i = 0; i < N; i++)
    t[i] = 100 + (uint64_t)((i * 37) % 3);
  t[B] = 70;      /* base: cached-fast */
  t[B + 1] = 116; /* uncached band: slower than */
  t[B + 2] = 117; /* the unmapped baseline */
  for (i = 3; i < 28; i++)
    t[B + i] = 60 + (uint64_t)((i * 37) % 3); /* interior, holds the minimum */
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* Intel: slow slots BELOW the base -- an unmapped slot a steal event made slow
 * -- are crossed by the walk but must not be returned. Two abut the base and
 * two sit further down. The walk descends through the abutting pair, and the
 * forward scan excludes them again: only a slot reading at or below the fast
 * bound is provably mapped. The distant pair is never reached. The contiguity
 * guard does not catch any of them -- the image dominates the union, so the
 * bound survives with the spikes in it. Without the forward scan this reports
 * the base two slots low. */
static void test_intel_slow_spike_below_base_not_returned(void) {
  uint64_t t[N];
  size_t B = 150, i;
  for (i = 0; i < N; i++)
    t[i] = 100 + (uint64_t)((i * 37) % 3);
  t[B - 1] = 140; /* steal spikes abutting the base */
  t[B - 2] = 139;
  t[B - 40] = 138; /* and two the walk never reaches */
  t[B - 90] = 141;
  for (i = 0; i < 28; i++)
    t[B + i] = 68 + (uint64_t)((i * 37) % 3); /* a plain cached-fast image */
  TH_CHECK(prefetch_scan_find_edge(t, N, CPU_VENDOR_INTEL, 5, 8) == (long)B);
}

/* ---------------------------------------------------------------------------
 * Preconditions: an unusable timer is reported ahead of an unmeasurable
 * mapping, so a CPU with neither rdtscp nor a visible mapping reports the
 * timer. Each refusal is its own reason, which is what lets a caller that
 * cannot exit tell them apart.
 *
 * The KPTI argument is a three-valued state, and the cases pin all three by
 * name: an unestablished state is not a quieter way of saying "off", and
 * passing a bare 0 here would assert the wrong one of the two while still
 * reading as a pass.
 * ------------------------------------------------------------------------ */
static void test_gate_ok(void) {
  TH_CHECK(prefetch_gate_classify(1, KPTI_OFF) == PREFETCH_GATE_OK);
}

static void test_gate_kpti(void) {
  TH_CHECK(prefetch_gate_classify(1, KPTI_ON) == PREFETCH_GATE_KPTI);
}

/* An unestablished state proceeds. Declining would cost a host whose KPTI is
 * in fact off, and the scan cannot report a base that an unmapped image does
 * not produce, so the only price of being wrong is the time it takes. */
static void test_gate_unknown_kpti_proceeds(void) {
  TH_CHECK(prefetch_gate_classify(1, KPTI_UNKNOWN) == PREFETCH_GATE_OK);
}

static void test_gate_no_rdtscp(void) {
  TH_CHECK(prefetch_gate_classify(0, KPTI_OFF) == PREFETCH_GATE_NO_RDTSCP);
}

static void test_gate_no_rdtscp_precedes_kpti(void) {
  TH_CHECK(prefetch_gate_classify(0, KPTI_ON) == PREFETCH_GATE_NO_RDTSCP);
}

static void test_gate_no_rdtscp_precedes_unknown(void) {
  TH_CHECK(prefetch_gate_classify(0, KPTI_UNKNOWN) == PREFETCH_GATE_NO_RDTSCP);
}

/* ---------------------------------------------------------------------------
 * Majority vote (kernel text): a base is committed only when a strict majority
 * of passes agree on it, so one pass's false cluster is outvoted rather than
 * trusted.
 * ------------------------------------------------------------------------ */
static void test_majority_commits_on_majority(void) {
  unsigned long r[7] = {0xffffffff81000000ul,
                        0xffffffff81000000ul,
                        0xffffffff81000000ul,
                        0xffffffff81000000ul,
                        0xffffffff82000000ul,
                        0,
                        0};
  TH_CHECK(prefetch_vote_majority(r, 7) == 0xffffffff81000000ul);
}

/* A plurality is not a majority: 3 of 7 is the shape a contention burst
 * produces, and it must not commit. */
static void test_majority_rejects_plurality(void) {
  unsigned long r[7] = {0xffffffff81000000ul,
                        0xffffffff81000000ul,
                        0xffffffff81000000ul,
                        0xffffffff82000000ul,
                        0xffffffff82000000ul,
                        0,
                        0};
  TH_CHECK(prefetch_vote_majority(r, 7) == 0);
}

/* Passes that located nothing vote 0 like any other value, so a run where most
 * passes found nothing reports nothing. */
static void test_majority_of_nothing_is_nothing(void) {
  unsigned long r[7] = {0, 0, 0, 0xffffffff81000000ul, 0xffffffff81000000ul,
                        0, 0};
  TH_CHECK(prefetch_vote_majority(r, 7) == 0);
}

static void test_majority_all_distinct(void) {
  unsigned long r[3] = {0xffffffff81000000ul, 0xffffffff82000000ul,
                        0xffffffff83000000ul};
  TH_CHECK(prefetch_vote_majority(r, 3) == 0);
}

/* ---------------------------------------------------------------------------
 * Corroboration vote (direct map): the LOWEST edge two passes agree on. A pass
 * that misses the base lands higher, never lower, so agreement at the lowest
 * slot is the floor -- but a scatter no two passes agree on must fail closed
 * rather than be reduced to its minimum.
 * ------------------------------------------------------------------------ */
static void test_corroborated_takes_lowest_agreed(void) {
  unsigned long e[4] = {0xffff8c0000000000ul, 0xffff890000000000ul,
                        0xffff8a0000000000ul, 0xffff890000000000ul};
  TH_CHECK(prefetch_vote_lowest_corroborated(e, 4) == 0xffff890000000000ul);
}

/* The lowest CORROBORATED edge, not the lowest edge: a single uncorroborated
 * detection below the agreed pair is noise, and taking it would report a base
 * below the real one. */
static void test_corroborated_ignores_lone_lower_edge(void) {
  unsigned long e[5] = {0xffff8c0000000000ul, 0xffff8c0000000000ul,
                        0xffff890000000000ul, 0xffff8a0000000000ul,
                        0xffff8a0000000000ul};
  TH_CHECK(prefetch_vote_lowest_corroborated(e, 5) == 0xffff8a0000000000ul);
}

static void test_corroborated_scatter_fails_closed(void) {
  unsigned long e[3] = {0xffff8c0000000000ul, 0xffff890000000000ul,
                        0xffff8a0000000000ul};
  TH_CHECK(prefetch_vote_lowest_corroborated(e, 3) == 0);
}

/* ---------------------------------------------------------------------------
 * Density verification (direct map): corroboration proves an edge is stable,
 * not that it is the linear map's floor. Where the differential is neutralised
 * every pass lands the same wrong edge partway up a sparse scatter, so the
 * region above a candidate base must be densely mapped before it is trusted.
 * AMD orientation: a mapped slot reads HIGHER than 1.5x the baseline median.
 * Intel: FASTER than the baseline->fastest midpoint, a one-sided test either
 * way, so a mapped slot whose translation is not cached reads as unmapped.
 * ------------------------------------------------------------------------ */
#define DM_BASELINE 5000
#define DM_MAPPED 9000 /* above 1.5x the baseline median */
#define DM_FAST 4000   /* Intel: under the baseline->fastest midpoint */
#define DM_SLOW                                                                \
  5500 /* Intel: an uncached translation, slower than unmapped                 \
        */
#define DM_GIB (1ul << 30)

static void test_density_dense_run_accepted(void) {
  uint64_t agg[N];
  size_t B = 40, i;
  fill_baseline(agg, DM_BASELINE, 100);
  for (i = 0; i < 8; i++)
    agg[B + i] = DM_MAPPED;
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_AMD, 0,
                                            B) == 1);
}

static void test_density_sparse_scatter_rejected(void) {
  uint64_t agg[N];
  size_t B = 40;
  fill_baseline(agg, DM_BASELINE, 100);
  agg[B] = DM_MAPPED; /* the candidate base */
  agg[B + 3] = DM_MAPPED;
  agg[B + 6] = DM_MAPPED; /* 3 of 8: a scatter, not a map */
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_AMD, 0,
                                            B) == 0);
}

/* Intel: a dense run under a fast base is accepted, so the vendor arm of the
 * slot test is live and the rejection below is its answer. */
static void test_density_dense_run_accepted_intel(void) {
  uint64_t agg[N];
  size_t B = 40, i;
  fill_baseline(agg, DM_BASELINE, 100);
  for (i = 0; i < 8; i++)
    agg[B + i] = DM_FAST;
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_INTEL, 0,
                                            B) == 1);
}

/* Intel: a base slot whose translation is not cached reads SLOWER than the
 * unmapped baseline, which the one-sided slot test reads as unmapped, so the
 * density check declines however dense the run above it is. This is what stops
 * the two-sided edge walk committing a direct-map base the verification cannot
 * see. */
static void test_density_slow_base_rejected_intel(void) {
  uint64_t agg[N];
  size_t B = 40, i;
  fill_baseline(agg, DM_BASELINE, 100);
  for (i = 1; i < 8; i++)
    agg[B + i] = DM_FAST;
  agg[B] = DM_SLOW;
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_INTEL, 0,
                                            B) == 0);
}

/* The base slot maps low physical RAM, so an unmapped base is not a base
 * however dense the run above it is. */
static void test_density_unmapped_base_rejected(void) {
  uint64_t agg[N];
  size_t B = 40, i;
  fill_baseline(agg, DM_BASELINE, 100);
  for (i = 1; i < 8; i++)
    agg[B + i] = DM_MAPPED;
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_AMD, 0,
                                            B) == 0);
}

/* The window is bounded by RAM: the direct map spans MemTotal, so a 2 GiB
 * system has a two-slot map and must not be judged against the unmapped slots
 * above it. The same profile fails when the RAM size is unknown, which is the
 * conservative answer. */
static void test_density_window_bounded_by_ram(void) {
  uint64_t agg[N];
  size_t B = 40;
  fill_baseline(agg, DM_BASELINE, 100);
  agg[B] = DM_MAPPED;
  agg[B + 1] = DM_MAPPED;
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_AMD,
                                            2ul * DM_GIB, B) == 1);
  TH_CHECK(prefetch_directmap_base_is_dense(agg, N, DM_GIB, CPU_VENDOR_AMD, 0,
                                            B) == 0);
}

int main(void) {
  TEST_SUITE("Prefetch scan edge detection and probe decisions");
  BEGIN_CATEGORY("AMD (sums, mapped higher)");
  RUN(test_amd_marginal_base);
  RUN(test_amd_base_below_strict_walk_recovers);
  RUN(test_amd_low_amplitude_wide_plateau);
  RUN(test_amd_low_amplitude_narrow_band_rejected);
  RUN(test_amd_low_amplitude_min_width_accepted);
  RUN(test_amd_no_cluster);
  RUN(test_amd_edge_at_zero);
  BEGIN_CATEGORY("Batched (strong bimodal, no walk)");
  RUN(test_batched_plateau_with_hole);
  RUN(test_batched_rejects_loaded_baseline_false_cluster);
  RUN(test_batched_no_plateau);
  BEGIN_CATEGORY("Intel (mins, mapped either side)");
  RUN(test_intel_weaker_base_walk);
  RUN(test_intel_edge_at_zero);
  RUN(test_intel_hot_slot_inside_image);
  RUN(test_intel_hot_slot_at_base);
  RUN(test_intel_no_tier_gap_leaves_walk);
  RUN(test_intel_coarse_baseline_not_split);
  RUN(test_intel_split_baseline_rung_not_a_tier);
  RUN(test_intel_slow_band_inside_image);
  RUN(test_intel_slow_spike_below_base_not_returned);
  BEGIN_CATEGORY("Preconditions");
  RUN(test_gate_ok);
  RUN(test_gate_kpti);
  RUN(test_gate_unknown_kpti_proceeds);
  RUN(test_gate_no_rdtscp);
  RUN(test_gate_no_rdtscp_precedes_kpti);
  RUN(test_gate_no_rdtscp_precedes_unknown);
  BEGIN_CATEGORY("Majority vote (kernel text)");
  RUN(test_majority_commits_on_majority);
  RUN(test_majority_rejects_plurality);
  RUN(test_majority_of_nothing_is_nothing);
  RUN(test_majority_all_distinct);
  BEGIN_CATEGORY("Corroboration vote (direct map)");
  RUN(test_corroborated_takes_lowest_agreed);
  RUN(test_corroborated_ignores_lone_lower_edge);
  RUN(test_corroborated_scatter_fails_closed);
  BEGIN_CATEGORY("Density verification (direct map)");
  RUN(test_density_dense_run_accepted);
  RUN(test_density_sparse_scatter_rejected);
  RUN(test_density_dense_run_accepted_intel);
  RUN(test_density_slow_base_rejected_intel);
  RUN(test_density_unmapped_base_rejected);
  RUN(test_density_window_bounded_by_ram);
  return TEST_DONE();
}

#else /* prefetch_scan.h is x86_64-only */

#include "test_harness.h"

int main(void) {
  TEST_SUITE("Prefetch scan and probe decisions (x86_64 only - inert here)");
  return TEST_DONE();
}

#endif
