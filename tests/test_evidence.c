// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit tests for the evidence store + verdict application:
// monotonic id assignment, source immutability, invalidate,
// pure-recompute idempotence, invalidate-wins, stale-id tolerance.
// Standalone — links only evidence.c.
// ---
// <bcoles@gmail.com>

#include "include/kasld/evidence.h"
#include "test_harness.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static struct observation mk_obs(enum kasld_addr_type type,
                                 enum kasld_region region, unsigned long lo) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.type = type;
  o.region = region;
  o.lo = lo;
  o.set_mask = LO_SET;
  o.pos = POS_BASE;
  o.conf = CONF_PARSED;
  return o;
}

static struct verdict mk_invalidate(uint32_t id, const char *origin) {
  struct verdict v;
  memset(&v, 0, sizeof(v));
  v.observation_id = id;
  v.kind = V_INVALID;
  snprintf(v.origin, ORIGIN_LEN, "%s", origin);
  return v;
}

/* Tests always pass an id that evidence_add() just handed back, so the
 * lookup is required to succeed. Asserting it here both encodes that
 * invariant and lets -Wnull-dereference prove the trailing field reads
 * (every caller of the form `obs_by_id(...)->field`) are safe. */
static struct observation *obs_by_id(struct evidence_set *ev, uint32_t id) {
  for (int i = 0; i < ev->n_obs; i++)
    if (ev->obs[i].id == id)
      return &ev->obs[i];
  TH_CHECK(0 && "obs_by_id: id not found");
  return NULL; /* unreachable; keeps the compiler happy when NDEBUG is set */
}

static void test_add_assigns_monotonic_ids(void) {
  struct evidence_set ev;
  evidence_init(&ev);
  struct observation a = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, 0x100000);
  struct observation b = mk_obs(KASLD_TYPE_VIRT, REGION_KERNEL_TEXT,
                                (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
  uint32_t ia = evidence_add(&ev, &a);
  uint32_t ib = evidence_add(&ev, &b);
  TH_CHECK(ia == 1 && ib == 2); /* monotonic from 1 */
  TH_CHECK(ev.n_obs == 2);
  /* Source fields preserved. */
  TH_CHECK(obs_by_id(&ev, ia)->region == REGION_RAM);
  TH_CHECK(obs_by_id(&ev, ib)->lo == (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
}

static void test_resolve_no_verdicts_all_active(void) {
  struct evidence_set ev;
  evidence_init(&ev);
  struct observation a = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, 0x100000);
  uint32_t id = evidence_add(&ev, &a);
  evidence_resolve(&ev);
  struct observation *o = obs_by_id(&ev, id);
  TH_CHECK(o->valid);
  TH_CHECK(o->region == REGION_RAM && o->type == KASLD_TYPE_PHYS);
}

static void test_invalidate(void) {
  struct evidence_set ev;
  evidence_init(&ev);
  struct observation a = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, 0x100000);
  struct observation b = mk_obs(KASLD_TYPE_PHYS, REGION_INITRD, 0x2e000000);
  uint32_t ia = evidence_add(&ev, &a);
  uint32_t ib = evidence_add(&ev, &b);
  struct verdict v = mk_invalidate(ib, "initrd_phys_avoid");
  evidence_add_verdict(&ev, &v);
  evidence_resolve(&ev);
  TH_CHECK(obs_by_id(&ev, ia)->valid);
  TH_CHECK(!obs_by_id(&ev, ib)->valid);
}

static void test_resolve_idempotent_and_reversible(void) {
  struct evidence_set ev;
  evidence_init(&ev);
  struct observation a = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, 0x100000);
  uint32_t id = evidence_add(&ev, &a);
  struct verdict v = mk_invalidate(id, "x");
  evidence_add_verdict(&ev, &v);

  evidence_resolve(&ev);
  TH_CHECK(!obs_by_id(&ev, id)->valid);
  evidence_resolve(&ev); /* idempotent */
  TH_CHECK(!obs_by_id(&ev, id)->valid);

  /* Drop the verdict and re-resolve: invalidation is un-applied (pure
   * recompute from source). */
  ev.n_verdicts = 0;
  evidence_resolve(&ev);
  TH_CHECK(obs_by_id(&ev, id)->valid);
}

static void test_stale_verdict_ignored(void) {
  struct evidence_set ev;
  evidence_init(&ev);
  struct observation a = mk_obs(KASLD_TYPE_PHYS, REGION_RAM, 0x100000);
  uint32_t id = evidence_add(&ev, &a);
  struct verdict v = mk_invalidate(9999, "ghost"); /* no such observation */
  evidence_add_verdict(&ev, &v);
  evidence_resolve(&ev); /* must not crash */
  TH_CHECK(obs_by_id(&ev, id)->valid);
}

/* Scalar observations: a component emits a non-address measurement
 * (MemTotal here). It stores, survives resolve, and can be invalidated. */
static struct observation mk_scalar(enum kasld_scalar_fact fact,
                                    unsigned long value) {
  struct observation o;
  memset(&o, 0, sizeof(o));
  o.value_kind = OBS_SCALAR;
  o.scalar_fact = fact;
  o.scalar_value = value;
  o.conf = CONF_PARSED;
  return o;
}

static void test_scalar_observation(void) {
  struct evidence_set ev;
  evidence_init(&ev);
  struct observation m = mk_scalar(SF_PHYS_MEMTOTAL, 3221225472ul); /* 3 GiB */
  uint32_t id = evidence_add(&ev, &m);
  evidence_resolve(&ev);
  struct observation *o = obs_by_id(&ev, id);
  TH_CHECK(o->value_kind == OBS_SCALAR);
  TH_CHECK(o->scalar_fact == SF_PHYS_MEMTOTAL);
  TH_CHECK(o->scalar_value == 3221225472ul);
  TH_CHECK(o->valid);

  /* Invalidate works on a scalar. */
  struct verdict iv = mk_invalidate(id, "x");
  evidence_add_verdict(&ev, &iv);
  evidence_resolve(&ev);
  TH_CHECK(!o->valid);
}

/* The two-ended image-size interval: min = max-over-lower-bounds (ceiling),
 * max = min-over-upper-bounds (floor), and the floored convenience. */
static void test_image_size_accessors(void) {
  struct evidence_set ev;
  evidence_init(&ev);

  /* No size facts: both ends 0; or_floor returns the conservative floor. */
  TH_CHECK(evidence_image_size_min(&ev, NULL, NULL) == 0);
  TH_CHECK(evidence_image_size_max(&ev, NULL, NULL) == 0);
  TH_CHECK(evidence_image_size_min_or_floor(&ev) == KASLD_MIN_IMAGE_SIZE);

  /* Two lower bounds: min takes the LARGEST (tightest sound ceiling input). */
  struct observation lo1 = mk_scalar(SF_IMAGE_SIZE_MIN, 0x1000000ul);
  struct observation lo2 = mk_scalar(SF_IMAGE_SIZE_MIN, 0x3000000ul);
  evidence_add(&ev, &lo1);
  evidence_add(&ev, &lo2);
  evidence_resolve(&ev);
  TH_CHECK(evidence_image_size_min(&ev, NULL, NULL) == 0x3000000ul);
  /* A MIN-only fact never feeds the MAX (floor) accessor. */
  TH_CHECK(evidence_image_size_max(&ev, NULL, NULL) == 0);
  TH_CHECK(evidence_image_size_min_or_floor(&ev) == 0x3000000ul);

  /* Two upper bounds: max takes the SMALLEST (tightest sound floor input). */
  struct observation hi1 = mk_scalar(SF_IMAGE_SIZE_MAX, 0x4000000ul);
  struct observation hi2 = mk_scalar(SF_IMAGE_SIZE_MAX, 0x3000000ul);
  evidence_add(&ev, &hi1);
  evidence_add(&ev, &hi2);
  evidence_resolve(&ev);
  TH_CHECK(evidence_image_size_max(&ev, NULL, NULL) == 0x3000000ul);

  /* or_floor never drops below the floor even with a tiny observed min. */
  evidence_init(&ev);
  struct observation tiny = mk_scalar(SF_IMAGE_SIZE_MIN, 0x100000ul);
  evidence_add(&ev, &tiny);
  evidence_resolve(&ev);
  TH_CHECK(evidence_image_size_min(&ev, NULL, NULL) == 0x100000ul);
  TH_CHECK(evidence_image_size_min_or_floor(&ev) == KASLD_MIN_IMAGE_SIZE);
}

static uint32_t add_extent(struct evidence_set *ev, enum kasld_region region,
                           unsigned long lo, unsigned long hi,
                           enum kasld_confidence conf) {
  struct observation o = mk_obs(KASLD_TYPE_PHYS, region, lo);
  o.hi = hi;
  o.set_mask = hi ? LO_SET | HI_SET : LO_SET;
  o.conf = conf;
  return evidence_add(ev, &o);
}

/* The two ends of RAM are answered from different evidence. The top comes only
 * from an extent of RAM itself; the lowest known address comes from anything
 * that lies in RAM. Each reports the observation it came from. */
static void test_dram_accessors(void) {
  static struct evidence_set ev;
  evidence_init(&ev);
  enum kasld_confidence conf = CONF_PARSED;
  uint32_t src = 99;
  unsigned long low = 77;

  TH_CHECK(evidence_dram_top(&ev, &conf, &src) == 0);
  TH_CHECK(conf == CONF_UNKNOWN && src == 0);
  TH_CHECK(!evidence_lowest_address_in_dram(&ev, &low, &conf, &src));
  TH_CHECK(low == 77);

  /* An initrd above every RAM extent does not raise the top, a RAM address with
   * no extent has none to give, and MMIO is not in RAM at either end. */
  add_extent(&ev, REGION_RAM, 0x4000000ul, 0x5fffffful, CONF_PARSED);
  uint32_t top =
      add_extent(&ev, REGION_RAM, 0x6000000ul, 0x7fffffful, CONF_HEURISTIC);
  add_extent(&ev, REGION_RAM, 0x9000000ul, 0, CONF_PARSED);
  uint32_t initrd =
      add_extent(&ev, REGION_INITRD, 0x2000000ul, 0xafffffful, CONF_INFERRED);
  add_extent(&ev, REGION_MMIO, 0x1000000ul, 0xffffffful, CONF_PARSED);
  evidence_resolve(&ev);
  TH_CHECK(evidence_dram_top(&ev, &conf, &src) == 0x7fffffful);
  TH_CHECK(conf == CONF_HEURISTIC && src == top);
  TH_CHECK(evidence_dram_top(&ev, NULL, NULL) == 0x7fffffful);
  TH_CHECK(evidence_lowest_address_in_dram(&ev, &low, &conf, &src));
  TH_CHECK(low == 0x2000000ul && conf == CONF_INFERRED && src == initrd);

  /* RAM can start at 0, so 0 is an answer and not the lack of one. */
  uint32_t zero = add_extent(&ev, REGION_RAM, 0, 0xffffful, CONF_PARSED);
  evidence_resolve(&ev);
  TH_CHECK(evidence_lowest_address_in_dram(&ev, &low, &conf, &src));
  TH_CHECK(low == 0 && src == zero);
}

/* The three places an image can meet an edge, on a range small enough to try
 * every base: a base fits when its last byte is below the edge, and is in the
 * band a region forbids when its last byte reaches the region. */
static void test_image_edge_arithmetic(void) {
  for (unsigned long size = 1; size <= 8; size++) {
    for (unsigned long edge = 0; edge <= 24; edge++) {
      unsigned long top = 0, first = 0;
      while (top + size < edge)
        top++;
      TH_CHECK(kasld_image_ceiling_excl(edge, size) ==
               (top + size == edge ? top : 0));
      /* The same limit, named by its last usable address. Based at 0 with no
       * room to spare is no bound under either name. */
      if (edge > size + 1)
        TH_CHECK(kasld_image_ceiling_incl(edge - 1, size) == top);
      while (first + size - 1 < edge)
        first++;
      TH_CHECK(kasld_image_hole_lo(edge, size) == first);
    }
  }

  /* The top of the address space is an edge like any other. */
  TH_CHECK(kasld_image_ceiling_excl(ULONG_MAX, 1) == ULONG_MAX - 1);
  TH_CHECK(kasld_image_ceiling_incl(ULONG_MAX, 1) == ULONG_MAX);
  TH_CHECK(kasld_image_hole_lo(ULONG_MAX, 1) == ULONG_MAX);
  TH_CHECK(kasld_image_ceiling_excl(1, ULONG_MAX) == 0);
  TH_CHECK(kasld_image_ceiling_incl(1, ULONG_MAX) == 0);
  TH_CHECK(kasld_image_hole_lo(1, ULONG_MAX) == 0);
}

int main(void) {
  TEST_SUITE("test_evidence");

  BEGIN_CATEGORY("Observation store");
  RUN(test_add_assigns_monotonic_ids);
  RUN(test_scalar_observation);
  RUN(test_image_size_accessors);
  RUN(test_image_edge_arithmetic);
  RUN(test_dram_accessors);

  BEGIN_CATEGORY("Verdict resolution");
  RUN(test_resolve_no_verdicts_all_active);
  RUN(test_invalidate);
  RUN(test_resolve_idempotent_and_reversible);
  RUN(test_stale_verdict_ignored);

  return TEST_DONE();
}
