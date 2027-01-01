// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: forbidden-zone physical-base exclusions from reserved / non-RAM
// regions.
//
// The kernel image loads only into E820 System RAM, and never into a region it
// structurally cannot occupy. Two disjointness sources (both verified against
// the kernel source — see is_phys_kernel_forbidden_region):
//   - never RAM: MMIO / PCI windows, persistent memory, ACPI tables / NVS are
//     not E820_TYPE_RAM, and KASLR places the image only in RAM;
//   - reserved from free RAM after the image is placed: crashkernel, SWIOTLB,
//     reserved-memory pools (memblock_phys_alloc over free memblock) cannot
//     overlap the part of the image the kernel has reserved.
//
// A leaked extent [lo, hi] of any such region therefore forbids the physical
// base from the band whose image would overlap it:
//
//   base forbidden in [lo - (kernel_size - tail) + 1, hi - head]
//
// `head` and `tail` are 0 for a region that is never RAM, and both edges are
// then tight: a base at lo - kernel_size ends flush below the region without
// touching it, and a base at hi starts on the region's last byte. For a region
// reserved from free RAM they are the ends of the image the kernel may have
// left free (IMAGE_HEAD_UNRESERVED_MAX, IMAGE_TAIL_UNRESERVED_MAX), which such
// a region can cover.
//
// A machine has far more such regions than a rule may emit constraints: a
// device tree or a PCI bus lists every device window. Each band is wider than
// its region by the size of the image, so those of neighbouring regions mostly
// overlap. Bands of one confidence that overlap or touch are emitted as one
// C_EXCLUDE, which forbids the same bases. They come most trusted first and
// lowest first, so a machine that still has too many loses the weakest claims,
// and the addresses least likely to be RAM.
//
// Interior holes compose into the hole-aware slot count without moving the
// headline lo/hi. Complements mmio_floor_phys_ceiling (which lowers the ceiling
// from the lowest MMIO window) by carving every forbidden extent, not just the
// lowest.
//
// Soundness:
//   * kernel_size is evidence_image_size_min(), which is never above the true
//     footprint, so the low-edge widening can only under-exclude — never drop a
//     valid base.
//   * each forbidden extent is disjoint from the image individually, so no
//     authoritative-whole-map precondition is needed (unlike the RAM-gap rule).
//   * joining bands adds no address: a joined band is exactly their union, at
//     the confidence each of them has.
//
// Reads is_phys_kernel_forbidden_region PHYS observations + SF_IMAGE_SIZE_MIN;
// both already in evidence. Decoupled arches only (Q_PHYS_IMAGE_BASE); emits
// nothing without a size fact or a forbidden extent — sound.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"
#include "include/kasld/regions.h"

#include <limits.h>
#include <string.h>

/* Guarded under the predicate the rule body returns early on, so it is not a
 * defined-but-unused function where the rule is inert. */
#if !TEXT_TRACKS_DIRECTMAP

/* The bases one observation forbids, both ends included. */
struct forbidden_band {
  unsigned long lo;
  unsigned long hi;
  enum kasld_confidence conf;
};

/* The band `o` forbids to an image of at least `ksize` bytes, that size being
 * known at `kconf`. Returns 0 where it forbids none. */
static int forbidden_band_of(const struct observation *o, unsigned long ksize,
                             enum kasld_confidence kconf,
                             struct forbidden_band *band) {
  if (!o->valid || o->value_kind != OBS_ADDRESS || o->type != KASLD_TYPE_PHYS ||
      !HAS_LO(o) || !HAS_HI(o) || o->hi <= o->lo)
    return 0;
  if (!is_phys_kernel_forbidden_region(o->region))
    return 0;

  unsigned long head = 0, tail = 0;
  if (phys_kernel_forbidden_reason(o->region) == FORBIDDEN_RESERVED_FROM_RAM) {
    head = IMAGE_HEAD_UNRESERVED_MAX;
    tail = IMAGE_TAIL_UNRESERVED_MAX;
  }
  if (ksize <= head + tail || o->hi < head)
    return 0;
  band->lo = kasld_image_hole_lo(o->lo, ksize - tail);
  band->hi = o->hi - head;
  band->conf = (kconf < o->conf) ? kconf : o->conf;
  return 1;
}

/* Find the lowest run of joined bands of confidence `conf` that lies at or
 * above `from`. The observation it starts with goes to `*first`. Returns 0
 * where there is none. */
static int next_joined_band(const struct evidence_set *ev, unsigned long ksize,
                            enum kasld_confidence kconf,
                            enum kasld_confidence conf, unsigned long from,
                            struct forbidden_band *run, uint32_t *first) {
  struct forbidden_band band;
  int found = 0;
  for (int i = 0; i < ev->n_obs; i++) {
    if (!forbidden_band_of(&ev->obs[i], ksize, kconf, &band) ||
        band.conf != conf || band.hi < from)
      continue;
    if (!found || band.lo < run->lo) {
      *run = band;
      *first = ev->obs[i].id;
      found = 1;
    }
  }
  if (!found)
    return 0;

  /* A band reaching above the run ends above an address, so the run's end + 1
   * cannot wrap. */
  int extended;
  do {
    extended = 0;
    for (int i = 0; i < ev->n_obs; i++)
      if (forbidden_band_of(&ev->obs[i], ksize, kconf, &band) &&
          band.conf == conf && band.hi > run->hi && band.lo <= run->hi + 1) {
        run->hi = band.hi;
        extended = 1;
      }
  } while (extended);
  return 1;
}

#endif /* !TEXT_TRACKS_DIRECTMAP */

int rule_phys_reservation_exclude(const struct evidence_set *ev,
                                  const struct estimate *est,
                                  struct constraint *out, int out_max) {
  (void)est;
#if TEXT_TRACKS_DIRECTMAP
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#else
  enum kasld_confidence kconf = CONF_UNKNOWN;
  uint32_t ksrc = 0;
  unsigned long ksize = evidence_image_size_min(ev, &kconf, &ksrc);
  if (ksize == 0)
    return 0;

  /* A band is known no better than the size it was widened by. */
  int n = 0;
  for (int conf = (int)kconf; conf > (int)CONF_UNKNOWN; conf--) {
    unsigned long from = 0;
    struct forbidden_band run = {0};
    uint32_t first = 0;
    while (n < out_max &&
           next_joined_band(ev, ksize, kconf, (enum kasld_confidence)conf, from,
                            &run, &first)) {
      struct constraint *c = &out[n++];
      memset(c, 0, sizeof(*c));
      c->q = Q_PHYS_IMAGE_BASE;
      c->op = C_EXCLUDE;
      c->value = run.lo;
      c->value2 = run.hi;
      c->conf = run.conf;
      /* The rest of a run is not recorded. The resolver reads the number of
       * sources as agreement on one claim, and each of these makes its own. */
      c->derived_from[0] = first;
      c->derived_from[1] = ksrc;
      c->lineage_count = 2;
      snprintf(c->origin, ORIGIN_LEN, "phys_reservation_exclude");
      if (run.hi == ULONG_MAX)
        break;
      from = run.hi + 1;
    }
  }
  return n;
#endif
}
