// This file is part of KASLD - https://github.com/bcoles/kasld
//
// What is known of where an address record lies: a low end, a high end, an
// address inside, or any of them. Which ones a record has is told by set-mask
// bits, never by a sentinel value, since lo=0 and hi=ULONG_MAX are both
// legitimate addresses.
//
// Shared by the records capture files (kasld/record.h) and the observations the
// engine reads (kasld/observation.h), whose structs hold the same fields.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_EXTENT_H
#define KASLD_EXTENT_H

#include "vocabulary.h"

#include <stdint.h>

enum kasld_set_bits {
  LO_SET = 1u << 0,
  HI_SET = 1u << 1,
  SAMPLE_SET = 1u << 2,
};

/* The only correct test of whether a field is meaningful, on either struct. */
#define HAS_LO(r) ((r)->set_mask & LO_SET)
#define HAS_HI(r) ((r)->set_mask & HI_SET)
#define HAS_SAMPLE(r) ((r)->set_mask & SAMPLE_SET)

/* The one address that stands for an extent: a known base where the position
 * says `lo` is one, else an address inside, else either end. 0 where nothing is
 * known. */
static inline unsigned long kasld_extent_addr(enum kasld_position pos,
                                              uint32_t set_mask,
                                              kasld_addr_t lo, kasld_addr_t hi,
                                              kasld_addr_t sample) {
  if (pos == POS_BASE && (set_mask & LO_SET))
    return lo;
  if (set_mask & SAMPLE_SET)
    return sample;
  if (set_mask & LO_SET)
    return lo;
  if (set_mask & HI_SET)
    return hi;
  return 0;
}

#endif /* KASLD_EXTENT_H */
