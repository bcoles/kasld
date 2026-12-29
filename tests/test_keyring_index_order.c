// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Model unit tests for keyring_index_order. The component is #included with its
// main renamed so the static index-hash and assoc_array model
// (keyring_index_hash / keyring_predict) is in scope; it is driven with fixed
// addresses, so the tests are pure computation and need no live keyring.
// Covers: a pinned order vector recovered from a real pre-fix kernel's
// addresses, the flat-bucket property below the 16-key floor, unique base
// recovery over a bounded grid, and the patched-kernel no-op (a perturbed order
// matches no base).
// ---
// <bcoles@gmail.com>

int keyring_index_order_main(int argc, char **argv);
#define main keyring_index_order_main
#include "../src/components/keyring_index_order.c"
#undef main

#include "test_harness.h"

#include <stdint.h>

static void put16(unsigned char *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }

/* Build a one-STRUCT BTF blob so keyring_btf_seeded() can be driven without the
 * multi-MB /sys/kernel/btf/vmlinux. All blobs share one string section:
 *   \0 keyring_index_key \0 type_id \0 other \0 page \0   (str_len 38) */
#define KIK_NAME 1u    /* "keyring_index_key" */
#define KIK_TYPEID 19u /* "type_id"           */
#define KIK_OTHER 27u  /* "other"             */
#define KIK_PAGE 33u   /* "page"              */
static size_t build_kik(unsigned char *b, uint16_t magic, uint32_t struct_name,
                        const uint32_t *members, uint32_t nmembers) {
  uint32_t type_len = 12 + nmembers * 12, i;
  unsigned char *t, *s;
  memset(b, 0, 512);
  put16(b + 0, magic);
  b[2] = 1;                /* version */
  put32(b + 4, 24);        /* hdr_len */
  put32(b + 8, 0);         /* type_off */
  put32(b + 12, type_len); /* type_len */
  put32(b + 16, type_len); /* str_off (relative to hdr_len) */
  put32(b + 20, 38);       /* str_len */
  t = b + 24;
  put32(t + 0, struct_name);
  put32(t + 4, (4u << 24) | nmembers); /* BTF_KIND_STRUCT, vlen */
  put32(t + 8, 56);                    /* size */
  for (i = 0; i < nmembers; i++) {
    put32(t + 12 + i * 12, members[i]); /* member name_off */
    put32(t + 16 + i * 12, 0);          /* member type */
    put32(t + 20 + i * 12, 0);          /* member offset */
  }
  s = b + 24 + type_len;
  memcpy(s + 1, "keyring_index_key", 17);
  memcpy(s + 19, "type_id", 7);
  memcpy(s + 27, "other", 5);
  memcpy(s + 33, "page", 4);
  return 24 + type_len + 38;
}

/* Patched: the struct carries type_id (here as the second member, so the member
 * walk is exercised). */
static void test_btf_tell_patched(void) {
  unsigned char b[512];
  uint32_t m[2] = {KIK_OTHER, KIK_TYPEID};
  TH_CHECK(keyring_btf_seeded(b, build_kik(b, 0xeB9F, KIK_NAME, m, 2)) == 1);
}

/* Pre-fix: the struct is present without type_id. */
static void test_btf_tell_affected(void) {
  unsigned char b[512];
  uint32_t m[1] = {KIK_OTHER};
  TH_CHECK(keyring_btf_seeded(b, build_kik(b, 0xeB9F, KIK_NAME, m, 1)) == 0);
}

/* No keyring_index_key at all, a byte-swapped (non-native) blob, and truncated
 * blobs all return "undetermined" rather than a false verdict or an over-read.
 */
static void test_btf_tell_undetermined(void) {
  unsigned char b[512];
  uint32_t m[1] = {KIK_TYPEID};
  TH_CHECK(keyring_btf_seeded(b, build_kik(b, 0xeB9F, KIK_PAGE, m, 1)) == -1);
  TH_CHECK(keyring_btf_seeded(b, build_kik(b, 0x9FeB, KIK_NAME, m, 1)) == -1);
  build_kik(b, 0xeB9F, KIK_NAME, m, 1);
  TH_CHECK(keyring_btf_seeded(b, 10) == -1);
  TH_CHECK(keyring_btf_seeded(b, 30) == -1);
}

/* The component generates its descriptions inline in main(); mirror that scheme
 * here (distinct, varying length) to drive the model with the same inputs. */
static void build_descs(char bufs[][32], char **desc, int *dl, int n) {
  int i, j;
  for (i = 0; i < n; i++) {
    int rep = 1 + (i % 7), k = 0;
    for (j = 0; j < rep; j++)
      bufs[i][k++] = (char)('a' + (i % 26));
    bufs[i][k++] = (char)('0' + (i / 26));
    bufs[i][k] = '\0';
    desc[i] = bufs[i];
    dl[i] = k;
  }
}

/* The kernel hashes a description four bytes at a time, as a number, so the
 * order of the same keys differs with the byte order. Both pinned vectors are
 * little-endian ones. */
#define KEYRING_TEST_LE (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)

#if __SIZEOF_LONG__ == 8 && KEYRING_TEST_LE
/* Pinned vector: the order a real pre-fix Oracle UEK kernel returned for these
 * two image addresses (validated against that live host). A faithful 64-bit
 * model must reproduce it exactly. */
static void test_model_reproduces_pinned_order(void) {
  static char bufs[KEYRING_N][32];
  char *desc[KEYRING_N];
  int dl[KEYRING_N];
  short out[KEYRING_N];
  static const short want[KEYRING_N] = {11, 9,  8,  5,  4,  3, 1,  17,
                                        19, 21, 23, 15, 20, 0, 7,  16,
                                        13, 10, 22, 14, 6,  2, 12, 18};
  build_descs(bufs, desc, dl, KEYRING_N);
  TH_CHECK(keyring_predict(0xffffffff98ac59e0ULL, 0xffffffff98ac50e0ULL, desc,
                           dl, KEYRING_N, out) == 0);
  TH_CHECK(memcmp(out, want, sizeof(want)) == 0);
}
#endif

/* Sixteen or fewer keys never split a node, so the read order is a flat bucket
 * 0, n-1, n-2, ..., 1 regardless of the hashes — identical for two unrelated
 * address pairs, on any word size. */
static void test_flat_bucket_below_floor(void) {
  static char bufs[16][32];
  char *desc[16];
  int dl[16];
  short a[16], b[16], want[16];
  int i;
  build_descs(bufs, desc, dl, 16);
  TH_CHECK(keyring_predict(0xffffffff81000000ULL, 0xffffffff81000900ULL, desc,
                           dl, 16, a) == 0);
  TH_CHECK(keyring_predict(0xffffffffa7654000ULL, 0xffffffffa7650120ULL, desc,
                           dl, 16, b) == 0);
  want[0] = 0;
  for (i = 1; i < 16; i++)
    want[i] = (short)(16 - i);
  TH_CHECK(memcmp(a, want, sizeof(want)) == 0);
  TH_CHECK(memcmp(b, want, sizeof(want)) == 0);
}

#if __SIZEOF_LONG__ == 8
/* The validated recovery as a unit test: the x86_64 KASLR text window (1 GiB at
 * 2 MiB, 512 slots) and the real pre-fix kernel's symbol offsets. Exactly one
 * candidate base reproduces the whole order, and it is the true _text — the 1
 * of 512 the live host recovered. (The window and offsets are x86_64 values;
 * the model is pure 64-bit arithmetic, so the recovery is reproduced on any
 * 64-bit build host.) */
#define KEYRING_TEST_LO 0xffffffff80000000ULL
#define KEYRING_TEST_HI 0xffffffffc0000000ULL
#define KEYRING_TEST_STEP 0x200000ULL
#define KEYRING_TEST_OFF_T 0x24c59e0ULL
#define KEYRING_TEST_OFF_D 0x24c50e0ULL
#define KEYRING_TEST_TRUTH 0xffffffff96600000ULL

static void test_unique_recovery_over_grid(void) {
  static char bufs[KEYRING_N][32];
  char *desc[KEYRING_N];
  int dl[KEYRING_N];
  short truth_order[KEYRING_N], cand[KEYRING_N];
  unsigned long b, found = 0;
  int surv = 0;

  build_descs(bufs, desc, dl, KEYRING_N);
  TH_CHECK(keyring_predict(KEYRING_TEST_TRUTH + KEYRING_TEST_OFF_T,
                           KEYRING_TEST_TRUTH + KEYRING_TEST_OFF_D, desc, dl,
                           KEYRING_N, truth_order) == 0);

  for (b = KEYRING_TEST_LO; b < KEYRING_TEST_HI; b += KEYRING_TEST_STEP) {
    if (keyring_predict(b + KEYRING_TEST_OFF_T, b + KEYRING_TEST_OFF_D, desc,
                        dl, KEYRING_N, cand) == 0 &&
        memcmp(cand, truth_order, sizeof(truth_order)) == 0) {
      surv++;
      found = b;
    }
  }
  TH_CHECK(surv == 1);
  TH_CHECK(found == KEYRING_TEST_TRUTH);
}

/* A patched kernel reorders the keys so that no image base reproduces the
 * observed sequence. Model it by perturbing a valid order (swap two entries)
 * and asserting the whole grid yields zero survivors — the component's silent
 * no-op. */
static void test_patched_order_matches_no_base(void) {
  static char bufs[KEYRING_N][32];
  char *desc[KEYRING_N];
  int dl[KEYRING_N];
  short bad[KEYRING_N], cand[KEYRING_N];
  unsigned long b;
  short tmp;
  int surv = 0;

  build_descs(bufs, desc, dl, KEYRING_N);
  TH_CHECK(keyring_predict(KEYRING_TEST_TRUTH + KEYRING_TEST_OFF_T,
                           KEYRING_TEST_TRUTH + KEYRING_TEST_OFF_D, desc, dl,
                           KEYRING_N, bad) == 0);
  tmp = bad[0];
  bad[0] = bad[KEYRING_N - 1];
  bad[KEYRING_N - 1] = tmp; /* a permutation no single base produces */

  for (b = KEYRING_TEST_LO; b < KEYRING_TEST_HI; b += KEYRING_TEST_STEP)
    if (keyring_predict(b + KEYRING_TEST_OFF_T, b + KEYRING_TEST_OFF_D, desc,
                        dl, KEYRING_N, cand) == 0 &&
        memcmp(cand, bad, sizeof(bad)) == 0)
      surv++;
  TH_CHECK(surv == 0);
}
#endif /* __SIZEOF_LONG__ == 8 */

#if __SIZEOF_LONG__ == 4
/* The 32-bit index fold (the extra `acc ^ acc >> 32` step, which a 64-bit build
 * never takes) and recovery over a 32-bit-shaped grid: a 128 MiB window at the
 * 8 KiB image alignment, 16384 slots, with the symbol offsets of a tabulated
 * 32-bit build. Uniqueness over the grid is a property of the recovery and
 * stands alone. */
#define KEYRING_TEST32_LO 0xc0000000UL
#define KEYRING_TEST32_HI 0xc8000000UL
#define KEYRING_TEST32_STEP 0x2000UL
#define KEYRING_TEST32_OFF_T 0x8a0600UL
#define KEYRING_TEST32_OFF_D 0x8a00e0UL
#define KEYRING_TEST32_TRUTH 0xc1000000UL

#if KEYRING_TEST_LE
/* The order vector pins this model's own output, not a captured kernel's — no
 * pre-fix 32-bit capture backs it — so it holds the fold and the array stepping
 * to their current result and fails on a change to either. */
static void test_model_reproduces_pinned_order_32(void) {
  static char bufs[KEYRING_N][32];
  char *desc[KEYRING_N];
  int dl[KEYRING_N];
  short out[KEYRING_N];
  static const short want[KEYRING_N] = {0,  10, 9,  8,  4,  2,  1, 16,
                                        18, 19, 21, 22, 15, 14, 5, 17,
                                        12, 3,  20, 13, 6,  11, 7, 23};

  build_descs(bufs, desc, dl, KEYRING_N);
  TH_CHECK(keyring_predict(KEYRING_TEST32_TRUTH + KEYRING_TEST32_OFF_T,
                           KEYRING_TEST32_TRUTH + KEYRING_TEST32_OFF_D, desc,
                           dl, KEYRING_N, out) == 0);
  TH_CHECK(memcmp(out, want, sizeof(want)) == 0);
}
#endif

static void test_unique_recovery_over_grid_32(void) {
  static char bufs[KEYRING_N][32];
  char *desc[KEYRING_N];
  int dl[KEYRING_N];
  short truth_order[KEYRING_N], cand[KEYRING_N];
  unsigned long b, found = 0;
  int surv = 0;

  build_descs(bufs, desc, dl, KEYRING_N);
  TH_CHECK(keyring_predict(KEYRING_TEST32_TRUTH + KEYRING_TEST32_OFF_T,
                           KEYRING_TEST32_TRUTH + KEYRING_TEST32_OFF_D, desc,
                           dl, KEYRING_N, truth_order) == 0);
  for (b = KEYRING_TEST32_LO; b < KEYRING_TEST32_HI; b += KEYRING_TEST32_STEP)
    if (keyring_predict(b + KEYRING_TEST32_OFF_T, b + KEYRING_TEST32_OFF_D,
                        desc, dl, KEYRING_N, cand) == 0 &&
        memcmp(cand, truth_order, sizeof(truth_order)) == 0) {
      surv++;
      found = b;
    }
  TH_CHECK(surv == 1);
  TH_CHECK(found == KEYRING_TEST32_TRUTH);
}
#endif /* __SIZEOF_LONG__ == 4 */

int main(void) {
  TEST_SUITE("test_keyring_index_order");
  BEGIN_CATEGORY("keyring index model");
  RUN(test_flat_bucket_below_floor);
#if __SIZEOF_LONG__ == 8
#if KEYRING_TEST_LE
  RUN(test_model_reproduces_pinned_order);
#endif
  RUN(test_unique_recovery_over_grid);
  RUN(test_patched_order_matches_no_base);
#endif
#if __SIZEOF_LONG__ == 4
#if KEYRING_TEST_LE
  RUN(test_model_reproduces_pinned_order_32);
#endif
  RUN(test_unique_recovery_over_grid_32);
#endif
  BEGIN_CATEGORY("keyring index BTF fix-tell");
  RUN(test_btf_tell_patched);
  RUN(test_btf_tell_affected);
  RUN(test_btf_tell_undetermined);
  return TEST_DONE();
}
