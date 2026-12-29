// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for the two perf readers that report an address the kernel ran or
// patched: perf_event_open and perf_text_poke_leak. Each component is #included
// with its main renamed, then handed a ring built here in place of the
// kernel's.
//
// The decision worth guarding is which REGION the address is given. It is code,
// but the kernel also runs and patches code in modules. Where the modules share
// the text window with the image, a module's address stated as the image's
// bounds the image base by an unrelated address, and on several architectures
// the modules sit below the image.
//
// Every address is derived from this build's own windows.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

/* Two components in one translation unit: give each KASLD_EXPLAIN / KASLD_META
 * a name of its own, so their section arrays do not collide. */
#include "../src/include/kasld/api.h"
#undef KASLD_EXPLAIN
#undef KASLD_META
#define KASLD_CAT_(a, b) a##b
#define KASLD_CAT(a, b) KASLD_CAT_(a, b)
#define KASLD_EXPLAIN(t)                                                       \
  extern char KASLD_CAT(kasld_explain_unused_, __COUNTER__)[]
#define KASLD_META(t) extern char KASLD_CAT(kasld_meta_unused_, __COUNTER__)[]

int perf_event_open_main(void);
#define main perf_event_open_main
#include "../src/components/perf_event_open.c"
#undef main
#undef DATA_PAGES

int perf_text_poke_main(int argc, char **argv);
#define main perf_text_poke_main
#include "../src/components/perf_text_poke_leak.c"
#undef main

#include "test_component.h"
#include "test_harness.h"

#include <stdio.h>
#include <string.h>

/* An address in the image, as this build places it by default. */
#define IMAGE_ADDR ((unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x123450ul)

/* Whether that address can be told from a module's. Written out by
 * architecture, so that it is not the answer under test. */
#if defined(__x86_64__) || defined(__mips__) || defined(__loongarch__) ||      \
    defined(__powerpc64__) || (defined(__riscv) && __riscv_xlen == 32)
#define IMAGE_REGION REGION_KERNEL_TEXT
#else
#define IMAGE_REGION REGION_KERNEL_TEXT_BAND
#endif

/* --- a ring -------------------------------------------------------------- */

#define RING_SIZE 4096u

static struct {
  struct perf_event_mmap_page meta;
  char data[RING_SIZE];
} ring;

/* Empty the ring, with the next record to be written at `start`. */
static void ring_reset(uint64_t start) {
  memset(&ring, 0, sizeof(ring));
  ring.meta.data_head = start;
  ring.meta.data_tail = start;
}

/* Append a record: a header, then the address, then `extra` bytes. */
static void ring_put(uint32_t type, uint64_t addr, size_t extra) {
  char rec[64];
  struct perf_event_header h;
  TH_CHECK(sizeof(h) + sizeof(addr) + extra <= sizeof(rec));
  memset(rec, 0xff, sizeof(rec));
  memset(&h, 0, sizeof(h));
  h.type = type;
  h.size = (uint16_t)(sizeof(h) + sizeof(addr) + extra);
  memcpy(rec, &h, sizeof(h));
  memcpy(rec + sizeof(h), &addr, sizeof(addr));
  for (size_t i = 0; i < h.size; i++)
    ring.data[(ring.meta.data_head + i) % RING_SIZE] = rec[i];
  ring.meta.data_head += h.size;
}

/* --- which region -------------------------------------------------------- */

static void test_region_of_a_code_address(void) {
  TH_CHECK(kasld_addr_classify_code(IMAGE_ADDR) == IMAGE_REGION);

  /* An address only a module can have. */
  const unsigned long mod = (unsigned long)MODULES_END - 0x100000ul;
  if (!kasld_addr_is_kernel_text(mod))
    TH_CHECK(kasld_addr_classify_code(mod) == REGION_MODULE_BAND);

  /* User space, where the kernel's addresses start above it. */
  if ((unsigned long)KERNEL_VIRT_VAS_START > 0x10000ul)
    TH_CHECK(kasld_addr_classify_code(0x10000ul) == REGION_UNKNOWN);
}

/* A module address inside the text window is never stated as the image's,
 * except on x86_64, whose window is declared to be the image's. */
static void test_module_in_the_text_window(void) {
  const unsigned long mod = (unsigned long)MODULES_START + 0x100000ul;
  if (!kasld_addr_is_kernel_text(mod))
    return;
#if defined(__x86_64__)
  TH_CHECK(kasld_addr_classify_code(mod) == REGION_KERNEL_TEXT);
#else
  TH_CHECK(kasld_addr_classify_code(mod) == REGION_KERNEL_TEXT_BAND);
#endif
}

/* Where kernels have used several ranges for modules, code in any of them may
 * be a module's, and an address between them is not one. */
static void test_every_module_range(void) {
#ifdef MODULES_PLACES
  static const unsigned long places[][2] = MODULES_PLACES;
  for (size_t i = 0; i < sizeof(places) / sizeof(places[0]); i++) {
    const unsigned long mod = places[i][0] + 0x2000000ul;
    TH_CHECK(kasld_addr_is_module_band(mod));
    TH_CHECK(kasld_addr_classify_code(mod) == (kasld_addr_is_kernel_text(mod)
                                                   ? REGION_KERNEL_TEXT_BAND
                                                   : REGION_MODULE_BAND));
    TH_CHECK(!kasld_addr_is_module_band(places[i][0] - 1));
    TH_CHECK(!kasld_addr_is_module_band(places[i][1] + 1));
  }
#endif
}

/* --- perf_event_open ----------------------------------------------------- */

static struct ip_acc drain_ips(void) {
  struct ip_acc acc = {0, 0};
  drain_samples(&ring.meta, ring.data, RING_SIZE, &acc);
  return acc;
}

static void test_lowest_sample(void) {
  ring_reset(0);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR + 0x2000, 0);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR, 0);
  ring_put(PERF_RECORD_THROTTLE, IMAGE_ADDR - 0x2000, 8);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR + 0x1000, 0);
  struct ip_acc acc = drain_ips();
  TH_CHECK(acc.lowest == IMAGE_ADDR);
  TH_CHECK(acc.samples == 3);
  TH_CHECK(ring.meta.data_tail == ring.meta.data_head);
}

/* A sample outside the text window is counted and otherwise ignored. It does
 * not displace the lowest one inside. */
static void test_sample_outside_the_window(void) {
  ring_reset(0);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR, 0);
  ring_put(PERF_RECORD_SAMPLE, 0, 0);
  int n = 2;
  if ((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN > 0x10000ul) {
    ring_put(PERF_RECORD_SAMPLE, (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN - 0x10,
             0);
    n++;
  }
  struct ip_acc acc = drain_ips();
  TH_CHECK(acc.lowest == IMAGE_ADDR);
  TH_CHECK(acc.samples == (size_t)n);

  ring_reset(0);
  ring_put(PERF_RECORD_SAMPLE, 0, 0);
  TH_CHECK(drain_ips().lowest == 0);
}

/* The kernel writes 64 bits whatever the width of its own addresses. Bits a
 * 32-bit build cannot hold are not cut off to make an address of the rest. */
static void test_sample_wider_than_the_word(void) {
#if ULONG_MAX == 0xffffffffUL
  ring_reset(0);
  ring_put(PERF_RECORD_SAMPLE, (1ULL << 32) | IMAGE_ADDR, 0);
  TH_CHECK(drain_ips().lowest == 0);
#endif
}

/* A record that wraps past the end of the ring is read whole, and one the
 * kernel has not finished writing is left for the next pass. */
static void test_wrapped_and_partial_records(void) {
  ring_reset(RING_SIZE - 12);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR, 0);
  TH_CHECK(drain_ips().lowest == IMAGE_ADDR);

  ring_reset(0);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR, 0);
  ring.meta.data_head -= 4;
  struct ip_acc acc = drain_ips();
  TH_CHECK(acc.lowest == 0 && acc.samples == 0);
  TH_CHECK(ring.meta.data_tail == 0);
}

static void test_sample_is_stated(void) {
  char want[128];
  th_cap_begin();
  state_lowest(IMAGE_ADDR);
  th_cap_end();
  snprintf(want, sizeof(want), "V %s pos=interior conf=parsed sample=0x%lx\n",
           kasld_region_wire(IMAGE_REGION), IMAGE_ADDR);
  TH_CHECK(strncmp(th_cap, want, strlen(want)) == 0);
  TH_CHECK(th_cap_count("V ") == 1);
}

/* --- perf_text_poke_leak ------------------------------------------------- */

static struct tp_acc drain_pokes(void) {
  struct tp_acc acc;
  memset(&acc, 0, sizeof(acc));
  drain_ring(&ring.meta, ring.data, RING_SIZE, &acc);
  return acc;
}

static void test_pokes_are_stated(void) {
  char want[256];
  const char *wire = kasld_region_wire(IMAGE_REGION);

  ring_reset(RING_SIZE - 20);
  ring_put(PERF_RECORD_TEXT_POKE, IMAGE_ADDR + 0x1000, 14);
  ring_put(PERF_RECORD_TEXT_POKE, IMAGE_ADDR + 0x3000, 14);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR - 0x1000, 14);
  ring_put(PERF_RECORD_TEXT_POKE, IMAGE_ADDR, 14);
  ring_put(PERF_RECORD_TEXT_POKE, 0, 14);
  struct tp_acc acc = drain_pokes();
  TH_CHECK(any_poke(&acc));
  th_cap_begin();
  state_pokes(&acc);
  th_cap_end();
  snprintf(want, sizeof(want),
           "V %s pos=interior conf=parsed sample=0x%lx\n"
           "V %s pos=interior conf=parsed sample=0x%lx\n",
           wire, IMAGE_ADDR, wire, IMAGE_ADDR + 0x3000);
  TH_CHECK(strcmp(th_cap, want) == 0);
}

/* One address is stated once. */
static void test_single_poke(void) {
  char want[128];
  ring_reset(0);
  ring_put(PERF_RECORD_TEXT_POKE, IMAGE_ADDR, 14);
  ring_put(PERF_RECORD_TEXT_POKE, IMAGE_ADDR, 14);
  struct tp_acc acc = drain_pokes();
  th_cap_begin();
  state_pokes(&acc);
  th_cap_end();
  snprintf(want, sizeof(want), "V %s pos=interior conf=parsed sample=0x%lx\n",
           kasld_region_wire(IMAGE_REGION), IMAGE_ADDR);
  TH_CHECK(strcmp(th_cap, want) == 0);
}

/* A module's address outside the text window is kept apart from the image's. */
static void test_module_poke(void) {
  const unsigned long mod = (unsigned long)MODULES_END - 0x100000ul;
  char want[256];
  if (kasld_addr_is_kernel_text(mod))
    return;
  ring_reset(0);
  ring_put(PERF_RECORD_TEXT_POKE, mod, 14);
  ring_put(PERF_RECORD_TEXT_POKE, IMAGE_ADDR, 14);
  struct tp_acc acc = drain_pokes();
  th_cap_begin();
  state_pokes(&acc);
  th_cap_end();
  snprintf(want, sizeof(want),
           "V %s pos=interior conf=parsed sample=0x%lx\n"
           "V module_band pos=interior conf=parsed sample=0x%lx\n",
           kasld_region_wire(IMAGE_REGION), IMAGE_ADDR, mod);
  TH_CHECK(strcmp(th_cap, want) == 0);
}

static void test_no_poke(void) {
  ring_reset(0);
  ring_put(PERF_RECORD_SAMPLE, IMAGE_ADDR, 14);
  ring_put(PERF_RECORD_TEXT_POKE, 0, 14);
  struct tp_acc acc = drain_pokes();
  TH_CHECK(!any_poke(&acc));
}

int main(void) {
  TEST_SUITE("test_perf_code_address");
  BEGIN_CATEGORY("region of a code address");
  RUN(test_region_of_a_code_address);
  RUN(test_module_in_the_text_window);
  RUN(test_every_module_range);
  BEGIN_CATEGORY("sampled instruction pointers");
  RUN(test_lowest_sample);
  RUN(test_sample_outside_the_window);
  RUN(test_sample_wider_than_the_word);
  RUN(test_wrapped_and_partial_records);
  RUN(test_sample_is_stated);
  BEGIN_CATEGORY("patched instructions");
  RUN(test_pokes_are_stated);
  RUN(test_single_poke);
  RUN(test_module_poke);
  RUN(test_no_poke);
  return TEST_DONE();
}
