// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for the components that read the paging mode from where the user
// address space ends: mmap_x86_64_va_bits, mmap_arm64_va_bits,
// mmap_riscv64_va_bits.
//
// mmap is replaced by a simulated address space, so that every mode an
// architecture has is tested on any machine, and so is a process against its
// memory limit. The limit refuses every address with the errno the end of the
// address space gives, and must not be taken for it.
//
// Each component builds on its own architecture alone. Elsewhere the suite
// covers the probe they share.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#include "test_harness.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* The simulated process. */
static unsigned long sim_end;      /* the first address past its space      */
static unsigned long sim_occupied; /* a page already mapped, or 0           */
static int sim_old_kernel;         /* MAP_FIXED_NOREPLACE is a plain hint   */
static int sim_allowed;            /* mappings until a limit, or -1 for none */
static int sim_mapped;             /* mapped and not released               */

/* Where the kernel puts a mapping it places itself. */
#define SIM_FREE 0x20000000ul

static void sim_reset(unsigned long end) {
  sim_end = end;
  sim_occupied = 0;
  sim_old_kernel = 0;
  sim_allowed = -1;
  sim_mapped = 0;
}

static void *sim_mmap(void *addr, size_t len, int prot, int flags, int fd,
                      off_t off) {
  unsigned long at = (unsigned long)addr;
  (void)prot;
  (void)fd;
  (void)off;
  /* The forcible flag would replace a page of the process. */
  TH_CHECK((flags & MAP_FIXED) == 0);

  if (at != 0 && (at > sim_end - len || at == sim_occupied)) {
    if (!sim_old_kernel) {
      errno = at == sim_occupied ? EEXIST : ENOMEM;
      return MAP_FAILED;
    }
    at = 0;
  }
  if (sim_allowed == 0) {
    errno = ENOMEM;
    return MAP_FAILED;
  }
  if (sim_allowed > 0)
    sim_allowed--;
  sim_mapped++;
  return at ? addr : (void *)SIM_FREE;
}

static int sim_munmap(void *addr, size_t len) {
  (void)addr;
  (void)len;
  sim_mapped--;
  return 0;
}

#define mmap sim_mmap
#define munmap sim_munmap

#if defined(__x86_64__)
int va_bits_main(void);
#define main va_bits_main
#include "../src/components/mmap_x86_64_va_bits.c"
#undef main
#elif defined(__aarch64__)
int va_bits_main(void);
#define main va_bits_main
#include "../src/components/mmap_arm64_va_bits.c"
#undef main
#elif defined(__riscv) && __riscv_xlen == 64
int va_bits_main(void);
#define main va_bits_main
#include "../src/components/mmap_riscv64_va_bits.c"
#undef main
#else
#include "include/kasld/task_size.h"
#endif

#include "test_component.h"

/* --- the shared probe ---------------------------------------------------- */

/* A boundary and an address on each side, on 32-bit and 64-bit alike. */
#define END 0xc0000000ul
#define BELOW 0x80000000ul

static void test_either_side_of_the_end(void) {
  sim_reset(END);
  unsigned long page = kasld__ts_probe_len();
  TH_CHECK(kasld_below_task_size(BELOW) == 1);
  TH_CHECK(kasld_below_task_size(END - page) == 1);
  TH_CHECK(kasld_below_task_size(END) == 0);
  TH_CHECK(sim_mapped == 0);
}

static void test_occupied_page_is_below(void) {
  sim_reset(END);
  sim_occupied = BELOW;
  TH_CHECK(kasld_below_task_size(BELOW) == 1);
  TH_CHECK(sim_mapped == 0);
}

static void test_limit_is_not_the_end(void) {
  sim_reset(END);
  sim_allowed = 0;
  TH_CHECK(kasld_below_task_size(BELOW) == -1);
  TH_CHECK(kasld_below_task_size(END) == -1);
  TH_CHECK(sim_mapped == 0);
}

static void test_kernel_without_the_flag(void) {
  sim_reset(END);
  sim_old_kernel = 1;
  TH_CHECK(kasld_below_task_size(END) == -1);
  TH_CHECK(sim_mapped == 0);
}

/* --- the component ------------------------------------------------------- */

#if defined(__x86_64__) || defined(__aarch64__) ||                             \
    (defined(__riscv) && __riscv_xlen == 64)

/* Each mode of the architecture: where the address space ends, and the width
 * the component states for it. */
struct mode {
  unsigned long end;
  unsigned long bits;
};

#if defined(__x86_64__)
#define FACT " virt_addr_bits "
static const struct mode modes[] = {{(1ul << 47) - 0x1000ul, 48},
                                    {(1ul << 56) - 0x1000ul, 57}};
#elif defined(__aarch64__)
#define FACT " user_virt_addr_bits "
static const struct mode modes[] = {{1ul << 36, 36}, {1ul << 39, 39},
                                    {1ul << 42, 42}, {1ul << 47, 47},
                                    {1ul << 48, 48}, {1ul << 52, 52}};
#else
#define FACT " virt_addr_bits "
static const struct mode modes[] = {
    {1ul << 38, 39}, {1ul << 47, 48}, {1ul << 56, 57}};
#endif
#define N_MODES ((int)(sizeof(modes) / sizeof(modes[0])))

/* Run the component, which exits 0 whether or not it can tell the mode. */
static void run(void) {
  int rc;
  TH_CHECK(kasld_fact_source() == KASLD_FACTS_LIVE &&
           "the component does not probe with KASLD_SYSROOT set");
  TH_RUN_COMPONENT(rc, va_bits_main());
  TH_CHECK(rc == 0);
  TH_CHECK(sim_mapped == 0);
}

static int states_nothing(void) {
  return strstr(th_cap, "virt_addr_bits") == NULL &&
         strstr(th_cap, "pageoffset") == NULL;
}

static void test_each_mode(void) {
  for (int i = 0; i < N_MODES; i++) {
    sim_reset(modes[i].end);
    run();
    TH_CHECK(strstr(th_cap, FACT) != NULL);
    TH_CHECK(th_cap_field_is("value", modes[i].bits));
  }
}

/* The limit may be reached before the first probe or between two of them. */
static void test_limit_states_nothing(void) {
  for (int i = 0; i < N_MODES; i++) {
    sim_reset(modes[i].end);
    sim_allowed = 0;
    run();
    TH_CHECK(states_nothing());
  }
}

#if defined(__riscv)
static void test_limit_after_the_first_probe(void) {
  sim_reset(1ul << 56);
  sim_allowed = 1;
  run();
  TH_CHECK(states_nothing());
}
#endif

static void test_old_kernel_states_nothing(void) {
  sim_reset(modes[0].end);
  sim_old_kernel = 1;
  run();
  TH_CHECK(states_nothing());
}

#endif

int main(void) {
  TEST_SUITE("test_mmap_va_bits");
  BEGIN_CATEGORY("one address");
  RUN(test_either_side_of_the_end);
  RUN(test_occupied_page_is_below);
  RUN(test_limit_is_not_the_end);
  RUN(test_kernel_without_the_flag);
#if defined(FACT)
  BEGIN_CATEGORY("the paging mode");
  RUN(test_each_mode);
  RUN(test_limit_states_nothing);
#if defined(__riscv)
  RUN(test_limit_after_the_first_probe);
#endif
  RUN(test_old_kernel_states_nothing);
#endif
  return TEST_DONE();
}
