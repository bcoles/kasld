// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Unit test for proc_kcore. The component is #included with its main() renamed
// and driven over a staged KASLD_SYSROOT /proc/kcore — a synthetic 64-bit ELF
// core whose program headers the test controls. This is the only automated
// coverage of the header scan: the live component is CAP_SYS_RAWIO-gated, so it
// never fires in the fixture corpus.
//
// Two layers. is_second_mapping() is called directly, because it compiles on
// every decoupled architecture whether or not find_image_base() consults it
// there, so the recognition rule is tested on any such host. The rest run the
// component and read its output, and state both answers where the architectures
// differ (TEXT_WINDOW_EXCLUSIVE).
//
// Addresses are derived from the architecture's own windows, so the suite runs
// unchanged on each. On an architecture whose text rides in the direct map the
// component's body compiles out and the suite is inert.
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE /* pread / mkstemp / mkdtemp / setenv under -std=c99 */
#include "../src/include/kasld/api.h"

#if !TEXT_TRACKS_DIRECTMAP

/* Neutralise the ELF-section macros so the component's KASLD_META does not emit
 * a colliding section array. */
#undef KASLD_EXPLAIN
#undef KASLD_META
#define KASLD_EXPLAIN(t) extern char kasld_explain_unused[]
#define KASLD_META(t) extern char kasld_meta_unused[]

int kcore_test_main(int argc, char **argv);
#define main kcore_test_main
#include "../src/components/proc_kcore.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[65536];

/* One PT_LOAD header. NO_PHYS is what the kernel writes for a region with no
 * single physical base. */
#define NO_PHYS ((Elf64_Addr) - 1)
#define LOAD(va, pa, size)                                                     \
  {.p_type = PT_LOAD, .p_vaddr = (va), .p_paddr = (pa), .p_memsz = (size)}
#define COUNT(a) ((int)(sizeof(a) / sizeof((a)[0])))

/* Stage a core holding `n` headers, of which the file carries the first
 * `written`, under the given ELF magic. */
static void stage_core(const Elf64_Phdr *ph, int n, int written,
                       const char *magic) {
  char path[TH_SYSROOT_MAX];
  th_sysroot_stage_path("/proc/kcore", path, sizeof(path));

  Elf64_Ehdr eh = {.e_type = ET_CORE,
                   .e_phoff = sizeof(Elf64_Ehdr),
                   .e_phentsize = sizeof(Elf64_Phdr),
                   .e_phnum = (Elf64_Half)n};
  memcpy(eh.e_ident, magic, SELFMAG);
  eh.e_ident[EI_CLASS] = ELFCLASS64;

  FILE *f = fopen(path, "wb");
  TH_CHECK(f);
  TH_CHECK(fwrite(&eh, sizeof(eh), 1, f) == 1);
  TH_CHECK(fwrite(ph, sizeof(*ph), (size_t)written, f) == (size_t)written);
  fclose(f);
}

/* Call the (renamed) component main under a captured stdout; result in cap[].
 */
static int kcore_run(void) {
  char arg0[] = "proc_kcore";
  char *argv[] = {arg0, NULL};
  return kcore_test_main(1, argv);
}

static void run_capture(int (*fn)(void)) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_kcore_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);
  fn();
  fflush(stdout);
  fflush(stderr);
  dup2(saved, 1);
  close(saved);
  dup2(saved_err, 2);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  lseek(fd, 0, SEEK_SET);
  ssize_t n = read(fd, cap, sizeof(cap) - 1);
  cap[n > 0 ? n : 0] = '\0';
  close(fd);
  unlink(tmpl);
}

/* Run the component over a well-formed core. */
static void run_core(const Elf64_Phdr *ph, int n) {
  stage_core(ph, n, n, ELFMAG);
  run_capture(kcore_run);
}

static int reported_base(unsigned long va) {
  char want[128];
  snprintf(want, sizeof(want),
           "kernel_image:_text pos=base conf=parsed lo=0x%lx\n", va);
  return strstr(cap, want) != NULL;
}

static int reported_any_base(void) {
  return strstr(cap, "kernel_image") != NULL;
}

/* A machine with 1 GiB of RAM, the image loaded inside it and mapped a second
 * time in the text window. */
#define RAM_PA 0x40000000UL
#define RAM_SIZE 0x40000000UL
#define LINEAR(pa) ((unsigned long)PAGE_OFFSET + (pa))
#define IMAGE_VA ((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x12340000UL)
#define IMAGE_PA (RAM_PA + 0x1200000UL)
#define IMAGE_SIZE 0x1000000UL
/* Another region in the text window: below the image where the architecture
 * allows that, above it where nothing can be below. */
#define OTHER_VA                                                               \
  (TEXT_WINDOW_EXCLUSIVE ? IMAGE_VA + 0x20000000UL : IMAGE_VA - 0x8000000UL)

#define RAM_HDR LOAD(LINEAR(RAM_PA), RAM_PA, RAM_SIZE)
#define IMAGE_HDR LOAD(IMAGE_VA, IMAGE_PA, IMAGE_SIZE)
#define MODULES_HDR LOAD(OTHER_VA, NO_PHYS, 0x4000000UL)

/* --- is_second_mapping()
 * --------------------------------------------------------- */

static void test_image_is_second_mapping(void) {
  const Elf64_Phdr ph[] = {MODULES_HDR, IMAGE_HDR, RAM_HDR};
  TH_CHECK(!is_second_mapping(ph, COUNT(ph), 0));
  TH_CHECK(is_second_mapping(ph, COUNT(ph), 1));
  TH_CHECK(!is_second_mapping(ph, COUNT(ph), 2));
}

/* RAM listed as several ranges, the image at the very start of one and filling
 * it: the containment test is inclusive at both ends. */
static void test_image_in_split_ram(void) {
  const Elf64_Phdr ph[] = {
      LOAD(LINEAR(RAM_PA), RAM_PA, 0x1200000UL),
      LOAD(LINEAR(IMAGE_PA), IMAGE_PA, IMAGE_SIZE),
      LOAD(LINEAR(0x100000000UL), 0x100000000UL, RAM_SIZE),
      IMAGE_HDR,
  };
  for (int i = 0; i < COUNT(ph); i++)
    TH_CHECK(is_second_mapping(ph, COUNT(ph), i) == (i == 3));
}

/* RAM based at physical 0 states a real base and can hold the image. */
static void test_image_in_ram_at_zero(void) {
  const Elf64_Phdr ph[] = {LOAD(LINEAR(0), 0, 0x80000000UL), IMAGE_HDR};
  TH_CHECK(!is_second_mapping(ph, COUNT(ph), 0));
  TH_CHECK(is_second_mapping(ph, COUNT(ph), 1));
}

/* A linear-map range inside another is still the linear map: it keeps the
 * distance between virtual and physical address that all of them share. */
static void test_nested_ram_is_not_second_mapping(void) {
  const Elf64_Phdr ph[] = {RAM_HDR,
                           LOAD(LINEAR(IMAGE_PA), IMAGE_PA, IMAGE_SIZE)};
  TH_CHECK(!is_second_mapping(ph, COUNT(ph), 0));
  TH_CHECK(!is_second_mapping(ph, COUNT(ph), 1));
}

static void test_range_leaving_ram_is_not_second_mapping(void) {
  const Elf64_Phdr past_end[] = {
      RAM_HDR,
      LOAD(IMAGE_VA, RAM_PA + RAM_SIZE - IMAGE_SIZE + 0x1000, IMAGE_SIZE)};
  const Elf64_Phdr before_start[] = {
      RAM_HDR, LOAD(IMAGE_VA, RAM_PA - 0x1000, IMAGE_SIZE)};
  const Elf64_Phdr larger[] = {RAM_HDR,
                               LOAD(IMAGE_VA, RAM_PA, RAM_SIZE + 0x1000)};
  TH_CHECK(!is_second_mapping(past_end, COUNT(past_end), 1));
  TH_CHECK(!is_second_mapping(before_start, COUNT(before_start), 1));
  TH_CHECK(!is_second_mapping(larger, COUNT(larger), 1));
}

/* Where every header carries 0, the field was never filled in. */
static void test_unfilled_paddr_is_not_second_mapping(void) {
  const Elf64_Phdr ph[] = {LOAD(OTHER_VA, 0, 0x4000000UL),
                           LOAD(IMAGE_VA, 0, IMAGE_SIZE),
                           LOAD(LINEAR(RAM_PA), 0, RAM_SIZE)};
  for (int i = 0; i < COUNT(ph); i++)
    TH_CHECK(!is_second_mapping(ph, COUNT(ph), i));
}

/* --- the component ------------------------------------------------------- */

static void test_reports_image_among_other_regions(void) {
  const Elf64_Phdr ph[] = {
      {.p_type = PT_NOTE, .p_vaddr = VIRT_TEXT_PLAUSIBLE_MIN},
      IMAGE_HDR,
      MODULES_HDR,
      RAM_HDR};
  const Elf64_Phdr reversed[] = {ph[3], ph[2], ph[1], ph[0]};
  run_core(ph, COUNT(ph));
  TH_CHECK(reported_base(IMAGE_VA));
  run_core(reversed, COUNT(reversed));
  TH_CHECK(reported_base(IMAGE_VA));
}

/* A kernel that lists no header for its image leaves other regions in the
 * window, and none of them may be taken for it. Where the window is exclusive
 * the image is always listed, so there the case is a core with only RAM. */
static void test_no_image_header_reports_nothing(void) {
  const Elf64_Phdr ph[] = {RAM_HDR, MODULES_HDR};
  run_core(ph, TEXT_WINDOW_EXCLUSIVE ? 1 : COUNT(ph));
  TH_CHECK(!reported_any_base());
}

/* With no physical addresses to go by, only an exclusive window identifies the
 * image. */
static void test_unfilled_paddr(void) {
  const Elf64_Phdr ph[] = {LOAD(OTHER_VA, 0, 0x4000000UL),
                           LOAD(IMAGE_VA, 0, IMAGE_SIZE),
                           LOAD(LINEAR(RAM_PA), 0, RAM_SIZE)};
  run_core(ph, COUNT(ph));
  if (TEXT_WINDOW_EXCLUSIVE)
    TH_CHECK(reported_base(IMAGE_VA));
  else
    TH_CHECK(!reported_any_base());
}

/* Two headers that both read as the image: neither can be preferred, unless the
 * window is exclusive and the lower is the image by position. */
static void test_two_candidates(void) {
  const Elf64_Phdr ph[] = {
      RAM_HDR, LOAD(IMAGE_VA + 0x10000000UL, RAM_PA + 0x8000000UL, IMAGE_SIZE),
      IMAGE_HDR};
  run_core(ph, COUNT(ph));
  if (TEXT_WINDOW_EXCLUSIVE)
    TH_CHECK(reported_base(IMAGE_VA));
  else
    TH_CHECK(!reported_any_base());
}

static void test_malformed_core_reports_nothing(void) {
  const Elf64_Phdr ph[] = {IMAGE_HDR, RAM_HDR};
  stage_core(ph, COUNT(ph), COUNT(ph), "\177XLF");
  run_capture(kcore_run);
  TH_CHECK(cap[0] == '\0');
}

/* A table cut short is not read as a smaller one: the missing headers are the
 * ones that would show a candidate to be ambiguous. */
static void test_short_table_reports_nothing(void) {
  const Elf64_Phdr ph[] = {IMAGE_HDR, RAM_HDR, MODULES_HDR};
  stage_core(ph, COUNT(ph), COUNT(ph) - 1, ELFMAG);
  run_capture(kcore_run);
  TH_CHECK(cap[0] == '\0');
}

#if PHYS_OFFSET_EXACT
/* A plausible randomized x86_64 page_offset_base. */
#define DM_BASE 0xffff8b6d00000000UL

/* Two RAM ranges that agree on page_offset_base = p_vaddr - p_paddr. */
static void test_pins_directmap_base(void) {
  const Elf64_Phdr ph[] = {
      LOAD(DM_BASE + 0x1000, 0x1000, 0x9e000),
      LOAD(DM_BASE + 0x100000000UL, 0x100000000UL, RAM_SIZE),
      LOAD(IMAGE_VA, 0x101000000UL, IMAGE_SIZE),
  };
  run_core(ph, COUNT(ph));
  TH_CHECK(reported_base(IMAGE_VA));
  /* The exact left edge is bridged as the SF_VIRT_PAGE_OFFSET scalar, not a
   * REGION_DIRECTMAP base (which would only upper-bound page_offset_base). */
  TH_CHECK(strstr(cap, "S virt_page_offset conf=parsed "
                       "value=0xffff8b6d00000000") != NULL);
}

/* RAM ranges whose p_vaddr - p_paddr disagree (an unreliable p_paddr) must not
 * pin a base, though the image still resolves. */
static void test_directmap_conflict_rejected(void) {
  const Elf64_Phdr ph[] = {
      LOAD(DM_BASE + 0x1000, 0x1000, 0x9e000),
      LOAD(DM_BASE + 0x100000000UL, 0x200000000UL, RAM_SIZE),
      IMAGE_HDR,
  };
  run_core(ph, COUNT(ph));
  TH_CHECK(reported_base(IMAGE_VA));
  TH_CHECK(strstr(cap, "virt_page_offset") == NULL);
}

/* Per-CPU entry code, listed at its own address with the physical page behind
 * it. The addresses fall in the direct-map window, but the linear map is not
 * what maps them there, so they do not count as disagreement. */
static void test_directmap_ignores_second_mappings(void) {
  const Elf64_Phdr ph[] = {
      LOAD(0xfffffe0000006000UL, RAM_PA + 0x2000, 0x1000),
      LOAD(0xfffffe0000032000UL, RAM_PA + 0x2000, 0x1000),
      IMAGE_HDR,
      LOAD(DM_BASE + 0x1000, 0x1000, 0x9e000),
      LOAD(DM_BASE + RAM_PA, RAM_PA, RAM_SIZE),
  };
  run_core(ph, COUNT(ph));
  TH_CHECK(reported_base(IMAGE_VA));
  TH_CHECK(strstr(cap, "value=0xffff8b6d00000000") != NULL);
}

/* A direct-map-window header with no physical base, in either form, gives no
 * direct-map base. */
static void test_directmap_without_paddr_ignored(void) {
  const Elf64_Phdr ph[] = {LOAD(DM_BASE, 0, RAM_SIZE),
                           LOAD(DM_BASE + RAM_SIZE, NO_PHYS, RAM_SIZE),
                           IMAGE_HDR};
  run_core(ph, COUNT(ph));
  TH_CHECK(strstr(cap, "virt_page_offset") == NULL);
}
#endif /* PHYS_OFFSET_EXACT */

int main(void) {
  th_sysroot_init("kcore");

  TEST_SUITE("test_kcore");
  BEGIN_CATEGORY("recognising a second mapping of RAM");
  RUN(test_image_is_second_mapping);
  RUN(test_image_in_split_ram);
  RUN(test_image_in_ram_at_zero);
  RUN(test_nested_ram_is_not_second_mapping);
  RUN(test_range_leaving_ram_is_not_second_mapping);
  RUN(test_unfilled_paddr_is_not_second_mapping);
  BEGIN_CATEGORY("proc_kcore output");
  RUN(test_reports_image_among_other_regions);
  RUN(test_no_image_header_reports_nothing);
  RUN(test_unfilled_paddr);
  RUN(test_two_candidates);
  RUN(test_malformed_core_reports_nothing);
  RUN(test_short_table_reports_nothing);
#if PHYS_OFFSET_EXACT
  RUN(test_pins_directmap_base);
  RUN(test_directmap_conflict_rejected);
  RUN(test_directmap_ignores_second_mappings);
  RUN(test_directmap_without_paddr_ignored);
#endif
  return TEST_DONE();
}

#else /* coupled host: proc_kcore's body compiles out */
#include "test_harness.h"
int main(void) {
  TEST_SUITE("test_kcore");
  return TEST_DONE();
}
#endif
