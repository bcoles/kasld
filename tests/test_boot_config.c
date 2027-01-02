// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Provenance test for boot_config. The component is #included with its main
// renamed and driven over a staged KASLD_SYSROOT, so the whole config search +
// scalar-fact emission runs against hand-built /boot config files.
//
// The behaviour under test: a release-keyed config (/boot/config-$(uname -r))
// is bound to the running kernel and its facts are emitted at CONF_PARSED,
// reaching the guaranteed window; the unkeyed /boot/config carries no release
// binding and its facts are demoted to CONF_HEURISTIC so a stale/foreign file
// can never forge a guaranteed pin. The keyed paths are also tried first, so an
// unkeyed file never shadows the correct one. A file at any path that the x86
// boot stub's record proves to be another kernel's is not read.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int boot_config_main(void);
#define main boot_config_main
#include "../src/components/boot_config.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static char cap[8192];

/* KASLR compiled out so the disabled facts fire; CONFIG_PHYSICAL_START gives a
 * second scalar. text_order is emitted unconditionally, so it is the reliable
 * line to check the confidence on. The "# ... is not set" form is the real
 * .config representation of a compiled-out option and is required: the disabled
 * signal keys on that positive token, not on the mere absence of "=y" (which a
 * truncated or unreadable config would also show). */
static const char *CFG =
    "# CONFIG_RANDOMIZE_BASE is not set\nCONFIG_PHYSICAL_START=0x1000000\n";

/* The same config truncated before the RANDOMIZE_BASE line, which is what a
 * decompression killed mid-stream or a read error part-way through leaves:
 * neither "=y" nor the "is not set" comment. CONFIG_PHYSICAL_START stays so the
 * run still emits a fact the assertions can key a positive on. */
static const char *PARTIAL_CFG = "CONFIG_PHYSICAL_START=0x1000000\n";

/* KASLR compiled IN. The third answer the option has, and not the absence of
 * the other two: it fixes the compile-time sizes the option selects, which is
 * what module_base_execmem_window reads. */
static const char *ENABLED_CFG =
    "CONFIG_RANDOMIZE_BASE=y\nCONFIG_PHYSICAL_START=0x1000000\n";

/* A powerpc config, whose kernel is linked at CONFIG_KERNEL_START. PAGE_OFFSET
 * is given another value, so reading that option instead would show. */
static const char *KERNEL_START_CFG = "CONFIG_PAGE_OFFSET=0xb0000000\n"
                                      "CONFIG_KERNEL_START=0xc2000000\n";

/* arm64 configs from either side of TEXT_OFFSET going to zero, in the order the
 * debug menu writes them. The option is named by every config that predates the
 * change and by none that follows it. */
#define ARM64_HEAD "CONFIG_ARM64=y\nCONFIG_PHYSICAL_START=0x1000000\n"
#define ARM64_TAIL "# CONFIG_ARM64_RELOC_TEST is not set\n"
static const char *TEXT_OFFSET_CFG =
    ARM64_HEAD "# CONFIG_ARM64_RANDOMIZE_TEXT_OFFSET is not set\n" ARM64_TAIL;
static const char *TEXT_OFFSET_RANDOM_CFG =
    ARM64_HEAD "CONFIG_ARM64_RANDOMIZE_TEXT_OFFSET=y\n" ARM64_TAIL;
static const char *NO_TEXT_OFFSET_CFG = ARM64_HEAD ARM64_TAIL;
static const char *CUT_ARM64_CFG = ARM64_HEAD;

static void write_file(const char *rel, const char *content) {
  th_sysroot_write(rel, content);
}

static void rm_file(const char *rel) { th_sysroot_rm(rel); }

/* The release the staged tree claims. Deliberately not this host's: the keyed
 * path is built from the release kasld resolves, so keying the file to
 * uname(2) would pass whenever the tool read the analysing host instead of the
 * tree -- the one substitution these tests must be able to catch. */
#define STAGED_RELEASE "5.15.207-0-staged"

/* A capture states its own release through /proc/version, the way collect
 * records it; without one the tree identifies no kernel and no keyed path can
 * be built. */
static void stage_identity(void) {
  th_sysroot_write("/proc/version",
                   "Linux version " STAGED_RELEASE " (b@h) (gcc) "
                   "#1-staged SMP Mon Jan 2 09:28:30 UTC 2023\n");
}

/* Run the component, capturing its stdout (the wire channel) into `cap`;
 * the stderr diagnostics are silenced. */
static void run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_bc_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  boot_config_main();

  fflush(stdout);
  fflush(stderr);
  dup2(saved, 1);
  close(saved);
  dup2(saved_err, 2);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  lseek(fd, 0, SEEK_SET);
  ssize_t r = read(fd, cap, sizeof(cap) - 1);
  cap[r > 0 ? r : 0] = '\0';
  close(fd);
  unlink(tmpl);
}

/* Only the unkeyed /boot/config is present: every fact must be demoted to
 * CONF_HEURISTIC so a config with no running-kernel binding cannot forge a
 * guaranteed pin. */
static void test_unkeyed_config_is_heuristic(void) {
  write_file("/boot/config", CFG);
  run_capture();
  rm_file("/boot/config");

  TH_CHECK(strstr(cap, "text_order conf=heuristic") != NULL);
  TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=heuristic") != NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled conf=heuristic") != NULL);
  /* No fact from an unkeyed source may reach the guaranteed floor. */
  TH_CHECK(strstr(cap, "conf=parsed") == NULL);
}

/* The release-keyed /boot/config-$(uname -r) is authoritative for the running
 * kernel: its facts stay at CONF_PARSED. */
static void test_keyed_config_is_parsed(void) {
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, CFG);
  run_capture();
  rm_file(keyed);

  TH_CHECK(strstr(cap, "text_order conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "conf=heuristic") == NULL);
}

/* With BOTH present, the keyed path wins (tried first) — the unkeyed file must
 * not shadow the authoritative one. */
static void test_keyed_beats_unkeyed(void) {
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, CFG);
  write_file("/boot/config", CFG);
  run_capture();
  rm_file(keyed);
  rm_file("/boot/config");

  TH_CHECK(strstr(cap, "text_order conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "conf=heuristic") == NULL);
}

/* A config carrying NEITHER token states nothing about the option, so the
 * disabled facts must not fire: asserting them from the mere absence of "=y"
 * would pin the base to the compile-time default on a file that was never fully
 * read. Staged on the KEYED path, where a fact that did fire would carry
 * CONF_PARSED and reach the guaranteed window. */
static void test_partial_config_asserts_nothing(void) {
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, PARTIAL_CFG);
  run_capture();
  rm_file(keyed);

  /* The file was found and parsed. Without this the absences below would hold
   * just as well for a run that never read a config at all. */
  TH_CHECK(strstr(cap, "physical_start") != NULL);
  TH_CHECK(strstr(cap, "virt_kaslr_disabled") == NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled") == NULL);
  /* Nor the positive: a file that never reached the line says nothing in
   * either direction, and claiming the option from silence would license the
   * module window on a kernel that may not have it. */
  TH_CHECK(strstr(cap, "kaslr_compiled_in") == NULL);
}

/* The link address is stated from the option that sets it, with the provenance
 * of its file, and not at all where the config has no such option. */
static void test_kernel_start_is_the_link_address(void) {
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, KERNEL_START_CFG);
  run_capture();
  rm_file(keyed);
  TH_CHECK(strstr(cap, "virt_link_base conf=parsed value=0xc2000000") != NULL);

  write_file("/boot/config", KERNEL_START_CFG);
  run_capture();
  rm_file("/boot/config");
  TH_CHECK(strstr(cap, "virt_link_base conf=heuristic value=0xc2000000") !=
           NULL);

  write_file("/boot/config", CFG);
  run_capture();
  rm_file("/boot/config");
  TH_CHECK(strstr(cap, "physical_start") != NULL);
  TH_CHECK(strstr(cap, "virt_link_base") == NULL);

  /* A 64-bit kernel's address read by a 32-bit build fits nothing here. */
  write_file("/boot/config", "CONFIG_KERNEL_START=0xc000000000000000\n");
  run_capture();
  rm_file("/boot/config");
  TH_CHECK((strstr(cap, "virt_link_base") != NULL) ==
           (sizeof(unsigned long) == 8));
}

/* mips: a crash-dump kernel names the address, and otherwise the board does.
 * Each config is given at both widths, and only the one this build has may
 * answer. */
static void test_mips_link_address(void) {
  static const struct {
    const char *cfg;
    unsigned long low; /* the low half of the address, 0 for no answer */
  } cases[] = {
      {"CONFIG_MIPS=y\nCONFIG_MIPS_MALTA=y\n", 0x80100000ul},
      {"CONFIG_MIPS=y\nCONFIG_MIPS_GENERIC_KERNEL=y\n", 0x80100000ul},
      {"CONFIG_MIPS=y\nCONFIG_MIPS_MALTA=y\n"
       "CONFIG_PHYSICAL_START=0xffffffff84000000\n",
       0x84000000ul},
      /* A board whose address is not known, one another board selects, a guest
       * kernel linked in user space, and a board that is off. */
      {"CONFIG_MIPS=y\nCONFIG_EYEQ=y\n", 0},
      {"CONFIG_MIPS=y\nCONFIG_MIPS_GENERIC=y\n", 0},
      {"CONFIG_MIPS=y\nCONFIG_MIPS_MALTA=y\nCONFIG_KVM_GUEST=y\n", 0},
      {"CONFIG_MIPS=y\n# CONFIG_MIPS_MALTA is not set\n", 0},
      /* The same option on x86 is a physical address. */
      {"CONFIG_X86=y\nCONFIG_PHYSICAL_START=0x1000000\n", 0},
  };
  const int is64 = sizeof(unsigned long) == 8;
  char cfg[300], want[80];

  stage_identity();
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    for (int w = 0; w < 2; w++) {
      snprintf(cfg, sizeof(cfg), "%s%s", cases[i].cfg,
               w ? "CONFIG_64BIT=y\n" : "CONFIG_32BIT=y\n");
      write_file("/boot/config", cfg);
      run_capture();
      rm_file("/boot/config");
      if (cases[i].low && w == is64) {
        snprintf(want, sizeof(want),
                 "virt_link_base conf=heuristic value=%s%lx",
                 is64 ? "0xffffffff" : "0x", cases[i].low);
        TH_CHECK(strstr(cap, want) != NULL);
      } else {
        TH_CHECK(strstr(cap, "virt_link_base") == NULL);
      }
    }
}

/* Zero is stated as firmly as the offset is, because a reader that sees neither
 * has to treat the kernel as one that might have either. Three configs say
 * nothing: one whose offset was chosen at build time, one that stops before the
 * place the option would be, and one for another architecture. */
static void test_text_offset_from_the_debug_option(void) {
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, TEXT_OFFSET_CFG);
  run_capture();
  TH_CHECK(strstr(cap, "text_offset conf=parsed value=0x80000") != NULL);
  write_file(keyed, NO_TEXT_OFFSET_CFG);
  run_capture();
  rm_file(keyed);
  TH_CHECK(strstr(cap, "text_offset conf=parsed value=0x0") != NULL);

  write_file("/boot/config", TEXT_OFFSET_CFG);
  run_capture();
  TH_CHECK(strstr(cap, "text_offset conf=heuristic value=0x80000") != NULL);

  const char *const silent[] = {TEXT_OFFSET_RANDOM_CFG, CUT_ARM64_CFG,
                                "CONFIG_PHYSICAL_START=0x1000000\n" ARM64_TAIL};
  for (size_t i = 0; i < sizeof(silent) / sizeof(silent[0]); i++) {
    write_file("/boot/config", silent[i]);
    run_capture();
    TH_CHECK(strstr(cap, "physical_start") != NULL);
    TH_CHECK(strstr(cap, "text_offset") == NULL);
  }
  rm_file("/boot/config");
}

/* The page size and the arm64 address width carry the provenance of the file
 * they came from. */
static void test_page_size_and_address_width(void) {
  static const char cfg[] = "CONFIG_ARM64_16K_PAGES=y\n"
                            "CONFIG_ARM64_VA_BITS=47\n";
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, cfg);
  run_capture();
  rm_file(keyed);
  TH_CHECK(strstr(cap, "page_size conf=parsed value=0x4000\n") != NULL);
  TH_CHECK(strstr(cap, "virt_addr_bits conf=parsed value=0x2f\n") != NULL);

  write_file("/boot/config", cfg);
  run_capture();
  rm_file("/boot/config");
  TH_CHECK(strstr(cap, "page_size conf=heuristic value=0x4000\n") != NULL);
  TH_CHECK(strstr(cap, "virt_addr_bits conf=heuristic value=0x2f\n") != NULL);

  /* A kernel built for 52 bits runs with fewer on a CPU without them. */
  write_file(keyed, "CONFIG_ARM64_64K_PAGES=y\nCONFIG_ARM64_VA_BITS=52\n");
  run_capture();
  rm_file(keyed);
  TH_CHECK(strstr(cap, "page_size conf=parsed value=0x10000\n") != NULL);
  TH_CHECK(strstr(cap, "virt_addr_bits") == NULL);
}

/* CONFIG_RANDOMIZE_BASE=y is stated in its own right rather than inferred from
 * the absence of the disabled signal, and carries the provenance of the file it
 * came from -- an unkeyed config is not bound to the running kernel, so its
 * answer stays below the guaranteed floor like every other fact from it. */
static void test_enabled_config_states_the_option(void) {
  char keyed[300];
  stage_identity();
  snprintf(keyed, sizeof(keyed), "/boot/config-%s", STAGED_RELEASE);
  write_file(keyed, ENABLED_CFG);
  run_capture();
  rm_file(keyed);

  TH_CHECK(strstr(cap, "kaslr_compiled_in conf=parsed") != NULL);
  /* The option is set, so neither disabled fact may fire. */
  TH_CHECK(strstr(cap, "virt_kaslr_disabled") == NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled") == NULL);

  write_file("/boot/config", ENABLED_CFG);
  run_capture();
  rm_file("/boot/config");

  TH_CHECK(strstr(cap, "kaslr_compiled_in conf=heuristic") != NULL);
  TH_CHECK(strstr(cap, "conf=parsed") == NULL);
}

/* The same for a riscv64 config without CONFIG_PAGE_OFFSET. */
static void test_riscv64_without_page_offset_option(void) {
  static const char *config =
      "CONFIG_64BIT=y\nCONFIG_RISCV=y\nCONFIG_MMU=y\n"
      "CONFIG_PGTABLE_LEVELS=5\nCONFIG_RANDOMIZE_BASE=y\n";
  const char *keyed = "/boot/config-" STAGED_RELEASE;
  stage_identity();
  write_file(keyed, config);
  run_capture();
  rm_file(keyed);
  TH_CHECK(strstr(cap, "config_no_page_offset conf=parsed value=0x1") != NULL);

  write_file("/boot/config", config);
  run_capture();
  rm_file("/boot/config");
  TH_CHECK(strstr(cap, "config_no_page_offset conf=heuristic") != NULL);
  TH_CHECK(strstr(cap, "conf=parsed") == NULL);
}

/* The same for the options that settle the direct map of an arm64 and an s390
 * kernel. */
static void test_options_that_settle_the_direct_map(void) {
  static const struct {
    const char *config, *parsed, *heuristic;
  } c[] = {
      {"CONFIG_ARM64=y\n# CONFIG_ARM64_VA_BITS_52 is not set\n",
       "config_names_va_bits_52 conf=parsed value=0x1",
       "config_names_va_bits_52 conf=heuristic value=0x1"},
      {"CONFIG_S390=y\n# CONFIG_RANDOMIZE_IDENTITY_BASE is not set\n",
       "virt_config_page_offset conf=parsed value=0x0",
       "virt_config_page_offset conf=heuristic value=0x0"},
  };
  const char *keyed = "/boot/config-" STAGED_RELEASE;
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
    stage_identity();
    write_file(keyed, c[i].config);
    run_capture();
    rm_file(keyed);
    TH_CHECK(strstr(cap, c[i].parsed) != NULL);

    write_file("/boot/config", c[i].config);
    run_capture();
    rm_file("/boot/config");
    TH_CHECK(strstr(cap, c[i].heuristic) != NULL);
  }
}

/* Whether the stub's record of this boot is read on the architecture built. */
#if defined(__x86_64__) || defined(__i386__)
#define READS_BOOT_RECORD 1
#else
#define READS_BOOT_RECORD 0
#endif

/* The record the x86 boot stub leaves of whether it randomized the kernel. */
static void stage_boot_record(int randomized) {
  static unsigned char zp[4096];
  zp[KASLD_BOOT_PARAMS_LOADFLAGS] =
      randomized ? KASLD_BOOT_PARAMS_KASLR_FLAG : 0;
  th_sysroot_write_n(KASLD_BOOT_PARAMS_PATH, zp, sizeof(zp));
}

/* A config with KASLR compiled out is not the config of a kernel that was
 * randomized, whatever its path says. None of it is used, the settings that
 * have nothing to do with KASLR included. */
static void test_contradicted_config_is_passed_over(void) {
  static const char *const paths[] = {
      "/boot/config-" STAGED_RELEASE,
      "/lib/modules/" STAGED_RELEASE "/build/.config",
      "/lib/modules/" STAGED_RELEASE "/config",
      "/boot/config",
  };
  static const char *foreign = "CONFIG_PHYSICAL_START=0x1000000\n"
                               "# CONFIG_RANDOMIZE_BASE is not set\n"
                               "CONFIG_KASAN=y\n";
  stage_identity();
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
    write_file(paths[i], foreign);
    stage_boot_record(1);
    run_capture();
    TH_CHECK((strstr(cap, "conf=") == NULL) == READS_BOOT_RECORD);

    /* A clear record agrees with the file, and no record says nothing. */
    stage_boot_record(0);
    run_capture();
    TH_CHECK(strstr(cap, "kasan_enabled conf=") != NULL);
    rm_file(KASLD_BOOT_PARAMS_PATH);
    run_capture();
    TH_CHECK(strstr(cap, "kasan_enabled conf=") != NULL);
    rm_file(paths[i]);
  }
}

/* The next path is tried, and what it says keeps the trust its path earns. */
static void test_config_behind_a_contradicted_one_is_read(void) {
  const char *stale = "/boot/config-" STAGED_RELEASE;
  const char *own = "/lib/modules/" STAGED_RELEASE "/config";
  stage_identity();
  stage_boot_record(1);
  write_file(stale, CFG);
  write_file(own, ENABLED_CFG);
  run_capture();
  rm_file(own);
  TH_CHECK((strstr(cap, "kaslr_compiled_in conf=parsed") != NULL) ==
           READS_BOOT_RECORD);
  TH_CHECK((strstr(cap, "virt_kaslr_disabled") == NULL) == READS_BOOT_RECORD);

  write_file("/boot/config", ENABLED_CFG);
  run_capture();
  rm_file("/boot/config");
  rm_file(stale);
  TH_CHECK((strstr(cap, "kaslr_compiled_in conf=heuristic") != NULL) ==
           READS_BOOT_RECORD);
  rm_file(KASLD_BOOT_PARAMS_PATH);
}

/* The opener reads the file to judge it. A reader gets it from the start all
 * the same, or an option above the one judged by would go missing. */
static void test_opened_config_is_at_its_start(void) {
  const char *keyed = "/boot/config-" STAGED_RELEASE;
  stage_identity();
  stage_boot_record(1);
  write_file(keyed, "CONFIG_PAGE_OFFSET=0xb0000000\nCONFIG_RANDOMIZE_BASE=y\n");
  int is_weak = 1;
  TH_CHECK(kasld_read_config_page_offset(&is_weak) == 0xb0000000ul);
  TH_CHECK(is_weak == 0);
  rm_file(keyed);
  rm_file(KASLD_BOOT_PARAMS_PATH);
}

/* Where the kernel publishes its own config, a file on disk is a copy that can
 * be stale, and the two are never compared. Nothing in the copy is proven then,
 * whatever its path says. That the kernel's own can be opened settles it: this
 * reader does not decompress it. */
static void test_config_beside_the_kernels_own_is_heuristic(void) {
  static const char *const paths[] = {
      "/boot/config-" STAGED_RELEASE,
      "/lib/modules/" STAGED_RELEASE "/build/.config",
      "/lib/modules/" STAGED_RELEASE "/config",
      "/boot/config",
  };
  stage_identity();
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
    write_file(paths[i], CFG);
    write_file(PROC_CONFIG_GZ, "not read here");
    run_capture();
    TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=heuristic") != NULL);
    TH_CHECK(strstr(cap, "physical_start conf=heuristic") != NULL);
    TH_CHECK(strstr(cap, "conf=parsed") == NULL);

    /* Without it the path decides, as before. */
    rm_file(PROC_CONFIG_GZ);
    run_capture();
    TH_CHECK((strstr(cap, "conf=parsed") != NULL) ==
             (strcmp(paths[i], "/boot/config") != 0));
    rm_file(paths[i]);
  }
}

int main(void) {
  th_sysroot_init("boot_config");

  TEST_SUITE("test_boot_config");
  BEGIN_CATEGORY("kernel-config provenance -> confidence");
  RUN(test_unkeyed_config_is_heuristic);
  RUN(test_keyed_config_is_parsed);
  RUN(test_keyed_beats_unkeyed);
  RUN(test_partial_config_asserts_nothing);
  RUN(test_kernel_start_is_the_link_address);
  RUN(test_mips_link_address);
  RUN(test_text_offset_from_the_debug_option);
  RUN(test_page_size_and_address_width);
  RUN(test_enabled_config_states_the_option);
  RUN(test_riscv64_without_page_offset_option);
  RUN(test_options_that_settle_the_direct_map);
  RUN(test_contradicted_config_is_passed_over);
  RUN(test_config_behind_a_contradicted_one_is_read);
  RUN(test_opened_config_is_at_its_start);
  RUN(test_config_beside_the_kernels_own_is_heuristic);
  return TEST_DONE();
}
