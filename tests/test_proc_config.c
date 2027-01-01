// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Facts test for proc_config. The component is #included with its main renamed
// and handed an open config, so what it states is tested without a decompressor
// on the host.
//
// The behaviour under test: /proc/config.gz is the running kernel's own config,
// so every fact is emitted at CONF_PARSED, and they include the ones that
// bootconfig_facts states from a config on disk. Beside this file that one
// proves nothing, so a fact missing here would lose its guarantee.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int proc_config_main(void);
#define main proc_config_main
#include "../src/components/proc_config.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static char cap[8192];

/* State `config`, capturing the wire channel into `cap`. The diagnostics on
 * stderr are silenced. */
static void state_capture(const char *config) {
  FILE *in = tmpfile(), *out = tmpfile();
  TH_CHECK(in != NULL && out != NULL);
  fputs(config, in);
  rewind(in);

  fflush(stdout);
  fflush(stderr);
  int saved = dup(1), saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  dup2(fileno(out), 1);
  if (devnull >= 0)
    dup2(devnull, 2);

  state_config(in);

  fflush(stdout);
  fflush(stderr);
  dup2(saved, 1);
  dup2(saved_err, 2);
  close(saved);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  rewind(out);
  cap[fread(cap, 1, sizeof(cap) - 1, out)] = '\0';
  fclose(in);
  fclose(out);
}

/* Both options sit above CONFIG_RANDOMIZE_BASE, which is read first, so each is
 * found only by a scan from the start of the file. */
static void test_states_what_bootconfig_facts_does(void) {
  state_capture("CONFIG_PAGE_OFFSET=0xb0000000\n"
                "CONFIG_RANDOMIZE_BASE_MAX_OFFSET=0x1000000\n"
                "CONFIG_RANDOMIZE_BASE=y\n");
  TH_CHECK(strstr(cap, "virt_config_page_offset conf=parsed "
                       "value=0xb0000000") != NULL);
  TH_CHECK(strstr(cap, "virt_randomize_max_offset conf=parsed "
                       "value=0x1000000") != NULL);

  /* Neither is stated from silence, nor from an option of a like name. */
  state_capture("CONFIG_RANDOMIZE_BASE=y\n# CONFIG_PAGE_OFFSET is not set\n");
  TH_CHECK(strstr(cap, "virt_config_page_offset") == NULL);
  TH_CHECK(strstr(cap, "virt_randomize_max_offset") == NULL);
}

/* A riscv64 config that does not name CONFIG_PAGE_OFFSET is from a kernel
 * without the option, but only where the file was read past the place it had.
 */
static void test_riscv64_without_page_offset_option(void) {
#define RISCV_HEAD "CONFIG_64BIT=y\nCONFIG_RISCV=y\n"
#define RISCV_TAIL "CONFIG_PGTABLE_LEVELS=5\nCONFIG_HZ=250\n"
  state_capture(RISCV_HEAD "CONFIG_MMU=y\n" RISCV_TAIL);
  TH_CHECK(strstr(cap, "config_no_page_offset conf=parsed value=0x1") != NULL);

  static const char *const others[] = {
      /* It has the option. */
      RISCV_HEAD
      "CONFIG_MMU=y\nCONFIG_PAGE_OFFSET=0xff60000000000000\n" RISCV_TAIL,
      /* Cut short just before it. */
      RISCV_HEAD "CONFIG_MMU=y\n",
      /* No MMU, so no direct map. */
      RISCV_HEAD "# CONFIG_MMU is not set\n" RISCV_TAIL,
      /* 32-bit, and another architecture. */
      "CONFIG_32BIT=y\nCONFIG_RISCV=y\nCONFIG_MMU=y\n" RISCV_TAIL,
      "CONFIG_64BIT=y\nCONFIG_X86=y\nCONFIG_MMU=y\n" RISCV_TAIL,
  };
  for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
    state_capture(others[i]);
    TH_CHECK(strstr(cap, "kasan_enabled") != NULL);
    TH_CHECK(strstr(cap, "config_no_page_offset") == NULL);
  }
}

/* An arm64 config that names the 52-bit option is from a kernel with the newer
 * layout, whichever width was chosen. The older option of a like name is not
 * it.
 */
static void test_arm64_names_52_bit_option(void) {
  static const struct {
    const char *config;
    int names;
  } c[] = {
      {"CONFIG_ARM64_VA_BITS_52=y\nCONFIG_ARM64_VA_BITS=52\n", 1},
      {"CONFIG_ARM64_VA_BITS_48=y\n# CONFIG_ARM64_VA_BITS_52 is not set\n", 1},
      {"CONFIG_ARM64_VA_BITS_48=y\nCONFIG_ARM64_VA_BITS=48\n", 0},
      {"CONFIG_ARM64_USER_VA_BITS_52=y\nCONFIG_ARM64_VA_BITS=48\n", 0},
      {"# CONFIG_ARM64_USER_VA_BITS_52 is not set\n", 0},
  };
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
    state_capture(c[i].config);
    TH_CHECK(strstr(cap, "kasan_enabled") != NULL);
    TH_CHECK((strstr(cap, "config_names_va_bits_52 conf=parsed value=0x1") !=
              NULL) == c[i].names);
  }
}

/* An s390 config that turns the option off keeps the identity mapping at 0. One
 * without the option says nothing: v6.10 had none and moved the mapping. */
static void test_s390_identity_mapping_base(void) {
#define S390_HEAD "CONFIG_S390=y\nCONFIG_RANDOMIZE_BASE=y\n"
#define S390_TAIL "CONFIG_KERNEL_IMAGE_BASE=0x3FFE0000000\nCONFIG_CCW=y\n"
  state_capture(S390_HEAD
                "# CONFIG_RANDOMIZE_IDENTITY_BASE is not set\n" S390_TAIL);
  TH_CHECK(strstr(cap, "virt_config_page_offset conf=parsed value=0x0\n") !=
           NULL);

  state_capture(S390_HEAD "CONFIG_RANDOMIZE_IDENTITY_BASE=y\n" S390_TAIL);
  TH_CHECK(strstr(cap, "virt_kernel_image_base") != NULL);
  TH_CHECK(strstr(cap, "virt_config_page_offset") == NULL);

  state_capture(S390_HEAD S390_TAIL);
  TH_CHECK(strstr(cap, "virt_kernel_image_base") != NULL);
  TH_CHECK(strstr(cap, "virt_config_page_offset") == NULL);
}

/* An s390 config without the image-base option is from a kernel that runs where
 * it was loaded, but only where the file was read past the option's place. */
static void test_s390_image_base_option(void) {
  state_capture(S390_HEAD "CONFIG_KERNEL_IMAGE_BASE=0x100000\n"
                          "CONFIG_CCW=y\n");
  TH_CHECK(strstr(cap, "virt_kernel_image_base conf=parsed value=0x100000\n") !=
           NULL);

  state_capture(S390_HEAD "CONFIG_CCW=y\n");
  TH_CHECK(strstr(cap, "virt_kernel_image_base conf=parsed value=0x0\n") !=
           NULL);

  /* Cut short, and another architecture. */
  state_capture(S390_HEAD);
  TH_CHECK(strstr(cap, "kasan_enabled") != NULL);
  TH_CHECK(strstr(cap, "virt_kernel_image_base") == NULL);
  state_capture("CONFIG_X86=y\nCONFIG_CCW=y\n");
  TH_CHECK(strstr(cap, "kasan_enabled") != NULL);
  TH_CHECK(strstr(cap, "virt_kernel_image_base") == NULL);
}

static void test_randomize_base_is_proven_both_ways(void) {
  state_capture("CONFIG_RANDOMIZE_BASE=y\n");
  TH_CHECK(strstr(cap, "kaslr_compiled_in conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "kaslr_disabled") == NULL);

  state_capture("# CONFIG_RANDOMIZE_BASE is not set\n");
  TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "kaslr_compiled_in") == NULL);

  /* A config cut short before the option says nothing either way. */
  state_capture("CONFIG_PHYSICAL_START=0x1000000\n");
  TH_CHECK(strstr(cap, "physical_start conf=parsed") != NULL);
  TH_CHECK(strstr(cap, "kaslr") == NULL);
}

int main(void) {
  /* The text-order fact also asks the command line about nofgkaslr. */
  th_sysroot_init("proc_config");
  th_sysroot_write("/proc/cmdline", "quiet\n");

  TEST_SUITE("test_proc_config");
  BEGIN_CATEGORY("the kernel's own config -> facts");
  RUN(test_states_what_bootconfig_facts_does);
  RUN(test_riscv64_without_page_offset_option);
  RUN(test_arm64_names_52_bit_option);
  RUN(test_s390_identity_mapping_base);
  RUN(test_s390_image_base_option);
  RUN(test_randomize_base_is_proven_both_ways);
  return TEST_DONE();
}
