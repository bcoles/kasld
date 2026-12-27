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
  RUN(test_randomize_base_is_proven_both_ways);
  return TEST_DONE();
}
