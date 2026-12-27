// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parser test for dmesg_e820_memory_map. The component is #included with its
// main renamed and driven over a staged KASLD_SYSROOT /var/log/dmesg.
//
// A RAM base is a floor on the physical image base, so what matters is that
// none is claimed where the log does not prove one: only an entry at address 0
// does, because the log loses its first lines first. The other cases are lines
// that look like RAM and are not: a RAM buffer, which starts where RAM ends,
// and an "unusable" entry.
//
// The component is x86-only and #errors elsewhere, so the body is gated to x86;
// on other hosts the suite is a trivial pass.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#if defined(__x86_64__) || defined(__i386__) || defined(__amd64__)

int dmesg_e820_main(void);
#define main dmesg_e820_main
#include "../src/components/dmesg_e820_memory_map.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[8192];

static void run_on(const char *log) {
  th_sysroot_write("/var/log/dmesg", log);
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_e820_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  dmesg_e820_main();

  fflush(stdout);
  dup2(saved, 1);
  close(saved);
  fflush(stderr);
  dup2(saved_err, 2);
  close(saved_err);
  if (devnull >= 0)
    close(devnull);
  lseek(fd, 0, SEEK_SET);
  ssize_t n = read(fd, cap, sizeof(cap) - 1);
  close(fd);
  unlink(tmpl);
  cap[n > 0 ? n : 0] = '\0';
}

/* Whether a RAM record states `edge` (such as "pos=base") and `value`. */
static int has(const char *edge, const char *value) {
  char copy[sizeof(cap)];
  memcpy(copy, cap, sizeof(copy));
  for (char *l = strtok(copy, "\n"); l; l = strtok(NULL, "\n"))
    if (strstr(l, " ram ") && strstr(l, edge) && (!value || strstr(l, value)))
      return 1;
  return 0;
}

#define BUFFERS                                                                \
  "[    0.813406] e820: reserve RAM buffer [mem 0x0009fc00-0x0009ffff]\n"      \
  "[    0.813752] e820: reserve RAM buffer [mem 0x3ffe0000-0x3fffffff]\n"

/* Lines of a real boot. The first RAM entry starts at address 0. */
static void test_entry_at_zero_is_the_base(void) {
  run_on("[    0.000000] BIOS-provided physical RAM map:\n"
         "[    0.000000] BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff]"
         " usable\n"
         "[    0.000000] BIOS-e820: [mem 0x000000000009fc00-0x000000000009ffff]"
         " reserved\n"
         "[    0.000000] BIOS-e820: [mem 0x0000000000100000-0x000000003ffdffff]"
         " usable\n" BUFFERS);
  TH_CHECK(has("pos=base", "lo=0x0"));
  TH_CHECK(!has("0x9fc00", NULL));
  TH_CHECK(has("pos=top", "0x3ffdffff"));
}

/* The same map under the name later kernels print. */
static void test_system_ram_is_usable(void) {
  run_on("[    0.000000] BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff]"
         "  System RAM\n"
         "[    0.000000] BIOS-e820: [gap 0x00000000000a0000-0x00000000000effff]"
         "\n"
         "[    0.000000] BIOS-e820: [mem 0x0000000000100000-0x000000003ffdffff]"
         "  System RAM\n");
  TH_CHECK(has("pos=base", "lo=0x0"));
  TH_CHECK(has("pos=top", "0x3ffdffff"));
}

/* The start of the log is gone: the lowest entry left is RAM, not its base. */
static void test_lost_start_claims_no_base(void) {
  run_on("[    0.000000] BIOS-e820: [mem 0x0000000100000000-0x000000023fffffff]"
         " usable\n");
#if ULONG_MAX > 0xfffffffful
  TH_CHECK(has("sample=0x100000000", NULL));
  TH_CHECK(has("pos=top", "0x23fffffff"));
#endif
  TH_CHECK(!has("pos=base", NULL));
}

/* Only the RAM buffers are left. They hold no RAM and bound none. */
static void test_ram_buffers_alone_claim_nothing(void) {
  run_on(BUFFERS);
  TH_CHECK(!has("", NULL));
}

/* Memory the firmware or the kernel found bad is not RAM. */
static void test_unusable_is_not_usable(void) {
  run_on("[    0.000000] BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff]"
         " unusable\n"
         "[    0.000000] BIOS-e820: [mem 0x0000000040000000-0x000000004fffffff]"
         "  unusable\n");
  TH_CHECK(!has("", NULL));
}

int main(void) {
  th_sysroot_init("dmesg_e820");

  TEST_SUITE("test_dmesg_e820_memory_map");
  BEGIN_CATEGORY("what the log proves");
  RUN(test_entry_at_zero_is_the_base);
  RUN(test_system_ram_is_usable);
  RUN(test_lost_start_claims_no_base);
  BEGIN_CATEGORY("lines that are not RAM");
  RUN(test_ram_buffers_alone_claim_nothing);
  RUN(test_unusable_is_not_usable);
  return TEST_DONE();
}

#else /* non-x86 host: the component #errors */
#include "test_harness.h"
int main(void) {
  TEST_SUITE("test_dmesg_e820_memory_map");
  return TEST_DONE();
}
#endif
