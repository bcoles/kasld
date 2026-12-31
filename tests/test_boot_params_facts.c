// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parser unit test for boot_params_facts' setup-header handling. The component
// is #included with its main() renamed and driven over a staged KASLD_SYSROOT
// /sys/kernel/boot_params/data, with /boot/vmlinuz-<release> staged alongside
// where the fallback is under test.
//
// The case that matters: a boot_params the EFI stub synthesized carries no
// setup header. The stub zeroes a page and assigns a handful of fields, so
// every build-time field reads 0 and the "HdrS" magic is absent, while the
// KASLR flag two fields away is set because the stub randomized. Taking the
// relocatable_kernel zero at face value there states that the kernel cannot be
// relocated, on a machine that plainly was -- and the engine pins the base to
// the compile-time default on the strength of it.
//
// boot_params is x86-only (the component #errors elsewhere), so the body is
// gated to x86; on other hosts the suite is a trivial pass.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#if defined(__x86_64__) || defined(__i386__) || defined(__amd64__)

/* Pull in the public API once, then neutralise the ELF-section macros so the
 * component's KASLD_EXPLAIN/KASLD_META do not emit colliding section arrays. */
#include "../src/include/kasld/api.h"
#undef KASLD_EXPLAIN
#undef KASLD_META
#define KASLD_EXPLAIN(t) extern char kasld_explain_unused[]
#define KASLD_META(t) extern char kasld_meta_unused[]

int bpfacts_main(void);
#define main bpfacts_main
#include "../src/components/boot_params_facts.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_RELEASE "6.11.0-25-generic"

static void put_le(unsigned char *p, unsigned long long v, int n) {
  for (int i = 0; i < n; i++)
    p[i] = (unsigned char)(v >> (8 * i));
}

/* A setup header as a boot loader copies it out of the image: the "HdrS" magic
 * at 0x202, a protocol version recent enough to carry every field read here,
 * and the build-time fields populated. */
static void hdr_copied(unsigned char *p, unsigned reloc) {
  memcpy(p + 0x202, "HdrS", 4);
  put_le(p + 0x206, 0x020f, 2); /* protocol 2.15 */
  put_le(p + 0x230, 0x200000, 4);
  p[0x234] = (unsigned char)reloc;
  put_le(p + 0x258, 0x1200000, 8); /* 18 MiB: not the compile-time default */
  put_le(p + 0x260, 0x4000000, 4);
}

static unsigned char zp[4096];
static void stage(void) {
  th_sysroot_write_n("/sys/kernel/boot_params/data", zp, sizeof(zp));
}

static char cap[16384];
static void run_capture(int (*fn)(void)) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_bpfacts_capXXXXXX";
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

static int emits_kaslr_off(void) {
  return strstr(cap, "virt_kaslr_disabled") != NULL ||
         strstr(cap, "phys_kaslr_disabled") != NULL;
}

/* A header the EFI stub synthesized: no magic, every build-time field zero,
 * KASLR flag set because the stub randomized this boot. The relocatable zero
 * is an unwritten field, not an answer, and must not become a KASLR-off
 * signal -- the run it came from would otherwise report the compile-time base
 * as GUARANTEED while holding leaks that place the kernel elsewhere. */
static void test_synthesized_header_states_nothing_build_time(void) {
  memset(zp, 0, sizeof(zp));
  zp[0x211] = KASLD_BOOT_PARAMS_KASLR_FLAG;
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(strstr(cap, "kaslr_randomized conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "kaslr_flag_clear") == NULL);
  TH_CHECK(!emits_kaslr_off());
  /* The same zeroes must not be read as an image size or a slot granularity. */
  TH_CHECK(strstr(cap, "image_size_min") == NULL);
  TH_CHECK(strstr(cap, "phys_kernel_align") == NULL);
  /* Not specific to one entry path: the stub synthesizes a header too, and its
   * placement is just as much the loader's. */
  TH_CHECK(strstr(cap, "boot_header_synthesized conf=parsed value=0x1") !=
           NULL);
  TH_CHECK(strstr(cap, "kernel_nonrelocatable") == NULL);
  TH_CHECK(strstr(cap, "physical_start") == NULL);
}

/* The same synthesized header, with the image the fields really live in
 * readable beside it. The build-time answers come from there, and a
 * relocatable kernel yields no KASLR-off signal. This is the case the gate
 * exists to reach: staged so it collides with the sysfs zeroes rather than
 * passing on their absence. */
static void test_synthesized_header_defers_to_the_image(void) {
  memset(zp, 0, sizeof(zp));
  zp[0x211] = KASLD_BOOT_PARAMS_KASLR_FLAG;
  stage();

  unsigned char img[0x264];
  memset(img, 0, sizeof(img));
  hdr_copied(img, 1);
  th_sysroot_write_n("/boot/vmlinuz-" TEST_RELEASE, img, sizeof(img));
  setenv("KASLD_UNAME_RELEASE", TEST_RELEASE, 1);
  run_capture(bpfacts_main);
  unsetenv("KASLD_UNAME_RELEASE");
  th_sysroot_rm("/boot/vmlinuz-" TEST_RELEASE);

  TH_CHECK(!emits_kaslr_off());
  /* init_size bounds the footprint from above and never from below -- it is
   * the greater of _end - _text and the decompressor's working space -- so it
   * feeds the upper bound alone. Offered as the lower bound it would lower the
   * ceiling past what the truth permits, since the evidence layer takes the
   * max over lower bounds. */
  TH_CHECK(strstr(cap, "image_size_max conf=parsed value=0x4000000") != NULL);
  TH_CHECK(strstr(cap, "image_size_min") == NULL);
  TH_CHECK(strstr(cap, "phys_kernel_align conf=parsed value=0x200000") != NULL);
  TH_CHECK(strstr(cap, "physical_start conf=parsed value=0x1200000") != NULL);
}

/* A synthesized header whose KASLR flag is CLEAR, which is what a monitor that
 * loads an uncompressed vmlinux and enters at the PVH entry point produces. No
 * decompressor runs on that path, so the kernel builds its own boot_params:
 * arch/x86/platform/pvh/enlighten.c zeroes the page and assigns only the
 * protocol version, type_of_loader, the command-line pointer and the ramdisk
 * fields. The magic is absent AND the flag is clear.
 *
 * The flag is the whole difference from the synthesized case above, and here it
 * is an answer rather than an unwritten field: only the decompressor and the
 * EFI stub randomize an image, and the page carries no EFI signature either, so
 * neither ran. The KASLR-off facts are therefore correct.
 *
 * The build-time fields must still go unread. An absent magic means they were
 * never written, and taking them at face value would state a zero image size
 * and a zero slot granularity -- both of which narrow, not widen. */
static void test_synthesized_header_flag_clear_states_kaslr_off(void) {
  memset(zp, 0, sizeof(zp));
  put_le(zp + 0x206, 0x020c, 2); /* protocol 2.12, as the PVH path assigns */
  zp[0x210] = 0xb0;              /* type_of_loader: PVH, not a boot loader */
  /* loadflags at 0x211 stays clear: neither the decompressor nor the stub ran.
   */
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "image_size_max") == NULL);
  TH_CHECK(strstr(cap, "phys_kernel_align") == NULL);
  /* The absent magic is itself a fact: no decompressor held the image at its
   * compile-time physical address, so the phys pin must not treat one as
   * entailed. */
  TH_CHECK(strstr(cap, "boot_header_synthesized conf=parsed value=0x1") !=
           NULL);
  TH_CHECK(strstr(cap, "kernel_nonrelocatable") == NULL);
  TH_CHECK(strstr(cap, "physical_start") == NULL);
  TH_CHECK(strstr(cap, "kaslr_flag_clear conf=parsed value=0x1") != NULL);
}

/* A clear flag on an EFI boot. The stub of a 6.6 kernel randomizes the image
 * and leaves the flag clear, so nothing may say that the image stayed in place.
 * What the kernel itself concluded from the flag is still stated.
 *
 * Checked for both signatures, and for a header the stub built as well as one
 * that a boot loader copied out of the image. */
static void test_efi_flag_clear_does_not_state_kaslr_off(void) {
  static const char *const sig[] = {"EL64", "EL32"};
  for (int copied = 0; copied < 2; copied++) {
    for (int i = 0; i < 2; i++) {
      memset(zp, 0, sizeof(zp));
      if (copied)
        hdr_copied(zp, 1);
      memcpy(zp + 0x1c0, sig[i], 4);
      stage();
      run_capture(bpfacts_main);

      TH_CHECK(!emits_kaslr_off());
      TH_CHECK(strstr(cap, "kaslr_randomized") == NULL);
      TH_CHECK(strstr(cap, "kaslr_flag_clear conf=parsed value=0x1") != NULL);
    }
  }
}

/* An EFI boot of a kernel that cannot be relocated. The flag no longer says
 * that KASLR is off, and the header still does. */
static void test_efi_non_relocatable_states_kaslr_off(void) {
  memset(zp, 0, sizeof(zp));
  hdr_copied(zp, 0);
  memcpy(zp + 0x1c0, "EL64", 4);
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled conf=parsed value=0x1") != NULL);
}

/* A header a boot loader really copied, from a kernel built without
 * CONFIG_RELOCATABLE. The inference is sound here and must survive: a kernel
 * that cannot be relocated cannot be randomized. */
static void test_copied_header_reports_non_relocatable(void) {
  memset(zp, 0, sizeof(zp));
  hdr_copied(zp, 0);
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(strstr(cap, "virt_kaslr_disabled conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "phys_kaslr_disabled conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "phys_kernel_align conf=parsed value=0x200000") != NULL);
  /* Such a kernel also moves itself to its compile-time physical address. */
  TH_CHECK(strstr(cap, "kernel_nonrelocatable conf=parsed value=0x1") != NULL);
  /* A header a loader copied out of the image: a decompressor ran, so the pin
   * keeps its licence. */
  TH_CHECK(strstr(cap, "boot_header_synthesized") == NULL);
}

/* A copied header from a relocatable kernel that the stub randomized: the
 * build-time fields are read, and nothing claims KASLR is off. The KASLR flag
 * is set so the runtime path is silent and this isolates the build-time one --
 * with it clear, and no EFI signature, the component reports KASLR off from
 * loadflags alone, which is what test_relocatable_nokaslr_is_not_nonrelocatable
 * covers. */
static void test_copied_header_relocatable_is_silent(void) {
  memset(zp, 0, sizeof(zp));
  hdr_copied(zp, 1);
  zp[0x211] = KASLD_BOOT_PARAMS_KASLR_FLAG;
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(!emits_kaslr_off());
  TH_CHECK(strstr(cap, "image_size_max conf=parsed value=0x4000000") != NULL);
  /* The compiled-for address is a build-time field and stated either way. */
  TH_CHECK(strstr(cap, "physical_start conf=parsed value=0x1200000") != NULL);
}

/* The same copied header with the KASLR flag clear, as `nokaslr` leaves it.
 * KASLR is off and that is stated, but the kernel is still relocatable and runs
 * from wherever it was loaded, so nothing may say otherwise. */
static void test_relocatable_nokaslr_is_not_nonrelocatable(void) {
  memset(zp, 0, sizeof(zp));
  hdr_copied(zp, 1);
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(strstr(cap, "phys_kaslr_disabled conf=parsed value=0x1") != NULL);
  TH_CHECK(strstr(cap, "kernel_nonrelocatable") == NULL);
}

/* A header whose magic is present but whose protocol predates the fields:
 * 0x230, 0x234 and 0x260 are other fields' bytes at that version, so none of
 * them is read. */
static void test_old_protocol_reads_no_later_field(void) {
  memset(zp, 0, sizeof(zp));
  memcpy(zp + 0x202, "HdrS", 4);
  put_le(zp + 0x206, 0x0203, 2); /* predates kernel_alignment and the rest */
  zp[0x211] = KASLD_BOOT_PARAMS_KASLR_FLAG;
  put_le(zp + 0x230, 0x200000, 4);
  zp[0x234] = 0;
  put_le(zp + 0x258, 0x1200000, 8);
  put_le(zp + 0x260, 0x4000000, 4);
  stage();
  run_capture(bpfacts_main);

  TH_CHECK(!emits_kaslr_off());
  TH_CHECK(strstr(cap, "phys_kernel_align") == NULL);
  TH_CHECK(strstr(cap, "image_size_min") == NULL);
  TH_CHECK(strstr(cap, "kernel_nonrelocatable") == NULL);
  TH_CHECK(strstr(cap, "physical_start") == NULL);
}

int main(void) {
  th_sysroot_init("boot_params_facts");

  TEST_SUITE("test_boot_params_facts");
  BEGIN_CATEGORY("setup-header validity");
  RUN(test_synthesized_header_states_nothing_build_time);
  RUN(test_synthesized_header_defers_to_the_image);
  RUN(test_synthesized_header_flag_clear_states_kaslr_off);
  RUN(test_efi_flag_clear_does_not_state_kaslr_off);
  RUN(test_efi_non_relocatable_states_kaslr_off);
  RUN(test_copied_header_reports_non_relocatable);
  RUN(test_copied_header_relocatable_is_silent);
  RUN(test_relocatable_nokaslr_is_not_nonrelocatable);
  RUN(test_old_protocol_reads_no_later_field);
  return TEST_DONE();
}

#else /* non-x86 host: boot_params_facts is x86-only (the component #errors)   \
       */
#include "test_harness.h"
int main(void) {
  TEST_SUITE("test_boot_params_facts");
  return TEST_DONE();
}
#endif
