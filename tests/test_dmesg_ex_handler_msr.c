// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Tests for dmesg_ex_handler_msr. The component is #included with its main
// renamed and driven over a staged KASLD_SYSROOT /var/log/dmesg.
//
// The message prints the address of the faulting instruction with the symbol
// the kernel resolved it to. An instruction of a module faults the same way, in
// a line that differs only by the module's name, and its address can lie in the
// text window. The tests pin that the address is stated as the image's only
// where the kernel named a symbol of the image.
//
// The component builds on x86 alone, so the suite is empty elsewhere.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

#if defined(__x86_64__) || defined(__i386__)

int dmesg_ex_handler_msr_main(void);
#define main dmesg_ex_handler_msr_main
#include "../src/components/dmesg_ex_handler_msr.c"
#undef main

#include "test_component.h"
#include "test_harness.h"
#include "test_sysroot.h"

#include <stdio.h>
#include <string.h>

/* An address in the image, below any module. */
#define IMAGE_ADDR ((unsigned long)KERNEL_VIRT_TEXT_DEFAULT + 0x12340ul)

/* An address inside both the text window and the module region. */
#if defined(__x86_64__)
#define MODULE_ADDR 0xffffffffa0123450ul
#else
#define MODULE_ADDR 0xe0923450ul
#endif

/* What an address without a symbol is stated as, where the image is and where
 * modules can be. On x86_32 that is all but the lowest 8 MiB of the text
 * window. */
#if defined(__x86_64__)
#define UNNAMED_IMAGE "V kernel_text "
#else
#define UNNAMED_IMAGE "V kernel_text_band "
#endif

#define RDMSR "unchecked MSR access error: RDMSR from 0x852 at rIP: "
#define WRMSR                                                                  \
  "unchecked MSR access error: WRMSR to 0x79 (tried to write "                 \
  "0x0000000000000001) at rIP: "

static char log_text[2048];

static void log_clear(void) { log_text[0] = '\0'; }

/* Append one line: `head`, the address, then the symbol field as printed. */
static void log_line(const char *head, unsigned long addr, const char *field) {
  size_t n = strlen(log_text);
  snprintf(log_text + n, sizeof(log_text) - n, "[    0.133554] %s0x%lx%s\n",
           head, addr, field);
}

static int run_log(void) {
  int rc;
  th_sysroot_write("/var/log/dmesg", log_text);
  TH_RUN_COMPONENT(rc, dmesg_ex_handler_msr_main());
  return rc;
}

/* Run the component over a single line. */
static int run_line(const char *head, unsigned long addr, const char *field) {
  log_clear();
  log_line(head, addr, field);
  return run_log();
}

/* --- symbols of the image ------------------------------------------------ */

static void test_helper_is_named(void) {
  TH_CHECK(run_line(RDMSR, IMAGE_ADDR, " (native_read_msr+0x7/0x40)") == 0);
  TH_CHECK(strstr(th_cap, "V kernel_text:native_read_msr ") != NULL);
  TH_CHECK(th_cap_field_is("sample", IMAGE_ADDR));

  TH_CHECK(run_line(WRMSR, IMAGE_ADDR, " (native_write_msr+0x4/0x30)") == 0);
  TH_CHECK(strstr(th_cap, "V kernel_text:native_write_msr ") != NULL);
  TH_CHECK(th_cap_field_is("sample", IMAGE_ADDR));
}

/* Inlined into another function, the access faults under that one's name. */
static void test_other_function_is_unnamed_text(void) {
  static const char *const fields[] = {" (init_intel+0x1a2/0x330)",
                                       " (native_read_msr_safe+0x7/0x40)"};
  for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
    TH_CHECK(run_line(RDMSR, IMAGE_ADDR, fields[i]) == 0);
    TH_CHECK(strstr(th_cap, "V kernel_text ") != NULL);
    TH_CHECK(th_cap_field_is("sample", IMAGE_ADDR));
  }
}

/* The image's symbol places the address wherever in the window it lies. */
static void test_image_symbol_in_the_shared_range(void) {
  run_line(RDMSR, MODULE_ADDR, " (init_intel+0x1a2/0x330)");
  TH_CHECK(strstr(th_cap, "V kernel_text ") != NULL);
  TH_CHECK(th_cap_field_is("sample", MODULE_ADDR));
}

static void test_mce_message(void) {
  run_line("mce: MSR access error: RDMSR from 0x17a at rIP: ", IMAGE_ADDR,
           " (native_read_msr+0x7/0x40)");
  TH_CHECK(strstr(th_cap, "V kernel_text:native_read_msr ") != NULL);
}

static void test_address_outside_the_window(void) {
  TH_CHECK(run_line(RDMSR, 0x1000, " (native_read_msr+0x7/0x40)") == 0);
  TH_CHECK(th_cap[0] == '\0');
}

/* --- symbols of a module -------------------------------------------------- */

static void test_module_function_is_not_text(void) {
  TH_CHECK(run_line(RDMSR, MODULE_ADDR, " (probe+0x1a/0x90 [some_driver])") ==
           0);
  TH_CHECK(strstr(th_cap, "V module ") != NULL);
  TH_CHECK(th_cap_field_is("sample", MODULE_ADDR));
  TH_CHECK(strstr(th_cap, "kernel_text") == NULL);
}

/* A module's own copy of the helper has the helper's name. */
static void test_module_copy_of_the_helper(void) {
  static const char *const fields[] = {
      " (native_read_msr+0x7/0x40 [some_driver])",
      " (native_write_msr+0x4/0x30 [some_driver])",
      " (native_read_msr [some_driver])"};
  for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
    run_line(RDMSR, MODULE_ADDR, fields[i]);
    TH_CHECK(strstr(th_cap, "V module ") != NULL);
    TH_CHECK(strstr(th_cap, "kernel_text") == NULL);
    TH_CHECK(strstr(th_cap, "native_") == NULL);
    TH_CHECK(strstr(th_cap, "pos=base") == NULL);
  }
}

static void test_module_symbol_outside_the_module_region(void) {
  run_line(RDMSR, 0x1000, " (probe+0x1a/0x90 [some_driver])");
  TH_CHECK(th_cap[0] == '\0');
}

/* --- no symbol ------------------------------------------------------------ */

/* Without a symbol table the field repeats the address. A field cut short may
 * have lost a module's name, so it counts as none. */
static void test_unnamed_address(void) {
  char raw[64];

  snprintf(raw, sizeof(raw), " (0x%lx)", IMAGE_ADDR);
  const char *const image[] = {raw, "", " (native_read_msr+0x7/0x40"};
  for (size_t i = 0; i < ARRAY_SIZE(image); i++) {
    run_line(RDMSR, IMAGE_ADDR, image[i]);
    TH_CHECK(strstr(th_cap, UNNAMED_IMAGE) != NULL);
    TH_CHECK(th_cap_field_is("sample", IMAGE_ADDR));
  }

  snprintf(raw, sizeof(raw), " (0x%lx)", MODULE_ADDR);
  run_line(RDMSR, MODULE_ADDR, raw);
  TH_CHECK(strstr(th_cap, "V kernel_text_band ") != NULL);
  TH_CHECK(th_cap_field_is("sample", MODULE_ADDR));

  run_line(RDMSR, 0x1000, " (0x1000)");
  TH_CHECK(th_cap[0] == '\0');
}

/* --- several messages ----------------------------------------------------- */

static void test_lowest_of_each_kind(void) {
  log_clear();
  log_line(RDMSR, IMAGE_ADDR + 0x2000, " (native_read_msr+0x7/0x40)");
  log_line(WRMSR, IMAGE_ADDR + 0x1000, " (native_write_msr+0x4/0x30)");
  log_line(RDMSR, MODULE_ADDR + 0x2000, " (probe+0x1a/0x90 [some_driver])");
  log_line(WRMSR, MODULE_ADDR + 0x1000, " (probe+0x2a/0x90 [some_driver])");
  TH_CHECK(run_log() == 0);
  TH_CHECK(th_cap_count("sample=") == 2);
  TH_CHECK(strstr(th_cap, "V kernel_text:native_write_msr ") != NULL);
  TH_CHECK(th_cap_field_is("sample", IMAGE_ADDR + 0x1000));
  TH_CHECK(strstr(th_cap, "V module ") != NULL);
  TH_CHECK(th_cap_field_is("sample", MODULE_ADDR + 0x1000));
}

static void test_log_without_the_message(void) {
  snprintf(log_text, sizeof(log_text), "[    0.000000] Linux version\n");
  TH_CHECK(run_log() == 0);
  TH_CHECK(th_cap[0] == '\0');
}

/* --- the offset table ----------------------------------------------------- */

/* The helper's offset within the line is taken off before the table's. */
static void test_symbol_field_is_read(void) {
  int idx;
  unsigned long woff;
  TH_CHECK(rip_owner(" (native_read_msr+0x7/0x40)", &idx, &woff) == RIP_IMAGE);
  TH_CHECK(idx == 0 && woff == 0x7);
  TH_CHECK(rip_owner(" (native_write_msr+0x14/0x30)", &idx, &woff) ==
           RIP_IMAGE);
  TH_CHECK(idx == 1 && woff == 0x14);
  TH_CHECK(rip_owner(" (native_write_msr)", &idx, &woff) == RIP_IMAGE);
  TH_CHECK(idx == 1 && woff == 0);
  TH_CHECK(rip_owner(" (init_intel+0x1a2/0x330)", &idx, &woff) == RIP_IMAGE);
  TH_CHECK(idx == -1);
  TH_CHECK(rip_owner(" (native_read_msr+0x7/0x40 [m])", &idx, &woff) ==
           RIP_MODULE);
  TH_CHECK(idx == -1);
}

int main(void) {
  th_sysroot_init("dmesg_ex_handler_msr");

  TEST_SUITE("test_dmesg_ex_handler_msr");
  BEGIN_CATEGORY("symbols of the image");
  RUN(test_helper_is_named);
  RUN(test_other_function_is_unnamed_text);
  RUN(test_image_symbol_in_the_shared_range);
  RUN(test_mce_message);
  RUN(test_address_outside_the_window);
  BEGIN_CATEGORY("symbols of a module");
  RUN(test_module_function_is_not_text);
  RUN(test_module_copy_of_the_helper);
  RUN(test_module_symbol_outside_the_module_region);
  BEGIN_CATEGORY("no symbol");
  RUN(test_unnamed_address);
  BEGIN_CATEGORY("reading the log");
  RUN(test_lowest_of_each_kind);
  RUN(test_log_without_the_message);
  RUN(test_symbol_field_is_read);
  return TEST_DONE();
}

#else

#include "test_harness.h"

int main(void) {
  TEST_SUITE("test_dmesg_ex_handler_msr");
  return TEST_DONE();
}

#endif
