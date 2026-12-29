// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Block-parser tests for dmesg_backtrace. The component is #included with its
// main renamed and driven over a staged KASLD_SYSROOT /var/log/dmesg, so the
// whole ordered single pass runs — header-context tracking, CR3 attribution,
// and direct-map extraction — against hand-built oops dumps.
//
// The behaviour under test: the x86 CR3 page-table base is tagged by the
// faulting task's context. The idle task's CR3 is swapper_pg_dir (kernel .bss)
// -> REGION_KERNEL_BSS; any other task's CR3 is a process page table in DRAM
// -> REGION_RAM. The header is matched across every format the kernel has
// printed, each CR3 is attributed to its own dump, and a missing header
// degrades to the conservative REGION_RAM.
//
// A call-trace frame is an address in the image only where the kernel resolved
// it to one of its own symbols. The frames here use two addresses in this
// build's text window, so everything that must be ignored would pass the
// window.
// ---
// <bcoles@gmail.com>
#define _GNU_SOURCE

int dmesg_backtrace_main(void);
#define main dmesg_backtrace_main
#include "../src/components/dmesg_backtrace.c"
#undef main

#include "test_harness.h"
#include "test_sysroot.h"

#include <assert.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static char cap[8192];

/* Write `text` as the sysroot's /var/log/dmesg (the source the component reads
 * under KASLD_SYSROOT). One root for the whole suite — kasld_sysroot() caches
 * the path, but the file content is re-read each run, so rewriting it per case
 * works. */
static void stage_dmesg(const char *text) {
  th_sysroot_write("/var/log/dmesg", text);
}

/* Run the component, capturing its stdout (the wire channel) into `cap`;
 * the stderr diagnostics are silenced. */
static void run_capture(void) {
  fflush(stdout);
  char tmpl[] = "/tmp/kasld_bt_capXXXXXX";
  int fd = mkstemp(tmpl);
  TH_CHECK(fd >= 0);
  int saved = dup(1);
  dup2(fd, 1);
  fflush(stderr);
  int saved_err = dup(2);
  int devnull = open("/dev/null", O_WRONLY);
  if (devnull >= 0)
    dup2(devnull, 2);

  dmesg_backtrace_main();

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

/* The trigger case: a user-process (PID 633) WARNING. CR3 is the task PGD ->
 * REGION_RAM (not a false KERNEL_BSS); the RBX value is direct-map. */
static void test_user_cr3_is_ram_plus_directmap(void) {
  stage_dmesg(
      "kernel: CPU: 3 PID: 633 Comm: plymouthd Tainted: G OE 6.8.0-110\n"
      "kernel: RAX: ffff8d5ec9169ec0 RBX: ffff8d5ec397b000 RCX: 0\n"
      "kernel: CR2: 000079fac44400d0 CR3: 0000000053e3c000 CR4: 0\n");
  run_capture();
  TH_CHECK(strstr(cap, "P ram:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x53e3c000") != NULL);
  TH_CHECK(strstr(cap, "kernel_bss") == NULL);
#if defined(__x86_64__)
  /* The registers are x86_64's, and so is the window their values lie in. */
  TH_CHECK(strstr(cap, "V directmap") != NULL);
  TH_CHECK(strstr(cap, "sample=0xffff8d5ec397b000") != NULL);
  /* A register value is only a heuristic direct-map witness (it may be a
   * non-pointer below the randomized page_offset_base); it must stay
   * sub-floor so it cannot forge a guaranteed page_offset ceiling. */
  TH_CHECK(strstr(cap, "directmap pos=interior conf=heuristic") != NULL);
#else
  TH_CHECK(strstr(cap, "directmap") == NULL);
#endif
}

/* A page table above 4 GiB, as a 64-bit kernel prints it. A 32-bit build cannot
 * hold the address and states nothing, not its low half. */
static void test_cr3_wider_than_the_word_is_not_stated(void) {
  stage_dmesg("kernel: CPU: 3 PID: 633 Comm: plymouthd Tainted: G OE\n"
              "kernel: CR2: 0 CR3: 0000000253e3c000 CR4: 0\n");
  run_capture();
#if __SIZEOF_LONG__ >= 8
  TH_CHECK(strstr(cap, "P ram:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x253e3c000") != NULL);
#else
  TH_CHECK(strstr(cap, "cr3") == NULL);
#endif
}

/* Idle task (PID 0 / swapper): CR3 == swapper_pg_dir, in .bss. */
static void test_swapper_cr3_is_bss(void) {
  stage_dmesg("kernel: CPU: 0 PID: 0 Comm: swapper/0 Not tainted 6.8.0\n"
              "kernel: CR2: 0 CR3: 0000000041e0a000 CR4: 0\n");
  run_capture();
  TH_CHECK(strstr(cap, "P kernel_bss:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x41e0a000") != NULL);
}

/* v6.11+ header inserts a UID field before PID; token match must still work. */
static void test_uid_field_format_user(void) {
  stage_dmesg("kernel: CPU: 1 UID: 1000 PID: 990 Comm: firefox Tainted: G\n"
              "kernel: CR2: 0 CR3: 0000000088a14000 CR4: 0\n");
  run_capture();
  TH_CHECK(strstr(cap, "P ram:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x88a14000") != NULL);
}

/* Pre-~v3.9 lowercase "Pid: N, comm: name" header; idle task. */
static void test_ancient_lowercase_header_swapper(void) {
  stage_dmesg("kernel: Pid: 0, comm: swapper Not tainted 3.2.0\n"
              "kernel: CR2: 0 CR3: 0000000001c0b000 CR4: 0\n");
  run_capture();
  TH_CHECK(strstr(cap, "P kernel_bss:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x1c0b000") != NULL);
}

/* Two dumps in one log: the lower CR3 belongs to the user dump and must be
 * attributed to it (REGION_RAM), not to the earlier swapper dump. */
static void test_multi_dump_association(void) {
  stage_dmesg("kernel: CPU: 0 PID: 0 Comm: swapper/0 Not tainted\n"
              "kernel: CR3: 0000000099999000 CR4: 0\n"
              "kernel: CPU: 2 PID: 700 Comm: bash Tainted: G\n"
              "kernel: CR3: 0000000011111000 CR4: 0\n");
  run_capture();
  /* lowest CR3 (0x11111000) is the bash dump -> RAM */
  TH_CHECK(strstr(cap, "P ram:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x11111000") != NULL);
  TH_CHECK(strstr(cap, "kernel_bss") == NULL);
}

/* A CR3 whose dump header was evicted from the ring buffer must not inherit a
 * stale context — it degrades to the conservative REGION_RAM. */
static void test_evicted_header_is_conservative(void) {
  stage_dmesg("kernel: RAX: ffff8d00 RBX: ffff8d01\n"
              "kernel: CR2: 0 CR3: 0000000042042000 CR4: 0\n");
  run_capture();
  TH_CHECK(strstr(cap, "P ram:cr3") != NULL);
  TH_CHECK(strstr(cap, "sample=0x42042000") != NULL);
  TH_CHECK(strstr(cap, "kernel_bss") == NULL);
}

/* Two addresses the text window admits. LOW stands for whatever is not the
 * image's: taken for text, it would be the lowest and so the one stated. */
#define LOW ((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x100000ul)
#define HIGH ((unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + 0x200000ul)

/* Stage `text` with '@' standing for LOW and '#' for HIGH, each padded to the
 * width of a pointer, and run the component over it. */
static void run_frames(const char *text) {
  char out[2048];
  size_t n = 0;
  for (; *text; text++) {
    TH_CHECK(n + 32 < sizeof(out));
    if (*text == '@' || *text == '#')
      n += (size_t)snprintf(out + n, sizeof(out) - n, "%0*lx",
                            (int)(2 * sizeof(void *)),
                            *text == '@' ? LOW : HIGH);
    else
      out[n++] = *text;
  }
  out[n] = '\0';
  stage_dmesg(out);
  run_capture();
}

/* True if the run stated `addr` as `region`, and as nothing else. */
static int stated(enum kasld_region region, unsigned long addr) {
  char want[128];
  const char *v = strstr(cap, "V ");
  snprintf(want, sizeof(want), "V %s pos=interior conf=parsed sample=0x%lx",
           kasld_region_wire(region), addr);
  return v && strncmp(v, want, strlen(want)) == 0 && !strstr(v + 2, "V ");
}

static int stated_nothing(void) { return strstr(cap, "V ") == NULL; }

/* Every form a frame takes, and every prefix a log line has. */
static void test_frame_naming_a_kernel_function_is_text(void) {
  static const char *const frames[] = {
      "[   12.345682]  [<#>] schedule+0x5a/0x78 \n",
      "[   12.345682] ([<#>] schedule+0x5a/0x78)\n",
      "[   12.345682]  [<#>] ? schedule+0x5a/0x78\n",
      "[   12.345682]  <IRQ>  [<#>] ? schedule+0x5a/0x78\n",
      "[   12.345682] RIP: 0010:[<#>]  [<#>] schedule+0x5a/0x78\n",
      "[   12.345682] [<#>] (show_stack) from [<#>] (schedule+0x5a/0x78)\n",
      "[   12.345682][  T633] [<#>] schedule+0x5a/0x78\n",
      "[   12.345682] kernel: [<#>] schedule+0x5a/0x78\n",
      "<4>[<#>] schedule+0x5a/0x78\n",
      "[<#>] schedule+0x5a/0x78\n",
  };
  for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
    run_frames(frames[i]);
    TH_CHECK(stated(REGION_KERNEL_TEXT, HIGH));
  }
}

/* Only the bracketed address counts. The time stamp, the offsets and the
 * letters of the name are hex digits too, and s390's window admits them all. */
static void test_rest_of_a_frame_is_not_an_address(void) {
  run_frames("[   12.345682]  [<#>] do_add_dead+0xbeef/0xcafe \n");
  TH_CHECK(stated(REGION_KERNEL_TEXT, HIGH));
}

static void test_lowest_frame_is_stated(void) {
  static const char *const traces[] = {
      "[    1.0] [<#>] schedule+0x5a/0x78\n"
      "[    1.0] [<@>] do_idle+0x1/0x20\n"
      "[    1.0] [<#>] kthread+0x5a/0x78\n",
      /* An arm32 line holds two frames. */
      "[    1.0] [<@>] (show_stack) from [<#>] (schedule+0x5a/0x78)\n",
      "[    1.0] [<#>] (show_stack) from [<@>] (schedule+0x5a/0x78)\n",
  };
  for (size_t i = 0; i < sizeof(traces) / sizeof(traces[0]); i++) {
    run_frames(traces[i]);
    TH_CHECK(stated(REGION_KERNEL_TEXT, LOW));
  }
}

/* A module or a BPF program is not in the image. */
static void test_frame_outside_the_image_is_not_text(void) {
  static const char *const frames[] = {
      "[    1.0]  [<@>] ext4_sync+0x5a/0x78 [ext4]\n",
      "[    1.0] ([<@>] ext4_sync+0x5a/0x78 [ext4])\n",
      "[    1.0]  [<@>] ext4_sync+0x5a/0x78 [ext4 0123456789abcdef]\n",
      "[    1.0] [<@>] (ext4_sync [ext4]) from [<@>] (jbd+0x4/0x8 [jbd2])\n",
      "[    1.0]  [<@>] bpf_prog_6deef7357e7b4530+0x5a/0x78\n",
      "[    1.0]  [<@>] bpf_trampoline_6442464751+0x5a/0x78\n",
  };
  for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
    char both[256];
    run_frames(frames[i]);
    TH_CHECK(stated_nothing());
    /* Nor does it displace the kernel's own frame. */
    snprintf(both, sizeof(both), "%s[    1.0]  [<#>] schedule+0x5a/0x78\n",
             frames[i]);
    run_frames(both);
    TH_CHECK(stated(REGION_KERNEL_TEXT, HIGH));
  }
}

/* Reports that share the brackets and print something else in them: a hashed
 * pointer, a hypervisor's address, a register, a user address, nothing. */
static void test_other_bracketed_values_are_not_frames(void) {
  static const char *const lines[] = {
      "[    1.0] do not call blocking ops when !TASK_RUNNING; "
      "state=1 set at [<@>] prepare_to_wait+0x5a/0x78\n",
      "[    1.0] [<@>] usb_hcd_irq\n",
      "[    1.0] [<@>] irq_default_primary_handler threaded [<@>] ata_irq\n",
      "[    1.0] [<@>] usb_hcd_irq [usbcore]\n",
      "[    1.0] [<@>] usb_hcd_irq schedule+0x5a/0x78\n",
#if VIRT_TEXT_PLAUSIBLE_MIN
      /* A frame, but no address the kernel's text can have. */
      "[    1.0]  [<10>] schedule+0x5a/0x78\n",
#endif
      "[    1.0] kvm [12]:  [<@>] __kvm_nvhe_hyp_panic+0x5a/0x78\n",
      "[    1.0] pc : [<@>]    lr : [<@>]    psr: 60000013\n",
      "[    1.0]  [<@>] libc.so.6[52b2c2,3ff8cf00000+1c5000]\n",
      "[    1.0]  [<@> schedule+0x5a/0x78\n",
      "[    1.0]  [<@>]\n",
      "[    1.0]  [<@>",
      "[    1.0]  [<",
  };
  for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
    run_frames(lines[i]);
    TH_CHECK(stated_nothing());
  }
}

/* A kernel without a symbol table repeats the address where the name goes. It
 * may be a module's, so it is the image's only where the window says so. */
static void test_frame_without_a_name(void) {
  run_frames("[    1.0]  [<#>] 0x#\n[    1.0]  [<@>] 0x@\n");
#if VIRT_TEXT_PLAUSIBLE_MIN
  TH_CHECK(stated(kasld_addr_classify(LOW), LOW));
#else
  /* Any small number and any user address is in this window. */
  TH_CHECK(stated_nothing());
#endif

  /* A kernel that names its frames leaves only foreign ones unnamed. */
  run_frames("[    1.0]  [<#>] schedule+0x5a/0x78\n[    1.0]  [<@>] 0x@\n");
  TH_CHECK(stated(REGION_KERNEL_TEXT, HIGH));
  run_frames("[    1.0]  [<@>] ext4_sync+0x5a/0x78 [ext4]\n"
             "[    1.0]  [<#>] 0x#\n");
  TH_CHECK(stated_nothing());

  /* An interrupt handler: the first is hashed, the second is not. */
  run_frames("[    1.0] [<@>] 0x#\n");
  TH_CHECK(stated_nothing());
}

#if __SIZEOF_LONG__ >= 8
/* LoongArch prints raw pc/ra kernel-text registers; parse_loongarch_pc_ra reads
 * them positionally from the "pc <hex> ra <hex> tp <hex> sp <hex>" line. The
 * emit path is arch-gated to LoongArch, but the parser runs on any 64-bit
 * build. */
static void test_loongarch_pc_ra_parse(void) {
  unsigned long pc = 1, ra = 1;
  parse_loongarch_pc_ra("[ 1.234] kernel: pc 9000000012345678 "
                        "ra 9000000087654321 tp 9000000000abcdef "
                        "sp 9000000000fedcba",
                        &pc, &ra);
  TH_CHECK(pc == 0x9000000012345678UL);
  TH_CHECK(ra == 0x9000000087654321UL);

  /* No register line → both cleared. */
  pc = ra = 7;
  parse_loongarch_pc_ra("not a register dump line", &pc, &ra);
  TH_CHECK(pc == 0 && ra == 0);
}
#endif

int main(void) {
  th_sysroot_init("dmesg_backtrace");

  TEST_SUITE("test_dmesg_backtrace");
  BEGIN_CATEGORY("oops block parser + CR3 context tag");
  RUN(test_user_cr3_is_ram_plus_directmap);
  RUN(test_cr3_wider_than_the_word_is_not_stated);
  RUN(test_swapper_cr3_is_bss);
  RUN(test_uid_field_format_user);
  RUN(test_ancient_lowercase_header_swapper);
  RUN(test_multi_dump_association);
  RUN(test_evicted_header_is_conservative);
  BEGIN_CATEGORY("call-trace frames");
  RUN(test_frame_naming_a_kernel_function_is_text);
  RUN(test_rest_of_a_frame_is_not_an_address);
  RUN(test_lowest_frame_is_stated);
  RUN(test_frame_outside_the_image_is_not_text);
  RUN(test_other_bracketed_values_are_not_frames);
  RUN(test_frame_without_a_name);
  BEGIN_CATEGORY("register dumps");
#if __SIZEOF_LONG__ >= 8
  RUN(test_loongarch_pc_ra_parse);
#endif
  return TEST_DONE();
}
