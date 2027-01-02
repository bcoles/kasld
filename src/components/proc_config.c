// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Parse /proc/config.gz for kernel configuration.
//
// Checks for CONFIG_RELOCATABLE, CONFIG_RANDOMIZE_BASE,
// and CONFIG_PAGE_OFFSET (32-bit vmsplit).
//
// Uses zlib for native gzip decompression when available (HAVE_ZLIB),
// otherwise spawns zcat with the open descriptor on its standard input.
//
// Detection component — leaks no randomized (KASLR) address.
//   Purpose: reads /proc/config.gz to determine whether
//   CONFIG_RANDOMIZE_BASE is set (KASLR compiled in) and what the
//   32-bit vmsplit (CONFIG_PAGE_OFFSET) is.
//
// Requires:
// - CONFIG_PROC_FS=y
// - CONFIG_IKCONFIG=y
// - CONFIG_IKCONFIG_PROC=y
// - zlib or zcat utility
//
// References:
// https://lwn.net/Articles/444556/
// https://cateee.net/lkddb/web-lkddb/RANDOMIZE_BASE.html
// https://cateee.net/lkddb/web-lkddb/RELOCATABLE.html
// https://cateee.net/lkddb/web-lkddb/PAGE_OFFSET.html
// ---
// <bcoles@gmail.com>

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/kconfig.h"
#include "include/text_order.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

KASLD_EXPLAIN(
    "Reads /proc/config.gz (requires CONFIG_IKCONFIG_PROC) to determine "
    "whether KASLR is compiled in (CONFIG_RANDOMIZE_BASE) and to extract "
    "layout-constraining config values: the 32-bit user/kernel split "
    "(CONFIG_PAGE_OFFSET), CONFIG_PHYSICAL_START, CONFIG_PHYSICAL_ALIGN, "
    "CONFIG_KASAN, the page size, the arm64 address width, kernel-text "
    "function ordering, and (on s390) "
    "CONFIG_KERNEL_IMAGE_BASE.");

KASLD_META("method:detection\n"
           "phase:inference\n"
           "discloses:virtual\n"
           "source:files\n"
           "config:CONFIG_IKCONFIG_PROC\n");

/* The exit class the last open attempt implies; see kasld_exit_for_errno. */
static int proc_config_exit = KASLD_EXIT_UNAVAILABLE;

/* Decompress /proc/config.gz into a seekable FILE*.
 * Uses zlib where it is linked, otherwise spawns zcat.
 *
 * The file is opened ONCE and thereafter identified only by its descriptor,
 * never by name. That is what keeps the name out of the decompressor: zcat
 * reads standard input when given no file argument, so the child is handed the
 * descriptor and no path at all -- there is no command string, no argument
 * vector, and so nothing to quote. It also collapses the check and the use into
 * one syscall, where a separate access() would leave a window in which the name
 * could come to mean a different file. */
static FILE *open_proc_config(void) {
  FILE *fp;
  char buf[4096];

  kasld_info("checking %s ...", PROC_CONFIG_GZ);

  int fd = kasld_open(PROC_CONFIG_GZ, O_RDONLY);
  if (fd < 0) {
    /* Preserve WHY across the NULL return: a denied config is the target's
     * hardening, an absent one is how it was built. open() reports the same
     * EACCES/EPERM the exit classifier keys on. */
    proc_config_exit = kasld_exit_for_errno();
    kasld_err("could not read %s", PROC_CONFIG_GZ);
    return NULL;
  }

#ifdef HAVE_ZLIB
  /* gzdopen takes ownership of fd: gzclose closes it, and on failure the
   * descriptor is closed below before the spawn path would have used it. */
  gzFile gz = gzdopen(fd, "rb");
  if (gz) {
    fp = tmpfile();
    if (fp) {
      int n;
      while ((n = gzread(gz, buf, sizeof(buf))) > 0)
        fwrite(buf, 1, (size_t)n, fp);
      gzclose(gz);
      rewind(fp);
      return fp;
    }
    gzclose(gz);
    return NULL; /* tmpfile() failed; the descriptor went with gzclose */
  }
  close(fd);
  return NULL; /* zlib is linked, so there is no second decompressor to try */
#else

  /* No zlib (the static cross builds have none: no musl toolchain ships it, so
   * this is the only decompressor there). Spawn zcat directly rather than
   * through a shell -- popen would run /bin/sh, and a shell expands $( ) even
   * inside double quotes, so a resolved path containing one would execute.
   * zcat reads standard input with no file argument, so the child receives the
   * open descriptor and never the name.
   *
   * execvp, not execv: zcat is /bin/zcat on some systems and /usr/bin/zcat on
   * others, and busybox installs it wherever its links live. PATH belongs to
   * the user running kasld, which is the same trust the shell form already
   * assumed. */
  int pipefd[2];
  if (pipe(pipefd) != 0) {
    kasld_errno("pipe");
    close(fd);
    return NULL;
  }

  pid_t pid = fork();
  if (pid < 0) {
    kasld_errno("fork");
    close(pipefd[0]);
    close(pipefd[1]);
    close(fd);
    return NULL;
  }
  if (pid == 0) {
    if (dup2(fd, STDIN_FILENO) < 0 || dup2(pipefd[1], STDOUT_FILENO) < 0)
      _exit(127);
    close(pipefd[0]);
    close(pipefd[1]);
    close(fd);
    /* A modifiable array rather than a cast of the literal: execvp's argv is
     * char *const[], and casting away const on a string literal is the one
     * thing -Wcast-qual is looking for. */
    char zcat[] = "zcat";
    char *const argv[] = {zcat, NULL};
    execvp(zcat, argv);
    _exit(127); /* zcat absent; the empty output below reports it */
  }

  close(pipefd[1]);
  close(fd);
  FILE *proc = fdopen(pipefd[0], "r");
  if (!proc) {
    kasld_errno("fdopen");
    close(pipefd[0]);
    waitpid(pid, NULL, 0);
    return NULL;
  }

  fp = tmpfile();
  if (!fp) {
    kasld_errno("tmpfile");
    fclose(proc);
    waitpid(pid, NULL, 0);
    return NULL;
  }

  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), proc)) > 0)
    fwrite(buf, 1, n, fp);
  fclose(proc);

  /* Reap before judging the output. The empty-output test below stays the
   * arbiter -- a child that emitted a whole config and then exited non-zero
   * has still done the job -- but where there is nothing to show, the status
   * separates "zcat is not installed" (127 from the failed exec) from "the
   * file was not gzip". */
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
    ;

  fseek(fp, 0, SEEK_END);
  if (ftell(fp) <= 0) {
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
      kasld_err("zcat not found; cannot decompress %s", PROC_CONFIG_GZ);
    else
      kasld_err("failed to decompress %s", PROC_CONFIG_GZ);
    fclose(fp);
    return NULL;
  }
  rewind(fp);

  return fp;
#endif
}

/* CONFIG_RANDOMIZE_BASE, answered in both directions from one read.
 *
 * kconfig_has_kaslr is a tri-state and each answer says something different, so
 * none of them is the absence of another. 0 is the option explicitly unset: the
 * binary was built without KASLR support entirely, so both placements use
 * compile-time defaults, and virt_kaslr_disabled_pin / phys_kaslr_disabled_pin
 * each gate by its arch macro plus window-containment to decide whether to pin.
 * 1 is worth stating in its own right: the option selects compile-time sizes
 * that hold whether or not the randomizer ran this boot, which is what
 * module_base_execmem_window needs in order to know where the module region
 * begins. -1 is a truncated read and asserts nothing. */
static void emit_randomize_base(FILE *fp) {
  kasld_info("checking for CONFIG_RANDOMIZE_BASE ...");
  switch (kconfig_has_kaslr(fp)) {
  case 0:
    kasld_info(
        "Kernel appears to have been compiled without CONFIG_RANDOMIZE_BASE"
        " (KASLR not compiled in)");
    kasld_emit_scalar(SF_VIRT_KASLR_DISABLED, 1, CONF_PARSED);
    kasld_emit_scalar(SF_PHYS_KASLR_DISABLED, 1, CONF_PARSED);
    break;
  case 1:
    kasld_info("CONFIG_RANDOMIZE_BASE=y (KASLR compiled in)");
    kasld_emit_scalar(SF_KASLR_COMPILED_IN, 1, CONF_PARSED);
    break;
  default:
    break;
  }
}

/* State everything the config says. This is the running kernel's own, so all of
 * it is proven. */
static void state_config(FILE *fp) {
#if PAGE_OFFSET_FROM_CONFIG
  /* Detect PAGE_OFFSET (32-bit vmsplit). CONFIG_PAGE_OFFSET equals the runtime
   * page_offset only on PAGE_OFFSET_FROM_CONFIG arches (x86_32, arm32, ppc32);
   * pinning Q_PAGE_OFFSET to it via page_offset_from_landmark's C_EQUALS would
   * exclude the truth on arches whose CONFIG_PAGE_OFFSET differs from the
   * running base.
   * (The properly gated scalar path is SF_VIRT_CONFIG_PAGE_OFFSET ->
   * page_offset_from_config.) */
  unsigned long virt_page_offset = get_kconfig_page_offset(fp);
  if (virt_page_offset) {
    kasld_found("CONFIG_PAGE_OFFSET: %#lx", virt_page_offset);
    kasld_result_base(KASLD_TYPE_VIRT, REGION_PAGE_OFFSET, virt_page_offset,
                      NULL, CONF_PARSED);
  }
#endif

  /* The two facts bootconfig_facts states from a config on disk, which proves
   * nothing beside this one. Stated on every architecture, as there: the
   * consuming rule gates. */
  unsigned long v;
  if ((v = kconfig_get_ulong(fp, "CONFIG_RANDOMIZE_BASE_MAX_OFFSET=")))
    kasld_emit_scalar(SF_VIRT_RANDOMIZE_MAX_OFFSET, v, CONF_PARSED);
  if ((v = kconfig_get_ulong(fp, "CONFIG_PAGE_OFFSET=")))
    kasld_emit_scalar(SF_VIRT_CONFIG_PAGE_OFFSET, v, CONF_PARSED);

  /* CONFIG_PHYSICAL_START (x86 LOAD_PHYSICAL_ADDR) — see boot_config.c. */
  unsigned long phys_start = get_kconfig_physical_start(fp);
  if (phys_start) {
    kasld_info("CONFIG_PHYSICAL_START: %#lx", phys_start);
    kasld_emit_scalar(SF_PHYSICAL_START, phys_start, CONF_PARSED);
  }

  /* CONFIG_PHYSICAL_ALIGN — KASLR slot granularity (x86). See boot_config.c.
   * Fallback for systems where /sys/kernel/boot_params/data is unreadable.  */
  unsigned long phys_align = get_kconfig_physical_align(fp);
  if (phys_align) {
    kasld_info("CONFIG_PHYSICAL_ALIGN: %#lx", phys_align);
    kasld_emit_scalar(SF_PHYS_KERNEL_ALIGN, phys_align, CONF_PARSED);
  }

  /* The address a powerpc or mips kernel is linked at, which is what its slide
   * is measured from. */
  unsigned long link_base = kconfig_link_base(fp);
  if (link_base) {
    kasld_info("kernel linked at: %#lx", link_base);
    kasld_emit_scalar(SF_VIRT_LINK_BASE, link_base, CONF_PARSED);
  }

  /* TEXT_OFFSET — how far above KIMAGE_VADDR an arm64 kernel is linked. */
  unsigned long text_offset;
  if (kconfig_arm64_text_offset(fp, &text_offset)) {
    kasld_info("arm64 TEXT_OFFSET: %#lx", text_offset);
    kasld_emit_scalar(SF_TEXT_OFFSET, text_offset, CONF_PARSED);
  }

  unsigned long page_size = kconfig_page_size(fp);
  if (page_size) {
    kasld_info("page size: %lu", page_size);
    kasld_emit_scalar(SF_PAGE_SIZE, page_size, CONF_PARSED);
  }

  unsigned long arm64_va_bits = kconfig_arm64_va_bits(fp);
  if (arm64_va_bits) {
    kasld_info("CONFIG_ARM64_VA_BITS: %lu", arm64_va_bits);
    kasld_emit_scalar(SF_VIRT_ADDR_BITS, arm64_va_bits, CONF_PARSED);
  }

  /* A riscv64 kernel without CONFIG_PAGE_OFFSET has its direct map at one of
   * the bases used since the option went. */
  if (kconfig_riscv64_no_page_offset(fp)) {
    kasld_info("riscv64 config without CONFIG_PAGE_OFFSET");
    kasld_emit_scalar(SF_CONFIG_NO_PAGE_OFFSET, 1, CONF_PARSED);
  }

  /* An arm64 kernel that offers 52-bit addresses, chosen or not, has its direct
   * map at the bottom of the kernel's half. */
  if (kconfig_bool(fp, "CONFIG_ARM64_VA_BITS_52") >= 0) {
    kasld_info("arm64 config names CONFIG_ARM64_VA_BITS_52");
    kasld_emit_scalar(SF_CONFIG_NAMES_VA_BITS_52, 1, CONF_PARSED);
  }

  /* An s390 kernel that could move its identity mapping and was not built to
   * keeps it at 0. */
  if (kconfig_bool(fp, "CONFIG_RANDOMIZE_IDENTITY_BASE") == 0) {
    kasld_info("s390 identity mapping starts at 0");
    kasld_emit_scalar(SF_VIRT_CONFIG_PAGE_OFFSET, 0, CONF_PARSED);
  }

  emit_randomize_base(fp);

  /* CONFIG_KASAN=y forces the direct-map randomization off at runtime —
   * kaslr_memory_enabled() = kaslr_enabled() && !IS_ENABLED(CONFIG_KASAN) —
   * so page_offset / vmalloc / vmemmap stay at their compile-time defaults even
   * when CONFIG_RANDOMIZE_MEMORY=y. Consumed by directmap_kaslr_disabled_pin
   * (x86_64). The fact is arch-neutral; the rule gates on the arch. */
  /* Emitted either way, not only when set. A consumer asking "is the stack
   * size the small one?" needs the negative as an answer, and a config this
   * component could read is entitled to give it; consumers that only act on a
   * positive already test the value. CONFIG_KMSAN sizes the same stacks on
   * s390 and is read beside it. */
  {
    int kasan = is_kconfig_set(fp, "CONFIG_KASAN") ? 1 : 0;
    int kmsan = is_kconfig_set(fp, "CONFIG_KMSAN") ? 1 : 0;
    if (kasan)
      kasld_info("CONFIG_KASAN=y");
    if (kmsan)
      kasld_info("CONFIG_KMSAN=y");
    kasld_emit_scalar(SF_KASAN_ENABLED, (unsigned long)kasan, CONF_PARSED);
    kasld_emit_scalar(SF_KMSAN_ENABLED, (unsigned long)kmsan, CONF_PARSED);
  }

  /* Kernel-text function ordering (canonical / static-reorder / FG-KASLR) —
   * gates whether a generic System.map can resolve symbols. See text_order.h.
   */
  emit_text_order_from_kconfig(fp, CONF_PARSED);

  /* s390 image-base layout discriminator. On an s390 config (CONFIG_S390=y),
   * the presence/absence of CONFIG_KERNEL_IMAGE_BASE distinguishes the modern
   * high separate-kernel-mapping layout (value > 0 → relocation floor) from the
   * pre-v6.10 identity-mapped layout (knob absent → kernel text in low RAM,
   * emitted as value 0). s390_image_base_from_config consumes this to recover a
   * tight image-base window without trusting version numbers. */
  unsigned long s390_image_base;
  if (kconfig_s390_image_base(fp, &s390_image_base)) {
    kasld_info("CONFIG_KERNEL_IMAGE_BASE: %#lx%s", s390_image_base,
               s390_image_base ? "" : " (absent: identity-mapped layout)");
    kasld_emit_scalar(SF_VIRT_KERNEL_IMAGE_BASE, s390_image_base, CONF_PARSED);
  }
}

int main(void) {
  FILE *fp = open_proc_config();
  if (!fp)
    return proc_config_exit;
  state_config(fp);
  fclose(fp);
  return 0;
}
