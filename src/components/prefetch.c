// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Prefetch side-channel KASLR bypass.
//
// Technique by Daniel Gruss, Clémentine Maurice, Anders Fogh, Moritz Lipp,
// and Stefan Mangard, presented at USENIX Security 2016:
// "Prefetch Side-Channel Attacks: Bypassing SMAP and KASLR"
//
// The x86 prefetch instructions (prefetchnta, prefetcht2, ...) trigger
// address translation but do not raise faults on inaccessible memory.
// Their execution time varies depending on whether the target virtual
// address has a valid mapping in the page table hierarchy.
//
// Timing prefetch across every possible KASLR slot identifies
// where the kernel text is mapped, defeating KASLR from userspace.
//
// On x86_64 with the default 2 MiB alignment there are 512 candidate
// positions in the 1 GiB window [0xffffffff80000000, 0xffffffffc0000000).
// The technique completes in under a second.
//
// Requires KPTI to be disabled to work, because KPTI unmaps kernel pages
// from userspace page tables, eliminating the timing differential. The
// kernel auto-disables KPTI on CPUs that are not vulnerable to Meltdown
// (CVE-2017-5754): all AMD CPUs, and Intel CPUs from ~2019 onward (Ice
// Lake and later) with hardware mitigations. KPTI can also be manually
// disabled with the "nopti" kernel parameter.
//
// Unlike EntryBleed (CVE-2022-4543), this technique does not require
// kernel-version-specific offsets.
//
// Both strategies find the base as the LEFT EDGE of the contiguous mapped
// kernel region — the first mapped slot — not the extremum within it. The base
// slot (head/entry text) carries a weaker signal than the hot kernel body, so
// keying off the extremum (or a body-tuned threshold) reports the base one slot
// high; edge detection to the unmapped->mapped transition recovers it.
//
// Intel strategy:
//   Mapped kernel pages resolve faster (TLB hit) than unmapped ones. The global
//   minimum is a seed guaranteed to lie inside the kernel; the base is found by
//   walking LEFT from it to the unmapped->mapped transition. Per-slot minimums
//   across iterations are used.
//
// AMD strategy:
//   The timing signal is inverted: mapped pages produce higher latency than
//   unmapped ones (the page walk completes fully rather than being quickly
//   NOPped). Two collectors feed the same leftmost-cluster edge finder; the
//   cheap one runs first and the expensive one is a fallback.
//
//   Primary: per-slot sums of single timed prefetches across iterations, which
//   preserve the slow-vs-fast proportion when rdtscp resolves only to coarse
//   quanta (min and median collapse to a single quantum; the sum stays
//   continuous). The kernel region is the leftmost cluster of slots exceeding
//   1.5x the median (a confirmation window filters PDP entry boundary artifacts
//   ~1.2x median, 7 slots wide every 128 slots, and isolated scheduling
//   outliers); the left edge is then walked out to the baseline transition with
//   a looser 1.25x bound to recover the base slot, which the sum leaves weaker
//   than the region body. A virtualized AMD guest can produce a differential of
//   only a few percent — well below 1.5x — yet coherent across the whole kernel
//   image; when the 1.5x search finds nothing a further tier scales the
//   threshold to the baseline dispersion (median absolute deviation) so a
//   low-amplitude plateau still clears it, gated on a minimum plateau width so
//   the few-slot boundary bands (taller than such a plateau) cannot qualify.
//
//   Fallback (when the sum finds no cluster): a batched collector times many
//   back-to-back prefetches to one address under a single rdtscp bracket,
//   amortizing the timer overhead so the measured span is dominated by
//   per-access page-walk latency. This exposes a mapped/unmapped differential
//   that a single timed prefetch leaves buried in rdtscp quantization — on some
//   parts, notably microcode-mitigated AMD under nested paging, a mapped slot
//   then reads many-fold above baseline where a single-prefetch scan reads
//   flat. The batched profile is strongly bimodal and its base slot is as
//   strong as the body, so its edge finder takes the leftmost slot of a plateau
//   many times the median (a high threshold even a contention-perturbed
//   baseline stays well under) with no loose left-walk — nothing is mapped
//   below the base. A batched pass is far costlier than a summed one, so it
//   runs only as a fallback and stops as soon as two passes agree.
//
// Limitations:
//   - Requires KPTI to be disabled (no signal through KPTI page tables).
//   - Timing resolution depends on rdtscp granularity, which varies
//     across microarchitectures.
//   - Recent AMD microcode eliminates the page-walk timing differential on
//     bare metal (CVE-2021-26318 / AMD-SB-1017): the sweep reads flat and no
//     base is reported. The differential persists inside virtual machines,
//     where nested paging reintroduces it, and on older unpatched microcode.
//     A flat result on a patched AMD CPU is the mitigation working, not a
//     tool fault.
//   - The signal can be transiently masked by system state (scheduler
//     placement, CPU power / frequency state, thermal throttling,
//     concurrent load) and reappear after the state changes. A run
//     that returns no result is not proof the technique does not
//     apply to the CPU.
//
// Timing measurement inline asm based on the EntryBleed PoC by Will:
//   https://www.willsroot.io/2022/12/entrybleed.html
//
// AMD vendor-specific handling informed by Google security-research
// kernelctf submission (CVE-2023-6817) by 'run':
//   https://github.com/google/security-research/blob/master/pocs/linux/
//   kernelctf/CVE-2023-6817_mitigation/exploit/mitigation-v3-6.1.55/exploit.c
//
// Leak primitive:
//   Data leaked:      kernel text virtual base address
//   Kernel subsystem: arch/x86 — CPU prefetch timing side-channel
//   Data structure:   kernel text mapping (page table walk timing)
//   Address type:     virtual (kernel text)
//   Method:           timing (prefetch latency, 2 MiB scan)
//   Status:           unfixed (hardware side-channel)
//   Access check:     N/A (hardware side-channel — no kernel gate)
//   Source:           N/A (hardware side-channel)
//
// Mitigations:
//   KPTI (CONFIG_PAGE_TABLE_ISOLATION=y) removes kernel mappings from
//   userspace page tables, eliminating the timing differential. KPTI is
//   auto-disabled for CPUs not vulnerable to Meltdown (all AMD, Intel Ice
//   Lake+); on those CPUs the prefetch timing differential is in scope
//   by default and no kernel patch addresses it directly.
//
//   On AMD, microcode updates for CVE-2021-26318 (AMD-SB-1017) remove the
//   prefetch page-walk timing differential on bare metal. The batched fallback
//   collector still recovers the base inside virtual machines, where nested
//   paging reintroduces the differential, and on pre-fix microcode.
//
// References:
//   https://gruss.cc/files/prefetch.pdf
//   https://github.com/IAIK/prefetch
//   https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/gruss
//   https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1017.html
//
// Debugging:
//   -v / KASLD_VERBOSE      the per-pass base, and the slot profile of the
//                           FIRST pass -- enough to see whether an edge was
//                           found, not enough to see why a later pass differed.
//   KASLD_PREFETCH_DEBUG=1  that profile for EVERY pass. A disagreement between
//                           passes is the usual failure here, and it is only
//                           diagnosable with the passes side by side: NUM_SLOTS
//                           lines each, so hundreds per run.
//
// KASLD_BUILD_NO_OPTIMIZE: built -O0 (Makefile) so the optimizer cannot reorder
// or elide the timing / cache-probe / speculation measurements this technique
// relies on; a per-function no-opt attribute is not a reliable substitute.
// ---
// <bcoles@gmail.com>

#if !defined(__x86_64__) && !defined(__amd64__)
#error "Architecture is not supported"
#endif

#define _GNU_SOURCE
#include "include/kasld/api.h"
#include "include/kasld/cli.h"
#include "include/prefetch_probe.h"
#include "include/sidechannel.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

KASLD_EXPLAIN(
    "Prefetch side-channel (Gruss et al., 2016): the x86 PREFETCH "
    "instruction has measurably different latency for mapped versus "
    "unmapped kernel pages, even from user mode. By timing PREFETCH "
    "across KASLR-aligned candidate addresses, the mapped kernel text "
    "base is identified. Mitigated by KPTI (separate page tables for "
    "user/kernel mode).");

KASLD_META("method:timing\n"
           "phase:probing\n"
           "discloses:virtual\n"
           "source:live\n"
           "hardware:prefetch side-channel (mitigated by KPTI)\n");

static int verbose = 0;
static int debug_mode; /* KASLD_PREFETCH_DEBUG: every pass, not a sample */

// ---------------------------------------------------------------------------
// The kernel text KASLR window: NUM_SLOTS candidate positions of STEP bytes.
// The collectors, the left-edge detection, the pass budget and the vote live in
// prefetch_probe.h; this component states the window and the wire contract.
// ---------------------------------------------------------------------------
#define STEP KASLR_VIRT_ALIGN
#define NUM_SLOTS ((VIRT_TEXT_PLAUSIBLE_MAX - VIRT_TEXT_PLAUSIBLE_MIN) / STEP)

// ---------------------------------------------------------------------------
// Main entry point.
// ---------------------------------------------------------------------------
static unsigned long get_kernel_addr_prefetch(void) {
  uint64_t times[NUM_SLOTS];
  struct prefetch_window win = {0};
  struct prefetch_diag diag = {0};
  unsigned long addr = 0;
  int n_found = 0;
  int cpu = CPU_VENDOR_UNKNOWN;

  switch (prefetch_probe_gate(&cpu)) {
  case PREFETCH_GATE_NO_RDTSCP:
    exit(kasld_disp_absent("rdtscp not supported"));
  case PREFETCH_GATE_KPTI:
    exit(kasld_disp_mitigation("kpti", "KPTI enabled"));
  case PREFETCH_GATE_OK:
    break;
  }

  win.base = VIRT_TEXT_PLAUSIBLE_MIN;
  win.step = STEP;
  win.slots = NUM_SLOTS;
  win.times = times;
  diag.verbose = verbose;
  diag.profile = debug_mode;

  switch (prefetch_probe_text(&win, cpu, &diag, &addr, &n_found)) {
  case PREFETCH_TEXT_FOUND:
    break;
  case PREFETCH_TEXT_NO_SIGNAL:
    kasld_err("no kernel-text signal: the scan found no mapped-kernel cluster, "
              "only the unmapped baseline and page-table-boundary timing. This "
              "CPU may not leak the kernel base through prefetch page-walk "
              "latency.");
    kasld_disposition(DISP_INCONCLUSIVE, NULL,
                      "no kernel-text signal (CPU may not leak, or mitigated)");
    return 0;
  case PREFETCH_TEXT_UNSTABLE:
    kasld_err("unstable prefetch signal: %d/%d passes located a candidate but "
              "none held a majority (scheduler / CPU-frequency / thermal "
              "noise; a quieter run may resolve it).",
              n_found, PREFETCH_TEXT_PASSES);
    kasld_disposition(DISP_INCONCLUSIVE, NULL,
                      "unstable signal; a quieter run may resolve");
    return 0;
  }

  if (kasld_addr_is_kernel_text(addr))
    return addr;

  kasld_err("discarding candidate 0x%lx: outside the kernel-text window", addr);
  kasld_disposition(DISP_INCONCLUSIVE, NULL,
                    "candidate outside the kernel-text window");
  return 0;
}

int main(int argc, char *argv[]) {
  kasld_cli(argc, argv);
  if (kasld_skip_live_probe("prefetch"))
    return 0;
  verbose = kasld_is_verbose();
  debug_mode = kasld_env_enabled("KASLD_PREFETCH_DEBUG");

  kasld_info("trying prefetch side-channel ...");

  unsigned long addr = get_kernel_addr_prefetch();
  if (!addr) /* get_kernel_addr_prefetch already reported the specific reason */
    return 0;

  kasld_found("possible kernel base: %lx", addr);
  /* The prefetch latency scan locates the kernel image BASE (the lowest mapped
   * kernel page, _text), so it reports a base claim (POS_BASE) and leaves
   * reconciliation to the engine. Region KERNEL_IMAGE, not KERNEL_TEXT: the
   * value is the image base, and text_pin_from_observation reads a KERNEL_TEXT
   * base as _stext and subtracts the head gap (no-op on x86_64 where _stext ==
   * _text, but wrong on STEXT_OFFSET arches). The scan is a cache-timing
   * measurement that can sit a KASLR slot off the true base, so it emits at
   * CONF_TIMING — the weakest pin: a higher-confidence (parsed) base overrides
   * it, and an agreeing base corroborates it. */
  kasld_result_base(KASLD_TYPE_VIRT, REGION_KERNEL_IMAGE, addr, NULL,
                    CONF_TIMING);

  return 0;
}
