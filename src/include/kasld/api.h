// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Expected kernel address space values for supported architectures, plus the
// shared component API: result emission helpers, region enum, KASLD_EXPLAIN,
// KASLD_META.
//
// Each architecture header (arch/*.h) defines kernel address-space constants
// used throughout kasld; see any arch/*.h for the set, and the #error guards
// below for the symbols every arch must supply.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_API_H
#define KASLD_API_H

/* The 4 KiB granule the kernel's own layout arithmetic is written in: the unit
 * behind expressions lifted from kernel source, such as x86_64's module
 * randomization span of `1024 * PAGE_SIZE`. It is a fixed number that stays 4
 * KiB whatever the analysed machine runs.
 *
 * It is NOT the target's page size, and must never stand in for one. Four of
 * the eight supported architecture families admit several page sizes -- arm64
 * and loongarch64 4/16/64 KiB, mips 4/8/16/32/64 KiB, powerpc 4/16/64/256 KiB
 * -- so on those a page-frame number converted with this constant is wrong by
 * up to 64x. Where the target's page size is genuinely needed, it comes from
 * the SF_PAGE_SIZE observation at runtime; pfn_to_phys() below exists only on
 * the architectures where the two coincide, so a conversion that needs the
 * runtime value cannot reach this constant by accident.
 *
 * Deliberately not spelled PAGE_SIZE: that name belongs to the C library on
 * some targets (musl defines it under _GNU_SOURCE wherever the ABI fixes a
 * page size), and a macro named for a machine property invites exactly the
 * substitution the paragraph above forbids. */
#define KASLD_LAYOUT_GRANULE 0x1000ul
#define KB 0x400ul
#define MB 0x100000ul
#define GB 0x40000000ul
#define TB 0x10000000000ul
#define PB 0x4000000000000ul

/* =========================================================================
 * kasld_addr_t — the kernel-address value domain.
 *
 * CONTRACT: kasld is built for, and run on, its target architecture (a cross
 * compiler may produce the binary, but it executes on the target's kernel).
 * So the build word == the target kernel word, and a kernel address is exactly
 * `unsigned long`. kasld_addr_t names that domain: use it for stored addresses
 * (result/observation lo/hi/sample/base_align, ...) so the intent is explicit
 * and the type lives in one place.
 *
 * Two things deliberately do NOT use kasld_addr_t:
 *   - values that are arch-INDEPENDENT and may exceed any word (plausibility
 *     ceilings such as 1<<50, slot math): those are `unsigned long long`, and
 *     are consumed by `unsigned long long`-parameter helpers (kasld_addr_in_*)
 *     so a wide bound is never silently truncated to the word; and
 *   - real machine pointers / syscall operands at the hardware boundary, which
 *     are the platform's `unsigned long`/`uintptr_t`/`void *` by definition.
 * ========================================================================= */
typedef unsigned long kasld_addr_t;

/* Overflow-checked unsigned word arithmetic. Returns 1 if a (+|*) b overflows
 * the word — the wrapped result is still written to *out — and 0 otherwise.
 * Prefer these to hand-rolling a `b > ULONG_MAX - a` pre-check: they compute
 * and check in one step and can't be got subtly wrong. Uses the compiler
 * builtin where available; the fallback is the standard wrap test. */
#if defined(__GNUC__) || defined(__clang__)
static inline int kasld_add_ovf(unsigned long a, unsigned long b,
                                unsigned long *out) {
  return __builtin_add_overflow(a, b, out);
}
static inline int kasld_mul_ovf(unsigned long a, unsigned long b,
                                unsigned long *out) {
  return __builtin_mul_overflow(a, b, out);
}
#else
static inline int kasld_add_ovf(unsigned long a, unsigned long b,
                                unsigned long *out) {
  *out = a + b;
  return *out < a;
}
static inline int kasld_mul_ovf(unsigned long a, unsigned long b,
                                unsigned long *out) {
  *out = a * b;
  return a != 0 && *out / a != b;
}
#endif

/* =========================================================================
 * Arch-header contract: every per-arch header (arch/...) below defines these.
 *
 * Virtual address space layout:
 * - PAGE_OFFSET:              Start of the kernel direct-mapping (linear map).
 * - KERNEL_VIRT_VAS_START:    Lowest plausible kernel virtual address (floor).
 *                             Often equals PAGE_OFFSET, but may be lower on
 *                             arches with configurable vmsplit to cover all
 *                             configs (e.g. 0x40000000 on 32-bit x86/arm).
 * - KERNEL_VIRT_VAS_END:      End of kernel virtual address space.
 * - VIRT_TEXT_PLAUSIBLE_MIN:     Minimum plausible kernel text virtual address.
 * - VIRT_TEXT_PLAUSIBLE_MAX:     Maximum plausible kernel text virtual address.
 * - MODULES_START / _END:     Kernel module virtual address range.
 *
 *   CONTRACT: MODULES_START/END is the *validation UNION* across all in-scope
 *   kernel versions, not the snapshot of one. Where the region follows the
 *   image or PAGE_OFFSET, kasld_module_band_of() projects a runtime band from
 * what is resolved for that anchor. The static window must not exclude any
 * address a real kernel might assign to a module -- silently rejecting
 *   legitimate module leaks is the failure mode this guards against. A
 *   wider-than-truth window admits some non-module addresses (cosmetic where
 *   the band is not used to bound text); a narrower-than-truth window drops
 *   real data. Where the module region MOVES WITH KASLR the union must cover
 *   the relocatable range; a static band describes the region only when KASLR
 *   is off. Widening far enough to do that can leave range-classification
 *   vacuous on an arch -- that is the correct trade, and it is contained by
 *   the REGION_MODULE / REGION_MODULE_BAND provenance split (see the region
 *   table), never by narrowing the union back.
 *
 * - MODULES_RELATIVE_TO_TEXT: 1 if the module region shifts with KASLR text.
 * - IMAGE_ALIGN:              Kernel text address alignment.
 * - IMAGE_BASE_OFFSET:       the gap from the image's PLACEMENT ADDRESS to
 * _text -- from the linear-map base on a coupled arch, from the load address on
 * s390 -- so `placement + IMAGE_BASE_OFFSET` is where _text lands. It is what a
 * rule adds when projecting a base it knows onto the text base. NOT the _stext
 * head gap (see STEXT_OFFSET), and NOT _text's alignment residue: the two
 * coincide on most arches but diverge wherever the gap is a whole multiple of
 * the KASLR granule, where the residue is 0 and this constant is not --
 * 0x100000 vs 0 on s390, 0x200000 vs 0 on loongarch64. Code that wants the
 * residue must take `KERNEL_VIRT_TEXT_DEFAULT & (align - 1)`, which is what
 * kasld_floor_aligned_suboffset() does; using IMAGE_BASE_OFFSET there would
 * floor a whole granule too high on those two arches and could exclude the
 * truth.
 * - STEXT_OFFSET:             Head gap _stext - _text (0 unless a fixed header
 *                             precedes _stext, e.g. arm64 0x10000); see its
 *                             definition below — a fallback, resolved at
 * runtime from the real _text symbol where possible.
 * - KERNEL_VIRT_TEXT_DEFAULT: Default image base (_text) virtual address (no
 * KASLR).
 *
 * Physical addresses:
 * - PHYS_OFFSET:              Physical RAM base address.
 * - PHYS_PLAUSIBLE_MIN / _MAX:   Min/max plausible kernel physical load
 * address.
 *
 * KASLR and address derivation:
 * - KASLR_SUPPORTED:          1 if the arch has mainline KASLR.
 * - DIRECTMAP_STATIC:         1 if PAGE_OFFSET and PHYS_OFFSET do not move at
 *                             runtime (the linear-map base is fixed once
 * booted). This governs whether a direct-map base reconstructed from a leak may
 * be PINNED to one value (PAGE_OFFSET_FIXED) rather than kept a window. 0 if
 * either offset shifts at boot (KASLR randomization or runtime patching), where
 * such a reconstruction must stay a window. It does NOT gate the compile-time
 * projection macros phys_to_directmap_virt / directmap_virt_to_phys: those
 * substitute this build's PAGE_OFFSET, which is sound only where this build
 * KNOWS the target's base (PAGE_OFFSET_KNOWN_AT_BUILD), a stricter condition.
 *                             The VMSPLIT arches are DIRECTMAP_STATIC=1 yet
 *                             KNOWN_AT_BUILD=0 -- the base is a runtime
 * constant but this build cannot know which split the target chose -- so the
 * macros are undefined there.
 * - PHYS_OFFSET_EXACT:        1 if PHYS_OFFSET is the true runtime physical
 * base of the linear map, so page_offset_base = directmap_va -
 * __pa(directmap_va) + PHYS_OFFSET is exact. 0 (the default) if PHYS_OFFSET is
 * a placeholder or assumption -- e.g. arm64 randomizes memstart_addr and
 * riscv's RAM base is board-dependent, so that identity would recover a wrong
 * base. Narrower than DIRECTMAP_STATIC, which also requires a static
 * PAGE_OFFSET (x86_64 randomizes page_offset_base yet keeps PHYS_OFFSET exactly
 * 0).
 * - TEXT_TRACKS_DIRECTMAP:    1 if kernel text sits at a fixed offset within
 * the linear map (text moves with the directmap; KASLR cannot slide them
 * independently). 0 if text relocates independently -- phys-DRAM ceilings /
 *                             floors then do not propagate to virtual text
 *                             bounds.
 * - directmap_virt_to_phys(): Convert a directmap virtual to its physical page.
 *                             Gated by PAGE_OFFSET_KNOWN_AT_BUILD, like
 *                             phys_to_directmap_virt; sound only when the input
 *                             is a directmap address.
 *
 * These are deliberately WIDE: each range is the union across all in-scope
 * kernel versions / configs (vmsplit, non-KASLR defaults, old kernels), so a
 * real leak is never wrongly rejected; the engine narrows from observations.
 * They are a validation contract, not per-system defaults to hand-tune.
 *
 * Two tiers of virtual-text ranges exist:
 *   VIRT_TEXT_PLAUSIBLE_MIN/MAX -- the validation range: any leaked virtual
 * text address in [MIN, MAX] is plausible on this arch (wide enough to cover
 * all vmsplit configs, non-KASLR defaults, old kernels). Accepts/rejects leaks.
 *   VIRT_TEXT_MIN/MAX_DEFAULT_CONFIG -- the randomization window: the narrower
 * range the KASLR mechanism actually selects from at boot on a DEFAULT build.
 * Drives slot count / entropy bits. KASLR_VIRT_ALIGN is the slot granularity.
 * On most arches the two ranges coincide and KASLR_VIRT_ALIGN == IMAGE_ALIGN
 * (the defaults below alias them); arch headers override when they differ, e.g.
 * x86_64: KERNEL_TEXT [0xffffffff80000000, 0xffffffffc0000000] (1 GiB);
 * KASLR_TEXT  [MIN + 16 MiB,
 * ...]; KASLR_VIRT_ALIGN = 2 MiB. arm64:  KERNEL_TEXT ~128 TiB; KASLR_TEXT ~64
 * TiB; KASLR_VIRT_ALIGN 64 KiB (== IMAGE_ALIGN).
 * ========================================================================= */

/* LINEAR_MAP_ANCHOR — WHERE the linear map's physical anchor comes from.
 *
 * The linear map sends one physical address to virtual PAGE_OFFSET. Call it the
 * anchor. A rule that pairs a direct-map virtual with a physical reconstructs
 * the base as (virt - phys + anchor), so the anchor is the whole content of the
 * derivation — get it wrong and the base is wrong by the same amount, silently,
 * with nothing in the arithmetic to notice. The anchor is not a number this
 * binary can carry (on most arches the kernel decides it at boot), so the axis
 * names its SOURCE:
 *
 *   LM_ANCHOR_PHYS_OFFSET — the compile-time PHYS_OFFSET IS the anchor. These
 *     are the kernels that map physical 0 at the linear-map base, so the
 *     constant is right by construction rather than by luck.
 *   LM_ANCHOR_DRAM_BASE — the kernel sets the anchor FROM the base of DRAM
 *     while booting, so the lowest observed physical RAM base names it. The
 *     value is a runtime discovery; only evidence supplies it. An observation
 *     can sit above the true base, since firmware memory at the bottom of DRAM
 *     is not always reported as RAM. An arch whose older kernels anchored
 *     elsewhere also defines DRAM_ANCHORED_PAGE_OFFSETS, the bases used by the
 *     kernels this answer describes, and a reconstructed base must be one of
 *     them. riscv64 is the only such arch.
 *   LM_ANCHOR_LOAD_ADDR — the kernel maps the address its own image was loaded
 *     at, less a fixed head offset. The image then has one virtual address
 *     wherever it was loaded, so its physical base cannot be derived from its
 *     virtual one, nor the reverse. A rule must DECLINE: the anchor is the
 *     quantity it would be solving for.
 *   LM_ANCHOR_UNKNOWABLE — the kernel places the anchor at none of these,
 *     displaced by an amount no unprivileged observation recovers. A rule must
 *     DECLINE; there is no sound one-sided bound to fall back on either,
 *     because the displacement has no fixed direction.
 *
 * Declared by every arch header, because there is no defensible default: a
 * missing answer would silently become "PHYS_OFFSET" and reintroduce exactly
 * the substitution this axis exists to prevent.
 *
 * This is a THIRD axis, not a restatement of the two above it. DIRECTMAP_STATIC
 * asks whether the base moves at runtime and TEXT_TRACKS_DIRECTMAP whether text
 * rides inside the map; both were used as proxies for this question and neither
 * answers it. arm64 is the counterexample that separates all three: text is
 * randomized independently of the map (TEXT_TRACKS_DIRECTMAP=0), the base does
 * move (DIRECTMAP_STATIC=0), and the anchor is UNKNOWABLE — memstart_addr is
 * rounded down to ARM64_MEMSTART_ALIGN, re-based to (end of DRAM - linear
 * region size) when memory overflows the map, decremented by the whole
 * 52-to-48 PAGE_OFFSET difference on a 52-bit build running without 52-bit
 * hardware, and on older kernels moved down again by a random multiple of the
 * alignment. Every one of those displacements is itself large-page aligned, so
 * an alignment sanity check does not catch them.
 *
 * Each arch header cites the kernel code its answer comes from. */
/* MODULES_ANCHOR — what the module band's position is fixed to.
 *
 * Five alternatives, and they are alternatives: a band is anchored to exactly
 * one thing. Encoding that as independent booleans meant the illegal
 * combinations had to be excluded by hand, and api.h grew a pairwise #error for
 * each pair anyone thought of — "cannot follow both PAGE_OFFSET and the text
 * base", "cannot be both text-bracketing and text-relative". Those checks were
 * the encoding admitting it was wrong: n placements need n(n-1)/2 checks to
 * stay exclusive, and the (n+1)th is added by someone who writes one boolean
 * and forgets n more. As a single value the exclusivity is structural and the
 * checks are unnecessary.
 *
 *   MOD_ANCHOR_FIXED         a fixed address range, independent of both the
 *                            image and the linear map.
 *   MOD_ANCHOR_PAGE_OFFSET   a fixed delta from PAGE_OFFSET, so a runtime
 *                            VMSPLIT moves the band with it. Requires
 *                            MODULES_START_FOR / MODULES_END_FOR.
 *   MOD_ANCHOR_TEXT          placed relative to the kernel image, so it slides
 *                            with text KASLR.
 *   MOD_ANCHOR_BRACKETS_TEXT a window centred on the image,
 * MODULES_BRACKET_TEXT wide either side.
 *   MOD_ANCHOR_RUNTIME       the architecture has carried more than one of the
 *                            above, and which one applies is a property of the
 *                            kernel that booted rather than of this build.
 *
 * MOD_ANCHOR_RUNTIME is the one value that does not name a placement, and it
 * deliberately does not name the alternatives either. An arch declaring it is
 * saying only that the build cannot answer the question; which anchors are in
 * play, and what evidence separates them, belong to that arch's header and to
 * the rules that read it, because both are specific to the arch in a way an
 * enum value cannot carry. The alternative encoding -- a set of admissible
 * anchors, with "knowable at build time" derived from the set having one member
 * -- does carry it, and was rejected: it gives up the exactly-one assertion
 * below, which is what makes a typo'd or stale value fail to compile rather
 * than silently expand to 0 and send every consumer down its else branch.
 *
 * A rule that can derive from an anchor must therefore gate on
 * MODULES_MAY_TRACK_TEXT (may) rather than MODULES_RELATIVE_TO_TEXT (always),
 * and establish the anchor from evidence before deriving. Narrowing on an
 * unestablished anchor is the house bug class: the band it reports can exclude
 * the true base outright rather than merely bound it loosely.
 *
 * The two long-standing booleans are DERIVED below rather than declared, so the
 * arch headers state the anchor once and every existing consumer keeps reading
 * the predicate it already reads. */
#define MOD_ANCHOR_FIXED 1
#define MOD_ANCHOR_PAGE_OFFSET 2
#define MOD_ANCHOR_TEXT 3
#define MOD_ANCHOR_BRACKETS_TEXT 4
#define MOD_ANCHOR_RUNTIME 5

/* MODULES_BAND_STRENGTH — how much the COMPILE-TIME band is trusted to say
 * about Q_MODULE_BASE. An ordinal, not a set of flags: each level is strictly
 * stronger than the one below, so the ladder is the exclusivity and the
 * implication between levels needs no #error to enforce.
 *
 *   MOD_BAND_ADMISSION  the band is wide enough not to REJECT a real module
 *                       address, and nothing more. Nothing is emitted.
 *   MOD_BAND_BOUNDS     [MODULES_START, MODULES_END] spans the region under
 *                       every configuration the header models, so both edges
 *                       bound the base.
 *   MOD_BAND_PINNED     the region STARTS at MODULES_START exactly -- a fixed
 *                       address with no randomization, allocator offset or
 *                       runtime term. The floor IS the base, so the rule pins.
 *
 * PINNED sits above BOUNDS rather than beside it, which asks an arch that pins
 * to have verified its ceiling too even though the pin never reads it. That is
 * deliberate: an arch confident enough to answer the quantity outright should
 * have established the band it sits in, and the alternative -- per-edge claims
 * -- buys an asymmetry no in-tree arch needs at the cost of another macro.
 *
 * ADMISSION is the default because the failure it prevents is the expensive
 * one: an unverified arch that says nothing costs precision, whereas one that
 * silently claims BOUNDS can put a guaranteed window where the base is not. It
 * must stay declarable independently of the anchor for that reason -- today
 * every ADMISSION arch is also PAGE_OFFSET-anchored, but that is a fact about
 * which arches have been checked, not a rule. */
#define MOD_BAND_ADMISSION 1
#define MOD_BAND_BOUNDS 2
#define MOD_BAND_PINNED 3

#define LM_ANCHOR_PHYS_OFFSET 1
#define LM_ANCHOR_DRAM_BASE 2
#define LM_ANCHOR_UNKNOWABLE 3
#define LM_ANCHOR_LOAD_ADDR 4

/* IMAGE_LINK_BASE — where the address the kernel image was LINKED at comes
 * from.
 *
 * The link address is what a vmlinux or a System.map states for _text, so it is
 * the origin a slide is measured from: runtime address minus link address is
 * the number that turns a symbol from either file into a runtime address. It
 * belongs to the target's build. This build's own KERNEL_VIRT_TEXT_DEFAULT is
 * where an un-randomized kernel of the default configuration RUNS, which is a
 * different quantity and differs from the link address on s390 by terabytes.
 *
 *   LINK_BASE_CONSTANT     one address in every kernel the architecture can
 *                          randomize. Requires LINK_BASE_VIRT, and takes
 *                          LINK_BASE_PHYS where the image also has a physical
 *                          address it was built for.
 *   LINK_BASE_LOAD_PHYSICAL_ADDR
 *                          x86: the image is linked for LOAD_PHYSICAL_ADDR, a
 *                          build option this run can read.
 *   LINK_BASE_VMALLOC_START
 *                          arm64: the image is linked where the vmalloc area
 *                          starts, and the area's published size identifies
 *                          the layout. Never proven, because the size can be
 *                          faked. No physical link address exists.
 *   LINK_BASE_VARIES       it differs between builds and follows from nothing
 *                          else, so only SF_VIRT_LINK_BASE states it. The
 *                          physical link address is its projection where
 *                          directmap_virt_to_phys exists, and unknown
 *                          elsewhere.
 *
 * Declared by every arch header, with no default: the obvious one is this
 * build's own constant, which reads as an answer and is wrong wherever the
 * target was configured differently. */
#define LINK_BASE_CONSTANT 1
#define LINK_BASE_LOAD_PHYSICAL_ADDR 2
#define LINK_BASE_VARIES 3
#define LINK_BASE_VMALLOC_START 4

/* KASLD_ARCH_NAME — single source of truth for what this build calls the
 * architecture it models. One identifier per architecture KASLD supports,
 * spelled as the arch header's own basename, defined by the same chain that
 * selects that header: a separate declaration could only ever disagree with the
 * arm it sits beside.
 *
 * This is the vocabulary. Anything that has to name an architecture to KASLD --
 * a capture recording the machine it came from, a harness choosing a build --
 * spells it this way and takes the spelling from here. Nothing here defers to
 * them; tests/check-arch-dispatch holds them to this set.
 *
 * The refusal stubs below define no name. Each errors inside its own header
 * before anything could read one.
 *
 * KASLD_UNAME_IS_OURS(m) — does uname(2)'s machine field name a kernel THIS
 * build models? Defined beside the name, in the arm that already knows which
 * architecture this is, because that is the only architecture the question is
 * ever asked about: a build never needs to learn what another's spelling means,
 * only whether the string in front of it is one of its own. It answers the
 * address width as well, since a family's 64-bit kernel reports a different
 * string than its 32-bit one.
 *
 * The spellings are the ones a kernel reports for itself: the UTS_MACHINE its
 * Makefile sets, or for arm the name composed at boot in
 * arch/arm/kernel/setup.c. Both byte orders answer alike, since one arch header
 * serves both. Where a family's two widths share a prefix the narrower
 * predicate excludes the wider by hand — "mips64" starts with "mips".
 *
 * A refusal stub defines none, and nothing reads one there.
 *
 */
#if defined(__x86_64__) || defined(__amd64__)
#include "arch/x86_64.h"
#define KASLD_ARCH_NAME "x86_64"
#define KASLD_UNAME_IS_OURS(m) (!strcmp((m), "x86_64"))
#elif defined(__i386__)
#include "arch/x86_32.h"
#define KASLD_ARCH_NAME "x86_32"
#define KASLD_UNAME_IS_OURS(m)                                                 \
  (!strcmp((m), "i386") || !strcmp((m), "i486") || !strcmp((m), "i586") ||     \
   !strcmp((m), "i686"))
#elif defined(__aarch64__)
#include "arch/arm64.h"
#define KASLD_ARCH_NAME "arm64"
#define KASLD_UNAME_IS_OURS(m) (!strncmp((m), "aarch64", 7))
#elif defined(__arm__) || defined(__ARM_ARCH_6__) ||                           \
    defined(__ARM_ARCH_6J__) || defined(__ARM_ARCH_6K__) ||                    \
    defined(__ARM_ARCH_6Z__) || defined(__ARM_ARCH_6ZK__) ||                   \
    defined(__ARM_ARCH_6T2__) || defined(__ARM_ARCH_7__) ||                    \
    defined(__ARM_ARCH_7A__) || defined(__ARM_ARCH_7R__) ||                    \
    defined(__ARM_ARCH_7M__) || defined(__ARM_ARCH_7S__)
#include "arch/arm32.h"
#define KASLD_ARCH_NAME "arm32"
#define KASLD_UNAME_IS_OURS(m) (!strncmp((m), "arm", 3))
#elif defined(__mips64) || defined(__mips64__)
#include "arch/mips64.h"
#define KASLD_ARCH_NAME "mips64"
#define KASLD_UNAME_IS_OURS(m) (!strncmp((m), "mips64", 6))
#elif defined(__mips__)
#include "arch/mips32.h"
#define KASLD_ARCH_NAME "mips32"
#define KASLD_UNAME_IS_OURS(m)                                                 \
  (!strncmp((m), "mips", 4) && strncmp((m), "mips64", 6) != 0)
#elif defined(__powerpc64__) || defined(__POWERPC64__) ||                      \
    defined(__ppc64__) || defined(__PPC64__)
#include "arch/ppc64.h"
#define KASLD_ARCH_NAME "ppc64"
#define KASLD_UNAME_IS_OURS(m) (!strncmp((m), "ppc64", 5))
#elif defined(__powerpc__) || defined(__POWERPC__) || defined(__ppc__) ||      \
    defined(__PPC__)
#include "arch/ppc32.h"
#define KASLD_ARCH_NAME "ppc32"
#define KASLD_UNAME_IS_OURS(m)                                                 \
  (!strncmp((m), "ppc", 3) && strncmp((m), "ppc64", 5) != 0)
#elif (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 64
#include "arch/riscv64.h"
#define KASLD_ARCH_NAME "riscv64"
#define KASLD_UNAME_IS_OURS(m) (!strcmp((m), "riscv64"))
#elif (defined(__riscv) || defined(__riscv__)) && __riscv_xlen == 32
#include "arch/riscv32.h"
#define KASLD_ARCH_NAME "riscv32"
#define KASLD_UNAME_IS_OURS(m) (!strcmp((m), "riscv32"))
#elif defined(__loongarch__) && __loongarch_grlen == 64
#include "arch/loongarch64.h"
#define KASLD_ARCH_NAME "loongarch64"
#define KASLD_UNAME_IS_OURS(m) (!strcmp((m), "loongarch64"))
#elif defined(__s390x__) || defined(__zarch__)
#include "arch/s390.h" /* experimental */
#define KASLD_ARCH_NAME "s390"
#define KASLD_UNAME_IS_OURS(m) (!strcmp((m), "s390x"))
#elif defined(__sparc__)
#include "arch/sparc.h"
#elif defined(__sh__)
#include "arch/sh.h"
#elif defined(__m68k__)
#include "arch/m68k.h"
#elif defined(__MICROBLAZE__) || defined(__microblaze__)
#include "arch/microblaze.h"
#elif defined(__or1k__) || defined(__OR1K__)
#include "arch/openrisc.h"
#else
#error "Unrecognized architecture!"
#endif

/* An architecture declares HUGEPAGE_IS_PMD_BLOCK when its default huge page is
 * the PMD block, so that a reported huge page size inverts to the page size --
 * the only route a replayed capture has to one. The relation is 2*PAGE_SHIFT
 * minus the pointer log, and the inversion is written for a log of 3.
 *
 * An architecture with four-byte pointers has a log of 2 and a different
 * relation, so the declaration would not hold there. The inversion would in
 * fact refuse every such figure -- that relation always yields an odd shift,
 * which its parity test rejects -- but silence is not feedback. Checked here
 * rather than beside the inversion because this header is compiled into the
 * main binary, where a failure stops the build; a component that fails to
 * compile is reported and skipped.
 */
#if defined(HUGEPAGE_IS_PMD_BLOCK) && defined(__SIZEOF_POINTER__) &&           \
    __SIZEOF_POINTER__ != 8
#error "HUGEPAGE_IS_PMD_BLOCK assumes eight-byte pointers: the huge-page \
relation is 2*PAGE_SHIFT minus the pointer log, which differs at four bytes"
#endif

/* Sanity-check arch-supplied values. */
#if KERNEL_VIRT_VAS_START > KERNEL_VIRT_VAS_END
#error "Defined KERNEL_VIRT_VAS_START is larger than KERNEL_VIRT_VAS_END"
#endif
#if KERNEL_VIRT_VAS_START > VIRT_TEXT_PLAUSIBLE_MIN
#error "Defined KERNEL_VIRT_VAS_START is larger than VIRT_TEXT_PLAUSIBLE_MIN"
#endif
#if VIRT_TEXT_PLAUSIBLE_MAX > KERNEL_VIRT_VAS_END
#error "Defined VIRT_TEXT_PLAUSIBLE_MAX is larger than KERNEL_VIRT_VAS_END"
#endif
#if KERNEL_VIRT_TEXT_DEFAULT > VIRT_TEXT_PLAUSIBLE_MAX
#error                                                                         \
    "Generated KERNEL_VIRT_TEXT_DEFAULT is larger than VIRT_TEXT_PLAUSIBLE_MAX"
#endif
#if KERNEL_VIRT_TEXT_DEFAULT < VIRT_TEXT_PLAUSIBLE_MIN
#error                                                                         \
    "Generated KERNEL_VIRT_TEXT_DEFAULT is smaller than VIRT_TEXT_PLAUSIBLE_MIN"
#endif
#ifdef PHYS_PLAUSIBLE_MIN
#if PHYS_PLAUSIBLE_MIN > PHYS_PLAUSIBLE_MAX
#error "Defined PHYS_PLAUSIBLE_MIN is larger than PHYS_PLAUSIBLE_MAX"
#endif
/* Catch an N*GB upper bound that overflowed the word on a 32-bit arch (4*GB
 * wraps to 0). A `#if` can't see this: the preprocessor evaluates in intmax_t
 * (>= 64-bit), so the wrap that only happens in `unsigned long` is invisible to
 * it — and to the relational `#if` above. _Static_assert is evaluated by the
 * compiler in the target's own types, so it does see the wrap. (Unsigned
 * overflow is defined behaviour, so no warning flag catches it either.) */
__extension__ _Static_assert(
    (unsigned long)PHYS_PLAUSIBLE_MAX > (unsigned long)PHYS_PLAUSIBLE_MIN,
    "PHYS_PLAUSIBLE_MAX <= PHYS_PLAUSIBLE_MIN -- an N*GB "
    "constant overflowed the 32-bit word?");
#endif

/* DIRECTMAP_STATIC and TEXT_TRACKS_DIRECTMAP must be declared by every arch
 * header — no defaults. Forcing each arch author to make the decision
 * explicitly is the whole point. See the arch-header contract banner above
 * for the 0/1 semantics.
 *
 * The two answer different questions, and both are read on their own:
 * DIRECTMAP_STATIC decides whether a direct-map base reconstructed from a leak
 * may be pinned to one value (PAGE_OFFSET_FIXED, below); TEXT_TRACKS_DIRECTMAP
 * decides whether a physical bound may propagate to the virtual text base.
 * Neither gates the compile-time projections — that is
 * PAGE_OFFSET_KNOWN_AT_BUILD's job, since projecting requires knowing the base
 * HERE, not merely that the target holds it still.
 *
 * They nonetheless hold the SAME value on every architecture supported today,
 * so no in-tree arch demonstrates the difference and neither can be inferred
 * from the other by example. Pick by the question being asked, not by what a
 * neighbouring header happens to say. The pair separates as soon as an arch
 * fixes one of the two independently:
 *
 *   DIRECTMAP_STATIC=1, TEXT_TRACKS_DIRECTMAP=0 — the linear map does not move
 *   at runtime while the image is randomized independently of it
 *   (x86_64 built without RANDOMIZE_MEMORY is exactly this shape; KASLD models
 *   x86_64 with DIRECTMAP_STATIC=0 because it cannot prove the build).
 *
 *   DIRECTMAP_STATIC=0, TEXT_TRACKS_DIRECTMAP=1 — text keeps a fixed offset
 *   inside a linear map whose own base is randomized, so the offset is known
 *   but neither endpoint is.
 *
 * Treating them as one flag would silently pick a side on whichever arch
 * arrives first. */
#ifndef PAGE_SIZE_MIN
#error                                                                         \
    "arch header must define PAGE_SIZE_MIN / PAGE_SIZE_MAX (the page sizes the arch admits)"
#endif
#ifndef PAGE_SIZE_MAX
#error                                                                         \
    "arch header must define PAGE_SIZE_MIN / PAGE_SIZE_MAX (the page sizes the arch admits)"
#endif
#ifndef DIRECTMAP_STATIC
#error "arch header must define DIRECTMAP_STATIC (0 or 1)"
#endif
#ifndef TEXT_TRACKS_DIRECTMAP
#error "arch header must define TEXT_TRACKS_DIRECTMAP (0 or 1)"
#endif
/* An arch whose image can move in physical memory independently of the linear
 * map owes an answer to "how far": Q_PHYS_IMAGE_BASE is a quantity of its own
 * there, and the rules that bound it need the widest physical address any
 * configuration can produce. PHYS_PLAUSIBLE_MAX cannot serve -- it is a
 * heuristic about where kernels are usually loaded, so a bound derived from it
 * would exclude a legitimately high placement from the guaranteed window.
 *
 * Where text rides the linear map no rule reads it, so nothing is required.
 *
 * The axis is tested for existence before its value. An absent macro reads as 0
 * in an `#if`, which is a meaningful value for a 0/1 axis -- so without the
 * first clause a header that declares no TEXT_TRACKS_DIRECTMAP at all would
 * fail here, naming PHYS_ADDR_TOP when the missing axis just above is the
 * defect. The multi-valued axes number their answers from 1 and get this for
 * free; a boolean cannot. */
#if defined(TEXT_TRACKS_DIRECTMAP) && !TEXT_TRACKS_DIRECTMAP &&                \
    !defined(PHYS_ADDR_TOP)
#error                                                                         \
    "arch header must define PHYS_ADDR_TOP (widest physical address any configuration can produce) when TEXT_TRACKS_DIRECTMAP is 0"
#endif
#ifndef LINEAR_MAP_ANCHOR
#error                                                                         \
    "arch header must define LINEAR_MAP_ANCHOR (LM_ANCHOR_PHYS_OFFSET / _DRAM_BASE / _LOAD_ADDR / _UNKNOWABLE)"
#endif
/* The boundary an LM_ANCHOR_DRAM_BASE kernel rounds the start of RAM down to
 * before anchoring the linear map on it, or 1 where it does not round. */
#ifndef LINEAR_MAP_ANCHOR_ALIGN
#define LINEAR_MAP_ANCHOR_ALIGN 1ul
#endif
#ifndef IMAGE_BASE_RESIDUE_FIXED
#error                                                                         \
    "arch header must define IMAGE_BASE_RESIDUE_FIXED (0 or 1) -- see its contract later in this header"
#endif
#ifndef IMAGE_LINK_BASE
#error                                                                         \
    "arch header must define IMAGE_LINK_BASE (LINK_BASE_CONSTANT / _LOAD_PHYSICAL_ADDR / _VMALLOC_START / _VARIES)"
#endif
#if IMAGE_LINK_BASE == LINK_BASE_CONSTANT && !defined(LINK_BASE_VIRT)
#error                                                                         \
    "arch header must define LINK_BASE_VIRT (the linked _text address) when IMAGE_LINK_BASE is LINK_BASE_CONSTANT"
#endif

/* UNSLID_RUNS_AT_LINK_BASE — does a kernel that was not randomized run at the
 * virtual address it was linked at, on every configuration and however it was
 * loaded?
 *
 * With KASLR off a 1 proves a virtual slide of zero without the link address
 * being known. At 0 the slide is still expected to be zero and is only likely:
 * a boot loader can leave a relocatable image somewhere else, and the virtual
 * base moves with it. */
#ifndef UNSLID_RUNS_AT_LINK_BASE
#define UNSLID_RUNS_AT_LINK_BASE 0
#endif

/* Is an address inside [VIRT_TEXT_PLAUSIBLE_MIN, VIRT_TEXT_PLAUSIBLE_MAX]
 * necessarily part of the kernel image or a module, so that ruling out the
 * module band leaves only the image?
 *
 * That window is the range in which the image base is ADMISSIBLE, not the
 * image's extent, so the answer is usually no: it spans the linear map on the
 * VMSPLIT arches and on ppc64, and s390's is the whole address space. Only
 * where the architecture places nothing else in that range can a bare address
 * be attributed to the image by its value alone.
 *
 * DECLARED rather than computed. Computing it means reasoning about
 * PAGE_OFFSET, and PAGE_OFFSET does not mean the same thing on every
 * architecture — it is 0 on s390, where the linear map is the identity map, and
 * on the VMSPLIT arches it names the split THIS binary was built with rather
 * than the target's, which is the substitution check-page-offset-substitution
 * exists to forbid. A declaration cannot make that mistake.
 *
 * Defaults to 0, so an architecture that has not considered the question gets
 * the safe answer: every range-classified address becomes
 * REGION_KERNEL_TEXT_BAND, which cannot bound the guaranteed window. Declaring
 * 1 is a claim about the address space, checked below against the one thing the
 * constants do say.
 *
 * Assessed for every architecture against the kernel's own layout headers. Note
 * what the assertion below can and cannot see: it tests the single PAGE_OFFSET
 * an arch header carries, so an arch whose kernel SELECTS that value at runtime
 * can satisfy it on the modelled value and violate it on another. riscv64 is
 * exactly that case, and is the reason this list is written out rather than
 * left to the assertion.
 *
 *   1  x86_64  — asm/page_64_types.h and pgtable_64_types.h put
 *                MODULES_VADDR at __START_KERNEL_map + KERNEL_IMAGE_SIZE, so
 *                the window IS [__START_KERNEL_map, MODULES_VADDR]: the image
 *                region, closed at the module boundary. The CPU entry area,
 *                vmalloc, vmemmap and vsyscall all fall outside it.
 *   0  riscv64 — vmalloc is below the linear map (asm/pgtable.h,
 *                VMALLOC_END == PAGE_OFFSET) but the LINEAR MAP is the
 *                occupant: asm/page.h selects PAGE_OFFSET at runtime from the
 *                VA mode, and PAGE_OFFSET_L3 (sv39) is 0xffffffd600000000 —
 *                40 GiB below VIRT_TEXT_PLAUSIBLE_MIN, growing upward with
 *                installed RAM. The header models the sv57 value, which clears
 *                the window by a wide margin; sv39 does not.
 *   0  arm64   — asm/pgtable.h has VMALLOC_START == MODULES_END ==
 * KIMAGE_VADDR, so vmalloc begins at the image and spans the window. 0  s390 —
 * vmalloc bounds are runtime variables, and the window here is effectively the
 * whole address space. 0  arm32, ppc32, x86_32, riscv32, mips32, mips64, ppc64,
 * loongarch64 — PAGE_OFFSET >= VIRT_TEXT_PLAUSIBLE_MIN, so the linear map
 * starts inside the window; the assertion below rejects a 1 here. The remaining
 * headers (m68k, microblaze, openrisc, sh, sparc) exist for the dispatch table
 * and error at compile time, so the question does not arise. */
#ifndef TEXT_WINDOW_EXCLUSIVE
#define TEXT_WINDOW_EXCLUSIVE 0
#endif
/* The one part of that claim the constants can check. kasld_addr_is_directmap()
 * spans [PAGE_OFFSET, VIRT_TEXT_PLAUSIBLE_MIN), so an architecture whose linear
 * map begins inside the text window collapses that span to nothing and then
 * reports no direct-map match for any address at all — indistinguishable from
 * having no linear map. An arch in that state cannot be exclusive. */
#if TEXT_WINDOW_EXCLUSIVE
__extension__ _Static_assert((unsigned long)PAGE_OFFSET <
                                 (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN,
                             "TEXT_WINDOW_EXCLUSIVE claims the text window "
                             "holds only the image and modules, but the linear "
                             "map begins inside it");
#endif
#ifndef MODULES_ANCHOR
#error                                                                         \
    "arch header must define MODULES_ANCHOR (MOD_ANCHOR_FIXED / _PAGE_OFFSET / _TEXT / _BRACKETS_TEXT / _RUNTIME)"
#endif
__extension__ _Static_assert(MODULES_ANCHOR == MOD_ANCHOR_FIXED ||
                                 MODULES_ANCHOR == MOD_ANCHOR_PAGE_OFFSET ||
                                 MODULES_ANCHOR == MOD_ANCHOR_TEXT ||
                                 MODULES_ANCHOR == MOD_ANCHOR_BRACKETS_TEXT ||
                                 MODULES_ANCHOR == MOD_ANCHOR_RUNTIME,
                             "MODULES_ANCHOR must be one of the five "
                             "MOD_ANCHOR_* answers");
/* Derived, never declared: one anchor, so these cannot disagree.
 *
 * RELATIVE_TO_TEXT is the unconditional claim and MAY_TRACK_TEXT the weaker one
 * that admits a runtime anchor as well. They are a strengthening pair, not two
 * independent switches: the first implies the second, both read the one axis,
 * and neither can be set without it. A rule picks by what it does with the
 * answer -- MAY_TRACK_TEXT to decide whether the code is reachable at all,
 * RELATIVE_TO_TEXT to decide whether the anchor needs establishing first. */
#define MODULES_RELATIVE_TO_TEXT (MODULES_ANCHOR == MOD_ANCHOR_TEXT)
#define MODULES_ANCHOR_IS_RUNTIME (MODULES_ANCHOR == MOD_ANCHOR_RUNTIME)
#define MODULES_MAY_TRACK_TEXT                                                 \
  (MODULES_RELATIVE_TO_TEXT || MODULES_ANCHOR_IS_RUNTIME)
#define MODULES_RELATIVE_TO_PAGE_OFFSET                                        \
  (MODULES_ANCHOR == MOD_ANCHOR_PAGE_OFFSET)

/* MODULES_BELOW_TEXT_START — which end of the image the band's low edge tracks,
 * on an arch that can track it at all. Set where MODULES_END is anchored to the
 * image START, clear where it is anchored to the image END.
 *
 * Mandatory for exactly the arches MODULES_MAY_TRACK_TEXT admits, and declared
 * here rather than left to each header because the failure is silent in the one
 * direction that matters: absent, every read takes the image-END arm, and
 * module_text_bound then derives its upper bound from the wrong end of the
 * image at the sound floor -- an over-narrowing of the text base reached by
 * omission rather than by a wrong value. -Wundef plus -Werror catches an absent
 * macro in a REACHED #if, which is why this has never fired; the #error states
 * the requirement where the axis is defined rather than relying on a warning
 * flag the Makefile leaves to CI. */
#if MODULES_MAY_TRACK_TEXT && !defined(MODULES_BELOW_TEXT_START)
#error                                                                         \
    "an arch whose module band may track the kernel image must define MODULES_BELOW_TEXT_START (1 = band anchored to the image START, 0 = to the image END)"
#endif
/* A typo'd or stale value would expand to 0 in an #if and silently match
 * nothing, so every consumer would fall to its else branch. Pin it to the four
 * declared answers. */
__extension__ _Static_assert(LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET ||
                                 LINEAR_MAP_ANCHOR == LM_ANCHOR_DRAM_BASE ||
                                 LINEAR_MAP_ANCHOR == LM_ANCHOR_LOAD_ADDR ||
                                 LINEAR_MAP_ANCHOR == LM_ANCHOR_UNKNOWABLE,
                             "LINEAR_MAP_ANCHOR must be one of the four "
                             "LM_ANCHOR_* answers");
__extension__ _Static_assert(IMAGE_LINK_BASE == LINK_BASE_CONSTANT ||
                                 IMAGE_LINK_BASE ==
                                     LINK_BASE_LOAD_PHYSICAL_ADDR ||
                                 IMAGE_LINK_BASE == LINK_BASE_VMALLOC_START ||
                                 IMAGE_LINK_BASE == LINK_BASE_VARIES,
                             "IMAGE_LINK_BASE must be one of the four "
                             "LINK_BASE_* answers");
/* A coupled arch cannot have an unknowable anchor. Text rides at a fixed offset
 * inside the linear map there, so the anchor is always the image's physical
 * base less a fixed amount, and an arch where nothing else names it answers
 * LM_ANCHOR_LOAD_ADDR. UNKNOWABLE beside the coupling flag means one of the two
 * is wrong. */
__extension__ _Static_assert(!TEXT_TRACKS_DIRECTMAP ||
                                 LINEAR_MAP_ANCHOR != LM_ANCHOR_UNKNOWABLE,
                             "TEXT_TRACKS_DIRECTMAP arch must have a knowable "
                             "linear-map anchor");
/* Derived, never declared: whether the image's physical base says nothing about
 * its virtual one, so that a fact about RAM bounds the physical base and stops
 * there.
 *
 * That is every arch whose text does not ride in the linear map, and also the
 * ones whose map starts at the load address: the image has one virtual address
 * there, wherever it was loaded. A rule that bounds the physical base from RAM
 * is gated on this. TEXT_TRACKS_DIRECTMAP answers a different question, and
 * would silence it on arm32 and riscv32. */
#define PHYS_IMAGE_BASE_INDEPENDENT                                            \
  (!TEXT_TRACKS_DIRECTMAP || LINEAR_MAP_ANCHOR == LM_ANCHOR_LOAD_ADDR)

/* ---- The linear-map base, as one axis ----------------------------------
 *
 * PAGE_OFFSET_MIN / PAGE_OFFSET_MAX bracket every linear-map base the
 * architecture admits. Required of every arch, and stated as literals rather
 * than derived: they appear in #if arithmetic and in static initialisers,
 * where a candidate array cannot be indexed.
 *
 * They exist because KERNEL_VIRT_VAS_START had quietly acquired this second
 * job, and it is not the same quantity. On mips64, loongarch64 and riscv64 the
 * kernel address space STARTS far below the linear map — VAS_START
 * 0x8000000000000000 against a PAGE_OFFSET of 0xffffffff80000000 on mips64 —
 * so reading it as "the lowest split" is wrong there, and right elsewhere only
 * by coincidence of which arches use it.
 *
 * The bracket is what Q_PAGE_OFFSET is resolved within, and it is an interval
 * on every architecture. An interval can represent any address between its
 * edges, so a base the target holds is at worst unresolved; an enumeration
 * would have to be complete for every kernel in scope, and a base missing from
 * it would be excluded outright.
 *
 * PAGE_OFFSET_CANDIDATES is the VMSPLIT boundary list, highest first, declared
 * ONLY where the base is a PRIMITIVE property of the build: a VMSPLIT choice,
 * or an architectural constant. It is what an observed kernel-text address is
 * snapped DOWN to in order to tell one split from another, and nothing reads it
 * as the set of admissible bases. Deliberately absent where the base is
 *
 *   DERIVED — arm64 and riscv64 compute it from the paging mode, which
 *     Q_VA_BITS already models as a finite set. A second list there would be
 *     two declarations obliged to agree, and riscv64's would additionally have
 *     to track kernel version (SV39 alone has had two bases). The coupling
 *     rule that maps one to the other is the single source of truth instead.
 *
 *   CONTINUOUS — x86_64 randomizes it (RANDOMIZE_MEMORY) and s390 shifts it;
 *     there is no set to enumerate.
 *
 * PAGE_OFFSET_KNOWN_AT_BUILD answers the question none of the older axes did:
 * can the ANALYSING BINARY know the target's linear-map base? That is distinct
 * from DIRECTMAP_STATIC, which asks whether the base moves at RUNTIME — a
 * property of the target kernel. A base can be perfectly static there and
 * still unknown here, which is exactly the x86_32 / arm32 VMSPLIT case. */
#ifndef PAGE_OFFSET_MIN
#error                                                                         \
    "arch header must define PAGE_OFFSET_MIN (lowest admissible linear-map base)"
#endif
#ifndef PAGE_OFFSET_MAX
#error "arch header must define PAGE_OFFSET_MAX (highest admissible base)"
#endif
#if PAGE_OFFSET_MIN > PAGE_OFFSET_MAX
#error "PAGE_OFFSET_MIN is above PAGE_OFFSET_MAX"
#endif
#if PAGE_OFFSET < PAGE_OFFSET_MIN || PAGE_OFFSET > PAGE_OFFSET_MAX
#error "the compile-time PAGE_OFFSET falls outside [PAGE_OFFSET_MIN, _MAX]"
#endif

/* Whether the boundary list exists, as a 0/1 an `#if` can combine with the
 * other axes. Not a statement about how Q_PAGE_OFFSET is represented — that is
 * an interval everywhere. */
#ifdef PAGE_OFFSET_CANDIDATES
#define PAGE_OFFSET_IS_FINITE 1
#else
#define PAGE_OFFSET_IS_FINITE 0
#endif

/* A bracket holding one address means this binary knows the target's base.
 * Any wider bracket means it does not, whatever the reason for the width. */
#define PAGE_OFFSET_KNOWN_AT_BUILD (PAGE_OFFSET_MIN == PAGE_OFFSET_MAX)

/* MODULES_RELATIVE_TO_PAGE_OFFSET is opt-in: an arch declares it 1 when its
 * module band is defined as a DELTA FROM PAGE_OFFSET rather than at fixed
 * addresses. Such an arch supplies MODULES_START_FOR(po) / MODULES_END_FOR(po)
 * -- the same arithmetic parameterised on PAGE_OFFSET -- so the orchestrator
 * can re-derive the band once the engine resolves it, and so the static macros
 * cannot drift from the relation they are an instance of.
 *
 * WHICH INSTANCE: the static MODULES_START/END must apply the relation at the
 * LOWEST PAGE_OFFSET the arch admits, not at the compile-time one. The two
 * differ wherever the split is a build choice the analysing binary cannot see
 * (arm32 and x86_32 VMSPLIT), and there the compile-time instance is a band
 * this binary's own default would have -- not the union the CONTRACT above
 * requires. It matters because the static macros are what
 * kasld_addr_is_module_band() enforces INSIDE each component, which runs
 * before the engine has resolved anything: a band drawn at the wrong split
 * discards every genuine module address at the source, and the orchestrator's
 * re-derivation comes too late to recover it. On every arch in scope the
 * lowest admissible split is KERNEL_VIRT_VAS_START, so that is the argument to
 * instantiate with; where PAGE_OFFSET cannot move the two coincide and the
 * choice is a no-op. The assertions below hold the property rather than the
 * spelling.
 *
 * Both accessors must stay integer CONSTANT EXPRESSIONS when applied to the
 * compile-time PAGE_OFFSET: MODULES_START/END appear in static initialisers and
 * in #if arithmetic.
 *
 * The default 0 means "the band is at fixed addresses": arches whose
 * PAGE_OFFSET cannot move, and MODULES_RELATIVE_TO_TEXT arches (whose band
 * follows the text base instead), are unaffected. */
#if MODULES_RELATIVE_TO_PAGE_OFFSET
#if !defined(MODULES_START_FOR) || !defined(MODULES_END_FOR)
#error "MODULES_RELATIVE_TO_PAGE_OFFSET=1 requires MODULES_START_FOR/END_FOR"
#endif
/* The union-vs-instance rule, enforced rather than merely documented: writing
 * the floor as the relation applied to the compile-time PAGE_OFFSET is the
 * mistake, and it is spelled almost identically to the correct form, so the
 * check has to be equality against the right argument. Both accessors are
 * monotone in PAGE_OFFSET, so this also fixes the floor as the widest the
 * relation can produce, whether it adds to PAGE_OFFSET or subtracts from it.
 * An arch needing a wider band widens the RELATION, which keeps the static
 * macros and the runtime projection describing the same geometry. */
#if MODULES_START != MODULES_START_FOR(KERNEL_VIRT_VAS_START)
#error "MODULES_START must instantiate the relation at the lowest split"
#endif
#if MODULES_END < MODULES_END_FOR(PAGE_OFFSET)
#error "MODULES_END is below the band's own ceiling at the compile-time split"
#endif
#endif

/* MODULES_BRACKET_TEXT is opt-in: an arch declares it as a byte size W when
 * its module allocator draws a window of at most W bytes that is GUARANTEED to
 * also contain the kernel image, then serves every module allocation from
 * inside that window. The consequence a rule can use is purely relative:
 *
 *   for every module allocation M:   |M - _text| < W
 *
 * so a single module address brackets the text base to a 2*W window, with no
 * dependence on where the band sits absolutely. That independence is the point
 * — it is what makes the axis usable on an arch whose static MODULES_START/END
 * are a wide multi-layout union rather than the live band.
 *
 * This is a DIFFERENT geometry from MODULES_RELATIVE_TO_TEXT, which means "the
 * band is at a fixed OFFSET from the text base" and yields a much tighter
 * bound via MODULES_END_TO_TEXT_OFFSET. An arch has one or the other, never
 * both; the default 0 means "no bracketing relation is claimed" and leaves
 * module_text_bracket inert.
 *
 * Soundness obligation on the arch: W must bound EVERY allocator path,
 * including fallbacks and the KASLR-disabled path, across every kernel version
 * the arch header claims to model. Understating W under-narrows the guaranteed
 * window and is a soundness bug, not a precision one. */
/* Admission and bounding are different obligations, which is why the band's
 * width and the trust placed in its edges are stated separately. Admission only
 * needs the band wide enough not to REJECT a real address; bounding also needs
 * its FLOOR low enough not to EXCLUDE one. A band whose floor moves at runtime
 * satisfies the first and fails the second.
 *
 * Declaring a level above ADMISSION requires its promise to hold under every
 * configuration the header models -- an arch whose base moves with the VA
 * width, the MMU, lowmem size or an allocator offset must not claim PINNED even
 * where its floor looks exact. See MODULES_BAND_STRENGTH above for the ladder.
 */
/* The level has a safe default, so a header that says nothing is silently
 * demoted to ADMISSION rather than rejected. That makes a half-finished
 * conversion invisible: the arch keeps a retired macro, declares no level, and
 * quietly stops bounding Q_MODULE_BASE -- a precision loss no test catches,
 * because every test asserts whatever the header declares. Name the retired
 * spellings so the omission fails the build of the arch that has it. */
#ifdef MODULES_BAND_EXACT
#error                                                                         \
    "MODULES_BAND_EXACT is retired -- declare MODULES_BAND_STRENGTH MOD_BAND_BOUNDS"
#endif
#ifdef MODULES_BASE_IS_BAND_FLOOR
#error                                                                         \
    "MODULES_BASE_IS_BAND_FLOOR is retired -- declare MODULES_BAND_STRENGTH MOD_BAND_PINNED"
#endif
#ifndef MODULES_BAND_STRENGTH
#define MODULES_BAND_STRENGTH MOD_BAND_ADMISSION
#endif
/* BOOT_IMAGE_SIZE_FLOORS_FOOTPRINT -- does a size measured on the /boot kernel
 * artefact lower-bound the image's in-memory footprint, _end - _text?
 *
 * 1 where the artefact is a boot blob holding a flat image that starts at
 * _text: a compressed or raw image the loader expands, so it never occupies
 * fewer bytes in memory than it does on disk.
 *
 * 0 where either half fails. An ELF (mips, ppc, whose bootloaders consume one
 * directly) carries symbol and section data that is never loaded, so the file
 * can be LARGER than the footprint. A riscv image is flat but starts at _start,
 * below _text, so the file also holds sections the footprint does not count.
 *
 * It governs every size taken from the file as a whole: its length, read from
 * the open file or with stat() where the content is withheld (the ordinary
 * unprivileged posture on distributions that ship /boot/vmlinuz-* mode 0600
 * inside a world-listable /boot), and the decompressed length a gzip stream
 * records. A size stated by a field or a symbol table is not measured on the
 * file and does not consult it.
 *
 * Conservative default: 0. An architecture that omits it loses a lower bound
 * and keeps every guarantee, so this needs no #error -- unlike the axes whose
 * every default is dangerous. */
#ifndef BOOT_IMAGE_SIZE_FLOORS_FOOTPRINT
#define BOOT_IMAGE_SIZE_FLOORS_FOOTPRINT 0
#endif

__extension__ _Static_assert(MODULES_BAND_STRENGTH == MOD_BAND_ADMISSION ||
                                 MODULES_BAND_STRENGTH == MOD_BAND_BOUNDS ||
                                 MODULES_BAND_STRENGTH == MOD_BAND_PINNED,
                             "MODULES_BAND_STRENGTH must be one of the three "
                             "MOD_BAND_* levels");
/* A PAGE_OFFSET-anchored band is re-derived from the resolved split, so its
 * compile-time edges describe only the compile-time split and cannot be trusted
 * beyond admission. The one cross-axis rule left: everything the ladder used to
 * need three #errors for is now the ordinal itself. */
#if MODULES_ANCHOR == MOD_ANCHOR_PAGE_OFFSET &&                                \
    MODULES_BAND_STRENGTH != MOD_BAND_ADMISSION
#error                                                                         \
    "a PAGE_OFFSET-anchored band is derived, so its compile-time edges are admission-only"
#endif

#ifndef MODULES_BRACKET_TEXT
#define MODULES_BRACKET_TEXT 0
#endif
/* The bracket width belongs to exactly one anchor, and MODULES_ANCHOR now makes
 * the exclusivity structural, so what remains is that the width and the anchor
 * agree: a width without the anchor is dead, an anchor without the width has no
 * geometry. */
__extension__ _Static_assert(
    (MODULES_BRACKET_TEXT > 0) == (MODULES_ANCHOR == MOD_ANCHOR_BRACKETS_TEXT),
    "MODULES_BRACKET_TEXT must be declared iff MODULES_ANCHOR is "
    "MOD_ANCHOR_BRACKETS_TEXT");

/* PHYS_OFFSET_EXACT is opt-in: an arch declares it 1 only when PHYS_OFFSET is
 * the genuine runtime linear-map physical base (see the contract banner). The
 * default 0 keeps the page_offset_base recovery inert on arches where the
 * offset is a placeholder, so a new arch cannot silently emit an unsound base.
 */
#ifndef PHYS_OFFSET_EXACT
#define PHYS_OFFSET_EXACT 0
#endif

/* PHYS_OFFSET_EXACT is the STRICTLY STRONGER claim, and the two are easy to
 * mistake for one question. LINEAR_MAP_ANCHOR says WHICH QUANTITY the anchor is
 * — the PHYS_OFFSET symbol, the DRAM base, the image's own load address, or
 * nothing reachable.
 * PHYS_OFFSET_EXACT says that the VALUE THIS BINARY COMPILED IN for that symbol
 * is also the target's. The first can hold while the second fails, whenever the
 * symbol is a per-platform constant: MIPS anchors the linear map at PHYS_OFFSET
 * (so LM_ANCHOR_PHYS_OFFSET) yet lets the platform set it — 0x08000000 on ip22
 * and pic32, 0x20000000 on ip28, or PFN_PHYS(ARCH_PFN_OFFSET) under
 * CONFIG_MIPS_AUTO_PFN_OFFSET — while KASLD compiles 0. So the implication runs
 * one way only, and asserting it is what stops the pair silently disagreeing.
 *
 * The converse is deliberately NOT asserted. x86_32, ppc64, loongarch64 and
 * s390 all anchor at a genuinely fixed 0 and could carry PHYS_OFFSET_EXACT=1;
 * they do not today, which costs precision (proc_kcore states no direct-map
 * base there) and never soundness. Promoting them is a
 * deliberate per-arch decision with its own validation, not something to derive
 * from this axis. */
__extension__ _Static_assert(!PHYS_OFFSET_EXACT ||
                                 LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET,
                             "PHYS_OFFSET_EXACT requires the anchor to BE "
                             "PHYS_OFFSET");

/* Canonical directmap projections (both directions). Defined once here, gated
 * by the same predicate on every arch. Callers must use `#ifdef
 * phys_to_directmap_virt` or `#ifdef directmap_virt_to_phys` — unsound arches
 * don't get the macro, so forgetting the guard fails to compile rather than
 * silently emitting a wrong observation. Both macros are bijective on a
 * static linear map and share the same gate.
 *
 * The gate asks for both constants. PHYS_OFFSET has to be the linear map's
 * anchor (LINEAR_MAP_ANCHOR): riscv32 fixes PAGE_OFFSET and maps the image's
 * load address there, which no constant names. PAGE_OFFSET has to be the
 * target's.
 *
 * For PAGE_OFFSET that is PAGE_OFFSET_KNOWN_AT_BUILD, not DIRECTMAP_STATIC.
 * Substituting the compile-time value is sound only where this binary knows the
 * target's base; that the target keeps it still is necessary but not
 * sufficient. On the VMSPLIT arches the two diverge, and projecting there
 * manufactures a direct-map address that is off by the difference between the
 * analysing build's split and the target's — an address indistinguishable from
 * a genuine leak once it reaches the evidence set, which the engine then reads
 * back as the base it was built from. Those arches get no macro, so every
 * caller falls to its existing decoupled branch and the linear map is
 * reconstructed from real leaks or not at all. */
#if PAGE_OFFSET_KNOWN_AT_BUILD && LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET
/* A directmap virtual address is by construction >= PAGE_OFFSET. A projection
 * where (p - PHYS_OFFSET) underflows or (+ PAGE_OFFSET) wraps the word -- a
 * high physical reserved region on a 32-bit arch -- is therefore not a
 * directmap address; it is discarded (0) so the VAS parser drops it rather than
 * admitting a below-PAGE_OFFSET phantom that could reject a true text leak. The
 * bijection holds only for a real linear-map input, so directmap_virt_to_phys
 * rejects any virtual below PAGE_OFFSET the same way. Kept as function-like
 * macros so the
 * `#ifdef phys_to_directmap_virt` gate at call sites still selects them. */
static inline unsigned long kasld__phys_to_directmap_virt(unsigned long p) {
  unsigned long v = (unsigned long)(p - PHYS_OFFSET + PAGE_OFFSET);
  if (v < (unsigned long)PAGE_OFFSET) /* wrapped below the linear-map base */
    return 0;
  return v;
}
static inline unsigned long kasld__directmap_virt_to_phys(unsigned long v) {
  if (v < (unsigned long)PAGE_OFFSET)
    return 0;
  return (unsigned long)(v - PAGE_OFFSET + PHYS_OFFSET);
}
#define phys_to_directmap_virt(p)                                              \
  kasld__phys_to_directmap_virt((unsigned long)(p))
#define directmap_virt_to_phys(v)                                              \
  kasld__directmap_virt_to_phys((unsigned long)(v))
#endif

/* Self-enforcing restatement of the gate above. Trivially satisfied as written,
 * and that is the point: widening the condition to any predicate that does not
 * imply both halves breaks the build on the arches where the substitution would
 * be a guess, instead of quietly producing direct-map addresses computed from
 * the wrong base. Every caller is #ifdef-guarded WITH a fallback, so removing
 * the macro fails nothing at compile time — this is the only compile-time
 * backstop the projection has. */
#if defined(phys_to_directmap_virt) &&                                         \
    !(PAGE_OFFSET_KNOWN_AT_BUILD &&                                            \
      LINEAR_MAP_ANCHOR == LM_ANCHOR_PHYS_OFFSET)
#error                                                                         \
    "the compile-time directmap projection requires PAGE_OFFSET_KNOWN_AT_BUILD and LM_ANCHOR_PHYS_OFFSET"
#endif

/* =========================================================================
 * Page-frame number conversion
 *
 * 1 iff this architecture admits exactly one page size, so a page-frame number
 * -- which counts the TARGET kernel's pages -- can be converted to a byte
 * address with a compile-time constant. Derived from the arch header's pair,
 * never declared: an arch cannot then claim a page size it does not admit, and
 * a mistyped axis value fails to compile instead of expanding to 0.
 *
 * Where the edges differ the multiplier is not knowable at build time, and the
 * error is not small: mips and loongarch64 reach 64 KiB and 32-bit powerpc
 * reaches 256 KiB, so a PFN converted at 4 KiB understates a physical address
 * by up to 64x. Understating the top of physical memory is precisely how a
 * bound derived from it lands past truth, which is why this is a gate rather
 * than a comment.
 * ========================================================================= */
#define PAGE_SIZE_KNOWN_AT_BUILD (PAGE_SIZE_MIN == PAGE_SIZE_MAX)

#if PAGE_SIZE_KNOWN_AT_BUILD
/* pfn_to_phys(pfn): first byte of the frame. phys_to_pfn(p): the frame holding
 * `p`. Defined ONLY where the page size is single-valued, so a conversion that
 * needs the target's runtime size cannot silently reach a constant instead:
 * the call does not compile on the arches where the constant would be wrong.
 * Callers must #ifdef and take SF_PAGE_SIZE on the other path.
 *
 * pfn_to_phys returns 0 on overflow rather than a wrapped address, so a caller
 * bounding a window from it cannot be handed a small number for a huge frame.
 */
static inline unsigned long kasld__pfn_to_phys(unsigned long pfn) {
  if (pfn > (unsigned long)-1 / (unsigned long)PAGE_SIZE_MIN)
    return 0;
  return pfn * (unsigned long)PAGE_SIZE_MIN;
}
static inline unsigned long kasld__phys_to_pfn(unsigned long p) {
  return p / (unsigned long)PAGE_SIZE_MIN;
}
#define pfn_to_phys(pfn) kasld__pfn_to_phys((unsigned long)(pfn))
#define phys_to_pfn(p) kasld__phys_to_pfn((unsigned long)(p))
#endif

/* Self-enforcing restatement of the gate above, in the same shape as the
 * directmap projection's. Trivially satisfied as written; widening the
 * condition to a predicate that does not imply PAGE_SIZE_KNOWN_AT_BUILD breaks
 * the build on the arches where the multiplier would be a guess, rather than
 * quietly producing physical addresses computed from the wrong page size. */
#if defined(pfn_to_phys) && !PAGE_SIZE_KNOWN_AT_BUILD
#error "pfn_to_phys requires PAGE_SIZE_KNOWN_AT_BUILD"
#endif

/* The linear-map base where this build genuinely knows it, 0 where it does not.
 *
 * For presentation. A renderer stating an address is asserting it, so it may
 * name the compile-time PAGE_OFFSET only where exactly one base is admissible
 * and that constant is therefore the runtime one. Everywhere else the honest
 * output is "unknown", never the link-time seed dressed as a measurement — that
 * regressed twice, once printing 0xc0008000 for a _text that was really at
 * 0x80008000. Returning 0 rather than a guess lets the caller fall through to
 * its own "not established" path.
 *
 * Exists so no renderer has to name PAGE_OFFSET at all: the licence lives here
 * once, in a name that states it, instead of being re-derived at each site from
 * whichever axes looked relevant. */
static inline unsigned long kasld_page_offset_if_known(void) {
#if PAGE_OFFSET_KNOWN_AT_BUILD
  return (unsigned long)PAGE_OFFSET;
#else
  return 0;
#endif
}

/* Conservative lower edges of Q_VIRT_IMAGE_BASE / Q_PHYS_IMAGE_BASE windows.
 *
 * VIRT_TEXT_MIN_DEFAULT_CONFIG / KERNEL_PHYS_DEFAULT can bake in configurable
 * Kconfig values (currently x86_64 with CONFIG_PHYSICAL_START) at their
 * *default*. Real kernels built with a smaller value place text below that
 * floor, and the engine's window then excludes truth. VIRT_TEXT_MIN_ANY_CONFIG
 * / PHYS_MIN_ANY_CONFIG are the *wider* variants — the smallest practical
 * value across all reasonable Kconfig choices on the arch — used by
 * quantities.c as the honest-top floor.
 *
 * Arches without configurable floors default these to the default-build floor
 * (no widening). The physical_start_lower_bound rule restores the tight
 * floor via a learned SF_PHYSICAL_START (CONF_PARSED) or the compile-time
 * default (CONF_HEURISTIC), overridable by any real evidence. */
#ifndef VIRT_TEXT_MIN_ANY_CONFIG
#define VIRT_TEXT_MIN_ANY_CONFIG VIRT_TEXT_MIN_DEFAULT_CONFIG
#endif
/* Honest-top ceiling counterpart: defaults to the KASLR window top; an arch
 * whose honest top must span more than one text-base layout (arm64 sub-48
 * VA_BITS) widens it. Widen-only — never below VIRT_TEXT_MAX_DEFAULT_CONFIG. */
#ifndef VIRT_TEXT_MAX_ANY_CONFIG
#define VIRT_TEXT_MAX_ANY_CONFIG VIRT_TEXT_MAX_DEFAULT_CONFIG
#endif
/* PHYS_MIN_ANY_CONFIG's default is deferred until after KERNEL_PHYS_DEFAULT is
 * resolved below — its guard tests defined(KERNEL_PHYS_DEFAULT), which most
 * arches acquire from PHYS_PLAUSIBLE_MIN further down rather than by declaring
 * it. */

/* KASLR randomization window defaults (override per-arch when narrower) */
#ifndef VIRT_TEXT_MIN_DEFAULT_CONFIG
#define VIRT_TEXT_MIN_DEFAULT_CONFIG VIRT_TEXT_PLAUSIBLE_MIN
#endif
#ifndef VIRT_TEXT_MAX_DEFAULT_CONFIG
#define VIRT_TEXT_MAX_DEFAULT_CONFIG VIRT_TEXT_PLAUSIBLE_MAX
#endif
#ifndef KASLR_VIRT_ALIGN
#define KASLR_VIRT_ALIGN IMAGE_ALIGN
#endif

/* The validation range must contain the honest top. quantities.c seeds
 * Q_VIRT_IMAGE_BASE from [VIRT_TEXT_MIN_ANY_CONFIG, VIRT_TEXT_MAX_ANY_CONFIG],
 * while coupling_validate rejects a text observation outside
 * [VIRT_TEXT_PLAUSIBLE_MIN, VIRT_TEXT_PLAUSIBLE_MAX]. If the validation range
 * is the narrower of the two, addresses exist that the engine searches for yet
 * discards on sight: a true text leak landing there is curated out, no pin
 * fires, and the window never narrows. Widening the honest top to cover a
 * second text-base layout therefore has to carry the validation range with it.
 */
#if VIRT_TEXT_PLAUSIBLE_MIN > VIRT_TEXT_MIN_ANY_CONFIG
#error                                                                         \
    "VIRT_TEXT_PLAUSIBLE_MIN is above the honest-top floor VIRT_TEXT_MIN_ANY_CONFIG"
#endif
#if VIRT_TEXT_PLAUSIBLE_MAX < VIRT_TEXT_MAX_ANY_CONFIG
#error                                                                         \
    "VIRT_TEXT_PLAUSIBLE_MAX is below the honest-top ceiling VIRT_TEXT_MAX_ANY_CONFIG"
#endif

/* Soundness gate for rounding an image-base bound to the KASLR grid, as
 * image_base_grid_align and the kasld_{floor,ceil}_{virt,phys}_text_bound()
 * helpers do. That is sound only if _text's residue modulo the grid is an
 * architectural constant (= KERNEL_VIRT_TEXT_DEFAULT mod KASLR_VIRT_ALIGN, and
 * 0 modulo KASLR_PHYS_ALIGN) across every in-scope kernel:
 * true where KASLR places the base on the grid, or a fixed linker offset
 * guarantees it. 0 where the offset is config-dependent (arm32: TEXT_OFFSET
 * varies by config and _stext is padded to the section boundary), so snapping
 * could floor a bound below the true base.
 *
 * DECLARED BY EVERY ARCH HEADER; there is no default. A permissive one is the
 * wrong way round: the failure it admits is a bound raised PAST the true base,
 * which drops the truth out of the guaranteed window -- the one thing that
 * window promises. Sixteen of seventeen headers once took "the residue is
 * fixed" by silence, which is a claim about a kernel's linker layout that
 * nobody had made.
 *
 * State WHICH basis the answer rests on, because they are not equally strong:
 *
 *   by construction -- the residue is zero (the image starts on the granule),
 *     or the arch models no KASLR so the base is the compile-time default and
 *     the residue is right by definition. Nothing can drift.
 *   observed        -- the residue is non-zero and emerges from something the
 *     kernel is free to change, such as the size of a boot-code section. Real
 *     builds agreeing is evidence, not a guarantee, and 0 is the answer unless
 *     the sharpening is worth the risk.
 *
 * Enforced by the mandatory-macro block near the top of this header; there is
 * deliberately no #define here to fall back to. */

/* IMAGE_BASE_MIN_GRID -- where IMAGE_BASE_RESIDUE_FIXED is 0, an alignment
 * _text still has in every configuration, on both axes. The helpers round to it
 * in place of the KASLR granule, which is what lets a leaked _stext resolve to
 * one address on mips, where the head gap is a range narrower than a page.
 *
 * 1 says nothing coarser than a byte is established, and leaves bounds as they
 * are. It is not used where the residue is fixed, since the granule itself is
 * then the grid. */
#ifndef IMAGE_BASE_MIN_GRID
#define IMAGE_BASE_MIN_GRID 1ul
#endif
#if IMAGE_BASE_RESIDUE_FIXED && IMAGE_BASE_MIN_GRID > 1
#error "IMAGE_BASE_MIN_GRID has no effect where IMAGE_BASE_RESIDUE_FIXED is 1"
#endif

/* Physical firmware load offset (DRAM base -> phys image base). 0 where
 * firmware loads the image at the DRAM base; riscv64 overrides to 2 MiB
 * (OpenSBI). Defined here so the OpenSBI component (compiled for every arch)
 * builds everywhere; only riscv64 code uses a nonzero value, and generic rules
 * must not reference it. */
#ifndef RISCV_PHYS_LOAD_OFFSET
#define RISCV_PHYS_LOAD_OFFSET 0ul
#endif

/* Where a DEFAULT build loads the image physically: the architecture's lowest
 * usable physical address plus the image's head offset. An arch whose default
 * load offset is not IMAGE_BASE_OFFSET (riscv64) defines this itself.
 *
 * There is deliberately no ceiling counterpart. The physical base is set by
 * where the board puts DRAM rather than by the VA layout, so no header can
 * state a default-build ceiling; PHYS_PLAUSIBLE_MAX -- a heuristic, not an
 * architectural limit -- is the only ceiling there is, and a rule reading it
 * says so at the point of use. The virtual axis DOES have both edges, because
 * the VA layout fixes them at build time. */
#if defined(PHYS_PLAUSIBLE_MIN) && !defined(KERNEL_PHYS_DEFAULT)
#define KERNEL_PHYS_DEFAULT (PHYS_PLAUSIBLE_MIN + IMAGE_BASE_OFFSET)
#endif
/* Conservative lower edge of the Q_PHYS_IMAGE_BASE window (see the virtual
 * counterpart above). Must follow the KERNEL_PHYS_DEFAULT derivation: the guard
 * is evaluated eagerly, so placing it earlier would silently skip on every arch
 * that acquires KERNEL_PHYS_DEFAULT from the chain just above, leaving the
 * macro undefined. Arches needing a wider floor (x86_64 CONFIG_PHYSICAL_START,
 * s390 identity map, riscv64 DRAM placement) define PHYS_MIN_ANY_CONFIG
 * themselves; the rest default to the default build's load address.
 *
 * A rule that skips a physical bound for being no better than the window's own
 * floor compares it with this constant. KERNEL_PHYS_DEFAULT can sit above the
 * floor, and comparing with that discards bounds that would have narrowed. */
#if defined(KERNEL_PHYS_DEFAULT) && !defined(PHYS_MIN_ANY_CONFIG)
#define PHYS_MIN_ANY_CONFIG KERNEL_PHYS_DEFAULT
#endif
#ifndef KASLR_PHYS_ALIGN
#define KASLR_PHYS_ALIGN IMAGE_ALIGN
#endif

/* KASLR_ALIGN_FIXED — 1 where KASLR_VIRT_ALIGN / KASLR_PHYS_ALIGN are the slot
 * granularity ITSELF rather than a minimum under a per-build one, so a count
 * taken over that grain is the size of the set the kernel drew from rather than
 * a ceiling over it.
 *
 * The distinction is the same one the alignment lattice carries (see
 * estimate.h): the granularity is proven from below by default, and a source
 * that establishes the value closes it from above as well. Here the source is
 * the architecture, for the arches whose placement code steps by a constant
 * with no config in it -- so no evidence is needed and every run on them can
 * state the value.
 *
 * Set it only after reading that architecture's placement code, and for BOTH
 * axes: kaslr_align_arch_default emits the physical and virtual constraints
 * alike, so a decoupled arch needs the physical base's granularity established
 * separately from the virtual one.
 *
 * Defaults to 0, which is the floor every architecture can honestly claim.
 * Omitting it -- or misspelling it, which expands to 0 -- costs precision in a
 * candidate count and never soundness in a window. */
#ifndef KASLR_ALIGN_FIXED
#define KASLR_ALIGN_FIXED 0
#endif

/* PAGE_OFFSET_FIXED — 1 when the direct-map base is a compile-time
 * architectural constant, so a virt_page_offset reconstructed from a direct-map
 * leak may be pinned to a single value; 0 when that base is runtime-variable
 * and such a reconstruction must stay a window. The base is variable on x86_64
 * (RANDOMIZE_MEMORY slides it) and on the decoupled arches whose linear-map
 * base tracks RAM/firmware placement (arm64 memstart_addr, riscv64
 * kernel_map.page_offset, s390 __identity_base). That predicate — the base
 * stays put at runtime — is exactly what DIRECTMAP_STATIC asserts, so
 * PAGE_OFFSET_FIXED IS DIRECTMAP_STATIC — one source of truth; two flags would
 * drift. Pinning a LEAKED base needs only that it not move, NOT that this build
 * know it in advance; the compile-time projection macros are the ones gated on
 * PAGE_OFFSET_KNOWN_AT_BUILD, which the VMSPLIT arches fail while still being
 * DIRECTMAP_STATIC. */
#define PAGE_OFFSET_FIXED DIRECTMAP_STATIC

/* STEXT_OFFSET — the head gap: _stext - _text (image base). The engine's one
 * virtual text quantity is the IMAGE BASE (_text); _stext is a projection,
 * _stext = _text + STEXT_OFFSET. This is distinct from IMAGE_BASE_OFFSET (the
 * alignment residue: where _text sits within its KASLR-alignment granule, used
 * only by the residue-aware floor). Zero on every arch where _text == _stext;
 * non-zero only where a fixed header precedes _stext (arm64 .head.text =
 * 0x10000).
 *
 * This compile-time constant is a FALLBACK. When the real _text symbol is
 * observable (proc_kallsyms emits it as a KERNEL_IMAGE base), the engine
 * anchors the image base on that symbol at runtime and STEXT_OFFSET is never
 * consulted — version-proof. The constant only bridges the gap for _stext-only
 * sources (e.g. a /proc/kallsyms with no _text) and the _stext display
 * projection when no _text leak exists. Used at two edges:
 * kasld_image_base_from() (IN), _stext display (OUT).
 *
 * It is an ESTIMATE, not a bound: the gap this build most likely has, which is
 * what the two edges above want, since both feed the LIKELY answer. It must
 * never bound the guaranteed window -- STEXT_OFFSET_MIN and STEXT_OFFSET_MAX
 * are the sound floor and ceiling, and they are what the engine reads.
 *
 * The three are one value on an arch whose linker fixes the gap, and that is
 * the common case; the defaults collapse them so such an arch states one
 * number. Where they differ, keeping them apart is what stops a floor being
 * printed as a measurement, or an estimate being trusted as a bound. */
#ifndef STEXT_OFFSET
#define STEXT_OFFSET 0ul
#endif

/* STEXT_OFFSET_MAX — the largest the head gap can be on this arch.
 *
 * STEXT_OFFSET is only a usable conversion where the LINKER fixes the gap. It
 * does not everywhere:
 *
 *   arm32  .head.text is followed by ALIGN(1<<SECTION_SHIFT) under
 *          CONFIG_STRICT_KERNEL_RWX, so _stext is rounded up to a section
 *          boundary and the gap depends on where _text sits inside the granule
 *          -- 1 MiB with 2-level paging, 2 MiB under LPAE, and different again
 *          with CONFIG_ARM_MPU or another TEXT_OFFSET. Observed 0xf8000 on
 *          both a 6.12 and a 7.0 build, which is the ALIGN, not a constant.
 *   mips   head.S reserves `.fill 0x400` before EXPORT(_stext) -- a real
 *          constant, but `#ifndef CONFIG_NO_EXCEPT_FILL`, and five platforms
 *          select it (MIPS_GENERIC_KERNEL, BMIPS_GENERIC, BCM47XX, LANTIQ,
 *          MACH_LOONGSON64), where the gap is 0.
 *
 * So the gap is a RANGE: it lies in [STEXT_OFFSET_MIN, STEXT_OFFSET_MAX], and
 * STEXT_OFFSET is the value inside that range this build most likely has.
 * Where the two edges are equal the gap is exact and a _stext witness
 * determines the image base. Where they differ it only bounds it, and pinning
 * would put the guaranteed window a gap away from the truth -- which is what a
 * _stext-only arm32 kernel did: pinned to _stext, 0xf8000 above the real _text,
 * with the true base outside the window the tool called guaranteed.
 *
 * Both default to STEXT_OFFSET, so an arch whose linker fixes the gap states
 * one number and keeps the pin. */
#ifndef STEXT_OFFSET_MIN
#define STEXT_OFFSET_MIN STEXT_OFFSET
#endif
#ifndef STEXT_OFFSET_MAX
#define STEXT_OFFSET_MAX STEXT_OFFSET
#endif

/* STEXT_OFFSET_MAX may also say the gap has no ceiling this side can state.
 *
 * loongarch64 is the case: _stext is ALIGN(sizeof(.head.text), 64K) above _text
 * (PECOFF_SEGMENT_ALIGN), so the gap is a multiple of 64 KiB set by however
 * much head code the build has, and HEAD_TEXT_SECTION fixes no size. arm32's
 * ceiling is real -- SECTION_SHIFT is at most 21, capping it at 2 MiB -- but
 * there is no equivalent here, and a chosen number would be a guess with a
 * soundness claim attached, which is the failure this range exists to remove.
 *
 * Unbounded means a _stext witness gives the upper edge only: _text <= _stext,
 * true for any gap. The lower edge comes from whatever else the engine holds.
 */
#define KASLD_STEXT_GAP_UNBOUNDED (~0ul)

/* The range is the whole of what an arch states about a gap its linker does not
 * fix. A set of admissible values would be tighter where one exists, but on
 * each arch whose gap is a range some term is outside the header's reach --
 * arm32's TEXT_OFFSET varies with CONFIG_ARM_MPU, loongarch64's head section
 * has no fixed size, and arm64 has eras whose head carries no padding at all,
 * leaving the gap as that section's own size. Where a set could be closed the
 * span is narrower than the base grid and carving it buys nothing: mips admits
 * 0 or 0x400 against a 64 KiB grid. An incomplete set is worse than the range
 * it replaces, because it excludes a real build while looking tight.
 */

/* 1 when a _stext witness determines the image base, 0 when it only bounds it.
 * Keyed on the two SOUND edges: the estimate sits between them and says nothing
 * about whether the gap is fixed. */
#define STEXT_GAP_EXACT                                                        \
  ((unsigned long)STEXT_OFFSET_MAX == (unsigned long)STEXT_OFFSET_MIN)

/* 1 when the gap has a stated ceiling, so the witness gives both edges. */
#define STEXT_GAP_BOUNDED                                                      \
  (!STEXT_GAP_EXACT &&                                                         \
   (unsigned long)STEXT_OFFSET_MAX != KASLD_STEXT_GAP_UNBOUNDED)

/* The estimate must lie inside the sound range, or a consumer reading it would
 * contradict one that reads the edges. Checked here rather than trusted: the
 * three are set in separate places in each arch header and drift silently. */
#if STEXT_OFFSET_MIN > STEXT_OFFSET
#error "STEXT_OFFSET_MIN exceeds STEXT_OFFSET: the estimate is below the floor"
#endif
#if STEXT_OFFSET_MAX != KASLD_STEXT_GAP_UNBOUNDED &&                           \
    STEXT_OFFSET > STEXT_OFFSET_MAX
#error                                                                         \
    "STEXT_OFFSET exceeds STEXT_OFFSET_MAX: the estimate is above the ceiling"
#endif

/* Alignment granularity the kernel randomizes the CONFIG_RANDOMIZE_MEMORY
 * region bases (direct map / vmalloc / vmemmap) to — kernel_randomize_memory()
 * places each on a PUD_SIZE boundary on x86_64. Used only to report the
 * residual positional entropy of a bounded region base (window / align =
 * candidate positions). 0 = the arch does not randomize these regions, so no
 * entropy is reported. */
#ifndef RANDOMIZE_MEMORY_ALIGN
#define RANDOMIZE_MEMORY_ALIGN 0
#endif

/* 1 iff the compile-time PAGE_OFFSET is the GUARANTEED runtime value on this
 * arch — i.e. virt_page_offset cannot vary by config
 * (VMSPLIT/CONFIG_PAGE_OFFSET), paging mode (arm64 VA_BITS, riscv SATP), or
 * randomization (x86_64 RANDOMIZE_MEMORY, s390). Only then is pinning
 * Q_PAGE_OFFSET to PAGE_OFFSET sound with no evidence. Set per-arch (mips
 * CKSEG0, ppc64 book3s linear base); defaults to 0 (the honest window is kept
 * until a landmark/probe resolves it).
 */
#ifndef PAGE_OFFSET_INVARIANT
#define PAGE_OFFSET_INVARIANT 0
#endif

/* 1 where the mmap user/kernel split (TASK_SIZE) equals PAGE_OFFSET exactly, so
 * a TASK_SIZE measurement (mmap_brute_vmsplit) bounds PAGE_OFFSET soundly. Set
 * only on x86_32 (page_32_types.h: TASK_SIZE == __PAGE_OFFSET). Defaults to 0 —
 * notably arm32, where TASK_SIZE = PAGE_OFFSET - 16 MiB sits a gap below it. */
#ifndef TASK_SIZE_IS_PAGE_OFFSET
#define TASK_SIZE_IS_PAGE_OFFSET 0
#endif

/* 1 iff CONFIG_PAGE_OFFSET is the AUTHORITATIVE runtime virt_page_offset on
 * this arch — i.e. virt_page_offset is a pure compile-time constant set by the
 * config/VMSPLIT and cannot be overridden at boot. True on x86_32/arm32/ppc32
 * (user/kernel split is fixed at build). NOT true on riscv64
 * (CONFIG_PAGE_OFFSET reflects the built SATP mode but the kernel may boot a
 * narrower mode) or arm64 (VA_BITS), so those must use the runtime probe, not
 * the config. Defaults to 0. */
#ifndef PAGE_OFFSET_FROM_CONFIG
#define PAGE_OFFSET_FROM_CONFIG 0
#endif

/* "KASLR-off ⇒ engine pins virt text base to the arch default" contract.
 *
 * On arches where this is 1, the absence of KASLR (nokaslr cmdline, kernel
 * compiled without CONFIG_RANDOMIZE_BASE, or an arch-specific equivalent) means
 * the kernel sits at the address returned by `arch_default_text_base()` below.
 * The virt_kaslr_disabled_pin rule pins Q_VIRT_IMAGE_BASE to that value when
 * SF_VIRT_KASLR_DISABLED is present, with a window-containment backstop
 * that refuses to pin if the computed default falls outside the honest
 * window (a misconfig the arch_default_text_base() formula does not model).
 *
 * MUST stay 0 (default) where pinning to a single compile-time default would be
 * wrong: arches whose bootloader can relocate the image even without KASLR
 * (CONFIG_RELOCATABLE in practice — x86_32, arm32, ppc, mips), and arches whose
 * no-KASLR base is layout-dependent and resolved by a bespoke rule instead
 * (riscv64: linear-map vs KERNEL_LINK_ADDR text — see rule_riscv64_text_base).
 * An arch that sets this explicitly, either way, states why beside the define:
 * raising it, or declining to raise it despite having a KASLR-off signal to act
 * on. */
#ifndef KASLR_DISABLED_PINS_VIRT_TEXT
#define KASLR_DISABLED_PINS_VIRT_TEXT 0
#endif

/* Per-arch derivation of the no-KASLR text base. Default stub never used (the
 * rule is gated on KASLR_DISABLED_PINS_VIRT_TEXT, which is 0 here). Arch
 * headers override with the actual constant. If a future arch needs to derive
 * this from engine-resolved quantities (PAGE_OFFSET, VA_BITS,
 * CONFIG_PHYSICAL_START …), extend the signature and add dependency gating to
 * the rule then. */
#ifndef KASLD_ARCH_DEFAULT_TEXT_BASE_DEFINED
static inline unsigned long arch_default_text_base(void) { return 0; }
#endif

/* Pin contract for the *physical* text base under KASLR-off. Parallel axis to
 * KASLR_DISABLED_PINS_VIRT_TEXT and orthogonal to it: virt and phys KASLR
 * offsets are not always linked, so per-arch reality decides per-quantity.
 *
 * 1 on arches where the compile-time physical default is the address to expect
 * once SF_PHYS_KASLR_DISABLED holds — i.e. the kernel's own
 * decompressor/relocator respects nokaslr for BOTH virt and phys. How firmly
 * the pin states that address is phys_kaslr_disabled_pin's decision:
 *   x86_64 (choose_random_location returns early; the image stays where the
 *           boot loader put it, which is LOAD_PHYSICAL_ADDR by preference and
 *           is certain only for a kernel built without CONFIG_RELOCATABLE)
 *   loongarch64 (kaslr_disabled() short-circuits relocate.c; image stays at
 *           VMLINUX_LOAD_ADDRESS = PAGE_OFFSET + IMAGE_BASE_OFFSET)
 *
 * MUST stay 0 (default) where the phys load is bootloader / platform /
 * memstart-determined and not a fixed compile-time value, even when
 * SF_PHYS_KASLR_DISABLED is true:
 *   arm64 (memstart_addr from DT/EFI; no compile-time default)
 *   riscv64 (DRAM_BASE varies by platform — QEMU virt 0x80000000,
 *            StarFive 0x40000000, ...)
 *   s390 (independent __kaslr_offset_phys; the fact may be true but the
 *         phys placement is not pinnable to a compile-time default) */
#ifndef KASLR_DISABLED_PINS_PHYS
#define KASLR_DISABLED_PINS_PHYS 0
#endif

/* Per-arch derivation of the no-KASLR physical text base. Parallel to
 * arch_default_text_base(). Default stub never used (the rule is gated on
 * KASLR_DISABLED_PINS_PHYS, which is 0 here). Arch headers override only when
 * KASLR_DISABLED_PINS_PHYS=1. */
#ifndef KASLD_ARCH_DEFAULT_PHYS_TEXT_BASE_DEFINED
static inline unsigned long arch_default_phys_text_base(void) { return 0; }
#endif

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

/* Filesystem-fact reads route through the KASLD_SYSROOT redirection layer so a
 * copied filesystem tree can be analyzed offline. api.h is kasld's universal
 * include root, so pulling it here makes the wrappers visible in every
 * translation unit. */
#include "sysroot.h"

/* Parse an address out of kernel-supplied text.
 *
 * `base` is strtoul's (16 for the usual bare hex, 0 to honour a 0x prefix, 10
 * for the decimal fields in /proc/<pid>/stat and the iscsi transport handle).
 * Returns 1 and stores the value on success. Returns 0 — leaving *out
 * untouched — when the field holds no digits, holds a sign, or holds an address
 * too wide for this build's word. When `end` is non-NULL it receives the first
 * unconsumed character, so a caller walking a line can still step past a field
 * it rejected; on a no-digits or signed failure that is the original start, so
 * a moved end pointer means digits were consumed (see
 * kasld_addr_refused_wide).
 *
 * Width is the point. An address the analysing build cannot represent is not a
 * parse error to paper over: a 32-bit binary reading a PAE `/proc/iomem`, or
 * any 64-bit kernel, is being handed values it has no room for. Truncating one
 * yields a plausible wrong address that enters the evidence set at the same
 * confidence as a correct one — `sscanf("%lx")` on "100000000-13fffffff"
 * reports success and hands back 0x0-0x3fffffff. Parsing at 64-bit width and
 * range-checking against the word makes that unrepresentable value a refusal
 * instead, which the caller can report honestly. */
/* After a failed kasld_addr_parse, tells a field that held digits this build
 * cannot represent apart from one that held no digits at all. `end` is the
 * pointer the failed parse reported.
 *
 * The distinction matters to any caller accumulating an aggregate: a merely
 * malformed field says nothing, while one that was too wide means a real span
 * exists above everything gathered so far, and a bound derived from that
 * aggregate would understate it. */
static inline int kasld_addr_refused_wide(const char *s, const char *end) {
  return end != NULL && end != s;
}

/* Does a 64-bit address value fit this build's address word? An address the
 * analysing word cannot hold is refused rather than narrowed, for the reason
 * above: the low half of a wider pointer is itself a plausible address, and it
 * would enter the evidence set at the confidence of a correct one. A value
 * reconstructed from binary fields rather than parsed from text needs this
 * check before the narrowing cast; a text field gets it from
 * kasld_addr_parse. */
static inline int kasld_addr_fits(unsigned long long v) {
  return v <= (unsigned long long)(kasld_addr_t)-1;
}

static inline int kasld_addr_parse(const char *s, int base, kasld_addr_t *out,
                                   const char **end) {
  const char *p = s;
  /* strtoull skips leading whitespace, which callers rely on, but it also
   * accepts a sign and NEGATES: "-1" converts to ULLONG_MAX with no ERANGE, so
   * a signed field would be reported as a successful parse of a huge address —
   * exactly the plausible-wrong-value this refuses everywhere else. An address
   * field never carries a sign, so stop before one. */
  while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\f' ||
         *p == '\v')
    p++;
  if (*p == '-' || *p == '+') {
    if (end)
      *end = s;
    return 0;
  }

  char *e;
  errno = 0;
  unsigned long long v = strtoull(p, &e, base);
  if (e == p) {
    /* No digits at all. Report the ORIGINAL start, not the position after the
     * whitespace: a caller distinguishes "held nothing" from "held something
     * too wide" by whether the end pointer moved, and skipped blanks are not
     * progress. */
    if (end)
      *end = s;
    return 0;
  }
  if (end)
    *end = e;
  if (errno == ERANGE)
    return 0;
  if (!kasld_addr_fits(v))
    return 0; /* wider than this build's address type */
  *out = (kasld_addr_t)v;
  return 1;
}

/* Generic [lo, hi] half-open or inclusive range; semantics decided by the
 * caller. Used by component-side region accumulators (dmesg_* parsers,
 * sysfs walkers) that aggregate per-line spans before emitting a result. */
struct addr_range {
  unsigned long lo;
  unsigned long hi;
  /* Set when a span could not be represented in the word and was dropped. The
   * aggregate is then partial in a known direction — an unrepresentable span
   * lies above every representable one — so `lo` remains a sound floor while
   * `hi` understates the top and must not be published as a ceiling. */
  int incomplete;
};

/* MIPS64 XKPHYS: a 64-bit virtual address with bits [63:62] == 0b10 is a
 * hardware direct physical mapping. Bits [61:59] are the Cache Coherency
 * Attribute; bits [58:0] are the physical address (up to 2^59). A leaked
 * XKPHYS address looks like an ordinary kernel pointer but is really PHYS — the
 * observation boundary decodes it so it is never mistaken for a directmap VIRT
 * leak (which would let virt_page_offset synthesis derive a bogus PAGE_OFFSET).
 * Pure bit math; the WHEN (mips64 only) is the caller's gate. Ref:
 * arch/mips/include/asm/addrspace.h; MIPS64 PRA Vol. III §4.3. */
static inline int kasld_addr_is_xkphys(unsigned long va) {
  /* Shift via a 64-bit type: on 32-bit arches `unsigned long` is 32 bits, where
   * XKPHYS cannot exist (a 32-bit address has no bit 63) and `va >> 62` would
   * be a shift-count-overflow. The zero-extended value yields 0 there,
   * correctly. */
  return ((unsigned long long)va >> 62) == 2ull;
}
static inline unsigned long kasld_xkphys_to_phys(unsigned long va) {
  return (unsigned long)((unsigned long long)va &
                         0x07ffffffffffffffull); /* strip
                                                    marker[63:62]+CCA[61:59] */
}

/* Predicate: is `addr` in the half-open window [lo, hi)? Returns 0 for an empty
 * or inverted window (lo >= hi). Predicate: is `addr` in the closed range
 * [lo, hi]?  Both take the bounds as parameters on purpose: a per-arch bound
 * that folds to 0 / the type's max (e.g. PAGE_OFFSET, MODULES_START) would
 * otherwise turn the comparison into a compile-time tautology at the call site
 * (-Wlogical-op / -Wtype-limits). Routing the per-arch window checks through
 * these helpers keeps them honest and centralises the empty-window degradation.
 *
 * Bounds are unsigned long long: a physical-address range can legitimately
 * exceed the platform word on 32-bit arches (e.g. MAX_PLAUSIBLE_KERNEL_PHYS =
 * 1<<50), and an `unsigned long` parameter would silently truncate it.
 * Virtual-address callers pass `unsigned long`, which promotes losslessly.
 * Pure arithmetic; safe in any TU. */
static inline int kasld_addr_in_window(unsigned long long addr,
                                       unsigned long long lo,
                                       unsigned long long hi) {
  return lo < hi && addr >= lo && addr < hi;
}
static inline int kasld_addr_in_range(unsigned long long addr,
                                      unsigned long long lo,
                                      unsigned long long hi) {
  return addr >= lo && addr <= hi;
}

#if MODULES_RELATIVE_TO_PAGE_OFFSET
/* Guard for projecting the module band onto a resolved PAGE_OFFSET.
 *
 * MODULES_START_FOR either adds to PAGE_OFFSET or subtracts from it, so the
 * arithmetic can wrap at whichever end of the address space it moves toward: a
 * subtracting relation underflows past 0 when the split reaches the lowest one
 * admissible, an adding relation overflows past ULONG_MAX. Both present the
 * same way -- the projected floor lands on the far side of the PAGE_OFFSET it
 * was derived from. Which side that is depends only on the relation, so the
 * test is a compile-time constant and folds away.
 *
 * A wrapped floor is rejected, never clamped: on an arch that carves the band
 * out of the address space below PAGE_OFFSET, clamping to the bottom of the
 * kernel VAS collapses the band onto a point and rejects every genuine module
 * leak. */
static inline int kasld_module_band_floor_sane(unsigned long po,
                                               unsigned long floor) {
  return ((unsigned long)MODULES_START_FOR((unsigned long)PAGE_OFFSET) <=
          (unsigned long)PAGE_OFFSET)
             ? floor <= po
             : floor >= po;
}
#endif

/* Predicate: is `va` plausibly inside the kernel module BAND on this arch?
 *
 * Wraps the MODULES_START/END validation union (see the CONTRACT in the
 * arch-header contract banner above). Centralising the check here means the
 * per-arch widening / future per-version handling lives in one place.
 *
 * Two different uses, and the difference decides the region tag. A source that
 * already KNOWS it read a module's address (proc_modules,
 * sysfs_module_sections) uses this only as a sanity filter and still emits
 * REGION_MODULE. A source holding a bare pointer uses it to CLASSIFY, and must
 * emit REGION_MODULE_BAND — membership in the band is not evidence that an
 * address is a module, since the band overlaps other regions on several arches
 * (see the region note by the region table). */
static inline int kasld_addr_is_module_band(unsigned long va) {
  return kasld_addr_in_range(va, (unsigned long)MODULES_START,
                             (unsigned long)MODULES_END);
}

/* Predicate: is `va` plausibly a kernel direct-map (lowmem) address — in
 * [PAGE_OFFSET, VIRT_TEXT_PLAUSIBLE_MIN)? On coupled/inverted arches where the
 * direct map and kernel text meet or cross, the window is empty, so those
 * arches naturally yield no direct-map match (they have a fixed, non-randomized
 * page_offset and nothing to leak here). */
static inline int kasld_addr_is_directmap(unsigned long va) {
  return kasld_addr_in_window(va, (unsigned long)PAGE_OFFSET,
                              (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN);
}

/* Predicate: is `va` in the kernel text window [VIRT_TEXT_PLAUSIBLE_MIN,
 * VIRT_TEXT_PLAUSIBLE_MAX]? The closed upper bound matches the "maximum
 * plausible kernel text address" contract (banner above) and the
 * module/directmap predicates: a leaked virtual address is plausibly kernel
 * text when it lands here. */
static inline int kasld_addr_is_kernel_text(unsigned long va) {
  return kasld_addr_in_range(va, (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN,
                             (unsigned long)VIRT_TEXT_PLAUSIBLE_MAX);
}

/* Predicate: is `va` anywhere in the kernel virtual address space
 * [KERNEL_VIRT_VAS_START, KERNEL_VIRT_VAS_END]? Broader than the text and
 * direct-map windows — used to reject user-space pointers before (or in place
 * of) finer classification. */
static inline int kasld_addr_is_kernel_vas(unsigned long va) {
  return kasld_addr_in_range(va, (unsigned long)KERNEL_VIRT_VAS_START,
                             (unsigned long)KERNEL_VIRT_VAS_END);
}

/* Given an interior virtual kernel-text address `addr` (so image_base <= addr),
 * return the tightest sound aligned upper bound on the text base.
 *
 * The base is KASLR_VIRT_ALIGN-aligned only *up to a fixed sub-offset*: a KASLR
 * slide is a whole multiple of KASLR_VIRT_ALIGN, so the base's low bits always
 * equal KERNEL_VIRT_TEXT_DEFAULT mod KASLR_VIRT_ALIGN (0 on
 * x86_64/arm64/ppc/s390/loongarch64; 0x2000 on riscv64; 0x8000 on arm32; ...).
 * A plain `addr & -KASLR_VIRT_ALIGN` drops *below* the real base on the
 * sub-offset arches — an UNSOUND upper bound that wrongly rejects the true
 * base. This returns the largest value <= addr carrying the correct sub-offset
 * (which is exactly the floor when the sub-offset is 0). It is the single
 * sanctioned way to align a leaked text pointer to a base estimate — components
 * must not roll their own `& -ALIGN`. */
/* Pure, parameterised core: the largest value <= addr that is congruent to
 * (default_base mod align) modulo align. `align` must be a non-zero power of
 * two. Split out as a pure function of (align, default_base) so the sub-offset
 * arithmetic is independent of the arch macros.
 * Callers should use kasld_floor_text_base(), which binds the arch macros. */
static inline unsigned long
kasld_floor_aligned_suboffset(unsigned long addr, unsigned long align,
                              unsigned long default_base) {
  unsigned long sub = default_base & (align - 1);
  unsigned long v = (addr & ~(align - 1)) + sub;
  if (v > addr)
    v -= align;
  return v;
}

static inline unsigned long kasld_floor_text_base(unsigned long addr) {
  return kasld_floor_aligned_suboffset(addr, (unsigned long)KASLR_VIRT_ALIGN,
                                       (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
}

/* Mirror of kasld_floor_aligned_suboffset: the SMALLEST value >= addr congruent
 * to (default_base mod align) modulo align. Used to raise a lower bound on the
 * image base up to the first grid position >= it — sound because _text is on
 * that grid, so any grid candidate >= addr is also >= this result. */
static inline unsigned long
kasld_ceil_aligned_suboffset(unsigned long addr, unsigned long align,
                             unsigned long default_base) {
  unsigned long v = kasld_floor_aligned_suboffset(addr, align, default_base);
  if (v < addr)
    v += align;
  return v;
}

static inline unsigned long kasld_ceil_text_base(unsigned long addr) {
  return kasld_ceil_aligned_suboffset(addr, (unsigned long)KASLR_VIRT_ALIGN,
                                      (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
}

/* Engine-rule variants: move a bound on the image base (_text) onto the grid of
 * the RESOLVED alignment `align` (Q_VIRT_KASLR_ALIGN / Q_PHYS_KASLR_ALIGN,
 * which boot_params can raise). A ceiling goes down to the last position the
 * base can hold, a floor goes up to the first one. These are the only
 * sanctioned way for a rule to do either; a bare `& ~(align - 1)` is unsound.
 *
 * Which positions those are depends on where _text sits inside a slot. Where
 * IMAGE_BASE_RESIDUE_FIXED is 1 that is known: KERNEL_VIRT_TEXT_DEFAULT mod
 * align on the virtual axis (NOT IMAGE_BASE_OFFSET, a different quantity on
 * s390 and loongarch64), and 0 on the physical one. Where it is 0, the slot is
 * known and the offset into it is not: riscv places _start on the slot and
 * _text a head section above, whose size varies by build, mips slides from a
 * link address that is not a multiple of the step on every board, and ppc32
 * runs from the address it was loaded at. The bound then moves only as far as
 * IMAGE_BASE_MIN_GRID allows, and where that is 1 it is returned as it was
 * given. Either way the cost is less than one slot. */
static inline unsigned long kasld_image_base_grid(unsigned long align) {
  return IMAGE_BASE_RESIDUE_FIXED ? align : (unsigned long)IMAGE_BASE_MIN_GRID;
}

static inline unsigned long kasld_floor_virt_text_bound(unsigned long v,
                                                        unsigned long align) {
  const unsigned long grid = kasld_image_base_grid(align);
  if (grid <= 1)
    return v;
  return kasld_floor_aligned_suboffset(v, grid,
                                       (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
}

static inline unsigned long kasld_ceil_virt_text_bound(unsigned long v,
                                                       unsigned long align) {
  const unsigned long grid = kasld_image_base_grid(align);
  if (grid <= 1)
    return v;
  return kasld_ceil_aligned_suboffset(v, grid,
                                      (unsigned long)KERNEL_VIRT_TEXT_DEFAULT);
}

static inline unsigned long kasld_floor_phys_text_bound(unsigned long v,
                                                        unsigned long align) {
  const unsigned long grid = kasld_image_base_grid(align);
  if (grid <= 1)
    return v;
  return kasld_floor_aligned_suboffset(v, grid, 0ul);
}

static inline unsigned long kasld_ceil_phys_text_bound(unsigned long v,
                                                       unsigned long align) {
  const unsigned long grid = kasld_image_base_grid(align);
  if (grid <= 1)
    return v;
  return kasld_ceil_aligned_suboffset(v, grid, 0ul);
}

/* Normalise an observed kernel-base address to the IMAGE BASE (_text), the
 * engine's one virtual/physical text quantity. A KERNEL_TEXT base witness is
 * _stext (e.g. /proc/kallsyms _stext), so subtract the head gap; a KERNEL_IMAGE
 * base witness already is the image base. The single IN edge for STEXT_OFFSET
 * (a no-op where the gap is 0). */
static inline unsigned long kasld_image_base_from(unsigned long base,
                                                  int base_is_stext) {
  if (!base_is_stext)
    return base;
  /* Compute then check the subtraction did not wrap. Doing it this way (rather
   * than `base >= STEXT_OFFSET`) keeps it warning-clean where STEXT_OFFSET is
   * 0, which would otherwise be an `unsigned >= 0` tautology (-Wtype-limits).
   */
  unsigned long img = base - (unsigned long)STEXT_OFFSET;
  return img <= base ? img : base;
}

/* =========================================================================
 * Result model: (extent, position, confidence) over a typed region
 * =========================================================================
 *
 * Tagged wire format:
 *   <type> <region>[:<name>] pos=<pos> conf=<conf> \
 *       [lo=<hex>] [hi=<hex>|sz=<hex>] [sample=<hex>] [base_align=<hex>]
 *
 *   type:    P (physical), V (virtual). Scalar system facts use the parallel
 *            `S <fact> conf=<c> value=<hex>` record (see kasld_emit_scalar).
 *   region:  closed vocabulary; see enum kasld_region
 *   name:    specific instance, when known (kernel symbol, module name,
 *            ACPI OEM ID, PCI BDF). Region:name splits on the FIRST `:`
 *            only — names may legitimately contain `:` (e.g. PCI BDF
 *            "0000:00:14.0").
 *   pos:     base | top | interior | unknown (what `sample` represents)
 *   conf:    parsed | derived | inferred | heuristic | timing | brute
 *
 * Components emit results via the kasld_result_* helpers. Each helper
 * picks one combination of bounds + sample + position. Components author
 * the helper that matches what they actually know — there is no path to
 * accidentally over-claim. There is no `_exact` helper — "exact" was a
 * precision conflation; precision lives in trust (`conf`) + bounds width.
 * ========================================================================= */

/* Wire-field widths — the single source of truth for the name/origin field
 * sizes, shared by every layer that carries them (result records, observations,
 * constraints). Defined here in the common ancestor header so the two sides of
 * the wire protocol cannot skew: a change here propagates everywhere, rather
 * than being silently first-include-wins across separate #ifndef copies. */
#define NAME_LEN 48   /* specific instance: kernel symbol, ACPI ID, BDF, ... */
#define ORIGIN_LEN 64 /* emitting component / rule name */

/* Address type. */
enum kasld_addr_type {
  KASLD_TYPE_UNKNOWN = 0,
  KASLD_TYPE_PHYS,
  KASLD_TYPE_VIRT,
};

/* Position: what does `sample` represent within the region's extent?
 * (Bounds-set-ness is carried independently in the HAS_LO/HAS_HI flags
 * — never derive "lo is known" from pos.) */
enum kasld_position {
  POS_UNKNOWN = 0,
  POS_BASE,
  POS_TOP,
  POS_INTERIOR,
  /* Member of a COMPLETE, single-source covering of the region (a map) — e.g.
   * one E820 / device-tree / hotplug-block RAM extent. Makes no positional
   * claim; its value is in the SET (the gaps between extents). The orchestrator
   * routes these out-of-band of the cross-source merge into the engine's
   * coverings[] so the map stays faithful and attributable. */
  POS_EXTENT,
};

/* Confidence: how reliable is the source of this claim?
 * Strictly a *trust* ordering, not a precision ordering — precision lives
 * in the width of [lo, hi]. PARSED > DERIVED > INFERRED > HEURISTIC >
 * TIMING > BRUTE. CONF_UNKNOWN = 0 is the memset-default; every wire
 * emission must declare a real confidence (UNKNOWN is rejected on the
 * wire and at the helper boundary). */
enum kasld_confidence {
  CONF_UNKNOWN = 0,
  CONF_BRUTE,
  CONF_TIMING,
  CONF_HEURISTIC,
  CONF_INFERRED,
  CONF_DERIVED,
  CONF_PARSED,
};

/* Region table — single source of truth for the closed enum vocabulary.
 *
 * One row per region, expanded into the enum (kasld_region), the
 * wire-name lookup (kasld_region_wire_table[]), and the per-region
 * descriptor (region_info[] in src/region_info.c) via X-macros.
 *
 * Row format: X(enum_id, wire_name, section_name, vas_kind)
 *
 *   enum_id      Full enum identifier (REGION_RAM, ...). Spelled in full so
 *                grep "REGION_RAM" lands on the definition.
 *   wire_name    Lowercase snake_case token used on the IPC line.
 *   section_name Render grouping ("dram" / "mmio" / "text" / ...).
 *                "" for the unknown sentinel; never appears in render.
 *   vas_kind     One of K_OPEN, K_VIRT, K_PAGEOFFSET, K_MODULE — selects
 *                the {static_vas, derive_vas} pair via VAS_<kind>_STATIC
 *                / VAS_<kind>_DERIVE in region_info.c. The K_ prefix is
 *                deliberate: arch headers define names like PAGE_OFFSET
 *                and would collide on the `kind` argument before
 *                token-pasting under the bare names.
 *                  K_OPEN       — {0, ULONG_MAX}, NULL (any phys address)
 *                  K_VIRT       — {KERNEL_VIRT_VAS_START, KERNEL_VIRT_VAS_END},
 * NULL (kernel-VAS-bounded virtual-only regions) K_PAGEOFFSET — {0, 0},
 * derive_vas_page_offset (PAGE_OFFSET itself; checked at runtime) K_MODULE —
 * coupled vs decoupled handled in region_info.c via #if !TEXT_TRACKS_DIRECTMAP
 *
 * Adding a region: add one row here. The enum value, the wire-name entry,
 * and the region_info[] entry all get generated. REGION__COUNT auto-sizes
 * the arrays — compile fails if anything is out of sync.
 *
 * REGION_UNKNOWN = 0 is the memset-default and is intentionally NOT in
 * the X-list: it's the sentinel, hardcoded with empty section and
 * {0, 0}/NULL VAS so result_in_bounds() short-circuits. */
#define KASLD_REGION_LIST(X)                                                     \
  /* ---- Physical landmarks (DRAM-resident and MMIO) -------------------- */    \
  X(REGION_RAM, "ram", "dram", K_OPEN)                                           \
  X(REGION_DMA, "dma", "dram", K_OPEN)                                           \
  X(REGION_DMA32, "dma32", "dram", K_OPEN)                                       \
  X(REGION_INITRD, "initrd", "dram", K_OPEN)                                     \
  X(REGION_CMDLINE, "cmdline", "dram", K_OPEN)                                   \
  X(REGION_CMDLINE_MEMMAP, "cmdline_memmap", "dram", K_OPEN)                     \
  X(REGION_RESERVED_MEM, "reserved_mem", "dram", K_OPEN)                         \
  X(REGION_DRAM_CARVEOUT, "dram_carveout", "dram", K_OPEN)                       \
  X(REGION_SWIOTLB, "swiotlb", "dram", K_OPEN)                                   \
  X(REGION_VMCOREINFO, "vmcoreinfo", "dram", K_OPEN)                             \
  X(REGION_CRASHKERNEL, "crashkernel", "dram", K_OPEN)                           \
  X(REGION_PMEM, "pmem", "dram", K_OPEN)                                         \
  X(REGION_ACPI_TABLE, "acpi_table", "dram", K_OPEN)                             \
  X(REGION_ACPI_NVS, "acpi_nvs", "dram", K_OPEN)                                 \
  X(REGION_EFI_MEMMAP, "efi_memmap", "dram", K_OPEN)                             \
  X(REGION_NUMA_NODE, "numa_node", "dram", K_OPEN)                               \
  X(REGION_MMIO, "mmio", "mmio", K_OPEN)                                         \
  X(REGION_PCI_MMIO, "pci_mmio", "mmio", K_OPEN)                                 \
  /* ---- Kernel image (legitimately exists in both phys and virt) ------- */    \
  /* K_OPEN keeps PHYS leaks visible alongside VIRT — per-type narrowing   */    \
  /* lives in the parser / inference layer, not the region table.          */    \
  /* BASE semantics (POS_BASE): KERNEL_TEXT base == _stext (.text start);  */    \
  /* text_pin_from_observation subtracts STEXT_OFFSET (the head gap) to    */    \
  /* recover the image base. KERNEL_IMAGE base == _text (the image base)   */    \
  /* itself, used directly. Report the IMAGE BASE as KERNEL_IMAGE, never   */    \
  /* KERNEL_TEXT — mis-tagging it KERNEL_TEXT lands the base a head gap    */    \
  /* below _text on arm64/loongarch64 (checked by tests/check-text-region).*/    \
  X(REGION_KERNEL_TEXT, "kernel_text", "text", K_OPEN)                           \
  /* KERNEL_TEXT vs KERNEL_TEXT_BAND is the same PROVENANCE split as MODULE */   \
  /* vs MODULE_BAND below, and exists for the same reason: the windows */        \
  /* overlap. KERNEL_TEXT means the source KNOWS the address is in the image     \
   */                                                                            \
  /* -- a resolved symbol, a sampled instruction pointer, an ELF phdr, a */      \
  /* faulting IP. KERNEL_TEXT_BAND means it merely fell inside the */            \
  /* admissible text window, which is the KASLR-possible range rather than */    \
  /* the image's extent and on most arches contains the linear map, the */       \
  /* module band, or both. On ppc32 KASLR relocates the image throughout */      \
  /* lowmem, so a bare pointer there is genuinely inseparable from a kernel */   \
  /* stack by range alone. */                                                    \
  /*                                                                         */  \
  /* Load-bearing because an interior-image sample implies image_base <= */      \
  /* sample: a non-image address below the real _text carves the truth out */    \
  /* of the window that promises to contain it. BAND is therefore absent */      \
  /* from is_kernel_image_region(), so no image-base rule can read it */         \
  /* by accident; range_from_interior opts in explicitly and caps the bound */   \
  /* below the sound floor. */                                                   \
  /*                                                                         */  \
  /* Emit BAND when the region rests on a range test --                          \
   * kasld_addr_classify()*/                                                     \
  /* picks it automatically wherever the windows are not exclusive. */           \
  X(REGION_KERNEL_TEXT_BAND, "kernel_text_band", "text", K_OPEN)                 \
  X(REGION_KERNEL_DATA, "kernel_data", "data", K_OPEN)                           \
  X(REGION_KERNEL_BSS, "kernel_bss", "bss", K_OPEN)                              \
  X(REGION_KERNEL_IMAGE, "kernel_image", "text", K_OPEN)                         \
  /* The two module regions differ by PROVENANCE, not by address range —    */   \
  /* both are validated against the same [MODULES_START, MODULES_END] band. */   \
  /* MODULE: the source structurally KNOWS the address belongs to a loaded  */   \
  /* module (it read a module's own address — /proc/modules, a sysfs        */   \
  /* per-module sections entry, a named symbol in a known module).          */   \
  /* MODULE_BAND: the band itself, OR an address merely CLASSIFIED as a     */   \
  /* module because it fell inside the band (dmesg parsers, opportunistic   */   \
  /* pointer leaks, perf JIT/trampoline records).                           */   \
  /*                                                                        */   \
  /* The distinction is load-bearing wherever a module address moves a TEXT */   \
  /* base, because the band overlaps other regions on every such arch: on   */   \
  /* arm64 a VA_BITS=48 direct map starts at MODULES_START, and on riscv64  */   \
  /* and s390 the band contains the whole kernel-text range. A              */   \
  /* range-classified address is then indistinguishable from a module one.  */   \
  /* So module_text_bracket AND module_text_bound both read MODULE only.    */   \
  /*                                                                        */   \
  /* MODULE_BAND is read where the claim is about the REGION rather than a  */   \
  /* module: the rendered band, and (with POS_BASE) the kernel's own        */   \
  /* "modules : 0x..." layout line, which pins Q_MODULE_BASE.               */   \
  /*                                                                        */   \
  /* Emit MODULE_BAND when in any doubt — it is the weaker, always-safe tag.*/   \
  X(REGION_MODULE, "module", "module", K_MODULE)                                 \
  X(REGION_MODULE_BAND, "module_band", "module", K_MODULE)                       \
  /* ---- Direct-map / virtual landmarks --------------------------------- */    \
  X(REGION_DIRECTMAP, "directmap", "directmap", K_VIRT)                          \
  /* The same PROVENANCE split again, for the linear map. DIRECTMAP means the    \
   */                                                                            \
  /* source knew it held a linear-map object -- a slab pointer, a page-table     \
   */                                                                            \
  /* entry, an iomem line. DIRECTMAP_BAND means only that the value landed in    \
   */                                                                            \
  /* the window kasld_addr_is_directmap() draws, which is "below the text */     \
  /* window" rather than "in the linear map", and so also spans vmalloc and */   \
  /* vmemmap wherever those are not separately bounded. */                       \
  /*                                                                          */ \
  /* Not narrowable to the compile-time VMALLOC_BASE_*: under */                 \
  /* CONFIG_RANDOMIZE_MEMORY the x86_64 bases are laid out sequentially from     \
   */                                                                            \
  /* the defaults, but the linear-map region SHRINKS to the machine's memory     \
   */                                                                            \
  /* size (arch/x86/mm/kaslr.c), so vmalloc_base sits far below its own */       \
  /* default on a small-memory host and a window closed at that constant */      \
  /* would swallow real vmalloc addresses. */                                    \
  /*                                                                          */ \
  /* Load-bearing because rules bound Q_PAGE_OFFSET from a linear-map */         \
  /* address; a vmalloc pointer arriving as DIRECTMAP moves that bound in the    \
   */                                                                            \
  /* unsound direction. Emitted only by kasld_addr_classify(); the components    \
   */                                                                            \
  /* that KNOW what they leaked keep saying DIRECTMAP. */                        \
  X(REGION_DIRECTMAP_BAND, "directmap_band", "directmap", K_VIRT)                \
  X(REGION_PAGE_OFFSET, "virt_page_offset", "pageoffset", K_PAGEOFFSET)          \
  X(REGION_VMALLOC, "vmalloc", "directmap", K_VIRT)                              \
  X(REGION_VMEMMAP, "vmemmap", "directmap", K_VIRT)

/* Closed-enum vocabulary of kernel memory areas. */
enum kasld_region {
  REGION_UNKNOWN = 0,
#define X(name, wire, sec, kind) name,
  KASLD_REGION_LIST(X)
#undef X
  /* Sentinel. Must be last so iteration over 0..REGION__COUNT-1 covers every
   * real region. */
  REGION__COUNT,
};

/* Wire-token mappings. Generated from KASLD_REGION_LIST; do not edit
 * directly. Convention: lowercase snake_case of the enum suffix
 * (REGION_KERNEL_IMAGE -> "kernel_image"). */
static const char *const kasld_region_wire_table[REGION__COUNT] = {
    [REGION_UNKNOWN] = "unknown",
#define X(name, wire, sec, kind) [name] = wire,
    KASLD_REGION_LIST(X)
#undef X
};

static inline const char *kasld_region_wire(enum kasld_region r) {
  if ((unsigned)r >= REGION__COUNT)
    return "unknown";
  const char *s = kasld_region_wire_table[r];
  return s ? s : "unknown";
}

/* Classify a bare kernel virtual address into the region that contains it,
 * reporting AMBIGUITY rather than resolving it.
 *
 * For a component that leaks an address carrying no evidence of what it points
 * at — a raw %px pointer, a stale stack word, a %ps function pointer — the
 * region is decided by which window the value lands in. That only works where
 * the windows are exclusive, and mostly they are not: the text window is the
 * KASLR-ADMISSIBLE range, not the image's extent, so it contains the linear map
 * on ppc32/arm32/x86_32/mips32/riscv32/ppc64/s390 and the module band on nearly
 * everything. kasld_addr_is_directmap() is already written as "below the text
 * window", which makes that window empty exactly where the two collide — so a
 * classifier that asks the predicates in order silently resolves every
 * ambiguous address in favour of text, the strongest tag available.
 *
 * A text claim therefore has to clear two independent bars. The architecture
 * must put nothing else in that window at all, which it declares as
 * TEXT_WINDOW_EXCLUSIVE and which defaults to 0; and THIS address must not also
 * be admitted by the module band or the linear map, which is a per-address
 * test, so where a window is only partly overlapped — x86_64 text below
 * MODULES_START is unambiguous, above it is not — precision is kept where it is
 * real. Failing either bar yields REGION_KERNEL_TEXT_BAND.
 *
 * REGION_MODULE is never returned: it asserts the source knew the address
 * belonged to a loaded module, which a range test cannot establish.
 *
 * The DIRECTMAP and VMALLOC answers carry no such band form, and they are
 * weaker than they look: kasld_addr_is_directmap() means "below the text
 * window", not "in the linear map", so on x86_64 it spans
 * [PAGE_OFFSET, VIRT_TEXT_PLAUSIBLE_MIN) and swallows vmalloc and vmemmap
 * whole. Rules that bound page_offset from a direct-map address read
 * REGION_DIRECTMAP, and a vmalloc pointer arriving under that tag moves the
 * bound in the unsound direction. Callers that cannot vouch for what they are
 * passing should keep to the text family and drop the rest, as the current
 * three do.
 *
 * Returns REGION_UNKNOWN for anything outside the kernel VAS; callers drop it.
 */
static inline enum kasld_region kasld_addr_classify(unsigned long va) {
  int mod = kasld_addr_is_module_band(va);
  int dmap = kasld_addr_is_directmap(va);

  if (kasld_addr_is_kernel_text(va)) {
    /* Two independent reasons the image cannot be asserted. The architecture
     * may put other things in the window at all (TEXT_WINDOW_EXCLUSIVE), and
     * even where it does not, THIS address may also be admitted by the module
     * band or the linear map — on x86_64 the window holds the image below
     * MODULES_START and modules above it, so the per-address test keeps the
     * precision a per-architecture answer alone would throw away. */
    if (!TEXT_WINDOW_EXCLUSIVE || mod || dmap)
      return REGION_KERNEL_TEXT_BAND;
    return REGION_KERNEL_TEXT;
  }
  if (mod)
    return REGION_MODULE_BAND;
  if (dmap)
    return REGION_DIRECTMAP_BAND;
  /* Deliberately NOT REGION_VMALLOC. That is the "none of the above" answer,
   * and rules derive page_offset from the vmalloc base — asserting it from a
   * value that merely failed three window tests would be the same mistake in a
   * third place. An address in the kernel VAS that nothing else claims carries
   * no attribution worth publishing. */
  return REGION_UNKNOWN;
}

static inline char kasld_type_wire(enum kasld_addr_type t) {
  switch (t) {
  case KASLD_TYPE_PHYS:
    return 'P';
  case KASLD_TYPE_VIRT:
    return 'V';
  default:
    return '?';
  }
}

static inline const char *kasld_pos_wire(enum kasld_position p) {
  switch (p) {
  case POS_BASE:
    return "base";
  case POS_TOP:
    return "top";
  case POS_INTERIOR:
    return "interior";
  case POS_EXTENT:
    return "extent";
  default:
    return "unknown";
  }
}

static inline const char *kasld_conf_wire(enum kasld_confidence c) {
  switch (c) {
  case CONF_PARSED:
    return "parsed";
  case CONF_DERIVED:
    return "derived";
  case CONF_INFERRED:
    return "inferred";
  case CONF_HEURISTIC:
    return "heuristic";
  case CONF_TIMING:
    return "timing";
  case CONF_BRUTE:
    return "brute";
  default:
    return "unknown";
  }
}

/* Kernel-text function ordering class, carried as the value of SF_TEXT_ORDER.
 * A traditional -O2 kernel lays functions out in source/link order (canonical);
 * LTO/AutoFDO/Propeller reorder deterministically per build (static, single
 * KASLR slide, needs the exact-build System.map); FG-KASLR reorders per boot
 * (dynamic, per-function offsets, no static map resolves). The value gates
 * symbol-offset propagation: a generic version-level map is sound only on
 * `canonical`. Values start at 1 (0 == fact absent in the scalar pipeline). */
enum kasld_text_order {
  TEXT_ORDER_CANONICAL = 1, /* source/link order; generic System.map OK */
  TEXT_ORDER_STATIC,  /* LTO/AutoFDO/Propeller; needs exact-build map     */
  TEXT_ORDER_DYNAMIC, /* FG-KASLR / per-boot; no static map resolves      */
  TEXT_ORDER_UNKNOWN, /* could not be determined                          */
};

/* =========================================================================
 * Scalar system facts (non-address). A component emits these as `S` wire
 * records via kasld_emit_scalar(); the engine consumes them as OBS_SCALAR.
 * Closed vocabulary — add an entry, a wire token below, and a rule.
 *
 * A fact describes the machine, the build or how the kernel was started. It
 * never says where KASLR put something: that is an address whatever its
 * precision, and goes out as a `V` or `P` record of the region it locates. The
 * window a kernel was drawn from is resolved from the facts with every located
 * address withheld, so an address among the facts would count as known before
 * anything leaked.
 * ========================================================================= */
/* SF_PPC64_MMU_MODE values. The kernel prints this from radix_enabled(), the
 * same runtime feature bit that selects __vmalloc_start, so it states the LIVE
 * translation mode rather than a CPU capability. */
#define KASLD_PPC64_MMU_RADIX 1ul
#define KASLD_PPC64_MMU_HASH 2ul

enum kasld_scalar_fact {
  SF_NONE = 0,
  SF_PHYS_MEMTOTAL,  /* total RAM bytes (/proc/meminfo)                  */
  SF_PHYS_ADDR_BITS, /* CPU physical-address width (/proc/cpuinfo)       */
  SF_IMAGE_SIZE_MIN, /* proven LOWER bound on the image footprint, bytes. The */
                     /* ceiling/exclusion/match rules subtract it from a      */
                     /* window edge, so it must be <= the true footprint.     */
                     /* Emitted by exact sources and by those at or below it. */
                     /* Read via evidence_image_size_min.                     */
  SF_VIRT_ADDR_BITS, /* virtual-address width / paging level             */
  SF_IMAGE_SIZE_MAX, /* proven UPPER bound on the in-image extent (>= _end -  */
                     /* _text), bytes. The image-base floor rule needs a      */
                     /* value no in-image leak can exceed. Emitted by exact   */
                     /* sources and by those at or above it.                  */
                     /* Read via evidence_image_size_max.                     */
  SF_PHYS_LOWMEM,    /* 32-bit lowmem bytes (/proc/meminfo LowTotal)     */
  SF_PHYS_FW_RESERVED_BASE, /* ppc64 firmware reserved region base (OPAL/RTAS)
                             */
  SF_PHYS_MAX_PFN,      /* highest spanned PFN (/proc/zoneinfo)             */
  SF_PHYS_MIN_PFN,      /* lowest spanned PFN, from the same file. Zero is  */
                        /* an ordinary answer: RAM starts there on many     */
                        /* machines, so test for the fact, not its value    */
  SF_PHYS_KERNEL_ALIGN, /* CONFIG_PHYSICAL_ALIGN slot granularity (x86)     */
  SF_PAGE_SIZE,         /* host page size in bytes                          */
  SF_VIRT_RANDOMIZE_MAX_OFFSET, /* CONFIG_RANDOMIZE_BASE_MAX_OFFSET
                              (MIPS/LoongArch)*/
  SF_VIRT_CONFIG_PAGE_OFFSET,   /* CONFIG_PAGE_OFFSET (VMSPLIT; authoritative
                                   arches)*/
  SF_EFI_PRESENT,         /* 1 if /sys/firmware/efi exists (EFI boot)         */
  SF_VIRT_KASLR_DISABLED, /* 1 if a detector observed VIRTUAL KASLR off       */
                          /* (nokaslr cmdline, !CONFIG_RANDOMIZE_BASE, riscv64*/
                          /* / arm64 no seed, dmesg "KASLR disabled",         */
                          /* hibernation,                                     */
                          /* arch-no-kaslr synth on !KASLR_SUPPORTED). Pinned */
  /* by virt_kaslr_disabled_pin to KERNEL_VIRT_TEXT_DEFAULT*/
  /* on arches where KASLR_DISABLED_PINS_VIRT_TEXT holds.  */
  SF_PHYS_KASLR_DISABLED, /* 1 if a detector observed PHYSICAL KASLR off.     */
                          /* On most current emitters this fires together     */
                          /* with SF_VIRT_KASLR_DISABLED (the same disable    */
                          /* mechanism turns off both axes). Pinned by        */
                          /* phys_kaslr_disabled_pin to the per-arch default  */
                          /* phys text base on arches where                   */
                          /* KASLR_DISABLED_PINS_PHYS holds (x86_64,          */
                          /* loongarch64). A future detector that proves only */
                          /* phys is off (e.g. EFI_RNG_PROTOCOL unavailable   */
                          /* with virt randomization intact via DTB) emits    */
                          /* this fact alone.                                 */
  /* 64-bit PowerPC translation mode, as KASLD_PPC64_MMU_* below. Which of the
   * three module-region bases is live follows from this plus SF_PAGE_SIZE, so
   * it is emitted as a raw measurement and interpreted by a rule. Values are
   * non-zero because a scalar fact of 0 reads as absent. */
  SF_PPC64_MMU_MODE,
  SF_KMSAN_ENABLED, /* 1 if CONFIG_KMSAN=y, 0 where the config was read and  */
                    /* it is not. Emitted alongside SF_KASAN_ENABLED because  */
                    /* s390 sizes its kernel stacks on EITHER (thread_info.h  */
                    /* THREAD_SIZE_ORDER 4 under KASAN or KMSAN, 2 otherwise) */
                    /* and s390 selects HAVE_ARCH_KMSAN, so KASAN alone does  */
                    /* not settle the stack size there. The two are mutually  */
                    /* exclusive in Kconfig (KMSAN depends on !KASAN).        */
  SF_KASLR_RANDOMIZED, /* 1 where the x86 boot stub recorded that it actually */
                       /* randomized the kernel this boot: KASLR_FLAG in      */
                       /* boot_params.hdr.loadflags, which misc.c clears and  */
                       /* choose_random_location sets only after its nokaslr  */
  /* early return. The randomizer lives in kaslr.o, built */
  /* only under CONFIG_RANDOMIZE_BASE, so a set flag also */
  /* proves that option -- and therefore KERNEL_IMAGE_SIZE */
  /* and MODULES_VADDR. Emitted only when set: a clear    */
  /* flag is the KASLR-off signal the SF_*_KASLR_DISABLED */
  /* facts already carry.                                 */
  SF_KASLR_COMPILED_IN, /* 1 where the kernel config carries                  */
                        /* CONFIG_RANDOMIZE_BASE=y. The BUILD-time answer,    */
                        /* which SF_KASLR_RANDOMIZED only implies: the option */
                        /* selects compile-time sizes that hold whether or    */
                        /* not the randomizer ran, so a `nokaslr` boot still  */
                        /* has the =y layout. x86_64's KERNEL_IMAGE_SIZE, and */
                        /* hence MODULES_VADDR, is the case that needs it.    */
                        /* Emitted only when set, like the flag above: an     */
                        /* unset option is the SF_*_KASLR_DISABLED signal,    */
                        /* and a config carrying neither token is no evidence */
                        /* either way (see kconfig_has_kaslr).                */
  SF_BOOT_HEADER_SYNTHESIZED, /* 1 where boot_params was readable and      */
  /* carries no "HdrS" magic, so its setup header was    */
  /* built by whatever entered the kernel rather than    */
  /* copied out of the image. Two paths do that: the     */
  /* PVH entry point, where                              */
  /* arch/x86/platform/pvh/enlighten.c zeroes the page   */
  /* and fills a handful of fields, and an EFI stub that */
  /* does the same instead of copying the image's own.   */
  /* Neither leaves the image at its compile-time        */
  /* physical address: the PVH entry runs no             */
  /* decompressor at all, and the stub relocates the     */
  /* image itself before running one. So the address is  */
  /* the loader's and a compile-time PHYSICAL base is    */
  /* not entailed,                                       */
  /* and phys_kaslr_disabled_pin keeps its pin below the */
  /* sound floor. Says nothing about the VIRTUAL base,   */
  /* which is the link address on both paths. Absence is */
  /* not the opposite: a boot_params that could not be   */
  /* read states nothing either way.                     */
  SF_KERNEL_NONRELOCATABLE, /* 1 where the x86 setup header states the      */
  /* kernel was built without CONFIG_RELOCATABLE. Such a */
  /* kernel moves itself to LOAD_PHYSICAL_ADDR whatever  */
  /* address the boot loader chose; a relocatable one    */
  /* runs from where it was loaded and treats that       */
  /* address as a minimum. It is therefore what lets     */
  /* phys_kaslr_disabled_pin state a compile-time        */
  /* PHYSICAL base as entailed. Emitted only for the     */
  /* positive case; its absence covers both a            */
  /* relocatable kernel and a header nobody could read.  */
  SF_VIRT_KASLR_RANDOMIZATION_FAILED, /* 1 if the boot stub attempted    */
  /* virtual KASLR but could not produce a random virt offset. Emitters: */
  /* s390 "CPU has no PRNG" (current) and "not enough memory" (older     */
  /* kernels). Both fail BOTH axes, so they emit this and                */
  /* SF_PHYS_KASLR_RANDOMIZATION_FAILED together. From v6.10 the s390    */
  /* boot stub still relocates the kernel, to a virt position that is    */
  /* NOT the link-time default. An arm64 boot with no seed is            */
  /* SF_VIRT_KASLR_DISABLED instead: it runs un-slid.                    */
  /* So this signal does NOT pin a value via virt_kaslr_disabled_pin.    */
  /* Consumed by: the orchestrator's s->kaslr.randomization_failed flag  */
  /* + the hardening report posture section (entropy downgrade — the     */
  /* user-visible "0 entropy" claim is about virt text).                 */
  SF_PHYS_KASLR_RANDOMIZATION_FAILED, /* 1 if the boot stub attempted    */
  /* physical KASLR but could not produce a random phys offset. Emitters: */
  /* those of the virt variant; an arm64 boot with no seed, beside        */
  /* SF_VIRT_KASLR_DISABLED; and "EFI_RNG_PROTOCOL unavailable" on EFI    */
  /* arm64 / riscv64, alone — virt KASLR there is independent via         */
  /* the DTB seed and may have succeeded. Kernel was relocated by the     */
  /* EFI stub or boot-stub fallback to a deterministic phys position.    */
  /* Consumed by: s390_text_no_random (low-memory upper bound on s390    */
  /* phys text from the boot stub's nokaslr_text_lma path) and the       */
  /* hardening report.                                                   */
  SF_PHYS_CMDLINE_MEM,  /* `mem=N` cmdline cap on usable RAM (bytes; x86)   */
  SF_CMDLINE_HUGEPAGES, /* 1 if `hugepages=` on cmdline (x86 EFI)      */
  SF_CMDLINE_MEMMAP_COUNT, /* count of `memmap=size{@,$,!,#}start` with offset
                            */
  SF_CMDLINE_VMALLOC, /* `vmalloc=N` cmdline size in bytes (s390), or 0     */
                      /* where /proc/cmdline was read and carries no such   */
                      /* token, so the kernel took VMALLOC_DEFAULT_SIZE.    */
                      /* The fact's ABSENCE means the cmdline was not read  */
                      /* and the size is unbounded -- a consumer bounding   */
                      /* the vmem estimate from above must then decline.    */
  SF_PHYSICAL_START,  /* CONFIG_PHYSICAL_START (kernel's LOAD_PHYSICAL_ADDR  */
                      /* / pref_address; x86). Used to raise the Q_*_TEXT   */
                      /* honest-top floors above their conservative default.*/
                      /* An emitter may supply either the raw config value  */
                      /* or LOAD_PHYSICAL_ADDR, which is that value rounded */
                      /* UP to CONFIG_PHYSICAL_ALIGN. The kernel rounds an  */
                      /* unaligned one up, so the rounded form is what the  */
                      /* image honours and is the tighter of the two as a   */
                      /* floor; consumers normalise with an ALIGN() that is */
                      /* idempotent on it, so either spelling resolves the  */
                      /* same.                                             */
  SF_KASAN_ENABLED,   /* 1 if CONFIG_KASAN=y. On x86_64 KASAN forces        */
                      /* kaslr_memory_enabled()=false (= kaslr_enabled() && */
                      /* !IS_ENABLED(CONFIG_KASAN)), so the direct map /    */
                      /* vmalloc / vmemmap bases stay at their compile-time */
                      /* defaults even when CONFIG_RANDOMIZE_MEMORY=y.      */
                      /* Pinned by directmap_kaslr_disabled_pin.            */
  SF_VMALLOC_TOTAL,   /* VMALLOC_END - VMALLOC_START, from /proc/meminfo's
                         VmallocTotal. World-readable and printed
                         unconditionally, so it is present wherever the file
                         is. Its value is a function of the layout the kernel
                         is RUNNING, not the one it was built for, which is
                         what makes it worth carrying: a kernel built for a
                         52-bit VA that boots on hardware without the large-VA
                         extension reports the 48-bit figure. The config
                         states 52 either way. */
  SF_STRUCT_PAGE_BYTES, /* exact sizeof(struct page)
                           (/sys/kernel/btf/vmlinux).*/
                        /* vmemmap_size = max_pfn * this; the s390/x86_64/    */
                        /* arm64 vmemmap rules consume it, falling back to 64 */
                        /* (the common value) when BTF is unavailable.        */
  SF_TEXT_ORDER,        /* kernel-text function ordering class                */
                        /* (enum kasld_text_order). Gates whether a generic   */
                        /* System.map can resolve symbols from the slide;     */
                        /* informational — no engine pin rule consumes it.    */
  SF_VIRT_KERNEL_IMAGE_BASE, /* configured virtual kernel image-base floor,   */
  /* parsed from a readable kernel config. The fact is   */
  /* arch-neutral (named for the value, not the arch);    */
  /* the consuming rule gates on the arch. Today only    */
  /* s390 has the knob (CONFIG_KERNEL_IMAGE_BASE, s390-  */
  /* only) and a consumer: a positive value selects the  */
  /* modern (v6.10+) high separate-kernel-mapping layout  */
  /* and gives its relocation floor; 0 means the config  */
  /* is an s390 config that LACKS the knob — the pre-v6.10 */
  /* identity-mapped layout (kernel text in low RAM).    */
  /* Consumed by s390_image_base_from_config to recover  */
  /* a tight Q_VIRT_IMAGE_BASE window without trusting    */
  /* version numbers.                                    */
  SF_VIRT_LINK_BASE, /* virtual address the running kernel's _text was      */
  /* linked at, from a source that states that build: an */
  /* ELF kernel in /boot, or a readable kernel config on */
  /* powerpc and mips. It is the origin of a slide,      */
  /* and it locates nothing: a randomized kernel runs    */
  /* elsewhere, so no rule may bound a base with it.     */
  /* Read by kasld_image_link_base() where the           */
  /* architecture declares LINK_BASE_VARIES.             */
  SF_TEXT_OFFSET, /* arm64: how far above KIMAGE_VADDR _text is linked,     */
  /* from the /boot Image header or a kernel config.     */
  /* Zero is an answer, and the one every kernel without */
  /* the constant gives, so a reader has to ask whether  */
  /* the fact is present rather than test its value.     */
  /* Read by kasld_image_link_base() where the           */
  /* architecture declares LINK_BASE_VMALLOC_START.      */
  SF_USER_VIRT_ADDR_BITS, /* width of the USERSPACE virtual address space, as */
  /* a userspace boundary probe measures it. Distinct from */
  /* SF_VIRT_ADDR_BITS because the two are not the same    */
  /* quantity: a probe maps pages, so it reads TASK_SIZE,  */
  /* and an architecture may give userspace a wider space  */
  /* than the kernel uses for its own mappings. Where a   */
  /* userspace width determines the kernel width -- one    */
  /* value, not a set -- a component may publish the       */
  /* kernel width directly; where one userspace width      */
  /* admits several, it publishes this and a rule states   */
  /* what actually follows.                                */
  SF__COUNT,
};

/* SF_* <-> wire token, single source of truth for both directions. */
static const char *const kasld_scalar_fact_wire_table[SF__COUNT] = {
    [SF_NONE] = "none",
    [SF_PHYS_MEMTOTAL] = "phys_memtotal",
    [SF_PHYS_ADDR_BITS] = "phys_addr_bits",
    [SF_IMAGE_SIZE_MIN] = "image_size_min",
    [SF_VIRT_ADDR_BITS] = "virt_addr_bits",
    [SF_IMAGE_SIZE_MAX] = "image_size_max",
    [SF_PHYS_LOWMEM] = "phys_lowmem",
    [SF_PHYS_FW_RESERVED_BASE] = "phys_fw_reserved_base",
    [SF_PHYS_MAX_PFN] = "phys_max_pfn",
    [SF_PHYS_MIN_PFN] = "phys_min_pfn",
    [SF_PHYS_KERNEL_ALIGN] = "phys_kernel_align",
    [SF_PAGE_SIZE] = "page_size",
    [SF_VIRT_RANDOMIZE_MAX_OFFSET] = "virt_randomize_max_offset",
    [SF_VIRT_CONFIG_PAGE_OFFSET] = "virt_config_page_offset",
    [SF_EFI_PRESENT] = "efi_present",
    [SF_VIRT_KASLR_DISABLED] = "virt_kaslr_disabled",
    [SF_PHYS_KASLR_DISABLED] = "phys_kaslr_disabled",
    [SF_VIRT_KASLR_RANDOMIZATION_FAILED] = "virt_kaslr_randomization_failed",
    [SF_PHYS_KASLR_RANDOMIZATION_FAILED] = "phys_kaslr_randomization_failed",
    [SF_PHYS_CMDLINE_MEM] = "phys_cmdline_mem",
    [SF_CMDLINE_HUGEPAGES] = "cmdline_hugepages",
    [SF_CMDLINE_MEMMAP_COUNT] = "cmdline_memmap_count",
    [SF_CMDLINE_VMALLOC] = "cmdline_vmalloc",
    [SF_PHYSICAL_START] = "physical_start",
    [SF_KASAN_ENABLED] = "kasan_enabled",
    [SF_STRUCT_PAGE_BYTES] = "struct_page_bytes",
    [SF_VMALLOC_TOTAL] = "vmalloc_total",
    [SF_TEXT_ORDER] = "text_order",
    [SF_VIRT_KERNEL_IMAGE_BASE] = "virt_kernel_image_base",
    [SF_VIRT_LINK_BASE] = "virt_link_base",
    [SF_TEXT_OFFSET] = "text_offset",
    [SF_USER_VIRT_ADDR_BITS] = "user_virt_addr_bits",
    [SF_PPC64_MMU_MODE] = "ppc64_mmu_mode",
    [SF_KMSAN_ENABLED] = "kmsan_enabled",
    [SF_KASLR_RANDOMIZED] = "kaslr_randomized",
    [SF_KASLR_COMPILED_IN] = "kaslr_compiled_in",
    [SF_BOOT_HEADER_SYNTHESIZED] = "boot_header_synthesized",
    [SF_KERNEL_NONRELOCATABLE] = "kernel_nonrelocatable",
};
/* The [SF__COUNT] dimension keeps the table indexable for every SF_* (a missing
 * entry is a NULL hole, not out of bounds); it does NOT make the table
 * complete. Completeness -- every SF_* has a non-NULL token, and tokens
 * round-trip -- is enforced at runtime by test_wire_tables_complete
 * (tests/test_engine.c), since a sizeof check over a dimensioned array cannot
 * see a NULL interior initialiser. */

static inline const char *kasld_scalar_fact_wire(enum kasld_scalar_fact f) {
  if ((unsigned)f >= SF__COUNT)
    return NULL;
  return kasld_scalar_fact_wire_table[f];
}

static inline enum kasld_scalar_fact
kasld_scalar_fact_from_wire(const char *s) {
  for (int i = SF_NONE + 1; i < SF__COUNT; i++)
    if (kasld_scalar_fact_wire_table[i] &&
        strcmp(s, kasld_scalar_fact_wire_table[i]) == 0)
      return (enum kasld_scalar_fact)i;
  return SF_NONE;
}

/* =========================================================================
 * Emitter helpers
 *
 * All helpers return 1 on emit, 0 on rejection (with a stderr warning).
 * Rejection happens for: CONF_UNKNOWN, invalid type, invalid region,
 * helper-specific preconditions (e.g. _sized overflow).
 * `name = NULL` or `""` means no specific instance (the wire form omits
 * the `:name` suffix).
 *
 * The character set is not checked here; the parser at ingest enforces it, and
 * what it enforces is this: a name is made only of printable ASCII excluding
 * space, 0x21..0x7E, and a record carrying anything else is rejected whole
 * rather than truncated or scrubbed. The same rule governs a disposition's
 * `gate`, while its quoted `msg` additionally admits the space. Every source
 * these fields draw on is ASCII by its own specification, so a byte outside
 * the set is an artefact; and since all three reach a terminal, a control byte
 * among them is an escape sequence rather than a cosmetic flaw.
 * ========================================================================= */

static inline int kasld__emit_check(enum kasld_addr_type t, enum kasld_region r,
                                    enum kasld_confidence c, const char *who) {
  if (t == KASLD_TYPE_UNKNOWN) {
    fprintf(stderr, "%s: KASLD_TYPE_UNKNOWN rejected; no result emitted\n",
            who);
    return 0;
  }
  if ((unsigned)r >= REGION__COUNT || r == REGION_UNKNOWN) {
    fprintf(stderr, "%s: invalid region %u rejected; no result emitted\n", who,
            (unsigned)r);
    return 0;
  }
  if (c == CONF_UNKNOWN) {
    fprintf(stderr, "%s: CONF_UNKNOWN rejected; no result emitted\n", who);
    return 0;
  }
  return 1;
}

static inline void kasld__emit_prefix(enum kasld_addr_type t,
                                      enum kasld_region r, const char *name) {
  if (name && *name)
    printf("%c %s:%s", kasld_type_wire(t), kasld_region_wire(r), name);
  else
    printf("%c %s", kasld_type_wire(t), kasld_region_wire(r));
}

/* `lo`+`hi` known (extent fully bounded). pos=base, addr=lo. */
static inline int kasld_result_range(enum kasld_addr_type t,
                                     enum kasld_region r, unsigned long lo,
                                     unsigned long hi, const char *name,
                                     enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_range"))
    return 0;
  if (lo > hi) {
    fprintf(stderr,
            "kasld_result_range: lo=0x%lx > hi=0x%lx; no result emitted\n", lo,
            hi);
    return 0;
  }
  kasld__emit_prefix(t, r, name);
  printf(" pos=base conf=%s lo=0x%lx hi=0x%lx\n", kasld_conf_wire(c), lo, hi);
  return 1;
}

/* One [lo, hi] member of a COMPLETE, single-source covering of the region — a
 * map. CONTRACT: the caller emits its WHOLE map (every extent); the gaps
 * between extents are then known-empty, which is what gap-carving rules rely
 * on. Emit pos=extent, never base/top: it makes no positional claim (the lowest
 * online hotplug block can sit above reserved low RAM, so pos=base would
 * wrongly pin the floor), and its value is in the SET, not any one edge.
 *
 * These records are NOT merged with other sources' evidence: the orchestrator
 * routes them out-of-band into the engine's coverings[], keeping each source's
 * map faithful and attributable (a partial map would make gap-carving unsound,
 * which is why a make-test guard reviews every new caller of this helper). */
static inline int kasld_result_extent(enum kasld_addr_type t,
                                      enum kasld_region r, unsigned long lo,
                                      unsigned long hi, const char *name,
                                      enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_extent"))
    return 0;
  if (lo > hi) {
    fprintf(stderr,
            "kasld_result_extent: lo=0x%lx > hi=0x%lx; no result emitted\n", lo,
            hi);
    return 0;
  }
  kasld__emit_prefix(t, r, name);
  printf(" pos=extent conf=%s lo=0x%lx hi=0x%lx\n", kasld_conf_wire(c), lo, hi);
  return 1;
}

/* `lo`+`size` known. Normalises to inclusive hi = lo + sz - 1. */
static inline int kasld_result_sized(enum kasld_addr_type t,
                                     enum kasld_region r, unsigned long lo,
                                     unsigned long sz, const char *name,
                                     enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_sized"))
    return 0;
  if (sz == 0 || sz - 1 > ULONG_MAX - lo) {
    fprintf(stderr,
            "kasld_result_sized: invalid sz=0x%lx lo=0x%lx "
            "(would overflow lo+sz-1); no result emitted\n",
            sz, lo);
    return 0;
  }
  unsigned long hi = lo + sz - 1;
  kasld__emit_prefix(t, r, name);
  printf(" pos=base conf=%s lo=0x%lx hi=0x%lx\n", kasld_conf_wire(c), lo, hi);
  return 1;
}

/* Base only — `lo` known, `hi` unknown. pos=base, addr=lo. */
static inline int kasld_result_base(enum kasld_addr_type t, enum kasld_region r,
                                    unsigned long lo, const char *name,
                                    enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_base"))
    return 0;
  kasld__emit_prefix(t, r, name);
  printf(" pos=base conf=%s lo=0x%lx\n", kasld_conf_wire(c), lo);
  return 1;
}

/* Top only — `hi` known, `lo` unknown. pos=top, addr=hi. */
static inline int kasld_result_top(enum kasld_addr_type t, enum kasld_region r,
                                   unsigned long hi, const char *name,
                                   enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_top"))
    return 0;
  kasld__emit_prefix(t, r, name);
  printf(" pos=top conf=%s hi=0x%lx\n", kasld_conf_wire(c), hi);
  return 1;
}

/* Interior sample — address known, position within extent unknown. */
static inline int kasld_result_sample(enum kasld_addr_type t,
                                      enum kasld_region r, unsigned long addr,
                                      const char *name,
                                      enum kasld_confidence c) {
  if (!kasld__emit_check(t, r, c, "kasld_result_sample"))
    return 0;
  kasld__emit_prefix(t, r, name);
  printf(" pos=interior conf=%s sample=0x%lx\n", kasld_conf_wire(c), addr);
  return 1;
}

/* Emit one scalar system fact: `S <fact> conf=<c> value=0x<hex>`. */
static inline int kasld_emit_scalar(enum kasld_scalar_fact f,
                                    unsigned long value,
                                    enum kasld_confidence c) {
  const char *w = kasld_scalar_fact_wire(f);
  if (f == SF_NONE || !w) {
    fprintf(stderr, "kasld_emit_scalar: invalid fact %d; nothing emitted\n",
            (int)f);
    return 0;
  }
  if (c == CONF_UNKNOWN) {
    fprintf(stderr, "kasld_emit_scalar: CONF_UNKNOWN for %s; nothing emitted\n",
            w);
    return 0;
  }
  printf("S %s conf=%s value=0x%lx\n", w, kasld_conf_wire(c), value);
  return 1;
}

/* Component disposition — why a component produced no tagged result, in a
 * closed vocabulary. It refines the exit code, which names only the coarse
 * class. The category carries the distinction the exit code structurally
 * cannot: whether an unavailable technique was stopped by a *defensive control
 * on the target* (mitigation) or merely lacks a *prerequisite on this host*
 * (absent), and whether an empty run is a deliberate opt-out (disabled) or an
 * honest "ran, no clean signal, cannot prove why" (inconclusive). */
enum kasld_disp {
  DISP_NONE = 0,     /* no disposition reported */
  DISP_MITIGATION,   /* a defensive control on the target/host foiled it */
  DISP_ABSENT,       /* an attacker prerequisite is missing on this host */
  DISP_DISABLED,     /* deliberate operator opt-out (needs a flag/env) */
  DISP_INCONCLUSIVE, /* ran, no clean signal, cannot prove why */
};

/* Category <-> wire token. Kept adjacent so the emitter and the orchestrator's
 * parser share one source of the token strings and cannot drift. */
static inline const char *kasld_disp_wire(enum kasld_disp d) {
  switch (d) {
  case DISP_MITIGATION:
    return "mitigation";
  case DISP_ABSENT:
    return "absent";
  case DISP_DISABLED:
    return "disabled";
  case DISP_INCONCLUSIVE:
    return "inconclusive";
  case DISP_NONE:
    break;
  }
  return NULL;
}

static inline enum kasld_disp kasld_disp_parse(const char *tok) {
  if (!tok)
    return DISP_NONE;
  if (!strcmp(tok, "mitigation"))
    return DISP_MITIGATION;
  if (!strcmp(tok, "absent"))
    return DISP_ABSENT;
  if (!strcmp(tok, "disabled"))
    return DISP_DISABLED;
  if (!strcmp(tok, "inconclusive"))
    return DISP_INCONCLUSIVE;
  return DISP_NONE;
}

/* Emit one disposition line:
 *   R cat=<category> [gate=<token>] [msg="<text>"]
 * A leak or probe component that ends without a tagged result reports why here.
 * The orchestrator records it on the per-component log; renderers surface the
 * mitigation category (a confirmed defensive control) in the hardening report
 * and in text/JSON output. Emit at most once.
 *
 * `gate` names the specific control and is REQUIRED for DISP_MITIGATION (e.g.
 * "kpti", a CONFIG_ id, or a CVE id) and ignored for every other category; a
 * mitigation with no gate is a bug and emits nothing. Newlines fold to spaces
 * and a `"` in `msg` folds to `'` so the record stays one trivially-parsed
 * line. Prefer the typed wrappers below, which also return the exit code the
 * category implies, so the two channels cannot disagree. */
static inline void kasld_disposition(enum kasld_disp cat, const char *gate,
                                     const char *msg) {
  const char *cw = kasld_disp_wire(cat);
  if (!cw) {
    fprintf(stderr, "kasld_disposition: invalid category %d; nothing emitted\n",
            (int)cat);
    return;
  }
  int want_gate = (cat == DISP_MITIGATION);
  int have_gate = gate && *gate;
  if (want_gate && !have_gate) {
    fprintf(stderr, "kasld_disposition: %s requires a gate; nothing emitted\n",
            cw);
    return;
  }
  fputs("R cat=", stdout);
  fputs(cw, stdout);
  if (want_gate) {
    fputs(" gate=", stdout);
    for (const char *p = gate; *p; p++) {
      unsigned char ch = (unsigned char)*p;
      int sep = (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' ||
                 ch == '"' || ch == '=');
      putchar(sep ? '_' : ch);
    }
  }
  if (msg && *msg) {
    fputs(" msg=\"", stdout);
    for (const char *p = msg; *p; p++) {
      unsigned char ch = (unsigned char)*p;
      if (ch == '\n' || ch == '\r')
        ch = ' ';
      else if (ch == '"')
        ch = '\'';
      putchar(ch);
    }
    putchar('"');
  }
  putchar('\n');
}

/* Component exit codes — the component-side ABI for signalling run status to
 * the orchestrator, which maps them to a component_outcome (outcome.h) for the
 * summary and hardening report. A component has exactly three classes to
 * choose from; the specific gate a technique tripped on is reported separately,
 * not encoded in the code. KASLD_EXIT_NOTSTARTED below is a fourth value and
 * not a fourth class — the orchestrator writes it about a component rather than
 * the component about itself.
 *
 *   0    Ran to completion. Any results are in the tagged output. Exit 0 with
 *        no tagged line means the technique applied but produced nothing this
 *        run: a source with no matching entry, transient side-channel noise, or
 *        an empty result that is genuinely ambiguous between "mitigated" and
 *        "would resolve elsewhere". A miss that cannot be proven structural
 *        stays 0 — a flat side-channel that a quieter run might resolve is not
 *        UNAVAILABLE.
 *
 *   69   KASLD_EXIT_UNAVAILABLE — the technique provably cannot apply on this
 *        host: a required data source, instruction, or CPU feature is absent;
 *        the CPU vendor is wrong for a vendor-specific attack; a mitigation is
 *        conclusively present (e.g. KPTI under a prefetch timing leak); or the
 *        configuration is unsupported.
 *
 *   77   KASLD_EXIT_NOPERM — a data source or syscall the technique needs was
 *        denied: EPERM/EACCES, a missing capability, or a restrictive sysctl.
 *
 * Precedence: a tagged result always wins (exit however is convenient — the
 * orchestrator counts the result). Otherwise report the class that is provably
 * true; when the only honest answer is "ran, found nothing, cannot prove why",
 * that is 0. */
#define KASLD_EXIT_UNAVAILABLE                                                 \
  69                         /* feature/hardware not present (EX_UNAVAILABLE) */
#define KASLD_EXIT_NOPERM 77 /* access denied (EX_NOPERM) */

/* RESERVED, and not for a component to return. The orchestrator's child writes
 * it when the execve of a component fails, which is the one outcome a component
 * cannot report for itself: it never ran. A component returning it would be
 * recorded as never having started. */
#define KASLD_EXIT_NOTSTARTED 127

/* The exit class a failed probe implies, read from errno.
 *
 * A denial and an absence are different facts about the target — one is its
 * hardening, the other its build — and open()/access()/stat() report both by
 * returning the same failure. Deciding UNAVAILABLE without looking records a
 * mandatory-access-control denial as a missing prerequisite, which says nothing
 * about the target while looking like it says something.
 *
 * Call it immediately after the failed probe, before any other library call has
 * a chance to overwrite errno, and only where a SINGLE candidate path was
 * tried: after a helper that walks several, errno belongs to the last one
 * attempted rather than to the most informative. */
static inline int kasld_exit_for_errno(void) {
  return (errno == EACCES || errno == EPERM) ? KASLD_EXIT_NOPERM
                                             : KASLD_EXIT_UNAVAILABLE;
}

/* Typed disposition wrappers: emit the `R` line (see kasld_disposition above)
 * and return the exit code the category implies, so a component ends a gated
 * path with a single expression — `return kasld_disp_absent("no RTM");` or
 * `exit(kasld_disp_mitigation("kpti", "KPTI active"));` — and the disposition
 * and exit code cannot disagree. A mitigation is UNAVAILABLE when a control is
 * present (kasld_disp_mitigation) or NOPERM when a control denied the source
 * (kasld_disp_mitigation_denied); an inconclusive run is always exit 0. Where
 * the exit code is decided elsewhere (a helper, a loop break), call the untyped
 * kasld_disposition() directly.
 *
 * An exit 0 that emits nothing and states no disposition is read as the target
 * answering: the technique ran against this kernel and found nothing, which for
 * a component tagged `patch:` or `cve:` is counted as likely patched. A
 * component that DID recover a value and then could not use it has shown the
 * opposite, so it states kasld_disp_inconclusive() rather than returning 0
 * bare. */
static inline int kasld_disp_mitigation(const char *gate, const char *msg) {
  kasld_disposition(DISP_MITIGATION, gate, msg);
  return KASLD_EXIT_UNAVAILABLE;
}
static inline int kasld_disp_mitigation_denied(const char *gate,
                                               const char *msg) {
  kasld_disposition(DISP_MITIGATION, gate, msg);
  return KASLD_EXIT_NOPERM;
}
/* Only for a prerequisite that is provably not there. An access()/stat()
 * failure alone does not establish that: a path denied by DAC or by a MAC
 * policy fails identically to a missing one, and reporting a denial as an
 * absence blames the target's build for what its configuration did. Split on
 * errno — ENOENT is absence, EACCES/EPERM are a denial and belong on the
 * KASLD_EXIT_NOPERM path. */
static inline int kasld_disp_absent(const char *msg) {
  kasld_disposition(DISP_ABSENT, NULL, msg);
  return KASLD_EXIT_UNAVAILABLE;
}
static inline int kasld_disp_disabled(const char *msg) {
  kasld_disposition(DISP_DISABLED, NULL, msg);
  return KASLD_EXIT_UNAVAILABLE;
}
static inline int kasld_disp_inconclusive(const char *msg) {
  kasld_disposition(DISP_INCONCLUSIVE, NULL, msg);
  return 0;
}

/* When stdout is a pipe (as when the orchestrator captures output), glibc
 * switches to fully-buffered mode. stderr remains unbuffered. Both pipes
 * merge, so stderr lines can arrive before stdout lines that were logically
 * printed first. Force stdout to line-buffered so output order matches the
 * printf call order in each component. */
__attribute__((constructor)) static void kasld_init_buffering(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
}

/* True when an environment SWITCH is set to a non-empty value not beginning
 * with '0'.
 *
 * One definition of the rule, so every switch answers to "=0" the same way. A
 * bare getenv() != NULL reads as "is it set", which makes NAME=0 turn the thing
 * ON -- the opposite of what someone writing 0 to disable it expects, and the
 * opposite of what the sibling switch beside it does.
 *
 * It lives here, beside the other environment helpers, because a switch can be
 * read on either side of the component boundary: the orchestrator decides
 * whether to schedule an opt-in component, and the component decides the same
 * thing again when it is invoked directly. Two readings of one variable have to
 * be one rule or they will differ on a value neither author thought about.
 *
 * For a switch only. A variable carrying a VALUE -- a path, a release string --
 * is read with getenv() and checked for emptiness by its own caller, since "0"
 * is a legitimate value there. */
static inline int kasld_env_enabled(const char *name) {
  const char *e = getenv(name);
  return e && *e && *e != '0';
}

/* environ is undeclared under a strict -std=c99 compile and declared by
 * unistd.h under a feature-test macro, so this covers the first case and the
 * pragma the second, whichever order a translation unit reaches them in. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"
extern char **environ;
#pragma GCC diagnostic pop

/* Unlink every environment entry whose name starts with `prefix`.
 *
 * The entries are removed from environ directly. unsetenv() is the obvious
 * call and is not declared under a strict -std=c99 compile, whereas environ
 * needs no library function at all; getenv() reads the same array, so a name
 * removed here is a name no later read can find. The strings themselves are
 * left alone — they may not be the allocator's to release. */
__attribute__((unused)) static void kasld_env_drop_prefix(const char *prefix) {
  size_t n = strlen(prefix);
  char **src, **dst;

  if (environ == NULL)
    return;
  for (src = dst = environ; *src != NULL; src++) {
    if (strncmp(*src, prefix, n) == 0)
      continue;
    *dst++ = *src;
  }
  *dst = NULL;
}

/* Non-zero when this exec gained privilege: a set-uid or set-gid binary, or
 * one carrying file capabilities.
 *
 * AT_SECURE is the kernel's own verdict and the only one of the two tests that
 * accounts for file capabilities; the uid/gid comparison stands in where the
 * auxiliary vector carries no such entry. */
__attribute__((unused)) static int kasld_exec_gained_privilege(void) {
  unsigned long secure;
  int gained;

  errno = 0;
  secure = getauxval(AT_SECURE);
  gained = (secure == 0 && errno != 0)
               ? (getuid() != geteuid()) || (getgid() != getegid())
               : (secure != 0);
  errno = 0;
  return gained;
}

/* An exec that gained privilege holds rights its caller does not, while the
 * caller still chose the environment it started in. KASLD_COMPONENT_DIR and
 * KASLD_EXEC_WRAPPER name programs this process executes and KASLD_SYSROOT
 * names the files it reads, so honouring them there lends those rights to
 * whoever set them. The dynamic loader strips only the variables it owns;
 * these are not among them.
 *
 * The whole KASLD_ prefix goes, so a variable added later needs no change
 * here. Dropping the entries rather than ignoring them at each read also
 * cleans the environment the orchestrator's component children inherit, which
 * matters because those children gain no privilege of their own at exec and so
 * cannot detect the case themselves. Nothing aborts: a privileged install
 * still runs, on its own configuration rather than a caller's. */
__attribute__((constructor)) static void kasld_drop_inherited_env(void) {
  if (kasld_exec_gained_privilege())
    kasld_env_drop_prefix("KASLD_");
}

/* Suppress -Wpedantic "ISO C forbids an empty translation unit". */
typedef int make_iso_compilers_happy;

/* A component compiled into the orchestrator rather than as its own binary
 * (KASLD_BUILTIN_NAME=<name>, set by the build) defines its explanation and
 * metadata as comp_<name>_explain and comp_<name>_meta, which the generated
 * component table points at. As ELF sections they would concatenate in one
 * link, with nothing marking where one component's text ends. */
#ifdef KASLD_BUILTIN_NAME
#define KASLD_BUILTIN_SYM_(name, what) comp_##name##_##what
#define KASLD_BUILTIN_SYM(name, what) KASLD_BUILTIN_SYM_(name, what)
#endif

/* Plain-text technique explanation, for --explain. Built in, it is an array the
 * dispatch table points at; in a standalone binary it is a dedicated ELF
 * section, which the orchestrator reads without executing the binary. */
#ifdef KASLD_BUILTIN_NAME
#define KASLD_EXPLAIN(text)                                                    \
  const char KASLD_BUILTIN_SYM(KASLD_BUILTIN_NAME, explain)[] = text
#else
#define KASLD_EXPLAIN(text)                                                    \
  __attribute__((                                                              \
      used, section(".kasld_explain"))) static const char kasld_explain[] =    \
      text
#endif

/* Machine-readable metadata, stored as KASLD_EXPLAIN's text is.
 * Newline-delimited key:value pairs. Recognised keys:
 *   method:  Technique category for the hardening report. Values: parsed,
 *            heuristic, inferred, timing, brute, detection.
 *   phase:   "inference" (default) or "probing".
 *   discloses: what the component reveals — "virtual", "physical" or "both"
 *            (a kernel address of that kind), or "facts" (scalar system facts
 *            only, no address).
 *   source:  Where the technique's own inputs come from. Mandatory, one of
 *            "files", "live" or "hybrid" — a closed axis, and the one the
 *            orchestrator schedules on when the run reads a captured tree
 *            rather than the running kernel.
 *              "files"  — every input is a fact file, so the technique
 *                         replays against a capture unchanged.
 *              "live"   — the result derives from live runtime state of the
 *                         executing kernel/CPU (a syscall, a CPU instruction,
 *                         a timing measurement, a setuid helper, or a
 *                         self-referential /proc/self pseudo-file), which no
 *                         captured tree carries. The orchestrator drops it
 *                         against a capture, and the component run directly
 *                         skips itself (kasld_skip_live_probe).
 *              "hybrid" — a live step AND a captured-file read, so it runs in
 *                         either mode with the live step suppressed. Such a
 *                         component branches on kasld_fact_source().
 *            It names what the COMPONENT'S OWN code needs: where a shared
 *            header answers the same question from a file under a capture
 *            (the kernel log, the process identity), the component is
 *            "files" — the abstraction, not the component, holds the branch.
 *            Absent from a metadata block, or unrecognised, reads as "live" —
 *            the safe direction: a component that does not say is not run
 *            against a capture.
 *   status:  "experimental" — opt-in via -x. Optional, and the only key here
 *            whose mere presence is the signal: a value this build does not
 *            recognise gates the component rather than running it.
 *
 * Hardening-report inputs — a technique names what would neutralise it:
 *   sysctl:  Mitigating sysctl.
 *   config:  Kernel config the technique depends on (may repeat).
 *   patch:   Kernel version that closed the bug.
 *   cve:     Associated CVE.
 *   lockdown: Lockdown mode that blocks the technique.
 *   hardware: Hardware requirement -- the positive condition the leak needs
 *            (e.g. "TSX required", "prefetch side-channel"). A feature that
 *            disables the leak goes in a trailing "(mitigated by <feature>)",
 *            never as the bare value: KPTI, UMIP and the like name the
 *            mitigation, not the requirement.
 *   bypass:  Capability that bypasses the mitigation.
 *   fallback: Path of the alternative source (e.g. /var/log/dmesg); the report
 *            reads only whether the key is present. The technique also reads a
 *            log-file fallback, not only a restricted syscall, so the report
 *            can distinguish a syscall restriction (dmesg_restrict) from a
 *            file-permission fix. A technique that read this path past an
 *            active dmesg_restrict is credited as exempt where the account's
 *            own access granted it, and as a bypass where every account can
 *            read it.
 */
#ifdef KASLD_BUILTIN_NAME
#define KASLD_META(text)                                                       \
  const char KASLD_BUILTIN_SYM(KASLD_BUILTIN_NAME, meta)[] = text
#else
#define KASLD_META(text)                                                       \
  __attribute__((                                                              \
      used, section(".kasld_meta"))) static const char kasld_meta[] = text
#endif

#endif /* KASLD_API_H */
