// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Definitions for MIPS 64-bit (mips64el)
//
// KASLR support added in commit 405bc8fd12f59ec865714447b2f6e1a961f49025 in
// kernel v4.7-rc1~6^2~183 on 2016-05-13.
//
// References:
// https://github.com/torvalds/linux/commit/405bc8fd12f59ec865714447b2f6e1a961f49025
// https://training.mips.com/basic_mips/PDF/Memory_Map.pdf
// ---
// <bcoles@gmail.com>

#ifndef KASLD_MIPS64_H
#define KASLD_MIPS64_H

// https://elixir.bootlin.com/linux/v6.1.1/source/arch/mips/include/asm/addrspace.h#L68
#define PAGE_OFFSET 0xffffffff80000000ul
// The CKSEG0 segment base, fixed by the MIPS ISA, and the value the image
// projection rides: a mips64 kernel links its text at CKSEG0 plus a load
// offset, so virt_page_offset cannot vary at runtime.
//
// The kernel composes its own PAGE_OFFSET differently on 64-bit, as
// CAC_BASE + PHYS_OFFSET, where CAC_BASE is an XKPHYS window selected from
// the CP0 cache-coherency attribute at runtime
// (arch/mips/include/asm/mach-generic/spaces.h). An address in that window
// is a direct PHYSICAL mapping rather than evidence about this base, and is
// decoded to its physical address at the observation boundary, so it never
// reaches the engine as a direct-map virtual address.
#define PAGE_OFFSET_INVARIANT 1
// CKSEG0, fixed by the MIPS ISA. Note this sits far ABOVE
// KERNEL_VIRT_VAS_START (0x8000000000000000) -- the kernel address space
// begins well below the linear map here.
#define PAGE_OFFSET_CANDIDATES {0xffffffff80000000ul}
// Admissible kernel page sizes on this architecture. PAGE_SIZE_KNOWN_AT_BUILD
// is derived from the pair in vocabulary.h and gates pfn_to_phys(); a
// page-frame number may only be converted with a compile-time constant where
// the two edges coincide. Where they differ the runtime SF_PAGE_SIZE
// observation is the only sound multiplier.
// mips admits 4, 16 and 64 KiB pages generally, plus 8
// and 32 KiB on Cavium Octeon (HAVE_PAGE_SIZE_{8,32}KB, arch/mips/Kconfig).
#define PAGE_SIZE_MIN 0x1000ul
#define PAGE_SIZE_MAX 0x10000ul

#define PAGE_OFFSET_MIN 0xffffffff80000000ul
#define PAGE_OFFSET_MAX 0xffffffff80000000ul

// https://elixir.bootlin.com/linux/v6.1.1/source/arch/mips/include/asm/mach-generic/spaces.h#L28
#define PHYS_OFFSET 0ul

// XKPHYS / CKSEG0 are hardware-fixed; PHYS_OFFSET is compile-time. The
// directmap projection is sound. Kernel text lives in CKSEG0/XKPHYS at a
// fixed offset, so text tracks the directmap.
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/mips/include/asm/page.h#L199
// PAGE_OFFSET is fixed by the CKSEG0 hardware mapping, so the compile-time
// direct-map formula is exact (DIRECTMAP_STATIC) and text tracks the directmap.
// LINEAR_MAP_ANCHOR: the anchor is 0 on every configuration in scope, and
// stays 0 however the platform's PHYS_OFFSET is set or derived. __va carries
// + PAGE_OFFSET - PHYS_OFFSET with PAGE_OFFSET = CAC_BASE + PHYS_OFFSET, so
// PHYS_OFFSET cancels and __va(0) is CAC_BASE; __pa masks -- XPHYSADDR below
// CKSEG0, CPHYSADDR from it -- so it cannot depend on PHYS_OFFSET at all, and
// returns 0 at the base of either window. That covers a platform that shifts
// PHYS_OFFSET (mach-ip22 sets 0x08000000, mach-ip28 and mach-ip30
// 0x20000000) and one where it is a boot-time quantity
// (CONFIG_MIPS_AUTO_PFN_OFFSET, which MIPS_GENERIC_KERNEL selects, makes it
// PFN_PHYS of the extern ARCH_PFN_OFFSET).
// arch/mips/include/asm/page.h ___pa / __va
// arch/mips/include/asm/mach-generic/spaces.h PAGE_OFFSET / PHYS_OFFSET
#define LINEAR_MAP_ANCHOR LM_ANCHOR_PHYS_OFFSET
// IMAGE_LINK_BASE: load-y is set per platform and CONFIG_PHYSICAL_START
// overrides it. A kernel the randomizer did not move is not relocated at all,
// so it runs at the address it was linked for.
// arch/mips/Makefile; arch/mips/kernel/relocate.c relocate_kernel()
#define IMAGE_LINK_BASE LINK_BASE_VARIES
#define UNSLID_RUNS_AT_LINK_BASE 1
#define DIRECTMAP_STATIC 1
#define TEXT_TRACKS_DIRECTMAP 1

// XKPHYS base: 0x8000000000000000 (hardware-defined direct physical map).
// CKSEG0 / CKSSEG: 0xffffffff80000000+ (compatibility segments).
// Both are part of the kernel VAS.
// https://elixir.bootlin.com/linux/v6.12/source/arch/mips/include/asm/addrspace.h#L71
#define KERNEL_VIRT_VAS_START 0x8000000000000000ul
#define KERNEL_VIRT_VAS_END 0xfffffffffffffffful

// Text floors at CKSEG0, the segment the modelled platforms link into, even
// though the VAS above opens at XKPHYS. Single-vendor SoC and legacy
// workstation ports link the image into XKPHYS instead -- Mobileye EyeQ at
// 0xa800000808000000, SGI IP27/IP28/IP30 lower still -- and place _text below
// this floor. Those platform layouts are outside the set modelled here, so a
// target running one reports a text address this floor rejects.
#define VIRT_TEXT_PLAUSIBLE_MIN PAGE_OFFSET
// Above this, addresses fall in the module region.
#define VIRT_TEXT_PLAUSIBLE_MAX 0xffffffffc0000000ul

// Where the module band is anchored: a fixed address range, independent of both
// the image and the linear map.
//
// START and END are CKSSEG, where a kernel built with 32-bit symbols
// (KBUILD_SYM32) puts its modules. That is the default for an image linked into
// CKSEG0, but it takes a compiler with -msym32, which Clang does not have, and
// the builder can turn it off.
#define MODULES_ANCHOR MOD_ANCHOR_FIXED
#define MODULES_START 0xffffffffc0000000ul
#define MODULES_END 0xfffffffffffffffful

// Any other kernel defines no MODULES_VADDR and loads modules into vmalloc, at
// the bottom of XKSEG. vmalloc starts two pages above MAP_BASE, so its start
// depends on the page size. It also depends on the machine: MAP_BASE is
// 0xc000000000000000 generally, and Loongson 64 puts it 16 MiB + 128 KiB
// higher, above its PCI I/O window. It ends at most 2^55 - 4 GiB above
// MAP_BASE, 2^55 being the reach of the largest page tables (64 KiB pages with
// MIPS_VA_BITS_48), so the range below holds it on either machine.
// https://elixir.bootlin.com/linux/v6.12/source/arch/mips/include/asm/pgtable-64.h
// https://elixir.bootlin.com/linux/v6.12/source/arch/mips/include/asm/mach-loongson64/spaces.h
#define MODULES_PLACES                                                         \
  {                                                                            \
      {0xc000000000000000ul, 0xc07ffffffffffffful},                            \
      {MODULES_START, MODULES_END},                                            \
  }

// PINNED: MODULES_VADDR is the segment address itself, so a region in CKSSEG
// starts at MODULES_START exactly. The ceiling the level also asserts holds:
// the kernel's MODULES_END is FIXADDR_START - 2 pages, below the one declared
// here.
#define MODULES_BAND_STRENGTH MOD_BAND_PINNED

// _text sits at the address the image was linked for, plus the KASLR offset.
// The link address comes from arch/mips/<board>/Platform, and all of those are
// multiples of 4 KiB. A crash kernel links at CONFIG_PHYSICAL_START instead,
// and kexec accepts only page-aligned segments. No coarser alignment holds for
// every board:
//
//   SGI IP32                 0xffffffff80004000
//   n64                      0xffffffff80101000
//   SGI IP22                 0xffffffff88004000
//
// So the page is what _text is guaranteed to have, and the KASLR step below is
// stated separately.
#define IMAGE_ALIGN 0x1000ul

// KASLR offset is shifted left 16 bits (64 KiB granularity).
// https://elixir.bootlin.com/linux/v6.12/source/arch/mips/kernel/relocate.c#L276
#define KASLR_VIRT_ALIGN 0x10000ul
#define KASLR_PHYS_ALIGN 0x10000ul

// The granularity is the architecture's, not a build's: relocate.c computes
// `offset = get_random_boot() << 16`, a constant shift, and physical and
// virtual text move together here.
// https://elixir.bootlin.com/linux/latest/source/arch/mips/kernel/relocate.c
//
// The 64 KiB step survives the wrap path for a reason the expression does not
// state. Where the drawn offset lands below the kernel image, relocate.c adds
// ALIGN(kernel_length, 0xffff) to it -- a non-power-of-two argument, so the
// mask is ~0xfffe, which clears bits 1 through 15 and leaves bit 0 alone. The
// sum stays a multiple of 64 KiB only because the image length is even. The
// step is right; it is reached by accident of that expression, which is worth
// knowing if the expression ever changes.
#define KASLR_ALIGN_FIXED 1

// _text IS the linker load address on mips: the linker script sets
// `_text = .` at LINKER_LOAD_ADDRESS and only then emits HEAD_TEXT, so nothing
// precedes it.
//
// The 0x400 below is the OTHER offset: head.S reserves an exception-vector
// fill between _text and _stext, so _stext = _text + 0x400. It was carried as
// IMAGE_BASE_OFFSET (the alignment residue) from the rename that split one
// conflated TEXT_OFFSET into two, which put a head gap on the residue axis.
//
//   arch/mips/kernel/vmlinux.lds.S   . = LINKER_LOAD_ADDRESS; _text = .;
//   arch/mips/kernel/head.S          __HEAD; .fill 0x400; EXPORT(_stext)
//   arch/mips/kernel/setup.c         code_resource.start = __pa_symbol(&_text)
//
// The fill is conditional -- `#ifndef CONFIG_NO_EXCEPT_FILL`, which
// MIPS_GENERIC_KERNEL and four other platforms select -- so on those kernels
// _stext == _text. STEXT_OFFSET is a fallback for _stext-only sources, and on
// mips it is always the bridge: kallsyms exports _stext and not _text, so no
// real _text leak ever overrides it. On a NO_EXCEPT_FILL kernel the image base
// derived from a leaked _stext is therefore 0x400 low. That is inherent -- the
// two configurations are indistinguishable from _stext alone -- and widening
// the derivation to cover both would cost the pin.
#define IMAGE_BASE_OFFSET 0

// https://elixir.bootlin.com/linux/v6.1.1/source/arch/mips/kernel/head.S#L67
/* head.S reserves `.fill 0x400` before EXPORT(_stext) -- a real constant,
 * but only #ifndef CONFIG_NO_EXCEPT_FILL, and MIPS_GENERIC_KERNEL,
 * BMIPS_GENERIC, BCM47XX, LANTIQ and MACH_LOONGSON64 all select it, where
 * the gap is 0. So the witness bounds the image base, it does not fix it. */
// Estimate: the .fill 0x400 head.S reserves before EXPORT(_stext), measured on
// every mips kernel booted. The floor is 0 -- CONFIG_NO_EXCEPT_FILL omits it.
#define STEXT_OFFSET 0x400ul
#define STEXT_OFFSET_MIN 0ul
#define STEXT_OFFSET_MAX 0x400ul

// Plausible physical address range for kernel image
#define PHYS_PLAUSIBLE_MIN 0ul
#define PHYS_PLAUSIBLE_MAX (2ul * GB)

// Default: 0xffffffff80100000 (ckseg0 + 1 MiB standard load offset). _stext
// is a projection at +STEXT_OFFSET (0xffffffff80100400), not the image base.
// 0x100000: standard MIPS kernel load offset (load-y in arch/mips/Makefile);
// identical in mips32.h — the arch headers are standalone (no shared include),
// so the value is mirrored, not factored. Keep the two in sync.
// See docs/kaslr.md "Default text base and KASLR alignment" for all
// architectures. Kernel source: arch/mips/kernel/vmlinux.lds.S,
// arch/mips/kernel/head.S
#define KERNEL_VIRT_TEXT_DEFAULT                                               \
  (VIRT_TEXT_PLAUSIBLE_MIN + 0x100000ul + IMAGE_BASE_OFFSET)

#define KASLR_SUPPORTED 1

// The offset of _text within a 64 KiB step is the link address's, which differs
// by board (see IMAGE_ALIGN). Boards that can enable KASLR link on a multiple
// of 64 KiB, but nothing observed says which board this is, so a bound is
// rounded only to the page.
#define IMAGE_BASE_RESIDUE_FIXED 0
#define IMAGE_BASE_MIN_GRID IMAGE_ALIGN

#endif /* KASLD_MIPS64_H */
