// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Definitions for PowerPC 64-bit (powerpc64 / ppc64 / ppc64le)
//
// Linux for PowerPC 64-bit does not support KASLR.
//
// Work in progress patches for KASLR support from 2020 appear to be abandoned:
// https://lwn.net/Articles/816271/
//
// References:
// https://www.kernel.org/doc/ols/2001/ppc64.pdf
// ---
// <bcoles@gmail.com>

#ifndef KASLD_PPC64_H
#define KASLD_PPC64_H

// The linear map and the kernel text start here on every 64-bit PowerPC kernel.
// vmalloc, I/O and vmemmap are mapped above it, except on Book3E parts
// (CONFIG_PPC_BOOK3E_64), whose kernels have also mapped them from
// 0x8000000000000000ul -- see MODULES_PLACES.
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/powerpc/Kconfig#L1267
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/powerpc/Kconfig#L1264
#define PAGE_OFFSET 0xc000000000000000ul
// book3s64 linear-mapping base is architecturally fixed (not
// user-configurable).
#define PAGE_OFFSET_INVARIANT 1
// book3s64 linear-mapping base. arch/powerpc/Kconfig declares it under
// `if PPC64` as a hex with no prompt, so it cannot be configured.
#define PAGE_OFFSET_CANDIDATES {0xc000000000000000ul}
// Admissible kernel page sizes on this architecture. PAGE_SIZE_KNOWN_AT_BUILD
// is derived from the pair in vocabulary.h and gates pfn_to_phys(); a
// page-frame number may only be converted with a compile-time constant where
// the two edges coincide. Where they differ the runtime SF_PAGE_SIZE
// observation is the only sound multiplier.
// 64-bit powerpc (Book3S) admits 4 and 64 KiB pages
// (PPC_4K_PAGES / PPC_64K_PAGES gated on PPC_BOOK3S_64, arch/powerpc/Kconfig).
#define PAGE_SIZE_MIN 0x1000ul
#define PAGE_SIZE_MAX 0x10000ul

#define PAGE_OFFSET_MIN 0xc000000000000000ul
#define PAGE_OFFSET_MAX 0xc000000000000000ul

// https://elixir.bootlin.com/linux/v6.1.1/source/arch/powerpc/include/asm/page.h#L227
#define PHYS_OFFSET 0ul
// PAGE_OFFSET and PHYS_OFFSET (= 0) are compile-time on ppc64; the directmap
// projection is sound. Mainline ppc64 has no KASLR — text sits at a fixed
// offset within the linear map.
// (The bitwise OR form of phys_to_virt used in kernel headers — equivalent to
// addition when the bit ranges don't overlap — is subsumed by the canonical
// (p - PHYS_OFFSET + PAGE_OFFSET) form in vocabulary.h.)
// LINEAR_MAP_ANCHOR: MEMORY_START is 0UL unconditionally on PPC64, so
// physical 0 maps to the linear-map base and the compile-time PHYS_OFFSET
// is the anchor.
// arch/powerpc/include/asm/page.h (#ifdef CONFIG_PPC64: MEMORY_START 0UL)
#define LINEAR_MAP_ANCHOR LM_ANCHOR_PHYS_OFFSET
// IMAGE_LINK_BASE: _text is linked at KERNELBASE, which is
// CONFIG_KERNEL_START. UNSLID_RUNS_AT_LINK_BASE stays 0: a relocatable crash
// kernel runs at the address it was loaded to.
// arch/powerpc/kernel/vmlinux.lds.S; arch/powerpc/include/asm/page.h
#define IMAGE_LINK_BASE LINK_BASE_VARIES
#define DIRECTMAP_STATIC 1
#define TEXT_TRACKS_DIRECTMAP 1

#define KERNEL_VIRT_VAS_START PAGE_OFFSET
#define KERNEL_VIRT_VAS_END 0xfffffffffffffffful

#define VIRT_TEXT_PLAUSIBLE_MIN PAGE_OFFSET
#define VIRT_TEXT_PLAUSIBLE_MAX 0xffffffffff000000ul

// 64-bit PowerPC defines no MODULES_VADDR, so modules come from the vmalloc
// region. Its base is a compile-time constant selected at boot by the MMU and
// the page size, and the constants themselves have changed between kernels:
//
//   Radix              0xc008000000000000   every kernel with a radix MMU
//   Hash, 64K pages    0xc008000000000000
//   Hash, 4K pages     0xc0003d0000000000   61 TiB linear map
//                      0xc000100000000000   four areas of 16 TiB each
//   Hash, either       0xd000000000000000   vmalloc in a region of its own
//   Book3E             0xc000100000000000
//                      0x8000000000000000   vmalloc in a region of its own
//
// The MMU and the page size are readable without privilege. Which of its bases
// a hash or Book3E kernel was built with does not follow from them.
// https://elixir.bootlin.com/linux/v7.2/source/arch/powerpc/include/asm/book3s/64/radix.h
// https://elixir.bootlin.com/linux/v7.2/source/arch/powerpc/include/asm/book3s/64/hash-64k.h
// https://elixir.bootlin.com/linux/v7.2/source/arch/powerpc/include/asm/book3s/64/hash-4k.h
// https://elixir.bootlin.com/linux/v5.2/source/arch/powerpc/include/asm/book3s/64/hash-4k.h
// https://elixir.bootlin.com/linux/v5.1/source/arch/powerpc/include/asm/book3s/64/hash.h
// https://elixir.bootlin.com/linux/v7.2/source/arch/powerpc/include/asm/nohash/64/pgtable.h
// https://elixir.bootlin.com/linux/v5.15/source/arch/powerpc/include/asm/nohash/64/pgtable.h
#define MODULES_BASE_PPC64_RADIX 0xc008000000000000ul
#define MODULES_BASE_PPC64_HASH_64K 0xc008000000000000ul
#define MODULES_BASE_PPC64_HASH_4K 0xc0003d0000000000ul
#define MODULES_BASE_PPC64_HASH_4K_16T 0xc000100000000000ul
#define MODULES_BASE_PPC64_HASH_OWN_REGION 0xd000000000000000ul
#define MODULES_BASE_PPC64_BOOK3E_OWN_REGION 0x8000000000000000ul

// The ranges those bases open, each at least as long as any vmalloc region a
// kernel has put there. They are disjoint, and each starts at the base itself,
// so an address in one of them that is known to be a module's names the base.
// Book3E and 4K-page hash share the second, whose base is the same for both.
#define MODULES_PLACES                                                         \
  {                                                                            \
      {MODULES_BASE_PPC64_BOOK3E_OWN_REGION, 0x800003fffffffffful},            \
      {MODULES_BASE_PPC64_HASH_4K_16T, 0xc0001ffffffffffful},                  \
      {MODULES_BASE_PPC64_HASH_4K, 0xc0003dfffffffffful},                      \
      {MODULES_BASE_PPC64_RADIX, 0xc009fffffffffffful},                        \
      {MODULES_BASE_PPC64_HASH_OWN_REGION, 0xd001fffffffffffful},              \
  }

// Where the module band is anchored: a fixed address range, independent of both
// the image and the linear map. START and END span the places above the linear
// map's base; the one below it is reached through MODULES_PLACES, since a span
// wide enough to take it in would take in the image as well.
#define MODULES_ANCHOR MOD_ANCHOR_FIXED
#define MODULES_START MODULES_BASE_PPC64_HASH_4K_16T
#define MODULES_END 0xd001fffffffffffful

// Usable as a BOUND: the places are every vmalloc region of any 64-bit PowerPC
// kernel, so the lowest and highest of them enclose the base.
#define MODULES_BAND_STRENGTH MOD_BAND_BOUNDS

// Plausible physical address range for kernel image
#define PHYS_PLAUSIBLE_MIN 0ul
#define PHYS_PLAUSIBLE_MAX (64ul * GB)

// 16KiB (0x4000) aligned
// https://elixir.bootlin.com/linux/v6.1.1/source/arch/powerpc/Kconfig#L595
#define IMAGE_ALIGN 0x4000ul

#define IMAGE_BASE_OFFSET 0

// Default: 0xc000000000000000 (PAGE_OFFSET, no text offset on PPC64).
// See docs/kaslr.md "Default text base and KASLR alignment" for all
// architectures. Kernel source: arch/powerpc/kernel/vmlinux.lds.S
#define KERNEL_VIRT_TEXT_DEFAULT (VIRT_TEXT_PLAUSIBLE_MIN + IMAGE_BASE_OFFSET)

// PPC64 does not have mainline KASLR.
#define KASLR_SUPPORTED 0

// A 64-bit kernel copies itself down to physical 0 as it starts, wherever it
// was loaded, unless __run_at_load is 1. kexec sets that for a crash kernel,
// and CONFIG_RELOCATABLE_TEST builds it in. So the default below is where
// nearly every kernel runs, and never more than likely.
// arch/powerpc/kernel/head_64.S; arch/powerpc/kexec/file_load_64.c
#define KASLR_DISABLED_PINS_VIRT_TEXT 1
#define KASLD_ARCH_DEFAULT_TEXT_BASE_DEFINED 1
static inline unsigned long arch_default_text_base(void) {
  return KERNEL_VIRT_TEXT_DEFAULT;
}

// Residue 0, and no KASLR modelled here -- the base is the compile-time
// default, so the residue is right by definition either way.
#define IMAGE_BASE_RESIDUE_FIXED 1

#endif /* KASLD_PPC64_H */
