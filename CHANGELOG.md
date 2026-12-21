# Changelog

## [0.5.0] — 2026-12-21

KASLD is now built as a single executable. Each component was a separate
binary, discovered beside the orchestrator and executed from there, so
deploying the tool meant carrying a hundred-odd files to the target; `kasld`
now contains all of them and starts each by re-executing itself. The release
archives ship that one binary.

The rest of the release corrects unsound results. The Intel prefetch scan
confirmed bases above the true one, and an unreadable `/proc/cpuinfo` was
reported as the feature being absent. Three further fixes concern the distance
from `_text`, the image base the engine solves, to `_stext`, where the code
section starts: `/proc/kcore`'s header was published as `_stext` when it is
`_text`, arm64 declared a floor for that distance which excludes builds whose
head carries less padding, and a symbol table whose `_stext` sits below `_text`
was taken at its word. Each could exclude the true base from the guaranteed
window.

### Results

Output differs from `0.4.2` in the following ways. Where a guaranteed window
widened, the earlier one could exclude the true value; where one narrowed, the
new bound is one the kernel's own placement code enforces.

- **The Intel prefetch scan no longer confirms a base above the true one.** Its
  edge walk crossed only slots faster than the unmapped baseline and stopped at
  the midpoint, and two ordinary profiles break that: entry text far hotter than
  the rest of `.text` halts the walk inside the image, a build-specific 8 to
  20 MiB above `_text`, and a mapped page whose translation is not cached reads
  *slower* than an unmapped one. The walk now descends through the tier beneath
  the baseline and crosses the band above it, taking a tier only where three
  quarters of its slots lie in one run. Only the fast side is ever returned, so
  the answer sits at or above the base and never under it.
- **A processor configuration that could not be read is no longer reported as
  absent.** `/proc/cpuinfo` is unreadable in a container with a masked `/proc`,
  and the KPTI and paging-depth reads returned the same value there as on a host
  that had answered: an address was labelled `_stext` when it may have been the
  entry trampoline, `entrybleed` declined while stating a state nothing had
  established, and the direct-map scan chose the four-level window on a kernel
  whose depth it had not read. Both reads are now three-valued, and each call
  site answers for the unknown state on its own terms. The flags line is matched
  on its field name, so `vmx flags` is no longer taken for it.
- **`linux,kernel-end` is published as an inclusive extent top.** The property
  is `__pa(_end)`, the byte after the image, and it was emitted verbatim where a
  top is the last address inside the region, raising a floor one byte high. That
  floor passes the true base once the image size reaches the size cap. No
  published result changes, because that needs the size to equal the cap, which
  no observed build does.
- **A stride fold is declined rather than computed on a wrapped modulus.** The
  least common multiple of two stride classes was formed in a type no wider than
  the comparison meant to reject it, so two coprime moduli near 2^36 folded to a
  modulus near 2^72 and the estimate adopted its low word. The limit is now
  divided rather than multiplied against, which is exact at either word width,
  and an unrepresentable fold keeps the stride already held. Four rules emit a
  stride, each with a 1 MiB modulus, but at most one of them per quantity on any
  one architecture, so a second class never arrives and no published result
  changes.
- **A window floored at zero states its candidate count.** The slot counter
  steps a stride class through the window, and it read the step helper's zero
  return as "no member in range" when zero is also the answer where the first
  member is address zero. Such a window contributed nothing, so a quantity with
  a stride coarser than its alignment and a floor at zero reported no count at
  all. On s390 the physical window floors at zero, and the segment coupling
  admits residue zero whenever the virtual base is recovered exactly, so the two
  mainline cells whose perf vantage pins that base published a physical window
  with no count beside it. The count is now 1001 placements, 10 bits, which is
  what every other vantage over the same window already reported. The interval
  test beside it already made the same distinction.
- **An axis that could not be counted is reported as unknown, not as zero
  bits.** The projected posture folded a window with no candidate count onto
  0 bits, which the advisor states as a base pinned exactly, and the physical
  axis was left at that value on every architecture carrying no physical-base
  model. Both
  axes now begin unknown: an uncounted figure is withheld from the readout
  rather than printed, emitted as `null` in JSON, and a forfeit measured
  between two postures is `null` where either of them went uncounted. The six
  projected-posture bit fields are nullable in the schema accordingly.
- **A log scan releases the log it mapped.** Each search mapped the whole kernel
  log and kept the mapping, so a component scanning several needles held one
  copy per needle: with a 13.6 MB log, the five-needle
  `dmesg_free_area_init_node` peaked at 68 MB against the 15 MB a single scan
  needs. Peak residency no longer tracks the needle count. The ring reaches
  2 GiB under `log_buf_len`.
- **The `/proc/kcore` text header is read as the image base.** The KCORE_TEXT
  program header is built from `_text`, not `_stext` (`fs/proc/kcore.c`), so its
  `p_vaddr` is the start of `.head.text`. It was published as a `kernel_text`
  base, which the engine normalises down by the head gap, so on an architecture
  declaring one the recovered window sat below the true base. The component now
  publishes a `kernel_image` base under the name `_text`, which needs no
  head-gap assumption. In JSON its region moves to `kernel_image`.
- **arm64 states its head gap as a range reaching zero.** The floor was 0x10000
  with a two-value candidate set admitting nothing between, which describes only
  the builds whose `.text` the linker aligns. Before that alignment arrived the
  gap is whatever `.head.text` occupies — 4 KiB where the EFI header was padded
  to a page, the bare section size where it was not — so an `_stext` witness
  with no `_text` beside it bounded the image base below the truth. The floor is
  now 0 and the set is gone; the ceiling stays at 2 MiB, which one era's
  section-aligned rodata option can still reach. A run holding `_text`, which
  every readable kallsyms provides, is unchanged.
- **A `_stext` below `_text` is no longer published as a base.** Builds exist
  whose `_stext` is defined at the image's load address, with the init sections
  between it and `_text` 2 MiB higher. The head gap is unsigned, so such a value
  cannot be bridged to the image base, and where the gap is exact it was taken
  as the base — pinning it 2 MiB low, inside the guaranteed window. The address
  is still reported; the base claim is not made.

### Techniques

One component added, leaving 122; the engine holds 100 rules, unchanged.

- `keyring_index_order` — a keyring stores its keys in an associative array and
  `KEYCTL_READ` copies their serial numbers out in traversal order. Before the
  fix the array index came from an unseeded hash folding the addresses of two
  KASLR-linked image globals into its first word, so the order is a
  deterministic function of the base: an unprivileged process adds user keys,
  reads the order back, and only the true base reproduces it. The value is a
  serial number rather than a `%p`, so the technique is independent of
  `kptr_restrict`. Sixteen or fewer keys carry no index information; about
  twenty pin the base uniquely. Fixed upstream in v7.4, present since v3.13.
- **A denied module-section read is reported as the control that denied it.**
  `/sys/module/*/sections/.text` is mode 0400, and the kernel replaces the
  address with a NULL pointer unless it accepts the opener's credentials; the
  component distinguished neither case from a malformed line, so an
  unprivileged run exited successfully with nothing to show and no gate
  credited. A refused open now names the file mode and a zeroed value names
  `kptr_restrict`.
- The three `mmap` boundary probes decline off their own architecture instead of
  printing nothing under their header, and both tracefs tables declare the
  kernel configuration their file depends on — `CONFIG_TRACING` and
  `CONFIG_DYNAMIC_FTRACE` — so the report can offer either as compile-time
  surface.
- Nine component descriptions are corrected against the kernel source. They
  stated behaviour the source does not support, or named something the component
  does not do, in comment headers and in the explain text a reader sees: who
  publishes `linux,kernel-end` and what
  quantity it is, which IOMMU reservation type an Intel RMRR registers as, that
  `/sys/kernel/slab` belongs to SLUB, that `phys_index` reports a block id, which
  architectures write `linux,uefi-mmap-start`, a `config:` key naming a Kconfig
  symbol that cannot exist for an out-of-tree module, `mincore` calling its
  interior sample a base, and two kernel paths that no longer resolve.
- The six offset tables are refreshed, covering 12,745 further builds:
  `bpf_verifier_ksym` grows from 9,804 rows to 12,790, `kernfs_ns_hash` from
  7,400 to 10,383, `keyring_index_order` from 5,929 to 7,562,
  `dmesg_ex_handler_msr` from 5,637 to 7,358, `entrybleed` from 5,529 to 7,231
  and `qemu_tcg_iret` from 5,480 to 7,200. The aarch64 blocks go from 32 rows to
  2,325 and riscv64 reaches 598 where it is carried. A running build absent from
  its table still pins nothing.

### Hardening report

- **A leak is counted by what it discloses, not by how it works.** The headline
  figure tested the `method` field, which answers a different question: a
  component parsing a declared source for a configuration value also reads
  `parsed`. Fourteen fact-only components were counted as leak techniques, while
  four reporting a configuration fact and publishing an address off it were left
  out of the population. On one host the headline moves from 26 of 98 to 18 of
  88. The count now keys on `discloses`, which every component must declare.
- **The vulnerability counts partition.** "N of M did not leak (likely patched
  or blocked)" counted every non-success alike, so a component whose CPU feature
  is absent on this host, one killed at its timeout, and one that ran without a
  clean signal all stood as evidence about the target's patch state. Techniques
  that reached the kernel and came back empty, those a control was confirmed to
  stop, and those that never applied are now three counts; an inconclusive run
  counts as none of them.
- **A defense is listed only where it is in force.** Kernel lockdown was printed
  under "Active defenses" whether or not it was active, so a host with none
  showed an inactive row followed by a line stating there were none. Every other
  defense in that block appears only when detected. The row is gone. JSON
  carries `hardening.lockdown` either way, and the suggestion beneath the block
  still names the mode to set.
- The capability-reach listing described `CAP_SYS_RAWIO` as reaching
  `/proc/kcore _stext`. That component now publishes the image base and, on
  x86_64, the exact direct-map base, so the line named a quantity it no longer
  emits.

### Interface

- `--base` prints the resolved image base and nothing else, for a shell taking
  it with a bare command substitution. It answers only where a resolution admits
  exactly one address, which excludes a window edge and a raw interior leak;
  nothing is printed otherwise, and the exit status reports which happened.
- **The readout opens with the base and its grade.** It opened on the Layout
  table, whose first row is the guaranteed window, so a run that resolved the
  base printed it beneath a row still holding every candidate. The line follows
  every posture, including a kernel that randomised nothing, which previously
  stated a posture and never an address while the one-line output and JSON both
  named one.
- Two conflicting output-format flags are an exit-2 usage error, as the man page
  and reference documentation already said: `--json --oneline` ran as the
  one-line output and exited 0, each setter having cleared its siblings in
  silence.
- An explicit `-t` equal to the default timeout survives `--fast`, which
  replaced any such value with the fast timeout without a word; and `--ascii` is
  ASCII-only again, five explain strings and one error format having carried an
  em dash with no ASCII spelling.
- **JSON `schema_version` moves from `1.3` to `1.4`.** `did_not_apply` joins the
  vulnerability counts and `likely_patched` is corrected to the population
  above, so the three counts partition the total and a consumer can derive the
  succeeded tally exactly even where the list is capped. The six
  projected-posture bit fields also widen to admit `null`, and the versioning
  rule now states that such a widening is a MINOR change, so a consumer that
  rejects an unexpected `null` validates against the schema of the release that
  wrote the document rather than an earlier one.

### Packaging and build

- **`kasld` contains every component, and is the only binary the archives
  ship.** Each component is still compiled standalone, for running one directly
  and for `KASLD_COMPONENT_DIR`, which names a directory to run *instead of* the
  built-in set. Nothing searches for `components/` beside the binary or for
  `../libexec/kasld/` any more; `make install` writes `bin/kasld` and
  `bin/ksymoff`, and removes a `libexec/kasld` left by an earlier version. A
  component is started by `execve` on the binary's own path, the call a
  component file was started with, so a seccomp filter that admitted the
  directory admits this too. A run in which none could be started exits 2.
- Each component's metadata and explanation are arrays the dispatch table points
  at rather than ELF sections, which concatenate with nothing marking where one
  component's text ends. They sit in `.rodata`, so stripping takes the symbol
  names and leaves the text; each archive asserts that the count of disclosure
  records in the stripped binary equals the number of components the table
  names.
- **A component that fails to compile no longer ships silently.** The build drops
  it and the link names only the objects that exist, so a technique could go
  missing with every gate green. `make verify-components` holds each build's
  objects and dispatch table to the component source directory, on every
  architecture in CI and before the VM harness boots a build.
- `make verify-release TAG=v<version>` checks that the version is a release, that
  the tag names it, and that the changelog and citation file carry it; releases
  run it before building anything. The changelog's headings and compare links are
  checked in pairs.
- Release builds now run the emulated engine tests, replay and fixture gates per
  architecture against the toolchain they are built with, which the per-push gate
  has not seen, and `kasld` is stripped before they run so the gates exercise the
  bytes the archive ships. The archives are owned by root, sorted, dated to the
  commit and gzipped without a timestamp, so a tree packs to the same bytes.
- The zlib prefixes sit under `build/deps/zlib-<version>/`, so moving the pin
  builds a new library rather than reusing the old one; `make clean` keeps them
  and `make distclean` removes them. The quick start leads with the prebuilt
  per-architecture archives, which were named nowhere in the documentation.
- **A build compiles to the same bytes from any directory.** The absolute build
  directory reaches the objects through debug info and `__FILE__`, so the same
  source built in two trees produced different binaries and a hash could not
  identify the binary a result came from. `-ffile-prefix-map` maps it away, with
  `-fdebug-prefix-map` as the fallback where the newer spelling is absent.

### Reproducibility

- **Records equal in value are ordered by their contributors.** The merged result
  set is sorted into a canonical order so every consumer walking it in index
  order comes out the same, but the comparator stopped at the value fields. Two
  components publishing the same covering extent tied, and their order was the
  order they arrived in, which the worker pool varies. Ties now break on the
  method set and then on the lowest contributor the two records do not share.
- The VM harness rebuilds the triple whose binary it boots. It rebuilt the first
  build directory whose compiler was on `PATH` and booted the first holding a
  static `kasld`, which on an x86_64 host are two different triples, so every
  x86_64 cell booted whatever binary was last built and reported a pass.
- The coverage report builds again. Each unit-test binary is one translation
  unit that includes the sources it drives, and the component child's exec path
  became a translation unit of its own without joining those; an optimised build
  discards the unused static chain that reaches it, so only the unoptimised
  coverage build failed to link. A second unoptimised failure goes with it: a
  heading buffer was sized from the column it heads rather than from the path
  bound that fills it, tripping `-Werror=format-truncation` wherever the
  optimiser lacks the value ranges to prove the truncation unreachable.
- **`extra/check-results` takes ground truth from kernel symbols only.** A
  `/proc/kallsyms` line reads `addr type name` for a kernel symbol and
  `addr type name [module]` for a module's, so the name tests matched a module's
  symbol as readily as the kernel's — on a distro kernel exporting `_end`, two
  addresses landed in one variable, widening the upper edge of the image and bss
  checks. Each extraction now requires a three-field line and stops at the first
  match, and both input validators refuse a multi-line value.

## [0.4.2] — 2026-12-01

Most of this release concerns values the guaranteed window could exclude. An
exclusion carves a hole inside a window without moving either edge, and both the
boot harness and `extra/check-results` tested the true base against the edges
alone, so a base carved out of the candidate set still passed. Both now test
membership of the set itself, and the producers that made such a carve on a
premise that does not hold are corrected. The hardening report also changes how
it counts: a technique the account was never subject to is no longer reported as
having got around a control, and a capability counts only where the kernel's own
check would honour it.

### Results

Output differs from `0.4.1` in the following ways. Where a guaranteed window
widened, the earlier one could exclude the true value; where one narrowed, the
new bound is one the kernel's own placement code enforces.

- **An address the kernel placed in System RAM is no longer labelled MMIO.** A
  PCI BAR the kernel refused for overlapping RAM, and a framebuffer's
  `smem_start`, were both reported as device windows, and the exclusion an MMIO
  label licenses carved a band out of real RAM. `sysfs_pci_resource` now takes
  only the BARs the kernel calls live, `ioctl_mmio_phys` checks the address
  against `/proc/iomem` first, and a new rule invalidates any never-RAM region
  that a System RAM range contains, whichever component reported it.
- **DRAM set aside at a fixed address no longer bars the image.** Device-tree
  reservations, UIO maps, framebuffer and serial addresses from ioctls, coreboot
  CBMEM, Qualcomm rmtfs and IOMMU regions all name addresses the allocator did
  not choose, so they can overlap the loaded image; they now bound DRAM only.
  Reservations the allocator refuses to overlap — crashkernel, SWIOTLB, a CMA
  area that printed its reservation — still exclude, and a persistent-memory
  region is excluded as its whole extent rather than its base.
- **The x86 `init_size` field is an upper bound on the image, not its size.** It
  exceeds `_end - _text` by up to 10.5% on x86_64, so the ceiling derived from
  it excluded reachable high bases. Every image-size source now names the end
  it bounds and is clamped to one plausibility band; `_text` and `_end` come
  from the symbol table rather than the `PT_LOAD` span, and an arm64, riscv64
  or loongarch64 EFI zboot image is sized from the header inside its payload.
- **Ceilings sit a whole image below the limit they derive from.** Two s390
  rules capped the base at the limit itself, one slot past anything the
  placement code produces, and on a window spanning a power of two that slot
  cost a whole bit: 29 → 28 on a 3-level kernel, 17 → 16 identity-mapped under
  1 GiB. The x86-32 ceiling and the bound below the lowest MMIO window subtract
  the image the same way. The assumed minimum image size falls from 4 MiB to
  1 MiB; no published bit count changes.
- **s390 establishes where the module region sits before bounding it.** On
  kernels predating the uncoupling of the physical and virtual address spaces
  the region sits at the top of the address space rather than beside the image,
  and the band derived from the image excluded the true `MODULES_VADDR`. The
  arrangement now comes from `CONFIG_KERNEL_IMAGE_BASE` or a known module
  address, and nothing is emitted where neither settles it. A new bound holds
  under both: the base lies at least `MODULES_LEN` below the top of the address
  space, worth twelve bits on a 3-level kernel.
- **arm64: a base no seed placed is a 2 MiB window, not the link-time edge.**
  The low bits of the displacement come from the physical load address, so the
  no-KASLR ceiling now admits that offset and the gap between the two layout
  bands is no longer excluded. An EFI boot no longer has to be ruled out to take
  that ceiling: on one with neither `EFI_RNG_PROTOCOL` nor `RNDR`, 32 bits fall
  to 16. riscv64 applies the same reasoning to the virtual base only, since the
  stub randomises the physical placement separately.
- **arm64 reads a non-zero `/chosen/kaslr-seed` as KASLR off.** The kernel
  zeroes the seed as it consumes it, so a cell still holding a value was never
  used. On an aarch64 guest without FEAT_RNG the guaranteed window falls from
  3,758,127,105 slots to 536,903,714, and the likely window from 1,610,643,457
  to 30,721.
- **x86: the KASLR-off physical pin is held to the likely window on PVH and
  EFI-stub boots.** Both synthesise `boot_params` and leave the physical
  placement to the loader, so the decompressor premise behind the pin does not
  hold. On a PVH guest the guaranteed physical window widens from a single
  address to `[0x1000000, 0x7e200000]`, with the truth inside it.
- **The `CONFIG_RANDOMIZE_BASE_MAX_OFFSET` ceiling is retired** on MIPS and
  LoongArch. The option bounds the slide from wherever the image was loaded, not
  from the link address the rule measured from, and a recorded mips64el boot
  drew `_text` above the ceiling it would have emitted. No published window
  moves.

### Techniques

One component added, leaving 121; two inference rules added and one retired
(99 → 100).

- `sysfs_kernel_notes_phys32_reloc` — the x86_64 PVH note in
  `/sys/kernel/notes`, carrying `CONFIG_PHYSICAL_ALIGN`, `LOAD_PHYSICAL_ADDR`
  and a `KERNEL_IMAGE_SIZE` that states whether `CONFIG_RANDOMIZE_BASE` is
  built in. The file is world-readable and no sysctl gates it, so the constants
  survive `kptr_restrict`, `dmesg_restrict` and `perf_event_paranoid` alike.
- `ram_map_nonram_conflict` and `s390_module_ceiling_from_va_bits` are added;
  `config_max_offset_ceiling` is retired.
- Timing components pin to the core they already run on rather than a fixed
  core 0 or 1, which moved the thread off a warm cache immediately before
  measuring. `kernelsnitch` restores the caller's affinity mask after its pinned
  phase rather than rebuilding one from a CPU count.

### Hardening report

- **A privileged read of the kernel log is reported as exempt, not as a
  bypass.** `dmesg_restrict` governs reads of the ring buffer; the copies on
  disk answer to their own modes and ACLs. A read through `CAP_SYSLOG`, a
  log-reader group or the account's own access is counted exempt, and the gate
  states which. Only a copy every account can read is a way around the sysctl,
  and the suggestion names every such copy, the systemd journal trees included.
- **A capability is credited only where the kernel's check accepts it.**
  `CAP_SYSLOG` lifts `kptr_restrict` at 1 but not at 2; `CAP_PERFMON` or
  `CAP_SYS_ADMIN` lift `perf_event_paranoid`; `CAP_BPF` or `CAP_SYS_ADMIN` lift
  `unprivileged_bpf_disabled`. Capabilities held in a nested user namespace
  count for nothing, since each check resolves against the initial one: a
  rootless container reports every capability and holds none that count.
- The `wheel` group gate is dropped, gid 10 being `uucp` on the Debian family,
  and the confirmed-mitigations list is no longer coloured.

### Interface

- **JSON `schema_version` moves from `1.0` to `1.3`, and every change is
  additive.** Region and module windows carry `excluded_total` and `excluded`,
  as the image base already did; gates carry `components_exempt` and
  `exemption`; the vantage reports `user_namespace`; and each component reports
  `elapsed_ms`, wall time over the span its timeout bounds.
- The readout and markdown list the carved sub-ranges of every windowed
  quantity, not only the image base.

### Tooling and build

- **`extra/prepare-bundle` and `extra/validate-bundle` treat a captured bundle
  as untrusted input.** A crafted `sizes.txt` row could truncate or create a
  file outside the destination directory, through a `..` component or a
  symlink in the mirror, and a crafted `MemTotal` reached shell arithmetic,
  which runs a command substitution where `/bin/sh` is bash. Both are now
  validated. A bundle from a machine outside the analyst's control should not
  be prepared with an earlier release.
- Release binaries link zlib 1.4, up from 1.3.1. The tree builds under
  `-Werror` with newer glibc, whose `_GNU_SOURCE` profile selects a different
  `_POSIX_C_SOURCE`, and with clang, to which recent glibc declares the string
  functions through C11 `_Generic`.
- `make cross TRIPLE=<triple>` builds that triple alone and fails where its
  toolchain is absent; `tests/test-cross` and `tests/replay` refuse a target or
  fixture name that matches nothing, and `tests/test-cross` fails a run in which
  every target skipped, rather than exiting 0 having tested nothing. A qemu-user
  binary that is found but does not start is skipped and named as such.

### Reproducibility

- The VM harness builds once and boots cells in parallel, records every boot,
  and renders the matrix from those records. Where a cell's boots disagree, the
  matrix states the span they covered rather than whichever boot ran last.
- The chart is drawn from the unrounded candidate count, so a bar no longer
  runs up to a whole bit long.

## [0.4.1] — 2026-09-22

The kernel's virtual address width was already resolved where the direct map or
the vmemmap gave it away. This release widens where that answer can be read
from and what is done with it: four architectures gained rules that invert the
running width out of `VmallocTotal`, a user-space mapping probe or a readable
kernel configuration, and riscv64 and s390 now use the resolved width to bound
the image itself, which they did not before. Two weaker routes are retired —
one pinned the width outright, the other probed something it could not observe.
The arm64 half of the work is about layout era rather than address width: the
pre-flip vmalloc shapes an older kernel produces were not modelled, and a cell
whose layout stays ambiguous was bounded as though it were not.

### Results

Output differs from `0.4.0` in the following ways. Where a window changed, the
earlier one was wider or rested on an assumption.

- **The residual is measured against the window the machine alone fixes**, not
  against the set the engine started from. The old denominator spanned every
  configuration the architecture admits — on x86_64, one of 512 placements on
  a machine with RAM for 477 — and left the physical base and two memory
  regions with no denominator at all. Reported residuals change where the
  ratio crosses a rounding boundary, most visibly on s390x, where a cell moved
  from 12 bits to 7 with the guaranteed window unchanged.
- **s390 no longer floors the image base at the KASLR-off address.** A kernel
  that randomises can land far below `CONFIG_KERNEL_IMAGE_BASE`. The window is
  now floored at the identity-mapped link address, and the paging level comes
  from a readable configuration rather than a probe that could not observe it.
- **riscv64 and arm64 bound the image from the resolved width.** riscv64 floors
  at `KERNEL_LINK_ADDR` once the width proves the layout, and no longer reads a
  direct-map estimate as that proof. arm64 models both pre-flip vmalloc shapes
  and four further layouts: the pre-flip image starts `TEXT_OFFSET` above
  `KIMAGE_VADDR`, and a 52-bit width proves the flipped layout only on 4K and
  16K pages.
- Every interval states both edges, and a baseline is published only where it
  can serve as a denominator.

### Techniques

Two components added and two retired, leaving 120; nine inference rules added
and five retired (95 → 99). Most of the new rules invert the running address
width from `VmallocTotal` or a readable configuration, then bound the image
with it; the inversion is held below the sound floor where it is not injective.

- `cmdline_vmalloc` and `dmesg_mem_sizes` — the vmalloc region size from the
  kernel command line, and memory geometry from the boot log.
- `mmap_s390_va_bits` and `riscv64_fdt_kaslr_seed` retired: the first could not
  observe what it claimed to, and the second read a visible device-tree seed as
  though the kernel had used it. A visible seed is now treated as a KASLR-off
  signal, which is what it evidences.

### Interface

- **The JSON document has a published schema**, `docs/kasld.schema.json`, and
  the format carries a `schema_version`.
- A capture this build does not model is refused rather than parsed against the
  wrong architecture, and a capture's architecture comes from the capture
  rather than the analysing host.
- A component that never started is reported as such, not as one that ran and
  found nothing.
- The address-space map is drawn to scale; JSON and the readout publish the
  page size and `struct page` size; `ksymoff` takes page geometry from the line
  it is given rather than a table of machines.
- `extra/check-results` tests MMIO addresses against the System RAM extents
  rather than their outer span. Device windows sit in the gaps between RAM
  ranges, so the check could not fire on any machine with a PCI hole; on one
  host it moved 78 results from unvalidated to checked.

### Architectures

- Architecture headers declare which configurations each window constant holds
  for, which layouts invert a huge page to a page size, and which layouts the
  mips64 and x86_64 text floors exclude.

## [0.4.0] — 2026-09-06

Every value KASLD reports now says how far it can be trusted. A **guaranteed**
window is a range the true value is provably inside. A **likely** answer is the
single best value the evidence supports, which may still be wrong. Earlier
releases reported one window with no way to tell those apart, so an address
recovered by timing a cache probe looked identical to one read straight out of a
file. That difference decides whether an address can be acted on or has to be
checked first.

This release also brings the first timing side channel outside x86_64: on arm64,
a store from EL0 faults either way, but faults more slowly where the address is
mapped.

### Results

Output differs from `0.3.0` in the following ways. Where a window changed, the
earlier one was wrong.

- **The two windows are resolved from different evidence.** The guaranteed
  window admits only evidence at or above the soundness floor. The likely answer
  draws on everything else as well — timing side channels, configuration
  heuristics — and is always a subset of the guaranteed window, never wider.
- **arm64 KASLR alignment corrected from 2 MiB to 64 KiB.** The virtual text
  base steps by `EFI_KIMG_ALIGN` — 64 KiB on 4K/16K-page kernels — because the
  EFI stub allocates the image at that granularity and the low bits of the
  physical address are grafted into the virtual displacement; the 2 MiB seed
  step governs only the high bits. `0.3.0` asserted the 2 MiB figure as an
  alignment constraint, so on an arm64 kernel whose base sits at a 64 KiB slot
  that is not 2 MiB-aligned, the true base was **excluded from the guaranteed
  window**. Reported slot counts and residual entropy for arm64 change
  accordingly.
- **Module bands widened to cover every configuration each architecture
  admits**, including the union over 32-bit `VMSPLIT` variants. Narrower bands
  could reject a genuine module address, and on arm64 the band tracks the image
  rather than sitting at a fixed range.
- **A 32-bit build now declines against a 64-bit kernel** (exit 3) instead of
  reporting windows for an address space the kernel does not have. The refusal
  is written to stderr in every mode.
- **Addresses are parsed with an explicit width check.** Values wider than the
  build can represent are rejected rather than silently truncated, which
  previously produced a plausible-looking but wrong address on 32-bit builds
  reading PAE physical addresses.
- **Search space is counted against the right denominator**: a `guaranteed`
  row against the window the kernel randomizes over, a `likely` row against the
  guaranteed count above it, so the reported "N of M" reflects the placements
  actually in play rather than the wider window used for validation.
- **`/proc/iomem` reachability is reported against `CAP_SYS_ADMIN`, not
  `kptr_restrict`.** The kernel masks those addresses for any reader without
  `CAP_SYS_ADMIN` regardless of `kptr_restrict`, so `-H` previously suggested a
  sysctl change that would not have closed the surface.
- **Memory-KASLR slot counts are hole-aware**, so a region's count reflects the
  gaps carved out of it rather than its outer span.
- **A denied read is no longer read as evidence of absence.** A component that
  could not open a source previously risked reporting the negative as a fact — an
  unreadable device tree as no device tree, a denied `/sys/firmware/efi` as a
  non-EFI boot, an unreadable FDT `kaslr-seed` as no seed, an unreadable config as
  KASLR off. Each turns a permission denial into a wrong conclusion the engine
  then trusts. Denied and absent are now distinguished at the source.
- **Page-frame numbers are converted using the target's page size**, not the
  compile-time one. On a target with 16 KiB or 64 KiB pages the old conversion was
  4x or 16x short, and one of the two sites fed the guaranteed window.
- **`perf` contributes a lower bound rather than a base pin.** Its lowest
  sampled instruction pointer sits below `_text`, so treating it as a base was
  unsound on architectures with fine alignment; it now narrows the likely
  window without asserting a base.

### Techniques

Eighteen components added (102 → 120 in the tree; the number that
runs on a given host is lower, since many are architecture-gated).

- `tracefs_available_filter_addrs` — kernel text and module addresses from the
  ftrace `available_filter_functions_addrs` table, independent of
  `kptr_restrict`.
- `tracefs_printk_formats` — text and rodata addresses from the ftrace
  printk-format table.
- `kernfs_ns_hash` — a KASLR-linked address (`&init_net`) recovered from the
  directory seek positions of a namespace-tagged sysfs directory.
- `proc_kcore` — `_stext`, and where recoverable the direct-map base.
- `ptdump_kernel_page_tables` — `_text` from the debugfs page-table dump.
- `kmemleak` — a direct-map witness from the kmemleak debugfs report.
- `bpf_verifier_ksym` — kernel `.text` addresses from unmasked
  `BPF_PSEUDO_BTF_ID` immediates in the BPF verifier log.
- `bpf_verifier_log` — a direct-map address from unmasked
  `BPF_PSEUDO_MAP_IDX` immediates in the same log.
- `perf_text_poke_leak` — core-kernel `.text` addresses from perf side-band
  text-poke records.
- `perf_amd_branch_user` — `.text` addresses through an AMD branch-record
  privilege-filter bug.
- `avx_maskload` — the kernel image base from AVX masked-load translation
  timing: a fully-masked load faults for no element, but still walks the
  translation.
- `arm64_tlb_fault_timing` — the arm64 image base from fault-path timing; a
  store from EL0 always faults, but costs measurably more where the address
  is mapped.
- `prefetch_directmap` — the prefetch timing side channel applied to
  `page_offset_base`.
- `alsa_seq_ext_ptr` — a direct-map address from the ALSA sequencer
  variable-length event header.
- `mali_timeline` — kernel virtual addresses from the Arm Mali GPU driver
  timeline stream (CVE-2023-26083).
- `zfs_dbgmsg` — kernel virtual addresses from the OpenZFS debug message log.
- `sysfs_devicetree_mmio` — physical MMIO register bases from the flattened
  device tree.
- `mmap_x86_64_va_bits` — x86_64 active paging-level detection by mmap boundary
  probe (a probing component, not a leak).

Offset tables for `bpf_verifier_ksym`, `dmesg_ex_handler_msr`, `entrybleed`,
`kernfs_ns_hash` and `qemu_tcg_iret` are keyed by `uname` release string; a
kernel outside the table reports `unavailable` rather than guessing.

### Interface

- `--map` prints the address-space map as a labelled table.
- `-a` / `--ascii` selects ASCII output, and `NO_COLOR`, `CLICOLOR` and
  `CLICOLOR_FORCE` are honoured.
- JSON gains `kaslr.virtual.speculative`, set when the headline base rests on a
  sub-floor signal while the guaranteed window is still a range. **Consumers
  acting on `kaslr.virtual.image_base` should check it.** `oneline` carries no
  grade by design; there, a non-zero `entropy=` is the equivalent signal.
- **JSON reports the baseline a count is measured against.** `kaslr.inferred`
  gains `slots_initial` and `entropy_bits_initial`, so "8 of 505" is legible
  without inferring the denominator. Top level gains `components`,
  `excluded_components`, `groups`, `derived`, `discarded` and `replay`;
  `environment` gains `lsm`, `mac_enforcing`, `cap_reachable_leaks` and
  `group_gated_sources`.
- **A run that read its facts from a captured tree says so**, rather than
  presenting a replayed capture as a live reading of this host.
- The text and markdown readouts are one labelled table with a single grammar,
  stating each window's residual entropy once.
- **A component that produces nothing now reports why**, as a structured
  disposition in a closed set of categories rather than a free-text skip reason
  — distinguishing a source a defensive control denied from one that is simply
  absent, which an exit code alone cannot express. Dispositions are recorded
  metadata and no longer appear in default text or markdown output.
- Each component declares what its technique discloses, and the readout reports
  that rather than what the component claimed.
- `-H` suggestions are ranked by the KASLR entropy each would forfeit.
- **Short flags may be bundled**: `-fq` is `-f -q`. A value-taking flag
  (`-s`/`-t`/`-w`) may appear only last in a bundle, where it takes the next
  argument.
- **The vantage report gained two axes**, both across every output format:
  mandatory access control, so a denial is attributed to the LSM rather than
  appearing as an absent result; and container or cgroup confinement, so a
  masked `/proc` and `/sys` view is visible as confinement rather than a
  hardened host.
- **A report is rendered even when no leak succeeds** — the windows, entropy and
  posture still print, rather than the run ending quietly.
- Markdown output reached parity with the text readout, and its table cells are
  escaped so a `|` inside a wire name cannot break the table.
- `oneline` carries residual entropy for windowed quantities and reports a
  failed-randomization state; `dmap=` gives the direct-map base rather than an
  interior leak, and the `text=`/`ptext=` leak-consensus fallback is gone.
- `kasld(1)` and `ksymoff(1)` man pages are installed.
- **`make print-deps` states the build dependencies for packagers**: the required
  toolchain, both optional libraries — zlib and pthread — with the detection
  result for the current compiler, and the per-component flag exceptions. It
  reports the same probes the real build uses, so a control file need not
  reverse-engineer them.

### Architectures

- Building for SuperH, m68k, MicroBlaze or OpenRISC fails with a named refusal
  recording why the architecture has no KASLR upstream, rather than a generic
  "Unrecognized architecture". None of the four is supported; the headers exist
  to make the refusal legible, following the pattern `sparc.h` set in `0.0.4`.
- Architecture headers now answer a fixed set of mandatory axes, enforced at
  compile time. The change is internal, but it is what the module-band and
  linear-map corrections above rest on.

## [0.3.0] — 2026-06-19

### Results

- **Complete RAM maps now narrow the physical base.** An E820 or device-tree
  memory map covers physical RAM in full, so the useful information is in the
  *gaps* between its extents: a gap is known non-RAM, so the image cannot start
  there.
- **Forbidden physical regions are carved out of the physical text base**, and the
  RAM-gap exclusion generalised to any authoritative map rather than E820 alone.
- **arm32 `PAGE_OFFSET` and text base are derived from the VMSPLIT** rather than
  assumed at the 3G/1G default.
- **The x86_64 direct map is pinned under `CONFIG_KASAN` and `nokaslr`**, where
  the kernel does not randomize it, and the pin takes 4- or 5-level paging from a
  resolved VA-bits fact instead of the build's assumption.
- **An interior sample's text-base ceiling is floored to slot alignment**, so a
  sample inside the image cannot imply a ceiling below the true base.
- **On ppc32 and riscv32 a physical leak now yields the virtual base.** Both
  hold their linear-map base fixed, so the two axes can be synthesised from
  either one.

### Techniques

Seven components added (95 → 102):

- `perf_ksymbol_leak` — BPF JIT, kprobe and ftrace trampoline addresses from
  perf side-band ksymbol records.
- `perf_lbr_sampling` — kernel branch addresses via Last Branch Record sampling.
- `proc_net_sock_ptr` — direct-map addresses from the socket-pointer field of
  `/proc/net/{unix,netlink}`.
- `ioctl_mmio_phys` — physical MMIO bases from framebuffer and serial ioctls, a
  fallback where `/proc/iomem` is masked.
- `btf_struct_page_size` — the exact `sizeof(struct page)` parsed from the
  kernel's own BTF type information.
- `function_order_fingerprint` — detects reordered kernel text (LTO, AutoFDO,
  Propeller, FG-KASLR) by kallsyms clustering.
- `arm64_no_seed` — KASLR-disabled detection on device-tree-booted arm64 whose
  FDT carries no usable seed.

### Interface

- **Component binaries were renamed from kebab-case to snake_case** — 32 of them,
  such as `boot-config` to `boot_config`. A script invoking a component directly
  by filename must be updated; running `kasld` itself is unaffected.
- The text readout places entropy beside status and carries full leak provenance.
- Markdown output shares the hardening model with the text renderer, so `-H`
  reports the same assessment in both.
- `KASLD_DEBUG_CONSTRAINTS` added, dumping engine constraints for debugging.
- Address-range helpers widened to 64-bit bounds.

## [0.2.0] — 2026-06-03

Until this release KASLD collected leaks and reported them. From `0.2.0` it
reasons about them: a layered resolver fuses every observation with the
architecture's own invariants and narrows each layout quantity to a window. The
practical consequence is that a run recovering no leak at all is no longer a
blank result — it still reports how much of the kernel's placement the evidence
ruled out, and how much is left.

### Results

- **63 rules over 13 architecture headers.** Each rule reads the collected
  evidence and the current estimates and emits constraints; the resolver re-runs
  them to a fixpoint, so a bound one rule derives feeds the next. Every quantity
  starts at its honest compile-time bound and only ever narrows, which is what
  makes the result a window rather than a list of candidate addresses.
- **Layout constants became engine inputs.** The per-architecture headers, which
  date from `0.0.4`, now state the bounds the resolver starts from rather than
  only the constants individual techniques consult.

### Techniques

Thirty added (66 → 95), one removed.

- Scalar-fact components — `cpuinfo_facts`, `meminfo_facts`, `devicetree_facts`,
  `fdt_facts`, `boot_params_facts`, `bootconfig_facts`, `kernel_image_facts`,
  `page_size` — which measure system properties rather than leak addresses, and
  exist to feed the new engine.
- VA-width probes: `mmap_arm64_va_bits`, `mmap_riscv64_va_bits`,
  `mmap_s390_va_bits`.
- KASLR-off detectors: `riscv64_no_seed`, `s390_kdump_nokaslr`,
  `loongarch_kexec_file_nokaslr`, `hibernation_nokaslr`.
- Physical-map sources: `proc_iomem_kernel`, `boot_params_e820`,
  `firmware_memmap`, `sysfs_devicetree_*`, `sysfs_iommu_reserved_regions`,
  `sysfs_nd_region`, and the `cmdline_*` family.
- `default` was **removed**: the compile-time text base is no longer reported as
  though it were a finding. It is now the starting estimate the engine narrows
  from.

## [0.1.1] — 2026-04-28

### Techniques

Fifteen added (51 → 66).

- Side channels: `sidt`, `zombieload`, `databounce`, `echoload` and
  `kernelsnitch`.
- `nilfs2_ioctl`, `acpi_mrrm`, `proc_timer_list` and
  `dmesg_acpi_dynamic_ssdt`.
- Several `sysfs_*` map readers.

### Interface

Eight options added.

- `-H`, `--hardening` — show a post-run hardening assessment.
- `-e`, `--explain` — show each technique's explanation before it runs.
- `-x`, `--experimental` — enable experimental components.
- `-s`, `--skip PATTERN` — skip matching components, by comma-separated glob.
- `-t`, `--timeout N` — per-component timeout in seconds.
- `-f`, `--fast` — use a shorter per-component timeout.
- `-w`, `--workers N` — parallel inference workers, defaulting to `nproc`.
- `-q`, `--quiet` — suppress the banner, progress and warnings.

## [0.1.0] — 2026-04-13

### Interface

- **`kasld` becomes a compiled orchestrator.** It had been a shell program since
  `0.0.1` — reporting the environment, then driving each technique in turn; by
  `0.0.4` that meant calling `make run`, with the `Makefile` holding a
  hand-maintained list of technique binaries, so adding a technique meant
  editing that list. From `0.1.0` `kasld` is a compiled program that discovers
  component binaries at run time, runs them, and post-processes their output.
- **First command line**: `--json`, `--markdown`, `--oneline`, `--color`,
  `--verbose`, `--version` and `--help`. Prior releases had no options at all.

### Architectures

- **s390** joined, bringing the supported set to twelve — arm32, arm64,
  loongarch64, mips32, mips64, ppc32, ppc64, riscv32, riscv64, s390, x86_32 and
  x86_64.

### Techniques

Eighteen added (33 → 51), one renamed, and every technique moved from `src/`
into `src/components/`.

- `prefetch` — the prefetch timing side channel.
- A wave of physical memory-map readers: `dmesg_e820_memory_map`,
  `dmesg_efi_memmap`, `sysfs_firmware_memmap`, `sysfs_memory_blocks`,
  `sysfs_devicetree_memory`, `sysfs_pci_resource`, `sysfs_vmcoreinfo`,
  `proc_zoneinfo`, `proc_cpuinfo` and the `dmesg_*` reservation parsers.
- `qemu-tcg-iret-x86_64` was renamed `qemu_tcg_iret`.

## [0.0.5] — 2026-04-10

### Architectures

- **LoongArch 64-bit joined**, and `dmesg_kaslr-disabled` learned to recognise
  the "KASLR is disabled" wording LoongArch uses.

### Techniques

Two added (31 → 33): `dmesg_reserved_mem_opensbi` and `qemu-tcg-iret-x86_64`.

### Interface

`extra/check-hardware-vulnerabilities` gained eleven more CPU vulnerability
checks, among them Gather Data Sampling, GhostWrite, Indirect Target Selection,
Register File Data Sampling, RetBleed, SRBDS, MMIO stale data and VMScape.

## [0.0.4] — 2024-04-12

### Techniques

Eight added (25 → 31), two folded in, one renamed.

- Added: `sysfs-kernel-notes-xen` (CVE-2024-26816), `dmesg_riscv_relocation`,
  `proc-modules`, `dmesg_check_for_initrd`,
  `dmesg_early_init_dt_add_memory_arch`, `dmesg_fake_numa_init`,
  `dmesg_free_area_init_node` and `dmesg_kaslr-disabled`.
- `cmdline` was renamed `proc-cmdline`.
- `syslog_backtrace` and `syslog_free_reserved_area` were folded into their
  `dmesg_*` counterparts rather than dropped. Each contributed its log-file
  reader — the same function, repointed from `/var/log/syslog` to
  `/var/log/dmesg` — so every `dmesg_*` component now reads both the kernel log
  buffer through `klogctl()` and the on-disk log.
- `sysfs-kernel-notes-xen` gained 32-bit x86 support.

### Results

- **riscv64's text range was widened.** Its floor dropped from
  `0xffffffff80000000` to `0xffffffe000000000`, and the module region was moved
  below kernel text rather than above it. The earlier bounds excluded legitimate
  riscv64 layouts.

### Interface

- **The build supports cross-compilation**, and `kasld` handed its list of
  technique binaries to the `Makefile`: the script had invoked each one
  directly, and now calls `make run`. `-static` was dropped from the default
  `LDFLAGS`.

### Architectures

- **`kasld.h` was split into one header per architecture**, so a bound could be
  stated once for a target instead of repeated in every technique. Ten carried
  real layout definitions: arm32, arm64, mips32, mips64, **ppc32**,
  **ppc64**, **riscv32**, **riscv64**, x86_32 and x86_64. PowerPC and RISC-V are
  new here.
- **SPARC is explicitly unsupported.** A `sparc.h` was added alongside the rest,
  but rather than defining a layout it stops the build and records why: Linux on
  sparc is largely abandoned and has no KASLR. It notes where kernel text starts
  on sparc32 and sparc64 so the question does not have to be researched again.

### Internals

The kernel-log reader `mmap_syslog()` was lifted out of eight `dmesg_*`
components into `src/include/syslog.h`, removing 28 duplicated lines from each.

## [0.0.3] — 2022-12-31

### Techniques

Thirteen added (13 → 25), five renamed, one relocated.

- Added: `entrybleed` (CVE-2022-4543), `proc-config`, `mmap-brute-vmsplit`,
  `proc-pid-syscall` (CVE-2020-28588), `sysfs-module-sections`, `sysfs_iscsi_transport_handle`,
  `bcm_msg_head_struct`, `dmesg_ex_handler_msr`, `dmesg_mmu_idmap`,
  `dmesg_mem_init_kernel_layout`, `dmesg_driver_component_ops`,
  `dmesg_android_ion_snapshot` and `syslog_backtrace`.
- **Sources gained a prefix naming where they read from**: `kallsyms` became
  `proc-kallsyms`, `nf_conntrack` became `sysfs_nf_conntrack`, `dmesg` became
  `dmesg_backtrace`, and the two `free_reserved_area_*` files became
  `dmesg_free_reserved_area` and `syslog_free_reserved_area`.
- `tsx-rtm` moved out of the technique set into
  `extra/check-hardware-vulnerabilities`, which also gained a RetBleed check.

### Results

- **arm64 bounds corrected**: the kernel address-space start was adjusted for
  52-bit virtual addressing, and the text-base floor fixed to
  `0xffff000008000000`. The ceiling was lowered.
- `mmap-brute-vmsplit` warns when the split it identifies falls below the
  architecture's kernel address-space start.

### Architectures

- **ARM (armv6, armv7, armv8) and MIPS (mipsel, mips64el) joined x86**, which
  until now had been the only target.

## [0.0.2] — 2020-03-13

### Techniques

Three added (10 → 13), one renamed.

- Added: `free_reserved_area_syslog`, reading `/var/log/syslog` and
  `/var/log/kern.log` — the same technique as its `dmesg` sibling, against the
  on-disk logs rather than the kernel log buffer.
- Added: `dmesg`, which searches the kernel log for splats and returns the first
  address that looks like a kernel pointer.
- Added: `proc-stat-wchan`.
- `syslog` was renamed `free_reserved_area_dmesg`. It was named after the
  syscall it calls, but what it reads is the kernel log buffer; the new name
  states the technique and the source, and frees "syslog" to mean the on-disk
  logs.
- Sources moved from the repository root into `src/`.
- `extra/oops_netlink_getsockbyportid_null_ptr.c` added — an oops trigger, for
  producing the kernel splat the log-reading techniques then parse.

## [0.0.1] — 2019-12-31

Initial release, targeting x86 and x86_64. `kasld` reported the kernel release,
version and architecture, then built and ran each of ten techniques in turn —
one command, one report.

Six recovered an address:

- `kallsyms` — the startup symbol straight from `/proc/kallsyms`, readable
  wherever `kptr_restrict` is 0, which was the default on Debian 9 and earlier.
- `syslog` — the `free_reserved_area()` message the kernel logs when it frees
  its init memory, read out of the log buffer with `klogctl`. Needs
  `dmesg_restrict` 0 or `CAP_SYSLOG`.
- `nf_conntrack` — the address of `init_net`, recovered from the slab
  directory names under `/sys/kernel/slab/nf_conntrack_*`.
- `pppd_kallsyms` — turns a `kptr_restrict` flaw against itself: the `%pK`
  check ran at `open()` rather than at `read()`, so the set-uid-root `pppd`
  would hand a symbol to an unprivileged caller.
- `perf_event_open` — samples kernel events and takes the lowest address seen,
  inferring the base rather than reading it. Needs `perf_event_paranoid` under 2.
- `mincore` — heap page disclosure via CVE-2017-16994.

Four established context instead of leaking, so a result could be read against
what the kernel was actually doing:

- `default` — the architecture's default, non-randomized text base.
- `boot-config` — whether the kernel was built with `CONFIG_RELOCATABLE` and
  `CONFIG_RANDOMIZE_BASE` at all.
- `cmdline` — whether `nokaslr` was passed on the kernel command line.
- `tsx-rtm` — whether the CPU offers TSX/RTM, and so whether a timing approach
  was worth attempting.

[0.5.0]: https://github.com/bcoles/kasld/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/bcoles/kasld/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/bcoles/kasld/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/bcoles/kasld/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/bcoles/kasld/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/bcoles/kasld/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/bcoles/kasld/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bcoles/kasld/compare/v0.0.5...v0.1.0
[0.0.5]: https://github.com/bcoles/kasld/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/bcoles/kasld/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/bcoles/kasld/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/bcoles/kasld/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/bcoles/kasld/commits/v0.0.1
