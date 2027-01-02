# KASLR Bypass Techniques

Survey of techniques a local process — typically unprivileged, but including
paths that a container capability or a relaxed configuration unlocks — can use
to recover the kernel text base or other layout secrets across mainstream Linux.
This document indexes the entire technique space. Techniques KASLD implements are
documented with a link to the component source; everything else points
at the canonical reference.

These techniques are KASLD's *leak* inputs — surfaces that disclose an address.
They are one of two input kinds the tool consumes: the other is non-disclosing
*facts and constraints* (kernel config, `MemTotal`, image size, VA-bits probes,
cmdline memory limits, no-seed/nokaslr detection) that bound the search space
without revealing an address. Those, and the inference engine that combines both
kinds into a resolved layout, are described in
[architecture.md](architecture.md#the-inference-engine). This document catalogues
the leaks, not KASLD's full component set.

KASLR bypass techniques broadly fall into several categories: reading kernel
pointers or memory layout details from filesystem interfaces, exploiting
microarchitectural or software side-channels, leaking addresses through
syscalls and kernel interfaces, exploiting ioctl handlers that copy
uninitialized kernel memory to userspace, brute-forcing memory layout
constraints, taking advantage of weak randomization entropy, leveraging
patched kernel info leak bugs, and leveraging exploit primitives.

Grouped by what a leak needs — from reading an interface, through measuring or
inferring, to exploiting a bug:

![KASLR bypass technique map: eight technique categories in three bands by requirement — read an interface (filesystem leaks, syscall and interface leaks, ioctl leaks), measure or infer (side-channels, brute force, weak entropy), and exploit a bug (patched kernel bugs, exploit primitives)](diagrams/bypass-technique-map.svg)

## Table of Contents

- [Filesystem leaks](#filesystem-leaks)
  - [System logs](#system-logs)
  - [Unresolved symbol names](#unresolved-symbol-names)
  - [debugfs](#debugfs)
  - [Procfs and sysfs](#procfs-and-sysfs)
  - [Boot configuration](#boot-configuration)
- [Side-channels](#side-channels)
- [Syscall and interface leaks](#syscall-and-interface-leaks)
- [ioctl leaks](#ioctl-leaks)
- [Brute force](#brute-force)
- [Weak entropy](#weak-entropy)
  - [Randomization failure at boot](#randomization-failure-at-boot)
  - [Slide baseline](#slide-baseline)
- [Patched kernel bugs](#patched-kernel-bugs)
- [Exploit primitives](#exploit-primitives)
  - [Leaking a pointer from a reachable object](#leaking-a-pointer-from-a-reachable-object)
  - [Reading a fixed, KASLR-invariant structure](#reading-a-fixed-kaslr-invariant-structure)
  - [Resolving symbols from an in-kernel vantage](#resolving-symbols-from-an-in-kernel-vantage)
  - [Corruption without a leak](#corruption-without-a-leak)
  - [Probing candidate bases](#probing-candidate-bases)
- [See also](#see-also)

## Filesystem leaks

The kernel exposes a variety of information through pseudo-filesystems
(`/proc`, `/sys`), log files (`/var/log`), and boot configuration files
(`/boot`, `/proc/config.gz`) that can reveal kernel pointers or memory
layout details to unprivileged users.

### System logs

Kernel and system logs (`dmesg` / `syslog`) offer a wealth of information,
including kernel pointers and the layout of virtual and physical memory.

Many KASLD components search the kernel message ring buffer for kernel addresses.
The following KASLD components read from `dmesg` and `/var/log/dmesg`:

* [dmesg_acpi_dynamic_ssdt.c](../src/components/dmesg_acpi_dynamic_ssdt.c)
* [dmesg_android_ion_snapshot.c](../src/components/dmesg_android_ion_snapshot.c)
* [dmesg_backtrace.c](../src/components/dmesg_backtrace.c)
* [dmesg_check_for_initrd.c](../src/components/dmesg_check_for_initrd.c)
* [dmesg_cma_reserved.c](../src/components/dmesg_cma_reserved.c)
* [dmesg_crashkernel.c](../src/components/dmesg_crashkernel.c)
* [dmesg_driver_component_ops.c](../src/components/dmesg_driver_component_ops.c)
* [dmesg_e820_memory_map.c](../src/components/dmesg_e820_memory_map.c)
* [dmesg_early_init_dt_add_memory_arch.c](../src/components/dmesg_early_init_dt_add_memory_arch.c)
* [dmesg_efi_memmap.c](../src/components/dmesg_efi_memmap.c)
* [dmesg_ex_handler_msr.c](../src/components/dmesg_ex_handler_msr.c)
* [dmesg_fake_numa_init.c](../src/components/dmesg_fake_numa_init.c)
* [dmesg_free_area_init_node.c](../src/components/dmesg_free_area_init_node.c)
* [dmesg_free_reserved_area.c](../src/components/dmesg_free_reserved_area.c)
* [dmesg_kaslr_disabled.c](../src/components/dmesg_kaslr_disabled.c)
* [dmesg_last_pfn.c](../src/components/dmesg_last_pfn.c)
* [dmesg_mem_init_kernel_layout.c](../src/components/dmesg_mem_init_kernel_layout.c)
* [dmesg_mmu_idmap.c](../src/components/dmesg_mmu_idmap.c)
* [dmesg_node_data.c](../src/components/dmesg_node_data.c)
* [dmesg_ramdisk.c](../src/components/dmesg_ramdisk.c)
* [dmesg_reserved_mem.c](../src/components/dmesg_reserved_mem.c)
* [dmesg_reserved_mem_opensbi.c](../src/components/dmesg_reserved_mem_opensbi.c)
* [dmesg_riscv_relocation.c](../src/components/dmesg_riscv_relocation.c)
* [dmesg_swiotlb.c](../src/components/dmesg_swiotlb.c)

Historically, raw kernel pointers were frequently printed to the system log
without using the [`%pK` printk format](https://www.kernel.org/doc/html/latest/core-api/printk-formats.html).

* https://github.com/torvalds/linux/search?p=1&q=%25pK&type=Commits

Bugs which trigger a kernel oops can be used to leak kernel pointers by reading
the associated backtrace from system logs (on systems with `kernel.panic_on_oops = 0`).

For testing purposes, a backtrace can be forced using SysRq (requires root):

```
echo l > /proc/sysrq-trigger
```

This prints a backtrace of all CPUs to the kernel log, which the
`dmesg_backtrace` component will then parse. The SysRq `l` command requires
`kernel.sysrq` to include bit 4 (dump-backtrace), which is enabled by default
on most distro kernels (`kernel.sysrq = 1` enables all commands).

Most modern distros ship with `kernel.dmesg_restrict` enabled by default to
prevent unprivileged users from accessing the kernel debug log. Similarly,
grsecurity hardened kernels support `kernel.grsecurity.dmesg` to prevent
unprivileged access.

System log files (i.e., `/var/log/syslog`) are readable only by privileged users
on modern distros. On Debian/Ubuntu systems, users in the `adm` group also have
read permissions on various system log files in `/var/log/`:

```
$ ls -la /var/log/syslog /var/log/kern.log /var/log/dmesg
-rw-r----- 1 root   adm 147726 Jan  8 01:43 /var/log/dmesg
-rw-r----- 1 syslog adm    230 Jan 15 00:00 /var/log/kern.log
-rw-r----- 1 syslog adm   8322 Jan 15 04:26 /var/log/syslog
```

Typically the first user created during installation of an Ubuntu system
is a member of the `adm` group and will have read access to these files.

Additionally, [an initscript bug](https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=867747)
present from 2017-2019 caused the `/var/log/dmesg` log file to be generated
with world-readable permissions (`644`) and may still be world-readable on
some systems.

Where `systemd-journald` runs, the same kernel records are also kept in the
journal: `/var/log/journal` when storage is persistent, `/run/log/journal` when
it is volatile. `kernel.dmesg_restrict` does not govern these — it gates only
direct reads of the ring buffer (`syslog(2)`, `/dev/kmsg`, `/proc/kmsg`), and
journald reads `/dev/kmsg` as root. The journal files carry a read ACL for the
`adm` group — and for `wheel` where systemd was built to add it — applied by
`systemd-tmpfiles` and reapplied on every boot:

```
$ getfacl -p /var/log/journal/*/system.journal
# file: /var/log/journal/<machine-id>/system.journal
# owner: root
# group: systemd-journal
user::rw-
group::r-x	#effective:r--
group:adm:r-x	#effective:r--
mask::r--
other::---
```

A member of a granted group can therefore read the whole kernel log with
`journalctl -k` on a host where `kernel.dmesg_restrict = 1` denies `dmesg`
outright. Where no `/var/log/dmesg` is written, the journal is the only copy
outside the ring buffer.

KASLD reports both journal trees among its readable-source rows but does not
read them: the journal is a binary format whose records may be individually
compressed, and it retains prior boots, each with its own KASLR offset.

### Unresolved symbol names

The `%ps`, `%pS` and `%pB` format specifiers print a symbol name for a kernel
pointer, which is why an address formatted that way is normally harmless. The
fallback when no name can be found is a raw address.

Two configurations produce it. With `CONFIG_KALLSYMS` unset there is no symbol
table to consult, so `symbol_string()` in `lib/vsprintf.c` prints the pointer
as hex unconditionally and every `%ps` in the kernel becomes an address. With
`CONFIG_KALLSYMS` set but `CONFIG_KALLSYMS_ALL` unset the table holds text
symbols only — `is_ksym_addr()` admits `is_kernel_text()` and
`is_kernel_inittext()` rather than `is_kernel()` — so a pointer into
`.rodata`, `.data` or `.bss` does not resolve, and `__sprint_symbol()` returns
`sprintf(buffer, "0x%lx", address)`. A stripped module's symbols fail the same
way.

`CONFIG_KALLSYMS_ALL` has no Kconfig default and depends on `DEBUG_KERNEL`, so
it is unset unless a configuration turns it on. The in-tree `defconfig` files
for x86_64, i386, arm64 and ppc64 set it; those for riscv and s390 do not.
`CONFIG_MODULES=n` also matters indirectly: a tristate subsystem must then be
built in rather than left as a module, which places its data symbols in the
kernel image instead of a module allocation, and a configuration that drops
module support to reduce size tends to drop symbol data for the same reason.

`kernel.kptr_restrict` does not apply. It governs `%pK`, and these specifiers
take a different path: an interface that formats a pointer with `%ps`
discloses the address at any `kptr_restrict` setting once the lookup fails.

What the value is worth depends on the object behind it. The fallback prints
the address of whatever the call site formatted, so a consumer that knows
which object a given call site names can subtract that symbol's offset and
recover the image base exactly. Where the formatted pointer varies between
boots or between devices, the same value is only a `.text` or `.rodata`
interior sample.

Detecting the fallback is the test the kernel itself uses. `net/can/proc.c`
guards its own `%ps` output by formatting into a buffer first and checking for
the `0x` prefix:

```
snprintf(symcheck, sizeof(symcheck), "%ps", r->func);
if (strncmp(symcheck, "0x", 2))
```

A consumer applies the inverse: a value beginning `0x` is an address, and
anything else is a name.

The following KASLD components read an unresolved `%ps` address:

* [dmesg_backtrace.c](../src/components/dmesg_backtrace.c)
* [dmesg_driver_component_ops.c](../src/components/dmesg_driver_component_ops.c)
* [dmesg_ex_handler_msr.c](../src/components/dmesg_ex_handler_msr.c)

The idiom is not confined to the kernel log. Any interface that formats a
kernel pointer with `%ps` and hands the result to userspace carries the same
fallback.

### debugfs

Various areas of [debugfs](https://en.wikipedia.org/wiki/Debugfs)
(`/sys/kernel/debug/*`) may disclose kernel pointers.

debugfs is [no longer readable by unprivileged users by default](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=82aceae4f0d42f03d9ad7d1e90389e731153898f)
since kernel version `v3.7-rc1~174^2~57` on 2012-08-27.

This change pre-dates Linux KASLR by 2 years. However, debugfs may still be
readable in some non-default configurations.

The following KASLD components read from debugfs:

* [kmemleak.c](../src/components/kmemleak.c) — a direct-map pointer witness from the kmemleak report at `/sys/kernel/debug/kmemleak`
* [ptdump_kernel_page_tables.c](../src/components/ptdump_kernel_page_tables.c) — the kernel virtual text base (`_text`) from the page-table dump at `/sys/kernel/debug/page_tables/kernel`

The ftrace tracing interface (tracefs, `/sys/kernel/tracing`, historically mounted under debugfs) also exposes kernel text addresses:

* [tracefs_available_filter_addrs.c](../src/components/tracefs_available_filter_addrs.c) — kernel text (and module) virtual addresses from `/sys/kernel/tracing/available_filter_functions_addrs` (independent of `kptr_restrict`)
* [tracefs_printk_formats.c](../src/components/tracefs_printk_formats.c) — kernel image virtual addresses from the format strings at `/sys/kernel/tracing/printk_formats`; the strings of loaded modules are listed after the kernel's own, at heap addresses, and are left out

### Procfs and sysfs

The `/proc` and `/sys` pseudo-filesystems expose kernel addresses, memory
layout details, symbol information, and hardware configuration. Many of
these files are readable by unprivileged users by default.

The following KASLD components read from `/proc`:

* [proc_kallsyms.c](../src/components/proc_kallsyms.c) — kernel symbol addresses from `/proc/kallsyms`
* [proc_modules.c](../src/components/proc_modules.c) — loaded module addresses from `/proc/modules`
* [proc_zoneinfo.c](../src/components/proc_zoneinfo.c) — memory zone boundaries from `/proc/zoneinfo`
* [proc_cpuinfo.c](../src/components/proc_cpuinfo.c) — CPU information from `/proc/cpuinfo`
* [proc_pid_syscall.c](../src/components/proc_pid_syscall.c) — kernel stack pointer from `/proc/<pid>/syscall`
* [proc_stat_wchan.c](../src/components/proc_stat_wchan.c) — wait channel address from `/proc/<pid>/stat`
* [proc_timer_list.c](../src/components/proc_timer_list.c) — per-CPU timer base addresses from `/proc/timer_list` (root-only since v4.15; until v6.15 the real address is printed for a `CAP_SYSLOG` reader at `kptr_restrict=1`)
* [proc_iomem_kernel.c](../src/components/proc_iomem_kernel.c) — the kernel image's physical extents from the `Kernel code`/`data`/`bss` lines of `/proc/iomem` (`Kernel code` starts at `__pa_symbol(_text)`, the image base, except on arm64, where some kernels start it at `_stext` and it bounds the base to two addresses 64 KiB apart); the addresses are masked to `0` without `CAP_SYS_ADMIN`, independent of `kptr_restrict`
* [proc_net_sock_ptr.c](../src/components/proc_net_sock_ptr.c) — a kernel socket-object direct-map pointer from the socket field in `/proc/net/unix` (printed with `%pK` before v7.4, and as `0` since: the real address for a `CAP_SYSLOG` reader at `kptr_restrict=1`, or for any reader at `kptr_restrict=0` where pointers are not hashed)
* [zfs_dbgmsg.c](../src/components/zfs_dbgmsg.c) — kernel virtual addresses from the OpenZFS debug-message log at `/proc/spl/kstat/zfs/dbgmsg` (out-of-tree OpenZFS module; the pointer is printed in full, so it survives `kptr_restrict=2`)
* [proc_kcore.c](../src/components/proc_kcore.c) — the kernel image base `_text` (and, on x86_64, the exact direct-map base `page_offset_base`) from the `/proc/kcore` ELF program headers. Unlike the entries above this is **not** an unprivileged leak: opening `/proc/kcore` requires `CAP_SYS_RAWIO` (in the init user namespace) and reads are blocked by kernel lockdown (confidentiality). It targets the container-with-capabilities case — a process granted `CAP_SYS_RAWIO` (e.g. `docker --cap-add=SYS_RAWIO` with system paths unconfined, or `--privileged`) is init-ns root for that check and can read it. The text base is reported on decoupled-text arches only (x86_64/arm64/riscv64/s390), where the kernel text has a mapping of its own. The headers are unlabelled: on x86_64 the image is the lowest one in the text window, and elsewhere, where modules or other regions can lie below the image, it is the one whose physical range the linear map also covers. A kernel that lists no header for its image, or more than one that fits, gives no text base. The direct-map base is recovered as `p_vaddr - p_paddr + PHYS_OFFSET` from the linear-map (RAM) headers and pinned exactly, but only where `PHYS_OFFSET` is the true runtime physical base (x86_64); elsewhere it is left to the bounding leaks.

The following KASLD components read from `/sys`:

* [acpi_mrrm.c](../src/components/acpi_mrrm.c) — physical memory range base addresses from the Intel ACPI MRRM table via `/sys/firmware/acpi/memory_ranges/`
* [boot_params_e820.c](../src/components/boot_params_e820.c) — x86 E820 physical memory map and initrd physical address from `/sys/kernel/boot_params/data`
* [sysfs_cbmem_address.c](../src/components/sysfs_cbmem_address.c) — coreboot CBMEM physical memory addresses from `/sys/bus/coreboot/devices/`
* [sysfs_cxl_region.c](../src/components/sysfs_cxl_region.c) — CXL memory region host physical addresses from `/sys/bus/cxl/devices/`
* [sysfs_devicetree_elfcorehdr.c](../src/components/sysfs_devicetree_elfcorehdr.c) — kdump crash kernel ELF core header physical address from `/sys/firmware/devicetree/base/chosen/`
* [sysfs_devicetree_initrd.c](../src/components/sysfs_devicetree_initrd.c) — initrd address from `/sys/firmware/devicetree/`
* [sysfs_devicetree_memory.c](../src/components/sysfs_devicetree_memory.c) — memory regions from `/sys/firmware/devicetree/` (not on an EFI boot, where the kernel takes its RAM from the EFI memory map instead)
* [sysfs_devicetree_reserved_memory.c](../src/components/sysfs_devicetree_reserved_memory.c) — reserved DRAM region addresses from `/sys/firmware/devicetree/base/reserved-memory/`
* [sysfs_devicetree_uefi_mmap.c](../src/components/sysfs_devicetree_uefi_mmap.c) — EFI memory map buffer physical address from `/sys/firmware/devicetree/base/chosen/linux,uefi-mmap-*` (UEFI-booted device tree platforms)
* [sysfs_devicetree_kernel_end.c](../src/components/sysfs_devicetree_kernel_end.c) — physical end of the kernel image from the device-tree chosen node under `/sys/firmware/devicetree/base/chosen/`
* [sysfs_devicetree_memory_limit.c](../src/components/sysfs_devicetree_memory_limit.c) — the physical-RAM ceiling the kernel was instructed to honour from `/sys/firmware/devicetree/base/chosen/`
* [sysfs_devicetree_mmio.c](../src/components/sysfs_devicetree_mmio.c) — physical MMIO register bases from every device node in `/sys/firmware/devicetree/base/` (world-readable `0444`, not subject to `kptr_restrict`)
* [sysfs_efi_runtime_map.c](../src/components/sysfs_efi_runtime_map.c) — EFI runtime map virtual and physical addresses from `/sys/firmware/efi/runtime-map/`
* [sysfs_firmware_memmap.c](../src/components/sysfs_firmware_memmap.c) — firmware memory map from `/sys/firmware/memmap/` (x86; elsewhere the directory lists only memory added after boot)
* [firmware_memmap.c](../src/components/firmware_memmap.c) — the same `/sys/firmware/memmap` map read as a complete covering rather than for its edges: every `System RAM` span is emitted, so the gaps between them stay gaps and a physical image base can be excluded from every range firmware does not report as RAM
* [sysfs_iommu_reserved_regions.c](../src/components/sysfs_iommu_reserved_regions.c) — physical DRAM addresses of IOMMU reserved regions from `/sys/kernel/iommu_groups/*/reserved_regions`
* [sysfs_iscsi_transport_handle.c](../src/components/sysfs_iscsi_transport_handle.c) — iSCSI transport handle from `/sys/class/iscsi_transport/`
* [sysfs_kernel_notes_xen.c](../src/components/sysfs_kernel_notes_xen.c) — Xen notes from `/sys/kernel/notes`
* [sysfs_memory_blocks.c](../src/components/sysfs_memory_blocks.c) — memory block addresses from `/sys/devices/system/memory/`
* [sysfs_module_sections.c](../src/components/sysfs_module_sections.c) — module section addresses from `/sys/module/*/sections/`
* [sysfs_nd_region.c](../src/components/sysfs_nd_region.c) — NVDIMM/PMem region physical start addresses from `/sys/bus/nd/devices/region*/`
* [sysfs_nf_conntrack.c](../src/components/sysfs_nf_conntrack.c) — netfilter conntrack hash from `/sys/module/nf_conntrack/`
* [sysfs_pci_resource.c](../src/components/sysfs_pci_resource.c) — PCI BAR addresses from `/sys/bus/pci/devices/`
* [sysfs_qcom_rmtfs_mem.c](../src/components/sysfs_qcom_rmtfs_mem.c) — Qualcomm RMTFS reserved physical memory addresses from `/sys/class/rmtfs/`
* [sysfs_uio_map.c](../src/components/sysfs_uio_map.c) — UIO device memory map physical addresses from `/sys/class/uio/`
* [sysfs_vmcoreinfo.c](../src/components/sysfs_vmcoreinfo.c) — vmcoreinfo note physical address from `/sys/kernel/vmcoreinfo`
* [kernfs_ns_hash.c](../src/components/kernfs_ns_hash.c) — a KASLR-linked address (`&init_net`) recovered from the readdir seek cookies (`d_off`) of the namespace-tagged `/sys/class/net` directory: kernfs folds the namespace tag into each entry's name hash, so the leak is unprivileged and independent of `kptr_restrict`

Most of these are mitigated by `kernel.kptr_restrict` (for `/proc/kallsyms`,
`/proc/modules`, etc.) and root-only permissions on sensitive sysfs entries.

### Boot configuration

Boot configuration and kernel config files can reveal whether KASLR is
enabled, the `PAGE_OFFSET` (vmsplit), and other layout-relevant settings.

The following KASLD components read boot configuration:

* [boot_config.c](../src/components/boot_config.c) — reads `/boot/config-*` for `CONFIG_RELOCATABLE`, `CONFIG_RANDOMIZE_BASE`, and `CONFIG_PAGE_OFFSET`. A riscv64 config without `CONFIG_PAGE_OFFSET` bounds the direct-map base. On arm64 a config that names `CONFIG_ARM64_VA_BITS_52`, and on s390 one that leaves `CONFIG_RANDOMIZE_IDENTITY_BASE` unset, settles it
* [proc_config.c](../src/components/proc_config.c) — reads `/proc/config.gz` for the same configuration options. Both files also name the page size and, on arm64, the address width, which a captured tree has no better source for
* [proc_cmdline.c](../src/components/proc_cmdline.c) — reads `/proc/cmdline` to check for `nokaslr`
* [cmdline_region.c](../src/components/cmdline_region.c) — the physical extent of the command line itself, from `boot_params` (x86): the boot-time placement code refuses to position the kernel image overlapping it, so the span is excluded as a physical base
* [cmdline_memmap.c](../src/components/cmdline_memmap.c) — the reservations named by `memmap=` on the command line (x86) — the `$`, `!` and `#` forms, not `@`, which marks usable RAM — excluded from the likely physical range: the decompressor keeps the image clear of each, but an EFI boot from v6.6 skips the decompressor
* [hibernation_nokaslr.c](../src/components/hibernation_nokaslr.c) — checks whether hibernation resume has disabled KASLR

## Side-channels

There are a plethora of viable side-channel attacks which can be used to break
KASLR, including microarchitectural timing attacks, transient execution attacks,
and software side-channels that exploit timing variations in kernel algorithms
and data structures.

The following table catalogues known side-channel KASLR attacks.

| Attack | Year | In KASLD | Status | References |
|---|---|---|---|---|
| KernelSnitch | 2025 | experimental | **Implemented (experimental)**: [kernelsnitch.c](../src/components/kernelsnitch.c)<br>Futex hash-table timing leaks `mm_struct` directmap address (not `_stext`). x86_64, unprivileged. Requires `--experimental` (~1–30 min runtime). Nominally targeted by `CONFIG_FUTEX_PRIVATE_HASH` (v6.14+), but the unprivileged opt-out prctl `PR_FUTEX_HASH_SET_SLOTS=0` pins the process back onto the global `mm_struct`-keyed hash and defeats it, so the leak remains live; upstream status unfixed. | [KernelSnitch: Side-Channel Attacks on Kernel Data Structures](https://lukasmaar.github.io/papers/ndss25-kernelsnitch.pdf) (Maar et al., 2025) — [NDSS 2025](https://www.ndss-symposium.org/ndss-paper/kernelsnitch-side-channel-attacks-on-kernel-data-structures/)<br>[lukasmaar/kernelsnitch](https://github.com/lukasmaar/kernelsnitch) |
| Demote+Time (`CLDEMOTE`) | 2025 | — | Intel CPUs implementing the `CLDEMOTE` ISA extension, introduced with the 4th-generation Xeon Scalable (Sapphire Rapids) and the low-power Atom line. The instruction is unprivileged, moves a cache line from an upper-level cache to the LLC, and suppresses faults, so timing repeated demotes of a candidate address distinguishes slots the kernel occupies from slots it does not. Located the kernel base in 2.49 ms at 99.8 % accuracy over 1000 runs on a Xeon Silver 4510T. Where KPTI is active the mapped trampoline region is what remains visible, as for the other page-presence oracles. The authors propose countermeasures — disabling the extension, or backing invalid kernel addresses with dummy pages — but describe none as deployed. | [Demoting Security via Exploitation of Cache Demote Operation in Intel's Latest ISA Extension](https://arxiv.org/pdf/2503.10074) (Kim, Jang, Shin, 2025) |
| Branch Privilege Injection (CVE-2024-45332) | 2025 | — | Intel CPUs with eIBRS, 9th-generation Coffee Lake Refresh through Raptor Lake Refresh. A race between branch resolution and privilege-domain feedback lets user-mode training steer kernel speculation. Derandomizes the kernel image base through BTB collisions in 15 ms at 98.4 % accuracy, and the `physmap` base in 102 ms at 98.2 %. Mitigated by Intel microcode (`IPRED_DIS_S`); AMD and ARM processors showed no sign of the underlying predictor race. | [Branch Privilege Injection: Compromising Spectre v2 Hardware Mitigations by Exploiting Branch Predictor Race Conditions](https://comsec.ethz.ch/wp-content/files/bprc_sec25.pdf) (Rüegge, Wikner, Razavi, 2025) |
| GhostWrite (CVE-2024-44067) | 2024 | — | T-Head XuanTie C910/C920 RISC-V only (2 CPU models); kernel ≥6.14 disables vector extension as mitigation. | [GhostWrite](https://www.ghostwriteattack.com/)<br>[RISCover: Differential CPU Fuzz Testing](https://ghostwriteattack.com/riscover_ccs25.pdf) (Thomas et al., 2025)<br>[cispa/GhostWrite](https://github.com/cispa/GhostWrite), [cispa/RISCover](https://github.com/cispa/RISCover) |
| SLAM | 2024 | — | Requires Intel LAM / AMD UAI (no mainstream kernel support yet); Spectre-based, needs specific gadgets. | [Leaky Address Masking: Exploiting Unmasked Spectre Gadgets with Noncanonical Address Translation](https://download.vusec.net/papers/slam_sp24.pdf) (Hertogh et al., 2024)<br>[vusec.net/projects/slam](https://www.vusec.net/projects/slam/), [vusec/slam](https://github.com/vusec/slam) |
| SLUBStick | 2024 | — | Achieves arbitrary kernel read/write (enabling KASLR bypass) via allocator timing side-channel, but requires a pre-existing heap vulnerability (UAF, heap overflow). Not a standalone KASLR bypass. | [SLUBStick: Arbitrary Memory Writes through Practical Software Cross-Cache Attacks within the Linux Kernel](https://www.usenix.org/system/files/usenixsecurity24-maar-slubstick.pdf) (Maar et al., 2024) — [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/maar-slubstick) |
| GhostRace (CVE-2024-2193) | 2024 | — | Intel, AMD, ARM, and IBM POWER. Speculative Race Conditions — serialization primitives (mutexes, spinlocks, RCU read locks) can be bypassed under speculative execution. The CPU speculatively traverses kernel data structures while the protecting lock is speculatively considered unheld, enabling speculative reads from kernel memory. Not a standalone bypass; requires a suitable speculative window in the kernel. Mitigated by inserting `lfence` after every potentially-speculatively-bypassed conditional branch in affected synchronization primitives. | [GhostRace: Exploiting and Mitigating Speculative Race Conditions](https://download.vusec.net/papers/ghostrace_sec24.pdf) (Ragab, Barberis, Bos & Giuffrida, 2024) — [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/ragab)<br>[vusec/ghostrace](https://github.com/vusec/ghostrace) |
| Downfall (CVE-2022-40982) | 2023 | — | Mitigated by microcode on affected Intel CPUs (6th-11th gen); Gather Data Sampling, complex setup. | [Downfall: Exploiting Speculative Data Gathering](https://downfall.page/media/downfall.pdf) (Moghimi, 2023) |
| Timing Transient Execution | 2023 | — | Depends on Meltdown-type transient execution; mitigated by KPTI on all affected Intel CPUs. | [Timing the Transient Execution: A New Side-Channel Attack on Intel CPUs](https://arxiv.org/pdf/2304.10877.pdf) (Jin et al., 2023) |
| Whisper / TET-KASLR (transient-execution timing) | 2024 | — | Intel x86_64. Extends the transient-execution *timing* channel above: the wall-clock duration of a transient sequence, read by ordinary architectural timing rather than a cache covert channel, distinguishes microarchitectural conditions. The authors report a KASLR break that succeeds **with KPTI and/or FLARE deployed** — the mitigations that stop the 2023 variant and EchoLoad — and reimplement Meltdown, ZombieLoad and Spectre-RSB over the same channel. As a transient-execution technique it remains bounded by the in-silicon fixes that close those attacks on recent parts; the precise per-CPU preconditions are the paper's. | [Whisper: Timing the Transient Execution to Leak Secrets and Break KASLR](https://dl.acm.org/doi/10.1145/3649329.3656213) (Jin et al., 2024) — DAC '24, [Kingfish404/whisper-tet](https://github.com/Kingfish404/whisper-tet) |
| Inception / SRSO (CVE-2023-20569) | 2023 | — | AMD x86_64 only; Zen 3 and Zen 4. Speculative Return Stack Overflow — phantom calls inserted by the branch predictor poison the return address predictor, causing return instructions to speculate to attacker-controlled targets in kernel context. Demonstrated end-to-end KASLR bypass via speculative reads of kernel memory. Mitigated by `IBPB-on-entry` or `safe-ret` (a retpoline variant that breaks speculative return chaining) on affected CPUs. | [Inception: Exposing New Attack Surfaces with Training in Transient Execution](https://comsec.ethz.ch/wp-content/files/inception_sec23.pdf) (Trujillo, Wikner & Razavi, 2023) — [USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/trujillo)<br>[comsec-group/inception](https://github.com/comsec-group/inception) |
| CounterLeak / Meltdown 3a (CVE-2018-3640) | 2023 | — | Transiently reads privileged system registers from unprivileged code. Where `rdpmc` leaks, a counter driven by page-table walks (`DTLB_LOAD_MISSES.WALK_COMPLETED_2M_4M`) reveals which kernel pages are present, locating `__start_rodata` in 4.7 s at 98 % accuracy. A 19-CPU survey found which register leaks varies per model, and the `rdpmc` leak appears only on Intel Atom-family parts of 2016–2017 (Cherry Trail, Apollo Lake, Gemini Lake); Alder Lake and later show no leakage, and the AMD parts that leak at all leak `rdfsbase`/`rdgsbase`, which carry no kernel address. The attack further presumes the target counter is already programmed. | [Reviving Meltdown 3a](https://misc0110.net/files/meltdown3a_esorics23.pdf) (Weber et al., 2023) — [ESORICS 2023](https://link.springer.com/chapter/10.1007/978-3-031-51479-1_5) |
| Zenbleed (CVE-2023-20593) | 2023 | — | AMD Zen 2 only. Mishandling of `vzeroupper` under speculation leaves stale `YMM` register contents readable across processes, containers and VMs at about 30 kb per core per second. Opportunistic sampling with no targeted KASLR primitive — a kernel pointer is recovered only if one happens to transit the register file — and mitigated by AMD microcode or the `DE_CFG[9]` chicken bit. | [Zenbleed](https://lock.cmpxchg8b.com/zenbleed.html) (Tavis Ormandy, 2023)<br>[AMD-SB-7008](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7008.html) |
| AVX masked load/store timing | 2023 | yes | **Implemented**: [avx_maskload.c](../src/components/avx_maskload.c)<br>x86_64, Intel and AMD. The AVX masked load/store instructions **suppress faults** where the mask bits are clear, so an unprivileged process can present a kernel address to the MMU with no exception, no fault handler and no cache covert channel; the latency then reports how far the translation got. The two vendors present that difference in opposite directions and the component measures which rather than assuming: on an Intel Core i7-12800H the image is a contiguous band of *faster* slots whose left edge is the base, pinned byte-exact; on a Ryzen 5 5600GT kernel addresses walk the tables whether or not they are mapped, so what stands out instead is a handful of *slower* slots where 4 KiB mappings deepen the walk, reported as interior samples of the image. A hypervisor attenuates but does not remove the signal. **KPTI defeats it** on both vendors — it unmaps the image from the page tables the caller walks, leaving nothing to distinguish an image slot from an empty one, so the technique is confined to parts running without KPTI; measured inert on an Intel Core i7-8750H with KPTI active, and the component detects it and declines rather than sweeping. Nothing else is deployed: FG-KASLR does not prevent it and the paper reports bypassing FLARE. Disclosed to Intel and AMD in July 2022. | [AVX Timing Side-Channel Attacks against Address Space Layout Randomization](https://arxiv.org/pdf/2304.07940) (Choi, Kim, Shin, 2023) — 60th DAC<br>[AVXProbe: Enhancing Website Fingerprinting with Side-Channel-Assisted Kernel-Level Traces](https://dl.acm.org/doi/10.1145/3708821.3710819) (Kim, Na, Kim, Shin & Choi, 2025) — AsiaCCS '25; repurposes the same AVX masked-load timing (via AVX-TSCHA) to derandomize and monitor **kernel-module** address spaces (Intel and AMD, unprivileged). Under KPTI (Linux) / KVAS (Windows) it recovers the base via the mapped entry trampoline plus version offsets — the EntryBleed route above, not the image mapped/unmapped channel this row's component uses — and macOS's Double Map, which fully separates those regions, defeats it. |
| AMD Prefetch Attacks (CVE-2021-26318) | 2022 | — | Mitigated on Zen 3+ via microcode (AMD-SB-1017); redundant on older AMD / VMs where `prefetch.c` also works. | [AMD Prefetch Attacks through Power and Time](https://www.usenix.org/system/files/sec22-lipp.pdf) (Lipp et al., 2022) — [USENIX Security 2022](https://www.youtube.com/watch?v=bTV-9-B26_w)<br>[AMD-SB-1017](https://www.amd.com/en/corporate/product-security/bulletin/amd-sb-1017)<br>[amdprefetch/amd-prefetch-attacks](https://github.com/amdprefetch/amd-prefetch-attacks/tree/master/case-studies/kaslr-break) |
| AMD RAPL power side-channel (CVE-2021-26318) | 2022 | — | Unprivileged RAPL access blocked since Linux 5.10; requires `amd_energy` module (not loaded by default); mitigated by same microcode as timing variant. | [AMD Prefetch Attacks through Power and Time](https://www.usenix.org/system/files/sec22-lipp.pdf) (Lipp et al., 2022) |
| EntryBleed (CVE-2022-4543) | 2022 | yes | **Implemented**: [entrybleed.c](../src/components/entrybleed.c)<br>Intel x86_64, KPTI enabled only — declines without KPTI (the general prefetch scan recovers KPTI-off bases); AMD not affected. The exact image base needs a build-specific offset row; without one the located entry-text address still bounds the base, and pins it outright where the entry block sits at the front of .text. No kernel release closes it: the randomized per-CPU entry areas of v6.2 are a separate mapping, and the entry text keeps its offset from the image base. | [EntryBleed: Breaking KASLR under KPTI with Prefetch (CVE-2022-4543)](https://www.willsroot.io/2022/12/entrybleed.html) (willsroot, 2022)<br>[EntryBleed: A Universal KASLR Bypass against KPTI on Linux](https://dl.acm.org/doi/pdf/10.1145/3623652.3623669) (William Liu, Joseph Ravichandran, Mengjia Yan, 2023) |
| RETBLEED | 2022 | — | Kernel mitigated (IBRS/eIBRS, retpoline); requires specific Intel (6th-8th gen) or AMD (Zen 1/1+/2) CPUs. | [RETBLEED: Arbitrary Speculative Code Execution with Return Instructions](https://comsec.ethz.ch/wp-content/files/retbleed_sec22.pdf) (Wikner & Razavi, 2022)<br>[comsec-group/retbleed](https://github.com/comsec-group/retbleed) |
| SLS (CVE-2021-26341) | 2022 | — | AMD Zen 1/2 only; requires eBPF JIT (restricted since Linux 5.8); mitigated by INT3/LFENCE after every unconditional branch. | [The AMD Branch (Mis)predictor Part 2: Where No CPU has Gone Before](https://grsecurity.net/amd_branch_mispredictor_part_2_where_no_cpu_has_gone_before) (Wieczorkiewicz, 2022)<br>[Straight-line Speculation Whitepaper](https://developer.arm.com/documentation/102825/0100/?lang=en) (ARM, 2020) |
| ThermalBleed / ThermalScope | 2022 / 2024 | — | Thermal side-channels operate at a ms–second timescale, far too slow/noisy for practical KASLR recovery (which needs sub-µs resolution and must complete before a reboot re-randomizes the slide). The 2024 follow-up ThermalScope breaks KASLR only by reading the mapped/unmapped **prefetch** signal *thermally* — ≈3 billion prefetch instructions over 2 MB intervals, ≈8.2 hours — i.e. a far slower proxy for the direct `prefetch` timing channel below, confirming the timescale limitation rather than overcoming it. | [ThermalBleed: A Practical Thermal Side-Channel Attack](https://ieeexplore.ieee.org/stamp/stamp.jsp?arnumber=9727162) (Kim & Shin, 2022)<br>[ThermalScope: A Practical Interrupt Side Channel Attack Based on Thermal Event Interrupts](https://dl.acm.org/doi/10.1145/3649329.3656525) (Zhang et al., 2024) — DAC '24 |
| Hertzbleed (CVE-2022-23823, CVE-2022-24436) | 2022 | — | Dynamic-frequency (DVFS) side-channel: under a power/thermal cap, core frequency depends on the data being processed, turning nominally constant-time code into data-dependent wall-clock time (observable via `cpufreq` or a reference-workload timer). Demonstrated against cryptographic keys (SIKE), not KASLR — no known unprivileged kernel operation has a frequency reaction that depends on a KASLR-placed address, so a KASLR application is unproven. Requires DVFS-observable bare metal (a VM guest cannot see real frequency reactions) and is slow (≈bits/hour). Intel 8th-gen+; AMD Zen 2/3. Mitigated by disabling Turbo / Precision Boost or capping frequency. | [Hertzbleed: Turning Power Side-Channel Attacks Into Remote Timing Attacks on x86](https://www.hertzbleed.com/hertzbleed.pdf) (Wang, Paccagnella, He, Shacham, Fletcher, Kohlbrenner, 2022) — [USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/wang-yingchen)<br>[hertzbleed.com](https://www.hertzbleed.com/) |
| MMIO Stale Data (CVE-2022-21123, CVE-2022-21125, CVE-2022-21127, CVE-2022-21166) | 2022 | — | Intel x86_64; Intel CPUs from Skylake through Alder Lake. MMIO read completions propagate stale data through shared microarchitectural buffers (fill buffers, load ports, store buffers) where it can be sampled cross-privilege. Four variants: SBDR (Shared Buffer Data Read), SBDS (Shared Buffer Data Sampling), SRBDS update (Special Register Buffer), and DRPW (Device Register Partial Write). Mitigated by `VERW` in kernel entry/exit paths (same mechanism as MDS) plus microcode update. | [Processor MMIO Stale Data Vulnerabilities](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/processor-mmio-stale-data-vulnerabilities.html) (Intel, 2022)<br>[kernel.org: Processor MMIO Stale Data Vulnerabilities](https://docs.kernel.org/admin-guide/hw-vuln/processor_mmio_stale_data.html) |
| Spectre-BHB / Native BHI (CVE-2022-0001, CVE-2022-0002) | 2022 | — | Intel x86_64; bypasses eIBRS and Retpoline by poisoning the Branch History Buffer (BHB) from userspace before a syscall, causing indirect branches in kernel context to speculate to attacker-chosen targets. "InSpectre Gadget" (Hermans et al., 2024) provides a systematic framework for finding Native BHI gadgets in the Linux kernel and demonstrated end-to-end KASLR bypass via speculative kernel memory reads. Mitigated by `BHI_DIS_S` microcode feature and `CLEAR_BHB` instruction sequences in kernel entry/exit paths (≥v6.8). | [Branch History Injection](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/branch-history-injection.html) (Intel, 2022)<br>[InSpectre Gadget: Inspecting the Residual Attack Surface of Cross-privilege Spectre v2](https://download.vusec.net/papers/inspectre_sp24.pdf) (Hermans et al., 2024) — [IEEE S&P 2024](https://www.ieee-security.org/TC/SP2024/program.html)<br>[vusec/inspectre-gadget](https://github.com/vusec/inspectre-gadget) |
| Spectre-BHB on ARM (CVE-2022-23960) | 2022 | — | ARM aarch64; affects Cortex-A57, A72, A73, A75, A76, A77, A78, Cortex-X1, Cortex-X2, Neoverse-N1, Neoverse-N2. Same primitive as Intel Native BHI — userspace poisons the Branch History Buffer before a syscall so indirect branches in EL1 speculate to attacker-controlled targets, enabling speculative reads of kernel memory. Naturally-occurring gadgets in upstream Linux are sufficient (no kernel patch needed); the InSpectre-Gadget framework finds them. Mitigated by `CLEAR_BHB`-equivalent loop sequences in kernel entry/exit paths (≥v6.8) and the `CSV2`/`CSV3` ID feature reporting. Requires a userspace cycle counter; on hardened ARM64 kernels `PMUSERENR_EL0.EN` is clear by default and `pmccntr_el0` traps to SIGILL — `cntvct_el0` is too coarse (~50 ns) for the timing channel. Decode `CPU part` from `/proc/cpuinfo`: `0xd07` A57, `0xd08` A72, `0xd09` A73, `0xd0a` A75, `0xd0b` A76, `0xd0d` A77, `0xd0e` A78, `0xd44` X1, `0xd0c` N1, `0xd49` N2. | [Spectre-BHB / Branch History Injection on Arm CPUs](https://developer.arm.com/support/arm-security-updates/speculative-processor-vulnerability/downloads/branch-history-injection-and-intra-mode-branch-target-injection) (Arm, 2022)<br>[kernel.org: Spectre Side Channels](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html#mitigation-control-on-the-kernel-command-line) (Arm-specific section)<br>[InSpectre Gadget: Inspecting the Residual Attack Surface of Cross-privilege Spectre v2](https://download.vusec.net/papers/inspectre_sp24.pdf) (Hermans et al., 2024) — applicable to Arm targets via the same gadget-finder framework |
| TLB-based KASLR break on ARM | 2022 | yes | **Implemented**: [arm64_tlb_fault_timing.c](../src/components/arm64_tlb_fault_timing.c)<br>arm64. A store to a kernel address from user space faults either way, but the fault costs measurably more when the address is mapped: the translation walk completes and raises a permission fault, where an unmapped address terminates the walk early. Timing faulting stores across candidate addresses locates the lowest mapped address in the vmalloc region, which is the image base. Needs no cycle counter, no cache covert channel and no speculative execution — `clock_gettime()` suffices — which is why it applies where Data Bounce, Fetch Bounce and EchoLoad do not. Measured separation between mapped and unmapped: 21 % on Cortex-A72, 11 % on Cortex-A53; both time a mapped address slower, the opposite direction to the paper's account, so the component takes the sign from a reference probe of the linear map rather than assuming it. **Mitigated by KPTI**, which arm64 forces on whenever KASLR is enabled (`kaslr_requires_kpti()`) unless the CPU implements E0PD, which blocks EL0 access to kernel addresses without a walk for the same purpose; the component detects the absence of signal and reports KPTI as a confirmed mitigation. A refinement of the double-page-fault lineage below, made to work without the cache. | [Breaking KASLR on Mobile Devices without Any Use of Cache Memory](https://dl.acm.org/doi/10.1145/3560834.3563823) (Seddigh et al., 2022) — ASHES 2022<br>[Extended version](https://link.springer.com/article/10.1007/s13389-023-00344-y) — J Cryptogr Eng 14, 281–294 (2024)<br>[millad7/KASARM](https://github.com/millad7/KASARM) |
| Memory deduplication timing | 2021 | — | Requires KSM enabled (disabled by default on most distros); primarily a VM-to-VM attack. | [Memory deduplication as a threat to the guest OS](https://kth.diva-portal.org/smash/get/diva2:1060434/FULLTEXT01) (Suzaki et al., 2011)<br>[Breaking KASLR Using Memory Deduplication in Virtualized Environments](https://www.mdpi.com/2079-9292/10/17/2174) (Kim et al., 2021)<br>[Remote Memory-Deduplication Attacks](https://pure.tugraz.at/ws/portalfiles/portal/38441480/main.pdf) (Schwarzl et al., 2022) |
| VDSO sidechannel | 2021 | — | ARM64 only; requires custom kernel gadget in VDSO; mitigated by Spectre barriers in VDSO code. | [VDSO As A Potential KASLR Oracle](https://www.longterm.io/vdso_sidechannel.html) (Pettersson & Radocea, 2021) |
| FlushConflict (Osiris) | 2021 | — | Intel, Ivy Bridge through Comet Lake. A non-temporal load (`MOVNTDQA`) of an inaccessible kernel address perturbs the cache state of unrelated user memory: the probe line survives in the cache only when the kernel address is not physically backed, giving a mapped/unmapped page oracle. Recovers the start of the kernel image, or the entry trampoline where KPTI is active, in 136 ms on average at 96–100 % accuracy idle and 92–99 % under load, and is unaffected by the hardware fixes deployed through 10th generation — it works on Ice Lake and Comet Lake, where EchoLoad does not. Overlaps the prefetch components where that channel is live, but is mechanically independent of it. | [Osiris: Automated Discovery of Microarchitectural Side Channels](https://arxiv.org/pdf/2106.03470) (Weber, Ibrahim, Nemati, Schwarz, Rossow, 2021) — [USENIX Security 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/weber)<br>[cispa/osiris](https://github.com/cispa/osiris) |
| Speculative dereferencing | 2021 | — | A root-cause correction rather than a separate technique: the effect attributed to prefetching since 2016 is caused by speculative dereferencing of user-space registers inside the kernel, not by the prefetch instruction, and KAISER/KPTI does not eliminate the leakage as previously believed. Describes the mechanism the prefetch components rely on, and enables address-translation attacks from more restricted contexts. | [Speculative Dereferencing of Registers: Reviving Foreshadow](https://arxiv.org/pdf/2008.02307) (Schwarzl, Schuster, Schwarz, Gruss, 2021) |
| EchoLoad | 2020 | experimental | **Implemented (experimental)**: [echoload.c](../src/components/echoload.c)<br>Intel x86_64 only; relies on Meltdown zero-return behavior. Supports TSX, speculation, and signal-handler transient modes. No signal on non-vulnerable hardware (AMD, modern Intel with in-silicon Meltdown fix). KPTI does not fully mitigate: under KPTI the leak lands on the entry trampoline (`__entry_text_start`), and `_stext` is recovered only with KPTI off. Requires `--experimental`. | [KASLR: Break It, Fix It, Repeat](https://gruss.cc/files/kaslrbfr.pdf) (Claudio Canella, Michael Schwarz, Martin Haubenwallner, 2020)<br>[Store-to-Leak Forwarding: There and Back Again](https://i.blackhat.com/asia-20/Friday/asia-20-Canella-Store-To-Leak-Forwarding-There-And-Back-Again-wp.pdf) (Canella et al., 2020) — [Slides](https://misc0110.net/files/store2leak_blackhat_slides.pdf), [Blackhat Asia 2020](https://www.youtube.com/watch?v=Yc1AXkCu2AA)<br>[cc0x1f/store-to-leak-forwarding/echoload](https://github.com/cc0x1f/store-to-leak-forwarding-there-and-back-again/tree/master/echoload) |
| PLATYPUS | 2020 | — | Unprivileged RAPL access restricted since Linux 5.10 (`powercap` driver); requires Intel CPU with specific RAPL interface. | [PLATYPUS: Software-based Power Side-Channel Attacks on x86](https://platypusattack.com/platypus.pdf) (Lipp et al., 2020) |
| TagBleed | 2020 | — | Requires Intel CPU with tagged TLBs and a VMM environment; narrow applicability. | [TagBleed: Breaking KASLR on the Isolated Kernel Address Space using Tagged TLBs](https://download.vusec.net/papers/tagbleed_eurosp20.pdf) (Koschel et al., 2020)<br>[renorobert/tagbleedvmm](https://github.com/renorobert/tagbleedvmm) |
| SRBDS / CrossTalk (CVE-2020-0543) | 2020 | — | Intel x86_64; Intel CPUs from Core 6th gen through some 10th gen. The Special Register Buffer used by `RDRAND`, `RDSEED`, and SGX `EGETKEY` is shared across all logical cores on the same physical core. Data from one logical core's `RDRAND` result can be sampled by another via a Flush+Reload side-channel on the shared buffer. On kernels that use `RDRAND` for KASLR seeding, leaked values can constrain or reveal the KASLR seed. Demonstrated cross-VM leakage. Mitigated by serializing the Special Register Buffer with a microcode-injected fence around affected instructions. | [CrossTalk: Speculative Data Leaks Across Cores Are Real](https://download.vusec.net/papers/crosstalk_sp21.pdf) (Ragab, Milburn, Razavi, Bos & Giuffrida, 2021) — [IEEE S&P 2021](https://www.vusec.net/projects/crosstalk/)<br>[vusec/crosstalk](https://github.com/vusec/crosstalk)<br>[kernel.org: SRBDS](https://docs.kernel.org/admin-guide/hw-vuln/special-register-buffer-data-sampling.html) |
| Take A Way (Collide+Probe) | 2020 | — | AMD, Bulldozer through Zen 2. The L1D way predictor's µTag is a function of virtual-address bits, so µTag collisions disclose those bits. Recovers the start of the kernel image mapping leaving bits 28 and 29 unknown — four candidate bases — with a 98.5 % success rate in 0.51 ms. Reported as the first microarchitectural KASLR break to work on AMD rather than Intel. The µTag function is reverse-engineered per microarchitecture and the published functions stop at Zen 2. | [Take A Way: Exploring the Security Implications of AMD's Cache Way Predictors](https://mlq.me/download/takeaway.pdf) (Lipp et al., 2020) — [AsiaCCS 2020](https://dl.acm.org/doi/10.1145/3320269.3384746) |
| MDS / ZombieLoad / RIDL / Fallout (CVE-2018-12130) | 2019 | experimental | **Implemented (experimental)**: [zombieload.c](../src/components/zombieload.c)<br>Intel x86_64 only; requires TSX (RTM) and an MDS-vulnerable CPU (pre-Ice Lake). Leaks kernel text base from stale line fill buffer (LFB) data after a syscall. Samples all 64 cache-line byte offsets and reconstructs kernel pointers from Flush+Reload histograms. Mitigated by MDS buffer clearing (VERW) on supported microcode; hardware fix in Ice Lake+. TSX disabled via microcode on most consumer CPUs since 2019. AMD CPUs are not affected. Requires `--experimental`. | [ZombieLoad: Cross-Privilege-Boundary Data Sampling](https://zombieloadattack.com/zombieload.pdf) (Schwarz, Lipp, Moghimi, Van Bulck, Stecklina, Prescher, Gruss, 2019) — [CCS 2019](https://zombieloadattack.com/)<br>[RIDL: Rogue In-Flight Data Load](https://mdsattacks.com/files/ridl.pdf) (van Schaik, Milburn, Österlund, Frigo, Maisuradze, Razavi, Bos, Giuffrida, 2019) — [S&P 2019](https://mdsattacks.com/), [vusec/ridl](https://github.com/vusec/ridl)<br>[Fallout: Leaking Data on Meltdown-resistant CPUs](https://mdsattacks.com/files/fallout.pdf) (Canella et al., 2019) — [fallout_kaslr.c](https://github.com/wbowling/cpu.fail/blob/master/fallout_kaslr.c)<br>[IAIK/ZombieLoad](https://github.com/IAIK/ZombieLoad), [zombieload_kaslr.c](https://github.com/wbowling/cpu.fail/blob/master/zombieload_kaslr.c) |
| Data Bounce | 2019 | yes | **Implemented**: [databounce.c](../src/components/databounce.c)<br>Intel x86_64 only; requires TSX (RTM). Exploits store-to-load forwarding within a TSX transaction. Works with KPTI enabled or disabled, bare metal and VMs. TSX deprecated by Intel, disabled via microcode on most consumer CPUs since 2019 (TAA mitigation). | [Store-to-Leak Forwarding: Leaking Data on Meltdown-resistant CPUs](https://cpu.fail/store_to_leak_forwarding.pdf) (Michael Schwarz, Claudio Canella, Lukas Giner, Daniel Gruss, 2019)<br>[cc0x1f/store-to-leak-forwarding/data_bounce](https://github.com/cc0x1f/store-to-leak-forwarding-there-and-back-again/tree/master/data_bounce) |
| TAA / TSX Asynchronous Abort (CVE-2019-11135) | 2019 | — | Intel x86_64 only; requires an MDS-vulnerable CPU (pre-Ice Lake) with TSX enabled. A TSX transaction abort triggered asynchronously by the microcode fills the Line Fill Buffer with stale data from other logical cores' recent operations, which can then be sampled via a Flush+Reload channel. Distinct from ZombieLoad (which uses synchronous fault-based LFB sampling) — TAA uses the TSX asynchronous abort mechanism to trigger LFB fill. Shares the same `VERW` mitigation as MDS/ZombieLoad, shipped together in the November 2019 microcode release. TSX disabled via microcode on most consumer CPUs since 2019. | [TSX Asynchronous Abort](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/tsx-async-abort.html) (Intel, 2019)<br>[kernel.org: TSX Async Abort](https://docs.kernel.org/admin-guide/hw-vuln/tsx_async_abort.html) |
| Meltdown | 2018 | — | Fully mitigated by KPTI on all vulnerable CPUs; KPTI enabled by default since 2018. | [Meltdown: Reading Kernel Memory from User Space](https://meltdownattack.com/meltdown.pdf) (Lipp et al., 2018) — [USENIX Security 2018](https://www.usenix.org/conference/usenixsecurity18/presentation/lipp)<br>[IAIK/meltdown](https://github.com/IAIK/meltdown), [paboldin/meltdown-exploit](https://github.com/paboldin/meltdown-exploit) |
| Spectre v1 / v2 | 2018 | — | Heavily mitigated (retpoline, IBRS/eIBRS, eBPF verifier hardening). KASLR break requires eBPF JIT or specific kernel gadgets; eBPF restricted to `CAP_BPF` since Linux 5.8. | [Spectre Attacks: Exploiting Speculative Execution](https://spectreattack.com/spectre.pdf) (Kocher et al., 2018)<br>[Reading privileged memory with a side-channel](https://googleprojectzero.blogspot.com/2018/01/reading-privileged-memory-with-side.html) (Jann Horn, 2018)<br>[speed47/spectre-meltdown-checker](https://github.com/speed47/spectre-meltdown-checker) |
| SPECULOSE | 2018 | — | Equivalent to prefetch-style probing via speculative execution; fully mitigated by KPTI. | [SPECULOSE: Analyzing the Security Implications of Speculative Execution in CPUs](https://arxiv.org/pdf/1801.04084v1.pdf) (Maisuradze & Rossow, 2018) |
| Foreshadow-NG / L1TF (CVE-2018-3620) | 2018 | — | Intel. A terminal fault on a not-present page-table entry lets the core speculatively forward L1 data belonging to the frame the stale entry still points at, so an unprivileged process reads kernel memory through disabled page-table entries. Mitigated in mainline since 2018 by PTE inversion — a different mitigation from KPTI, which does not address it. | [Foreshadow-NG](http://foreshadowattack.eu/foreshadow-NG.pdf) (Weisse et al., 2018)<br>[L1TF](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/l1tf.html) — kernel documentation |
| Prefetch side-channel | 2016 | yes | **Implemented**: [prefetch.c](../src/components/prefetch.c)<br>Intel and AMD x86_64. Requires KPTI to be disabled (kernel auto-disables KPTI on non-Meltdown-vulnerable CPUs: all AMD, Intel Ice Lake+). Does not require kernel-version-specific offsets. Recent AMD microcode (CVE-2021-26318 / AMD-SB-1017) flattens the kernel-text timing differential on bare metal — a flat result there is the mitigation, not a fault; a batched fallback collector recovers it inside VMs (nested paging reintroduces it) and on unpatched microcode, and where neither pass resolves the edge the component reports no signal rather than a false positive. | [Prefetch Side-Channel Attacks: Bypassing SMAP and Kernel ASLR](https://gruss.cc/files/prefetch.pdf) (Daniel Gruss, Clémentine Maurice, Anders Fogh, 2016)<br>[Using Undocumented CPU Behaviour to See into Kernel Mode and Break KASLR in the Process](https://www.blackhat.com/docs/us-16/materials/us-16-Fogh-Using-Undocumented-CPU-Behaviour-To-See-Into-Kernel-Mode-And-Break-KASLR-In-The-Process.pdf) (Anders Fogh, Daniel Gruss, 2016) — [Blackhat USA](https://www.youtube.com/watch?v=Pwq0vv4X7m4)<br>[xairy/kernel-exploits/prefetch-side-channel](https://github.com/xairy/kernel-exploits/tree/master/prefetch-side-channel)<br>[Fetching the KASLR slide with prefetch](https://googleprojectzero.blogspot.com/2022/12/exploiting-CVE-2022-42703-bringing-back-the-stack-attack.html) (Seth Jenkins, 2022) — [prefetch_poc.zip](https://bugs.chromium.org/p/project-zero/issues/detail?id=2351) |
| Prefetch direct-map (`page_offset_base`) | 2016 | yes | **Implemented**: [prefetch_directmap.c](../src/components/prefetch_directmap.c)<br>The same prefetch primitive applied to the direct map (the linear mapping of all physical RAM), whose base `page_offset_base` is randomized independently of kernel text by `CONFIG_RANDOMIZE_MEMORY` on x86_64. Scans the 1 GiB (PUD)-aligned candidate bases and locates the mapped region's left edge, recovering `page_offset_base` — which resolves the virtual↔physical translation (physical leaks then map to virtual addresses and vice versa). Intel and AMD x86_64; 4-level paging only (the 5-level window spans tens of petabytes, too large for a flat scan, so it declines under `la57`). The 1 GiB-huge-page mapping produces a weaker differential than 2 MiB kernel text, so a run that cannot resolve the edge reports a weak/no signal rather than emitting a false base. | [Prefetch Side-Channel Attacks: Bypassing SMAP and Kernel ASLR](https://gruss.cc/files/prefetch.pdf) (Daniel Gruss, Clémentine Maurice, Anders Fogh, 2016) |
| BTB side-channel | 2016 | — | Complex implementation; largely superseded by simpler prefetch / EntryBleed techniques. | [Jump Over ASLR: Attacking Branch Predictors to Bypass ASLR](https://www.cs.ucr.edu/~nael/pubs/micro16.pdf) (Evtyushkin et al., 2016)<br>[felixwilhelm/mario_baslr](https://github.com/felixwilhelm/mario_baslr) |
| DRAMA | 2016 | — | DRAM row-buffer conflict timing reverse-engineers the memory-controller addressing function, then recovers physical-address bits of a target page — read-only and non-destructive (distinct from RAMBleed/rowhammer below, which is a slow destructive write primitive). Combined with the kernel linear map, recovered physical bits of a pinned kernel object constrain the physical text base / `PAGE_OFFSET`. Not implemented. Requires bare metal (a VM guest's physical addresses are decoupled from host DRAM rows), a way to obtain buffers with known physical bits without `pagemap` (THP / contiguous allocation), and per-platform DRAM-geometry reverse-engineering. | [DRAMA: Exploiting DRAM Addressing for Cross-CPU Attacks](https://www.usenix.org/system/files/conference/usenixsecurity16/sec16_paper_pessl.pdf) (Pessl, Gruss, Maurice, Schwarz, Mangard, 2016) — [USENIX Security 2016](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/pessl)<br>[IAIK/drama](https://github.com/IAIK/drama) |
| TSX/RTM abort timing (DrK) | 2016 | — | TSX deprecated by Intel, disabled via microcode on most consumer CPUs since 2019 (TAA mitigation). Redundant with Data Bounce on TSX-capable hardware. | [TSX improves timing attacks against KASLR](http://web.archive.org/web/20141107045306/http://labs.bromium.com/2014/10/27/tsx-improves-timing-attacks-against-kaslr/) (Rafal Wojtczuk, 2014)<br>[DrK: Breaking KASLR with Intel TSX](https://www.blackhat.com/docs/us-16/materials/us-16-Jang-Breaking-Kernel-Address-Space-Layout-Randomization-KASLR-With-Intel-TSX.pdf) (Jang et al., 2016) — [Blackhat USA](https://www.youtube.com/watch?v=rtuXG28g0CU)<br>[vnik5287/kaslr_tsx_bypass](https://github.com/vnik5287/kaslr_tsx_bypass) |
| Double page fault timing | 2013 | — | Precursor to prefetch side-channel; fully mitigated by KPTI (Meltdown patches). Superseded by prefetch / EntryBleed on x86. The TLB-timing half of it was later revived for ARM, where cache-based attacks do not apply — see the TLB-based KASLR break above. | [Practical Timing Side Channel Attacks Against Kernel Space ASLR](https://openwall.info/wiki/_media/archive/TR-HGI-2013-001.pdf) (Hund et al., 2013) |
| SIDT/SGDT IDT/GDT base leak | 2004 | yes | **Implemented**: [sidt.c](../src/components/sidt.c)<br>x86/x86_64. Unprivileged `SIDT` instruction reads IDT register containing kernel pointer. Only works on pre-3.10 kernels where `idt_table` was in kernel BSS. Mitigated by IDT-to-fixmap remapping (v3.10, 2013; predates KASLR v3.14), KPTI (v4.15, 2018), and UMIP hardware (Intel Cannon Lake+ / AMD Zen 2+). Never viable against vanilla KASLR kernels. Originally used for VM detection (Red Pill, 2004); later demonstrated as a KASLR bypass against out-of-tree patches (Hund, 2013). | [KASLR is Dead: Long Live KASLR](https://gruss.cc/files/kaiser.pdf) (Gruss et al., 2017) — Section 2 lists SIDT as a known KASLR bypass<br>[Practical Timing Side Channel Attacks Against Kernel Space ASLR](https://www.ieee-security.org/TC/SP2013/papers/4977a191.pdf) (Hund et al., 2013)<br>[Red Pill](http://web.archive.org/web/20110726182809/http://invisiblethings.org/papers/redpill.html) (Joanna Rutkowska, 2004) |

Note: Several related attacks (LVI, RAMBleed) are omitted from the table
because they are not KASLR bypass techniques. LVI targets SGX enclaves;
RAMBleed is a general memory read primitive (rowhammer-based, hours-slow).

The [extra/check-hardware-vulnerabilities](../extra/check-hardware-vulnerabilities)
script performs rudimentary checks for several known hardware vulnerabilities,
but does not implement these techniques.

See also:

* [google/safeside](https://github.com/google/safeside) — project to understand and mitigate software-observable side-channels (Google)
* [Hardening the Kernel Against Unprivileged Attacks](https://www.cc0x1f.net/publications/thesis.pdf) (Claudio Canella, 2022)
* [Exploiting Microarchitectural Optimizations from Software](https://diglib.tugraz.at/download.php?id=61adc85670183&location=browse) (Moritz Lipp. 2021)
* [transient.fail](https://transient.fail/) — overview of speculative / transient execution attacks (Graz University of Technology, 2020)
* [LVI: Hijacking Transient Execution through Microarchitectural Load Value Injection](https://www.semanticscholar.org/paper/LVI:-Hijacking-Transient-Execution-through-Load-Bulck-Moghimi/5cbf634d4308a30b2cddb4c769056750233ddaf6) (Jo Van Bulck, Daniel Moghimi, Michael Schwarz, Moritz Lipp, Marina Minkin, Daniel Genkin, Yuval Yarom, Berk Sunar, Daniel Gruss, and Frank Piessens, 2020)
* [A Systematic Evaluation of Transient Execution Attacks and Defenses](https://www.cc0x1f.net/publications/transient_sytematization.pdf) (Claudio Canella, Jo Van Bulck, Michael Schwarz, Moritz Lipp, Benjamin von Berg, Philipp Ortner, Frank Piessens, Dmitry Evtyushkin, Daniel Gruss, 2019)
* [RAMBleed: Reading Bits in Memory Without Accessing Them](https://rambleed.com/docs/20190603-rambleed-web.pdf) (Andrew Kwong, Daniel Genkin, Daniel Gruss, Yuval Yarom, 2019) — [google/rowhammer-test](https://github.com/google/rowhammer-test)
* [Micro architecture attacks on KASLR](https://cyber.wtf/2016/10/25/micro-architecture-attacks-on-kasrl/) (Anders Fogh, 2016)

## Syscall and interface leaks

The syscall boundary is the primary channel through which kernel data reaches
userspace, making it a structurally significant source of KASLR bypass
primitives. Several fundamental properties drive this attack surface:

**Uninitialized bytes in copy-to-user paths.** Every syscall that writes
structured data to a user buffer — output parameters, queried state, socket
message payloads, event records, notification packets — is a potential
information channel. Bytes that are never explicitly written (alignment padding
between struct members, trailing bytes in under-filled allocations, fields
skipped on error paths) retain their stale kernel content and cross the trust
boundary as part of the copy. The kernel's ABI stability requirement compounds
this: struct layouts, including their padding holes, cannot be changed without
breaking existing userspace, so a hole that exists in one release persists
indefinitely. The ioctl interface is a concentrated instance of this pattern
(see [ioctl leaks](#ioctl-leaks)), but it applies across all copy-to-user
paths.

**Kernel-pointer-derived values exposed by design.** Many interfaces predate
KASLR or were not designed with pointer exposure in mind and legitimately return
values derived from kernel virtual addresses — event handles, timer IDs, object
references, perf sample instruction pointers. The kernel address is never
directly returned, but the value is a deterministic function of it. Whether
this constitutes a leak depends entirely on the access controls applied —
removing access control, or finding a bypass, converts a by-design interface
into a KASLR oracle.

**Access controls applied at the wrong abstraction level.** A check that guards
a kernel address from unprivileged access is only as strong as the assumption
that the check and the data transfer happen in the same privilege context. When
`kptr_restrict` is enforced at `read()` rather than `open()`, a privileged
process can satisfy the `open()` and hand the descriptor to an unprivileged
reader. When a syscall applies access controls to the calling process's
credentials but not to an intermediate privileged agent acting on its behalf,
the check is bypassed without being subverted.

**Privilege delegation via set-uid executables.** The Unix set-uid mechanism
exists to let unprivileged processes perform specific privileged operations as
a side-effect of legitimate functionality. When that functionality involves
reading a restricted kernel interface, the unprivileged caller can observe the
elevated-privilege result. This is not a vulnerability in the set-uid binary
— it is working as designed — but the composition of set-uid execution with
a `kptr_restrict`-bypass-able interface produces an effective leak primitive.

**Hypervisor and emulator transparency failures.** A virtualization layer that
emulates kernel instructions or system calls must faithfully replicate guest
kernel behavior without exposing host kernel state to guest user processes.
Bugs in the emulation of privilege-transitioning instructions — instructions
that change the CPU privilege level or access a different address space — can
cause the emulator to operate on host kernel memory while the guest believes
it is in user space. The leak is not a kernel vulnerability; the kernel is
never involved. The attack surface exists entirely within the emulation layer.

The following KASLD components exploit syscall and interface leaks:

* [perf_event_open.c](../src/components/perf_event_open.c) — samples kernel instruction pointer addresses via `perf_event_open()`; where modules share the kernel's address window a sample may be a module's, and narrows the likely range only (requires `kernel.perf_event_paranoid < 2`)
* [perf_ksymbol_leak.c](../src/components/perf_ksymbol_leak.c) — BPF JIT / kprobe / ftrace trampoline addresses from `PERF_RECORD_KSYMBOL` records via `perf_event_open()` (requires `kernel.perf_event_paranoid <= 0` or `CAP_PERFMON`)
* [perf_lbr_sampling.c](../src/components/perf_lbr_sampling.c) — kernel branch addresses via Last Branch Record sampling through `perf_event_open()` (requires `kernel.perf_event_paranoid <= 1` or `CAP_PERFMON`)
* [perf_amd_branch_user.c](../src/components/perf_amd_branch_user.c) — kernel `.text` addresses via an AMD branch-record filter bug: a user-only (`PERF_SAMPLE_BRANCH_USER`) request still captures kernel branches, so it leaks even at the default `kernel.perf_event_paranoid=2` when sampling one's own process
* [perf_text_poke_leak.c](../src/components/perf_text_poke_leak.c) — kernel `.text` addresses from `PERF_RECORD_TEXT_POKE` side-band records (live-patch, jump-label, ftrace, and kprobe rewrites); the component forces the patching itself by toggling a refcounted static key (requires `kernel.perf_event_paranoid <= 0` or `CAP_PERFMON`)
* [bpf_verifier_log.c](../src/components/bpf_verifier_log.c) — a kernel heap address (direct-map band) from unmasked pointers in the BPF verifier log (requires `kernel.unprivileged_bpf_disabled=0`, or `CAP_BPF`)
* [bpf_verifier_ksym.c](../src/components/bpf_verifier_ksym.c) — kernel `.text` addresses from `BPF_PSEUDO_BTF_ID` ldimm64 immediates, resolved against BTF from `/sys/kernel/btf/vmlinux`: the verifier writes each symbol's `kallsyms` address into the instruction before any capability gate, and it is read back from the verifier log or, where the log is masked, from the xlated instruction dump returned by `BPF_OBJ_GET_INFO_BY_FD` (requires `kernel.unprivileged_bpf_disabled=0`, or `CAP_BPF`; the xlated dump requires init-ns `CAP_BPF`; verifier log masked in v7.2, xlated dump gated behind `CAP_PERFMON` in v7.4)
* [alsa_seq_ext_ptr.c](../src/components/alsa_seq_ext_ptr.c) — a kernel heap address (direct-map band) from an ALSA sequencer variable-length event echoed back through `/dev/snd/seq` (unprivileged with `audio`-group device access; independent of `kptr_restrict`; present in every kernel in git history, fixed in v7.2)
* [keyring_index_order.c](../src/components/keyring_index_order.c) — the kernel image base from the order `KEYCTL_READ` returns a keyring's key serial numbers in: the associative array holding them indexes each key by an unseeded hash of the key's type pointer, a truncated domain-tag pointer and its description, so the traversal order is a deterministic function of two kernel-image addresses and testing candidate bases against the observed order recovers the one that reproduces it (CVE-2026-99223; unprivileged and independent of `kptr_restrict`; fixed in v7.4)
* [mincore.c](../src/components/mincore.c) — `mincore()` heap page disclosure via uninitialized memory (CVE-2017-16994; patched in v4.15)
* [bcm_msg_head_struct.c](../src/components/bcm_msg_head_struct.c) — CAN BCM `bcm_msg_head` struct uninitialized 4-byte padding hole leaks kernel stack pointer via `recvmsg()` (CVE-2021-34693; patched in v5.13)
* [pppd_kallsyms.c](../src/components/pppd_kallsyms.c) — set-uid-root `pppd` opens `/proc/kallsyms` for its user and reads it as root: at `kptr_restrict=1` the `%pK` check asks for `CAP_SYSLOG` at `read()` time, which `pppd` has, so the symbols are unrestricted; from v3.13 the check also requires the reader's effective ids to equal its real ones
* [qemu_tcg_iret.c](../src/components/qemu_tcg_iret.c) — QEMU TCG `iret` emulation performs the frame read as ring 0, so a ring-3 guest reads an exception handler's return address off the guest kernel's exception stack — a kernel `.text` pointer (patched in QEMU 9.1; not a kernel bug)

## ioctl leaks

`ioctl(2)` is a catch-all syscall that dispatches through `file_operations.unlocked_ioctl`
into subsystem-specific handlers spread across drivers, filesystems, networking,
and IPC. The handler receives a request code (encoding direction, type, number,
and argument size via `_IO`/`_IOR`/`_IOW`/`_IOWR`) and a pointer to a userspace
buffer. The response path — copying data back to userspace — has historically
been a prolific source of kernel info leaks.

Four distinct mechanisms account for most ioctl info leaks:

**Struct padding holes.** C compiler-inserted alignment padding between struct
members is never initialized by assignment or by individual `put_user()` writes.
When the kernel copies a struct wholesale to userspace with `copy_to_user()`,
the padding bytes contain stale stack or heap data. This is the most common
class, covered by CERT C rule DCL39-C. Kernel-wide tools like KMSAN catch new
instances; many historical examples were fixed by inserting explicit `memset()`
before population, or by restructuring the struct to eliminate holes.

**Uninitialized buffer copies.** The handler allocates a buffer with `kmalloc()`,
`__get_free_pages()`, or a stack array, fills only part of it (e.g. because the
actual payload is smaller than the allocation, or because the write callback
leaves a trailing region untouched), then copies the full allocation to userspace.
The unfilled bytes contain stale slab or page allocator data, which frequently
holds kernel pointers from previously freed objects. The nilfs2
`nilfs_ioctl_wrap_copy()` path is a canonical example.

**Stack variable leaks.** The handler declares a struct or scalar on the stack
and passes it to a helper that may return early without initializing all fields
(e.g. on an unsupported index or error branch). The handler then copies the
partially-initialized stack variable back to userspace. KVM `do_get_msr_feature()`
is a canonical example: the `msr.data` field on the stack was never zeroed
before the early return on an unrecognized MSR index.

**Unsanitized kernel pointer values.** Some ioctl commands intentionally return
values derived from kernel virtual addresses — object handles, DMA buffer
identifiers, timer IDs — without applying `kptr_restrict`-equivalent masking.
These are not uninitialized-memory bugs but deliberate design choices later
recognized as leaks.

The ioctl attack surface is wide because:

* Handlers are scattered across hundreds of drivers and subsystems, each with its
  own review history and padding discipline.
* Many ioctls are only exercised on specific hardware or mounted filesystems,
  reducing the chance that automated testing catches the leak.
* The `copy_to_user()` size argument is often computed from the ABI-fixed struct
  size, not from how much was actually written, making it structurally easy to
  under-fill.

The following KASLD components exploit ioctl info leaks:

* [nilfs2_ioctl.c](../src/components/nilfs2_ioctl.c) — `NILFS_IOCTL_GET_SUINFO` copies an uninitialized `__get_free_pages()` buffer; trailing page bytes contain stale kernel data (v2.6.30–v6.3)
* [ioctl_mmio_phys.c](../src/components/ioctl_mmio_phys.c) — physical MMIO base addresses from framebuffer (`FBIOGET_FSCREENINFO`) and serial-device `GET` ioctls, both ungated by capability or `kptr_restrict`
* [mali_timeline.c](../src/components/mali_timeline.c) — kernel virtual addresses from the Arm Mali GPU driver timeline stream on `/dev/mali0` (out-of-tree/third-party driver; CVE-2023-26083, fixed in r43p0+; unaffected by `kptr_restrict`)

See also:

* [DCL39-C. Avoid information leakage when passing a structure across a trust boundary](https://wiki.sei.cmu.edu/confluence/display/c/DCL39-C.+Avoid+information+leakage+when+passing+a+structure+across+a+trust+boundary)
* [Exploiting Uses of Uninitialized Stack Variables in Linux Kernels to Leak Kernel Pointers](https://sefcom.asu.edu/publications/leak-kptr-woot20.pdf) (Haehyun Cho et al., 2020)

## Brute force

Some memory layout properties can be determined by probing the address
space directly, without reading any files or exploiting vulnerabilities.

The following KASLD components use brute-force probing:

* [mmap_brute_vmsplit.c](../src/components/mmap_brute_vmsplit.c) — locates the user/kernel split (`TASK_SIZE`) on 32-bit systems by binary-searching the address space for the lowest page `mmap` refuses, which is `PAGE_OFFSET` (vmsplit) itself on x86_32, 16 MiB below it on arm32, and a lower bound on it elsewhere
* [mmap_riscv64_va_bits.c](../src/components/mmap_riscv64_va_bits.c) — distinguishes the riscv64 paging mode from two `MAP_FIXED` probes: the kernel refuses a mapping at or above `TASK_SIZE`, which is `1 << (VA_BITS - 1)` there, so whether the SV39 and SV48 boundaries are mappable separates all three supported modes. That pins `PAGE_OFFSET` exactly under SV48 and SV57. Under SV39 it gives the range holding the four bases kernels have used

## Weak entropy

The kernel is loaded at an aligned memory address — from a page (4 KiB on
PowerPC32) up to 4 MiB on RISC-V32, depending on the architecture. Where KASLR
is active the positions it can take are spaced at least that far apart and often
further, and on x86 a build option widens that spacing to as much as 16 MiB (see
the `Min alignment` and `Grain` columns in the
[KASLR slots table](kaslr.md#default-text-base-and-kaslr-alignment)).

This limits the number of possible kernel locations to the values in that table.

The slot counts in that table are upper bounds. The kernel's KASLR placement code
enforces `slot + kernel_size ≤ range_end`, so positions near the top of the
randomization region where the image would overflow are never selected. Every
additional grain of kernel image size removes one trailing slot.
On architectures with tight entropy budgets — x86_64 (~504 slots, ~9 bits),
x86_32 (~248 slots, ~8 bits) and RISC-V64 (~512 slots, ~9 bits) — a typical
production kernel reduces the effective slot count by 3–8%. On arm64 (~1073M
slots) and s390 (≥131K slots) the reduction is negligible.

Weaknesses in randomization can decrease entropy, further limiting the possible kernel
locations in memory and making the kernel easier to locate.

### Randomization failure at boot

Beyond the slot-count ceiling, KASLR can fail to apply *any* random
offset at boot. The arm64 and s390 kernels emit a `KASLR disabled` dmesg
line. The result is 0 bits of KASLR slot entropy, with the kernel landing at
the same address on every boot of the same (firmware, kernel build, hardware)
tuple. Known trigger conditions:

| Arch | Trigger | dmesg line |
|---|---|---|
| arm64 | No FDT `/chosen/kaslr-seed` and no `RNDR` instruction. The EFI stub adds the property only where `EFI_RNG_PROTOCOL` gave it random bytes | `KASLR disabled due to lack of seed` |
| arm64 | FDT remap failure during early KASLR init | `KASLR disabled due to FDT remapping failure` |
| s390 | CPU lacks the PRNG (`prng_seed()` failure) | `KASLR disabled: CPU has no PRNG` |
| s390 | Boot stub cannot allocate enough memory to apply the random offset | `KASLR disabled: not enough memory` |
| riscv64 | No FDT `/chosen/kaslr-seed` and no `Zkr` extension, as on arm64 | — |

Where that leaves the kernel depends on the architecture:
- arm64 and riscv64 → the virtual base stays where a deliberate opt-out
  (`nokaslr` / `CONFIG_RANDOMIZE_BASE=n`) leaves it: the link address, on
  arm64 plus the physical load address modulo 2 MiB. Predictable from the
  compile-time linker layout. The physical base is the firmware's or boot
  loader's choice.
- s390 → from v6.10 a position the boot stub picks, not the link-time
  default. Predictable per-host (re-use a previously captured slide), but
  not from compile-time information. Older kernels stay at the default.

KASLD emits a distinct scalar fact for each. The
`dmesg_kaslr_disabled` component classifies each `KASLR disabled` line
by its reason and emits `SF_VIRT_KASLR_DISABLED` +
`SF_PHYS_KASLR_DISABLED` (opt-out — both axes off),
`SF_VIRT_KASLR_DISABLED` + `SF_PHYS_KASLR_RANDOMIZATION_FAILED` (arm64 with no
seed — the virtual base is un-slid) or
`SF_VIRT_KASLR_RANDOMIZATION_FAILED` + `SF_PHYS_KASLR_RANDOMIZATION_FAILED`
(s390 — machinery failed). Only the disabled facts drive the engine's
`virt_kaslr_disabled_pin` and `phys_kaslr_disabled_pin` rules, neither of which
applies to arm64. See
[docs/kaslr.md — KASLR runtime states](kaslr.md#kaslr-runtime-states)
for the full state taxonomy.

Beyond the generic `dmesg_kaslr_disabled` classifier, several components detect
an arch-specific no-seed or nokaslr trigger directly, without relying on the
dmesg line:

* [arm64_no_seed.c](../src/components/arm64_no_seed.c) — a device-tree-booted arm64 system with no `/chosen/kaslr-seed` and a CPU lacking `FEAT_RNG` (RNDR): virtual KASLR is off and the kernel sits at its link address plus the physical load address modulo 2 MiB
* [riscv64_no_seed.c](../src/components/riscv64_no_seed.c) — a riscv64 boot with no `/chosen/kaslr-seed` and a CPU lacking the `zkr` ISA extension: no randomization, kernel at the compile-time default
* [s390_kdump_nokaslr.c](../src/components/s390_kdump_nokaslr.c) — the `elfcorehdr=` cmdline parameter, which forces KASLR off on an s390 kdump crash kernel (detection only; does not leak an address)
* [loongarch_kexec_file_nokaslr.c](../src/components/loongarch_kexec_file_nokaslr.c) — the `kexec_file` cmdline token: KASLR is off on LoongArch, and the kernel runs where the previous kernel loaded it, not at the compile-time default (detection only)

### Slide baseline

A slide is measured from the address the running kernel was *linked* at, which is
what its `vmlinux` and `System.map` state for `_text`. That address belongs to the
target's build, so KASLD reports a slide only where it knows it:

* s390, LoongArch and riscv64 link every kernel that supports KASLR at one
  address. riscv64 defines no physical one, so it has no physical slide.
* x86 links for `LOAD_PHYSICAL_ADDR`, which the setup header in
  `/sys/kernel/boot_params/data`, a `/boot` image or a readable kernel config
  states.
* PowerPC links at `CONFIG_KERNEL_START` and MIPS at an address its board fixes.
  The ELF kernel in `/boot` states either one, under `vmlinux-` or `vmlinuz-` and
  the release. So does a readable kernel config, on MIPS for the Malta and generic
  boards and for crash-dump kernels. 32-bit PowerPC has no physical slide.
* arm64 links where its vmalloc area starts, at an address that varies with the
  address width and has moved between releases. `/proc/meminfo` states the size of
  that area (`VmallocTotal`), and matching it against the known layouts gives the
  address. Kernels before v5.8 are linked a further `TEXT_OFFSET` above it, which
  the `/boot` image header or a readable kernel config states. `/proc/meminfo` can
  be faked inside a container, so this slide is always reported as likely, never
  as proven.

A kernel that was not randomized still has a displacement where something else
moved it: s390 kernels from v6.10 on run at `CONFIG_KERNEL_IMAGE_BASE`, far above
their link address, with KASLR off, and an x86 one runs where the boot loader
placed it in physical memory. JSON states that displacement, and the other
formats show a slide only where KASLR ran.

`layout.virt_image_base_default` is not this address. It is where a kernel of the
default configuration runs without KASLR (`KERNEL_VIRT_TEXT_DEFAULT`), and it is
the same for every target the build analyses. When KASLR randomization failed on
s390 from v6.10 the kernel is at neither: the engine resolves its position from
observable evidence.

See also:

* [Linux KASLR Entropy](https://u1f383.github.io/linux/2025/01/02/linux-kaslr-entropy.html) (u1f383, 2025) — code-level walkthrough of x86_64 ktext slot calculation (`find_random_virt_addr`) and kheap randomization (`kernel_randomize_memory`)
* [Another look at two Linux KASLR patches](https://www.kryptoslogic.com/blog/2020/03/another-look-at-two-linux-kaslr-patches/index.html) (Kryptos Logic, 2020)
* [arm64: efi: kaslr: Fix occasional random alloc (and boot) failure](https://github.com/torvalds/linux/commit/4152433c397697acc4b02c4a10d17d5859c2730d)
* [Defeating KASLR by Doing Nothing at All](https://projectzero.google/2025/11/defeating-kaslr-by-doing-nothing-at-all.html) (Seth Jenkins, 2025) - arm64 linear map is not randomized due to memory hotplug support; Pixel bootloader loads kernel at static physical address, making kernel virtual addresses fully predictable even with KASLR enabled.
* [KASLR in the age of MicroVMs](https://dl.acm.org/doi/10.1145/3492321.3519578) (Holmes, Waterman & Williams, 2022) — microVM monitors such as AWS Firecracker skip the kernel's self-relocation step to cut boot time, which leaves the guest kernel with no KASLR at all; proposes in-monitor KASLR, in which the monitor performs the relocation, to restore randomization cheaply.
* [On Kernel's Safety in the Spectre Era (And KASLR is Formally Dead)](https://dl.acm.org/doi/10.1145/3658644.3670332) (Davoli, Avanzini & Rezk, 2024) — a formal treatment, not a new side-channel: layout randomization is proven a sound defence in the classical model, but no amount of it can restore kernel safety once the attacker has speculative execution and side-channels; safety in the Spectre era must instead come from a separate condition the authors define, which does not rely on randomization at all.

## Patched kernel bugs

There have been many kernel bugs which leaked kernel addresses to unprivileged
users via uninitialized memory, missing pointer sanitization, using kernel
pointers as a basis for "random" strings in userland, and many other weird and
wonderful flaws. These bugs are regularly discovered and patched.

Patched kernel info leak bugs:

  * [https://github.com/torvalds/linux/search?p=1&type=Commits&q=kernel-infoleak](https://github.com/torvalds/linux/search?p=1&type=Commits&q=kernel-infoleak)
  * `git clone https://github.com/torvalds/linux && cd linux && git log | grep 'kernel-infoleak'`

Patched kernel info leak bugs caught by KernelMemorySanitizer (KMSAN):

  * [https://github.com/torvalds/linux/search?p=1&type=Commits&q=BUG: KMSAN: kernel-infoleak](https://github.com/torvalds/linux/search?p=1&type=Commits&q=BUG:%20KMSAN:%20kernel-infoleak)
  * `git clone https://github.com/torvalds/linux && cd linux && git log | grep "BUG: KMSAN: kernel-infoleak"`

Netfilter info leak (CVE-2022-1972):

  * [Yet another bug into Netfilter](https://www.randorisec.fr/yet-another-bug-netfilter/)
    * https://github.com/randorisec/CVE-2022-1972-infoleak-PoC

Remote uninitialized stack variables leaked via Bluetooth:

  * [BadChoice: Stack-Based Information Leak (BleedingTooth)](https://github.com/google/security-research/security/advisories/GHSA-7mh3-gq28-gfrq) (CVE-2020-12352)
  * [Linux Kernel: Infoleak in Bluetooth L2CAP Handling](https://seclists.org/oss-sec/2022/q4/188) (CVE-2022-42895)
  * [Info Leak in the Linux Kernel via Bluetooth](https://seclists.org/oss-sec/2017/q4/357) (CVE-2017-1000410)

Remote kernel pointer leak via IP packet headers (CVE-2019-10639):

  * [From IP ID to Device ID and KASLR Bypass](https://arxiv.org/pdf/1906.10478.pdf)

floppy block driver `show_floppy` kernel function pointer leak (CVE-2018-7273) (requires `floppy` driver and access to `dmesg`).

  * [Linux Kernel < 4.15.4 - 'show_floppy' KASLR Address Leak](https://www.exploit-db.com/exploits/44325) (Gregory Draperi. 2018)
  * https://xorl.wordpress.com/2018/03/18/cve-2018-7273-linux-kernel-floppy-information-leak/

`kernel_waitid` leak (CVE-2017-14954) (affects kernels 4.13-rc1 to 4.13.4):

  * [wait_for_kaslr_to_be_effective.c](https://grsecurity.net/~spender/exploits/wait_for_kaslr_to_be_effective.c) (spender, 2017)
  * https://github.com/salls/kernel-exploits/blob/master/CVE-2017-5123/exploit_no_smap.c (salls, 2017)

`snd_timer_user_read` uninitialized kernel heap memory disclosure (CVE-2017-1000380):

  * [Linux kernel 2.6.0 to 4.12-rc4 infoleak due to a data race in ALSA timer](https://seclists.org/oss-sec/2017/q2/455) (Alexander Potapenko, 2017)
    * [snd_timer_c.bin](https://seclists.org/oss-sec/2017/q2/att-529/snd_timer_c.bin) (Alexander Potapenko, 2017)

Uninitialized kernel heap memory in ELF core dumps (CVE-2020-10732). `fill_thread_core_info()` in `fs/binfmt_elf.c` allocated regset data buffers with `kmalloc()`, which were not fully initialized by regset `get()` callbacks. Several kilobytes of stale kernel heap data (potentially containing kernel pointers) could be written to the core file and read by an unprivileged user. Trivially exploitable by crashing any program:

  * [google/kmsan#76: Uninitialized memory in ELF core dump](https://github.com/google/kmsan/issues/76)
  * [Bug 1831399 - CVE-2020-10732 kernel: uninitialized kernel data leak in userspace coredumps](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2020-10732)
  * [fs/binfmt_elf.c: allocate initialized memory in fill_thread_core_info()](https://github.com/ruscur/linux/commit/a95cdec9fa0c08e6eeb410d461c03af8fd1fef0a) (Alexander Potapenko, 2020)

Uninitialized x86 FPU/xstate data in core dumps. `copy_xstate_to_kernel()` only copied enabled xstate features, leaving gaps between features uninitialized. Stale kernel memory was leaked through the `NT_X86_XSTATE` ELF core dump note:

  * [copy_xstate_to_kernel(): don't leave parts of destination uninitialized](https://github.com/torvalds/linux/commit/9e4636545933131de15e1ecd06733538ae939b2f) (Al Viro, 2020)

RISC-V kernel `gp` register leaked to userland (CVE-2024-35871) (affects kernels 4.15 to 6.8.5). The kernel `__global_pointer$` was exposed via `childregs->gp` in user_mode_helper threads (PID 1, `core_pattern` pipe handlers, etc), observable through `kernel_execve` register state, `ptrace(PTRACE_GETREGSET)`, and `PERF_SAMPLE_REGS_USER`:

  * [riscv: process: Fix kernel gp leakage](https://git.kernel.org/stable/c/d14fa1fcf69db9d070e75f1c4425211fa619dfc8)

PPTP sockets `pptp_bind()` / `pptp_connect()` kernel stack leak (CVE-2015-8569):
  * https://lkml.org/lkml/2015/12/14/252

Exploiting uninitialized stack variables:

  * [Structure holes and information leaks](https://lwn.net/Articles/417989/) (Jonathan Corbet. 2010)
  * [C Structure Padding Initialization](https://interrupt.memfault.com/blog/c-struct-padding-initialization) (Noah Pendleton. 2022)
  * [DCL39-C. Avoid information leakage when passing a structure across a trust boundary - SEI CERT C Coding Standard](https://wiki.sei.cmu.edu/confluence/display/c/DCL39-C.+Avoid+information+leakage+when+passing+a+structure+across+a+trust+boundary)
  * [Exploiting Uses of Uninitialized Stack Variables in Linux Kernels to Leak Kernel Pointers](https://sefcom.asu.edu/publications/leak-kptr-woot20.pdf) (Haehyun Cho, Jinbum Park, Joonwon Kang, Tiffany Bao, Ruoyu Wang, Yan Shoshitaishvili, Adam Doupé, Gail-Joon Ahn. 2020)
    * [Leak kernel pointer by exploiting uninitialized uses in Linux kernel](https://jinb-park.github.io/leak-kptr.html)
    * [jinb-park/leak-kptr](https://github.com/jinb-park/leak-kptr)
    * [compat_get_timex kernel stack pointer leak](https://github.com/jinb-park/leak-kptr/blob/master/exploit/CVE-2018-11508/poc.c) (CVE-2018-11508).
    * [sctp_af_inet kernel pointer leak](https://github.com/jinb-park/leak-kptr/tree/master/exploit/sctp-leak) (CVE-2017-7558) (requires `libsctp-dev`).
    * [rtnl_fill_link_ifmap kernel stack pointer leak](https://github.com/jinb-park/leak-kptr/tree/master/exploit/CVE-2016-4486) (CVE-2016-4486).
    * [snd_timer_user_params kernel stack pointer leak](https://github.com/jinb-park/leak-kptr/tree/master/exploit/CVE-2016-4569) (CVE-2016-4569).

VT console font uninitialized heap leak. `con_font_get()` in `drivers/tty/vt/vt.c` allocated a font data buffer with `kmalloc()` and copied it to userspace without fully initializing it when the font width is not byte-aligned. Stale slab data could be read by any user with access to a virtual terminal (tty group). Affects v6.3 to v6.12:

  * [vt: prevent kernel-infoleak in con_font_get()](https://github.com/torvalds/linux/commit/f956052e00de211b5c9ebaa1958366c23f82ee9e) (2024)

AMD IBS (Instruction-Based Sampling) uninitialized perf stack leak. `perf_ibs_handle_irq()` in `arch/x86/events/amd/ibs.c` did not fully initialize the `struct perf_ibs_data` on-stack buffer before copying it to the perf ring buffer. On AMD CPUs with IBS support, stale kernel stack data (potentially containing kernel pointers) leaked to unprivileged perf readers. Introduced and fixed inside one development cycle: the `Fixes:` ancestor landed in v6.14-rc1 and the fix in v6.14 itself, so no released kernel carries this variant — unlike the register leak below, which shares that ancestor and stayed open for nine releases (AMD CPUs only):

  * [perf/amd/ibs: Prevent leaking sensitive data to userspace](https://github.com/torvalds/linux/commit/50a53b60e141d7e31368a87e222e4dd5597bd4ae) (2025)

AMD IBS kernel register leak via `PERF_SAMPLE_REGS_USER` / `PERF_SAMPLE_REGS_INTR`. IBS captures a sample and raises an NMI, which can be delivered after a privilege change; since IBS reports only the sample RIP, the kernel recorded the general-purpose registers from the NMI's own `pt_regs`, which hold kernel state when the switch happened in between. An unprivileged profiler sampling user code therefore received kernel register values — among them kernel addresses — through either sample type. The same commit that relaxed the IBS privilege filter introduced it, and the fix arrived nine releases later, so it is open on v6.14 through v7.3 — most deployed AMD kernels (AMD CPUs only):

  * [perf/x86: Relax privilege filter restriction on AMD IBS](https://github.com/torvalds/linux/commit/d29e744c71673a71da8f8522799ee02744cad6c9) (2024, introduced)
  * [perf/amd/ibs: Fix kernel address leak via REGS_USER and REGS_INTR](https://github.com/torvalds/linux/commit/b61c12527223423ab66891b2e8131da0d66537c4) (2025, fixed in v7.4)

memfd hugetlb non-zeroed folio leak. `memfd_alloc_folio()` in `mm/memfd.c` allocated hugetlb pool folios for memfds without zeroing, bypassing the page-fault path's normal `folio_zero_user()` call. Folios allocated via `memfd_pin_folios()` (currently only invoked by the `udmabuf` driver's `UDMABUF_CREATE` / `UDMABUF_CREATE_LIST` ioctls) retained whatever the prior hugetlb pool occupant left on them — up to 2 MiB of stale kernel or user data per folio, readable by any process holding the memfd via `mmap()` or `read()`. Requires `vm.nr_hugepages > 0` (root sysctl, common on KVM hosts and DPDK / SPDK servers) and `/dev/udmabuf` RW access (default mode 0600; widened by some compositor / video udev rules). Affects v6.11 to v6.18:

  * [mm/memfd: fix information leak in hugetlb folios](https://github.com/torvalds/linux/commit/de8798965fd0d9a6c47fc2ac57767ec32de12b49) (2025)

## Exploit primitives

Once a vulnerability yields an in-kernel primitive — most often an arbitrary
read, but a constrained or relative read, an out-of-bounds read, a use-after-free
read, or a write repurposed into a read all qualify — KASLR is bypassed as a step
of the exploit rather than through an unprivileged interface leak. Which technique
applies follows from the strength of the primitive, from a narrow over-read at one
end to full arbitrary read/write or code execution at the other.

Exploitation makes two co-equal demands on KASLR, set by the strategy rather than
by any single canonical slide:

  * **Control-flow hijack and fixed-symbol overwrite** need the **image slide**
    (`.text`/`.data` base) — gadget addresses, or the offset to a global such as
    `modprobe_path` or `core_pattern`.
  * **Data-only corruption** — flipping `cred`, page tables, or a `pipe_buffer`,
    which sidesteps CFI/CET/SMEP — needs the **direct-map (`page_offset`) base**,
    the physical↔virtual pivot that makes an arbitrary heap object addressable.

On x86-64 the two bases are decoupled (`RANDOMIZE_MEMORY`), so which one an exploit
needs is set by its strategy. Recovering the image slide is a subtraction —
`slide = leaked_pointer − link_time(symbol)`, checked against the image alignment
(`CONFIG_PHYSICAL_ALIGN`, 2 MiB on x86-64) — while recovering the direct-map base
is an alignment: a leaked heap pointer lies in the linear map, so `page_offset`
follows from rounding it down to the 1 GiB grid. A third strategy needs neither:
corruption that reaches its target relative to an object already held — up to
DirtyPipe-style page-cache overwrites — bypasses KASLR by not requiring any kernel
address.

### Leaking a pointer from a reachable object

A relative, out-of-bounds, or use-after-free read that reaches an adjacent or
reclaimed slab object leaks a pointer; which pointer it targets decides which base
falls out.

**To the image slide**, many heap objects embed pointers with known link-time
values:

  * **Operations tables** — `file_operations`, `tty_operations`, `proto_ops`,
    `seq_operations`, `pipe_buffer->ops` (`anon_pipe_buf_ops`), `sk->sk_prot` and
    similar `*_ops` fields point into `.rodata`/`.data`/`.text`. Reclaiming a freed
    object with one that exposes such a field — the freed `seq_operations` of an
    `open("/proc/…")` file landing in a use-after-free slot is the archetype —
    yields a `.text`/`.data` pointer directly.
  * **Deferred-work callbacks** — `timer_list.function`, `work_struct.func` and
    `rcu_head.func` each park a `.text` pointer in the object while it waits for
    its deferred work to run. `rcu_head` is the most widely reachable of the
    three: it is conventionally the *first* member of an RCU-freed object
    (`user_key_payload`, `bpf_prog_array`, `key_tag`), and `struct callback_head`
    is `{ next; func; }`, so the pointer sits in the allocation's second word and
    is live between `call_rcu()` and the grace period expiring.
  * **List anchors** — a `list_head` in a heap object points at its neighbours,
    and for the member adjacent to the head that neighbour is the *static* head
    itself. The task list is anchored at `init_task.tasks`
    (`init/init_task.c`), so a `task_struct`'s `tasks.next` / `tasks.prev` can be
    `&init_task.tasks` outright — a fixed `.data` symbol from a single read,
    where pointer-chasing below needs a traversal. Any list whose head is a
    global behaves the same way.
  * **Pointer-chasing** — leak any object pointer (a `task_struct`, a namespace),
    then traverse to one whose target is a fixed `.data`/`.bss` symbol (`init_task`,
    `init_cred`, `init_net`, `init_pid_ns`, `init_mm`, `init_ipc_ns`); the
    traversal, not the first read, lands the known symbol.

**To the direct-map base**, the object's own storage is the target: any slab
object's address is a linear-map pointer, so leaking a heap pointer — a list
neighbour, a self-reference, a back-pointer — bounds `page_offset` regardless of
which object it belongs to. This is the data-only pivot: the recovered base makes a
sprayed or target object (`cred`, page-table pages, a `pipe_buffer`) addressable,
then feeds a data-only read/write primitive such as `pipe_buffer.page` AARW.

**To the module, vmalloc and vmemmap bases**, the same reads serve — what decides
which base falls out is where the leaked pointer lands, not which object it came
from:

  * **Module region** — a pointer into a loaded module's text or data: the
    `file_operations` of a module-backed device, or a symbol the module exports.
    Module text is allocated by `execmem_alloc(EXECMEM_MODULE_TEXT)`
    (`kernel/module/main.c`). What such a pointer is worth depends on the
    architecture's module anchor: on x86_64 `MODULES_VADDR` is
    `__START_KERNEL_map + KERNEL_IMAGE_SIZE`, a fixed offset from the image, so
    the pointer bounds the text base as well; on arm64 the band tracks the image
    and gives a two-sided bound; where the band is a fixed range it bounds only
    itself.
  * **vmalloc region** — a kernel stack pointer is the readiest source: under
    `CONFIG_VMAP_STACK` stacks come from `__vmalloc_node()` (`kernel/fork.c`), so
    a saved stack address, a `task_struct.stack`, or a pointer to any kernel
    local bounds `vmalloc_base`. BPF JIT allocations land in the same region.
  * **vmemmap region** — any `struct page *`. `pipe_buffer.page` is the archetype
    (it is the structure's first member), and `skb` fragments or a page-table
    object's `struct page` serve identically. Because the array is indexed by
    PFN, a `struct page *` whose PFN is also known yields the base outright
    rather than a bound.

The `msg_msg` structure is the usual delivery vehicle for either: corrupting its
`m_ts` length or `next` pointer turns a one-shot overflow into a controlled
over-read into an adjacent object. A write primitive discloses nothing by itself,
but the same bug's write is frequently what builds the read.

Leaking a kernel pointer from a reachable object (`msg_msg` and related objects):

  * [Four Bytes of Power: Exploiting CVE-2021-26708 in the Linux kernel | Alexander Popov](https://a13xp0p0v.github.io/2021/02/09/CVE-2021-26708.html)
  * [CVE-2021-22555: Turning \x00\x00 into 10000$ | security-research](https://google.github.io/security-research/pocs/linux/cve-2021-22555/writeup.html)
  * [Exploiting CVE-2021-43267 - Haxxin](https://haxx.in/posts/pwning-tipc/)
  * [Will's Root: pbctf 2021 Nightclub Writeup: More Fun with Linux Kernel Heap Notes!](https://www.willsroot.io/2021/10/pbctf-2021-nightclub-writeup-more-fun.html)
  * [Will's Root: corCTF 2021 Fire of Salvation Writeup: Utilizing msg_msg Objects for Arbitrary Read and Arbitrary Write in the Linux Kernel](https://www.willsroot.io/2021/08/corctf-2021-fire-of-salvation-writeup.html)
  * [[corCTF 2021] Wall Of Perdition: Utilizing msg_msg Objects For Arbitrary Read And Arbitrary Write In The Linux Kernel](https://syst3mfailure.io/wall-of-perdition)
  * [[CVE-2021-42008] Exploiting A 16-Year-Old Vulnerability In The Linux 6pack Driver](https://syst3mfailure.io/sixpack-slab-out-of-bounds)
  * [CVE-2022-0185: Linux kernel slab out-of-bounds write: exploit and writeup](https://www.openwall.com/lists/oss-security/2022/01/25/14) — partial-overwrite of `msg_msg.m_ts` extends the read to leak `init_ipc_ns` via a sprayed `shm_file_data`
  * [Linux Kernel Exploit (CVE-2022-32250) with mqueue](https://theori.io/blog/linux-kernel-exploit-cve-2022-32250-with-mqueue) (Frontier Squad, Theori, 2022) — the `rcu_head.func` leak in use: a `user_key_payload` groomed below the UAF chunk, read out via `do_mq_timedreceive`
  * [Abusing RCU callbacks with a Use-After-Free read to defeat KASLR](https://anatomic.rip/abusing_rcu_callbacks_to_defeat_kaslr/) — the same primitive stated in the general case
  * [\[CVE-2022-1786\] A Journey To The Dawn | kylebot's Blog](https://blog.kylebot.net/2022/10/16/CVE-2022-1786/) — `timerfd_ctx` list pointers and armed-timer `.text` callbacks
  * [HTB UNI CTF 2021: Steam Driver Kernel Pwnable](https://www.hackthebox.com/blog/uni-ctf-writeup-steam-driver) — `msg_msg` user-copy KASLR rebase
  * [Escaping the Google kCTF Container with a Data-Only Exploit](https://h0mbre.github.io/kCTF_Data_Only_Exploit/) (h0mbre) — `init_task`/`cred` traversal, data-only
  * [pipe_buffer exploitation experiments](https://a13xp0p0v.github.io/2026/04/20/pipe-buffer-experiments.html) (Alexander Popov, 2026) — data-only `pipe_buffer.page` AARW; the direct-map pivot a recovered base feeds

### Reading a fixed, KASLR-invariant structure

A true arbitrary read — one that dereferences an attacker-chosen absolute address
— can target a structure mapped at a fixed, KASLR-independent address whose
contents are slid kernel-text pointers, sidestepping the object grooming above.
The interrupt descriptor table is the canonical target: on x86-64 a read-only IDT
alias is mapped at the constant address `0xfffffe0000000000` (`CPU_ENTRY_AREA_RO_IDT`,
equal to `CPU_ENTRY_AREA_BASE` and unmoved by KASLR), while each gate still holds
the runtime address of its handler.

A 16-byte gate splits the 64-bit handler across `offset_low` (bits 0–15),
`offset_middle` (16–31) and `offset_high` (32–63). Because the image slide is
2 MiB-aligned, the low 21 bits of every handler are invariant and the top half is
the canonical `0xffffffff…` window, so the only unknown bits — the slide entropy —
sit in `offset_middle`; a single 32-bit read across that field reconstructs the
handler, and subtracting the link-time symbol (gate 0 → `asm_exc_divide_error`)
yields the slide. This is the memory-disclosure successor to the unprivileged
`SIDT`/`SGDT` instruction leak (see [Side-channels](#side-channels)), which read
the IDT/GDT *base*: the fixed read-only alias and UMIP defeat the instruction, but
neither touches the gate *contents*, so an arbitrary read recovers the slide even
where `SIDT` is blocked.

  * [SIMPLE IS BETTER: Kernel Information Leak with Unprivileged Instructions (SIDT, SGDT) on x86](http://hypervsir.blogspot.com/2014/10/kernel-information-leak-with.html)
  * [make cpu-entry-area great again — kqx](https://kqx.io/post/sp0/) — fixed IDT mapping and `cea_offset` randomization
  * [SCTPhantom (CVE-2026-64564)](https://matrix.tencent.com/en/2026/08/06/sctphantom-CVE-2026-64564) — IDT gate 0 read from a repeatable 4-byte kernel read, bypassing UMIP

### Resolving symbols from an in-kernel vantage

The strongest primitives — arbitrary read/write from kernel context, or kernel
code execution — make recovery direct rather than inferential: an attacker inside
the kernel can read the compiled `kallsyms` tables, read a `.text` pointer from a
CPU register (`rdmsr MSR_LSTAR` returns `entry_SYSCALL_64`), walk page tables from
`CR3`, or read descriptor-table and segment state from ring 0. The task shifts from
defeating KASLR to resolving symbol addresses under restrictions such as
`kptr_restrict`.

Leaking kernel addresses using privileged arbitrary read (or write) in kernel space:

  * [kptr_restrict – Finding kernel symbols for shell code](https://ryiron.wordpress.com/2013/09/05/kptr_restrict-finding-kernel-symbols-for-shell-code/) (ryiron, 2013)
  * CVE-2017-18344: Exploiting an arbitrary-read vulnerability in the Linux kernel timer subsystem (xairy, 2017):
    * https://www.openwall.com/lists/oss-security/2018/08/09/6
    * https://xairy.io/articles/cve-2017-18344
    * [xairy/kernel-exploits/CVE-2017-18344](https://github.com/xairy/kernel-exploits/tree/master/CVE-2017-18344)

### Corruption without a leak

KASLR need not be recovered at all when the corruption reaches its target without a
kernel address — the leak-free end of data-only exploitation:

  * **Partial pointer overwrite** — the slide is a multiple of the
    architecture's KASLR granule, so the low bits of every already-slid kernel
    pointer are KASLR-invariant, and overwriting only the low byte(s) of an
    existing pointer retargets it within that granule (a nearby object or
    gadget) with no base knowledge. How many bits are invariant is
    per-architecture, and it bounds how wide the overwrite may be: 21 bits on
    x86_64, x86_32 and riscv64 (2 MiB), 16 on arm64, loongarch64 and MIPS
    (64 KiB), 14 on s390 and ppc32 (16 KiB). A one-byte overwrite stays inside
    the granule everywhere; a two-byte one exactly reaches the arm64, loongarch64
    and MIPS limit, and on s390 and ppc32 already touches bits the slide moves.
  * **Relative writes** — overwriting a field at a known offset inside an object
    already held: a use-after-free-reclaimed `cred`, a neighbouring slab object.
  * **Content-only overwrites** — DirtyPipe (CVE-2022-0847) rewrites read-only
    page-cache contents through an uninitialized `pipe_buffer.flags`, corrupting a
    file (a setuid binary, `/etc/passwd`) with no kernel pointer whatsoever;
    CVE-2026-31431 ("Copy Fail") reaches the page cache the same way through
    `algif_aead` / `AF_ALG` and `splice()`.
  * **Page-level use-after-free** — reclaiming a freed *physical page* as a
    different object type (PageJack / Page-UAF) corrupts the overlapping structure
    data-only.

Writeups and targets:

  * [The Dirty Pipe Vulnerability (CVE-2022-0847)](https://dirtypipe.cm4all.com/) (Max Kellermann, 2022) — content-only page-cache overwrite, no KASLR required
  * [CVE-2026-31431 "Copy Fail"](https://www.sysdig.com/blog/cve-2026-31431-copy-fail-linux-kernel-flaw-lets-local-users-gain-root-in-seconds) (2026) — `algif_aead`/`AF_ALG` + `splice()` 4-byte page-cache write corrupts a setuid binary for root, no KASLR required (fix reverts commit `72548b093ee3`)
  * [Beyond Control: Exploring Novel File System Objects for Data-Only Attacks on Linux Systems](https://arxiv.org/abs/2401.17618) (2024) — systematic study of data-only file-subsystem targets, many exploitable without a KASLR bypass
  * [Page-UAF / PageJack (Black Hat USA 2024)](https://github.com/Lotuhu/Page-UAF) — page-level UAF PoCs (CVE-2021-22555, CVE-2022-0185, CVE-2022-0995, CVE-2023-5345); almost none require bypassing KASLR
  * [Exploit Methods/Function pointer overwrite - Linux Kernel Security Subsystem](https://kernsec.org/wiki/index.php/Exploit_Methods/Function_pointer_overwrite) — where `.text`/fops/descriptor-table pointers live

### Probing candidate bases

With no leaked pointer to read directly, the base can still be found by *probing*
the aligned candidates — the architecture's KASLR granule sets both the grid and
how many there are, from 2 MiB on x86_64 down to 16 KiB on s390 and ppc32. A
survivable arbitrary read can scan them for the kernel's mapped contents, or —
where nothing can be read back — an observable non-fatal side effect can
distinguish a mapped from an unmapped address. A wrong
guess that panics is single-shot, so a purely fatal primitive cannot be
brute-forced this way, unlike the userland [Brute force](#brute-force) case.

  * [Overwriting the modprobe_path](https://ian.nl/blog/overwrite-modprobe-path) (ian.nl) — recovers the slide by scanning 2 MiB-aligned bases with an arbitrary read, then overwrites `modprobe_path`
  * [BlindSide](https://www.vusec.net/projects/blindside/) (Göktaş et al., 2020) — speculative crash suppression removes the single-shot limit: probes that would panic architecturally are executed speculatively, so a memory-write primitive alone derandomizes the kernel, and fine-grained randomization and execute-only text fall with it ([paper](https://download.vusec.net/papers/blindside_ccs20.pdf))

## See also

  * [xairy/linux-kernel-exploitation](https://github.com/xairy/linux-kernel-exploitation) — curated Linux kernel exploitation reference collection
  * [Kernel Address Space Layout Randomization (KASLR)](https://breaking-bits.gitbook.io/breaking-bits/exploit-development/linux-kernel-exploit-development/kernel-address-space-layout-randomization-kalsr) — exploit-development walkthrough
  * [Exploiting a Linux Kernel Infoleak to bypass Linux kASLR](https://marcograss.github.io/security/linux/2016/01/24/exploiting-infoleak-linux-kaslr-bypass.html) (Marco Grassi, 2016)
