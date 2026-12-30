<p align="center">
 <img src="logo.png" alt="KASLD logo generated with Copilot (cropped)"/>
</p>

<p align="center">
  <img src="https://github.com/bcoles/kasld/actions/workflows/build.yml/badge.svg" alt="Build Status"/>
  <img src="https://github.com/bcoles/kasld/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"/>
  <img src="https://img.shields.io/badge/platform-Linux-informational" alt="Platform: Linux"/>
  <img src="https://img.shields.io/badge/arch-x86%20%C2%B7%20ARM%20%C2%B7%20MIPS%20%C2%B7%20PPC%20%C2%B7%20RISC--V%20%C2%B7%20LoongArch%20%C2%B7%20s390-blue" alt="Architectures"/>
  <img src="https://img.shields.io/badge/C-C99-blue.svg" alt="C99"/>
  <img src="https://img.shields.io/github/v/release/bcoles/kasld" alt="Release"/>
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"/>
</p>

KASLD recovers the Linux kernel's virtual and physical memory layout —
primarily the kernel text base — from a local process. What it can recover
is a function of that process's vantage: its privileges and capabilities,
the system's configuration, and any container confinement. It recovers the
base outright where a leak or side channel allows, and otherwise narrows it
to the smallest set of placements the available evidence supports.

The inference engine fuses evidence from dozens of independent techniques
with the architecture's known invariants, narrowing the kernel's placement
to a residual window — reported as the number of surviving *slots* (the
placements KASLR could have chosen) and the bits of entropy they represent:
an upper bound on the protection KASLR retains from this vantage,
not a guarantee the base is beyond an attacker's reach (see
[docs/limitations.md](docs/limitations.md)).

Full recovery is often impossible on a hardened target — one where no
direct kernel-text leak survives and the side channels its architecture
and CPU expose are closed — but the constraint set is rarely empty. On
architectures without KASLR, the engine locates the bootloader-chosen
load address.

Supports:

* x86 (i386+, amd64)
* ARM (armv6, armv7, armv8, aarch64)
* MIPS (mipsbe, mipsel, mips64, mips64el)
* PowerPC (ppc, ppcle, ppc64, ppc64le)
* RISC-V (riscv32, riscv64)
* LoongArch (loongarch64)
* s390

## Quick start

Prebuilt static binaries are attached to every
[release](https://github.com/bcoles/kasld/releases/latest) — one tarball per
published architecture, so the target needs no compiler and no runtime
libraries. Download `kasld-<version>-<arch>.tar.gz` for the target's
architecture together with its `.sha256`, then:

```sh
sha256sum -c kasld-*.tar.gz.sha256
tar xzf kasld-*.tar.gz
cd kasld-*/ && ./kasld
```

To build from source instead:

```sh
sudo apt install libc-dev make gcc binutils git
git clone https://github.com/bcoles/kasld
cd kasld
make
./build/<arch>/kasld
```

The `kasld` binary carries every component, so deploying it to a target system
is copying one file:

```
build/<arch>/
  kasld              <- the whole tool; run this
  components/        <- the same techniques as standalone binaries
```

The component binaries support two uses: one technique can be run on its own,
and `KASLD_COMPONENT_DIR` runs a directory of them in place of the built-in
set. They are not installed and nothing looks for them.

A hardened configuration (`kernel.dmesg_restrict=1`, `kernel.kptr_restrict=1`,
`kernel.perf_event_paranoid=2` or higher, `kernel.unprivileged_bpf_disabled=1`,
and `%pK` pointer hashing) narrows the filesystem-oracle path, but is only one
axis of the vantage: side-channel, weak-entropy, and capability-granted
techniques are independent of these sysctls. For testing, the
[extra/weaken-kernel-hardening](extra/weaken-kernel-hardening) script can
temporarily relax these settings (requires root).

## Example output

The default text mode prints an answer-first overview:

```
KASLD 0.5.1-dev  --  Kernel Address Space Layout Derandomization
Target: x86_64 / 7.0.0

Running 109 of 112 components (3 experimental skipped; use -x to enable)...
[####################] 100%  109/109  34.5s

Kernel image base: 0xffffffffa8c00000  (likely)

  Quantity             Certainty   Window                                   Candidates        Grain
  -------------------  ----------  ---------------------------------------  ----------------  -----
  Virtual Image Base   guaranteed  0xffffffff81000000 - 0xffffffffbc800000        477 of 477  2 MiB
  Virtual Image Base   likely      0xffffffffa8c00000 slide +0x27c00000                    1  2 MiB
  Physical Image Base  guaranteed           0x1000000 -        0x33c800000    5,715 of 6,081  2 MiB
  Physical Image Base  likely               0x1000000 -         0x29886400               325  2 MiB
  Direct Map Base      guaranteed  0xffff880000000000 - 0xffffa4aa80000000  29,355 of 29,355  1 GiB
  Vmalloc Base         guaranteed  0xffff898000000000 - 0xffffd6d580000000  79,191 of 79,191  1 GiB
  Vmemmap Base         guaranteed  0xffffa98040000000 - 0xfffffd0000000000  85,504 of 85,504  1 GiB
  Module Region Base   guaranteed  0xffffffffc0000000 - 0xffffffffc0400000    1,025 of 1,025  4 KiB
  Paging Level         guaranteed  48                                                 1 of 2  -

  Note: physical and virtual text randomize independently

  Note: 2 sub-ranges excluded from the windows above; the counts
        already reflect them (-v lists the ranges).

Evidence  (1 finding, 2 components)
  Region             Position  Address             Sources
  -----------------  --------  ------------------  -------
  virt kernel image  base      0xffffffffa8c00000        2

[-v: detailed results, memory map, system info]  [-H: hardening assessment]
```

The `Certainty` column separates two different claims about the same
quantity. A **guaranteed** row is proven: the true value lies inside that
window. A **likely** row is the single best estimate the evidence supports —
always a subset of the guaranteed window, and it may be wrong, because it
draws on signals below the soundness floor such as timing side channels. A
result worth acting on directly is a `guaranteed` row narrowed to one
candidate; a `likely` value is a lead to confirm, not a fact to rely on.

`-v` adds the full verbose readout (banner, system-config block,
per-component logs, KASLR analysis, memory-layout maps). `-j` emits
machine-readable JSON — the complete structured view, always including
the per-component records and the hardening assessment. `-1` emits a
single shell-pipeable line. `-m` formats for issue trackers. `-H`
appends the hardening assessment to the text/markdown reports.

See [docs/usage.md](docs/usage.md) for the full CLI, output-mode
details, explain mode, and hardening assessment.

## Vantage

What KASLD can recover depends on the running process's *vantage* — not a
single privilege level, but the combination of three independent things:

* **Privileges, groups, and capabilities** — an unprivileged uid, membership
  in a group such as `adm` (which grants the kernel logs under `/var/log/`),
  a container task holding an extra capability, or root. These do not form a
  single ladder, because filesystem permissions gate each source
  independently: a container granted `CAP_SYS_RAWIO` is init-namespace root
  for that check and can read `/proc/kcore` — a leak an ordinary user cannot
  reach — while distributions differ over whether a file such as
  `/boot/System.map` is world-readable at all.
* **System configuration** — `kptr_restrict`, `dmesg_restrict`,
  `perf_event_paranoid`, unprivileged BPF, kernel lockdown. Configuration is
  independent of privilege: root cannot read `/proc/kallsyms` under
  `kptr_restrict=2`, while a relaxed sysctl or unprivileged BPF can hand a
  plain user a leak that a hardened system would deny.
* **Confinement** — a namespace or seccomp sandbox that masks `/proc`
  oracles or blocks syscalls, narrowing what any privilege level observes.

The three axes gate each leak source independently — so more privilege is not a
superset of less: configuration can deny a source to root, and side channels
bypass the sysctls entirely. [docs/usage.md](docs/usage.md#vantage) has a
leak-source-by-gate matrix showing which axis controls each source.

KASLD assumes few privileges by default and opportunistically uses whatever
the vantage grants. The reported *guaranteed* window never depends on
privilege: elevated access or a weak configuration can widen what is
attempted, never the sound layout the evidence proves. The verbose (`-v`),
JSON (`-j`), and Markdown (`-m`) outputs report the detected vantage —
container, confinement, readable oracles, and the capability-gated leaks
reachable from the current capabilities.

## FAQ

**Why does the output show a window and a slot count instead of an address?**

A window is the result. The base is pinned outright only where a leak or side
channel hands it over; otherwise the guaranteed window is what the evidence
proves, and the true base lies inside it. The slot count is the number of
placements KASLR could still have chosen. A `likely` row beneath it is the best
single estimate and may be wrong: only a `guaranteed` row narrowed to one
candidate is a fact to act on.

**Nothing was recovered. Does that mean KASLR is intact?**

No. KASLD is sound but not complete: a negative result means its implemented
techniques did not succeed on this host, from this vantage, in this moment — not
that the base is out of reach. Exit status `1` is that case and is not an error;
only `2` means no scan happened.
[docs/limitations.md](docs/limitations.md) covers the asymmetry.

**Why do two runs on the same host report different windows?**

Timing side channels are probabilistic: load, frequency scaling, an SMT
neighbour or an interrupt can suppress a signal a quieter run surfaces. Several
sources are transient — a log line scrolls out of the kernel ring buffer, a
module is not loaded, a device is absent. Every guaranteed window contains the
true base; its width depends on which sources were readable and which signals
surfaced.

**KASLD reports KASLR as off. Is that a bug?**

Not necessarily. Not every supported architecture and configuration randomizes,
`nokaslr` on the kernel command line disables it, and a boot that found no
entropy source can fail to randomize with the feature compiled in. The report
separates the three states (`disabled`, `unsupported`, `randomization_failed`).
Where nothing randomized, the engine locates the bootloader-chosen load address
instead.

**Is root required?**

No. KASLD assumes few privileges by default and uses whatever the vantage
grants. Root widens what is attempted, never what is guaranteed, and measures a
different threat model: for the posture an unprivileged attacker sees, run it
unprivileged. [Vantage](#vantage) covers the three axes.

**Can one technique be compiled and run on its own?**

Yes. Every component in `src/components/` is a complete program and compiles on
its own. `prefetch` is the most common case:

```sh
cc -o prefetch src/components/prefetch.c -I src -static
./prefetch
```

A standalone run has no engine behind it: the tagged line it prints is one piece
of raw evidence, with nothing to bound, corroborate or reject it, and a
`conf=timing` result is a lead rather than a measurement.
[docs/usage.md](docs/usage.md#building-one-component-on-its-own) covers the
output, the exit codes, and the components that want an extra flag.

**Can a host be analysed without running `kasld` on it?**

Yes. `extra/collect` freezes a host's KASLR-relevant state into a portable
bundle, `extra/prepare-bundle` turns it into a sysroot, and `KASLD_SYSROOT`
points a run at that tree. The result describes the tree that was read rather
than the kernel underneath it, which matters for a bundle assembled elsewhere.

**Is it safe to run on a production host, and will it be noticed?**

It is non-destructive and time-bounded: no destructive brute force, and each
component is killed at its timeout. It is also loud by design — one run starts
over a hundred short-lived children that touch nearly every KASLR-relevant
sensitive interface within seconds, and there is no stealth mode.
[docs/footprint.md](docs/footprint.md) gives the behavioural signature.

**Which kernel versions are supported?**

Linux 4.4 and later. For a distribution kernel, this means the mainline release
it is based on. KASLD may run on an older kernel, but it is not tested there,
and a guaranteed window may exclude the true base.

There is no version gate. Distributions backport, so a version string orders
nothing — an Ubuntu 6.8 kernel is not newer than a mainline 6.2 one — and no
decision is taken from one. What a run recovers follows from the facts observed
on the target.

## Documentation

New to KASLD? Read in order: [docs/kaslr.md](docs/kaslr.md) (what KASLR is and
what it randomizes) → [docs/architecture.md → A leak from end to
end](docs/architecture.md#a-leak-from-end-to-end) (how KASLD turns one leak into
an answer) → [docs/limitations.md](docs/limitations.md) (what a result does and
does not prove) → [CONTRIBUTING.md](CONTRIBUTING.md) (add a leak component or
inference rule). The table below indexes the docs by topic.

| Topic | Document |
|---|---|
| KASLR primer | [docs/kaslr.md](docs/kaslr.md) — per-arch KASLR history, default text base, vmsplit, FG-KASLR |
| Usage & CLI | [docs/usage.md](docs/usage.md) — CLI, output modes, explain mode, hardening assessment |
| Interpreting results | [docs/limitations.md](docs/limitations.md) — what a negative or partial result means: sound-but-not-complete, and why a failure is not a security guarantee |
| Bypass techniques | [docs/bypass-techniques.md](docs/bypass-techniques.md) — filesystem leaks, side-channels, syscall / ioctl leaks, weak entropy, patched CVEs, arbitrary read |
| Exploitation | [docs/exploitation.md](docs/exploitation.md) — where KASLR-defeat fits in an exploit, control-flow vs data-only, pwntools template, `ksymoff` |
| Footprint & detection | [docs/footprint.md](docs/footprint.md) — what a run looks like on a monitored host: the behavioural signature to detect it, and the operator's OPSEC cost; loud by design |
| Utilities | [extra/README.md](extra/README.md) — the `extra/` helper scripts (capture/replay, soundness validation, posture-diff, `ksymoff`) and how they combine |
| Architecture & internals | [docs/architecture.md](docs/architecture.md) — the inference engine, data-flow seams, tagged-line protocol, cross-region derivation |
| Soundness | [docs/soundness.md](docs/soundness.md) — what the reported window guarantees, as formal properties: the lattice each quantity denotes, the obligation on a rule, truth containment, the confidence floor, the termination bound |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) — writing a component or rule, emitter API, exit codes, metadata |
| JSON schema | [docs/kasld.schema.json](docs/kasld.schema.json) — the `-j` document as a JSON Schema: validate an ingested snapshot against it, or generate types from it. `schema_version` and its compatibility rule are in [docs/usage.md](docs/usage.md#json--j) |
| Testing & CI | [docs/testing.md](docs/testing.md) — host tests, replay fixtures, cross-arch under qemu-user, coverage |
| Reproducibility | [docs/reproducibility.md](docs/reproducibility.md) — independent verification: on the local kernel, live across architectures, or over the captured corpus |
| Release notes | [CHANGELOG.md](CHANGELOG.md) — what changed per release, including every `schema_version` move and each guaranteed window that moved with it |

## Building

A compiler which supports the `_GNU_SOURCE` macro is required due to
use of non-portable code (`MAP_ANONYMOUS`, `getline()`, `popen()`, …).

```
make               # build kasld + the standalone components
make run           # build and run
make test          # build and run unit tests
make cross         # cross-compile for all supported architectures
make install       # install to /usr/local (PREFIX=/usr/local)
make install-strip # install, then strip the installed binaries
make installcheck  # smoke-test the installed bin/kasld
make uninstall     # remove installed files
make clean         # remove build output (keeps the zlib from make cross-deps)
make distclean     # remove the whole build directory
make print-deps    # list build dependencies (libs + per-component flags)
make help          # show all targets and options
```

`COMPONENTS` restricts a build to the components matching a glob, so a target
that can only ever run a handful of techniques ships only those. Patterns name
components and are comma- or space-separated, in the same form the `--skip` flag
takes; a pattern matching nothing stops the build rather than silently
narrowing it. Unset, every component is built.

```
make cross COMPONENTS='dmesg_*,sysfs_devicetree_*,devicetree_facts,proc_*'
```

Components are most of the binary's size, so a selection is the lever for a
small rootfs — and it cuts the build in proportion, which is the larger saving
across the cross sweep's twenty-three targets.

Like `CC`, the selection belongs to the invocation rather than to the tree: an
`install` or `install-strip` run without it rebuilds and installs everything, so
pass it to those too.

```
make install-strip COMPONENTS='dmesg_*,proc_*' DESTDIR=/staging PREFIX=/usr
```

`make print-deps` reports the required toolchain, the two optional libraries
(`pthread`, `zlib`) with their auto-detection result for the current compiler,
and the per-component compile/link flag exceptions — enough to populate a
distribution package's control file without reading the Makefile's probe logic.

`make installcheck` runs the installed `bin/kasld` and confirms the components it
carries run and their metadata survived packaging — a post-install smoke test
using the same `PREFIX`/`DESTDIR` as `make install`, so it also works against a
`DESTDIR` staging root in package CI.

`make install` also installs `man1` manual pages for `kasld` and `ksymoff` to
`<prefix>/share/man/man1/`, so `man kasld` and `man ksymoff` work after install.

KASLD can be cross-compiled with `make` by specifying the appropriate
compiler (`CC`). Static linking is applied automatically when cross-compiling:

```
make CC=aarch64-linux-musl-gcc
```

Build all supported cross-compilation targets (toolchains must be in `PATH`):

```
make cross
```

## License

KASLD is MIT licensed (see [LICENSE](LICENSE)). Some leak components adapt
third-party proof-of-concept code or implement a technique first published by
others; each such file credits its original author and source in its header,
and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists each with its license
or reuse basis (upstream license, author permission, or technique/reproducer
material reimplemented here).

## Citing KASLD

KASLD is MIT licensed — attribution is not required for use, but a citation or
link is appreciated wherever it is referenced in research, tooling, exploits, or
writing:

> **KASLD: Kernel Address Space Layout Derandomization**, Brendan Coles,
> https://github.com/bcoles/kasld

BibTeX:

```bibtex
@software{kasld,
  title   = {KASLD: Kernel Address Space Layout Derandomization},
  author  = {Coles, Brendan},
  url     = {https://github.com/bcoles/kasld},
  version = {0.5.0},
  year    = {2026}
}
```

GitHub also shows a *"Cite this repository"* button from
[CITATION.cff](CITATION.cff). For an unreleased build from `master`, cite the
specific commit and the date accessed — e.g. `bcoles/kasld@<commit>`
(accessed YYYY-MM-DD) — since `-dev` version strings are not unique to a single
commit.
