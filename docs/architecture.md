# KASLD Architecture

KASLD's architecture is a simple contract: each **component** is a small program
that probes one data source and prints tagged lines to stdout. The build picks up
every component source and links it into `kasld`, and the **orchestrator** runs
each component as a process of its own and post-processes what it prints — no
registration, no Makefile changes. The **inference engine** runs after
collection, narrowing kernel-layout quantities from the merged observations and
reporting each value with its provenance.

![KASLD system architecture as eight parts and the data that passes between them, in the order of a run. Orchestration, down the left side, starts each numbered step. First acquisition reads the environment, then finds the components. Execution runs the components, one leak technique each in a process of its own, reads the lines they print and logs how each ended. It hands each line to acquisition's other half, capture, which parses it into a record, merges the records that agree and counts what it discards. The model turns the records into evidence, passes that to the engine and takes estimates back, then builds one report from the resolutions, the outcomes, the records, the discards and the environment. Render draws that report. Vocabulary, along the bottom, is the names and types every layer shares](diagrams/architecture.svg)

Every source file and header belongs to one of these parts, and may use only
the ones its own is allowed to: the engine never reaches outward, and a renderer
reads the report and nothing behind it. `tests/check-layers` states which file is
in which and what each may use, and `make lint` fails where one reaches further.
Elsewhere in this document, *orchestrator* means the whole of the parent process
around the engine, wherever the difference between its parts does not matter.

Where that diagram shows the parts, this one shows what travels between them —
the struct each layer owns, its fields, and the call that converts one into the
next:

![Data structures by layer: six structs cross a layer boundary. A component emits text on stdout, so no struct crosses the process boundary; acquisition parses each address record into struct result (type, region, name, lo, hi, sample, set_mask, pos, conf, origins, method_set); engine_build_evidence() gathers those into struct evidence_set (obs, verdicts, coverings), whose struct observation carries value_kind, type, region, name, pos, conf and origins, with value_kind selecting whether lo/hi/sample, scalar_fact, or c_quantity and c_op are live; rules read evidence and estimates and emit struct constraint (q, op, value, value2, conf, origin) or a verdict invalidating an observation; meet and narrow apply those to struct estimate (kind, lo, hi, stride, stride_offset, lo_binding, hi_binding, lo_conf, hi_conf), one per quantity, which only ever narrows; and kasld_report_build() turns the resolved estimates into the report model, a struct kasld_report (quantities, posture, facts, components, discards, map) whose struct kasld_report_quantity entries each carry a guaranteed and a likely window, for the renderer. Confidence travels the whole way, and estimate's lo_conf and hi_conf record which trust level set each edge](diagrams/struct-layers.svg)

This document is the conceptual reference for how KASLD works. For the actionable
mechanics of adding a component or rule, see
[CONTRIBUTING.md](../CONTRIBUTING.md); for the CLI, see
[usage.md](usage.md); for KASLR itself, see [kaslr.md](kaslr.md).

## Table of Contents

- [A leak from end to end](#a-leak-from-end-to-end)
- [Components and the orchestrator](#components-and-the-orchestrator)
  - [Component model](#component-model)
  - [Phases](#phases)
- [The inference engine](#the-inference-engine)
  - [Three layers](#three-layers)
  - [A constraint feeding the next pass](#a-constraint-feeding-the-next-pass)
  - [Soundness, monotonicity, and termination](#soundness-monotonicity-and-termination)
  - [Estimate narrowing and the store-vs-read seam](#estimate-narrowing-and-the-store-vs-read-seam)
  - [Design invariants: seams in the data flow](#design-invariants-seams-in-the-data-flow)
- [Two-window resolution: guaranteed and likely](#two-window-resolution-guaranteed-and-likely)
- [The tagged-line protocol](#the-tagged-line-protocol)
- [Coverings vs observations](#coverings-vs-observations)
- [Cross-region derivation](#cross-region-derivation)
  - [Component-level derivation](#component-level-derivation)
  - [Inference-time derivation](#inference-time-derivation)
  - [Coupled vs decoupled architectures](#coupled-vs-decoupled-architectures)
- [KASLR runtime states](#kaslr-runtime-states)
- [Kernel version detection](#kernel-version-detection)
- [Glossary](#glossary)

---

## A leak from end to end

One concrete example, traced through every stage, to make the rest of this
document legible. It uses a classic leak: the `free_reserved_area()` kernel-log
message that pre-v4.10 kernels printed when freeing init memory. Upstream dropped
the addresses from that message in v4.10 — it still reports how much memory was
freed, and no longer where it was — so the leak appears here for clarity, not
because it still fires on a current kernel — but every stage after the first is leak-agnostic, so a live
leak on a modern kernel (`perf_event_open`, a side-channel probe, …) travels the
identical path. Only the front-end component differs.

**1. The source** — a kernel log line, read from the syslog ring buffer via
`klogctl()`:

```
Freeing unused kernel memory: 1476K (ffffffff81f41000 - ffffffff820b2000)
```

**2. The component** (`dmesg_free_reserved_area`; the same leak is illustrated
by the minimal component in [CONTRIBUTING → Minimal
component](../CONTRIBUTING.md#minimal-component)) finds the line, parses the
start address, recognises it as an address inside the kernel image, and prints
one tagged line to stdout:

```
V kernel_image pos=interior conf=parsed sample=0xffffffff81f41000
```

`V` = virtual; `kernel_image` = the region; `pos=interior` = a point somewhere
inside it, exact position unknown; `conf=parsed` = read from a structured source.
The component knows nothing about the engine — it just prints this line. See
[the tagged-line protocol](#the-tagged-line-protocol).

**3. The orchestrator** reads that line from the component's stdout, stamps it
with the component's identity (`origin`), and — once every component has finished
— bridges all collected lines into the engine's *evidence set* (the pool of
collected facts the engine reasons over), where each line becomes an
*observation*.

**4. A rule consumes it.** A *rule* is a pure function that reads the evidence and
emits bounds; the engine re-runs every rule until nothing narrows further (a
*fixpoint*). On one of those passes `range_from_interior` reads the observation
and reasons that the image base (`_text`) cannot sit *above* an address known to
be inside the image. It emits a single constraint:

```
Q_VIRT_IMAGE_BASE  <=  0xffffffff81f41000      (C_UPPER_BOUND, conf=parsed)
```

That is the honest contribution of one interior leak: a *ceiling*, not an exact
answer. A `pos=base` witness instead — `_stext` from `/proc/kallsyms`, say —
would pin the value outright via `text_pin_from_observation`. Most leaks bound
rather than pin, and bounds compose.

**5. The engine narrows.** The *estimate* for `Q_VIRT_IMAGE_BASE` — the running
range of values the image base could still take — began at its *honest top*, the
widest window the architecture allows (here the full x86_64 KASLR text range).
Meeting the new upper bound lowers its ceiling; on the same passes other rules
raise the floor (DRAM bounds) and the 2 MiB slot grid is applied.
With only this one leak the result is still a window — several slots wide:

```
  Quantity            Certainty   Window                                   Candidates  Grain
  ------------------  ----------  ---------------------------------------  ----------  --------
  Virtual Image Base  guaranteed  0xffffffff81000000 - 0xffffffff81e00000    8 of 512  >= 2 MiB
```

A second observation — a `_stext` base witness, a DRAM floor, or the
image-size gap (`image_size_text_data_gap`) — meets with this ceiling and
collapses the window toward a single slot. See
[Estimate narrowing](#estimate-narrowing-and-the-store-vs-read-seam).

**6. The renderer** reports the resolved estimate with its provenance — the
narrowed window above, or, once the constraints collapse to one slot, the pinned
base and its slide:

```
  Quantity            Certainty   Window                              Candidates  Grain
  ------------------  ----------  ----------------------------------  ----------  --------
  Virtual Image Base  guaranteed  0xffffffff81e00000 slide +0xe00000    1 of 512  >= 2 MiB
```

That is the whole path: a log line becomes an observation, a rule turns it into a
bound, the engine narrows a quantity, the renderer prints it. Every component
plugs in at stage 2; every rule at stage 4; nothing between them changes.

---

## Components and the orchestrator

### Component model

Every component is linked into `kasld`, which runs each of them as an isolated
child process:

1. `fork()` + `execve()` of the `kasld` binary itself, with
   `--run-component <name>`, so the component runs in its own process group.
   `--run-component` is the orchestrator's protocol with its own child, not a
   way to select what runs: it is internal and may change. Selection is
   `--skip` and `--experimental`. `KASLD_COMPONENT_DIR` names a directory of
   component binaries to execute instead of the built-in set, which is how a
   technique built on its own, or a third-party one, is run.
2. stdout and stderr are merged into a single pipe back to the orchestrator
3. The orchestrator reads lines from the pipe, capturing tagged lines as
   results and (in verbose mode) printing all output
4. A per-component timeout (default: 30 seconds, configurable via
   `--timeout`) kills the component and its children if it does not exit
   in time
5. The exit code signals the component's relationship with its data
   source (see [Exit code convention](../CONTRIBUTING.md#exit-code-convention)).
   Tagged lines emitted before exit (or timeout) are always captured.

This model means a component that segfaults, hangs, or exits with an error
does not affect other components or the orchestrator.

Tagged lines are parsed into structured records (type, region, position,
confidence, bounds, sample), validated against the region's expected
virtual address space, and merged across components by
`(type, region, name)`. Components do not need to align addresses or
validate ranges — they emit via the intent-revealing helpers and the
orchestrator handles parsing, merging, bound tightening, and consensus.

### Phases

Components run in two phases:

| Phase | Purpose | Assignment |
|---|---|---|
| **Inference** | All non-probing components | `KASLD_META` declares `phase:inference` (default when `phase:` is omitted) |
| **Probing** | Side-channels, timing attacks, brute-force | `KASLD_META` declares `phase:probing` — e.g. `prefetch`, `entrybleed`, `databounce` |

Inference-phase components run in a fixed-width worker pool (default: nproc
threads). These components only *collect* — the results are merged once both
phases have finished, and all inference happens afterward, over the merged
records, so worker scheduling and component order have no effect on the
result. The probing phase runs after all inference components, unconditionally.
Components that cannot run on the current system (KASLR disabled, lockdown,
access denied) return `KASLD_EXIT_NOPERM` or `KASLD_EXIT_UNAVAILABLE` and are
recorded as such in the component log.

New components default to the inference phase when `phase:` is omitted from
`KASLD_META()`. Probing-phase membership requires `phase:probing` there — no
other registration needed. The worker count, experimental
gating, and skip patterns are operational flags documented in
[usage.md](usage.md).

---

## The inference engine

After the orchestrator has collected and merged all component results, it runs a
single layered evidential engine (compiled into the orchestrator binary) to
resolve the layout. There is one inference path — no plugin system, no phase
loop.

![The inference engine as a monotone fixpoint: observations feed rules, rules emit constraints, estimates narrow, repeated until stable](diagrams/engine-dataflow.svg)

### Three layers

- **Observations** — the evidence set, in three kinds: address results; *scalar
  system facts* (kernel image size, MemTotal, physical-address bits, …); and
  *direct constraints*, an inequality bound on a named quantity that a component
  computed but cannot state as a located address. A `perf` sample taken below
  `_text` is the worked case: it bounds the text base from below while being no
  address in the text region. Because a constraint is not an address, the anchor
  rules — which gate on the address kind — never read one, so a sub-`_text`
  bound cannot be misread as a text anchor.
- **Rules** (`../src/rules/*.c`) — dozens of pure functions that read the evidence and
  the current estimates and emit *constraints* (`>=`, `<=`, `=`, alignment,
  membership, exclusion) or *verdicts* (invalidate a result) on the quantities.
  A rule does no I/O and has no side effects, so soundness is provable in
  isolation and rule order doesn't matter.
- **Estimates** — each quantity (virtual/physical text base, `PAGE_OFFSET`,
  `vmalloc`/`vmemmap` base, KASLR alignment, VA bits) starts at its honest
  compile-time bound and only ever narrows.

The resolver re-runs every rule to a fixpoint, so a constraint one rule derives
(e.g. a tightened `PAGE_OFFSET`) feeds the next pass automatically. The resolved
estimates then drive the reported summary, slot counts, and entropy. Every rule
is listed once in `../src/engine_rules.c`, the single registry shared by the
orchestrator and the test suite.

### A constraint feeding the next pass

The fixpoint earns its keep when one quantity's estimate is *input* to another
rule. A worked example on x86_64, where the `vmalloc` base floor depends on the
direct-map base (`Q_PAGE_OFFSET`):

**Pass 1** — `page_offset_from_landmark` reads an observation of the direct-map
base itself, such as the one `proc_kcore` takes from the segment headers of
`/proc/kcore`, and resolves `Q_PAGE_OFFSET` to it:

```
Q_PAGE_OFFSET    full VAS window  ->  0xffff8a0000000000
Q_VMALLOC_BASE   weak floor, computed from the still-wide PAGE_OFFSET edge
```

**Pass 2** — `x86_64_vmalloc_base_bound` now reads the tightened `Q_PAGE_OFFSET`
plus `max_pfn` (the direct-map span, from physical memory size) and raises the
`vmalloc` floor to `PAGE_OFFSET + directmap_span + PUD_SIZE`:

```
Q_VMALLOC_BASE   >= 0xffff8a0000000000 + 0x10000000000 + 0x40000000
                 =  0xffff8b0040000000      (C_LOWER_BOUND, conf=inferred)
```

**Pass 3** — every rule re-runs; nothing narrows further, so the engine stops.

The tight `vmalloc` floor could not have been computed in pass 1: its rule reads
`est[Q_PAGE_OFFSET]`, which stayed the full window for the whole of that pass.
Every rule in a pass reads the estimates as they stood when the pass began, so
rule order within a pass is irrelevant: the `vmalloc` rule derives its weak
bound from the wide `PAGE_OFFSET` whether it runs before or after
`page_offset_from_landmark`, and re-emits the tight one on the next pass.
Because estimates only narrow, re-emission can never undo progress.

### Soundness, monotonicity, and termination

Three properties make that fixpoint well-defined and the result trustworthy:

- **Monotonicity.** Each constraint meets (intersects) into the estimate, so
  applying one can only ever narrow it — never widen it, and never depend on the
  order constraints arrive in. That is why rule order is irrelevant. The
  qualifier is the resolver's conflict handling: it accepts constraints
  strongest-first and skips any that would empty the estimate, so where the
  evidence contradicts itself, *which* constraints end up applied depends on
  what else is present. While every rule holds to its obligation below, no
  contradiction can arise and the resolved estimate is the meet of the whole
  set.
- **Termination.** The resolver re-runs all rules until a pass changes nothing,
  with a hard pass cap (`ENGINE_MAX_PASSES`) as a backstop. It terminates
  because resolution is a pure function of the constraint set, and that set is
  append-only with duplicate claims dropped on arrival: a pass that adds no new
  constraint reproduces the previous estimate exactly and exits, so every
  further pass must grow a store of fixed capacity. Termination is therefore
  *structural* — it rests on the shape of the loop rather than on the estimates
  descending, and so does not depend on any rule being well-behaved.
- **Soundness.** The single invariant is that the true value must never leave the
  estimate. Because each rule is a pure function (no I/O, no shared state), this
  is checkable in isolation: a rule is sound iff every constraint it emits holds
  under *every* still-possible configuration (paging level, endianness,
  unresolved Kconfig), read against *any* already-narrowed estimate that still
  contains the truth. An unsound rule can only over-narrow — risking exclusion
  of the truth — it can never make the fixpoint oscillate or hang. Rule
  soundness is exercised by the engine test suite and the replay corpus, with a
  guard that rejects unreviewed self-referential constraints.

So "soundness is provable in isolation" above means exactly this: termination and
monotonicity are guaranteed by the engine's structure, leaving each rule with a
single, locally-checkable obligation — *do not exclude the truth*.

[soundness.md](soundness.md) states the three as formal properties: the
concretisation each lattice denotes, the obligation carried by the meet, the
bottom test, an observation and a rule, and the theorems those compose into —
truth containment, the floor separation behind the two windows, and the
termination bound.

### Estimate narrowing and the store-vs-read seam

Each quantity starts at the widest value its architecture could produce — its
*honest top* — and every constraint narrows it. Rules raise floors
(`C_LOWER_BOUND`), lower ceilings (`C_UPPER_BOUND`), snap to alignment
(`C_AT_LEAST_ALIGN`), pin a value (`C_EQUALS`), or carve out a forbidden
sub-range (`C_EXCLUDE`). Because every step is a subset of the one before, the
soundness obligation above falls on each constraint individually: narrow toward
the truth, never past it.

![A quantity narrowing on an address axis as each constraint applies, then the convex-hull store versus the hole-carving read](diagrams/estimate-narrowing.svg)

There is one subtlety worth calling out. The stored estimate for an interval
quantity is a **convex hull**: a single `[lo, hi]` interval, trimmed only at its
ends. An interior `C_EXCLUDE` hole is not representable in that single interval,
so it is **not** persisted in storage — it is carved at *read* time by the
`quantity_ranges()` / `quantity_slots()` accessors, and multiple holes compose
there. The consequence: what the engine stores (one end-trimmed interval) is
deliberately not what consumers read (the interval minus its holes). Any code
that reads the raw stored interval instead of going through the accessors will
see a value with its holes filled back in.

### Design invariants: seams in the data flow

KASLD's correctness rests on a handful of boundaries — *seams* — where data
changes representation, trust, or ownership, each held by one invariant:

![Seven seams in the KASLD data flow, each annotated with the invariant that holds it](diagrams/seams.svg)

The load-bearing ones:

| seam | invariant |
|---|---|
| wire | a component's `origin` is filled by the orchestrator, never trusted from the wire |
| bridge | `engine_build_evidence()` is the only crossing into the engine, which never sees raw I/O |
| monotone | estimates only narrow, proven per-rule |
| store-vs-read | as described above |
| report model | every resolved value the output prints comes from the report model, built from the estimates in one place; a second copy can disagree with the first |

---

## Two-window resolution: guaranteed and likely

Historically a leak pinned the kernel base outright. Those leaks are now rare, so
the engine usually bounds the base rather than locating it — and reports how
firmly. It resolves two windows. The **guaranteed** window is resolved at a *sound
floor* (`CONF_INFERRED`): only observations and constraints at or above the floor
are in scope, so it rests purely on proven signals. The **likely** window is the
same resolution with *every* signal admitted (floor `CONF_BRUTE`), including the
sub-floor ones — timing side-channels, fingerprint heuristics, best-guess
defaults. Both windows nest on the address axis — likely inside guaranteed inside
the honest arch window — and the confidence floor decides which signals may build
each:

![Two-window resolution: an address axis with the likely window nested inside the guaranteed window inside the honest arch window and the true base marked inside them, alongside the confidence ladder split by the sound floor CONF_INFERRED into facts that shape the guaranteed window and guesses that refine the likely window only](diagrams/two-window-resolution.svg)

Confidence (`parsed > derived > inferred > heuristic > timing > brute`) is a
*trust* ordering, and the floor turns it into a policy. A **fact** — a value
derived from an observation — is emitted at or above `CONF_INFERRED` and shapes
the guaranteed window; a **guess** — a bootloader convention, a standard-config
default, a timing estimate — is emitted at `CONF_HEURISTIC` or below and refines
the likely window only. This is how a common-case default informs the result
without hard-coding it: the default is a speculative refinement that can never
exclude a legitimate non-default layout.

Three invariants hold the split together:

- **Guaranteed contains the truth.** The floored run reads only at-or-above-floor
  inputs, so every constraint it applies rests on proven signals; the per-rule
  soundness obligation (never narrow past the truth) then guarantees the window.
- **A sub-floor signal never moves the guaranteed window.** Below-floor
  observations are out of scope in the floored run, so a wrong timing guess or a
  broken heuristic can shrink *likely* toward the wrong slot but cannot touch
  guaranteed. The safety is structural, not a property of any rule being careful.
- **Likely is a subset of guaranteed.** The speculative window is intersected with
  the guaranteed one at the report boundary, so it is always a refinement of it,
  never a contradiction.

Confidence propagates so the floor cannot be evaded transitively: a constraint
derived from another quantity's resolved edge is capped at that edge's trust (the
lesser of the rule's own grade and the input edge's `lo_conf` / `hi_conf`), so a
chain of derivations rooted in a guess stays sub-floor and cannot surface in the
guaranteed window. The renderer owns the vocabulary — `guaranteed` for the
sound window and `likely` for the other, in both the readout's Certainty column
and the JSON (see [Output modes](usage.md#output-modes)).

The same guarantee holds across the caller's vantage. A richer vantage — extra
capabilities, a relaxed sysctl, an unmasked `/proc` — adds observations and can
widen what the engine attempts, but the guaranteed window is a function of the
evidence in hand, never of the privilege that gathered it: an assumed or elevated
capability cannot narrow the sound window, only a sound observation can. An input
a namespace can forge (a container's virtualized `MemTotal`, say) is admitted to
the guaranteed window only where forging it cannot move that window; otherwise it
is capped at the speculative one.

Both windows are **build-agnostic**: the engine never assumes which kernel image
it is looking at, and never trusts a version string or fingerprint to pin a base,
so it reports the widest window that is *sound* (guaranteed) and, beneath it, the
widest that is *plausible* (likely), across every configuration the architecture
admits.

Each rule works the same way — it extracts only the build-agnostic content
of a leak: the relationship that holds on *any* build (this pointer lies in region
Y; this value is at least the region base). A leak often carries more: on one
specific kernel it sits a fixed, known number of bytes from its region (or from
`_text`), enough to pin the quantity. That offset shifts from build to build,
though, so a rule that used it would be wrong on every other build — it is
deliberately left out, and the window is reported instead. The window is therefore
the tightest answer a build-agnostic tool can give.

On a known target it could in
principle be narrowed further, even to a single base, from that build's own fixed
offsets — but that is reasoning done externally, by hand, against KASLD's output:
the engine has no mechanism to take a build-specific offset as input, applies
none, and none is planned. ("likely" is not that mechanism — it is still KASLD's
own signals applied *without* assuming a build.)

## The tagged-line protocol

Components communicate results to the orchestrator via tagged lines on stdout:

```
<type> <region>[:<name>] pos=<pos> conf=<conf> [lo=<hex>] [hi=<hex>|sz=<hex>] [sample=<hex>]
```

![Field-by-field anatomy of a tagged result line, the field vocabulary, and the six emitter outputs](diagrams/wire-line-anatomy.svg)

| Field | Format | Description |
|---|---|---|
| `type` | Single char: `P` or `V` | `P` = physical, `V` = virtual |
| `region` | Wire name from the `kasld_region` enum (snake_case) | What kind of kernel memory is at the address — closed vocabulary; see [Regions](../CONTRIBUTING.md#regions) |
| `name` | Optional, after the first `:` | The specific instance, when known (kernel symbol, ACPI OEM ID, module name, PCI BDF). Names may legitimately contain `:` (e.g. PCI BDF `0000:00:14.0`); the split is on the first `:` only |
| `pos` | `base` / `top` / `interior` / `extent` / `unknown` | What the address keys represent within the region. `base` requires `lo`, `top` requires `hi`, `interior` requires `sample`, `extent` requires both `lo` and `hi`. `unknown` requires at least one of the address keys. |
| `conf` | `parsed` / `derived` / `inferred` / `heuristic` / `timing` / `brute` | How reliable the source is. Strict trust ordering — see [Confidence](../CONTRIBUTING.md#confidence). |
| `lo` / `hi` | `0x`-prefixed hex | Inclusive extent bounds. Either may be absent. |
| `sz` | `0x`-prefixed hex | Mutually exclusive with `hi`. Parser normalizes to `hi = lo + sz - 1`. Rejected on overflow or `sz == 0`. |
| `sample` | `0x`-prefixed hex | A representative interior point. |

A bounded extent is emitted as `pos=base` carrying both `lo` and `hi`; there is
no literal `pos=range` token on the wire. `pos=extent` is reserved for one member
of a *complete, single-source covering* of a region — a whole RAM map — whose
value lives in the gaps between extents (see [Coverings](#coverings-vs-observations)
below). Example emissions:

```
P initrd pos=base conf=parsed lo=0x33000000 hi=0x333fffff
V kernel_image:commit_creds pos=interior conf=parsed sample=0xffffffff81234000
P ram pos=top conf=parsed hi=0x100000000
V vmalloc pos=interior conf=heuristic sample=0xffffc90000123456
P ram pos=extent conf=parsed lo=0x100000 hi=0x7fedffff
```

Address records begin with `P` or `V`; three further tagged kinds share the
channel — `S` (a scalar system fact, via `kasld_emit_scalar()`), `C` (a direct
constraint on a named quantity, via `kasld_emit_constraint()`), and `R` (a
component *disposition*: why it produced no tagged result, via the disposition
emitters). Their grammars, which a `--verbose` run prints alongside the address
records:

```
S <fact> conf=<c> value=0x<hex>
C <quantity> {>=|<=} conf=<c> value=0x<hex>
R cat=<category> [gate=<token>] [msg="<text>"]
```

`<fact>` is an `SF_*` name and `<quantity>` a `Q_*` one, both without the
prefix. The operator is `>=` or `<=` and nothing else: the channel carries inequality
bounds alone, and `kasld_emit_constraint()` refuses any other operator rather
than emitting it, an exact value belonging to the positional emitters or the
scalar channel. `<category>` is the disposition vocabulary below, and `gate`
names the control a `mitigation` tripped on. Any other line is a diagnostic and ignored, so components can print
freely. A component may emit zero, one, or multiple tagged lines, and it never
writes the format by hand — it calls one of the emitter helpers (see
[Emitter API](../CONTRIBUTING.md#emitter-api)), which produce the correct shape
and reject malformed inputs at the source.

A record is one line of at most 511 characters, ended by its newline. A line
without one, because the component crashed or was killed while writing it, is
never read as a record, and neither is any part of a longer line: a hex value cut
short is still a hex value. Either is counted as discarded where it begins like a
record.

---

## Coverings vs observations

Most tagged lines are **observations**: independent witnesses of a point or a
bound (`pos=base`/`top`/`interior`/`unknown`). Two observations of the same
`(type, region, name)` *corroborate* — the orchestrator's merge pass collapses
them into one record, intersecting bounds and unioning provenance. What each
component stated is kept beside the merged set: the hardening advisor's question
of what a run would show without a component is answered by merging the records
of the others afresh.

A `pos=extent` line is different in kind. It is one member of a **complete,
single-source covering** of a region — a whole RAM map, where every E820 /
device-tree `/memory` / online hotplug extent is emitted and the kernel-relevant
value is in the **gaps between** extents (a gap is known non-RAM, so the image
cannot start there). A covering is therefore:

- **Not corroboratable, never merged.** Two sources' maps must not be mixed: a
  runtime-offlined block is RAM in the boot E820 but a hole in a hotplug view, so
  unioning would melt a real gap or synthesize a false one. Each map is
  independently complete for its own substrate.
- **Routed out-of-band.** The orchestrator sends `pos=extent` records to a
  dedicated `coverings[]` store on the evidence set, **bypassing the merge**, and
  marks each with the one component it came from. The map rules
  (`ram_map_phys_exclude`, `ram_map_image_conflict`, `ram_map_nonram_conflict`)
  read `coverings[]`; the first two take each map by itself, because a gap is a
  property of one map and mixing two sources' gaps is unsound.
  `ram_map_nonram_conflict` tests membership rather than gaps, so any one extent
  suffices and no grouping applies. No other rule sees them.

The wire marker `pos=extent` is the whole contract — there is no per-component
allowlist. Because a *partial* map would carve false gaps, only whole-map sources
may emit it, enforced by `tests/check-extent-callers`.

---

## Cross-region derivation

The kernel address space contains distinct regions (text, modules, direct map,
initrd, RAM landmarks, …) at different addresses. On some architectures these
are at fixed offsets from each other (coupled), so a leak from one region can
derive addresses in another. KASLD exploits this at two levels: components can
emit derived results directly, and engine rules narrow bounds and synthesize new
derived records during the fixpoint loop after collecting all leaked results.

### Component-level derivation

Components that leak a physical address can convert it to a direct-map virtual
address using `phys_to_directmap_virt(p)`, guarded by
`#ifdef phys_to_directmap_virt` so the derivation is compiled out on arm32 and
riscv32, whose linear map starts where the image was loaded, and wherever
`PAGE_OFFSET` is not fixed at build (`PAGE_OFFSET_KNOWN_AT_BUILD`): the 64-bit
arches that randomize or independently offset the direct-map base (x86_64 under
`CONFIG_RANDOMIZE_MEMORY`, arm64, riscv64, s390), and the 32-bit arches whose
`PAGE_OFFSET` follows a configurable VMSPLIT (arm32, ppc32, x86_32). The component emits two records — one `PHYS`, one `VIRT` — both
with the same `(region, name)`. The merge pass keeps them as separate records
(different `type`).

### Inference-time derivation

Engine rules read the merged records and tighten the quantity estimates
(virtual/physical text base, `PAGE_OFFSET`, etc.), emitting constraints when a
derivation is sound. Estimates only ever narrow, never widen.

Key rules for cross-region derivation:

- **`phys_virt_synth`** — pairs a `VIRT/REGION_DIRECTMAP` leak with a matching
  `PHYS` DRAM leak that the same component stated, to compute
  `PAGE_OFFSET = V - P`. One pair may cross two objects, so it moves the likely
  window only; two pairs of separate addresses that agree reach the guaranteed
  one. On riscv64 the result must also be a base
  that kernels anchoring the map at DRAM use, since older ones anchor it at the
  load address and would come out 2 MiB low.
- **`randomize_memory_page_offset`** (x86_64 only) — derives
  `virt_page_offset` (the randomized direct-map start under
  `CONFIG_RANDOMIZE_MEMORY`) from the lowest `VIRT/REGION_DIRECTMAP` leak and
  the lowest `PHYS/REGION_RAM` base, with a 1 GiB alignment check. Likely window
  only: nothing shows the two are the same page.
- **`directmap_page_offset_bounds`** — bounds `PAGE_OFFSET` from a
  `VIRT/REGION_DIRECTMAP` leak: `PAGE_OFFSET <= V_min`, and
  `PAGE_OFFSET >= V_min - phys_span`. The lower bound is not derived on arm64,
  where the kernel can displace the map in either direction.
- **`kernel_image_phys_bound`** — uses `PHYS/REGION_KERNEL_BSS` witnesses (which
  sit past `_sdata`) to tighten the upper bound on `Q_PHYS_IMAGE_BASE`.
- **`dram_floor_bound`** — bounds `Q_PHYS_IMAGE_BASE` from below, by where RAM
  begins (the lowest `PHYS/REGION_RAM` base) and by the lowest page any memory
  zone spans (`/proc/zoneinfo`).
- **`x86_64_phys_floor_from_dma_zone`** — bounds `Q_PHYS_IMAGE_BASE` from below
  at 16 MiB, where the kernel has kept too few pages for itself under that
  address (`/proc/zoneinfo`) for its image to be there. It holds for any kind of
  boot.
- **`dram_ceiling`** — bounds the virtual text base from above, by the highest
  physical RAM address, where the image sits in the linear map.
- **`text_cluster_filter`** — drops outlier `VIRT/REGION_KERNEL_TEXT` candidates
  that disagree with the cluster median by more than a slot threshold.
- **`initrd_phys_exclude`** — emits a `C_EXCLUDE` constraint carving `PHYS`
  kernel-image candidates that fall inside a reserved interval (e.g. the initrd)
  out of `Q_PHYS_IMAGE_BASE`.
- **`ram_map_image_conflict`** (x86 only) — emits a `V_INVALID` verdict against
  `PHYS` kernel-image addresses that a System RAM map leaves out of RAM. Any
  whole map will do, whichever component read it.
- **`ram_map_nonram_conflict`** — the mirror of the above: a `PHYS` observation
  whose region asserts the address is *not* System RAM (an MMIO or PCI window,
  persistent memory, an ACPI region) is contradicted outright when a System RAM
  extent contains it, and is invalidated. Regions forbidden for the other
  reason — a reservation carved out of RAM, such as crashkernel or SWIOTLB — sit
  inside RAM by construction and are deliberately not tested.
- **`kaslr_randomized_conflict`** — emits a `V_INVALID` verdict against a claim
  that KASLR is off where the x86 boot stub recorded that it randomized the
  kernel (`SF_KASLR_RANDOMIZED`), if the record is at least as trusted. The pin
  such a claim licenses would exclude the true base. The reported state follows
  the same ruling. A configuration on disk that the record contradicts does not
  get this far: it describes another build, so `kasld_open_boot_config()` passes
  over the whole file and tries the next path.
- **`phys_reservation_exclude`** — carves the band whose image would overlap a
  region the kernel image provably cannot occupy. "Provably" rests on one of
  two arguments, which `phys_kernel_forbidden_reason()` keeps apart because
  they make opposite predictions about System RAM: a region that is never RAM
  (MMIO, PCI, persistent memory, ACPI), or one reserved out of free memblock
  *after* the image was placed (crashkernel, SWIOTLB). DRAM set aside at an
  address the device-tree blob or a driver chose satisfies neither — a
  `/reserved-memory` node's `reg` is merged silently by `memblock_reserve()`
  when it overlaps the image, and a buffer allocated after `free_initmem()` can
  sit in the `__init` pages returned to the page allocator, inside the very
  span the exclusion subtracts. Those carry `dram_carveout`, which bounds DRAM
  and claims nothing about where the image is not. What keeps the reserved
  class is what the allocator refuses: crashkernel reaches
  `memblock_phys_alloc_range()` even for `crashkernel=size@offset`, SWIOTLB is
  a plain memblock allocation, and CMA's `cma_fixed_reserve()` returns `-EBUSY`
  on an already-reserved range. The reporting channel does not decide it — one
  dmesg line can carry a fixed reservation and an allocated one. Bands that
  overlap are joined, as those of neighbouring regions mostly do once widened by
  the size of the image: a machine can list more device windows than one rule
  may emit constraints.
- **`page_offset_from_landmark`** / **`page_offset_from_config`** — pin
  `Q_PAGE_OFFSET` from a `pageoffset` landmark or `CONFIG_PAGE_OFFSET`; this is
  how a runtime vmsplit propagates on coupled architectures. On s390 the config
  pins it to 0 where `CONFIG_RANDOMIZE_IDENTITY_BASE` is not set.
- **`directmap_kaslr_disabled_pin`** (x86_64) — when `CONFIG_KASAN=y`
  (`SF_KASAN_ENABLED`), KASLR is off (`SF_VIRT_KASLR_DISABLED`) or the flag that
  `kaslr_enabled()` reads is clear (`SF_KASLR_FLAG_CLEAR`) the direct-map
  randomization is suppressed (`kaslr_memory_enabled() = kaslr_enabled() &&
  !CONFIG_KASAN`), so `Q_PAGE_OFFSET` / `Q_VMALLOC_BASE` / `Q_VMEMMAP_BASE` are
  bounded by their compile-time L4/L5 layouts. At 4-level paging the guaranteed
  claim is the span the layout admits — `PAGE_OFFSET_BASE_MIN_L4`
  (`0xffff880000000000`) to `PAGE_OFFSET_BASE_L4` (`0xffff888000000000`) — and
  the single exact value is emitted below the sound floor, so it shapes the
  likely window only. The paging level comes from `SF_VIRT_ADDR_BITS` where a
  component published it, and from a resolved `Q_VA_BITS` otherwise; on x86_64
  the trustworthy source is the `mmap` probe that observes which level is
  ACTIVE. `/proc/cpuinfo` reports the CPU's capability rather than the booted
  level, so it publishes the width only where it reads 48 — a value a 5-level
  kernel cannot be running under — and stays silent on 57. Kernel TEXT KASLR is
  independent and stays randomized.

### Coupled vs decoupled architectures

Whether a physical leak reveals the virtual text base is governed by two
orthogonal per-architecture flags — `TEXT_TRACKS_DIRECTMAP` and
`DIRECTMAP_STATIC`. They are two of eight mandatory axes an architecture header
answers; the others are covered in
[Adding an architecture](../CONTRIBUTING.md#adding-an-architecture). Each axis
is a separate question, and the reason they are not collapsed into fewer flags
is that a *permissive* answer to one must never license an operation that
depends on another. "The base holds still at runtime", "text rides inside the
linear map", "this build knows the base" and "the anchor the kernel used is
recoverable" are four different claims, and arm64 answers them differently from
each other. A proxy flag that fails restrictively costs precision; one that
fails permissively licenses an unsound projection, which is why each question
gets its own answer rather than being inferred from a neighbour. The quadrant they form, and which arch lives where, is
covered in [kaslr.md → Physical and virtual KASLR](kaslr.md#physical-and-virtual-kaslr).

On **coupled** architectures (x86_32, arm32, MIPS, PowerPC, LoongArch, riscv32),
a single leak from any region can produce the KASLR slide via arithmetic on the
compile-time `PAGE_OFFSET`, `PHYS_OFFSET`, and `TEXT_OFFSET` constants (with
`PAGE_OFFSET` itself runtime-detected when vmsplit differs from the compile-time
default). arm32 and riscv32 are the exceptions: their linear map starts where the
image was loaded, so the image has the same virtual base wherever that was and a
physical leak does not give it.

On **decoupled** architectures (x86_64, arm64, riscv64, s390), physical and
virtual KASLR are randomized independently, so physical results cannot derive
virtual text directly. The summary prints a note when physical results exist that
would have been derivable on a coupled system.

s390 before v6.10 is an exception: the kernel runs at the physical address it was
loaded at, so its two bases are the same number. `s390_identity_coupling` carries
the bounds on each over to the other, and pins the direct-map base to 0. It needs
the evidence to show that layout first: a kernel config without
`CONFIG_KERNEL_IMAGE_BASE`, or a virtual base known to be below 512 GiB, where
newer kernels never place it.

On arm64 and s390 the two bases also share their low bits (modulo 2 MiB and
1 MiB), which lets the kernel map the image with large blocks. arm32 shares them
modulo 2 MiB, from the alignment of its linear map. One base, whether leaked or
settled by other evidence, gives those bits of the other.

An arm32 kernel does not build unless its text address ends in `0x8000`, so the
low 16 bits of both bases are known without a leak. `arm32_text_low_bits` states
them, and the candidates are 64 KiB apart.

RISC-V 64-bit is a special case: its module region is anchored to the kernel
image (`MODULES_VADDR = _end - 2 GiB`), so module addresses provide an additional
derivation path that `module_text_bound` exploits to estimate `_end` and bound
`kernel_text` from above. The relation runs both ways — `module_base_from_text`
inverts it, deriving the module region's base from a resolved text base — and
the same pair applies on s390, where the region sits 2 GiB below the image
start rather than past its end.

AArch64 relates its module region to kernel text differently. The region is not
at a fixed offset from the image; instead the allocator draws a window that is
guaranteed to contain `[_text, _end]` and serves every module allocation from
inside it (`module_init_limits()` calls `random_bounding_box()` since v6.5;
earlier kernels derive `module_alloc_base` from `_etext`/`_end`). Every module
address therefore lies within `MODULES_BRACKET_TEXT` (2 GiB) of the image base,
which `module_text_bracket` turns into a two-sided bound — narrowing the window
to 4 GiB, or roughly 16 bits at the 64 KiB granule.

That width does not bound the allocator on every VA layout. From v4.6 to v4.16
arm64 randomized the module region across the whole vmalloc span, deliberately
decoupled from the image, and from v4.17 to v5.1 it drew the window at twice
this width; a module address on either can sit further from `_text` than the
bracket allows. No version string separates them, so the layout is established
from evidence — the lowest module address is the witness, and it must lie above
every `PAGE_OFFSET` still admitted. Until that holds the bounds are emitted
below the sound floor, refining the likely window and leaving the guaranteed one
untouched.

Because the relation is relative, it holds regardless of where the region sits
absolutely — which matters, as the region moves with KASLR and so has no fixed
band to test against. The rule consumes only `REGION_MODULE` (addresses whose
source knows structurally that they belong to a loaded module), never
`REGION_MODULE_BAND` (the band itself, or an address classified as module by
falling inside it): on this architecture the validation band spans most of the
kernel address space, so a range-classified address carries no information about
which region it belongs to.

---

## KASLR runtime states

KASLD distinguishes three distinct "KASLR is not adding entropy" states — plus
a partial "direct map unrandomized" case (x86_64 `CONFIG_KASAN`) — because
they have different implications for the inference engine:

| State | Scalar fact(s) | Kernel position | Engine action |
|---|---|---|---|
| **Disabled** (user/build opt-out) | `SF_VIRT_KASLR_DISABLED` + `SF_PHYS_KASLR_DISABLED` | Compile-time default on the virtual axis. On the physical axis x86_64 expects it there too, but only a kernel built without `CONFIG_RELOCATABLE` has to be: any other runs from the address the boot loader chose | `virt_kaslr_disabled_pin` pins `Q_VIRT_IMAGE_BASE` on arches that set `KASLR_DISABLED_PINS_VIRT_TEXT`; `phys_kaslr_disabled_pin` pins `Q_PHYS_IMAGE_BASE` on arches that set `KASLR_DISABLED_PINS_PHYS` — each at `CONF_INFERRED` where `CONFIG_PHYSICAL_START` and `CONFIG_PHYSICAL_ALIGN` are both parsed, and at `CONF_HEURISTIC` (likely window only) where the compile-time default has to stand in. The physical pin also needs `SF_KERNEL_NONRELOCATABLE`, without `SF_BOOT_HEADER_SYNTHESIZED`, to reach `CONF_INFERRED`; otherwise the guaranteed physical window is left to the rest of the evidence. On x86_64 `directmap_kaslr_disabled_pin` also pins the direct-map bases |
| **Direct map unrandomized** (x86_64 `CONFIG_KASAN`, or an EFI boot that leaves `KASLR_FLAG` clear) | `SF_KASAN_ENABLED`, `SF_KASLR_FLAG_CLEAR` | TEXT still randomized; `page_offset` / `vmalloc` / `vmemmap` at their L4/L5 defaults | `directmap_kaslr_disabled_pin` bounds the three direct-map quantities, exactly at L5 and to a two-address span at L4 — `kaslr_memory_enabled() = kaslr_enabled() && !CONFIG_KASAN`, so KASAN or a clear flag suppresses `RANDOMIZE_MEMORY` even when it is configured. A clear flag also leaves the module base unrandomized, which `module_base_no_kaslr_ceiling` bounds |
| **Unsupported** (arch never had KASLR) | both `SF_*_KASLR_DISABLED` synthesized with origin `arch-no-kaslr` | Bootloader-determined | Inert for inference (these arches set neither pin flag); lights the renderer's "KASLR not supported" banner |
| **Randomization failed** (boot stub tried, no entropy) | `SF_VIRT_KASLR_RANDOMIZATION_FAILED` + `SF_PHYS_KASLR_RANDOMIZATION_FAILED` | On s390 from v6.10 boot-stub-deterministic, NOT the link-time default; on older s390 kernels that default | Does not pin. Drives the hardening-report entropy downgrade and the `s390_text_no_random` upper bound |

**Disabled.** KASLD treats the virtual and physical disable signals as
independent scalar facts because real kernels can disable one axis without the
other. A handful of components detect a definitive opt-out and emit the pair —
proc_cmdline (`nokaslr`), boot_config / proc_config (no `CONFIG_RANDOMIZE_BASE`),
dmesg_kaslr_disabled, hibernation_nokaslr, riscv64_no_seed,
loongarch_kexec_file_nokaslr, s390_kdump_nokaslr, sysfs_kernel_notes_phys32_reloc
(an image window of 512 MiB, which x86_64 uses only without
`CONFIG_RANDOMIZE_BASE`), and on x86 boot_params_facts — which differs in kind
from the rest. Each of the others reads an expression of
intent: a command line, a config option, a log line. boot_params_facts reads
`KASLR_FLAG` in `boot_params.hdr.loadflags`, which the boot stub clears on entry
and sets only after randomizing, so it is the randomizer's own record of what it
did. The same component emits the pair for a kernel built without
`CONFIG_RELOCATABLE`, which cannot be randomized because it ignores the address
the boot loader chose and decompresses to the one it was compiled for.

KASLR can be off while the kernel is not at its default. On LoongArch a kernel
started by `kexec_file_load(2)` runs where the previous kernel loaded it, so
loongarch_kexec_file_nokaslr emits the randomization-failed pair as well, and the
two pin rules state no base beside it.

A clear flag proves less on an EFI boot. From v6.6 the EFI stub randomizes the
image itself, and until v6.7 it left the flag clear; the 6.6 stable series still
does. So the pair is emitted from a clear flag only where `boot_params` carries
no EFI loader signature. What a clear flag proves on every boot is that
`kaslr_enabled()` is false, so the kernel left its direct map, vmalloc, vmemmap
and module bases unrandomized. That is `SF_KASLR_FLAG_CLEAR`, and no rule bounds
the image from it.

That flag also answers in the positive, which nothing else does. Set, it is
emitted as `SF_KASLR_RANDOMIZED` — and because the code that sets it is compiled
in only under `CONFIG_RANDOMIZE_BASE`, it carries that option with it, and
therefore `KERNEL_IMAGE_SIZE` and the placement of `MODULES_VADDR`. That is what
licenses `module_base_execmem_window` on a run that has resolved no base at all;
a base observed away from its compile-time default establishes the same premise
independently. Read it from `/sys/kernel/boot_params/data` alone. The bit is written at
runtime into the copy the kernel kept, while the same header inside the `/boot`
image carries the build-time value, where it is unset on every kernel ever
built — so falling back to the image would report "KASLR did not run"
universally. The orchestrator reads
`SF_VIRT_KASLR_DISABLED` to set the report's `kaslr.disabled` flag (driving the
"kernel sits at default text base" banner). The
engine's `virt_kaslr_disabled_pin` pins `Q_VIRT_IMAGE_BASE` on arches that set
`KASLR_DISABLED_PINS_VIRT_TEXT` (x86_64, loongarch64, ppc64), gated by a
window-containment soundness check. Which value it pins, and how far that pin
reaches, depends on whether the base was read or assumed. With both
`CONFIG_PHYSICAL_START` and `CONFIG_PHYSICAL_ALIGN` parsed, the base follows
exactly from `ALIGN(CONFIG_PHYSICAL_START, CONFIG_PHYSICAL_ALIGN)` and the pin
lands at `CONF_INFERRED` — inside the guaranteed window, and correct for a
non-default build as well. The x86 setup header carries both, so this does not
depend on a readable configuration. Without that pair the compile-time default
is an assumed standard-config value, pinned at `CONF_HEURISTIC` so that a build
which chose otherwise never has its true base excluded from the guaranteed
window.

The other randomized arches set `KASLR_DISABLED_PINS_VIRT_TEXT`
to 0 and own their no-KASLR base in a bespoke rule, because it is layout-dependent
there: `arm64_text_base`, `riscv64_text_base`, and `s390_image_base_from_config`
(which pins the parsed `CONFIG_KERNEL_IMAGE_BASE` on a KASLR-off signal).
`phys_kaslr_disabled_pin` does the analogous job for `Q_PHYS_IMAGE_BASE` on arches
that set `KASLR_DISABLED_PINS_PHYS` (currently x86_64 and loongarch64), with one
condition more. An x86 kernel built with `CONFIG_RELOCATABLE` runs from the
address it was loaded at and treats `CONFIG_PHYSICAL_START` as a minimum, so with
KASLR off its physical base is the boot loader's choice. A loader is asked to use
that address where it can, but `kexec_file_load` searches from the top of RAM
down, and UEFI firmware loads an image wherever it has room. The pin therefore
reaches the guaranteed window only where the setup header states the kernel is
not relocatable (`SF_KERNEL_NONRELOCATABLE`), and shapes the likely window
otherwise. On an x86 EFI boot of a relocatable kernel there is no pin at all.

**Unsupported.** "KASLR not supported" (compile-time `KASLR_SUPPORTED=0` — arm32,
ppc64, riscv32) is synthesized by the orchestrator as both facts with origin
`arch-no-kaslr`, inert for inference, but lights the renderer's "KASLR not
supported" banner. (Arches KASLD refuses to build at all — sparc, sh, m68k,
microblaze, openrisc — `#error` in their arch header instead.)

**Randomization failed.** Distinct from disabled: the KASLR machinery was enabled
and ran in the s390 boot stub, but could not produce a random offset ("CPU has no
PRNG", and on older kernels "not enough memory"). From v6.10 the boot stub still
relocates the kernel, to a deterministic position that is *not* the link-time
default. So this signal MUST NOT be fed to the `_kaslr_disabled_pin` rules. The
report's `kaslr.disabled` flag stays *false*: the engine has not pinned the kernel
to a known address, even though no random offset was applied. The consumers are
the hardening-report entropy downgrade (`-H` mode) and `s390_text_no_random` (a
conservative `C_UPPER_BOUND` on `Q_PHYS_IMAGE_BASE`).

An arm64 boot with no seed is *disabled*, not this: the kernel runs at its link
address plus the physical load address modulo 2 MiB, where an opt-out leaves it.
`arm64_no_seed` reads that from the device tree and `dmesg_kaslr_disabled` from
the log, and `arm64_text_base` caps `Q_VIRT_IMAGE_BASE` by it. That is a window
rather than a point, so nothing pins it.

**Likely disabled.** The state is weighed as the windows are. A disabled fact
below the sound floor, which `boot_config` and `hibernation_nokaslr` emit when
the configuration they read is not keyed to the running release or the kernel
provides its own in `/proc/config.gz`, shapes the likely window and never the
guaranteed one, and is reported as *likely disabled*: `kaslr.disabled` stays
*false* and `kaslr.likely_disabled` is set. Any proven
state outranks it. `kaslr_claim()` in `src/report_components.c` is the one reader
of the facts, for the state the report gives and for the names each format prints
beside it.

---

## Kernel version detection

Some techniques (e.g. the `mincore()` leak) have been fixed in specific mainline
kernel releases. It would seem natural to check `uname -r` and skip components
that target patched vulnerabilities. **KASLD deliberately does not do this.**

Distribution kernels (Ubuntu, Debian, RHEL, SUSE, etc.) backport security fixes
extensively, and their version numbers do not correspond to the mainline release
where a fix appeared:

- Ubuntu ships `4.4.0-xxx` and `4.15.0-xxx` LTS kernels containing backported
  fixes from mainline 5.x and 6.x.
- RHEL ships `3.10.0-xxx` kernels with fixes from mainline 4.x and 5.x.
- A kernel reporting `6.8.0` may lack a fix from mainline 6.3, or include a fix
  from mainline 6.12, depending on the distributor.

Version-based gating would be wrong in both directions: skipping a technique on a
kernel that is actually vulnerable (false negative), or running a technique on a
kernel that has already been patched (false positive).

Instead, KASLD treats each component as its own detector. Components probe the
actual kernel — they either produce a result or they don't. Side-channel
components that target patched vulnerabilities time out (bounded by `--timeout`)
or exit with no output, which the orchestrator handles gracefully. This design
covers every supported kernel — mainline, distro, custom, or embedded — without
maintaining per-component version ranges that would be inaccurate for most
real-world deployments.

The oldest supported kernel is Linux 4.4. That limit is not checked at run time
either: it states which kernels the rules are written and tested for. An older
one can break them. Before v4.1, for example, the x86 boot stub randomized the
kernel without recording it in `boot_params`, which reads as KASLR being off.

---

## Glossary

KASLD's engine and tool vocabulary. For KASLR and kernel-memory-layout terms
(slide, vmsplit, directmap, vmemmap, …), see
[kaslr.md → Glossary](kaslr.md#glossary).

- **observation** (also **witness**) — a single tagged-line witness of a point
  or bound (`pos=base`/`top`/`interior`/`unknown`). Observations of the same
  `(type, region, name)` corroborate and merge. The two words are used
  interchangeably throughout: a witness is one observation offered in support
  of a quantity. See
  [Coverings vs observations](#coverings-vs-observations).
- **covering** — a complete, single-source map of a region (e.g. a whole RAM map)
  emitted as `pos=extent`. Never merged, routed out-of-band; the kernel-relevant
  value lives in the gaps between extents. See
  [Coverings vs observations](#coverings-vs-observations).
- **quantity** — a kernel-layout unknown the engine resolves: `Q_VIRT_IMAGE_BASE`,
  `Q_PHYS_IMAGE_BASE`, `Q_PAGE_OFFSET`, `Q_VA_BITS`, … See
  [Three layers](#three-layers).
- **estimate** — the current resolved value of a quantity: an interval that only
  ever narrows. See
  [Estimate narrowing](#estimate-narrowing-and-the-store-vs-read-seam).
- **honest top (honest bound)** — a quantity's widest starting value, the most its
  architecture could produce, before any constraint applies. See
  [Estimate narrowing](#estimate-narrowing-and-the-store-vs-read-seam).
- **constraint** — a bound a rule emits on a quantity: `C_LOWER_BOUND`,
  `C_UPPER_BOUND`, `C_EQUALS`, `C_AT_LEAST_ALIGN`, `C_EXCLUDE`,
  `C_STRIDE`. See [Three layers](#three-layers).
- **rule** — a pure function reading the evidence and current estimates and
  emitting constraints or verdicts. No I/O, no state, order-independent. See
  [Three layers](#three-layers).
- **verdict** — a rule output that invalidates an observation (`V_INVALID`) rather
  than bounding a quantity. See [Three layers](#three-layers).
- **meet** — the intersection that folds an append-only constraint set into an
  estimate; the basis of monotonicity. See
  [Soundness, monotonicity, and termination](#soundness-monotonicity-and-termination).
- **fixpoint** — the resolver re-running every rule until a pass narrows nothing.
  See [The inference engine](#the-inference-engine).
- **pinned** — a quantity narrowed to a single value (`lo == hi`); reported as a
  resolved address rather than a range. See
  [Estimate narrowing](#estimate-narrowing-and-the-store-vs-read-seam).
- **store-vs-read seam** — the engine stores a single convex-hull interval, while
  the accessors carve interior `C_EXCLUDE` holes at read time. See
  [Estimate narrowing and the store-vs-read seam](#estimate-narrowing-and-the-store-vs-read-seam).
- **`pos` / `conf` / `region`** — the wire-line fields: position within a region /
  confidence (`parsed > derived > inferred > heuristic > timing > brute`) /
  region vocabulary. See [The tagged-line protocol](#the-tagged-line-protocol).
- **`TEXT_TRACKS_DIRECTMAP` / `DIRECTMAP_STATIC`** — the two orthogonal per-arch
  flags that name the coupled/decoupled relationship. See
  [Coupled vs decoupled architectures](#coupled-vs-decoupled-architectures).
