# This file is part of KASLD - https://github.com/bcoles/kasld
# ---
# <bcoles@gmail.com>

SHELL = /bin/sh

# If a recipe fails after it has begun writing its target, delete the partial
# output so make does not treat a truncated file as up-to-date on the next run.
# (Component recipes exit 0 by design and are unaffected; this guards the object
# and link steps, which do fail on error.)
.DELETE_ON_ERROR:

CC = cc
# -O2 is safe for most components (pure C parsers, syscall wrappers).
# Side-channel components that rely on precise timing or speculative
# execution are compiled with -O0 below: the compiler may reorder memory
# operations around rdtsc/rdtscp timing, eliminate volatile accesses used
# for Flush+Reload cache probing, or reschedule instructions across
# mfence/lfence serialization barriers — destroying the timing signal.
CFLAGS = -g -O2 -Wall -Wextra -pedantic

# Diagnostics layer. Each flag is probed against $(CC) at make-time via
# cc-option; flags the compiler doesn't recognize simply drop out instead
# of generating per-file noise. This keeps the build portable across:
#   - older gcc (pre-6 lacks -Wnull-dereference, -Wduplicated-cond,
#     -Wrestrict; pre-7 lacks -Wduplicated-branches, -Walloca; pre-4.9
#     lacks -fstack-protector-strong)
#   - clang (lacks -Wlogical-op, -Wduplicated-cond, -Wduplicated-branches,
#     -Wrestrict — gcc-only diagnostics)
#   - musl (silently ignores -D_FORTIFY_SOURCE; gcc accepts the flag)
#
# Warning surface:
#   -Wshadow / -Wcast-qual / -Wcast-align / -Wpointer-arith   real-bug catches
#   -Wstrict-prototypes / -Wmissing-prototypes /
#   -Wmissing-declarations / -Wold-style-definition /
#   -Wnested-externs / -Wredundant-decls / -Wbad-function-cast prototype hygiene
#   -Wwrite-strings                                            string-literal const
#   -Wundef                                                    undefined macro in #if
#   -Wnull-dereference / -Wlogical-op / -Wduplicated-cond /
#   -Wduplicated-branches / -Wrestrict                         flow/aliasing bugs
#   -Wfloat-equal                                              == on floats
#   -Wvla / -Walloca / -Wstack-protector                       no runtime-sized stack
#
# Promoted-to-error: catches real bugs that are easy to ignore as warnings
# (missing #include, mismatched pointer types, missing return, non-literal
# format with no args, an enumerator no switch over its type handles -- the
# last so that adding a value to a closed vocabulary names every mapping that
# has not been extended, rather than leaving one to return nothing at runtime).
#
# Every flag here is probed by cc-option, so one a toolchain does not know is
# dropped rather than fatal -- which is what lets the list carry gcc-only checks
# (-Wshift-overflow, -Wsuggest-attribute=format, the =N levels, -Wtrampolines)
# and one that needs gcc 12 (-Wuse-after-free) while the same list is handed to
# clang and to an 11.x cross toolchain.
#
# -Werror=format implies -Wformat=1, so it comes before -Wformat=2: in the other
# order it takes the level back to 1 and a format string that is not a literal
# passes unreported. It also promotes -Wformat-signedness, so a conversion
# taking the wrong signedness is an error rather than a warning. That is
# deliberate -- a wrong specifier is undefined behaviour, and a component whose
# compile fails is REMOVED by its recipe and reported by check-components-built
# rather than silently shipped.
#
# Two more were measured and rejected. -Wswitch-enum fires on every switch
# carrying a default (5128 diagnostics) and -Wswitch-default demands the default
# that -Werror=switch relies on being absent, so it argues against the rule
# above it. -Wunused-macros and -Wjump-misses-init flag the arch headers'
# conditionally-consumed macros and an idiom used throughout.
#
# Hardening: -fstack-protector-strong + -D_FORTIFY_SOURCE=2 add stack
# canaries and libc-side str/mem/printf runtime checks. _FORTIFY_SOURCE
# needs -O >= 1 (we have -O2).

# cc-option <flag>: emits <flag> if $(CC) accepts it on this toolchain, else
# nothing. Same shape as the kernel's cc-option. -Werror so a "unknown
# option" warning fails the probe; -x c /dev/null so neither preprocessor
# input nor a real file is needed. One $(CC) invocation per probed flag at
# make startup, once for the whole build (and skipped entirely for goals that
# never compile — see kasld_compiling below).
cc-option = $(shell $(CC) -Werror $(1) -E -x c /dev/null -o /dev/null \
                    >/dev/null 2>&1 && echo $(1))

KASLD_WARN_FLAGS_WANTED := \
    -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
    -Wmissing-declarations -Wpointer-arith -Wcast-align \
    -Wcast-qual -Wwrite-strings -Wundef \
    -Wold-style-definition -Wredundant-decls \
    -Wbad-function-cast -Wfloat-equal -Wnested-externs \
    -Wnull-dereference -Wlogical-op -Wduplicated-cond \
    -Wduplicated-branches -Wrestrict -Wvla -Walloca \
    -Wstack-protector \
    -Wimplicit-fallthrough -Wcast-function-type -Wshift-overflow=2 \
    -Wstrict-overflow=2 -Wdouble-promotion -Wmissing-include-dirs \
    -Wsuggest-attribute=format -Warray-bounds=2 \
    -Wstringop-overflow=4 -Wuse-after-free=3 -Wtrampolines \
    -Wno-c11-extensions \
    -Werror=switch \
    -Werror=implicit-function-declaration \
    -Werror=incompatible-pointer-types \
    -Werror=return-type \
    -Werror=format-security \
    -Werror=format -Wformat=2 -Wformat-signedness \
    -Werror=frame-larger-than=2097152
KASLD_HARDEN_FLAGS_WANTED := -fstack-protector-strong -D_FORTIFY_SOURCE=2

# 2 MiB frame cap: a single ~1.35 MiB `struct engine` on the stack is fine, but
# two or more (a multi-engine test) would overflow — those must be `static`
# (engine_init() resets each before use). Catches the engine, and any other
# oversized stack frame, at compile time. Dropped by cc-option on toolchains
# that lack the flag.

# -Wno-c11-extensions: recent glibc declares strstr, strchr and their
# neighbours with _Generic wherever the compiler advertises the construct,
# which clang does at -std=c99. -pedantic then reports an ordinary string
# call as a C11 extension at the call site. Nothing in this tree writes
# _Generic; GCC selects the plain declarations and is unaffected.

# The cc-option probes and the zlib/pthread feature tests below fork $(CC) at
# make startup — dozens of times. Targets that never compile (clean, distclean,
# help, uninstall) do not need any of it, so skip the whole lot when every
# requested goal is one of those. `$(or $(MAKECMDGOALS),build)` treats a bare
# `make` as a build. A slow or minimal host then runs `make clean`/`make help`
# without invoking the compiler at all.
#
# cross-arch-flags and cross-extra-flags echo a per-triple flag string and
# compile nothing, yet the cross loop invokes them once per triple — so the
# probes were the bulk of what a cross build spent before reaching a compiler.
# Neither reads a probed variable, so skipping the probes cannot change what they
# print.
kasld_compiling := 1
ifeq ($(filter-out clean distclean help uninstall cross-arch-flags cross-extra-flags verify-zlib verify-components verify-release,$(or $(MAKECMDGOALS),build)),)
  kasld_compiling :=
endif

ifdef kasld_compiling
KASLD_WARN_FLAGS   := $(foreach f,$(KASLD_WARN_FLAGS_WANTED),$(call cc-option,$(f)))
KASLD_HARDEN_FLAGS := $(foreach f,$(KASLD_HARDEN_FLAGS_WANTED),$(call cc-option,$(f)))

# Build-path normalisation. -ffile-prefix-map rewrites the build directory to
# `.` in debug info and in __FILE__ expansions, so the same source compiled from
# two different directories yields identical objects. Without it the absolute
# build path is recorded in .debug_str and the compilation unit's comp_dir, and
# a build is reproducible only against itself.
#
# -fdebug-prefix-map is the older spelling and covers debug info alone, leaving
# __FILE__ (assert) carrying the path. It is the fallback where the newer flag
# is absent; $(or ...) probes it only in that case, so the common path forks
# $(CC) once.
#
# The map is scoped to $(CURDIR). Paths outside the tree -- a cross toolchain's
# sysroot and its own include directories -- are recorded by the compiler and
# this flag does not reach them; removing those is what install-strip and the
# release packaging's strip step do.
KASLD_REPRO_FLAGS  := $(or $(call cc-option,-ffile-prefix-map=$(CURDIR)=.),\
                           $(call cc-option,-fdebug-prefix-map=$(CURDIR)=.))
endif

# Two flag channels, appended rather than substituted: a caller adding a flag
# for one target must not have to restate CFLAGS and lose the warning and
# hardening sets with it.
#
#   EXTRA_*  belongs to whoever invoked make, and this file never assigns it.
#   CROSS_*  is how the cross loop hands one triple the flags its toolchain
#            needs (arch flags, and the dependency prefix when cross-deps has
#            populated one).
#
# They are separate names because one name cannot carry both meanings. The
# cross loop reaches a per-triple build through a sub-make, and a variable set
# on a sub-make's command line outranks the same variable inherited from the
# parent -- replacing it, not appending to it. Sharing a name therefore drops
# the caller's flags on every cross build while honouring them natively, and a
# dropped -Werror is invisible: the build it should have stopped succeeds.
#
# EXTRA_* comes after CROSS_* so that a caller's flag wins where the two
# conflict, which is the ordering `AM_CFLAGS $(CFLAGS)` and `KBUILD_CFLAGS +=
# $(KCFLAGS)` both use.
EXTRA_CFLAGS =
EXTRA_LDFLAGS =
CROSS_CFLAGS =
CROSS_LDFLAGS =

ALL_CFLAGS = -std=c99 $(CFLAGS) $(CROSS_CFLAGS) $(EXTRA_CFLAGS) \
             $(KASLD_WARN_FLAGS) $(KASLD_HARDEN_FLAGS) $(KASLD_REPRO_FLAGS)
LDFLAGS =
ALL_LDFLAGS = $(LDFLAGS) $(CROSS_LDFLAGS) $(EXTRA_LDFLAGS)

# Quiet build. The default prints a short kernel-style tag ("  CC  <path>")
# BEFORE each step runs, so any compiler diagnostics that follow are always
# attributable to a named target instead of appearing with no context.
# `make V=1` restores the full command lines.
#   Q   — prefixes every real command; '@' hides it in quiet mode, empty in V=1
#         (where make echoes the command itself instead).
#   ccv — prints the "  TAG  <path>" progress line; expands to nothing under
#         V=1 so the echoed command is the only output.
#   disp — drops the leading "./" from a build path for a cleaner tag.
disp = $(patsubst ./%,%,$(1))

# Colorized progress tags, on only when stdout is a terminal. GNU make sets
# MAKE_TERMOUT to the terminal name when its stdout is a tty and leaves it empty
# when output is piped or redirected (CI logs, `make | tee`, the `make cross`
# capture), so those stay plain automatically. NO_COLOR (present, any value)
# forces plain; COLOR=1 / COLOR=0 override the auto-detection either way. The
# codes are portable octal ESC sequences so the /bin/sh printf renders them.
# COLOR=0 (or empty) forces off; COLOR set to any other value forces on.
KASLD_COLOR :=
ifeq ($(origin COLOR),undefined)
  ifndef NO_COLOR
    ifneq ($(MAKE_TERMOUT),)
      KASLD_COLOR := 1
    endif
  endif
else ifneq ($(filter-out 0,$(COLOR)),)
  KASLD_COLOR := 1
endif

ifeq ($(KASLD_COLOR),1)
  C_TAG  := \033[32m
  C_SKIP := \033[33m
  C_RST  := \033[0m
else
  C_TAG  :=
  C_SKIP :=
  C_RST  :=
endif

ifeq ($(V),1)
  Q   :=
  ccv  =
else
  Q   := @
  ccv  = @printf '  $(C_TAG)%-5s$(C_RST) %s\n' '$(1)' '$(call disp,$(2))'
endif

VERSION := $(shell cat VERSION 2>/dev/null || echo unknown)

# Target triple ($(CC)) vs. the host's native triple. When they differ the build
# is a cross-compile, so link static — the target loader/libs are not on this host.
# $(_ARCH) also names the per-arch build subdirectory. The native triple comes
# from a native compiler, not from $(CC) (which may itself be a cross compiler):
# try `cc`, then gcc/clang, so a host with no `cc` symlink does not misread a
# native build as cross (and add a spurious -static) or print `cc: not found`.
HOST_ARCH := $(shell cc -dumpmachine 2>/dev/null || gcc -dumpmachine 2>/dev/null || clang -dumpmachine 2>/dev/null)
_ARCH := $(shell $(CC) -dumpmachine)

ifneq ($(_ARCH),$(HOST_ARCH))
ALL_LDFLAGS += -static
endif

BUILD_DIR := ./build
# The per-arch directory is the deployable product: the kasld binary plus the
# components/ subdir it discovers at runtime. Build intermediates (.o) go in a
# sibling obj/ subdir so they do not clutter that deployable tree — the same
# separation components/ already has.
ARCH_DIR := $(BUILD_DIR)/$(_ARCH)
# Cross-build dependencies (see cross-deps). Defined here rather than beside
# that target because the zlib component rule expands them far earlier in this
# file, and a prerequisite is expanded when the rule is read.
#
# The zlib prefixes, one per target triple, sit in a directory named by the
# pinned version. A prefix built from an earlier pin is then never found once
# the pin moves, and cross-deps builds the new one rather than reporting the
# old one as present. The path is absolute: zlib is configured from its own
# work directory, and the flags cross-extra-flags prints name it from wherever
# they are used, for a BUILD_DIR given either way.
DEPS_DIR := $(BUILD_DIR)/deps
ZLIB_VERSION := 1.4
ZLIB_SHA256  := 02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
ZLIB_DIR := $(abspath $(DEPS_DIR))/zlib-$(ZLIB_VERSION)
OBJ_DIR := $(ARCH_DIR)/obj
COMP_DIR := $(ARCH_DIR)/components
# Test executables live apart from the deployable product (kasld + components)
# so `make install` never sees them and they are obviously not shippable.
TEST_OBJ_DIR := $(BUILD_DIR)/tests
SRC_DIR := ./src

# Header dependencies for the test and fuzz harnesses: rebuild when any header
# changes. Those targets #include the sources they drive, so what they depend on
# is spelled out in their rules and held there by tests/check-make-deps; a
# generated dependency cannot be used for them without answering that guard's
# question for it, which would leave the guard passing while checking nothing.
HDRS := $(wildcard $(SRC_DIR)/include/*.h $(SRC_DIR)/include/kasld/*.h \
                    $(SRC_DIR)/include/kasld/arch/*.h)

# Header dependencies for the product: recorded by the compiler, not declared.
# -MMD writes, beside each object, the list of headers that translation unit
# actually opened; those files are make rules, read back in below. A build for
# one architecture therefore depends on that architecture's header alone, and
# editing another one rebuilds nothing -- where naming every header as a
# prerequisite rebuilds all of them, on every triple, for an edit none of them
# read.
#
# -MMD and not -MD: a libc header is not a reason to rebuild, and naming them
# would invalidate every object on a toolchain upgrade.
# -MP adds an empty rule per header, so DELETING one rebuilds its consumers
# instead of failing with "no rule to make target".
#
# Consumed only for $(OBJ_DIR), which is where every rule below writes its
# dependency file -- see the component rules for why that is not where the
# compiler would put it. The files themselves are read in at the END of this
# makefile, not here: an included rule can claim the default goal, and these
# name object files.
DEPFLAGS = -MMD -MP

# The Makefile itself stands in for $(HDRS) in the rules below. A generated
# dependency covers headers but not flags, and make compares files rather than
# commands: editing CFLAGS here otherwise leaves every object standing and the
# build reports success for a tree compiled with the old flags. It is also what
# makes the dependency files self-installing, since the edit that introduces
# them is an edit to this file.
#
# $(MAKEFILE_LIST) would be wrong: -include adds each .d to it, so every object
# would depend on every dependency file and one changed header would rebuild
# the tree -- the behaviour this replaces, restored silently.

# Detect zlib (optional, for native gzip decompression in ZLIB_COMPONENTS) and
# pthread (optional, for the parallel inference worker pool in the runner).
# Guarded by kasld_compiling so non-compiling goals (clean/help/uninstall) do not
# fork the compiler to link these probe programs.
ifdef kasld_compiling
HAVE_ZLIB := $(shell echo 'int main(void){return 0;}' | $(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -xc - -lz -o /dev/null 2>/dev/null && echo 1)
HAVE_PTHREAD := $(shell echo 'int main(void){return 0;}' | $(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -xc - -lpthread -o /dev/null 2>/dev/null && echo 1)
endif

ifeq ($(HAVE_PTHREAD),1)
PTHREAD_CFLAGS := -DHAVE_PTHREAD
PTHREAD_LIBS   := -lpthread
else
PTHREAD_CFLAGS :=
PTHREAD_LIBS   :=
endif

# kasld orchestrator (not a leak component)
KASLD_SRC      := $(SRC_DIR)/orchestrator.c
# Which components there are, what each declares, and which this run leaves out.
# Its own translation unit because it owns the table: the scheduler and the
# report read it, and neither writes it.
DISCOVER_SRC   := $(SRC_DIR)/discover.c
# Running the components, and the progress bar drawn while they run. Two
# translation units because the bar owns a line of the terminal and nothing
# else: the runner reports to it and never writes that line itself.
RUNNER_SRC     := $(SRC_DIR)/runner.c
PROGRESS_SRC   := $(SRC_DIR)/progress.c
# Re-executing this binary as one of its built-in components. Its own
# translation unit because it runs in the forked child, between the fork and
# the exec, where it touches none of the orchestrator state around it.
SELF_EXEC_SRC  := $(SRC_DIR)/self_exec.c
# What components said, recorded verbatim: the wire parsers and the three
# evidence stores they file into. Its own translation unit because it is the
# only code that touches untrusted component output, and a fuzz harness should
# be able to reach it without compiling the orchestrator around it.
CAPTURE_SRC    := $(SRC_DIR)/capture.c
# What left the pipeline, and why. Its own translation unit because it is a leaf
# every layer writes to -- the orchestrator's buffers directly, the engine's caps
# projected in after the run -- and because a reader of the ledger should not
# have to take the orchestrator with it.
DISCARD_SRC    := $(SRC_DIR)/discard.c
# What a component declares about itself, read out of its own binary. Its own
# translation unit because reading a declaration is not running a component:
# it takes no lock and holds no state, so a caller that only wants to know what
# a component claims does not compile the orchestrator to find out.
META_SRC       := $(SRC_DIR)/meta.c
# The observing environment (hardening settings + this process's vantage).
# Its own translation unit because it answers a different question from the
# rest: what can be seen from here, rather than where the kernel is.
ENV_SRC        := $(SRC_DIR)/environment.c
RENDER_SRC     := $(SRC_DIR)/render.c
# The report model: one finished description of a run, built from the engine and
# consumed by every format. Its own translation unit because it is neither the
# engine nor a renderer -- it is the seam between them, and the only place that
# decides what a run reports.
REPORT_SRC     := $(SRC_DIR)/report.c
# The report's facts, read from the collected records. Apart from report.c so
# that the builder of the quantities links without them.
FACTS_SRC      := $(SRC_DIR)/report_facts.c $(SRC_DIR)/report_components.c \
                  $(SRC_DIR)/report_discards.c $(SRC_DIR)/report_environment.c \
                  $(SRC_DIR)/report_hardening.c $(SRC_DIR)/report_resolution.c
# The captured records handed to the engine, and the resolutions it reaches over
# them. Its own translation unit because it is the only one that drives the
# engine: what reads a resolution links without the engine and its rules.
RESOLVE_SRC    := $(SRC_DIR)/resolve.c
# Renderer translation units: one per output mode (text, json, markdown,
# oneline) plus what a mode includes rather than replaces (diagnostics,
# hardening, map, narration). The wildcard means adding either kind (e.g.
# src/render/yaml.c) needs no Makefile edit; the cross-file glue (shared
# helpers, entry points) lives in include/kasld/render_internal.h.
RENDER_MODE_SRCS := $(wildcard $(SRC_DIR)/render/*.c)
RENDER_MODE_OBJS := $(patsubst $(SRC_DIR)/render/%.c,$(OBJ_DIR)/render_%.o,$(RENDER_MODE_SRCS))
REGIONS_SRC    := $(SRC_DIR)/region_info.c
# The address-space model the map is drawn from, and the queries over collected
# results that it shares with the formats.
MEMMAP_SRC     := $(SRC_DIR)/memmap.c
SECTION_SRC    := $(SRC_DIR)/section_query.c
KASLD_BIN      := $(ARCH_DIR)/kasld

# Layered inference engine: core translation units + the pure rules, all linked
# into the orchestrator (the sole inference path). Declared once here so the
# engine test targets below reuse the same lists — no second copy to keep in
# sync. The rules are a wildcard, so adding a rule needs no Makefile edit.
ESTIMATE_SRC     := $(SRC_DIR)/estimate.c
QUANTITIES_SRC   := $(SRC_DIR)/quantities.c
EVIDENCE_SRC     := $(SRC_DIR)/evidence.c
ENGINE_SRC       := $(SRC_DIR)/engine.c
ENGINE_RULES_SRC := $(SRC_DIR)/engine_rules.c
RULE_SRCS        := $(wildcard $(SRC_DIR)/rules/*.c)

# ENGINE_CORE = the engine minus its rule registry (estimate/quantities/
# evidence/engine); ENGINE_CORE_SRCS adds the registry — the full product path.
# The sources a whole-program test reaches by #including orchestrator.c: the
# lattice, the quantity table, the region table and the report builder. Named as
# a group because two test binaries pull in all four, and a rule that lists the
# orchestrator without them relinks on an orchestrator edit but not on a change
# to what the orchestrator calls -- leaving a test that passes against code that
# is no longer there. tests/check-make-deps holds every such rule to this.
ENGINE_MODEL_SRCS := $(ESTIMATE_SRC) $(QUANTITIES_SRC) $(REGIONS_SRC) \
                     $(REPORT_SRC) $(FACTS_SRC) $(MEMMAP_SRC) $(SECTION_SRC)

ENGINE_CORE      := $(ESTIMATE_SRC) $(QUANTITIES_SRC) $(EVIDENCE_SRC) $(ENGINE_SRC)
ENGINE_CORE_SRCS := $(ENGINE_CORE) $(ENGINE_RULES_SRC)
ENGINE_OBJS      := $(patsubst $(SRC_DIR)/%.c,$(OBJ_DIR)/%.o,$(ENGINE_CORE_SRCS)) \
                    $(patsubst $(SRC_DIR)/rules/%.c,$(OBJ_DIR)/rule_%.o,$(RULE_SRCS))

# Leak components: standalone binaries in src/components/
COMP_SRC_DIR := $(SRC_DIR)/components
ALL_SRC_FILES := $(wildcard $(COMP_SRC_DIR)/*.c)

# COMPONENTS selects which of them this build produces, as glob patterns matched
# against component names -- the vocabulary the --skip flag already uses, so one
# spelling covers both what is built and what is run. Comma- or space-separated;
# unset builds every component, which is the default.
#
#     make cross COMPONENTS='dmesg_*,sysfs_devicetree_*,proc_*'
#
# For a board image the component tree is most of the payload, and a technique
# that cannot fire on the target is dead weight in it. Selecting at build time
# rather than deleting afterwards also cuts the compile, which is the larger
# saving when the build fans out across architectures.
#
# A pattern matching nothing is a hard error rather than an empty selection: the
# whole point is a tree holding exactly what was asked for, and the failure mode
# to design against is a typo silently shipping the half that did match. Both
# checks run at parse time, before anything is compiled.
KASLD_COMMA := ,
COMPONENT_PATTERNS := $(subst $(KASLD_COMMA), ,$(COMPONENTS))
ifneq ($(strip $(COMPONENT_PATTERNS)),)
# A pattern is a component name, so a '/' in one would let $(wildcard) reach
# outside COMP_SRC_DIR and name a target the component rules cannot build.
kasld_comp_paths := $(foreach p,$(COMPONENT_PATTERNS),$(if $(findstring /,$(p)),\
    $(error COMPONENTS: '$(p)' is a path; patterns name components, e.g. 'dmesg_*')))
kasld_comp_empty := $(foreach p,$(COMPONENT_PATTERNS),\
    $(if $(wildcard $(COMP_SRC_DIR)/$(p).c),,\
    $(error COMPONENTS: no component matches '$(p)')))
SRC_FILES := $(sort $(foreach p,$(COMPONENT_PATTERNS),\
    $(wildcard $(COMP_SRC_DIR)/$(p).c)))
else
SRC_FILES := $(ALL_SRC_FILES)
endif

BIN_FILES := $(patsubst $(COMP_SRC_DIR)/%.c,$(COMP_DIR)/%,$(SRC_FILES))
ALL_BIN_FILES := $(patsubst $(COMP_SRC_DIR)/%.c,$(COMP_DIR)/%,$(ALL_SRC_FILES))

# The selection this tree was built with, recorded for whatever inspects the
# tree later. A filtered build is a smaller inventory, and a guard asking "did
# every component build" has to ask it of the selection -- from an invocation of
# its own, which carries no COMPONENTS. Written under obj/, the one directory
# neither install nor the release packaging copies, so it cannot reach a shipped
# tree; removed when there is no selection, so a tree rebuilt without one does
# not answer from the last.
COMPONENT_MANIFEST := $(OBJ_DIR)/components.selected

# Side-channel components opt out of optimization by carrying the marker
# KASLD_BUILD_NO_OPTIMIZE in their source header; they are discovered by grep so
# adding one needs no Makefile edit (matching the drop-in component model). The
# same list feeds the build rule below and `make print-deps`. Whole-file -O0 is
# deliberate: it reliably stops the optimizer reordering or eliding the
# rdtsc/mfence timing loops, which a per-function attribute does not guarantee
# (gcc's optimize attribute is documented debugging-only).
SIDECHANNEL_COMPONENTS := $(patsubst $(COMP_SRC_DIR)/%.c,%,\
    $(shell grep -l KASLD_BUILD_NO_OPTIMIZE $(COMP_SRC_DIR)/*.c 2>/dev/null))
SIDECHANNEL_BINS := $(addprefix $(COMP_DIR)/,$(SIDECHANNEL_COMPONENTS))

# cc-component <cmd...>: compile one leak component. One line per component.
# The compiler's output is captured so ordering is fully controlled, and the
# outcome decides what prints:
#   - Arch-gate `#error "Architecture is not supported"` (and nothing else):
#     print one "  SKIP <path> (architecture-gated)" line and drop a
#     non-executable stamp at $@ -- removed first, because a redirection
#     truncates an existing file without touching its mode, and a component
#     that compiled before the gate was added would keep the linker's execute
#     bit on a now-empty file. The orchestrator would then run it (regular and
#     executable) and execve would fail, and `make install` filters stamps by
#     that same bit, so the empty file would ship. The source explicitly opts
#     out for this arch,
#     so it is not a failure — and the stamp makes the target up-to-date, so the
#     (always-failing) compile is not re-run on the next build and an
#     already-built tree stays silent. The orchestrator only runs executable
#     regular files, so the stamp is invisible to it.
#   - Success: print one "  CC   <path>" line.
#   - Any other diagnostics (warnings, or a real error): print the "  CC <path>"
#     line and the captured output together in one write, so the diagnostic is
#     always attributed to its component. A real failure is NOT stamped, so a
#     genuine breakage keeps surfacing on every build instead of being memoised.
#   - A real failure also REMOVES the target. The build still does not halt, but
#     a broken component becomes absent rather than stale: whatever runs it next
#     fails loudly instead of silently exercising the last binary that compiled.
#     Without this a component can fail to build while `make` reports success and
#     the previous binary keeps being tested, which is indistinguishable from the
#     edit having worked.
# The recipe always exits 0 so one broken component never halts the wider build.
# Under V=1 the recipe is echoed before it runs, so the full invocation is
# visible, and the outcome is classified exactly as above: the stamp, the
# removal and the guards that read them do not depend on the verbosity.
define cc-component
	$(Q)out=$$($(1) 2>&1); st=$$?; \
	if [ $$st -ne 0 ] && printf '%s' "$$out" | grep -q '#error.*Architecture is not supported'; then \
	  printf '  $(C_SKIP)%-5s$(C_RST) %s (architecture-gated)\n' SKIP '$(call disp,$@)'; \
	  rm -f '$@'; : > '$@'; \
	elif [ -n "$$out" ]; then \
	  printf '  $(C_TAG)%-5s$(C_RST) %s\n%s\n' CC '$(call disp,$@)' "$$out" >&2; \
	  [ $$st -eq 0 ] || rm -f '$@'; \
	else \
	  printf '  $(C_TAG)%-5s$(C_RST) %s\n' CC '$(call disp,$@)'; \
	fi
endef

PREFIX ?= /usr/local

# Pinned rather than left to "the first target wins": the dependency files read
# in at the end of this makefile define rules of their own, and a rule read
# before this point would otherwise become what a bare `make` builds -- one
# object, reported as a successful build.
.DEFAULT_GOAL := all

.PHONY: all
all : build

# Create build directories (order-only prerequisites). mkdir -p also creates the
# parent $(ARCH_DIR), so making obj/ or components/ brings the arch dir with it.
$(COMP_DIR):
	@echo "Building $(call disp,$(ARCH_DIR)) ..."
	@mkdir -p "$(COMP_DIR)"

$(OBJ_DIR):
	@mkdir -p "$(OBJ_DIR)"

$(TEST_OBJ_DIR):
	@mkdir -p "$(TEST_OBJ_DIR)"

# Validate headers before building components. -Wno-unused-function because the
# point of this check is to compile the header as a translation unit of its own,
# where every static inline it defines is unused by construction; the check stays
# live for every real compile.
.PHONY: check-headers
check-headers: | $(COMP_DIR)
	$(Q)$(CC) $(ALL_CFLAGS) -Wno-unused-function -xc -fsyntax-only \
	    $(SRC_DIR)/include/kasld/vocabulary.h
	$(Q)$(CC) $(ALL_CFLAGS) -Wno-unused-function -xc -fsyntax-only \
	    $(SRC_DIR)/include/kasld/api.h

# A component compiles and links in one step, so the compiler names its
# dependency file after the -o path -- which is this directory, the deployable
# tree the orchestrator scans. prune-components deletes every regular file here
# that is not a component, so a .d written beside the binary would be destroyed
# on each build and never read, and check-component-sections reads whatever
# survives as an ELF. -MF puts it under obj/ instead, where the objects keep
# theirs; the comp_ prefix keeps a component from colliding with a src/ file of
# the same name, as rule_ and render_ already do for the objects.
COMP_DEPFLAGS = $(DEPFLAGS) -MF $(OBJ_DIR)/comp_$(@F).d

$(COMP_DIR)/%: $(COMP_SRC_DIR)/%.c Makefile | $(COMP_DIR) $(OBJ_DIR)
	$(call cc-component, $(CC) $(ALL_CFLAGS) $(COMP_DEPFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $< -o $@)

# Offset-table components #include a generated offsets/<name>.inc. The recorded
# dependencies name it once the component has been built, so this states it for
# the build that has no record yet.
$(COMP_DIR)/bpf_verifier_ksym: $(COMP_SRC_DIR)/offsets/bpf_verifier_ksym.inc
$(COMP_DIR)/dmesg_ex_handler_msr: $(COMP_SRC_DIR)/offsets/dmesg_ex_handler_msr.inc
$(COMP_DIR)/entrybleed: $(COMP_SRC_DIR)/offsets/entrybleed.inc
$(COMP_DIR)/qemu_tcg_iret: $(COMP_SRC_DIR)/offsets/qemu_tcg_iret.inc

# The components that decompress gzip, linked with zlib when it is available.
# This list is the only statement of which components need zlib: the link rule
# below, verify-zlib, and the build summary all read it, and CI and the VM
# harness check a build through verify-zlib rather than naming components
# themselves. A component added here is covered everywhere at once.
#
#   proc_config         reads /proc/config.gz
#   kernel_image_facts  reads the extent an EFI zboot vmlinuz declares inside
#                       its compressed payload
#
# Without zlib each spawns zcat instead. With neither, proc_config reads no
# config, while kernel_image_facts sizes an EFI zboot container by its file
# length -- a wider window, not a different claim.
ZLIB_COMPONENTS := proc_config kernel_image_facts

# The cross-deps prefix is a prerequisite where it exists, so populating it
# rebuilds these components. Without that, gaining zlib changes which RULE
# applies and leaves the objects alone: the build reports success while
# shipping binaries that shell out to zcat. $(wildcard) yields nothing when the
# prefix is absent, which is every host build and every cross build before
# cross-deps.
ZLIB_DEP := $(wildcard $(ZLIB_DIR)/$(_ARCH)/lib/libz.a)
ifeq ($(HAVE_ZLIB),1)
$(addprefix $(COMP_DIR)/,$(ZLIB_COMPONENTS)): $(COMP_DIR)/%: $(COMP_SRC_DIR)/%.c Makefile $(ZLIB_DEP) | $(COMP_DIR) $(OBJ_DIR)
	$(call cc-component, $(CC) $(ALL_CFLAGS) $(COMP_DEPFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) -DHAVE_ZLIB $< -lz -o $@)
endif

# Side-channel components: compile without optimization (-O0 overrides -O2).
# These rely on precise instruction ordering around timing measurements
# (rdtsc/rdtscp + mfence/lfence), speculative execution gadgets (asm goto),
# or Flush+Reload cache probing via volatile pointer accesses. The static
# pattern rule takes precedence over the generic $(COMP_DIR)/% rule above for
# the SIDECHANNEL_BINS (discovered by the KASLD_BUILD_NO_OPTIMIZE marker above).
# -U_FORTIFY_SOURCE drops the fortify define inherited from ALL_CFLAGS: it is a
# no-op at -O0 and glibc otherwise warns "_FORTIFY_SOURCE requires -O".
$(SIDECHANNEL_BINS): $(COMP_DIR)/%: $(COMP_SRC_DIR)/%.c Makefile | $(COMP_DIR) $(OBJ_DIR)
	$(call cc-component, $(CC) $(ALL_CFLAGS) $(COMP_DEPFLAGS) -O0 -U_FORTIFY_SOURCE $(ALL_LDFLAGS) -I$(SRC_DIR) $< -o $@)

# kernelsnitch: needs -lpthread (uses default -O2 for hash timing performance)
$(COMP_DIR)/kernelsnitch: $(COMP_SRC_DIR)/kernelsnitch.c Makefile | $(COMP_DIR) $(OBJ_DIR)
	$(call cc-component, $(CC) $(ALL_CFLAGS) $(COMP_DEPFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $< $(PTHREAD_LIBS) -o $@)

# =========================================================================
# Built-in components
#
# The component sources compiled as objects and linked into kasld, which
# dispatches on `--run-component <name>`. This is the shipped layout: one file,
# no component directory to find. The per-component binaries under
# $(COMP_DIR) are built as well, for running a technique on its own and for
# KASLD_COMPONENT_DIR, and are not installed.
#
# The component set comes from $(SRC_FILES) -- the SOURCES -- never from a glob
# of built objects. An object whose source was renamed or deleted survives
# under obj/ exactly as an orphaned binary survives under components/, and a
# glob would link it in and dispatch to it: a removed technique still running,
# from a source no longer in the tree, which is the failure prune-components
# exists to prevent. Reading the source list means a deleted component leaves
# the table by construction.
#
# `main` is renamed per component at the preprocessor so the entry points do
# not collide in one link, and KASLD_BUILTIN_NAME turns the component's
# metadata and explanation into symbols the dispatch table points at: as ELF
# sections they would concatenate in one link, with nothing marking where one
# component's ends. These objects are compiled separately from the
# per-component binaries, by rules that mirror theirs.
# =========================================================================
SCRIPT_DIR     := ./scripts
BUILTIN_OBJ_DIR := $(OBJ_DIR)/builtin
BUILTIN_COMPS   := $(patsubst $(COMP_SRC_DIR)/%.c,%,$(SRC_FILES))
BUILTIN_OBJS    := $(addprefix $(BUILTIN_OBJ_DIR)/,$(addsuffix .o,$(BUILTIN_COMPS)))
BUILTIN_TABLE   := $(BUILTIN_OBJ_DIR)/component_table.c

$(BUILTIN_OBJ_DIR):
	@mkdir -p "$(BUILTIN_OBJ_DIR)"

# One rule per component class, mirroring the binary rules above so a
# component is compiled the same way in both paths. -O0 for the side-channel
# set is per translation unit, so it survives a shared link untouched.
#
# Each object is compiled against its own declarations, generated in the same
# recipe from the same flags. No object depends on another component's, so an
# edit to one component re-derives one declaration file and recompiles one
# object.
define builtin-cc
	$(Q)$(SCRIPT_DIR)/gen-components.sh decl $(@:.o=.decl) '$(CC)' '$(1) -I$(SRC_DIR) -DKASLD_BUILTIN_NAME=$*' $<
	$(call cc-component, $(CC) $(1) $(DEPFLAGS) -I$(SRC_DIR) -DKASLD_BUILTIN_NAME=$* -include $(@:.o=.decl) -Dmain=comp_$*_main -c $< -o $@)
endef

$(BUILTIN_OBJ_DIR)/%.o: $(COMP_SRC_DIR)/%.c Makefile | $(BUILTIN_OBJ_DIR)
	$(call builtin-cc,$(ALL_CFLAGS))

ifeq ($(HAVE_ZLIB),1)
$(addprefix $(BUILTIN_OBJ_DIR)/,$(addsuffix .o,$(ZLIB_COMPONENTS))): $(BUILTIN_OBJ_DIR)/%.o: $(COMP_SRC_DIR)/%.c Makefile $(ZLIB_DEP) | $(BUILTIN_OBJ_DIR)
	$(call builtin-cc,$(ALL_CFLAGS) -DHAVE_ZLIB)
endif

$(addprefix $(BUILTIN_OBJ_DIR)/,$(addsuffix .o,$(SIDECHANNEL_COMPONENTS))): $(BUILTIN_OBJ_DIR)/%.o: $(COMP_SRC_DIR)/%.c Makefile | $(BUILTIN_OBJ_DIR)
	$(call builtin-cc,$(ALL_CFLAGS) -O0 -U_FORTIFY_SOURCE)

# The set of components this build links in, one name per line. A COMPONENTS
# selection that drops components changes no object, so without this file the
# table and the binary are left as the last, wider build made them: the
# component directory is pruned to the selection while kasld goes on carrying
# everything. The recipe runs on every build and rewrites the file only when the
# set differs, so an unchanged selection rebuilds nothing.
BUILTIN_SET := $(BUILTIN_OBJ_DIR)/component_set

.PHONY: FORCE
$(BUILTIN_SET): FORCE | $(BUILTIN_OBJ_DIR)
	@printf '%s\n' $(BUILTIN_COMPS) > '$@.tmp'; \
	if cmp -s '$@.tmp' '$@'; then rm -f '$@.tmp'; else mv -f '$@.tmp' '$@'; fi

# The dispatch table, generated from the source list. An arch-gated component
# compiles to a zero-byte stamp (cc-component, above), and a stamp is not a
# table entry: only objects carrying content are named, so the table holds
# exactly the components this architecture actually built. It is regenerated
# when an object or the set changed, which relinks the binary in either case.
$(BUILTIN_TABLE): $(BUILTIN_OBJS) $(BUILTIN_SET) Makefile | $(BUILTIN_OBJ_DIR)
	$(Q)$(SCRIPT_DIR)/gen-components.sh table $@ $(BUILTIN_OBJS)

# The script writes part of what each of these is compiled from.
$(BUILTIN_OBJS) $(BUILTIN_TABLE): $(SCRIPT_DIR)/gen-components.sh

BUILTIN_TABLE_OBJ := $(BUILTIN_OBJ_DIR)/component_table.o

$(BUILTIN_TABLE_OBJ): $(BUILTIN_TABLE) | $(BUILTIN_OBJ_DIR)
	$(call ccv,CC,$@)
	$(Q)$(CC) $(ALL_CFLAGS) -I$(SRC_DIR) -c $< -o $@

# Component binaries whose source is gone. A rename or a deletion leaves the old
# binary behind, and the orchestrator runs every executable it finds in this
# directory -- so a removed technique keeps running, from a source no longer in
# the tree, and its results merge with those of whatever replaced it. Neither
# make nor .DELETE_ON_ERROR sees this: the target is not out of date, it is no
# longer asked for. BIN_FILES is the set that should exist, so the rest is
# orphaned.
#
# A COMPONENTS selection reaches the directory the same way. Leaving the
# deselected binaries in place would ship them anyway, from an earlier build,
# which is the one outcome a build-time selection exists to prevent -- so the
# two reasons a binary goes are reported apart rather than both reading as a
# vanished source. Deleting them is also what makes the next unfiltered build
# whole again: an absent target is one make rebuilds, with nothing tracking the
# selection it was last given.
#
# Guarded on BIN_FILES being non-empty, so a source wildcard that came up empty
# would prune nothing rather than the whole directory. Only regular files
# directly in the directory are considered, and anything compiling concurrently
# is in BIN_FILES by construction, so -j is safe.
.PHONY: prune-components
prune-components: | $(COMP_DIR)
ifneq ($(strip $(BIN_FILES)),)
	@keep=" $(BIN_FILES) "; known=" $(ALL_BIN_FILES) "; \
	for f in "$(COMP_DIR)"/*; do \
	  [ -f "$$f" ] || continue; \
	  case "$$keep" in *" $$f "*) continue ;; esac; \
	  case "$$known" in \
	    *" $$f "*) why='not selected' ;; \
	    *) why='source removed' ;; \
	  esac; \
	  printf '  $(C_TAG)%-5s$(C_RST) %s (%s)\n' RM "$${f#./}" "$$why"; \
	  rm -f "$$f"; \
	done
endif

# Record the selection, or clear a record the current build has outgrown. Not a
# prerequisite of anything, so nothing rebuilds on it; it describes the tree
# rather than feeding it.
.PHONY: component-manifest
component-manifest: | $(OBJ_DIR)
ifeq ($(strip $(COMPONENT_PATTERNS)),)
	@rm -f '$(COMPONENT_MANIFEST)'
else
	@printf '%s\n' $(patsubst $(COMP_SRC_DIR)/%.c,%,$(SRC_FILES)) \
	    > '$(COMPONENT_MANIFEST)'
endif

.PHONY: build
build : check-headers prune-components component-manifest $(BIN_FILES) $(KASLD_BIN)

# -I$(SRC_DIR) so the orchestrator can include the component-side fact headers
# (task_size.h uses the same "include/kasld/..." form the
# components do).
# These three bake the version in through -DVERSION. make does not track a
# change of FLAGS, only of files, so a bump left the objects standing and the
# binary went on reporting the old number -- while a clean build, which is what
# CI does, reported the new one. The documented output samples then matched
# locally and not there. Depending on the file the version is read from is what
# ties the flag to something make can see.
$(OBJ_DIR)/orchestrator.o: $(KASLD_SRC) Makefile VERSION | $(OBJ_DIR)
	$(call ccv,CC,$@)
	$(Q)$(CC) $(ALL_CFLAGS) $(DEPFLAGS) $(PTHREAD_CFLAGS) -I$(SRC_DIR) -DVERSION='"$(VERSION)"' -c $< -o $@

$(OBJ_DIR)/render.o: $(RENDER_SRC) Makefile VERSION | $(OBJ_DIR)
	$(call ccv,CC,$@)
	$(Q)$(CC) $(ALL_CFLAGS) $(DEPFLAGS) -DVERSION='"$(VERSION)"' -I$(SRC_DIR) -c $< -o $@

# Per-mode render translation units (src/render/<mode>.c). Each gets its own
# object so editing one mode does not force the others to recompile.
$(OBJ_DIR)/render_%.o: $(SRC_DIR)/render/%.c Makefile VERSION | $(OBJ_DIR)
	$(call ccv,CC,$@)
	$(Q)$(CC) $(ALL_CFLAGS) $(DEPFLAGS) -DVERSION='"$(VERSION)"' -I$(SRC_DIR) -c $< -o $@

# Every other source directly under src/. All of them are told whether this
# build has threads: a source that takes a lock and is not told compiles the
# lock to nothing, and still builds and runs.
$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c Makefile | $(OBJ_DIR)
	$(call ccv,CC,$@)
	$(Q)$(CC) $(ALL_CFLAGS) $(DEPFLAGS) $(PTHREAD_CFLAGS) -I$(SRC_DIR) -c $< -o $@

# The engine's rules.
$(OBJ_DIR)/rule_%.o: $(SRC_DIR)/rules/%.c Makefile | $(OBJ_DIR)
	$(call ccv,CC,$@)
	$(Q)$(CC) $(ALL_CFLAGS) $(DEPFLAGS) -I$(SRC_DIR) -c $< -o $@

ORCH_OBJS := $(OBJ_DIR)/orchestrator.o $(OBJ_DIR)/discover.o \
    $(OBJ_DIR)/runner.o $(OBJ_DIR)/progress.o \
    $(OBJ_DIR)/self_exec.o \
    $(OBJ_DIR)/capture.o $(OBJ_DIR)/discard.o $(OBJ_DIR)/meta.o \
    $(OBJ_DIR)/environment.o $(OBJ_DIR)/render.o $(OBJ_DIR)/report.o \
    $(OBJ_DIR)/report_facts.o $(OBJ_DIR)/report_components.o \
    $(OBJ_DIR)/report_discards.o $(OBJ_DIR)/report_environment.o \
    $(OBJ_DIR)/report_hardening.o $(OBJ_DIR)/report_resolution.o \
    $(OBJ_DIR)/resolve.o $(OBJ_DIR)/memmap.o \
    $(OBJ_DIR)/section_query.o \
    $(RENDER_MODE_OBJS) $(OBJ_DIR)/region_info.o $(ENGINE_OBJS)

# The components are linked in, so this link reaches zlib where a component
# needs it. Only the objects that carry content are named: an arch-gated
# component compiles to a zero-byte stamp, which is not an object a linker can
# read, and the table does not name one either. That test runs in the recipe,
# so it reads the objects this build produced rather than the ones that were
# there when make expanded the rule.
$(KASLD_BIN): $(BUILTIN_TABLE_OBJ) $(ORCH_OBJS) $(BUILTIN_OBJS) | $(OBJ_DIR)
	$(call ccv,LD,$@)
	$(Q)$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) $(BUILTIN_TABLE_OBJ) $(ORCH_OBJS) $(shell for o in $(BUILTIN_OBJS); do [ -s "$$o" ] && printf '%s ' "$$o"; done) $(if $(filter 1,$(HAVE_ZLIB)),-lz,) $(PTHREAD_LIBS) -o $@

.PHONY: run
run : build
	$(KASLD_BIN)

# Unit tests
TEST_DIR := ./tests

# Test binaries carry the hermeticity probe: kasld_resolve records any kernel
# fact path resolved with no KASLD_SYSROOT set, and the harness fails the binary
# on it. A test that reads the machine it runs on is asserting against that
# machine's contents -- or against what that machine happens to lack, which its
# source does not reveal. Never set for a shipped build.
TEST_ALL_CFLAGS = $(ALL_CFLAGS) -DKASLD_HERMETIC_PROBE
TEST_BIN := $(TEST_OBJ_DIR)/test_kasld

# Unit tests of orchestrator internals (parsing, merge, anchor selection,
# render helpers). The orchestrator's main() is excluded under -DKASLD_TESTING;
# running the engine is test_resolve's, and engine-rule coverage lives in
# test_engine* below.
# test_kasld.c #includes render.c and each src/render/*.c so the renderer's
# static helpers (e.g. json_print_escaped, section_consensus) are reachable
# without exporting them across the public API.
$(TEST_BIN): $(TEST_DIR)/test_kasld.c $(KASLD_SRC) $(DISCOVER_SRC) $(RUNNER_SRC) $(PROGRESS_SRC) $(SELF_EXEC_SRC) $(CAPTURE_SRC) $(DISCARD_SRC) $(META_SRC) $(ENV_SRC) $(RENDER_SRC) $(RENDER_MODE_SRCS) $(ENGINE_MODEL_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) $(PTHREAD_CFLAGS) -DKASLD_TESTING -I$(SRC_DIR) $(TEST_DIR)/test_kasld.c $(PTHREAD_LIBS) -o $@

# Renderer unit tests (split from test_kasld.c). Same single-TU model — it
# #includes the orchestrator + render translation units directly, hence
# -DKASLD_TESTING + the pthread flags — but exercises render.c / render/*.c.
TEST_RENDER_BIN := $(TEST_OBJ_DIR)/test_render

$(TEST_RENDER_BIN): $(TEST_DIR)/test_render.c $(KASLD_SRC) $(DISCOVER_SRC) $(RUNNER_SRC) $(PROGRESS_SRC) $(SELF_EXEC_SRC) $(CAPTURE_SRC) $(DISCARD_SRC) $(META_SRC) $(ENV_SRC) $(RENDER_SRC) $(RENDER_MODE_SRCS) $(ENGINE_MODEL_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) $(PTHREAD_CFLAGS) -DKASLD_TESTING -I$(SRC_DIR) $(TEST_DIR)/test_render.c $(PTHREAD_LIBS) -o $@

# Estimate-core test (Stage A): standalone, links only estimate.c + quantities.c.
TEST_EST_BIN := $(TEST_OBJ_DIR)/test_estimate

$(TEST_EST_BIN): $(TEST_DIR)/test_estimate.c $(ESTIMATE_SRC) $(QUANTITIES_SRC) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_estimate.c $(ESTIMATE_SRC) $(QUANTITIES_SRC) -o $@

# Evidence-store test (Stage B): standalone, links only evidence.c.
TEST_EV_BIN := $(TEST_OBJ_DIR)/test_evidence

$(TEST_EV_BIN): $(TEST_DIR)/test_evidence.c $(EVIDENCE_SRC) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_evidence.c $(EVIDENCE_SRC) -o $@

# Align-helper test (header-only): exercises kasld_floor_text_base() and its
# pure core against every arch's sub-offset on the host. No .c sources to link.
TEST_ALIGN_BIN := $(TEST_OBJ_DIR)/test_align

$(TEST_ALIGN_BIN): $(TEST_DIR)/test_align.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_align.c -o $@

# Address-parser test (header-only): drives kasld_addr_parse()'s refusal paths,
# deriving the too-wide inputs from the build's own word so the same source is a
# real overflow on the 32-bit cross targets. No .c sources to link.
TEST_ADDRP_BIN := $(TEST_OBJ_DIR)/test_addr_parse

$(TEST_ADDRP_BIN): $(TEST_DIR)/test_addr_parse.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_addr_parse.c -o $@

# TASK_SIZE probe test (header-only): drives the boundary search and gap
# detection in task_size.h with a synthetic address space (an injected step, no
# mmap), so the pure logic runs on any host. Covers the porous / untrusted paths
# a normal-kernel VM boot cannot reach. No .c sources to link.
TEST_TS_BIN := $(TEST_OBJ_DIR)/test_task_size

$(TEST_TS_BIN): $(TEST_DIR)/test_task_size.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_task_size.c -o $@

# Prefetch scan edge-detection test (header-only): drives
# prefetch_scan_find_edge() with synthetic timing profiles. The x86_64-only
# header makes the suite inert on other hosts. No .c sources to link.
TEST_PREFETCH_SCAN_BIN := $(TEST_OBJ_DIR)/test_prefetch_scan

$(TEST_PREFETCH_SCAN_BIN): $(TEST_DIR)/test_prefetch_scan.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_prefetch_scan.c -o $@

# pin_cpu() cpuset-aware affinity test (header-only, x86_64-only cpu.h; inert
# elsewhere). No .c sources to link.
TEST_CPU_BIN := $(TEST_OBJ_DIR)/test_cpu

$(TEST_CPU_BIN): $(TEST_DIR)/test_cpu.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_cpu.c -o $@

# Component outcome classifier test (header-only): exercises
# kasld_classify_outcome() (outcome.h) — the reaped-status -> outcome mapping,
# incl. the SIGSYS-denial and exit-77/69 paths. No .c sources to link.
TEST_OUTCOME_BIN := $(TEST_OBJ_DIR)/test_outcome

$(TEST_OUTCOME_BIN): $(TEST_DIR)/test_outcome.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_outcome.c -o $@

# seccomp-exec: installs a minimal seccomp-BPF filter then execs its argv, so
# tests/container/run can run kasld under a container-shaped syscall gate
# (perf_event_open or execveat → EPERM or SIGSYS) without a container runtime.
# Standalone helper, no kasld sources to link.
SECCOMP_EXEC_BIN := $(TEST_OBJ_DIR)/seccomp-exec

$(SECCOMP_EXEC_BIN): $(TEST_DIR)/container/seccomp-exec.c | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) $(TEST_DIR)/container/seccomp-exec.c -o $@

# fork-fail.so: LD_PRELOAD shim that fails a fraction of fork() calls with
# EAGAIN, so tests/container/run can verify kasld stays coherent under a pids
# cgroup limit (docker --pids-limit / k8s pids.max) without a real cgroup.
FORK_FAIL_LIB := $(TEST_OBJ_DIR)/fork-fail.so

$(FORK_FAIL_LIB): $(TEST_DIR)/container/fork-fail.c | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) -O2 -fPIC -shared $(TEST_DIR)/container/fork-fail.c -o $@ -ldl

# Text-order classifier test (header-only): exercises classify_text_order().
TEST_TEXT_ORDER_BIN := $(TEST_OBJ_DIR)/test_text_order

$(TEST_TEXT_ORDER_BIN): $(TEST_DIR)/test_text_order.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_text_order.c -o $@

# Entry-text era test (header-only): exercises the landmark collection and era
# classification in entry_text_era.h against in-memory kallsyms streams. The
# x86_64-only header makes the suite inert on other hosts. No .c sources to
# link.
TEST_ETE_BIN := $(TEST_OBJ_DIR)/test_entry_text_era

$(TEST_ETE_BIN): $(TEST_DIR)/test_entry_text_era.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_entry_text_era.c -o $@

# EntryBleed slot-profile decision: exercises mapped_slot_count() against the
# profile shapes a KPTI-on Intel part produces. x86_64-only component, so the
# suite is inert on other hosts.
TEST_EB_BIN := $(TEST_OBJ_DIR)/test_entrybleed

$(TEST_EB_BIN): $(TEST_DIR)/test_entrybleed.c $(SRC_DIR)/components/entrybleed.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_entrybleed.c -o $@

# Kernel image-size readers test (header-only): exercises the Image header / ELF
# / System.map / gzip-ISIZE parsers in kasld/kernel_image.h against crafted
# fixtures under a temporary KASLD_SYSROOT. No .c sources to link.
TEST_KIMG_BIN := $(TEST_OBJ_DIR)/test_kernel_image

$(TEST_KIMG_BIN): $(TEST_DIR)/test_kernel_image.c $(SRC_DIR)/components/kernel_image_facts.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_kernel_image.c -o $@

# Engine test (Stage C/D): links the engine core + ALL ported rules. Linking the
# whole rules/ wildcard (rather than a hand-maintained subset) means adding a
# rule + its test needs no Makefile edit, and a rule can never be silently left
# out of the test build. Unreferenced rules just link unused.
TEST_ENG_BIN := $(TEST_OBJ_DIR)/test_engine

$(TEST_ENG_BIN): $(TEST_DIR)/test_engine.c $(ENGINE_CORE) $(RULE_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_engine.c $(ENGINE_CORE) $(RULE_SRCS) -o $@

# Integration test: the FULL production rule registry (engine_rules.c + every
# rules/*.c) against leak-bearing synthetic evidence.
TEST_INT_BIN := $(TEST_OBJ_DIR)/test_engine_integration
$(TEST_INT_BIN): $(TEST_DIR)/test_engine_integration.c $(ENGINE_CORE) $(ENGINE_RULES_SRC) $(RULE_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_engine_integration.c $(ENGINE_CORE) $(ENGINE_RULES_SRC) $(RULE_SRCS) -o $@

# Resolving a run: resolve.c #included, over records filled in by hand and with
# the full production rule registry linked.
TEST_RESOLVE_BIN := $(TEST_OBJ_DIR)/test_resolve
$(TEST_RESOLVE_BIN): $(TEST_DIR)/test_resolve.c $(RESOLVE_SRC) $(REPORT_SRC) $(REGIONS_SRC) $(CAPTURE_SRC) $(DISCARD_SRC) $(DISCOVER_SRC) $(META_SRC) $(RUNNER_SRC) $(PROGRESS_SRC) $(SELF_EXEC_SRC) $(ENGINE_CORE) $(ENGINE_RULES_SRC) $(RULE_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) $(PTHREAD_CFLAGS) -DKASLD_TESTING -I$(SRC_DIR) $(TEST_DIR)/test_resolve.c $(ENGINE_CORE) $(ENGINE_RULES_SRC) $(RULE_SRCS) $(PTHREAD_LIBS) -o $@

# Component parser test: dmesg_mem_init_kernel_layout's layout-dump parser,
# exercised by #including the component (its main renamed). No extra link inputs
# — the component pulls its helpers from headers.
TEST_DMESG_BIN := $(TEST_OBJ_DIR)/test_dmesg_layout
$(TEST_DMESG_BIN): $(TEST_DIR)/test_dmesg_layout.c $(SRC_DIR)/components/dmesg_mem_init_kernel_layout.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_layout.c -o $@

# BTF reader parser test: btf_facts's struct-size parser, exercised
# by #including the component (its main renamed) against hand-built BTF blobs.
TEST_BTF_BIN := $(TEST_OBJ_DIR)/test_btf
$(TEST_BTF_BIN): $(TEST_DIR)/test_btf.c $(SRC_DIR)/components/btf_facts.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_btf.c -o $@

# dmesg_backtrace block parser: #includes the component (main renamed), driven
# over a staged KASLD_SYSROOT /var/log/dmesg covering the CR3 context tagging.
TEST_BACKTRACE_BIN := $(TEST_OBJ_DIR)/test_dmesg_backtrace
$(TEST_BACKTRACE_BIN): $(TEST_DIR)/test_dmesg_backtrace.c $(SRC_DIR)/components/dmesg_backtrace.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_backtrace.c -o $@

# dmesg_free_reserved_area region choice: #includes the component (main
# renamed), driven over a staged KASLD_SYSROOT /var/log/dmesg.
TEST_FREED_BIN := $(TEST_OBJ_DIR)/test_dmesg_free_reserved_area
$(TEST_FREED_BIN): $(TEST_DIR)/test_dmesg_free_reserved_area.c $(SRC_DIR)/components/dmesg_free_reserved_area.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_free_reserved_area.c -o $@

# The perf readers that report a code address: #includes both components (mains
# renamed), driven over a ring built by the test.
TEST_PERFCODE_BIN := $(TEST_OBJ_DIR)/test_perf_code_address
$(TEST_PERFCODE_BIN): $(TEST_DIR)/test_perf_code_address.c $(SRC_DIR)/components/perf_event_open.c $(SRC_DIR)/components/perf_text_poke_leak.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_perf_code_address.c -o $@

# boot_config provenance: #includes the component (main renamed), driven over a
# staged KASLD_SYSROOT to assert keyed configs stay CONF_PARSED while the
# unkeyed /boot/config is demoted to CONF_HEURISTIC (and never shadows a keyed).
TEST_BOOTCFG_BIN := $(TEST_OBJ_DIR)/test_boot_config
$(TEST_BOOTCFG_BIN): $(TEST_DIR)/test_boot_config.c $(SRC_DIR)/components/boot_config.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_boot_config.c -o $@

# proc_config facts: #includes the component (main renamed) and hands it an open
# config, so no decompressor is needed to assert what it states.
TEST_PROCCFG_BIN := $(TEST_OBJ_DIR)/test_proc_config
$(TEST_PROCCFG_BIN): $(TEST_DIR)/test_proc_config.c $(SRC_DIR)/components/proc_config.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_config.c -o $@

# dmesg_kaslr_disabled classification: #includes the component (main renamed),
# driven over a staged KASLD_SYSROOT /var/log/dmesg to assert only whitelisted
# opt-out phrases pin to default and unrecognized lines emit nothing.
TEST_KASLRDIS_BIN := $(TEST_OBJ_DIR)/test_dmesg_kaslr_disabled
$(TEST_KASLRDIS_BIN): $(TEST_DIR)/test_dmesg_kaslr_disabled.c $(SRC_DIR)/components/dmesg_kaslr_disabled.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_kaslr_disabled.c -o $@

# dmesg_mem_sizes parser: #includes the component (main renamed), driven over a
# staged KASLD_SYSROOT /var/log/dmesg to assert the section sum is emitted only
# when every figure is present, that "cma-reserved" is not read as "reserved",
# and that a reserved figure below the section total yields neither bound.
TEST_MEMSIZES_BIN := $(TEST_OBJ_DIR)/test_dmesg_mem_sizes
$(TEST_MEMSIZES_BIN): $(TEST_DIR)/test_dmesg_mem_sizes.c $(SRC_DIR)/components/dmesg_mem_sizes.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_mem_sizes.c -o $@

# dmesg_e820_memory_map parser: #includes the component (main renamed), driven
# over a staged KASLD_SYSROOT /var/log/dmesg to assert that a RAM base is claimed
# only where an entry starts at 0, and that RAM buffers and unusable entries are
# not read as RAM.
TEST_E820_BIN := $(TEST_OBJ_DIR)/test_dmesg_e820_memory_map
$(TEST_E820_BIN): $(TEST_DIR)/test_dmesg_e820_memory_map.c $(SRC_DIR)/components/dmesg_e820_memory_map.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_e820_memory_map.c -o $@

# dmesg_efi_memmap parser: #includes the component (main renamed), driven over a
# staged KASLD_SYSROOT /var/log/dmesg to assert that an entry's type is read in
# every layout the kernel has printed, and that a map which does not show the
# top of RAM yields none.
TEST_EFIMAP_BIN := $(TEST_OBJ_DIR)/test_dmesg_efi_memmap
$(TEST_EFIMAP_BIN): $(TEST_DIR)/test_dmesg_efi_memmap.c $(SRC_DIR)/components/dmesg_efi_memmap.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_efi_memmap.c -o $@

# sysfs_devicetree_memory covering completeness: #includes the component (main
# renamed), driven over a staged KASLD_SYSROOT binary device tree to assert a
# complete map emits hull+extents, a buffer-filling reg withholds the map, >64
# banks falls back to hull-only, and an EFI boot states nothing.
TEST_DTMEM_BIN := $(TEST_OBJ_DIR)/test_sysfs_devicetree_memory
$(TEST_DTMEM_BIN): $(TEST_DIR)/test_sysfs_devicetree_memory.c $(SRC_DIR)/components/sysfs_devicetree_memory.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_devicetree_memory.c -o $@

# sysfs_devicetree_initrd extent boundary: #includes the component (main
# renamed), driven over a staged KASLD_SYSROOT chosen node to assert the
# exclusive linux,initrd-end property becomes an inclusive extent, and that an
# absent or degenerate end publishes the start alone.
TEST_DTINITRD_BIN := $(TEST_OBJ_DIR)/test_sysfs_devicetree_initrd
$(TEST_DTINITRD_BIN): $(TEST_DIR)/test_sysfs_devicetree_initrd.c $(SRC_DIR)/components/sysfs_devicetree_initrd.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_devicetree_initrd.c -o $@

# sysfs_devicetree_kernel_end inclusivity: the component is #included (main
# renamed) and driven over a staged chosen node, asserting that the half-open
# linux,kernel-end property becomes an inclusive extent top. The byte matters
# in both directions kernel_image_phys_bound reads the top, and in one of them
# it raises a floor.
TEST_DTKEND_BIN := $(TEST_OBJ_DIR)/test_sysfs_devicetree_kernel_end
$(TEST_DTKEND_BIN): $(TEST_DIR)/test_sysfs_devicetree_kernel_end.c $(SRC_DIR)/components/sysfs_devicetree_kernel_end.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_devicetree_kernel_end.c -o $@

# proc_net_sock_ptr hashed-pointer rejection: the component is #included (main
# renamed) so its classify_sock_ptr() is unit-tested, and it is driven over a
# staged KASLD_SYSROOT /proc/net/unix to assert the batch-decline + real-emit.
TEST_SOCKPTR_BIN := $(TEST_OBJ_DIR)/test_proc_net_sock_ptr
$(TEST_SOCKPTR_BIN): $(TEST_DIR)/test_proc_net_sock_ptr.c $(SRC_DIR)/components/proc_net_sock_ptr.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_net_sock_ptr.c -o $@

# ptdump_kernel_page_tables / kmemleak: each component is #included (main
# renamed) and driven over a staged KASLD_SYSROOT debugfs file to assert the
# page-table image-base recovery and the kmemleak direct-map witness.
TEST_PTDUMP_BIN := $(TEST_OBJ_DIR)/test_ptdump
$(TEST_PTDUMP_BIN): $(TEST_DIR)/test_ptdump.c $(SRC_DIR)/components/ptdump_kernel_page_tables.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_ptdump.c -o $@

TEST_KMEMLEAK_BIN := $(TEST_OBJ_DIR)/test_kmemleak
$(TEST_KMEMLEAK_BIN): $(TEST_DIR)/test_kmemleak.c $(SRC_DIR)/components/kmemleak.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_kmemleak.c -o $@

# alsa_seq_ext_ptr publication gate: the component #included (main renamed) and
# seq_addr_usable() exercised over addresses taken from the architecture's own
# windows. Host-agnostic (no live /dev/snd/seq; the round trip cannot be
# staged, so only the gate is covered).
TEST_ALSA_SEQ_BIN := $(TEST_OBJ_DIR)/test_alsa_seq_ext_ptr
$(TEST_ALSA_SEQ_BIN): $(TEST_DIR)/test_alsa_seq_ext_ptr.c $(SRC_DIR)/components/alsa_seq_ext_ptr.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_alsa_seq_ext_ptr.c -o $@

TEST_RV64NOSEED_BIN := $(TEST_OBJ_DIR)/test_riscv64_no_seed
$(TEST_RV64NOSEED_BIN): $(TEST_DIR)/test_riscv64_no_seed.c $(SRC_DIR)/components/riscv64_no_seed.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_riscv64_no_seed.c -o $@

TEST_ARM64NOSEED_BIN := $(TEST_OBJ_DIR)/test_arm64_no_seed
$(TEST_ARM64NOSEED_BIN): $(TEST_DIR)/test_arm64_no_seed.c $(SRC_DIR)/components/arm64_no_seed.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_arm64_no_seed.c -o $@

TEST_IOMEM_BIN := $(TEST_OBJ_DIR)/test_proc_iomem_kernel
$(TEST_IOMEM_BIN): $(TEST_DIR)/test_proc_iomem_kernel.c $(SRC_DIR)/components/proc_iomem_kernel.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_iomem_kernel.c -o $@

TEST_ZFSDBG_BIN := $(TEST_OBJ_DIR)/test_zfs_dbgmsg
$(TEST_ZFSDBG_BIN): $(TEST_DIR)/test_zfs_dbgmsg.c $(SRC_DIR)/components/zfs_dbgmsg.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_zfs_dbgmsg.c -o $@

# dmesg_ex_handler_msr: the component is #included (main renamed) so rip_owner()
# is unit-tested, and it is driven over a staged KASLD_SYSROOT /var/log/dmesg,
# which is what decides whether the faulting address is the image's own.
TEST_EXMSR_BIN := $(TEST_OBJ_DIR)/test_dmesg_ex_handler_msr
$(TEST_EXMSR_BIN): $(TEST_DIR)/test_dmesg_ex_handler_msr.c $(SRC_DIR)/components/dmesg_ex_handler_msr.c $(SRC_DIR)/components/offsets/dmesg_ex_handler_msr.inc $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_ex_handler_msr.c -o $@

# dmesg_last_pfn: the component is #included (main renamed) and driven over a
# staged KASLD_SYSROOT /var/log/dmesg.
TEST_LASTPFN_BIN := $(TEST_OBJ_DIR)/test_dmesg_last_pfn
$(TEST_LASTPFN_BIN): $(TEST_DIR)/test_dmesg_last_pfn.c $(SRC_DIR)/components/dmesg_last_pfn.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_last_pfn.c -o $@

# cmdline_memmap: the component is #included (main renamed) and driven over a
# staged KASLD_SYSROOT /proc/cmdline.
TEST_CMDMEMMAP_BIN := $(TEST_OBJ_DIR)/test_cmdline_memmap
$(TEST_CMDMEMMAP_BIN): $(TEST_DIR)/test_cmdline_memmap.c $(SRC_DIR)/components/cmdline_memmap.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_cmdline_memmap.c -o $@

# mmap_*_va_bits: the one component that builds on this architecture is #included
# (main renamed) with mmap replaced by a simulated address space.
TEST_MMAPVA_BIN := $(TEST_OBJ_DIR)/test_mmap_va_bits
$(TEST_MMAPVA_BIN): $(TEST_DIR)/test_mmap_va_bits.c $(wildcard $(SRC_DIR)/components/mmap_*_va_bits.c) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_mmap_va_bits.c -o $@

TEST_WCHAN_BIN := $(TEST_OBJ_DIR)/test_proc_stat_wchan
$(TEST_WCHAN_BIN): $(TEST_DIR)/test_proc_stat_wchan.c $(SRC_DIR)/components/proc_stat_wchan.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_stat_wchan.c -o $@

TEST_FWMEMMAP_BIN := $(TEST_OBJ_DIR)/test_sysfs_firmware_memmap
$(TEST_FWMEMMAP_BIN): $(TEST_DIR)/test_sysfs_firmware_memmap.c $(SRC_DIR)/components/sysfs_firmware_memmap.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_firmware_memmap.c -o $@

TEST_META_ELF_BIN := $(TEST_OBJ_DIR)/test_meta_elf
$(TEST_META_ELF_BIN): $(TEST_DIR)/test_meta_elf.c $(META_SRC) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_meta_elf.c -o $@

TEST_XEN_NOTES_BIN := $(TEST_OBJ_DIR)/test_sysfs_kernel_notes_xen
$(TEST_XEN_NOTES_BIN): $(TEST_DIR)/test_sysfs_kernel_notes_xen.c $(SRC_DIR)/components/sysfs_kernel_notes_xen.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_kernel_notes_xen.c -o $@

TEST_PHYS32_RELOC_BIN := $(TEST_OBJ_DIR)/test_sysfs_kernel_notes_phys32_reloc
$(TEST_PHYS32_RELOC_BIN): $(TEST_DIR)/test_sysfs_kernel_notes_phys32_reloc.c $(SRC_DIR)/components/sysfs_kernel_notes_phys32_reloc.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_kernel_notes_phys32_reloc.c -o $@

TEST_MEMINFO_FACTS_BIN := $(TEST_OBJ_DIR)/test_meminfo_facts
$(TEST_MEMINFO_FACTS_BIN): $(TEST_DIR)/test_meminfo_facts.c $(SRC_DIR)/components/meminfo_facts.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_meminfo_facts.c -o $@

TEST_CPUINFO_FACTS_BIN := $(TEST_OBJ_DIR)/test_cpuinfo_facts
$(TEST_CPUINFO_FACTS_BIN): $(TEST_DIR)/test_cpuinfo_facts.c $(SRC_DIR)/components/cpuinfo_facts.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_cpuinfo_facts.c -o $@

TEST_FIRMWARE_MEMMAP_BIN := $(TEST_OBJ_DIR)/test_firmware_memmap
$(TEST_FIRMWARE_MEMMAP_BIN): $(TEST_DIR)/test_firmware_memmap.c $(SRC_DIR)/components/firmware_memmap.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_firmware_memmap.c -o $@

TEST_PROC_CPUINFO_BIN := $(TEST_OBJ_DIR)/test_proc_cpuinfo
$(TEST_PROC_CPUINFO_BIN): $(TEST_DIR)/test_proc_cpuinfo.c $(SRC_DIR)/components/proc_cpuinfo.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_cpuinfo.c -o $@

TEST_ZONEINFO_BIN := $(TEST_OBJ_DIR)/test_proc_zoneinfo
$(TEST_ZONEINFO_BIN): $(TEST_DIR)/test_proc_zoneinfo.c $(SRC_DIR)/components/proc_zoneinfo.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_zoneinfo.c -o $@

TEST_PROCMOD_BIN := $(TEST_OBJ_DIR)/test_proc_modules
$(TEST_PROCMOD_BIN): $(TEST_DIR)/test_proc_modules.c $(SRC_DIR)/components/proc_modules.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_modules.c -o $@

TEST_MEMBLK_BIN := $(TEST_OBJ_DIR)/test_sysfs_memory_blocks
$(TEST_MEMBLK_BIN): $(TEST_DIR)/test_sysfs_memory_blocks.c $(SRC_DIR)/components/sysfs_memory_blocks.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_memory_blocks.c -o $@

# proc_timer_list hashed-pointer rejection: same slab/pointer-alignment gate as
# proc_net_sock_ptr, unit-tested (classify_timer_base) + staged /proc/timer_list.
TEST_TIMERLIST_BIN := $(TEST_OBJ_DIR)/test_proc_timer_list
$(TEST_TIMERLIST_BIN): $(TEST_DIR)/test_proc_timer_list.c $(SRC_DIR)/components/proc_timer_list.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_timer_list.c -o $@

# Build/target width check (header-only): the two mismatch signals and, mostly,
# the paths that must NOT report one. Driven over a staged KASLD_SYSROOT.
TEST_TMODEL_BIN := $(TEST_OBJ_DIR)/test_target_model

$(TEST_TMODEL_BIN): $(TEST_DIR)/test_target_model.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_target_model.c -o $@

# Kernel identity under KASLD_SYSROOT (header-only): release and version taken
# from a captured /proc/version, the environment override, and the fallbacks
# that must leave uname(2)'s own fields alone.
TEST_UNAME_BIN := $(TEST_OBJ_DIR)/test_uname

$(TEST_UNAME_BIN): $(TEST_DIR)/test_uname.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_uname.c -o $@

# proc_kallsyms masked-probe + address width: the kptr_restrict all-zero
# detection and the refusal of a symbol address wider than this build's word,
# over a staged /proc/kallsyms (main renamed).
TEST_KALLSYMS_BIN := $(TEST_OBJ_DIR)/test_proc_kallsyms
$(TEST_KALLSYMS_BIN): $(TEST_DIR)/test_proc_kallsyms.c $(SRC_DIR)/components/proc_kallsyms.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_proc_kallsyms.c -o $@

# tracefs_available_filter_addrs bounding + record skip + address width: the
# lowest/highest kernel-text witnesses, the __ftrace_invalid_address___ skip,
# and the refusal of an over-wide address, over a staged KASLD_SYSROOT
# available_filter_functions_addrs (main renamed).
TEST_AVAILFILTER_BIN := $(TEST_OBJ_DIR)/test_tracefs_available_filter_addrs
$(TEST_AVAILFILTER_BIN): $(TEST_DIR)/test_tracefs_available_filter_addrs.c $(SRC_DIR)/components/tracefs_available_filter_addrs.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_tracefs_available_filter_addrs.c -o $@

# dmesg physical-reservation parsers: the four restructured components
# (reserved_mem / swiotlb / crashkernel / cma) #included (main renamed) and
# driven over a staged KASLD_SYSROOT /var/log/dmesg; asserts per-region ranges.
TEST_DMESG_RESV_SRCS := $(SRC_DIR)/components/dmesg_reserved_mem.c \
	$(SRC_DIR)/components/dmesg_swiotlb.c \
	$(SRC_DIR)/components/dmesg_crashkernel.c \
	$(SRC_DIR)/components/dmesg_cma_reserved.c
TEST_DMESG_RESV_BIN := $(TEST_OBJ_DIR)/test_dmesg_reservations
$(TEST_DMESG_RESV_BIN): $(TEST_DIR)/test_dmesg_reservations.c $(TEST_DMESG_RESV_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_dmesg_reservations.c -o $@

# Physical address 0: the readers with no suite of their own #included (main
# renamed) and driven over a staged KASLD_SYSROOT that puts 0 in what they read.
TEST_ZEROADDR_SRCS := $(SRC_DIR)/components/dmesg_fake_numa_init.c \
	$(SRC_DIR)/components/dmesg_early_init_dt_add_memory_arch.c \
	$(SRC_DIR)/components/dmesg_free_area_init_node.c \
	$(SRC_DIR)/components/dmesg_mmu_idmap.c \
	$(SRC_DIR)/components/dmesg_node_data.c \
	$(SRC_DIR)/components/dmesg_ramdisk.c \
	$(SRC_DIR)/components/dmesg_reserved_mem_opensbi.c \
	$(SRC_DIR)/components/sysfs_devicetree_uefi_mmap.c
TEST_ZEROADDR_BIN := $(TEST_OBJ_DIR)/test_zero_address
$(TEST_ZEROADDR_BIN): $(TEST_DIR)/test_zero_address.c $(TEST_ZEROADDR_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_zero_address.c -o $@

# boot_params_e820 RAM-covering test: the component #included (main renamed) and
# driven over a staged KASLD_SYSROOT zero-page; asserts the per-RAM-entry extents.
TEST_BPE820_BIN := $(TEST_OBJ_DIR)/test_boot_params_e820
$(TEST_BPE820_BIN): $(TEST_DIR)/test_boot_params_e820.c $(SRC_DIR)/components/boot_params_e820.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_boot_params_e820.c -o $@

# boot_params_facts setup-header test: the component #included (main renamed) and
# driven over a staged KASLD_SYSROOT boot_params; asserts that a header the EFI
# stub synthesized yields no build-time fact, and that a copied one still does.
TEST_BPFACTS_BIN := $(TEST_OBJ_DIR)/test_boot_params_facts
$(TEST_BPFACTS_BIN): $(TEST_DIR)/test_boot_params_facts.c $(SRC_DIR)/components/boot_params_facts.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_boot_params_facts.c -o $@

# proc_kcore ELF program-header scan: the component #included (main renamed) and
# driven over a staged KASLD_SYSROOT /proc/kcore; the only coverage of the parse
# (the live component is CAP_SYS_RAWIO-gated, so it is dark in the fixtures).
# The report model builder. Pure data in, pure data out -- no engine, no
# renderer, no host -- so the test needs neither a staged sysroot nor a built
# component, and asserts invariants rather than agreement with any format.
TEST_REPORT_BIN := $(TEST_OBJ_DIR)/test_report
$(TEST_REPORT_BIN): $(TEST_DIR)/test_report.c $(REPORT_SRC) $(ESTIMATE_SRC) $(QUANTITIES_SRC) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_report.c -o $@

TEST_KCORE_BIN := $(TEST_OBJ_DIR)/test_kcore
$(TEST_KCORE_BIN): $(TEST_DIR)/test_kcore.c $(SRC_DIR)/components/proc_kcore.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_kcore.c -o $@

# kernfs_ns_hash salt recovery: the component #included (main renamed) and its
# pure recovery functions exercised over synthesised cookies — unique recovery,
# the offset-table base pin, the patched-kernel no-op, and salt discrimination.
# Host-agnostic (no live getdents64; the seek-cookie path cannot be staged).
TEST_KERNFS_BIN := $(TEST_OBJ_DIR)/test_kernfs_ns_hash
$(TEST_KERNFS_BIN): $(TEST_DIR)/test_kernfs_ns_hash.c $(SRC_DIR)/components/kernfs_ns_hash.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_kernfs_ns_hash.c -o $@

# keyring index-ordering model: the component #included (main renamed) and its
# index-hash + assoc_array model exercised over fixed addresses — a pinned order
# vector from a real pre-fix kernel, the flat-bucket floor, unique base recovery
# over a bounded grid, and the patched-kernel no-op. Host-agnostic (no live
# keyring; pure computation on supplied addresses).
TEST_KEYRING_IDX_BIN := $(TEST_OBJ_DIR)/test_keyring_index_order
$(TEST_KEYRING_IDX_BIN): $(TEST_DIR)/test_keyring_index_order.c $(SRC_DIR)/components/keyring_index_order.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_keyring_index_order.c -o $@

# sysfs_uio_map address-kind decision: /sys/class/uio/*/maps/*/addr holds a
# logical, virtual or physical value and sysfs exposes no memtype, so the kind
# is decided from the value. Covers both regimes via the extracted decision,
# and the wire path over a staged sysroot. Host-agnostic (no live UIO device;
# probes are placed relative to the compiled regime's own threshold).
TEST_UIO_MAP_BIN := $(TEST_OBJ_DIR)/test_sysfs_uio_map
$(TEST_UIO_MAP_BIN): $(TEST_DIR)/test_sysfs_uio_map.c $(SRC_DIR)/components/sysfs_uio_map.c $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_uio_map.c -o $@

# sysfs / ACPI / DT leak-parser tests: each component #included (main renamed)
# and driven over a staged KASLD_SYSROOT fixture tree reproducing the kernel ABI.
TEST_PARSERS_SRCS := $(SRC_DIR)/components/sysfs_efi_runtime_map.c \
	$(SRC_DIR)/components/efi_present.c \
	$(SRC_DIR)/components/acpi_mrrm.c \
	$(SRC_DIR)/components/sysfs_cbmem_address.c \
	$(SRC_DIR)/components/sysfs_cxl_region.c \
	$(SRC_DIR)/components/sysfs_qcom_rmtfs_mem.c \
	$(SRC_DIR)/components/sysfs_iommu_reserved_regions.c \
	$(SRC_DIR)/components/sysfs_devicetree_elfcorehdr.c \
	$(SRC_DIR)/components/sysfs_nd_region.c \
	$(SRC_DIR)/components/sysfs_uio_map.c \
	$(SRC_DIR)/components/sysfs_iscsi_transport_handle.c \
	$(SRC_DIR)/components/sysfs_devicetree_mmio.c \
	$(SRC_DIR)/components/sysfs_pci_resource.c \
	$(SRC_DIR)/components/tracefs_printk_formats.c \
	$(SRC_DIR)/components/sysfs_devicetree_reserved_memory.c
TEST_PARSERS_BIN := $(TEST_OBJ_DIR)/test_sysfs_parsers
$(TEST_PARSERS_BIN): $(TEST_DIR)/test_sysfs_parsers.c $(TEST_PARSERS_SRCS) $(HDRS) | $(TEST_OBJ_DIR)
	$(call ccv,CCLD,$@)
	$(Q)$(CC) $(TEST_ALL_CFLAGS) $(ALL_LDFLAGS) -I$(SRC_DIR) $(TEST_DIR)/test_sysfs_parsers.c -o $@

.PHONY: test
# Test headers carry behaviour, not just declarations: test_harness.h runs the
# suite, and test_sysroot.h makes the staged tree and registers its removal.
# They are not in $(HDRS), which is the product's headers, so a test binary had
# no dependency on them at all -- editing one left every binary stale while the
# build reported success, and a measurement of the edit measured the build
# before it.
TEST_HDRS := $(wildcard $(TEST_DIR)/*.h)

TEST_ALL_BINS := $(TEST_BIN) \
  $(TEST_RENDER_BIN) \
  $(TEST_EST_BIN) \
  $(TEST_EV_BIN) \
  $(TEST_ALIGN_BIN) \
  $(TEST_ADDRP_BIN) \
  $(TEST_TMODEL_BIN) \
  $(TEST_UNAME_BIN) \
  $(TEST_TS_BIN) \
  $(TEST_PREFETCH_SCAN_BIN) \
  $(TEST_CPU_BIN) \
  $(TEST_OUTCOME_BIN) \
  $(TEST_TEXT_ORDER_BIN) \
  $(TEST_ETE_BIN) \
  $(TEST_EB_BIN) \
  $(TEST_KIMG_BIN) \
  $(TEST_ENG_BIN) \
  $(TEST_INT_BIN) \
  $(TEST_RESOLVE_BIN) \
  $(TEST_DMESG_BIN) \
  $(TEST_BACKTRACE_BIN) \
  $(TEST_FREED_BIN) $(TEST_PERFCODE_BIN) \
  $(TEST_BOOTCFG_BIN) \
  $(TEST_PROCCFG_BIN) \
  $(TEST_KASLRDIS_BIN) \
  $(TEST_MEMSIZES_BIN) \
  $(TEST_EFIMAP_BIN) \
  $(TEST_E820_BIN) \
  $(TEST_DTMEM_BIN) \
  $(TEST_DTINITRD_BIN) \
  $(TEST_DTKEND_BIN) \
  $(TEST_SOCKPTR_BIN) \
  $(TEST_TIMERLIST_BIN) \
  $(TEST_KALLSYMS_BIN) \
  $(TEST_AVAILFILTER_BIN) \
  $(TEST_BTF_BIN) \
  $(TEST_DMESG_RESV_BIN) \
  $(TEST_ZEROADDR_BIN) \
  $(TEST_BPE820_BIN) \
  $(TEST_BPFACTS_BIN) \
  $(TEST_PARSERS_BIN) \
  $(TEST_KCORE_BIN) \
  $(TEST_REPORT_BIN) \
  $(TEST_PTDUMP_BIN) \
  $(TEST_KMEMLEAK_BIN) \
  $(TEST_ALSA_SEQ_BIN) \
  $(TEST_RV64NOSEED_BIN) \
  $(TEST_ARM64NOSEED_BIN) \
  $(TEST_IOMEM_BIN) \
  $(TEST_UIO_MAP_BIN) \
  $(TEST_ZFSDBG_BIN) \
  $(TEST_WCHAN_BIN) \
  $(TEST_MMAPVA_BIN) \
  $(TEST_EXMSR_BIN) \
  $(TEST_LASTPFN_BIN) \
  $(TEST_CMDMEMMAP_BIN) \
  $(TEST_FWMEMMAP_BIN) \
  $(TEST_ZONEINFO_BIN) \
  $(TEST_META_ELF_BIN) \
  $(TEST_XEN_NOTES_BIN) \
  $(TEST_PHYS32_RELOC_BIN) \
  $(TEST_MEMINFO_FACTS_BIN) \
  $(TEST_CPUINFO_FACTS_BIN) \
  $(TEST_FIRMWARE_MEMMAP_BIN) \
  $(TEST_PROC_CPUINFO_BIN) \
  $(TEST_PROCMOD_BIN) \
  $(TEST_MEMBLK_BIN) \
  $(TEST_KERNFS_BIN) \
  $(TEST_KEYRING_IDX_BIN)

$(TEST_ALL_BINS): $(TEST_HDRS)

test : $(KASLD_BIN) $(TEST_ALL_BINS)
	@$(TEST_DIR)/run-all
	@$(TEST_DIR)/check-render-width
	@$(MAKE) --no-print-directory lint

# Static guards ("lint"): source-invariant greps, the 32-bit narrowing check,
# and shellcheck over all shipped shell scripts (extra/ + tests/) — no compiled
# unit-test binaries. Run after the unit tests by `make test`, and standalone by
# `make lint`.
#
# The guards are independent of each other, so run-guards runs them JOBS at a
# time (one per core by default, JOBS=1 for one at a time) and prints each one's
# output in the order listed here rather than the order they finish, so the
# transcript does not depend on the scheduling. Every guard runs even after one
# fails, and lint's exit status is non-zero if any did.
LINT_RUNNER := $(TEST_DIR)/run-guards

.PHONY: docs
# Rewrite the parts of the documentation that are assembled from the tree rather
# than written by hand. Each generated block names the command that produces it,
# and the guard that re-derives it fails `lint` when the committed text and the
# tree disagree -- so this target is how a drift is resolved, never how it is
# discovered.
docs :
	@$(SCRIPT_DIR)/gen-guard-table.sh write
	@$(SCRIPT_DIR)/gen-usage-options.sh write
	@$(SCRIPT_DIR)/gen-region-table.sh write

.PHONY: lint
lint :
	@$(LINT_RUNNER) \
	    $(TEST_DIR)/check-rule-registry \
	    $(TEST_DIR)/check-render-registry \
	    $(TEST_DIR)/check-test-checks \
	    $(TEST_DIR)/check-self-edges \
	    $(TEST_DIR)/check-rule-purity \
	    $(TEST_DIR)/check-extent-callers \
	    $(TEST_DIR)/check-covering-consumers \
	    $(TEST_DIR)/check-discard-ledger \
	    $(TEST_DIR)/check-discard-accounting \
	    $(TEST_DIR)/check-discard-report \
	    $(TEST_DIR)/check-scalar-seed-order \
	    $(TEST_DIR)/check-vantage-coverage \
	    $(TEST_DIR)/check-test-staging \
	    $(TEST_DIR)/check-truncation \
	    $(TEST_DIR)/check-addr-parse \
	    $(TEST_DIR)/check-hostname-scrub \
	    $(TEST_DIR)/check-absence-vs-denial \
	    $(TEST_DIR)/check-component-output \
	    $(TEST_DIR)/check-component-announces \
	    $(TEST_DIR)/check-component-meta \
	    $(TEST_DIR)/check-component-tests \
	    $(TEST_DIR)/check-component-docs \
	    $(TEST_DIR)/check-component-cap \
	    $(TEST_DIR)/check-components-built \
	    $(TEST_DIR)/check-component-sections \
	    $(TEST_DIR)/check-startup-code \
	    $(TEST_DIR)/check-component-ascii \
	    $(TEST_DIR)/check-log-prefixes \
	    $(TEST_DIR)/check-live-probes \
	    $(TEST_DIR)/check-fact-source \
	    $(TEST_DIR)/check-bundle-prepare \
	    $(TEST_DIR)/check-bundle-containment \
	    $(TEST_DIR)/check-host-build \
	    $(TEST_DIR)/check-env-switches \
	    $(TEST_DIR)/check-json-partial-skip \
	    $(TEST_DIR)/check-json-schema \
	    $(TEST_DIR)/check-slots-subset \
	    $(TEST_DIR)/check-asm-syntax \
	    $(TEST_DIR)/check-clang-build \
	    $(TEST_DIR)/check-hash-parity \
	    $(TEST_DIR)/check-text-floor \
	    $(TEST_DIR)/check-text-region \
	    $(TEST_DIR)/check-confidence-floor \
	    $(TEST_DIR)/check-arch-bound-derivation \
	    $(TEST_DIR)/check-text-provenance \
	    $(TEST_DIR)/check-arch-macros \
	    $(TEST_DIR)/check-lattice-seam \
	    $(TEST_DIR)/check-page-offset-substitution \
	    $(TEST_DIR)/check-render-default \
	    $(TEST_DIR)/check-image-size \
	    $(TEST_DIR)/check-image-align \
	    $(TEST_DIR)/check-doc-alignment \
	    $(TEST_DIR)/check-dram-base \
	    $(TEST_DIR)/check-zero-address \
	    $(TEST_DIR)/check-fdt-unflatten \
	    $(TEST_DIR)/check-ksymoff \
	    $(TEST_DIR)/check-manpages \
	    $(TEST_DIR)/check-readout-docs \
	    $(TEST_DIR)/check-doc-structure \
	    $(TEST_DIR)/check-doc-voice \
	    $(TEST_DIR)/check-doc-identifiers \
	    $(TEST_DIR)/check-diagram-data \
	    $(TEST_DIR)/check-diagram-palette \
	    $(TEST_DIR)/check-arch-axes \
	    $(TEST_DIR)/check-arch-headers \
	    $(TEST_DIR)/check-arch-dispatch \
	    $(TEST_DIR)/check-arch-names \
	    $(TEST_DIR)/check-macro-claims \
	    $(TEST_DIR)/check-fail-closed \
	    $(TEST_DIR)/check-guard-docs \
	    $(TEST_DIR)/check-matrix-summary \
	    $(TEST_DIR)/check-version \
	    $(TEST_DIR)/check-posture-diff \
	    $(TEST_DIR)/check-posture-summary \
	    $(TEST_DIR)/check-validators \
	    $(TEST_DIR)/check-env-docs \
	    $(TEST_DIR)/check-shellcheck \
	    $(TEST_DIR)/check-fuzz-harnesses \
	    $(TEST_DIR)/check-make-deps \
	    $(TEST_DIR)/check-caller-flags \
	    $(TEST_DIR)/check-cross-triple \
	    $(TEST_DIR)/check-cross-skips \
	    $(TEST_DIR)/check-vm-ledger \
	    $(TEST_DIR)/check-ledger-readers \
	    $(TEST_DIR)/check-zlib-components \
	    $(TEST_DIR)/check-component-prune \
	    $(TEST_DIR)/check-builtin-components \
	    $(TEST_DIR)/check-suite-registry \
	    $(TEST_DIR)/check-layers \
	    $(TEST_DIR)/check-headers-alone \
	    $(TEST_DIR)/check-layout-const \
	    $(TEST_DIR)/check-render-no-acquire \
	    $(TEST_DIR)/check-property-arches \
	    $(TEST_DIR)/check-baseline \
	    $(TEST_DIR)/check-render-parity \
	    $(TEST_DIR)/check-render-color \
	    $(TEST_DIR)/check-wire-text \
	    $(TEST_DIR)/check-sysroot-containment \
	    $(TEST_DIR)/check-uname-release \
	    $(TEST_DIR)/check-version-logic \
	    $(TEST_DIR)/hardening-fixtures \
	    $(TEST_DIR)/cli-flags

.PHONY: test-integration
test-integration : $(TEST_INT_BIN)
	$(TEST_INT_BIN)

# Container / cgroup execution harness (opt-in: snapshots the live host and runs
# live cpuset probes, so it is not part of the hermetic `make test`). The x86_32
# coupled-arch soundness case needs the i686 cross binary (`make cross`); it
# skips cleanly if absent.
.PHONY: test-container
test-container : build $(SECCOMP_EXEC_BIN) $(FORK_FAIL_LIB)
	@SECCOMP_EXEC=$(SECCOMP_EXEC_BIN) FORK_FAIL_LIB=$(FORK_FAIL_LIB) $(TEST_DIR)/container/run

.PHONY: test-estimate
test-estimate : $(TEST_EST_BIN)
	$(TEST_EST_BIN)

.PHONY: test-evidence
test-evidence : $(TEST_EV_BIN)
	$(TEST_EV_BIN)

.PHONY: test-dmesg-layout
test-dmesg-layout : $(TEST_DMESG_BIN)
	$(TEST_DMESG_BIN)

.PHONY: test-btf
test-btf : $(TEST_BTF_BIN)
	$(TEST_BTF_BIN)

.PHONY: test-dmesg-reservations
test-dmesg-reservations : $(TEST_DMESG_RESV_BIN)
	$(TEST_DMESG_RESV_BIN)

.PHONY: test-zero-address
test-zero-address : $(TEST_ZEROADDR_BIN)
	$(TEST_ZEROADDR_BIN)

.PHONY: test-boot-params-e820
test-boot-params-e820 : $(TEST_BPE820_BIN)
	$(TEST_BPE820_BIN)

.PHONY: test-boot-params-facts
test-boot-params-facts : $(TEST_BPFACTS_BIN)
	$(TEST_BPFACTS_BIN)

.PHONY: test-sysfs-parsers
test-sysfs-parsers : $(TEST_PARSERS_BIN)
	$(TEST_PARSERS_BIN)

# Cross-architecture engine test: runs the integration test under qemu-user for
# each 64-bit target (exercises arch-gated rules on their arch). Needs the
# musl-cross toolchains on PATH + qemu-user in QEMU_DIR;
# silently skips any target whose toolchain/qemu is absent. Not part of `make
# test` (host-only, no qemu dependency).
.PHONY: test-cross
test-cross :
	$(TEST_DIR)/test-cross

# Build-variation sweep: build the product several ways (optimisation level,
# stack protector, PIE mode, compiler) and assert every build renders the same
# analysis over the host-arch fixtures. A disagreement is implementation-defined
# behaviour the baseline build happens to render favourably, so this is a
# soundness gate, not a build-configuration preference. Each variant builds into
# its own BUILD_DIR under build/variants, leaving build/ alone. Standalone: one
# full build per variant, so it is not part of `make test`.
.PHONY: test-build-variants
test-build-variants :
	$(TEST_DIR)/test-build-variants

# Offline soundness gate: run extra/validate-bundle over the truth-bearing
# fixtures (meta anonymized: 0) and assert the resolved window contains the real
# base. Standalone (needs jq, the per-arch binaries from `make cross`, and
# qemu-user in QEMU_DIR for foreign arches) — the reproducible, boot-free
# complement to tests/vm/run.
.PHONY: test-fixtures
test-fixtures :
	$(TEST_DIR)/validate-fixtures

# Truth-free complement: assert the GUARANTEED window does not move when a
# fakeable input (MemTotal/LowTotal) is shrunk, across the WHOLE fixture corpus
# (incl. anonymized) — catches the "container-faked value reaches the guaranteed
# window" class on every coupled arch, not just the truth-bearing captures.
.PHONY: test-fixtures-perturb
test-fixtures-perturb :
	$(TEST_DIR)/validate-fixtures --perturb

# Optional line-coverage report for the engine + rules (build/coverage/). Uses
# --coverage (gcc and clang) + the compiler's own gcov — no extra package for
# the text summary; HTML appears only if lcov+genhtml are installed. The normal
# build/test never use --coverage, so this adds no dependency to them. For a
# clang toolchain: make coverage GCOV="llvm-cov gcov".
.PHONY: coverage
coverage :
	CC="$(CC)" $(TEST_DIR)/coverage

# End-to-end coverage of the real kasld binary (orchestrator engine-bridge +
# main + render — the parts -DKASLD_TESTING hides from `make coverage`). Runs
# the instrumented binary live + over the x86_64 fixtures, natively; x86_64 host
# only. Same optional/no-extra-dep story as `coverage`.
# The components are linked into kasld, so the instrumented link needs them and
# the dispatch table. Which objects carry content, and whether zlib is linked,
# are answers this file already holds, so they are passed in rather than
# rediscovered by the harness. Depends on `build` so they exist.
.PHONY: coverage-e2e
coverage-e2e : build
	CC="$(CC)" \
	KASLD_E2E_OBJS="$(BUILTIN_TABLE_OBJ) $(shell for o in $(BUILTIN_OBJS); do [ -s "$$o" ] && printf '%s ' "$$o"; done)" \
	KASLD_E2E_LIBS="$(if $(filter 1,$(HAVE_ZLIB)),-lz,)" \
	$(TEST_DIR)/coverage-e2e

# The two reports taken together. coverage hides main() and the engine bridge
# behind -DKASLD_TESTING; coverage-e2e has those and none of the unit paths, so
# neither figure alone says whether a file is tested. This reads the gcov data
# both leave behind and reports the union; it runs neither, so a stale half
# misreports and should be re-run first.
.PHONY: coverage-union
coverage-union :
	$(Q)$(TEST_DIR)/coverage-union

# CI entrypoint: the full host test suite. Deterministic, no qemu/cross needed;
# `make` halts on the first failing test binary (each returns non-zero on
# failure). For cross-arch coverage run `make test-cross` and `tests/replay`.
.PHONY: check
check : test
	@echo "OK: host test suite passed."

.PHONY: test-engine
test-engine : $(TEST_ENG_BIN)
	$(TEST_ENG_BIN)


# Parser fuzz harnesses (tests/fuzz/, opt-in). Each builds against libFuzzer
# with ASan + UBSan. Requires clang or another compiler shipping
# -fsanitize=fuzzer; the host build never touches these. The default build
# graph does NOT depend on fuzz, so the absence of clang/libFuzzer is invisible
# unless the operator asks for it. See tests/fuzz/README.md for run options.
FUZZ_CC      ?= clang
FUZZ_CFLAGS  ?= -O1 -g -fsanitize=fuzzer,address,undefined -DKASLD_TESTING -I src
FUZZ_OUT     := $(BUILD_DIR)/fuzz
# Derived from the tree, not listed: a hand-maintained list is a second
# inventory, and a harness missing from it is never built — which reads as
# "nothing to report" rather than as a harness nobody compiles.
FUZZ_TARGETS := $(patsubst tests/fuzz/%.c,%,$(wildcard tests/fuzz/fuzz_*.c))
FUZZ_BINS    := $(addprefix $(FUZZ_OUT)/,$(FUZZ_TARGETS))

# A harness names the parser it drives by #including the source file holding
# it, so most of the program arrives through that one translation unit. What
# does not is the estimate lattice, the quantity table and the report builder,
# which the harness over the report model drives from outside.
FUZZ_SRCS    := src/estimate.c src/quantities.c src/report.c

# Everything a harness could pull in through its #include, plus the headers
# those read. Prerequisites, not inputs: the sources arrive through the
# harness's own translation unit, but without naming them here a harness never
# relinks when one of them changes -- an edit to the parsers leaves a stale
# binary in place, the guard links nothing, and it passes. That is how a missing
# object reached CI from a green local run.
#
# Deliberately a wildcard rather than the list of files today's harnesses name.
# A hand-kept list has to be extended whenever a harness includes something new,
# and forgetting reinstates exactly the silent staleness this exists to prevent
# -- a failure that shows up as a guard passing, which is the hardest kind to
# notice. Relinking every harness costs a few seconds.
FUZZ_DEPS    := $(wildcard src/*.c src/render/*.c src/rules/*.c \
                           src/components/*.c src/include/kasld/*.h \
                           src/include/kasld/arch/*.h)

# Makefile included: the link line itself lives here, so a change to which
# objects are linked has to invalidate the binaries too. Without it, dropping an
# object from FUZZ_SRCS leaves working binaries in place and the guard passes on
# a link that would no longer succeed.
$(FUZZ_OUT)/% : tests/fuzz/%.c $(FUZZ_SRCS) $(FUZZ_DEPS) Makefile
	@mkdir -p "$(FUZZ_OUT)"
	$(call ccv,CCLD,$@)
	$(Q)$(FUZZ_CC) $(FUZZ_CFLAGS) "$<" $(FUZZ_SRCS) -o "$@"

.PHONY: fuzz
fuzz : $(FUZZ_BINS)
	@echo "Fuzz harnesses built in $(FUZZ_OUT)."
	@echo "Run e.g.: $(FUZZ_OUT)/fuzz_capture_result tests/fuzz/corpus/capture_result/"


# clean removes what a build produces and keeps $(DEPS_DIR): the zlib source
# and the prefixes cross-deps built from it are fetched rather than built, and a
# cross build that finds no prefix goes on without zlib. The work directory
# there holds only what a failed cross-deps build left behind, and goes.
# distclean removes the dependencies as well.
.PHONY: clean
clean :
	@echo "Cleaning $(call disp,$(BUILD_DIR)) (keeping $(call disp,$(DEPS_DIR))) ..."
	@if [ -d "$(BUILD_DIR)" ]; then \
	  find "$(BUILD_DIR)" -mindepth 1 -maxdepth 1 ! -name '$(notdir $(DEPS_DIR))' \
	    -exec rm -rf {} +; \
	fi
	@rm -rf "$(DEPS_DIR)/work"

.PHONY: distclean
distclean :
	@echo "Cleaning $(call disp,$(BUILD_DIR)) ..."
	@rm -rf "$(BUILD_DIR)"


# Install kasld, which carries its components, plus ksymoff, the docs and the
# man pages. The per-component binaries are a development convenience and are
# not installed: nothing looks for them, and installing them would put a second
# copy of every technique on the target for no reader.
#
# $(KASLD_BIN) names exactly one path, so the test binaries in
# $(BUILD_DIR)/tests/ and the fuzz harnesses in $(BUILD_DIR)/fuzz/ -- siblings
# of $(OBJ_DIR) -- cannot be reached by it. The target also depends on `build`,
# not on `test` or `fuzz`, so neither is even built by an install-only
# invocation.
.PHONY: install
install : build
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 755 $(KASLD_BIN) "$(DESTDIR)$(PREFIX)/bin/kasld"
	install -m 755 extra/ksymoff "$(DESTDIR)$(PREFIX)/bin/ksymoff"
	@# A version that installed a component directory here put one binary per
	@# technique in it, and the installed kasld read them. This kasld carries
	@# its components and never looks at the path, so those binaries are inert
	@# -- but they are a tree of old copies of every technique, left where an
	@# operator finds them and cannot tell which build they came from. Removing
	@# the directory makes an upgrade leave nothing behind. uninstall already
	@# treats this path as ours, and nothing but components was installed into
	@# it.
	rm -rf "$(DESTDIR)$(PREFIX)/libexec/kasld"
	install -d "$(DESTDIR)$(PREFIX)/share/doc/kasld"
	cp -R docs README.md LICENSE THIRD-PARTY-NOTICES.md "$(DESTDIR)$(PREFIX)/share/doc/kasld/"
	install -d "$(DESTDIR)$(PREFIX)/share/man/man1"
	install -m 644 man/kasld.1 man/ksymoff.1 "$(DESTDIR)$(PREFIX)/share/man/man1/"

# STRIP defaults to the toolchain's, so a cross-installed tree gets binutils
# matching the binaries rather than the host's. CROSS_COMPILE is honoured for
# the same reason: applying the host strip to a foreign ELF fails, and failing
# loudly at install time is better than shipping whatever it left behind.
STRIP ?= $(CROSS_COMPILE)strip

# install-strip — install, then strip what was installed. The GNU Coding
# Standards name, since that is what packaging tooling already looks for.
#
# Debug info is most of the file: an unstripped aarch64 build is far larger than
# a stripped one, which on a small flash rootfs decides whether it fits. What
# makes this safe is that each component's metadata and explanation are ordinary
# const arrays the dispatch table points at, so they live in .rodata and the
# relocations are resolved at link time -- strip takes the symbol names, not the
# data. So --explain and the hardening report survive; installcheck proves it
# rather than this comment asserting it.
#
# The installed copy is stripped, never build/: stripping there would leave make
# holding up-to-date targets whose debug info is gone, and every later debugging
# session would pay for it silently.
#
# Only ELF files are passed to strip. ksymoff installs into the same bin/ and is
# a shell script, which strip rejects outright -- and a future script alongside
# it would break this target the same way, so the type is tested rather than the
# name being special-cased.
.PHONY: install-strip
install-strip : install
	@n=0; \
	for f in "$(DESTDIR)$(PREFIX)/bin"/*; do \
	  [ -f "$$f" ] || continue; \
	  case "$$(od -An -c -N4 "$$f" 2>/dev/null | tr -d ' ')" in \
	    177ELF*) ;; \
	    *) continue ;; \
	  esac; \
	  $(STRIP) "$$f" || exit 1; \
	  n=$$((n + 1)); \
	done; \
	echo "install-strip: stripped $$n binaries in $(DESTDIR)$(PREFIX)" 

.PHONY: uninstall
uninstall :
	rm -f "$(DESTDIR)$(PREFIX)/bin/kasld"
	rm -f "$(DESTDIR)$(PREFIX)/bin/ksymoff"
	rm -rf "$(DESTDIR)$(PREFIX)/libexec/kasld"
	rm -rf "$(DESTDIR)$(PREFIX)/share/doc/kasld"
	rm -f "$(DESTDIR)$(PREFIX)/share/man/man1/kasld.1"
	rm -f "$(DESTDIR)$(PREFIX)/share/man/man1/ksymoff.1"

# Post-install smoke test (GNU `installcheck` convention). Runs the INSTALLED
# bin/kasld and confirms it runs the components it carries -- which, since
# nothing is installed beside it, is also a check that the binary needs nothing
# beside it. Assumes `install` already ran with the same PREFIX/DESTDIR; it
# validates an installed tree (possibly a DESTDIR staging root before
# packaging), so it deliberately does not depend on the `install` target. Runs
# unprivileged and keys on the JSON per-component `outcome` records -- emitted
# for every component that executed, whatever leaks the host actually yields --
# so it asserts that the components ran, not leak success or the process exit
# code. Uses only grep, no JSON parser.
.PHONY: installcheck
# Running proves only that the dispatch works. A build whose metadata arrays
# were emptied, or whose table lost its pointers to them, would run every
# component and report the same count while --explain and the hardening report
# said nothing, so the two assertions after the count hold the metadata itself
# against whatever the packaging pipeline did -- ours or a distro's.
#
# The explain floor is a fraction of the components that ran, not a fixed
# number: a tree built with a COMPONENTS selection carries fewer of them, and a
# fixed floor would read that as lost metadata. What it is really watching for
# takes the count to zero, so a fraction still catches it. The hardening floor
# stays absolute -- that report's fixed sections carry it well past twenty
# however few components are built in.
installcheck :
	@bin="$(DESTDIR)$(PREFIX)/bin/kasld"; \
	if [ ! -x "$$bin" ]; then \
	  echo "installcheck: FAIL - $$bin not found or not executable" >&2; \
	  echo "  run 'make install' with a matching PREFIX/DESTDIR first" >&2; \
	  exit 1; \
	fi; \
	out=$$("$$bin" -j -f -q 2>/dev/null) || true; \
	n=$$(printf '%s\n' "$$out" | grep -c '"outcome"'); \
	if [ "$$n" -gt 0 ]; then \
	  echo "installcheck: OK ($$n built-in components ran)"; \
	else \
	  echo "installcheck: FAIL - bin/kasld ran no components" >&2; \
	  echo "  the installed binary carries its components; none of them ran" >&2; \
	  exit 1; \
	fi; \
	need=$$((n / 2)); [ "$$need" -ge 1 ] || need=1; \
	e=$$("$$bin" --explain 2>/dev/null | grep -c 'Reads\|Parses\|Probes\|Searches'); \
	if [ "$$e" -lt "$$need" ]; then \
	  echo "installcheck: FAIL - --explain yielded $$e technique lines," \
	       "expected at least $$need for $$n components" >&2; \
	  echo "  the installed binary carries no component explanations" >&2; \
	  exit 1; \
	fi; \
	h=$$("$$bin" -H 2>/dev/null | wc -l); \
	if [ "$$h" -lt 20 ]; then \
	  echo "installcheck: FAIL - hardening report was $$h lines" >&2; \
	  echo "  the installed binary carries no component metadata" >&2; \
	  exit 1; \
	fi; \
	echo "installcheck: OK (metadata intact: $$e explain lines, $$h hardening lines)"


# Cross-compile all supported architectures with `make cross` — a local,
# musl-only mirror of the CI / release matrices. Expects <triple>-gcc on PATH;
# absent toolchains are skipped. Both the cross-tools/musl-cross triple names and
# the short musl-cross-make names are listed so either musl toolchain set works.
# GNU is intentionally absent (releases are built with musl). armeb is
# musl-cross-make-only — cross-tools/musl-cross provides no armeb toolchain.

# Per-triple build requirements, echoed for the cross loop.
#
# armeb: the toolchain defaults to BE32 (word-invariant), and a big-endian arm
# kernel from ARMv6 on runs its userspace BE8 (byte-invariant). A BE32 binary
# faults on its first instruction there and dies before main(), so an armeb
# build without -mbe8 cannot run on the kernels it is built to inspect. Under
# qemu-user it runs either way, which is why the difference goes unnoticed
# without a VM boot.
.PHONY: cross-arch-flags
cross-arch-flags :
	@case '$(TRIPLE)' in \
	armeb-*) echo '-mbe8' ;; \
	*) echo '' ;; \
	esac

# What the cross loop passes, as CROSS_CFLAGS / CROSS_LDFLAGS: the arch flags
# above, plus the dependency prefix for this triple when `cross-deps` has
# populated one. Absent, the flags are the arch flags alone and the zlib probe
# simply fails, leaving ZLIB_COMPONENTS to decompress by running zcat instead.
# Kept separate from cross-arch-flags because zlib itself is compiled with the
# arch flags and must not be told to search a prefix it is being built into.
.PHONY: cross-extra-flags
cross-extra-flags :
	@af=$$($(MAKE) --no-print-directory cross-arch-flags TRIPLE='$(TRIPLE)'); \
	pfx='$(ZLIB_DIR)/$(TRIPLE)'; \
	if [ -f "$$pfx/lib/libz.a" ]; then \
	  echo "$$af -I$$pfx/include -L$$pfx/lib"; \
	else \
	  echo "$$af"; \
	fi

# Static zlib for the cross targets. No musl toolchain ships one, so without
# this every cross build has HAVE_ZLIB empty and ZLIB_COMPONENTS decompress by
# running zcat from the target's PATH — which a minimal or embedded userland
# need not have, in a binary whose whole point is to be self-contained.
#
# Pinned by version and checksum: the build must not vary with whatever upstream
# publishes today. Set KASLD_ZLIB_TARBALL to a local copy to build offline; the
# checksum is verified either way.
#
# Not part of `cross`. Building a dependency is a separate, network-touching
# step, and `cross` stays usable without it.
#
# TRIPLE=<triple> builds one target instead of every present toolchain. The
# release matrix carries float and ABI variants that CROSS_TARGETS does not
# list, so it names its triple rather than relying on that list.
#
# --disable-crcvx turns off zlib's s390x vector CRC-32, which tests
# HWCAP_S390_VX: glibc's name for the bit musl calls HWCAP_S390_VXRS, so with it
# enabled zlib does not compile for the musl s390x target (upstream
# madler/zlib#1253). It has no effect on any other target.
#
# The pin, ZLIB_VERSION and ZLIB_SHA256, is set beside DEPS_DIR.
#
# Two sources, same bytes. The GitHub release is first because the release
# matrix fans out twenty-two jobs that all fetch this at once, which zlib.net
# is a single host serving; it stays as the fallback.
ZLIB_URLS    := https://github.com/madler/zlib/releases/download/v$(ZLIB_VERSION)/zlib-$(ZLIB_VERSION).tar.gz \
                https://zlib.net/fossils/zlib-$(ZLIB_VERSION).tar.gz

.PHONY: cross-deps
cross-deps :
	@set -e; \
	command -v sha256sum >/dev/null 2>&1 || \
	  { echo "cross-deps: sha256sum not found" >&2; exit 1; }; \
	src='$(DEPS_DIR)/src'; mkdir -p "$$src"; \
	tb="$${KASLD_ZLIB_TARBALL:-$$src/zlib-$(ZLIB_VERSION).tar.gz}"; \
	ok() { [ -f "$$1" ] && \
	  [ "$$(sha256sum <"$$1" | cut -d' ' -f1)" = '$(ZLIB_SHA256)' ]; }; \
	if ! ok "$$tb"; then \
	  if [ -n "$${KASLD_ZLIB_TARBALL:-}" ]; then \
	    echo "cross-deps: KASLD_ZLIB_TARBALL=$$tb is not zlib-$(ZLIB_VERSION)" >&2; \
	    echo "  expected $(ZLIB_SHA256)" >&2; \
	    echo "  got      $$(sha256sum <"$$tb" 2>/dev/null | cut -d' ' -f1)" >&2; \
	    exit 1; \
	  fi; \
	  command -v curl >/dev/null 2>&1 || \
	    { echo "cross-deps: curl not found; set KASLD_ZLIB_TARBALL" >&2; exit 1; }; \
	  rm -f "$$tb"; \
	  for url in $(ZLIB_URLS); do \
	    echo "  FETCH zlib-$(ZLIB_VERSION) ($$url)"; \
	    curl -fsSL --retry 3 --retry-delay 2 -o "$$tb.part" "$$url" || continue; \
	    if ok "$$tb.part"; then mv -f "$$tb.part" "$$tb"; break; fi; \
	    echo "  checksum mismatch from $$url" >&2; \
	    echo "    expected $(ZLIB_SHA256)" >&2; \
	    echo "    got      $$(sha256sum <"$$tb.part" | cut -d' ' -f1)" >&2; \
	    rm -f "$$tb.part"; \
	  done; \
	  rm -f "$$tb.part"; \
	fi; \
	ok "$$tb" || \
	  { echo "cross-deps: no source matching $(ZLIB_SHA256)" >&2; exit 1; }; \
	built=0; have=0; absent=0; \
	for triple in $${TRIPLE:-$(CROSS_TARGETS)}; do \
	  command -v $${triple}-gcc >/dev/null 2>&1 || { absent=$$((absent+1)); continue; }; \
	  pfx='$(ZLIB_DIR)'/$$triple; \
	  if [ -f "$$pfx/lib/libz.a" ]; then have=$$((have+1)); continue; fi; \
	  af=$$($(MAKE) --no-print-directory cross-arch-flags TRIPLE=$$triple); \
	  wd='$(DEPS_DIR)'/work/$$triple; rm -rf "$$wd"; mkdir -p "$$wd"; \
	  tar xzf "$$tb" -C "$$wd" --strip-components=1; \
	  ( cd "$$wd" && CHOST=$$triple CC=$${triple}-gcc AR=$${triple}-ar \
	      RANLIB=$${triple}-ranlib CFLAGS="-O2 $$af" \
	      ./configure --static --disable-crcvx --prefix="$$pfx" \
	        >configure.log 2>&1 \
	    && $(MAKE) libz.a >build.log 2>&1 \
	    && $(MAKE) install >>build.log 2>&1 ) \
	    || { echo "!!! zlib FAILED: $$triple (logs in $$wd)" >&2; exit 1; }; \
	  rm -rf "$$wd"; \
	  echo "  ZLIB  $$triple"; built=$$((built+1)); \
	done; \
	echo "cross-deps: $$built built, $$have already present, $$absent toolchain-absent"

# Check that a build links zlib into every component in ZLIB_COMPONENTS. One
# that lost it still builds and still runs, and on a target without zcat quietly
# stops decompressing -- invisible in a build log, and the failure a static
# binary is shipped to avoid. CI runs this on every release build and the VM
# harness before it boots one, so neither names the components itself.
#
# The binary that ships is kasld, so what is checked is what it is linked from:
# each listed component's built-in object must call into zlib, which it does
# only when compiled with HAVE_ZLIB, and kasld itself must carry zlib. The
# standalone binaries are held to the same, since KASLD_COMPONENT_DIR runs them.
#
# gzdopen is the symbol tested because the components call it and because it is
# present whichever way zlib is linked: defined (T) in a static release binary,
# an undefined reference (U) in an object and in a dynamically linked host
# build. A symbol internal to zlib, such as inflate, is absent from the latter
# and would fail a build that is perfectly good; `nm -D` is no help either,
# since a static binary has no dynamic symbol table for it to read.
# TRIPLE selects one target; without it, every CROSS_TARGETS triple whose
# toolchain is installed.
VERIFY_ZLIB_FILES := $(addprefix obj/builtin/,$(addsuffix .o,$(ZLIB_COMPONENTS))) \
                     kasld $(addprefix components/,$(ZLIB_COMPONENTS))

.PHONY: verify-zlib
verify-zlib :
	@set -e; checked=0; \
	for triple in $${TRIPLE:-$(CROSS_TARGETS)}; do \
	  if ! command -v $${triple}-gcc >/dev/null 2>&1; then \
	    [ -z "$${TRIPLE:-}" ] && continue; \
	    echo "verify-zlib: $${triple}-gcc not found" >&2; exit 1; \
	  fi; \
	  d='$(BUILD_DIR)'/$$($${triple}-gcc -dumpmachine); \
	  for f in $(VERIFY_ZLIB_FILES); do \
	    [ -s "$$d/$$f" ] || \
	      { echo "verify-zlib: $$f was not built for $$triple ($$d)" >&2; exit 1; }; \
	    $${triple}-nm "$$d/$$f" 2>/dev/null | grep -qE ' [UTt] gzdopen$$' || \
	      { echo "verify-zlib: $$f is not linked against zlib for $$triple" >&2; \
	        echo "  run: make cross-deps TRIPLE=$$triple, then rebuild" >&2; exit 1; }; \
	  done; \
	  checked=$$((checked + 1)); \
	done; \
	[ "$$checked" -gt 0 ] || { echo "verify-zlib: no cross toolchain found" >&2; exit 1; }; \
	echo "verify-zlib: kasld and $(ZLIB_COMPONENTS) link zlib on $$checked target(s)"

# Check that kasld carries every component its architecture builds. The
# component recipe removes a component whose compile fails rather than stopping
# the build (cc-component), so the link goes ahead without it: the binary is one
# technique short while every step reports success, including the release's
# metadata count, which takes its expectation from the same table.
# tests/check-components-built holds the source tree to what a build left
# behind, built in and standalone; this runs it over a cross build. CI runs it
# after every cross build, the release builds among them, and the VM harness
# before it boots one.
# TRIPLE selects one target; without it, every CROSS_TARGETS triple whose
# toolchain is installed.
.PHONY: verify-components
verify-components :
	@set -e; checked=0; \
	for triple in $${TRIPLE:-$(CROSS_TARGETS)}; do \
	  if ! command -v $${triple}-gcc >/dev/null 2>&1; then \
	    [ -z "$${TRIPLE:-}" ] && continue; \
	    echo "verify-components: $${triple}-gcc not found" >&2; exit 1; \
	  fi; \
	  '$(TEST_DIR)'/check-components-built \
	    '$(BUILD_DIR)'/$$($${triple}-gcc -dumpmachine); \
	  checked=$$((checked + 1)); \
	done; \
	[ "$$checked" -gt 0 ] || \
	  { echo "verify-components: no cross toolchain found" >&2; exit 1; }

CROSS_TARGETS := \
	x86_64-unknown-linux-musl x86_64-linux-musl \
	i686-unknown-linux-musl \
	aarch64-unknown-linux-musl aarch64-linux-musl \
	arm-unknown-linux-musleabi armv7-unknown-linux-musleabi \
	armeb-linux-musleabi \
	mips-unknown-linux-musl mipsel-unknown-linux-musl \
	mips64-unknown-linux-musl mips64el-unknown-linux-musl \
	powerpc-unknown-linux-musl powerpc-linux-musl \
	powerpcle-unknown-linux-musl \
	powerpc64-unknown-linux-musl powerpc64le-unknown-linux-musl \
	riscv32-unknown-linux-musl riscv32-linux-musl \
	riscv64-unknown-linux-musl riscv64-linux-musl \
	s390x-ibm-linux-musl \
	loongarch64-unknown-linux-musl

# Skip targets whose toolchain is absent, but FAIL if any target that was asked
# for fails to build (so CI is a real gate). All of them are attempted first, so
# a single run surfaces every breakage rather than stopping at the first.
#
# TRIPLE=<triple> builds one target instead of every present toolchain, the same
# selector `cross-deps` takes. A caller wanting one triple otherwise pays for all
# of them, and the cost is not the compiling: nothing rebuilds, and the time goes
# on a Makefile parse and a set of compiler feature probes per sub-make (see the
# `kasld_compiling` guard), multiplied by the length of this list.
#
# An absent toolchain is skipped in a sweep and fails when TRIPLE named it. The
# two cases are different questions: a sweep covers whatever the host happens to
# have, while a named triple is a request, and answering a request for a triple
# that was never built with a success is how a mistyped name reads as a clean run.
#
# A target built without a cross-deps zlib prefix is named, and counted at the
# end. It is not a failure, since cross is usable without cross-deps, but its
# ZLIB_COMPONENTS run zcat on the target, and nothing else in the output says so.
.PHONY: cross
cross :
	@rc=0; nozlib=0; for triple in $${TRIPLE:-$(CROSS_TARGETS)}; do \
		if command -v $${triple}-gcc >/dev/null 2>&1; then \
			echo "=== Building for $$triple ==="; \
			xf=$$($(MAKE) --no-print-directory cross-extra-flags TRIPLE=$$triple); \
			if $(MAKE) build CC=$${triple}-gcc CROSS_CFLAGS="$$xf" CROSS_LDFLAGS="$$xf"; then \
				[ -f '$(ZLIB_DIR)'/$$triple/lib/libz.a ] || { \
					nozlib=$$((nozlib + 1)); \
					echo "--- $$triple: built without zlib; $(ZLIB_COMPONENTS) run zcat" \
						"(make cross-deps TRIPLE=$$triple)"; \
				}; \
			else \
				rc=1; echo "!!! FAILED: $$triple"; \
			fi; \
			echo; \
		else \
			echo "=== Skipping $$triple (toolchain not found) ==="; \
			if [ -n "$${TRIPLE:-}" ]; then \
				rc=1; \
				echo "!!! FAILED: $$triple was named by TRIPLE and its toolchain is absent"; \
			fi; \
		fi; \
	done; \
	[ $$nozlib -eq 0 ] || \
		echo "cross: $$nozlib target(s) built without zlib; run make cross-deps, then make cross"; \
	[ $$rc -eq 0 ] || echo "cross: one or more present targets FAILED"; \
	exit $$rc


# Dependency manifest for packagers: the required toolchain, the two optional
# libraries (with their auto-detection result for the current $(CC)), and the
# per-component compile/link flag exceptions — so a distro control file can be
# populated without reverse-engineering the feature-probe logic above. The lib
# lines report the same HAVE_ZLIB / HAVE_PTHREAD probes the real build uses, so
# they cannot drift from what actually links; the flag lines read from the same
# variables the build recipes consume.
.PHONY: print-deps
print-deps:
	@echo "KASLD build dependencies"
	@echo "========================"
	@echo
	@echo "Toolchain:"
	@echo "  C99 compiler (CC=$(CC)); built with -std=c99 and _GNU_SOURCE."
	@echo "  Cross builds (target triple != host) link -static automatically."
	@echo
	@echo "Libraries (both OPTIONAL, auto-detected at build time):"
	@printf '  pthread   present: %-3s  parallel inference pool (kasld) + kernelsnitch\n' "$(if $(HAVE_PTHREAD),yes,no)"
	@echo "                          kasld runs sequentially without it;"
	@echo "                          kernelsnitch is skipped without it."
	@printf '  zlib      present: %-3s  native gzip decompression (%s)\n' "$(if $(HAVE_ZLIB),yes,no)" "$(ZLIB_COMPONENTS)"
	@echo "                          They still build without it, running zcat"
	@echo "                          instead. With neither, proc_config reads no"
	@echo "                          config and kernel_image_facts emits only a"
	@echo "                          lower bound on an EFI zboot image's size."
	@echo "                          Cross builds get zlib from make cross-deps;"
	@echo "                          no musl toolchain ships one."
	@echo
	@echo "Per-component compile/link flag exceptions:"
	@echo "  -O0 (timing-sensitive side channels):"
	@echo "      $(SIDECHANNEL_COMPONENTS)"
	@echo "  -DHAVE_ZLIB -lz:   $(ZLIB_COMPONENTS) (when zlib present)"
	@echo "  -lpthread:         kernelsnitch; kasld runner (adds -DHAVE_PTHREAD)"
	@echo
	@echo "Debian control mapping:"
	@echo "  Build-Depends:            gcc, make, libc-dev"
	@echo "  Build-Depends (optional): zlib1g-dev   (pthread ships in libc6)"

# Stamp a new version across the files that carry it: the VERSION file (injected
# into the build as -DVERSION), the man-page .TH lines (version + date), the
# rendered banners in the README and usage.md sample output, and — for a real
# release only — the citation in CITATION.cff (version + date-released) and the
# README's BibTeX entry (version + year), since a -dev string is not a citable
# identifier. tests/check-version enforces that these stay in step. Uses GNU
# sed -i.
#   make bump-version NEW=0.3.1        # cut a release
#   make bump-version NEW=0.3.2-dev    # open the next dev cycle
.PHONY: bump-version
bump-version :
	@[ -n "$(NEW)" ] || { echo 'usage: make bump-version NEW=x.y.z  (append -dev for a dev cycle)' >&2; exit 2; }
	@new='$(NEW)'; d=$$(date +%F); old=$$(cat VERSION 2>/dev/null); \
	printf '%s\n' "$$new" > VERSION; \
	for m in man/kasld.1 man/ksymoff.1; do \
	  sed -i -E "1s/\"[0-9]{4}-[0-9]{2}-[0-9]{2}\"/\"$$d\"/; 1s/\"kasld [^\"]*\"/\"kasld $$new\"/" "$$m"; \
	done; \
	case "$$new" in \
	*-dev) echo "  note: '$$new' is a dev version — CITATION.cff left at the last release" ;; \
	*) sed -i -E "s/^version: .*/version: \"$$new\"/; s/^date-released: .*/date-released: \"$$d\"/" CITATION.cff; \
	   echo "  CITATION.cff -> version $$new, date-released $$d"; \
	   sed -i -E "s/^(  version = \{)[^}]*\}/\1$$new}/; s/^(  year    = \{)[0-9]{4}\}/\1$${d%%-*}}/" README.md; \
	   echo "  README.md BibTeX -> version $$new, year $${d%%-*}" ;; \
	esac; \
	for f in docs/usage.md README.md; do \
	  [ -f "$$f" ] || continue; \
	  sed -i -E "s/▀ v[0-9][^[:space:]]*/▀ v$$new/; s/^KASLD [0-9][^[:space:]]*  --/KASLD $$new  --/" "$$f"; \
	done; \
	echo "  VERSION: $${old:-?} -> $$new   (man pages dated $$d)"; \
	echo "  rendered banners in docs/usage.md, README.md -> $$new"; \
	case "$$new" in \
	*-dev) echo "  next: rebuild, review the diff and commit; a -dev version is not tagged" ;; \
	*) echo "  next: rebuild, add the CHANGELOG.md entry, review the diff, commit," \
	        "then 'make verify-release TAG=v$$new' before 'git tag v$$new'" ;; \
	esac

# Check that a tag names a release this tree can publish. A push of any v* tag
# runs release.yml, which publishes whatever VERSION says under the tag's name:
# a tag ahead of a bump ships binaries reporting the -dev string, and a -dev tag
# publishes a development build as a release. release.yml runs this before it
# builds anything; running it before tagging catches the same mistakes locally.
#   make verify-release TAG=v0.4.3
.PHONY: verify-release
verify-release :
	@[ -n "$${TAG:-}" ] || { echo 'usage: make verify-release TAG=v<version>' >&2; exit 2; }
	@v=$$(cat VERSION 2>/dev/null); w=$${TAG#v}; fail=0; \
	err() { echo "verify-release: $$*" >&2; fail=1; }; \
	case "$$TAG" in \
	v?*) ;; \
	*) err "tag '$$TAG' is not of the form v<version>"; exit 1 ;; \
	esac; \
	case "$$w" in \
	*-dev) err "tag '$$TAG' names a development version, which is not released"; exit 1 ;; \
	esac; \
	[ "$$v" = "$$w" ] || \
	  err "VERSION is '$$v', not $$w (run: make bump-version NEW=$$w, then rebuild)"; \
	awk -v h="## [$$w]" 'index($$0, h) == 1 { f = 1 } END { exit !f }' CHANGELOG.md || \
	  err "CHANGELOG.md has no '## [$$w]' entry"; \
	awk -v h="[$$w]: " 'index($$0, h) == 1 { f = 1 } END { exit !f }' CHANGELOG.md || \
	  err "CHANGELOG.md has no '[$$w]:' compare link"; \
	c=$$(sed -n 's/^version: *"\([^"]*\)".*/\1/p' CITATION.cff | head -1); \
	[ "$$c" = "$$w" ] || \
	  err "CITATION.cff cites '$$c', not $$w (make bump-version NEW=$$w sets it)"; \
	'$(TEST_DIR)'/check-version >/dev/null 2>&1 || \
	  err "tests/check-version fails; run it for the detail"; \
	[ "$$fail" -eq 0 ] || exit 1; \
	echo "verify-release: $$TAG names release $$w; VERSION, CHANGELOG.md and CITATION.cff agree"

.PHONY: help
help:
	@echo
	@echo "  make [target] [OPTIONS]"
	@echo
	@echo "  Targets:"
	@echo "      build           Build kasld and the standalone components (default)"
	@echo "      run             Build and run kasld"
	@echo "      cross           Cross-compile for all supported architectures"
	@echo "      cross-deps      Build static zlib for the cross targets (network)"
	@echo "      verify-zlib     Check cross builds link zlib where they need it"
	@echo "      verify-components  Check cross builds carry every component they build"
	@echo "      verify-release  Check TAG=v<version> names a releasable VERSION"
	@echo "      coverage        Host unit-test coverage report (gcov)"
	@echo "      coverage-e2e    End-to-end coverage over x86 fixtures (gcov)"
	@echo "      coverage-union  The two coverage reports unioned (gcov)"
	@echo "      install         Install to PREFIX (default: /usr/local)"
	@echo "      install-strip   Install, then strip the installed binaries"
	@echo "      installcheck    Smoke-test the installed bin/kasld"
	@echo "      uninstall       Remove installed files"
	@echo "      clean           Remove build output; keeps cross-deps' zlib"
	@echo "      distclean       Remove the build directory, cross-deps included"
	@echo "      print-deps      List build dependencies (libs + per-component flags)"
	@echo "      bump-version    Stamp NEW=x.y.z across VERSION, man pages, banners, citations"
	@echo
	@echo "  Test targets:"
	@echo "      test                   Build and run the unit suite + lint"
	@echo "      check                  Alias for test"
	@echo "      lint                   Static guards (shellcheck, self-edge, floors, ...)"
	@echo "      test-integration       End-to-end integration test"
	@echo "      test-cross             Arch-gated engine tests under qemu-user (QEMU_DIR)"
	@echo "      test-build-variants    Build several ways; assert one analysis (soundness)"
	@echo "      test-fixtures          Offline soundness: resolved window contains truth"
	@echo "      test-fixtures-perturb  Truth-free soundness: window stable vs faked container inputs"
	@echo "      test-container         Container/cgroup execution checks (live; seccomp/ns/cpuset)"
	@echo "      fuzz                   Build the libFuzzer harnesses (clang; opt-in)"
	@echo
	@echo "  Options:"
	@echo "      CC=compiler     Compiler executable"
	@echo "      CFLAGS=flags    Compiler flags"
	@echo "      LDFLAGS=flags   Linker flags"
	@echo "      PREFIX=path     Install prefix (default: /usr/local)"
	@echo "      COMPONENTS=pat  Build only matching components (glob,"
	@echo "                      comma-separated; default: all)"
	@echo "      V=1             Verbose build (show full command lines)"
	@echo "      COLOR=1|0       Force colored tags on/off (default: auto by tty)"
	@echo

# Recorded header dependencies, one file per object and component (see DEPFLAGS
# above). Read last: every rule here names a target under $(OBJ_DIR), and an
# include placed before the real rules hands one of them the default goal.
# Absent on a first build, which needs them least -- nothing is up to date yet.
-include $(wildcard $(OBJ_DIR)/*.d $(BUILTIN_OBJ_DIR)/*.d)
