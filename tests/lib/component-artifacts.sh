# shellcheck shell=sh
# This file is part of KASLD - https://github.com/bcoles/kasld
#
# component_states SRCDIR DIR [SUFFIX]     — what a component build produced.
# component_artifacts SRCDIR DIR [SUFFIX]  — the same, counted.
# builtin_table_names TABLE                — the components a dispatch table names.
#
# The component recipe exits 0 whatever the compiler said, on purpose: with a
# hundred-odd independent leaf targets, one that will not compile must not stop
# the rest being built and tested. What it does instead is REMOVE the target, so
# the three states on disk carry the whole answer:
#
#   non-empty file  compiled
#   empty file      architecture-gated, skipped by the `#error "Architecture is
#                   not supported"` path, which writes an empty target on purpose
#   absent          the compiler failed
#
# A build leaves each component in two places, compiled by the same recipe: the
# standalone binary at components/NAME, and the object linked into kasld at
# obj/builtin/NAME.o. DIR names one of the two directories and SUFFIX is empty
# for the first and `.o` for the second. kasld is the binary that ships, and a
# component absent from obj/builtin/ is absent from it.
#
# Two guards ask this: one about the build this host just made, or a cross
# build named to it, one about a build made with a second compiler. The rule is
# subtle enough that two copies would answer differently the first time the
# recipe changed, so it is written once. The SOURCE directory is the inventory
# and the build answers to it -- a count is never used, since a fixed number
# rots the moment a component is added, which is the failure this exists to
# catch one level up.
#
# A build given a COMPONENTS selection has a smaller inventory, and it records
# which components it was asked for. Where that record exists it is the set the
# build answers to; the source directory still sets the SCOPE, so a guard can
# still tell a deliberately narrow selection from a glob that stopped matching.
# The record is read rather than the variable, because the guard runs from an
# invocation of its own and carries no COMPONENTS.
#
# component_states prints one line per component the build was asked for:
# "built NAME", "gated NAME" or "missing NAME".
# component_artifacts prints one line:
#   "<built> <arch-gated> <examined> <sources> <missing...>"
# ---
# <bcoles@gmail.com>

# component_manifest DIR — where a build records its COMPONENTS selection, for
# either of the two directories a build leaves its components in.
component_manifest() {
  case $1 in
  */obj/builtin) printf '%s\n' "${1%/builtin}/components.selected" ;;
  *) printf '%s\n' "${1%/components}/obj/components.selected" ;;
  esac
}

component_states() {
  _cs_sel=$(component_manifest "$2")
  if [ -f "$_cs_sel" ]; then
    _cs_pick=" $(tr '\n' ' ' <"$_cs_sel") "
  else
    _cs_pick=
  fi
  for _cs_f in "$1"/*.c; do
    [ -f "$_cs_f" ] || continue
    _cs_name=$(basename "$_cs_f" .c)
    if [ -n "$_cs_pick" ]; then
      case "$_cs_pick" in
        *" $_cs_name "*) ;;
        *) continue ;;
      esac
    fi
    _cs_a="$2/$_cs_name${3:-}"
    if [ ! -e "$_cs_a" ]; then
      echo "missing $_cs_name"
    elif [ -s "$_cs_a" ]; then
      echo "built $_cs_name"
    else
      echo "gated $_cs_name"
    fi
  done
}

component_artifacts() {
  _ca_src=0
  for _ca_f in "$1"/*.c; do
    [ -f "$_ca_f" ] || continue
    _ca_src=$((_ca_src + 1))
  done
  component_states "$1" "$2" "${3:-}" | awk -v src="$_ca_src" '
    { n++ }
    $1 == "built" { b++ }
    $1 == "gated" { g++ }
    $1 == "missing" { m = m " " $2 }
    END { printf "%d %d %d %d%s\n", b, g, n, src, m }'
}

# The entry format is the one scripts/gen-components.sh writes:
#     { "<name>", <entry>, <meta>, <explain> },
builtin_table_names() {
  sed -n 's/^    { "\([^"]*\)".*/\1/p' "$1"
}
