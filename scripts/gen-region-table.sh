#!/bin/sh
# This file is part of KASLD - https://github.com/bcoles/kasld
#
# gen-region-table.sh — render the region vocabulary table in CONTRIBUTING.md
# from the region list in vocabulary.h.
#
#   gen-region-table.sh check   # exit 3, with a diff, if the doc disagrees
#   gen-region-table.sh write   # rewrite the block in CONTRIBUTING.md
#
# CONTRIBUTING.md calls its table the complete region vocabulary, and a reader
# choosing a constant for a new component takes that at its word. It was not
# complete: REGION_DRAM_CARVEOUT was added to the enum and never to the table.
# The failure is quiet in both directions -- a component author picks a
# near-enough constant because the right one looks absent, and the table has
# already once carried REGION_MODULE_REGION, a name nothing ever defined.
#
# Both the GROUPS and their members come from KASLD_REGION_LIST, so nothing is
# restated here. The list is written in three banner-delimited families and the
# table has one row per family, in list order; adding a region means adding a
# row to the macro, which is where vocabulary.h already tells an author to add
# it.
#
# The only transformation is the banner's parenthetical: the macro says
# "Physical landmarks (DRAM-resident and MMIO)" and the row says "Physical
# landmarks". The parenthetical answers "why is this a family" for someone
# reading the enum, which the document answers in the prose around the table.
#
# A row with no constants, or a region listed before any banner, is an error
# rather than a row rendered from whatever parsed: an empty or short family
# reads as a vocabulary that does not contain what it does contain, which is
# the failure this exists to prevent.
# ---
# <bcoles@gmail.com>

set -u
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DOC=$ROOT/CONTRIBUTING.md
API=$ROOT/src/include/kasld/vocabulary.h
CMD=scripts/gen-region-table.sh

# shellcheck source=scripts/lib/doc-block.sh
. "$ROOT/scripts/lib/doc-block.sh"

mode=${1:-check}
case $mode in
check | write) ;;
*)
  echo "usage: gen-region-table.sh check|write" >&2
  exit 2
  ;;
esac

die() {
  echo "gen-region-table.sh: $*" >&2
  exit 1
}

[ -f "$API" ] || die "$API does not exist"

tmp=$(mktemp)
new=$(mktemp)
trap 'rm -f "$tmp" "$new" "$tmp.want"' EXIT

# One row per banner-delimited family, members in list order. The banner's
# trailing dashes and its parenthetical are dropped; everything else is the
# group name as the macro writes it.
awk '
  /^#define KASLD_REGION_LIST/ { inlist = 1; next }
  !inlist { next }
  /^$/ { exit }
  /\/\* ---- / {
    g = $0
    sub(/^.*\/\* ---- /, "", g)
    sub(/ *-+ *\*\/.*$/, "", g)
    sub(/ *\([^)]*\) *$/, "", g)
    if (g == "") { print "ERR empty group name" > "/dev/null"; bad = 1; exit }
    order[++ng] = g
    next
  }
  /^ *X\(REGION_/ {
    r = $0
    sub(/^ *X\(/, "", r)
    sub(/,.*$/, "", r)
    if (ng == 0) { bad = 2; exit }
    members[order[ng]] = members[order[ng]] (members[order[ng]] == "" ? "" : ", ") "`" r "`"
    next
  }
  END {
    if (bad) exit bad
    if (ng == 0) exit 3
    print "| Group | Constants |"
    print "|---|---|"
    for (i = 1; i <= ng; i++) {
      if (members[order[i]] == "") exit 4
      printf "| %s | %s |\n", order[i], members[order[i]]
    }
  }
' "$API" >"$new"
rc=$?
case $rc in
0) ;;
2) die "a region is listed before any family banner in KASLD_REGION_LIST" ;;
3) die "no family banners found in KASLD_REGION_LIST" ;;
4) die "a family banner in KASLD_REGION_LIST has no regions under it" ;;
*) die "could not read KASLD_REGION_LIST (awk exit $rc)" ;;
esac
[ "$(wc -l <"$new")" -gt 3 ] || die "KASLD_REGION_LIST produced fewer rows than families"

if [ "$mode" = check ]; then
  doc_block_read "$DOC" "$CMD" >"$tmp" ||
    die "no generated block in $DOC (expected $(doc_block_begin "$CMD"))"
  {
    doc_block_begin "$CMD"
    cat "$new"
    doc_block_end
  } >"$tmp.want"
  if cmp -s "$tmp" "$tmp.want"; then
    exit 0
  fi
  echo "gen-region-table.sh: the region table in $DOC is not what vocabulary.h lists." >&2
  echo "  Run \`make docs\` to bring it back in step." >&2
  diff -u "$tmp" "$tmp.want" >&2 || :
  exit 3
fi

doc_block_replace "$DOC" "$CMD" "$new" || die "could not rewrite the block in $DOC"
echo "  GEN   CONTRIBUTING.md region table"
