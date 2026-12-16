#!/bin/sh
# This file is part of KASLD - https://github.com/bcoles/kasld
#
# gen-guard-table.sh — render the static-guard table in docs/testing.md from the
# guards themselves.
#
#   gen-guard-table.sh check   # exit 3, with a diff, if the doc disagrees
#   gen-guard-table.sh write   # rewrite the block in docs/testing.md
#
# The table states, for every guard `make lint` runs, what that guard asserts.
# That sentence belongs beside the code it describes, where whoever edits the
# guard will see it, so each guard carries it in its own header and this
# assembles the table from them. Nothing is paraphrased: a header's published
# summary IS the table cell, so the two cannot drift apart.
#
# Three inputs, each the only statement of what it carries:
#
#   - WHICH guards, in WHAT ORDER: the `lint` recipe in the Makefile. That
#     recipe already fixes the order the guards' output is printed in, so the
#     page and the transcript agree by construction. A guard the recipe does
#     not invoke is not a static guard and gets no row.
#   - WHAT each asserts: the guard's header, from its title line down to the cut
#     marker. Everything below the marker is detail for a reader of the script
#     and is not published; the headers run to several times the length a table
#     can carry, which is why the cut is declared rather than guessed at.
#   - WHICH carry an extended note: the "Guard notes" section of the document,
#     by the entry it holds. The dagger is derived, so a note without its mark,
#     or a mark without its note, cannot be committed.
#
# A guard with no title line, or no marker, or two markers, is an error rather
# than a row assembled from whatever happened to parse. An empty cell reads as a
# guard asserting nothing, which is the one failure this table must not have.
# ---
# <bcoles@gmail.com>

set -u
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DOC=$ROOT/docs/testing.md
MK=$ROOT/Makefile
TESTS=$ROOT/tests

# The line a guard header puts after its published summary. Stated here and in
# every guard; check-guard-docs holds them in step.
CUT='# -- end of published summary (docs/testing.md) --'

CMD=scripts/gen-guard-table.sh

# shellcheck source=scripts/lib/doc-block.sh
. "$ROOT/scripts/lib/doc-block.sh"

mode=${1:-check}
case $mode in
check | write) ;;
*)
  echo "usage: gen-guard-table.sh check|write" >&2
  exit 2
  ;;
esac

die() {
  echo "gen-guard-table.sh: $*" >&2
  exit 1
}

# The guards `lint` invokes, in recipe order. Matching on the $(TEST_DIR)/
# prefix excludes targets that merely share the check- prefix, and reading the
# lint block alone excludes a check another target runs: neither is a static
# guard, and neither belongs in this table.
guards=$(awk '/^lint[[:space:]]*:/ { inblock = 1; next }
              inblock && /^\t/     { print; next }
              inblock              { exit }' "$MK" |
  grep -oE '\$\(TEST_DIR\)/[a-z0-9-]+' | sed 's|.*/||')
[ -n "$guards" ] || die "no guards found in the lint recipe of $MK"

dupes=$(printf '%s\n' "$guards" | sort | uniq -d | tr '\n' ' ')
[ -z "$dupes" ] || die "the lint recipe invokes these twice: $dupes"

# The guards the document carries an extended note for. Read from the notes
# section alone, so a guard merely named in another section's prose does not
# acquire a dagger.
# shellcheck disable=SC2016  # the backticks are part of the markdown pattern
notes=$(awk '/^### Guard notes/ { inblock = 1; next }
             inblock && /^## /   { exit }
             inblock' "$DOC" |
  grep -oE '^\*\*`[a-z0-9-]+`\*\*' | tr -d '*`')

# The published summary of guard $1: the text of its title line, then every line
# down to the cut marker, as one flowing paragraph. A blank comment line is a
# paragraph break in the header and becomes a single space here, since a
# markdown cell cannot hold one.
summary_of() {
  _f=$TESTS/$1
  [ -f "$_f" ] || die "$1 is invoked by lint but $_f does not exist"
  awk -v pre="# $1 — " -v cut="$CUT" '
    {
      if ($0 == cut) { seen++; if (started) ended = 1; next }
      if (!started) {
        if (index($0, pre) == 1) { started = 1; buf = substr($0, length(pre) + 1) }
        next
      }
      if (ended || stray) next
      if ($0 == "#") next
      if (substr($0, 1, 2) != "# ") { stray = 1; next }
      buf = buf " " substr($0, 3)
    }
    END {
      if (!started)  exit 3
      if (!ended)    exit 4
      if (seen != 1) exit 5
      if (stray)     exit 6
      if (buf == "") exit 7
      print buf
    }
  ' "$_f"
  _rc=$?
  case $_rc in
  0) ;;
  3) die "$1: header has no title line reading '# $1 — <what it asserts>'" ;;
  4) die "$1: header does not carry the cut marker '$CUT'" ;;
  5) die "$1: header carries the cut marker more than once" ;;
  6) die "$1: a line in the published summary is not a comment" ;;
  7) die "$1: published summary is empty" ;;
  *) die "$1: could not read the published summary (awk exit $_rc)" ;;
  esac
}

render() {
  printf '| Guard | Asserts |\n'
  printf '|-------|---------|\n'
  printf '%s\n' "$guards" | while IFS= read -r g; do
    s=$(summary_of "$g") || exit 1
    if printf '%s\n' "$notes" | grep -qx "$g"; then
      s="$s †"
    fi
    # shellcheck disable=SC2016  # the backticks are markdown, not a subshell
    printf '| `%s` | %s |\n' "$g" "$s"
  done || exit 1
}

out=$(render) || exit 1

tmp=$(mktemp)
new=$(mktemp)
trap 'rm -f "$tmp" "$new" "$tmp.want"' EXIT

printf '%s\n' "$out" >"$new"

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
  echo "gen-guard-table.sh: the guard table in $DOC is not what the guards say." >&2
  echo "  Run \`make docs\` to bring it back in step." >&2
  diff -u "$tmp" "$tmp.want" >&2 || :
  exit 3
fi

printf '%s\n' "$out" >"$tmp"
doc_block_replace "$DOC" "$CMD" "$new" || die "could not rewrite the block in $DOC"
echo "  GEN   docs/testing.md guard table ($(printf '%s\n' "$guards" | wc -l | tr -d ' ') guards)"
