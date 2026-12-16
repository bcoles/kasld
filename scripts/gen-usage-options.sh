#!/bin/sh
# This file is part of KASLD - https://github.com/bcoles/kasld
#
# gen-usage-options.sh — render the command-line options block in docs/usage.md
# from the binary's own --help.
#
#   gen-usage-options.sh check   # exit 3, with a diff, if the doc disagrees
#   gen-usage-options.sh write   # rewrite the block in docs/usage.md
#
# The flag list exists in three places: the option loop, kasld(1), and the
# reference page. check-manpages holds the first two to the same SET of long
# options, which is what stops a new flag shipping undocumented, but it compares
# names and not the text beside them. The reference page's copy was maintained
# by hand, flag by flag, and had drifted: it spelled "Colorize" where the binary
# says "Colourize", said nothing about NO_COLOR / CLICOLOR, and omitted that
# --explain implies --verbose.
#
# So the page quotes the binary rather than restating it. Everything after the
# usage line is reproduced verbatim: the line itself names argv[0], which is a
# path on the machine that ran it and differs between a build directory and an
# installed prefix, so it is the one line that cannot be published.
#
# The longer per-flag description the hand-written block carried for --verbose
# is not lost with it. The prose below the block already states what -v restores
# and what the default readout prints, at more length and in the page's own
# voice, which is where an explanation belongs -- a help text is a reminder, not
# a reference.
# ---
# <bcoles@gmail.com>

set -u
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export ROOT
DOC=$ROOT/docs/usage.md
CMD=scripts/gen-usage-options.sh

# shellcheck source=scripts/lib/doc-block.sh
. "$ROOT/scripts/lib/doc-block.sh"
# shellcheck source=tests/lib/host-build.sh
. "$ROOT/tests/lib/host-build.sh"

mode=${1:-check}
case $mode in
check | write) ;;
*)
  echo "usage: gen-usage-options.sh check|write" >&2
  exit 2
  ;;
esac

die() {
  echo "gen-usage-options.sh: $*" >&2
  exit 1
}

# Which build is this host's is asked through host-build.sh and nowhere else:
# resolving it by hand finds nothing when the tree was built with a non-default
# CC, then skips while reporting success (check-host-build).
if ! bin=$(host_kasld); then
  if [ "$mode" = write ]; then
    die "no natively runnable kasld under $ROOT/build -- run make first"
  fi
  echo "gen-usage-options.sh: SKIP (no natively runnable kasld build)"
  exit 0
fi

tmp=$(mktemp)
have=$(mktemp)
trap 'rm -f "$tmp" "$have" "$have.want"' EXIT

# Everything below the usage line, fenced as the page fences it. --help writes
# to stdout and exits 0; a binary that cannot even print it is a failure here
# rather than a silently empty block.
{
  echo '```'
  "$bin" --help 2>/dev/null | awk 'NR > 2 { print }'
  echo '```'
} >"$tmp"
[ "$(wc -l <"$tmp")" -gt 4 ] || die "$bin --help produced nothing to publish"
grep -q -- '--help' "$tmp" || die "$bin --help does not list its own options"

if [ "$mode" = check ]; then
  doc_block_read "$DOC" "$CMD" >"$have" ||
    die "no generated block in $DOC (expected $(doc_block_begin "$CMD"))"
  {
    doc_block_begin "$CMD"
    cat "$tmp"
    doc_block_end
  } >"$have.want"
  if cmp -s "$have" "$have.want"; then
    rm -f "$have.want"
    exit 0
  fi
  echo "gen-usage-options.sh: the options block in $DOC is not what $bin prints." >&2
  echo "  Run \`make docs\` to bring it back in step." >&2
  diff -u "$have" "$have.want" >&2 || :
  rm -f "$have.want"
  exit 3
fi

doc_block_replace "$DOC" "$CMD" "$tmp" || die "could not rewrite the block in $DOC"
echo "  GEN   docs/usage.md options block"
