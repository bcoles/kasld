# shellcheck shell=sh
# This file is part of KASLD - https://github.com/bcoles/kasld
#
# doc-block.sh — read and replace a generated block in a committed document.
#
# A generated block is delimited by an HTML comment naming the command that
# produces it and one closing it. The document carries the text rather than
# assembling it at build time: the page has to read correctly in the repository
# and under `make install`, neither of which runs a generator. The command
# re-derives the text and a guard compares, so what is committed cannot drift
# from the tree it was derived from.
#
# Two generators needed this and each would have written its own splice. The
# tree has the lesson already (host-build.sh): the second copy is where the
# semantics diverge, and a splice that disagrees about where a block ends
# silently rewrites the wrong span of a document.
#
#   doc_block_begin CMD              the opening marker for generator CMD
#   doc_block_end                    the closing marker
#   doc_block_read FILE CMD          print the committed block, markers included
#   doc_block_replace FILE CMD SRC   rewrite FILE's block from the file SRC
#
# doc_block_read prints nothing and returns 1 when the document carries no such
# block; doc_block_replace refuses rather than writing a document that lost one.
# ---
# <bcoles@gmail.com>

doc_block_begin() { printf '<!-- generated: %s -->\n' "$1"; }
doc_block_end() { printf '%s\n' '<!-- end generated -->'; }

doc_block_read() {
  _db_b=$(doc_block_begin "$2")
  _db_e=$(doc_block_end)
  [ -f "$1" ] || return 1
  _db_out=$(awk -v b="$_db_b" -v e="$_db_e" '
    $0 == b { inblock = 1 }
    inblock { print }
    inblock && $0 == e { exit }' "$1")
  [ -n "$_db_out" ] || return 1
  printf '%s\n' "$_db_out"
}

# SRC holds the replacement block WITHOUT its markers; they are written here, so
# a generator cannot emit a block that does not close.
doc_block_replace() {
  _db_f=$1
  _db_cmd=$2
  _db_src=$3
  _db_b=$(doc_block_begin "$_db_cmd")
  _db_e=$(doc_block_end)
  doc_block_read "$_db_f" "$_db_cmd" >/dev/null || return 1
  _db_tmp=$_db_f.doc-block.$$
  awk -v b="$_db_b" -v e="$_db_e" -v src="$_db_src" '
    $0 == b {
      print b
      while ((getline line < src) > 0) print line
      close(src)
      print e
      skip = 1
      next
    }
    $0 == e { skip = 0; next }
    !skip   { print }' "$_db_f" >"$_db_tmp" || { rm -f "$_db_tmp"; return 1; }
  if ! grep -qF "$_db_b" "$_db_tmp" || [ ! -s "$_db_tmp" ]; then
    rm -f "$_db_tmp"
    return 1
  fi
  mv -f "$_db_tmp" "$_db_f"
}
