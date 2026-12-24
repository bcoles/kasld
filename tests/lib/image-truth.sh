# shellcheck shell=sh
# This file is part of KASLD - https://github.com/bcoles/kasld
#
# image-truth.sh — the physical image base, from a privileged /proc/iomem.
#
# Sourced by the checks that hold a resolved physical window to the address the
# kernel was loaded at. The "Kernel code" line is where they read that address,
# and its start is not always the image base: some arm64 kernels name _stext
# there, 64 KiB above _text. Taken as it stands, such a line fails a window that
# is right and passes one that has lost the base.
#
# phys_image_truth <code-start> <_text> <_stext> [machine]
#   <code-start>  the start of the "Kernel code" line
#   <_text> <_stext>  the runtime virtual addresses, empty where unknown
#   [machine]     the kernel's machine name, as uname -m prints it
#
# Addresses are 16-digit lowercase hex without a prefix, and so is the result.
# Prints nothing where the line cannot be read as a base.
#
# The two image bases share their low 20 bits on every supported architecture,
# so the line's own low bits say which symbol it starts at. Without a _text to
# compare, an arm64 line could be either, and every other line is the base.
#
# extra/check-results carries its own copy, since it is run on a target without
# this library. A correction to one belongs in both.
# ---
# <bcoles@gmail.com>

phys_image_truth() {
  if [ -z "$2" ]; then
    case ${4:-} in aarch64 | arm64) return 0 ;; esac
    printf '%s\n' "$1"
    return 0
  fi
  # The last five of sixteen digits: the low 20 bits.
  _pit_code=${1#???????????}
  _pit_text=${2#???????????}
  _pit_stext=${3#???????????}
  if [ "$_pit_code" = "$_pit_text" ] || [ "$_pit_code" != "$_pit_stext" ]; then
    printf '%s\n' "$1"
    return 0
  fi
  printf '%016x\n' \
    "$((0x$1 - (0x$_pit_code - 0x$_pit_text + 0x100000) % 0x100000))"
}
