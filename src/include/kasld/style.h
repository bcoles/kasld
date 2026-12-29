// This file is part of KASLD - https://github.com/bcoles/kasld
//
// How output looks on the terminal it is read on: whether it takes color and
// which glyphs it can draw. The progress bar and every report format are handed
// one.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_STYLE_H
#define KASLD_STYLE_H

/* =========================================================================
 * Output style: what the reader's terminal can show
 *
 * A value rather than two flags, so a block drawn into another format's output
 * is handed the style that suits it: markdown embeds the address-space map
 * without color whatever the terminal takes.
 * =========================================================================
 */
struct kasld_style {
  int color;   /* emit ANSI escapes */
  int unicode; /* emit glyphs outside ASCII */
};

/* =========================================================================
 * ANSI color helpers
 * =========================================================================
 */
#define C_RESET "\033[0m"
#define C_BOLD "\033[1m"
#define C_DIM "\033[2m"
#define C_GREEN "\033[32m"
#define C_YELLOW "\033[33m"
#define C_RED "\033[31m"
#define C_CYAN "\033[36m"

static inline const char *style_color(const struct kasld_style *st,
                                      const char *code) {
  return st->color ? code : "";
}

/* =========================================================================
 * Output glyphs: Unicode when the terminal can render it, ASCII otherwise.
 * The style's `unicode` comes from the locale codeset (a non-UTF-8 locale
 * cannot render the box-art banner or the check/cross/arrow glyphs) and is
 * forced off by --ascii. The STYLE_* macros pair each Unicode glyph with its
 * ASCII fallback in one place.
 * =========================================================================
 */
static inline const char *style_glyph(const struct kasld_style *st,
                                      const char *uni, const char *ascii) {
  return st->unicode ? uni : ascii;
}
/* U+2713 check, U+26A0 warning, U+2717 cross, U+2192 arrow. */
#define STYLE_OK(st) style_glyph((st), "\xe2\x9c\x93", "[ok]")
#define STYLE_WARN(st) style_glyph((st), "\xe2\x9a\xa0", "[warn]")
#define STYLE_FAIL(st) style_glyph((st), "\xe2\x9c\x97", "[fail]")
#define STYLE_ARROW(st) style_glyph((st), "\xe2\x86\x92", "->")

#endif /* KASLD_STYLE_H */
