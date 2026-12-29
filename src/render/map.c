// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Address-space map — the virtual and physical layout blocks drawn by --map
// and by the verbose flow. A SECTION renderer rather than an output mode: it
// draws one block that a format includes, the way render/hardening.c does, so
// it sits beside the modes in this directory without being one.
//
// The map is not to scale. Each band is drawn at a fixed height with the
// unclaimed span between bands stated as a labelled gap, because the spans
// differ by twelve orders of magnitude and no linear axis can hold them.
//
// What to draw comes from the model in include/kasld/memmap.h. The formatting
// helpers shared with the other formats (kasld_grain, readout_addr, ...) are
// declared in include/kasld/render_internal.h.
// ---
// <bcoles@gmail.com>

#include "include/kasld/memmap.h"
#include "include/kasld/region_info.h"
#include "include/kasld/render_internal.h"
#include "include/kasld/report.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* Everything drawn here is decided in the address-space model (memmap.h): which
 * regions exist, where their edges are, what contains what, and which address
 * belongs to which. This file chooses words, glyphs and order on the page. */

static const char *vregion_label(enum kasld_vregion_id id) {
  switch (id) {
  case VR_MODULES:
    return "modules";
  case VR_KERNEL_IMAGE:
    return "kernel text";
  case VR_DIRECTMAP:
    return "direct map";
  case VR_VMALLOC:
    return "vmalloc";
  case VR_VMEMMAP:
    return "vmemmap";
  case VR_MEMORY:
    return "memory regions";
  case VR_UNATTRIBUTED:
    return "direct map, vmalloc or vmemmap";
  case VR_NONE:
    break;
  }
  return "";
}

/* What a member of the shared band holds, where its name does not say. Its row
 * states this beside a candidate count: the members' windows overlap one
 * another, so a range on each row would read as three regions laid over each
 * other when only their order is known. */
static const char *member_holds(enum kasld_vregion_id id) {
  switch (id) {
  case VR_VMEMMAP:
    return "struct page array";
  case VR_VMALLOC:
    return "kernel stacks, ioremap, large allocations";
  default:
    return "all physical memory";
  }
}

/* Widest hex address the block will draw, so its column is as wide as its
 * contents and no wider. Unlike readout_wmax() a zero address counts: the
 * physical column's bottom bookend is routinely PHYS_OFFSET == 0, and it is a
 * drawn address like any other. */
static int map_addr_w(int w, unsigned long v) {
  int n = readout_hex_digits(v);
  return n > w ? n : w;
}

/* The rail: a rule down the column, drawn beside every line, saying what is at
 * that height. A column of addresses with indented text beneath each one is a
 * list that a reader assembles into a picture; the rail draws the picture. The
 * one bit it carries that nothing else does is occupancy -- solid where a
 * region sits, dashed where nothing is claimed -- which the old form expressed
 * only as the difference between a label and a gap sentence.
 *
 * Every glyph has a one-column ASCII twin, so --ascii degrades the drawing
 * rather than losing it. The two junctions are deliberately distinct: a
 * boundary is an edge between bands, a tick is a single address inside one,
 * and both now sit in the same address column, where nothing else would tell
 * them apart.
 *
 * The fill carries a THIRD thing, which is what a band drawn solid would
 * otherwise overstate. A band is usually a WINDOW -- kernel text is drawn from
 * the engine's resolved image-base bounds -- so filling it solid says the
 * region occupies all of it, when what is known is that the region lies
 * somewhere inside. Weight says which: solid where something was observed to
 * be in the band, light where the band is only admissible extent, dashed where
 * nothing claims the span at all.
 *
 * Weight, not density, and deliberately: the bars above use density for a
 * different question (a candidate still possible against one ruled out), and
 * the pale glyph of that ladder would mean "possible" there and "unproven"
 * here, a few lines apart in one screen.
 *
 * The fill is one statement about the WHOLE band. A band's rows are its label
 * and leak lines, not a proportional slice of its span, so shading part of a
 * band would invent a vertical scale the column does not have and invite the
 * reader to take row position for address position.
 *
 * SOLID is a full block, BAND a light vertical and GAP a dashed one. TOP turns
 * down and to the left, BOTTOM up and to the left, and EDGE marks a boundary
 * between bands. TICK marks an address inside one, and ARM joins an address to
 * the rail. */
#define RAIL_SOLID(st) style_glyph((st), "\xe2\x96\x88", "#")
#define RAIL_BAND(st) style_glyph((st), "\xe2\x94\x82", "|")
#define RAIL_GAP(st) style_glyph((st), "\xe2\x95\x8e", ":")
#define RAIL_TOP(st) style_glyph((st), "\xe2\x94\x90", "+")
#define RAIL_BOTTOM(st) style_glyph((st), "\xe2\x94\x98", "+")
#define RAIL_EDGE(st) style_glyph((st), "\xe2\x94\xa4", "+")
#define RAIL_TICK(st) style_glyph((st), "\xe2\x94\xbc", "*")
#define RAIL_ARM(st) style_glyph((st), "\xe2\x94\x80", "-")

/* The column a block draws in: how wide its addresses are, and what the
 * reader's terminal can show. Every line of the block takes both. */
struct map_column {
  const struct kasld_style *style;
  int w; /* hex digits in the widest address the block draws */
};

static const char *col_color(const struct map_column *col, const char *code) {
  return style_color(col->style, code);
}

/* Where the rail sits, in display columns: the two-space margin, the address
 * column (w hex digits plus "0x"), then the arm. Body lines pad to it. */
static int rail_col(const struct map_column *col) { return 2 + col->w + 2 + 2; }

/* A body line's prefix: blank through the address column, then the rail. The
 * caller writes its text after the two spaces this leaves. */
static void print_rail(const struct map_column *col, const char *glyph) {
  printf("%*s%s  ", rail_col(col), "", glyph);
}

/* One address bookend at the map's left margin, joined to the rail.
 * `junction` is the glyph the rail wears at this height; NULL draws the
 * address alone, for the lines that stand outside the rail. */
static void print_map_addr_j(const struct map_column *col, unsigned long v,
                             const char *junction, const char *tail) {
  char ab[40];
  printf("  %s", readout_addr(v, col->w, ab, sizeof(ab)));
  if (junction)
    printf(" %s%s", RAIL_ARM(col->style), junction);
  printf("%s\n", tail ? tail : "");
}

static void print_map_addr(const struct map_column *col, unsigned long v,
                           const char *tail) {
  print_map_addr_j(col, v, RAIL_EDGE(col->style), tail);
}

/* One downward boundary transition in the virtual column: the
 * `. . . N gap . . .` separator for the unclaimed span, then the ceiling of the
 * band below it, the one at `pos`. `above` is the first address NOT in that
 * band (the floor of whatever sits on top, or the map's own top edge).
 *
 * Shared by the map's top edge and the inter-band gaps so the two render
 * identically. The map's bookends are shared: one address line is
 * simultaneously the floor of the band above and the ceiling of the band below,
 * and it is the band above that prints it. The topmost band has nothing above
 * it, so without this being called for the map's top edge its ceiling is never
 * drawn at all and the reader takes the map's top for the band's own end --
 * e.g. kernel text appearing to run to 0xffffffffffffffff on arm64 while the
 * readout states an image-base window that ends far below. */
static int print_map_boundary(const struct map_column *col, unsigned long above,
                              const struct kasld_virt_map *vm, int pos) {
  const struct kasld_vregion *below = &vm->regions[vm->bands[pos]];
  int claims[KASLD_VREGIONS_MAX];
  unsigned long reach;
  int n = kasld_virt_gap_claims(vm, pos, above, claims, &reach);
  char hbuf[32];

  /* `above - reach > 1` rather than `reach + 1 < above`: the latter wraps when
   * the band ends at the top of the address space. */
  if (above - reach > 1) {
    print_rail(col, RAIL_GAP(col->style));
    printf("%s%s gap%s\n", col_color(col, C_DIM),
           kasld_grain(above - reach - 1, hbuf, sizeof(hbuf)),
           col_color(col, C_RESET));
  }
  /* The part a lower band reaches into is not free, and is not called a gap. */
  if (n) {
    print_rail(col, RAIL_BAND(col->style));
    printf("%s%s, ", col_color(col, C_DIM),
           kasld_grain(reach - below->end, hbuf, sizeof(hbuf)));
    for (int i = 0; i < n; i++)
      printf("%s%s", i ? " or " : "", vregion_label(vm->regions[claims[i]].id));
    printf(" may lie here%s\n", col_color(col, C_RESET));
  }
  /* A base-only region with no leak to widen it has no known ceiling, so there
   * is no upper boundary to draw. Printing its base here would repeat the
   * address about to appear as the lower bookend and render the region as
   * zero-height. Mark it open-ended instead -- and report that back, so the
   * band's own label does not go on to say the same thing a second time in
   * different words. */
  if (below->base_only && below->start == below->end) {
    print_rail(col, n ? RAIL_BAND(col->style) : RAIL_GAP(col->style));
    printf("%s^ extent unknown%s\n", col_color(col, C_DIM),
           col_color(col, C_RESET));
    return 1;
  }
  print_map_addr(col, below->end, NULL);
  return 0;
}

/* What the engine resolved for a band's base, in the words the readout uses:
 * the likely address where the weaker resolution names one, then how many
 * candidates the proven window still admits. Empty once the base is pinned,
 * where the address itself is drawn. The count comes from the report model,
 * which is the only one that carves the window's interior holes.
 *
 * A direct map with a band of its own states the likely address alone. Its
 * label already carries two clauses about the base and the reach, and the count
 * is in the bar and the table.
 *
 * Empty also for a band that carries no base. */
static void band_note(const struct kasld_vregion *r, char *buf, size_t sz) {
  const struct kasld_report_quantity *it = r->base;
  char nb[KASLD_DECIMAL_MAX];
  size_t used = 0;

  buf[0] = '\0';
  if (!it || !it->guaranteed.present || it->guaranteed.candidates < 2)
    return;
  if (it->likely.present && it->likely.has_lo && it->likely.has_hi &&
      it->likely.lo == it->likely.hi && kasld_report_likely_is_tighter(it))
    used = (size_t)snprintf(buf, sz, "%s 0x%lx", GRADE_LIKELY, it->likely.lo);
  if (r->id == VR_DIRECTMAP && r->parent != VR_MEMORY)
    return;
  if (used < sz)
    snprintf(buf + used, sz - used, "%s%s candidates", used ? "; " : "",
             kasld_decimal(it->guaranteed.candidates, nb, sizeof(nb)));
}

/* Whether two addresses were seen in the region, and not one. */
static int has_leak_span(const struct kasld_vregion *r) {
  return r->leak_hi && r->leak_hi != r->leak_lo;
}

/* The addresses seen in a region, on rows of their own. The pair is padded to
 * the column so its digits line up; a lone one is not. */
static void print_leaks(const struct map_column *col,
                        const struct kasld_vregion *r, const char *indent,
                        const char *fill) {
  char a[40];
  if (!r->leak_lo)
    return;
  if (has_leak_span(r)) {
    print_rail(col, fill);
    printf("%sleak hi: %s\n", indent,
           readout_addr(r->leak_hi, col->w, a, sizeof(a)));
    print_rail(col, fill);
    printf("%sleak lo: %s\n", indent,
           readout_addr(r->leak_lo, col->w, a, sizeof(a)));
    return;
  }
  print_rail(col, fill);
  printf("%sleak: %s\n", indent, readout_addr(r->leak_lo, 1, a, sizeof(a)));
}

/* One member of the shared band: its name, where its base is (the address once
 * pinned, the candidate count until then), and what it holds. */
static void print_member_rows(const struct map_column *col,
                              const struct kasld_vregion *m, const char *fill) {
  const struct kasld_report_quantity *it = m->base;
  char note[64], a[40];

  /* Pinned is asked of the engine's window. The row's own edges cannot answer:
   * a direct map of unknown extent has equal edges without being pinned, and a
   * leak widens the edges of one that is. */
  band_note(m, note, sizeof(note));
  print_rail(col, fill);
  printf("  > %-10s  ", vregion_label(m->id));
  if (it && m->base_known)
    printf("base %s %s ", readout_addr(it->guaranteed.lo, 1, a, sizeof(a)),
           style_glyph(col->style, "\xc2\xb7", "-"));
  else
    printf("%s %s ", note[0] ? note : "base unresolved",
           style_glyph(col->style, "\xc2\xb7", "-"));
  printf("%s\n", member_holds(m->id));

  if (m->extent_derived) {
    print_rail(col, fill);
    printf("      extent derived: ends %s\n",
           readout_addr(m->end, 1, a, sizeof(a)));
  }
  print_leaks(col, m, "      ", fill);
}

/* The image's located sections, top to bottom, each with its distance from the
 * base: the distance is the same on every boot of one kernel build, so it
 * places the section wherever the base lands next. */
static void print_image_parts(const struct map_column *col,
                              const struct kasld_virt_map *vm,
                              const char *indent, const char *fill) {
  char a[40];
  for (int i = vm->n_parts - 1; i >= 0; i--) {
    const struct kasld_image_part *p = &vm->parts[i];
    const char *name = p->region == REGION_KERNEL_DATA  ? "data"
                       : p->region == REGION_KERNEL_BSS ? "bss"
                                                        : "text";
    print_rail(col, fill);
    printf("%s> %-4s  %s", indent, name,
           readout_addr(p->addr, 1, a, sizeof(a)));
    if (p->offset)
      printf("  +0x%lx", p->offset);
    printf("%s\n", p->derived ? "  derived" : "");
  }
}

/* The image base's own row already carries the one address seen. */
static int leak_is_base(const struct kasld_virt_map *vm,
                        const struct kasld_vregion *r) {
  return vm->n_parts && r->leak_lo == vm->parts[0].addr && !has_leak_span(r);
}

/* The name a region is drawn under: the image's own once its sections are
 * located, and until then the text its base is known by. */
static const char *drawn_label(const struct kasld_virt_map *vm,
                               const struct kasld_vregion *r) {
  if (r->id == VR_KERNEL_IMAGE && vm->n_parts)
    return "kernel image";
  return vregion_label(r->id);
}

/* One address width for the whole column, sized to its widest member. The
 * map used to zero-pad every address to 16 digits, which on a 32-bit arch
 * prefixed every one of them with eight zeros -- the readout dropped that
 * costume and the map kept wearing it. */
static int virt_addr_width(const struct kasld_virt_map *vm) {
  int w = map_addr_w(map_addr_w(1, vm->top), vm->floor);
  for (int i = 0; i < vm->n_regions; i++) {
    const struct kasld_vregion *r = &vm->regions[i];
    w = map_addr_w(w, r->start);
    w = map_addr_w(w, r->end);
    w = map_addr_w(w, r->leak_lo);
    w = map_addr_w(w, r->leak_hi);
  }
  return w;
}

/* What a band's label says after its name, in one parenthesis.
 *
 * A base-only anchor (direct map) is drawn start==end but its extent is
 * unknown, so it is NOT a pinned single value — reserve "(pinned)" for a
 * genuine zero-extent point.
 *
 * One phrase for one fact. base_only means the engine placed the mapping's
 * floor but not its reach, and the column already states that where the
 * ceiling would be ("^ extent unknown"); repeating it in the label, in
 * different words, read as two separate caveats. So the tail says it only
 * when the ceiling line did not -- i.e. when a leak or a contained region
 * gave the band a drawn top edge that is NOT the region's own extent.
 *
 * The floor's provenance is the other half. It is a proven address only
 * when the engine pinned the quantity; where it holds a window, the drawn
 * floor is that window's low end and the label must not promote it. */
static void band_tail(const struct kasld_virt_map *vm,
                      const struct kasld_vregion *r, int open_top, char *tail,
                      size_t sz) {
  /* One parenthesis, however many things there are to say. Each clause was
   * composed independently and they met on the line, so a band that had both
   * a provenance note and nothing observed ended "(base guaranteed; extent
   * unknown) (no leak)" -- two brackets the reader has to join up, where the
   * clauses inside one already read as a list. A pinned band is the
   * exception and states only that: its bookends say the rest, and the
   * absence of a leak beside a proven single address is not a caveat. */
  const char *nl = (r->leak_lo || r->start == r->end) ? "" : "; no leak";
  char note[64];

  band_note(r, note, sizeof(note));
  tail[0] = '\0';
  if (r->base_only)
    snprintf(tail, sz, " (base %s%s%s%s%s)",
             !r->base_known ? "is a lower bound" : "guaranteed",
             note[0] ? "; " : "", note, open_top ? "" : "; extent unknown", nl);
  else if (r->id == VR_MEMORY)
    snprintf(tail, sz, " (in this order%s)",
             vm->member_base_known ? "" : "; boundaries unknown");
  else if (r->extent_derived)
    /* Says where the ceiling came from. It is not a leak and not a bound the
     * engine holds; it is arithmetic on the resolved base, and the reader is
     * told so rather than left to assume the region was observed end to end.
     */
    snprintf(tail, sz, " (base guaranteed; extent derived%s)", nl);
  else if (r->pinned)
    snprintf(tail, sz, " (pinned)");
  else if (r->base_known)
    snprintf(tail, sz, " (base guaranteed%s)", nl);
  else if (note[0])
    snprintf(tail, sz, " (%s%s)", note, nl);
  else if (nl[0])
    snprintf(tail, sz, " (no leak)");
}

/* A band's own rows: its name, what is known of it, and what was seen. */
static void print_band(const struct map_column *col,
                       const struct kasld_virt_map *vm,
                       const struct kasld_vregion *r, int open_top,
                       const char *fill) {
  const char *label = drawn_label(vm, r);
  char tail[128], a[40];

  band_tail(vm, r, open_top, tail, sizeof(tail));
  print_rail(col, fill);
  if (r->id == VR_KERNEL_IMAGE && vm->n_parts) {
    printf("%s%s\n", label, tail);
    print_image_parts(col, vm, "  ", fill);
    if (!leak_is_base(vm, r))
      print_leaks(col, r, "  ", fill);
  } else if (has_leak_span(r)) {
    printf("%s%s\n", label, tail);
    print_leaks(col, r, "  ", fill);
  } else if (r->leak_lo) {
    printf("%s%s -- leak %s\n", label, tail,
           readout_addr(r->leak_lo, 1, a, sizeof(a)));
  } else if (r->pinned) {
    printf("%s%s\n", label, tail);
  } else {
    printf("%s%s%s%s\n", col_color(col, C_DIM), label, tail,
           col_color(col, C_RESET));
  }
}

/* A band the one above it OVERLAPS has no bookend to carry its top edge:
 * the transition was suppressed (an overlap has no boundary to draw), so
 * the column's last address is the overlapping band's floor, which is
 * BELOW this band's ceiling. The ceiling then went unstated -- and where a
 * leak had widened the band, the leak printed above both of the band's
 * bookends and broke the descending column. Live on aarch64, where the
 * engine's module window spans most of the kernel VAS and so covers the
 * direct map: the direct-map band drew one address as both bookends with
 * its own interior leak sitting 64 MiB above them. State the ceiling here
 * instead; it cannot be a bookend without running the column backwards. */
static void print_overlapped_ceiling(const struct map_column *col,
                                     const struct kasld_vregion *r,
                                     const char *fill) {
  char a[40];
  /* Where the band was widened to cover a leak, that leak IS the ceiling
   * and the line above has already printed it -- say only what is still
   * unsaid, which is where the edge sits. */
  unsigned long shown = has_leak_span(r) ? r->leak_hi : r->leak_lo;
  print_rail(col, fill);
  if (shown == r->end)
    printf("  %s^ top edge overlaps the band above%s\n", col_color(col, C_DIM),
           col_color(col, C_RESET));
  else
    printf("  %sextends to %s  (overlaps the band above)%s\n",
           col_color(col, C_DIM), readout_addr(r->end, 1, a, sizeof(a)),
           col_color(col, C_RESET));
}

/* Regions mapped through this one, drawn inside its bookends with their own
 * span inline — the same sub-entry shape the physical column uses under a
 * bucket header. Nesting is what makes the relationship readable: a
 * contained region has no band of its own to be above or below, so no
 * reading of the column can put kernel text outside the direct map that
 * maps it. The `> ` marker distinguishes a region nested in THIS band from
 * the leak rows beneath it, which sit at the same depth and were otherwise
 * told apart only by their prefix text. */
static void print_nested(const struct map_column *col,
                         const struct kasld_virt_map *vm,
                         const struct kasld_vregion *r) {
  char a1[40], a2[40];

  for (int j = 0; j < vm->n_regions; j++) {
    const struct kasld_vregion *sub = &vm->regions[j];
    if (sub->parent != r->id)
      continue;
    /* A nested region's rows take the STRONGER of the two occupancies at
     * that height. Both regions are present there -- kernel text is mapped
     * through the direct map, not instead of it -- and the fill answers
     * whether anything is proven present, so an observed sub-region shows
     * as such even inside a container nothing has been seen in. Taking the
     * container's fill alone discards the only evidence that matters here:
     * on a coupled architecture the text band is ALWAYS nested, so a leaked
     * text address could not turn anything solid.
     *
     * The members of the shared band take their own alone. They sit beside
     * one another inside the container, so an address seen somewhere in it
     * does not prove any one of them present. */
    const char *fill =
        (sub->occupied || (r->occupied && sub->parent != VR_MEMORY))
            ? RAIL_SOLID(col->style)
            : RAIL_BAND(col->style);
    if (sub->parent == VR_MEMORY) {
      print_member_rows(col, sub, fill);
      continue;
    }
    print_rail(col, fill);
    printf("  > %s  %s", drawn_label(vm, sub),
           readout_addr(sub->start, 1, a1, sizeof(a1)));
    if (sub->start != sub->end)
      printf(" - %s", readout_addr(sub->end, 1, a2, sizeof(a2)));
    printf("\n");
    if (sub->id == VR_KERNEL_IMAGE && vm->n_parts) {
      print_image_parts(col, vm, "      ", fill);
      if (leak_is_base(vm, sub))
        continue;
    }
    if (sub->leak_lo) {
      print_leaks(col, sub, "      ", fill);
    } else {
      print_rail(col, fill);
      printf("      %s(no leak)%s\n", col_color(col, C_DIM),
             col_color(col, C_RESET));
    }
  }
}

/* The bottom of the kernel's address space, with the unclaimed span above it.
 */
static void print_virt_floor(const struct map_column *col,
                             const struct kasld_virt_map *vm) {
  if (vm->n_bands > 0) {
    unsigned long gap = vm->regions[vm->bands[0]].start - vm->floor;
    char hbuf[32];
    if (gap > 1) {
      print_rail(col, RAIL_GAP(col->style));
      printf("%s%s gap%s\n", col_color(col, C_DIM),
             kasld_grain(gap, hbuf, sizeof(hbuf)), col_color(col, C_RESET));
    }
  }
  /* Annotate the kernel VAS floor: what lies below it is not a KASLR target
   * (and not inferred here). On 64-bit a non-canonical hole separates the
   * kernel half from user space; 32-bit splits straight into user space. */
  const char *below = (sizeof(unsigned long) > 4)
                          ? "user space + non-canonical hole below"
                          : "user space below";
  char foot[96];
  snprintf(foot, sizeof(foot), "  %s(%s)%s", col_color(col, C_DIM), below,
           col_color(col, C_RESET));
  print_map_addr_j(col, vm->floor, RAIL_BOTTOM(col->style), foot);
}

/* Render the virtual half of the memory map: its bands, the gaps between them,
 * and the annotated floor. The address column at the left bookends each band,
 * and a band's own rows are indented beside it. */
static void print_virtual_layout(const struct kasld_virt_map *vm,
                                 const struct kasld_style *style) {
  const struct kasld_vregion *regions = vm->regions;
  const struct map_column column = {style, virt_addr_width(vm)}, *col = &column;
  int nb = vm->n_bands;

  /* "not to scale" is the one thing a column of addresses cannot say for
   * itself: the bands are drawn at a fixed height each, so a 128 TiB gap and a
   * 2 MiB one occupy the same three lines. docs/diagrams/address-space-map.svg
   * has carried the caption since it was drawn; the rendered map had not. */
  printf("%sVirtual address space (%s, not to scale):%s\n\n",
         col_color(col, C_BOLD),
         TEXT_TRACKS_DIRECTMAP ? "coupled" : "decoupled",
         col_color(col, C_RESET));

  print_map_addr_j(col, vm->top, RAIL_TOP(col->style), NULL);

  /* Whether the VAS-floor footer will print. It draws the column's last line
   * and closes the rail; where the lowest band starts AT the floor it is
   * suppressed, and the closing glyph has to move to that band's own floor or
   * the rail ends on an edge with nothing below it. */
  int has_footer = (nb == 0 || vm->floor < regions[vm->bands[0]].start);
  /* The highest band's ceiling: no band sits above it to print the shared
   * bookend, so draw it here or it never appears and the map silently claims
   * the region reaches the top of the address space. */
  int open_top = 0;
  if (nb > 0 && vm->top > regions[vm->bands[nb - 1]].end)
    open_top = print_map_boundary(col, vm->top, vm, nb - 1);
  /* The topmost band always has its ceiling on screen: either the boundary
   * below draws it, or it coincides with the map's own top line, which was
   * just printed. Nothing sits above it to overlap it. */
  int ceiling_drawn = 1;

  for (int i = nb - 1; i >= 0; i--) {
    const struct kasld_vregion *r = &regions[vm->bands[i]];
    const char *fill =
        r->occupied ? RAIL_SOLID(col->style) : RAIL_BAND(col->style);

    print_band(col, vm, r, open_top, fill);
    if (!ceiling_drawn && r->end != r->start)
      print_overlapped_ceiling(col, r, fill);
    print_nested(col, vm, r);

    /* Bands that share a floor share its bookend, which the lowest of them
     * prints: repeating it between them would draw that band at zero height. */
    if (i == 0 || regions[vm->bands[i - 1]].start != r->start)
      print_map_addr_j(col, r->start,
                       (i == 0 && !has_footer) ? RAIL_BOTTOM(col->style)
                                               : RAIL_EDGE(col->style),
                       NULL);

    open_top = 0;
    if (i == 0)
      break;
    /* Gap to the next (lower) band, if any. The gap address bookend
     * (the next band's `end`) is printed after the separator.
     *
     * `below->end < r->start` rather than `below->end + 1 < r->start`:
     * the latter wraps to 0 for a band ending at the top of the address space
     * and then reports a gap where the two bands in fact overlap, printing an
     * address ABOVE the one just printed. Bands are not guaranteed disjoint
     * (riscv32's module window covers the direct map), so an overlap has no
     * boundary to draw and the transition is simply omitted. */
    const struct kasld_vregion *below = &regions[vm->bands[i - 1]];
    /* The band below has its ceiling on screen unless it OVERLAPS this one:
     * a strictly lower ceiling gets the boundary's own bookend, and an
     * abutting one (end == start) is the address just printed. Only an
     * overlap leaves it unstated -- and only that case needs the annotation
     * above. */
    ceiling_drawn = below->end <= r->start;
    if (below->end < r->start)
      open_top = print_map_boundary(col, r->start, vm, i - 1);
  }

  if (has_footer)
    print_virt_floor(col, vm);
  printf("\n");
}

/* One point's label: its section, then the region and the name its source gave
 * it. A source often names a region after itself, and saying it once is enough.
 */
static void phys_point_label(const struct kasld_phys_point *p, char *buf,
                             size_t sz) {
  const char *sec = region_info[p->region].section_name;
  const char *wire = kasld_region_wire(p->region);
  if (p->marker)
    snprintf(buf, sz, "  [%s] %s", sec, p->marker);
  else if (p->name && strcmp(p->name, wire) != 0)
    snprintf(buf, sz, "  [%s] %s:%s", sec, wire, p->name);
  else
    snprintf(buf, sz, "  [%s] %s", sec, wire);
}

static const char *phys_band_label(enum kasld_pband_kind k) {
  switch (k) {
  case PB_ABOVE_DRAM:
    return "above DRAM";
  case PB_DRAM:
    return "in DRAM";
  case PB_DRAM_ABOVE_IMAGE:
    return "in DRAM, above kernel text";
  case PB_IMAGE_WINDOW:
    return "phys kernel text";
  case PB_DRAM_BELOW_IMAGE:
    return "in DRAM, below kernel text";
  case PB_BELOW_DRAM:
    return "below DRAM";
  }
  return "";
}

/* One address width for the physical column, as in the virtual one. */
static int phys_addr_width(const struct kasld_phys_map *pm) {
  int w = map_addr_w(1, pm->top);
  for (int i = 0; i < pm->n_points; i++)
    w = map_addr_w(w, pm->points[i].addr);
  for (int b = 0; b < pm->n_bands; b++)
    w = map_addr_w(w, pm->bands[b].footer);
  return w;
}

/* Render the physical half of the memory map. */
static void print_physical_layout(const struct kasld_phys_map *pm,
                                  const struct kasld_style *style) {
  const struct map_column column = {style, phys_addr_width(pm)}, *col = &column;
  const struct kasld_phys_point *ppts = pm->points;
  const struct kasld_phys_band *buckets = pm->bands;
  int nppts = pm->n_points, nbuckets = pm->n_bands;

  printf("%sPhysical address space (not to scale):%s\n\n",
         col_color(col, C_BOLD), col_color(col, C_RESET));

  /* The RAM top is either an address something reported or the estimate
   * derived from the target's total memory. "likely (speculative)" is the
   * readout's word for a value that is not proven, and the map says the same
   * thing the same way rather than coining "(estimated)" two blocks further
   * down the same screen. */
  if (pm->top)
    print_map_addr_j(col, pm->top, RAIL_TOP(col->style),
                     pm->top_is_estimate ? "  likely" : NULL);
  else
    printf("  %*s  (end of RAM unknown)\n", col->w + 2, "0x?");

  for (int b = 0; b < nbuckets; b++) {
    const struct kasld_phys_band *bk = &buckets[b];
    int any = 0;
    for (int i = 0; i < nppts; i++) {
      if (!kasld_phys_band_holds(bk, &ppts[i]))
        continue;
      any = 1;
      break;
    }
    const char *fill =
        bk->occupied ? RAIL_SOLID(col->style) : RAIL_BAND(col->style);
    print_rail(col, fill);
    printf("%s\n", phys_band_label(bk->kind));
    if (any) {
      /* Cap repetitive same-region entries (an MMIO-heavy host can have dozens
       * of pci_mmio BARs, which bury the layout — the Results section already
       * lists them). Show the highest few of each region, then a "... N more"
       * summary; regions at or below the cap print in full. */
      enum { PHYS_MAP_REGION_CAP = 6 };
      int total[REGION__COUNT] = {0};
      int shown[REGION__COUNT] = {0};
      for (int i = 0; i < nppts; i++) {
        if (!kasld_phys_band_holds(bk, &ppts[i]))
          continue;
        total[ppts[i].region]++;
      }
      for (int i = 0; i < nppts; i++) {
        if (!kasld_phys_band_holds(bk, &ppts[i]))
          continue;
        enum kasld_region rg = ppts[i].region;
        if (total[rg] > PHYS_MAP_REGION_CAP && shown[rg] >= PHYS_MAP_REGION_CAP)
          continue; /* tail of an over-cap region — summarised below */
        char lb[160];
        /* The entry's address joins the column every other address is in, and
         * the tick says it is a point inside the band rather than an edge of
         * one. Drawn at its own indent, as it was, it sat in a second address
         * column right-aligned to a different width, so two kinds of address
         * could not be read as one axis. */
        phys_point_label(&ppts[i], lb, sizeof(lb));
        print_map_addr_j(col, ppts[i].addr, RAIL_TICK(col->style), lb);
        shown[rg]++;
      }
      for (enum kasld_region rg = 0; rg < REGION__COUNT; rg++)
        if (total[rg] > PHYS_MAP_REGION_CAP) {
          print_rail(col, fill);
          printf("  %s... %d more %s region%s%s\n", col_color(col, C_DIM),
                 total[rg] - PHYS_MAP_REGION_CAP, kasld_region_wire(rg),
                 (total[rg] - PHYS_MAP_REGION_CAP) == 1 ? "" : "s",
                 col_color(col, C_RESET));
        }
    } else {
      print_rail(col, fill);
      printf("  %s(no leak)%s\n", col_color(col, C_DIM),
             col_color(col, C_RESET));
    }
    print_map_addr_j(col, bk->footer,
                     b == nbuckets - 1 ? RAIL_BOTTOM(col->style)
                                       : RAIL_EDGE(col->style),
                     NULL);
  }

  printf("\n");
}

/* -------------------------------------------------------------------------
 * Placement bars
 *
 * The bands above are not to scale and cannot be: a 3 MiB image sits beside a
 * 63.9 PiB gap, and no linear axis holds both. A quantity's CANDIDATE SET can
 * be drawn to scale, because it is counted rather than spanned -- so each bar
 * draws one resolved window as its own axis, showing where inside it the
 * remaining candidates lie.
 *
 * The axis is the guaranteed window's hull, so the bar describes what is still
 * admissible rather than how far the window has narrowed; the counts beside it
 * state the narrowing, which a bar of a fixed width cannot.
 *
 * Two rounding rules, in opposite directions, because a drawn cell covers many
 * candidates and rounding the wrong way states something the engine did not
 * prove:
 *   - a cell is ADMISSIBLE if any candidate in it is (round outward), so the
 *     drawn window is never narrower than the proven one;
 *   - a cell is CARVED only where a hole covers the whole of it (round
 *     inward), so no candidate is drawn as ruled out on the strength of a
 *     neighbour.
 * A hole too narrow to fill a cell is therefore not drawn at all, and the
 * footnote counts what the picture had to leave out.
 *
 * The likely window is annotated beneath the bar rather than shaded into it,
 * so the fill carries one grade and one meaning. A window narrower than a cell
 * still gets a mark, since one cell is the smallest thing the grid can say and
 * saying nothing would drop the answer.
 * -------------------------------------------------------------------------
 */

/* Cells in a bar. Fixed, never the terminal width: the output is compared byte
 * for byte against documented samples, so a map that reflowed per terminal
 * would describe the terminal rather than the target. Sized so the widest line
 * -- two 64-bit addresses, the brackets and the bar -- stays inside the column
 * budget the readout is held to. */
#define BAR_CELLS 48

enum bar_cell {
  BAR_ADMISSIBLE = 0,
  BAR_CARVED,
};

/* Which cell an offset into the window falls in.
 *
 * `off * BAR_CELLS` overflows on the wide windows -- a page_offset hull can
 * span most of the address space -- so both terms are halved until the product
 * is representable. That costs less than one part in 2^58 of the span, which is
 * orders of magnitude below one cell, while a wrapped product would place the
 * mark anywhere at all. */
static unsigned bar_cell_of(unsigned long off, unsigned long span) {
  while (span > ULONG_MAX / BAR_CELLS) {
    off >>= 1;
    span >>= 1;
  }
  if (!span)
    return 0;
  unsigned long c = (off * BAR_CELLS) / span;
  return c >= BAR_CELLS ? BAR_CELLS - 1 : (unsigned)c;
}

/* Whether a window is one this can draw an axis from: an interval with both
 * edges and more than one address between them. A floor, a set of values or a
 * single pinned address has no span to scale against. */
static int bar_drawable(const struct kasld_report_window *w) {
  return w->present && w->shape == RSHAPE_INTERVAL && w->has_lo && w->has_hi &&
         w->hi > w->lo;
}

/* Whether the weaker resolution says more than the proven one and lands inside
 * it, so the bar has a span to mark. */
static int bar_marks_likely(const struct kasld_report_quantity *it) {
  const struct kasld_report_window *g = &it->guaranteed, *l = &it->likely;
  return kasld_report_likely_is_tighter(it) && l->present && l->has_lo &&
         l->has_hi && l->lo >= g->lo && l->hi <= g->hi;
}

/* One quantity's bar, plus the likely-window annotation beneath it. Returns the
 * number of holes the cell grid was too coarse to draw.
 *
 * The bar carries ONE vocabulary -- what the guaranteed window admits -- and
 * the likely window is annotated on a line of its own rather than shaded into
 * it. Shading both entangles two grades in one channel: a likely window that
 * covers almost the whole hull (the ordinary no-evidence case) then fills the
 * bar with the weaker grade and reads as MORE resolved than a bar with no
 * likely window at all, which is backwards. Drawn as a span, the same case
 * reads as what it is -- a bracket nearly as wide as the window, having gained
 * nearly nothing. */
static int print_placement_bar(const struct map_column *col,
                               const struct kasld_report_quantity *it) {
  const struct kasld_report_window *g = &it->guaranteed;
  unsigned long span = g->hi - g->lo;
  unsigned char cells[BAR_CELLS];
  char a1[40], a2[40];
  char gb[32];
  const char *dot = style_glyph(col->style, "\xc2\xb7", "-");
  int undrawn = 0;
  int lk_a = -1, lk_b = -1;

  memset(cells, BAR_ADMISSIBLE, sizeof(cells));

  /* Carved sub-ranges. Only cells the hole covers entirely are marked, so the
   * two boundary cells stay admissible -- a hole that fits inside one cell
   * therefore marks nothing and is counted for the footnote instead. */
  for (int i = 0; i < g->excluded_listed; i++) {
    unsigned long hlo = g->excluded[i].lo, hhi = g->excluded[i].hi;
    if (hhi < g->lo || hlo > g->hi)
      continue;
    if (hlo < g->lo)
      hlo = g->lo;
    if (hhi > g->hi)
      hhi = g->hi;
    unsigned a = bar_cell_of(hlo - g->lo, span);
    unsigned b = bar_cell_of(hhi - g->lo, span);
    if (b < a + 2) {
      undrawn++;
      continue;
    }
    for (unsigned k = a + 1; k < b; k++)
      cells[k] = BAR_CARVED;
  }

  /* The likely span, where the weaker resolution says more than the proven one
   * and lands inside it. A window narrower than a cell still gets its cell --
   * one mark is the smallest thing the grid can say, and saying nothing would
   * drop the answer entirely. */
  if (bar_marks_likely(it)) {
    lk_a = (int)bar_cell_of(it->likely.lo - g->lo, span);
    lk_b = (int)bar_cell_of(it->likely.hi - g->lo, span);
  }

  /* The candidate count and its bit form are the same fact twice -- exact,
   * then rounded -- so they sit together; the grain is a different axis and
   * follows. The phrase is not composed here: its shape carries claims about
   * whether a baseline exists and whether ceil(log2) rounded, and a second
   * composition of it is a second chance to assert one by accident. */
  unsigned long top = kasld_entropy_top(it);
  char eb[48], nb[KASLD_DECIMAL_MAX];
  printf("  %s%s%s  %s", col_color(col, C_BOLD), it->label,
         col_color(col, C_RESET), kasld_decimal(g->candidates, nb, sizeof(nb)));
  if (top && g->candidates <= top)
    printf(" of %s", kasld_decimal(top, nb, sizeof(nb)));
  printf(" candidate%s", g->candidates == 1 ? "" : "s");
  if (g->bits)
    printf(" %s %s", dot,
           kasld_entropy_phrase(g->bits, it->top_bits, g->candidates, top, eb,
                                sizeof(eb)));
  if (it->align_min)
    printf(" %s %s%s grain", dot, kasld_grain(it->align_min, gb, sizeof(gb)),
           it->align_exact ? "" : " min");
  if (lk_a >= 0 && it->likely.candidates)
    printf(" %s %s %s", dot, GRADE_LIKELY,
           kasld_decimal(it->likely.candidates, nb, sizeof(nb)));
  printf("\n");

  printf("    %s %s", readout_addr(g->lo, col->w, a1, sizeof(a1)),
         style_glyph(col->style, "\xe2\x94\x82", "|"));
  for (int k = 0; k < BAR_CELLS; k++) {
    if (cells[k] == BAR_CARVED)
      printf("%s%s%s", col_color(col, C_DIM),
             style_glyph(col->style, "\xe2\x96\x91", "."),
             col_color(col, C_RESET));
    else
      printf("%s", style_glyph(col->style, "\xe2\x96\x88", "#"));
  }
  printf("%s %s\n", style_glyph(col->style, "\xe2\x94\x82", "|"),
         readout_addr(g->hi, col->w, a2, sizeof(a2)));

  /* The span sits under the cells it names. The bar's first cell starts at
   * display column `w + 8`: the four-space indent, the address column (w hex
   * digits plus its "0x"), the space after it, and the left rail. */
  if (lk_a >= 0) {
    printf("%*s%s", col->w + 8 + lk_a, "", col_color(col, C_DIM));
    if (lk_b > lk_a) {
      printf("%s", style_glyph(col->style, "\xe2\x94\x94", "["));
      for (int k = lk_a + 1; k < lk_b; k++)
        printf("%s", style_glyph(col->style, "\xe2\x94\x80", "-"));
      printf("%s", style_glyph(col->style, "\xe2\x94\x98", "]"));
    } else {
      printf("^");
    }
    /* The word, and an address only where the span names ONE -- a range's
     * edges are already in the readout and repeating them here runs the line
     * past the column budget on a 64-bit target. */
    printf(" %s", GRADE_LIKELY);
    if (it->likely.lo == it->likely.hi)
      printf(" 0x%lx", it->likely.lo);
    printf("%s\n", col_color(col, C_RESET));
  }
  return undrawn;
}

/* The bars for the quantities the map draws a band of their own for, so no bar
 * describes a region the map never shows. vmalloc and vmemmap are drawn as rows
 * within a shared band and get none. */
static void print_placement_bars(const struct kasld_report *rep,
                                 const struct kasld_style *style) {
  static const enum kasld_quantity drawn[] = {
      Q_VIRT_IMAGE_BASE,
      Q_PHYS_IMAGE_BASE,
      Q_PAGE_OFFSET,
      Q_MODULE_BASE,
  };
  struct map_column column = {style, 0};
  const struct map_column *col = &column;
  const struct kasld_report_quantity *found[4];
  int nf = 0, undrawn = 0, truncated = 0, carved = 0;
  size_t i;

  for (i = 0; i < sizeof(drawn) / sizeof(drawn[0]); i++) {
    const struct kasld_report_quantity *it = kasld_report_find(rep, drawn[i]);
    if (!it || !bar_drawable(&it->guaranteed))
      continue;
    /* Nothing carved and nothing marked is a bar filled from end to end, which
     * says only what the table's row already does. */
    if (!it->guaranteed.n_excluded && !bar_marks_likely(it))
      continue;
    found[nf++] = it;
    column.w = map_addr_w(column.w, it->guaranteed.lo);
    column.w = map_addr_w(column.w, it->guaranteed.hi);
  }
  if (!nf)
    return;

  printf("%sCandidates within each resolved window (to scale):%s\n\n",
         col_color(col, C_BOLD), col_color(col, C_RESET));
  for (i = 0; i < (size_t)nf; i++) {
    const struct kasld_report_window *g = &found[i]->guaranteed;
    undrawn += print_placement_bar(col, found[i]);
    carved += g->n_excluded;
    if (g->excluded_listed < g->n_excluded)
      truncated += g->n_excluded - g->excluded_listed;
    if (i + 1 < (size_t)nf)
      printf("\n");
  }

  /* What the picture leaves out. An undrawn hole stays shaded as admissible,
   * so the bar is never narrower than the proven window -- the safe direction
   * -- but it does mean the counts are the authority and the shading is the
   * illustration. The carved TOTAL belongs to the readout, which already
   * states it; what only this block can say is which of it went undrawn.
   *
   * The two omissions have different causes and the line names whichever
   * applies: a hole can be too narrow for a cell, or it can be one the model
   * had no room to carry. Attributing both to the grid would state a reason
   * that is false for the second. */
  if (carved && undrawn + truncated) {
    const char *why = !truncated ? "narrower than one cell"
                      : !undrawn ? "beyond the ranges the report retains"
                                 : "narrower than one cell, or beyond the "
                                   "ranges the report retains";
    int n = undrawn + truncated;
    printf("\n  %s%d of the %d carved sub-range%s %s not drawn (%s);\n"
           "  the candidate counts above already exclude %s.%s\n",
           col_color(col, C_DIM), n, carved, carved == 1 ? "" : "s",
           n == 1 ? "is" : "are", why, n == 1 ? "it" : "them",
           col_color(col, C_RESET));
  }
  printf("\n");
}

/* What the rail's three weights mean, stated once ahead of the two columns that
 * share them. */
static void print_map_key(const struct kasld_style *style) {
  printf("%sKey: %s observed or pinned   %s may lie here   %s unclaimed%s\n\n",
         style_color(style, C_DIM), RAIL_SOLID(style), RAIL_BAND(style),
         RAIL_GAP(style), style_color(style, C_RESET));
}

/* Render the kernel memory map: the candidate bars, then the virtual layout
 * and the physical layout. */
void print_memory_map(const struct kasld_report *rep,
                      const struct kasld_style *style) {
  if (!rep || !rep->map)
    return;
  print_placement_bars(rep, style);
  print_map_key(style);
  print_virtual_layout(&rep->map->virt, style);
  print_physical_layout(&rep->map->phys, style);
}
