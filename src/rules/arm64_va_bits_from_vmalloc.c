// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: resolve Q_VA_BITS on arm64 from /proc/meminfo's VmallocTotal.
//
// VMALLOC_TOTAL is VMALLOC_END - VMALLOC_START, and on arm64 both edges are
// functions of the virtual address width. The kernel prints it unconditionally
// (fs/proc/meminfo.c), so it is world-readable wherever the file is, and it
// reports the layout the kernel is RUNNING rather than the one it was built
// for. That last property is what makes it worth inverting: two captures of the
// same distribution kernel, both CONFIG_ARM64_VA_BITS=52, report different
// totals because one booted on hardware with the large-VA extension and the
// other did not. The config cannot tell them apart; this can.
//
// It is also the only route that works on a CAPTURE. The width otherwise comes
// from an mmap probe, which is a live probe and is suppressed under a staged
// sysroot -- correctly, since it would measure the analysing host -- so a
// replayed capture leaves Q_VA_BITS a six-member set with nothing to narrow it.
//
// INVERSION. VmallocTotal is one equation in several unknowns: the width, the
// page size, sizeof(struct page), and the constants of whichever layout era the
// kernel belongs to. The rule enumerates the combinations it models, computes
// the total each implies, and keeps the widths whose total equals the
// observation exactly. A single surviving width is a pin; anything else emits
// nothing.
//
// SILENCE IS THE SAFE FAILURE, and it is what an unmodelled era produces. The
// arm64 vmalloc layout has been rearranged repeatedly -- the kernel half and
// the linear map exchanged places, the module region grew and moved, a BPF
// window appeared below it and later went away again, and the vmemmap stopped
// hanging under PAGE_OFFSET and was anchored at a fixed -1 GiB instead. Seven
// of those arrangements are modelled, in arm64_vmalloc.h. A kernel from any of
// the others matches no combination, so the rule says nothing and the width
// stays where the rest of the engine left it.
//
// The modelled set is what boots could be obtained for and checked against, not
// what the history contains. Each shape here reproduces the figure a real
// kernel of that arrangement printed, at a width confirmed from a different
// artefact of the same boot.
//
// An era added here cannot make an existing answer WRONG: a width is emitted
// only where the observation is reproduced, and a new shape does not stop an
// old one reproducing it. It can, however, make the rule answer LESS often. A
// new shape can reproduce the same figure at a different width, and two
// surviving widths is not an answer -- the count below rejects it. That is the
// right outcome, since the observation genuinely does not separate them, but it
// means an era is not free: adding one can take an answer away, and each has to
// be measured against the corpus rather than assumed to be an improvement.
//
// The match is exact at the resolution the figure is published in. The kernel
// prints the span >> 10, so the comparison is made in kB rather than bytes --
// a byte-exact test cannot succeed on a span that is not 1024-aligned, and
// x86_64's is not. Nothing is lost by it: the alternatives are separated by
// terabytes rather than by rounding, and at 4 KiB pages the 48-bit layout
// totals 0x7dff3f800000 against the 52-bit one's 0x41ff3f800000.
//
// CAPPED AT CONF_HEURISTIC ALL THE SAME, so the pin shapes the LIKELY window
// and never the guaranteed one. Exactness is not the question. /proc/meminfo is
// container-fakeable -- lxcfs rewrites it wholesale, and a hostile mount can
// state anything -- and no container-fakeable input may move the guaranteed
// window. An exact match on a forged figure is still a forged figure, and here
// it would be worse than a wrong count: the width it pins is what PAGE_OFFSET
// and the text band are derived from, so a chosen value moves those too.
//
// There is no second source to check it against. The trusted counterpart for
// RAM is zoneinfo, which the memtotal rules prefer for exactly this reason;
// vmalloc has no such file, and /proc/vmallocinfo is root-only. Until one
// exists this stays below the sound floor, alongside virt_ceiling_from_memtotal
// and the rest of the meminfo family.
//
// ARCHITECTURE COVERAGE for this family of rules, recorded here because the
// siblings point at it.
//
// Four architectures declare VA_BITS_CANDIDATES, and so have a width for a rule
// of this shape to pin: arm64, riscv64 and x86_64 have one each; s390
// deliberately has none. Its VMALLOC_START and VMALLOC_END are runtime
// variables, sized from installed memory during boot rather than fixed by the
// layout -- VMALLOC_DEFAULT_SIZE is 512 GiB less the module region -- so the
// figure it reports says nothing about the paging level and inverts to no
// width. Its level is derived by reproducing the boot code's own choice
// instead, in s390_va_bits_from_config.
//
// On every other architecture the question does not arise: there is no width
// quantity to pin, whatever the span does. The spans carry no layout signal
// either. Their headers put ppc32's and x86_32's span at high_memory, so it
// tracks installed memory rather than the layout, and arm32's starts there too
// but holds at the configured size once RAM passes the lowmem limit. The
// remainder -- mips32, mips64, ppc64, riscv32 and loongarch64 -- report one
// span across every capture, or two between kernel eras; that is an
// observation of the corpus rather than a reading of their headers, and
// several of them have only one or two captures, which is too few to call a
// span constant from. It does not need to be settled: none of them declares a
// width, so there is nothing for a rule of this shape to pin either way.
//
// arm64 only; inert elsewhere.
// ---
// <bcoles@gmail.com>

#include "include/kasld/arm64_vmalloc.h"
#include "include/kasld/engine_rules.h"
#include "include/kasld/quantity.h"

#include <string.h>

int rule_arm64_va_bits_from_vmalloc(const struct evidence_set *ev,
                                    const struct estimate *est,
                                    struct constraint *out, int out_max) {
  (void)est;
#if defined(__aarch64__)
  if (out_max < 1)
    return 0;

  enum kasld_confidence conf = CONF_UNKNOWN;
  uint32_t src = 0;
  const unsigned long observed =
      kasld_scalar_fact_value(ev, SF_VMALLOC_TOTAL, &conf, &src);
  if (!observed)
    return 0;
  /* Page size through its own accessor, which rejects a value the architecture
   * does not admit rather than passing it on to be enumerated against. */
  const unsigned long page_size = kasld_page_size_observed(ev, NULL, NULL);
  const unsigned long struct_page =
      kasld_scalar_fact_value(ev, SF_STRUCT_PAGE_BYTES, NULL, NULL);

  struct arm64_vmalloc_layout fit[ARM64_VMALLOC_LAYOUTS_MAX];
  const int n = arm64_vmalloc_layouts(observed, page_size, struct_page, fit,
                                      ARM64_VMALLOC_LAYOUTS_MAX);
  if (n < 1 || n > ARM64_VMALLOC_LAYOUTS_MAX)
    return 0;

  /* One width, or nothing. Two widths agreeing on a total would mean the
   * observation does not separate them, and narrowing the finite set to that
   * pair is a job for a constraint form this rule does not need yet. */
  const unsigned long found = fit[0].va_bits;
  for (int i = 1; i < n; i++)
    if (fit[i].va_bits != found)
      return 0;

  struct constraint *c = &out[0];
  memset(c, 0, sizeof(*c));
  c->q = Q_VA_BITS;
  c->op = C_EQUALS;
  c->value = found;
  c->conf = kasld_conf_min(conf, CONF_HEURISTIC);
  if (src) {
    c->derived_from[0] = src;
    c->lineage_count = 1;
  }
  snprintf(c->origin, ORIGIN_LEN, "arm64_va_bits_from_vmalloc");
  return 1;
#else
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#endif
}
