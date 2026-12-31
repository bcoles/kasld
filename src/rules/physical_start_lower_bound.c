// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Rule: restore the Q_*_TEXT_BASE floor after the conservative honest-top
// widening for CONFIG_PHYSICAL_START variability (x86).
//
// quantities.c widens the honest-top floors of Q_VIRT_IMAGE_BASE and
// Q_PHYS_IMAGE_BASE on x86_64 (VIRT_TEXT_MIN_ANY_CONFIG, PHYS_MIN_ANY_CONFIG)
// so kernels built with a smaller-than-default CONFIG_PHYSICAL_START remain
// inside the engine's window — soundness across config variants. The
// widening admits values that *most* real kernels never reach; this rule
// pushes the floor back up via a constraint, at confidence reflecting how
// well the value is known:
//
//   - SF_PHYSICAL_START present (parsed from the x86 setup header, a kernel
//     config or the PVH relocation note):
//       C_LOWER_BOUND at the *learned* value, CONF_PARSED. Tight + correct. The
//       physical floor stops at 512 MiB, where the randomizer's own does, and
//       is CONF_PARSED only where SF_EFI_PRESENT says the boot was not through
//       EFI (see below).
//   - SF_PHYSICAL_START absent: C_LOWER_BOUND at the compile-time default
//       (VIRT_TEXT_MIN_DEFAULT_CONFIG), CONF_HEURISTIC. Same window as the
//       pre-widening behaviour on default-config kernels — but overridable: a
//       real text leak below the heuristic floor would force-bottom the
//       heuristic, the resolver discards it (lower confidence), the leak
//       wins. Soundness preserved.
//
// The physical floor belongs to the decompressor, which moves a kernel loaded
// below LOAD_PHYSICAL_ADDR up to it. An EFI boot from v6.6 (a1b87d54f4e4) skips
// the decompressor, and until 2f77465b05b1 (v6.8) the EFI stub allocated the
// image with no minimum, so it could land below. Nothing readable says which
// code placed the running kernel. The floor is therefore CONF_HEURISTIC on an
// EFI boot and where the kind of boot is unknown. The guaranteed window there
// starts at PHYS_MIN_ANY_CONFIG, or at 16 MiB where the kernel's own page
// counts show nothing of it below (x86_64_phys_floor_from_dma_zone). The
// virtual floor is the same in both: the stub, too, starts from
// LOAD_PHYSICAL_ADDR.
//
// x86_64 only, though not because it is the only arch whose invariant floor
// sits below its default-build floor: arm64, riscv64 and s390 all widen theirs.
// What separates them is the CAUSE of the gap.
//
// Here it is a build option carrying a documented default that almost no build
// changes, so assuming the default is a claim about the kernel's build system
// and stands at heuristic confidence. There it is layout and era variation --
// several text placements, several VA layouts -- where the same move would be a
// bet on which kernel is running, and the layout is recoverable from evidence
// instead: rule_arm64_text_base and rule_riscv64_text_base re-narrow once it
// resolves. s390 widens for neither reason; its floor has no derivable value to
// restore, so there is nothing for a rule of this shape to put back.
//
// On the arches whose VIRT_TEXT_MIN_DEFAULT_CONFIG embeds no configurable knob,
// VIRT_TEXT_MIN_ANY_CONFIG == VIRT_TEXT_MIN_DEFAULT_CONFIG and this rule has
// nothing to do.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

#if defined(__x86_64__)
/* choose_random_location() (arch/x86/boot/compressed/kaslr.c) searches for a
 * physical address from the SMALLER of 512 MiB and where the image was loaded.
 * A kernel compiled for an address above that can therefore be randomized
 * below it, so the compiled address bounds the physical base only up to here.
 * The virtual search starts from LOAD_PHYSICAL_ADDR itself and has no such cap.
 */
#define PHYS_RANDOM_FLOOR_CAP (512ul << 20)
#endif

int rule_physical_start_lower_bound(const struct evidence_set *ev,
                                    const struct estimate *est,
                                    struct constraint *out, int out_max) {
  (void)est;
#if !defined(__x86_64__)
  (void)ev;
  (void)out;
  (void)out_max;
  return 0;
#else
  if (out_max < 2)
    return 0;

  /* The learned CONFIG_PHYSICAL_START: the most trusted, and the lowest of
   * equals. A config states the option as written and the setup header the
   * address it is rounded up to, so two can differ on one kernel; both are
   * floors, and the lower is one whichever is right. */
  unsigned long learned = 0;
  uint32_t learned_src = 0;
  enum kasld_confidence learned_conf = CONF_UNKNOWN;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR ||
        o->scalar_fact != SF_PHYSICAL_START || o->scalar_value == 0)
      continue;
    if (learned && (o->conf < learned_conf ||
                    (o->conf == learned_conf && o->scalar_value >= learned)))
      continue;
    learned = o->scalar_value;
    learned_src = o->id;
    learned_conf = o->conf;
  }

  unsigned long efi = 0;
  uint32_t efi_src = 0;
  enum kasld_confidence efi_conf = CONF_UNKNOWN;
  int not_efi = kasld_scalar_fact_present(ev, SF_EFI_PRESENT, &efi, &efi_conf,
                                          &efi_src) &&
                efi == 0;

  unsigned long virt_floor, phys_floor;
  enum kasld_confidence virt_conf, phys_conf;
  if (learned) {
    virt_floor = (unsigned long)VIRT_TEXT_PLAUSIBLE_MIN + learned;
    phys_floor =
        learned < PHYS_RANDOM_FLOOR_CAP ? learned : PHYS_RANDOM_FLOOR_CAP;
    virt_conf = learned_conf;
    phys_conf =
        kasld_conf_min(learned_conf, not_efi ? efi_conf : CONF_HEURISTIC);
  } else {
    /* Heuristic fallback — same value as the pre-widening KASLR_*_MIN. A
     * real leak below this is allowed to win via the resolver's
     * confidence-priority handling of bottom-forcing constraints. */
    virt_floor = (unsigned long)VIRT_TEXT_MIN_DEFAULT_CONFIG;
    phys_floor = (unsigned long)KERNEL_PHYS_DEFAULT;
    virt_conf = CONF_HEURISTIC;
    phys_conf = CONF_HEURISTIC;
  }

  int n = 0;
  /* Don't emit if the floor wouldn't actually narrow — skips the no-op
   * case where the arch never widened in the first place. */
  if (virt_floor > (unsigned long)VIRT_TEXT_MIN_ANY_CONFIG && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_VIRT_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = virt_floor;
    c->conf = virt_conf;
    if (learned)
      c->derived_from[c->lineage_count++] = learned_src;
    snprintf(c->origin, ORIGIN_LEN, "physical_start_lower_bound");
  }
  if (phys_floor > (unsigned long)PHYS_MIN_ANY_CONFIG && n < out_max) {
    struct constraint *c = &out[n++];
    memset(c, 0, sizeof(*c));
    c->q = Q_PHYS_IMAGE_BASE;
    c->op = C_LOWER_BOUND;
    c->value = phys_floor;
    c->conf = phys_conf;
    if (learned)
      c->derived_from[c->lineage_count++] = learned_src;
    if (learned && not_efi)
      c->derived_from[c->lineage_count++] = efi_src;
    snprintf(c->origin, ORIGIN_LEN, "physical_start_lower_bound");
  }
  return n;
#endif
}
