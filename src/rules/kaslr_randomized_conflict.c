// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Verdict: invalidate a claim that KASLR is off where the boot stub recorded
// that it randomized the kernel.
//
// SF_VIRT_KASLR_DISABLED and SF_PHYS_KASLR_DISABLED are mostly read from
// expressions of intent: a command line, a configuration, a log line. Each can
// describe a kernel, or a boot, other than the running one.
//
// SF_KASLR_RANDOMIZED is the randomizer's own record of this boot. The x86
// boot stub clears KASLR_FLAG on entry and sets it only after its `nokaslr`
// return, in code built only under CONFIG_RANDOMIZE_BASE. Where the flag is
// set, the image was moved and every claim that it was not is false:
//
//   for each valid SF_{VIRT,PHYS}_KASLR_DISABLED != 0:
//     drop it if some valid SF_KASLR_RANDOMIZED != 0 is as trusted
//
// Left standing, such a claim pins the base to the address the kernel was
// linked at, and the guaranteed window excludes the truth.
//
// Soundness:
//   * Dropping a disabled fact only widens the guaranteed window. Its readers
//     pin or bound a base from it. One, min_offset_from_image_size, instead
//     holds a bound back because of it, and that bound is below the sound floor
//     and rests on the placer having run.
//   * The virtual and the physical axis are ruled on together. The stub sets
//     the flag before it draws either address. Where it then finds no physical
//     range to draw from, the physical claim is dropped although it held, which
//     costs a pin and nothing else.
//   * A record less trusted than the claim rules on nothing.
//   * Nothing else the claim's source stated is dropped here. A configuration
//     on disk would need that, since one wrong answer discredits them all, so
//     its readers do not open a file that the record contradicts
//     (kasld_open_boot_config).
//
// Consumes scalar facts; V_INVALID. Arch-general, and inert where no component
// emits SF_KASLR_RANDOMIZED, which today is everywhere but x86.
// ---
// <bcoles@gmail.com>

#include "include/kasld/engine_rules.h"

#include <string.h>

int rule_kaslr_randomized_conflict(const struct evidence_set *ev,
                                   struct verdict *out, int out_max) {
  enum kasld_confidence ran = CONF_UNKNOWN;
  for (int i = 0; i < ev->n_obs; i++) {
    const struct observation *o = &ev->obs[i];
    if (o->valid && o->value_kind == OBS_SCALAR && o->scalar_value != 0 &&
        o->scalar_fact == SF_KASLR_RANDOMIZED && (int)o->conf > (int)ran)
      ran = o->conf;
  }
  if (ran == CONF_UNKNOWN)
    return 0;

  int n = 0;
  for (int i = 0; i < ev->n_obs && n < out_max; i++) {
    const struct observation *o = &ev->obs[i];
    if (!o->valid || o->value_kind != OBS_SCALAR || o->scalar_value == 0)
      continue;
    if (o->scalar_fact != SF_VIRT_KASLR_DISABLED &&
        o->scalar_fact != SF_PHYS_KASLR_DISABLED)
      continue;
    if ((int)o->conf > (int)ran)
      continue;

    struct verdict *v = &out[n++];
    memset(v, 0, sizeof(*v));
    v->observation_id = o->id;
    v->kind = V_INVALID;
    snprintf(v->origin, ORIGIN_LEN, "kaslr_randomized_conflict");
  }
  return n;
}
