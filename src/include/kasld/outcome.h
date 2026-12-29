// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Component outcome classification.
//
// Maps a reaped component subprocess's wait(2) status to a component_outcome.
// Factored out of the orchestrator as a pure function so it can be unit-tested
// without a live subprocess, seccomp filter, or namespace.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_OUTCOME_H
#define KASLD_OUTCOME_H

#include "component_log.h" /* enum component_outcome */
#include "vocabulary.h"    /* KASLD_EXIT_* */

#include <signal.h>   /* SIGSYS */
#include <sys/wait.h> /* WIFEXITED / WEXITSTATUS / WIFSIGNALED / WTERMSIG */

/* Classify a reaped component from its wait() status and two run flags.
 * Precedence, high to low:
 *   had_tagged  the component emitted a tagged result → SUCCESS, however it
 *               then exited.
 *   timed_out   the orchestrator killed it mid-run → report the timeout, not
 *               whatever signal the kill produced.
 *   SIGSYS      a seccomp SCMP_ACT_KILL denial (the strict-container analogue
 *               of the EPERM that SCMP_ACT_ERRNO returns) → access denied, not
 *               a bare signal death.
 *   signalled   any other fatal signal → crashed. Below the two cases above
 *               because both also arrive as a signal death and mean something
 *               more specific; above the exit-code cases because a component
 *               that died on a signal never chose an exit code.
 *   exit 77/69  the component's self-reported KASLD_EXIT_NOPERM (access denied)
 *               / KASLD_EXIT_UNAVAILABLE (feature absent).
 *   otherwise   no result. */
static inline enum component_outcome
kasld_classify_outcome(int status, int timed_out, int had_tagged) {
  if (had_tagged)
    return OUTCOME_SUCCESS;
  if (timed_out)
    return OUTCOME_TIMEOUT;
  if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS)
    return OUTCOME_ACCESS_DENIED;
  if (WIFSIGNALED(status))
    return OUTCOME_CRASHED;
  int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  if (rc == KASLD_EXIT_NOPERM)
    return OUTCOME_ACCESS_DENIED;
  if (rc == KASLD_EXIT_UNAVAILABLE)
    return OUTCOME_UNAVAILABLE;
  /* The child writes this when the execve fails, so the component produced no
   * result because it never ran — a different fact from running and finding
   * nothing, and the one the default case would otherwise absorb. */
  if (rc == KASLD_EXIT_NOTSTARTED)
    return OUTCOME_NOT_STARTED;
  return OUTCOME_NO_RESULT;
}

#endif /* KASLD_OUTCOME_H */
