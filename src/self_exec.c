// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Re-executing this binary as one of its built-in components. The interface and
// the reason for it are in kasld/self_exec.h.
// ---
// <bcoles@gmail.com>

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "include/kasld/self_exec.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <unistd.h>

/* glibc declares environ in unistd.h under a feature-test macro, and api.h
 * declares it for the translation units that include it, so a unit holding
 * either reaches this declaration redundantly. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"
extern char **environ;
#pragma GCC diagnostic pop

/* The path this binary was started from: what each component is executed by,
 * and what a wrapper is handed. */
static char self_path[PATH_MAX];

int kasld_self_locate(void) {
  ssize_t n = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
  if (n > 0 && (size_t)n < sizeof(self_path) - 1) {
    self_path[n] = '\0';
    return 0;
  }

  /* No /proc. AT_EXECFN is the path the kernel was handed at exec, not
   * argv[0], which the caller sets. */
  unsigned long execfn = getauxval(AT_EXECFN);
  const char *fn = (const char *)execfn;
  if (!fn) {
    errno = ENOENT;
    return -1;
  }
  int w = snprintf(self_path, sizeof(self_path), "%s", fn);
  if (w < 0 || (size_t)w >= sizeof(self_path)) {
    errno = ENAMETOOLONG;
    return -1;
  }
  return 0;
}

void kasld_self_exec(char *name, const char *wrapper) {
  static char run_flag[] = "--run-component";

  if (wrapper && *wrapper) {
    execl(wrapper, wrapper, self_path, run_flag, name, (char *)NULL);
    return;
  }

  /* argv[0] is the path being executed, so the child does not present a name
   * its executable does not have: the kernel takes the process name from the
   * path, and a mismatch between the two is what masquerading looks like. The
   * component's name reaches it as the dispatch argument, which is also what
   * ps -f shows. */
  char *const argv[] = {self_path, run_flag, name, NULL};
  execve(self_path, argv, environ);
}
