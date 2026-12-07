// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Re-executing this binary as one of its built-in components. The interface and
// the reason for it are in kasld/self_exec.h.
// ---
// <bcoles@gmail.com>

#define _POSIX_C_SOURCE 200809L

#include "include/kasld/self_exec.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <unistd.h>

extern char **environ;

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

  /* argv[0] is the component's name, as it is for a component file, so ps
   * names the running component. */
  char *const argv[] = {name, run_flag, name, NULL};
  execve(self_path, argv, environ);
}
