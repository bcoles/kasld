// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Running a built-in component: this binary re-executes itself with
// `--run-component <name>`, and the child reaches the component through the
// dispatch table.
//
// A component stays a process of its own, so the isolation, timeout and kill
// are the same as for a component executed from a directory. Forking without an
// exec is not an option: components are launched from worker threads, and a
// child of a multithreaded process inherits whatever locks the other threads
// held, malloc's among them.
//
// The child is started with execve() on the path this binary was started from,
// which is how a component file is started, so the components run wherever a
// component directory's would. execveat() on a descriptor opened at startup
// would also survive the binary being replaced during the run, but a seccomp
// filter that admits execve() need not admit execveat(), and one that kills on
// it leaves every component reported as denied.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_SELF_EXEC_H
#define KASLD_SELF_EXEC_H

/* Find the path of this binary for kasld_self_exec(): /proc/self/exe, or
 * without /proc the path the kernel was given at exec. Returns 0, or -1 with
 * errno set. Called once, before the first component starts. */
int kasld_self_locate(void);

/* Replace the calling process with this binary running component `name`.
 * Called in the forked child, so it allocates nothing. With `wrapper` non-empty
 * the wrapper is executed with this binary's path as its first argument, as a
 * component file's path is passed to it. Returns only on failure. */
void kasld_self_exec(char *name, const char *wrapper);

#endif /* KASLD_SELF_EXEC_H */
