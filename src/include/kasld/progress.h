// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The progress bar, and the one line of the terminal it owns.
//
// The bar repaints in place with a carriage return and leaves the cursor on
// its line, so anything else written to stderr while it is painted would be
// appended to that line. Every other diagnostic of a running component goes
// through progress_note(), which erases the bar, writes the message, and
// repaints. All of it may be called from any thread.
// ---
// <bcoles@gmail.com>

#ifndef KASLD_PROGRESS_H
#define KASLD_PROGRESS_H

#include "internal.h"

/* How long a worker waits on its child before calling progress_tick(). The bar
 * is redrawn only when a component finishes, so during a stall its elapsed
 * field freezes -- a stopped clock, which reads as "nothing is happening"
 * rather than "something is stuck". Ticking from the wait keeps it moving. */
#define PROGRESS_TICK_MS 250

/* Draw a bar counting up to `total` components, where stderr is a terminal. The
 * bar overwrites itself with \r, which only means anything on one, and drawing
 * on stderr keeps the frames out of `kasld | grep` and `kasld > out`. A run
 * that never calls this draws none, and the calls below are safe in it. */
void progress_begin(int total, const struct kasld_style *style);

/* A component starts, and is over. Each start is matched by one end on every
 * path that runs a component, so the count of those running returns to zero. */
void progress_enter_component(void);
void progress_leave_component(void);

/* Repaint the current frame without advancing the count. */
void progress_tick(void);

/* Write a diagnostic on its own line without corrupting the bar; a plain stderr
 * write where none is drawn. The format attribute carries the check to the
 * callers, which is the only place it can happen once the format has entered a
 * va_list. */
void progress_note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Retire the bar, erasing it from the line it was painted on. */
void progress_finish(void);

#endif /* KASLD_PROGRESS_H */
