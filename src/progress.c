// This file is part of KASLD - https://github.com/bcoles/kasld
//
// The progress bar. What it owns, and why every other message goes through
// it, are in kasld/progress.h.
// ---
// <bcoles@gmail.com>

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "include/kasld/progress.h"

#include <stdarg.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_PTHREAD
#include <pthread.h>
#endif

/* One lock for the counts and the line they are drawn on, so a frame always
 * shows the counts as they stand and a lower one never follows a higher. */
#ifdef HAVE_PTHREAD
static pthread_mutex_t bar_mutex = PTHREAD_MUTEX_INITIALIZER;
#define BAR_LOCK() pthread_mutex_lock(&bar_mutex)
#define BAR_UNLOCK() pthread_mutex_unlock(&bar_mutex)
#else
#define BAR_LOCK() ((void)0)
#define BAR_UNLOCK() ((void)0)
#endif

static struct {
  int drawn;    /* this run draws the bar */
  int total;    /* components the bar is counting up to */
  int done;     /* components finished */
  int inflight; /* started and not yet finished */
  int live;     /* a frame is on screen */
  int width;    /* visible columns of that frame */
  struct timespec started;
  struct kasld_style style;
} progress;

/* Erase the drawn frame, leaving the cursor at column 0 of a blank line.
 * Overwrites with spaces rather than an erase escape so the result is the same
 * on a terminal that does not interpret them. Caller holds the lock. */
static void bar_erase(void) {
  if (!progress.live)
    return;
  fputc('\r', stderr);
  for (int i = 0; i < progress.width; i++)
    fputc(' ', stderr);
  fputc('\r', stderr);
  progress.live = 0;
  progress.width = 0;
}

/* Draw the frame for the counts as they stand. The three segments are built
 * separately so the visible width is known exactly: colour escapes carry no
 * width, and bar_erase() must overwrite the visible columns only. Caller holds
 * the lock. */
static void bar_paint(void) {
  int pct = progress.total > 0 ? (progress.done * 100) / progress.total : 0;
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  double elapsed = (double)(now.tv_sec - progress.started.tv_sec) +
                   (double)(now.tv_nsec - progress.started.tv_nsec) / 1e9;

  const int cells = 20;
  int filled = (pct * cells) / 100;
  char drawn[32];
  for (int i = 0; i < cells; i++)
    drawn[i] = i < filled ? '#' : '.';
  drawn[cells] = '\0';

  /* Counter padded to the width of `total` so the elapsed-time column holds
   * still as the count grows into more digits. */
  int tw = 1;
  for (int t = progress.total; t >= 10; t /= 10)
    tw++;

  /* The count of those running says what a bare percentage cannot: whether the
   * pool is working through a queue or has drained to one stuck component. */
  char seg_bar[40], seg_mid[80], seg_time[40];
  int w = 0;
  w += snprintf(seg_bar, sizeof(seg_bar), "[%s]", drawn);
  if (progress.inflight > 0)
    w += snprintf(seg_mid, sizeof(seg_mid), " %3d%%  %*d/%d  %d running  ", pct,
                  tw, progress.done, progress.total, progress.inflight);
  else
    w += snprintf(seg_mid, sizeof(seg_mid), " %3d%%  %*d/%d  ", pct, tw,
                  progress.done, progress.total);
  w += snprintf(seg_time, sizeof(seg_time), "%.1fs", elapsed);

  int prev = progress.width;
  const char *dim = style_color(&progress.style, C_DIM);
  const char *reset = style_color(&progress.style, C_RESET);
  fprintf(stderr, "\r%s%s%s%s%s%s%s", dim, seg_bar, reset, seg_mid, dim,
          seg_time, reset);
  /* A frame narrower than the one it replaces leaves the old frame's tail on
   * screen: \r rewinds but does not clear, and the next erase only blanks the
   * new (shorter) width. Blank the difference here so the recorded width is
   * always the full extent of what is visible. Frames vary in width because
   * the count of those running appears and disappears. */
  for (int i = w; i < prev; i++)
    fputc(' ', stderr);
  progress.width = w;
  progress.live = 1;
}

void progress_begin(int total, const struct kasld_style *style) {
  BAR_LOCK();
  progress.drawn = isatty(STDERR_FILENO);
  progress.total = total;
  progress.style = *style;
  clock_gettime(CLOCK_MONOTONIC, &progress.started);
  BAR_UNLOCK();
}

void progress_enter_component(void) {
  BAR_LOCK();
  progress.inflight++;
  BAR_UNLOCK();
}

void progress_leave_component(void) {
  BAR_LOCK();
  progress.done++;
  if (progress.inflight > 0)
    progress.inflight--;
  if (progress.drawn) {
    bar_paint();
    fflush(stderr);
  }
  BAR_UNLOCK();
}

void progress_tick(void) {
  BAR_LOCK();
  if (progress.live) {
    bar_paint();
    fflush(stderr);
  }
  BAR_UNLOCK();
}

void progress_note(const char *fmt, ...) {
  va_list ap;
  BAR_LOCK();
  int repaint = progress.live;
  bar_erase();
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  if (repaint)
    bar_paint();
  fflush(stderr);
  BAR_UNLOCK();
}

void progress_finish(void) {
  BAR_LOCK();
  bar_erase();
  progress.drawn = 0;
  fflush(stderr);
  BAR_UNLOCK();
}
