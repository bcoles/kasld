// This file is part of KASLD - https://github.com/bcoles/kasld
//
// Running the components. The interface, and who owns the log, are in
// kasld/runner.h.
// ---
// <bcoles@gmail.com>

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* pipe2 */
#endif

#include "include/kasld/runner.h"
#include "include/kasld/capture.h"
#include "include/kasld/discard.h"
#include "include/kasld/discover.h"
#include "include/kasld/meta.h"
#include "include/kasld/outcome.h"
#include "include/kasld/progress.h"
#include "include/kasld/self_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_PTHREAD
#include <pthread.h>
#endif

/* Ceiling on the worker pool. Bounds the per-phase pthread_t array
 * independently of MAX_COMPONENTS: the pool is sized from the online CPU count
 * (or --workers), never from how many components exist, so the two caps have no
 * reason to track each other. --workers above this clamps. */
#define KASLD_MAX_WORKERS 256

/* Protects the worker pool's cursor, and the one mention a full store gets. The
 * evidence store and the progress bar guard themselves. No-ops when pthread is
 * unavailable (sequential-only mode).
 */
#ifdef HAVE_PTHREAD
static pthread_mutex_t pool_mutex = PTHREAD_MUTEX_INITIALIZER;
#define POOL_LOCK() pthread_mutex_lock(&pool_mutex)
#define POOL_UNLOCK() pthread_mutex_unlock(&pool_mutex)
#else
#define POOL_LOCK() ((void)0)
#define POOL_UNLOCK() ((void)0)
#endif

/* Indexed by discovery slot. A slot is written by the thread running that
 * component and by no other, so the array takes no lock. */
static struct component_log comp_logs[MAX_COMPONENTS];

const struct component_log *component_logs(void) { return comp_logs; }

/* The name fields are the same fixed width, so the copy is exact. */
static void log_name(struct component_log *log, const struct component *c) {
  __extension__ _Static_assert(sizeof(log->name) == sizeof(c->name),
                               "component name fields must match in width");
  memcpy(log->name, c->name, sizeof(log->name));
}

/* One component's run: its log, the source its records are filed under, and how
 * the run was asked to go. */
struct component_run {
  struct component_log *log;
  const struct capture_source *src;
  const struct runner_options *opts;
};

/* -------------------------------------------------------------------------
 * What a component prints
 * -------------------------------------------------------------------------
 */

/* Say what capture refused as it happens, where this run shows it. A full store
 * is said once, since every record after the first meets it too. Anything else
 * is said under --verbose. */
static void note_refusal(const struct capture_refusal *why,
                         const struct component_run *run) {
  if (!why->detail[0] || run->opts->quiet)
    return;
  if (why->reason == DISCARD_CAPACITY) {
    static int noted;
    POOL_LOCK();
    int first = !noted;
    noted = 1;
    POOL_UNLOCK();
    if (first)
      progress_note("[-] %s", why->detail);
  } else if (run->opts->verbose) {
    fprintf(stderr, "[parser] dropped %s (origin=%s)\n", why->detail,
            run->src->name[0] ? run->src->name : "?");
  }
}

/* How much of a line the reader has. Only a whole one, ended by its newline,
 * can be a record. A hex value cut short is still a hex value, and text from
 * the middle of a line can read like the start of a record. */
enum line_part {
  LINE_WHOLE,
  LINE_CUT,  /* the start of a line, without its end */
  LINE_REST, /* more of a line whose start was handed on as LINE_CUT */
};

/* Process one line of component output, or a piece of one (content only, no
 * trailing newline): stream it to verbose stdout, capture it into the
 * per-component log, and feed it to the address/scalar parser where it is
 * whole. Returns the number of records tagged (0 or 1). `content` need not be
 * NUL-terminated; exactly `len` bytes are used, at most MAX_LINE_LEN. */
static int handle_component_line(const struct component_run *run,
                                 enum line_part part, const char *content,
                                 size_t len) {
  struct component_log *clog = run->log;
  char line[MAX_LINE_LEN + 1];
  memcpy(line, content, len);
  line[len] = '\0';
  /* A NUL ends the text early for every reader below, so what follows it would
   * be dropped from a line that still looked whole. */
  if (part == LINE_WHOLE && strlen(line) != len)
    part = LINE_CUT;

  /* Echoed verbatim except for control bytes: DEL and everything below 0x20,
   * including a stray CR that would redraw the line just printed. What a filter
   * removes here is an escape sequence on a line that never reaches a parser
   * and so is never rejected by one — the same terminal the readout protects,
   * reached through the debugging channel instead.
   *
   * The range is narrower than the one wire_text_ok() applies to the wire's
   * free-text fields, which also refuse everything at or above 0x80. That is
   * deliberate rather than an omission: those fields are identifiers whose
   * sources are ASCII by their own specifications, while a diagnostic line
   * quotes arbitrary kernel text — a dmesg line, a /proc string — where a high
   * byte can be legitimate UTF-8 that the operator asked to see. The residue is
   * that a raw C1 byte survives here, which a terminal in an 8-bit locale would
   * act on; mangling quoted kernel text on every run is the worse trade. */
  if (run->opts->narrate) {
    for (const char *p = line; *p; p++) {
      unsigned char c = (unsigned char)*p;
      putchar((c < 0x20 || c == 0x7f) ? '?' : c);
    }
    putchar('\n');
  }

  /* Capture line for verbose / JSON-with-output. The pointer array is allocated
   * on first use and grown geometrically; each line is allocated to its own
   * length, and the running total is held under COMPONENT_LINES_MAX_BYTES so a
   * component that never stops printing cannot grow this process without
   * bound. Non-verbose runs never enter this branch and never allocate.
   * Reaching the ceiling, or an allocation failing, drops the line and records
   * it — capture then continues for later lines, which stay dropped while the
   * total is at the ceiling. clog is per-thread, so its realloc/malloc need no
   * lock; only the shared ledger does (this runs from any worker thread). */
  if (clog && run->opts->verbose) {
    int dropped = 0;
    size_t n = strlen(line);
    if (clog->lines_bytes + n + 1 > COMPONENT_LINES_MAX_BYTES) {
      dropped = 1;
    } else {
      if (clog->num_lines >= clog->lines_cap) {
        int new_cap =
            clog->lines_cap ? clog->lines_cap * 2 : COMPONENT_LINES_INITIAL_CAP;
        char **bigger = realloc(clog->lines, (size_t)new_cap * sizeof(char *));
        if (bigger) {
          clog->lines = bigger;
          clog->lines_cap = new_cap;
        } else {
          dropped = 1;
        }
      }
      if (clog->num_lines < clog->lines_cap) {
        char *copy = malloc(n + 1);
        if (copy) {
          memcpy(copy, line, n + 1);
          clog->lines[clog->num_lines++] = copy;
          clog->lines_bytes += n + 1;
        } else {
          dropped = 1;
        }
      }
    }
    if (dropped)
      kasld_discard_record(DISCARD_CAPACITY, DSRC_COMPONENT_LINES);
  }

  if (part == LINE_CUT)
    capture_cut_line(line, run->src);
  if (part != LINE_WHOLE)
    return 0;

  /* The disposition is kept always, not only under --verbose. */
  struct capture_refusal why;
  int filed =
      capture_line(line, run->src, clog ? &clog->disposition : NULL, &why);
  note_refusal(&why, run);
  return filed;
}

/* Component output as it arrives: the bytes of a line whose newline has not. */
struct line_reader {
  char buf[MAX_LINE_LEN];
  size_t len;
  int overran; /* the start of this line filled the buffer and was handed on */
};

/* Take the `n` bytes just read into the free tail of the buffer, and hand on
 * every line they complete. Returns the number of records tagged. Leaves room
 * to read into. */
static int reader_take(struct line_reader *r, size_t n,
                       const struct component_run *run) {
  int tagged = 0;
  size_t start = 0;
  const char *nl;
  r->len += n;
  /* memchr is length-bounded, so buf needs no NUL terminator and an embedded
   * NUL does not hide the newline after it. */
  while ((nl = memchr(r->buf + start, '\n', r->len - start)) != NULL) {
    const size_t llen = (size_t)(nl - (r->buf + start));
    tagged += handle_component_line(run, r->overran ? LINE_REST : LINE_WHOLE,
                                    r->buf + start, llen);
    r->overran = 0;
    start = (size_t)(nl - r->buf) + 1;
  }
  size_t left = r->len - start;

  /* A line longer than the whole buffer: the only way `left` can reach its
   * size. Hand on what there is, so the next read has somewhere to go. */
  if (left == sizeof(r->buf)) {
    handle_component_line(run, r->overran ? LINE_REST : LINE_CUT, r->buf, left);
    r->overran = 1;
    left = 0;
  }
  if (left > 0 && start > 0)
    memmove(r->buf, r->buf + start, left);
  r->len = left;
  return tagged;
}

/* The output is over, because the component finished, crashed or ran out of
 * time. Whatever is left never got its newline. */
static void reader_end(struct line_reader *r, const struct component_run *run) {
  if (r->len > 0)
    handle_component_line(run, r->overran ? LINE_REST : LINE_CUT, r->buf,
                          r->len);
  r->len = 0;
}

/* -------------------------------------------------------------------------
 * One component
 * -------------------------------------------------------------------------
 */

/* Verbose: open a component's output block with a labelled rule, so its
 * header + explanation + streamed lines read as one unit rather than being
 * set off only by "--- name ---". The component's own lines stay at column 0
 * (the echoed V/P/S wire lines are a documented interface parsed by
 * extra/check-results); the rule alone delimits the block. */
static void print_component_banner(const char *name, const char *method,
                                   const struct kasld_style *st) {
  const int width = 64;
  /* Box-drawing rule + middle-dot separator, ASCII fallbacks in a non-UTF-8
   * locale (--ascii). Each fallback is the same display width as its glyph, so
   * the column accounting below is unchanged. */
  const char *bar2 = style_glyph(st, "\xe2\x94\x80\xe2\x94\x80", "--"); /* ── */
  const char *bar1 = style_glyph(st, "\xe2\x94\x80", "-");              /* ─  */
  const char *dot = style_glyph(st, "\xc2\xb7", "-");                   /* ·  */
  const char *dim = style_color(st, C_DIM);
  const char *bold = style_color(st, C_BOLD);
  const char *reset = style_color(st, C_RESET);
  int cols = 3 + (int)strlen(name); /* bar2 + name */
  printf("\n%s%s%s %s%s%s", dim, bar2, reset, bold, name, reset);
  if (method && *method) {
    /* Labelled, because the value alone does not say which vocabulary it comes
     * from. It names a technique category, and five of that vocabulary's six
     * words -- parsed, inferred, heuristic, timing, brute -- are also rungs of
     * the confidence ladder, which grades an individual record's trust instead.
     * A bare word heading a block that produced nothing therefore reads as a
     * verdict on values the component never emitted, and a component whose
     * technique parses a file can carry records grading lower than the word
     * above them. The label is what keeps the two apart. */
    static const char label[] = "method: ";
    printf(" %s%s%s %s%s%s%s", dim, dot, reset, dim, label, method, reset);
    /* " . " + label + value; the label's width is taken from the string itself
     * so the two cannot drift apart. */
    cols += 3 + (int)(sizeof(label) - 1) + (int)strlen(method);
  }
  putchar(' ');
  cols += 1;
  printf("%s", dim);
  for (; cols < width; cols++)
    printf("%s", bar1);
  printf("%s\n", reset);
}

static long deadline_remaining_ms(const struct timespec *deadline) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  long ms = (deadline->tv_sec - now.tv_sec) * 1000 +
            (deadline->tv_nsec - now.tv_nsec) / 1000000;
  return ms > 0 ? ms : 0;
}

/* Run the component in discovery slot `slot`. The slot is its identity: it
 * indexes comp_logs[] and is the provenance recorded on every result it emits,
 * so neither depends on the order components finish in. */
static int run_component(int slot, const struct runner_options *opts) {
  const struct component *c = component_at(slot);
  if (!c)
    return -1;
  char cpath[KASLD_PATH_MAX];
  const char *cp = NULL;
  if (!c->builtin) {
    cp = component_path(c, cpath, sizeof(cpath));
    if (!cp)
      return -1;
  }

  /* One log slot per component, addressed by its discovery slot rather than
   * claimed from a counter: each running component owns a distinct slot by
   * construction, so no lock is needed and the array's order is discovery
   * order on every run instead of the order components happened to finish. */
  struct component_log *clog = &comp_logs[slot];

  /* Metadata is extracted always — the method and the hardening report both
   * read it. The section is handed straight to the log slot, and the entries
   * parse_meta() records point into it, so a pointer meta_get() returns stays
   * good for the run: the renderers read them long after this returns. */
  clog->meta_raw = component_text(c, CTEXT_META);
  if (parse_meta(clog->meta_raw, &clog->meta))
    kasld_discard_record(DISCARD_CAPACITY, DSRC_META);

  const char *method_val = meta_get(&clog->meta, "method");
  const char *comp_method = method_val ? method_val : "parsed";
  const struct capture_source src = {
      .slot = slot, .name = c->name, .method = comp_method};
  const struct component_run run = {.log = clog, .src = &src, .opts = opts};

  clog->explain = opts->explain ? component_text(c, CTEXT_EXPLAIN) : NULL;
  if (opts->narrate) {
    print_component_banner(c->name, comp_method, &opts->style);
    if (clog->explain)
      printf("%s  %s%s\n\n", style_color(&opts->style, C_DIM), clog->explain,
             style_color(&opts->style, C_RESET));
  }

  clog->ran = 1;
  log_name(clog, c);
  clog->exit_code = -1;
  clog->outcome = OUTCOME_NO_RESULT;
  clog->disposition = (struct component_disposition){0};
  clog->lines = NULL;
  clog->num_lines = 0;
  clog->lines_cap = 0;
  clog->lines_bytes = 0;

  /* Closed on exec, and from the start: a component another worker forks while
   * this pipe is open would otherwise hold its writing end for as long as that
   * component runs, and the output read here would not end until it had. The
   * dup2() below gives this one's child descriptors that stay open. */
  int pipefd[2];
  if (pipe2(pipefd, O_CLOEXEC) < 0) {
    if (!opts->quiet)
      progress_note("[-] %s: pipe: %s", c->name, strerror(errno));
    return -1;
  }

  pid_t pid = fork();
  if (pid < 0) {
    if (!opts->quiet)
      progress_note("[-] %s: fork: %s", c->name, strerror(errno));
    close(pipefd[0]);
    close(pipefd[1]);
    return -1;
  }

  if (pid == 0) {
    /* Child: new process group, so any grandchildren die with it */
    setpgid(0, 0);

    /* Redirect stdout to pipe, merge stderr into stdout. If either dup2
     * fails the child cannot communicate results back; abort. dup2 only
     * fails on EBADF (pipefd[1] invalid — impossible here, the pipe()
     * succeeded above) or EINVAL (target fd out of range, also impossible
     * for STDOUT/STDERR), so this is purely defensive — but cheap. */
    close(pipefd[0]);
    if (dup2(pipefd[1], STDOUT_FILENO) < 0 ||
        dup2(pipefd[1], STDERR_FILENO) < 0)
      _exit(127);
    close(pipefd[1]);

    /* KASLD_EXEC_WRAPPER (optional): when set, the child execve's this
     * wrapper path with the component path as argv[1] instead of the
     * component directly. Intended for nested-emulation scenarios where
     * the parent kasld is a guest-arch ELF running under qemu-user and
     * cannot directly execve another guest-arch binary — the host kernel
     * refuses with ENOEXEC unless binfmt_misc is registered. Pointing
     * the wrapper at the host-arch qemu-<guest> binary lets the child
     * cross the ABI boundary correctly. Inherited env (including
     * KASLD_SYSROOT) propagates through. A built-in component is passed as
     * this binary's path followed by --run-component and its name.
     * Empty / unset → direct execve of the component (the normal path). */
    const char *wrap = getenv("KASLD_EXEC_WRAPPER");
    if (c->builtin) {
      /* A copy the exec can take as an argv entry, which is not const. */
      char name[sizeof(c->name)];
      memcpy(name, c->name, sizeof(name));
      kasld_self_exec(name, wrap);
      _exit(127);
    }
    if (wrap && *wrap) {
      execl(wrap, wrap, cp, (char *)NULL);
      /* fall-through to _exit on failure */
    } else {
      execl(cp, c->name, (char *)NULL);
    }
    _exit(127);
  }

  /* Parent: also set child pgid (race-safe double-set with child) */
  setpgid(pid, pid);
  close(pipefd[1]);

  /* Start, and the deadline derived from it. One clock read serves both: the
   * deadline bounds the run and the start measures it, and reading twice would
   * let the two disagree about when the component began. */
  struct timespec started;
  clock_gettime(CLOCK_MONOTONIC, &started);
  struct timespec deadline = started;
  deadline.tv_sec += opts->timeout_secs;

  /* Non-blocking read with poll() timeout */
  struct pollfd pfd = {.fd = pipefd[0], .events = POLLIN};
  struct line_reader reader = {.len = 0};
  int timed_out = 0;
  int tagged_this_run = 0;

  while (1) {
    long remaining = deadline_remaining_ms(&deadline);
    if (remaining == 0) {
      timed_out = 1;
      break;
    }

    /* Cap the wait so a worker blocked on a silent child still repaints. The
     * real timeout is the `remaining == 0` test at the top of the loop, so a
     * poll expiry here is just a tick, not an expiry. */
    long wait = remaining > PROGRESS_TICK_MS ? PROGRESS_TICK_MS : remaining;
    int pr = poll(&pfd, 1, (int)wait);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (pr == 0) {
      progress_tick();
      continue;
    }

    /* Read available data into the free tail of the buffer. */
    ssize_t n = read(pipefd[0], reader.buf + reader.len,
                     sizeof(reader.buf) - reader.len);
    if (n <= 0)
      break; /* EOF or error */
    tagged_this_run += reader_take(&reader, (size_t)n, &run);
  }
  reader_end(&reader, &run);

  close(pipefd[0]);

  if (timed_out) {
    if (!opts->quiet)
      progress_note("[-] component '%s' timed out after %ds, killing", c->name,
                    opts->timeout_secs);
    kill(-pid, SIGKILL); /* Kill entire process group */
  }

  int status;
  waitpid(pid, &status, 0);

  int had_tagged = (tagged_this_run > 0);
  int rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

  /* Classify the reaped component. See kasld_classify_outcome (outcome.h) for
   * the precedence (tagged > timeout > SIGSYS-denial > exit 77/69 > no result),
   * factored out as a pure function so it is unit-tested (tests/test_outcome).
   * exit_code keeps the raw exit code (-1 for a signal death). */
  if (clog) {
    clog->outcome = kasld_classify_outcome(status, timed_out, had_tagged);
    clog->exit_code = rc;
    /* Wall time the component held, measured around the same span the timeout
     * bounds. What it buys is attribution: the cost of a run is otherwise a
     * single number, so a component that spends most of it — or that sits just
     * under its own budget and is one slower machine away from being killed —
     * is invisible until someone instruments a run by hand.
     *
     * Seeded from the start so a clock that cannot be read yields 0 rather than
     * a difference against an uninitialised value, and computed at 64 bits
     * throughout so a timeout raised far past the default cannot overflow the
     * product where `long` is 32 bits. */
    struct timespec done = started;
    clock_gettime(CLOCK_MONOTONIC, &done);
    long long ms = (long long)(done.tv_sec - started.tv_sec) * 1000LL +
                   (long long)(done.tv_nsec - started.tv_nsec) / 1000000LL;
    clog->elapsed_ms = ms > 0 ? ms : 0;
  }

  if (timed_out)
    return -1;

  return rc;
}

/* -------------------------------------------------------------------------
 * All of them
 * -------------------------------------------------------------------------
 */

/* Give every held-back component a slot in the shared log, so a format can say
 * what did not run and why without reaching into the scheduler's own state.
 * `ran` stays 0, so every reader that skips a slot with no run keeps skipping
 * these. */
static void log_exclusions(void) {
  for (int i = 0; i < component_count(); i++) {
    const struct component *c = component_at(i);
    if (c->exclusion == CEX_NONE)
      continue;
    log_name(&comp_logs[i], c);
    comp_logs[i].exclusion = c->exclusion;
  }
}

/* The components of one phase, claimed one at a time by whoever is free. */
struct pool {
  int slots[MAX_COMPONENTS]; /* discovery slots */
  int n;
  int next; /* index into slots[] of the next to claim */
  const struct runner_options *opts;
};

/* Claim and run components until none is left. */
static void *drain_pool(void *arg) {
  struct pool *pool = arg;
  const struct runner_options *opts = pool->opts;
  while (1) {
    POOL_LOCK();
    int slot = pool->next < pool->n ? pool->slots[pool->next++] : -1;
    POOL_UNLOCK();
    if (slot < 0)
      break;
    progress_enter_component();
    run_component(slot, opts);
    progress_leave_component();
    if (opts->narrate && !opts->quiet)
      printf("\n");
  }
  return NULL;
}

/* Run the components of a single phase. After every one has finished,
 * merge_results() is called once to deduplicate emitted records.
 *
 * A parallel phase is shared between worker threads, unless the run is verbose:
 * that forces one at a time to avoid interleaved output. */
static void run_phase(const struct phase *p,
                      const struct runner_options *opts) {
  static struct pool pool;
  pool = (struct pool){.opts = opts};
  for (int i = 0; i < component_count(); i++) {
    const struct component *c = component_at(i);
    if (strcmp(c->phase, p->key) == 0 && c->exclusion == CEX_NONE)
      pool.slots[pool.n++] = i;
  }
  if (pool.n == 0)
    return;

#ifdef HAVE_PTHREAD
  int workers = p->parallel && !opts->verbose ? opts->workers : 1;
  if (workers > pool.n)
    workers = pool.n;
  if (workers > KASLD_MAX_WORKERS)
    workers = KASLD_MAX_WORKERS;
  pthread_t threads[KASLD_MAX_WORKERS];
  int started = 0;
  if (workers > 1)
    for (int i = 0; i < workers; i++)
      if (pthread_create(&threads[started], NULL, drain_pool, &pool) == 0)
        started++;
  /* On a create failure, only the threads that started are valid to join. */
  for (int i = 0; i < started; i++)
    pthread_join(threads[i], NULL);
#endif
  /* The whole phase where no thread was started, and nothing otherwise: any one
   * worker drains the pool, however few of them there were. */
  drain_pool(&pool);
  merge_results();
}

void run_components(const struct runner_options *opts) {
  log_exclusions();
  for (int p = 0; p < component_phase_count; p++)
    run_phase(&component_phases[p], opts);
}
