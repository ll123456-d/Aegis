/* <system> fuzz harness -- libmdbx (v0.14.3-54-gb29502a1)
 *
 * coverage targets (rank 1 and rank 2 of target_functions.json, both sharing the same harness):
 *   rank 1: int mdbx_env_chk(MDBX_env *env, const MDBX_chk_callbacks_t *cb,
 *                            MDBX_chk_context_t *ctx, const MDBX_chk_flags_t flags,
 *                            MDBX_chk_severity_t verbosity, unsigned timeout_seconds_16dot16)
 *   rank 2: int mdbx_env_open(MDBX_env *env, const char *pathname, MDBX_env_flags_t flags, mdbx_mode_t mode)
 *
 * data flow:
 *   fuzz bytes --> temp file (a real file on tmpfs) --> mdbx_env_create
 *             --> mdbx_env_open(MDBX_RDONLY|MDBX_EXCLUSIVE|MDBX_VALIDATION)
 *             --> mdbx_env_chk (walks meta pages / B+tree page tree / GC tree / overflow pages / all KV records)
 *             --> mdbx_env_close_ex(env, true)
 *
 * note: the vast majority of random-byte inputs are rejected at mdbx_env_open's meta magic/version check,
 *       at this point return 0 directly (without abort). To enter the page-tree traversal branch, the corpus must contain a real .mdbx seed.
 *
 * build example (executed by the Environment Agent; this harness only does syntax/object-level validation):
 *   clang -g -O1 -fsanitize=fuzzer,address -I<src_dir> harness.c <src_dir>/mdbx.c -lpthread -o mdbx_fuzz
 */

#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "mdbx.h"

/* per-input upper limit: avoid building a giant mmap and internal buffers for oversized input, which slows fuzzing with no benefit */
#define HARNESS_MAX_INPUT_SIZE (8u * 1024u * 1024u)

/* set all callbacks to NULL: mdbx.h:7318 explicitly states "All callback functions are optional,
 * unused ones must be set to nullptr"; every chk->cb->xxx call site in mdbx.c has a NULL check
 * (mdbx.c:12217/12226/12236/12261/12288/12312/12367/12431/12467/12508/12547/13157/13444). */
static const MDBX_chk_callbacks_t g_chk_callbacks = {0};

/* silent logger: mdbx_env_chk internally chk_error_rc() (mdbx.c:12427) when cb->print_begin == NULL
 * **bypasses the log level** and directly calls debug_log(MDBX_LOG_ERROR, "mdbx_env_chk", ...),
 * while debug_log_va() (mdbx.c:27433) only hands the message to globals.logger (fprintf(stderr) directly when unset),
 * does not filter by level. Providing an empty logger suffices to swallow the large amount of "walk_pages() failed" noise caused by malformed input,
 * without affecting ASAN / libFuzzer's own report output. */
static void harness_silent_logger(MDBX_log_level_t level, const char *function, int line, const char *fmt,
                                  va_list args) {
  (void)level;
  (void)function;
  (void)line;
  (void)fmt;
  (void)args;
}

/* temp file carrying the fuzz data (initialized once, reused each round, avoiding file create/delete per round)
 *
 * note: here we deliberately **do not** use memfd_create + "/proc/self/fd/N". measured matrix (same valid .mdbx seed):
 *   real file under /tmp or /dev/shm + MDBX_RDONLY|MDBX_EXCLUSIVE|MDBX_VALIDATION -> env_open rc=0, env_chk rc=0
 *   memfd's /proc/self/fd/N + same flags (and MDBX_RDONLY only)          -> env_open rc=13 (EACCES)
 * opening a memfd via /proc/self/fd/N always fails for libmdbx, so a real file path must be used.
 * also note: libmdbx additionally creates "<path>-lck" (MDBX_LOCK_SUFFIX, mdbx.h:860) in NOSUBDIR mode
 * acts as the lock file, cleaned up on exit. */
static char g_db_path[64];
static int g_db_fd = -1;

static int harness_open_backing_file(void) {
  /* prefer tmpfs (no real disk I/O), fall back level by level */
  static const char *const templates[] = {"/dev/shm/mdbx_fuzz_input_XXXXXX", "/tmp/mdbx_fuzz_input_XXXXXX"};
  for (size_t i = 0; i < sizeof(templates) / sizeof(templates[0]); ++i) {
    char tmpl[64];
    snprintf(tmpl, sizeof(tmpl), "%s", templates[i]);
    const int fd = mkstemp(tmpl);
    if (fd >= 0) {
      snprintf(g_db_path, sizeof(g_db_path), "%s", tmpl);
      return fd;
    }
  }
  return -1;
}

static void harness_cleanup(void) {
  if (g_db_fd >= 0) {
    close(g_db_fd);
    g_db_fd = -1;
  }
  if (g_db_path[0]) {
    char lck_path[96];
    snprintf(lck_path, sizeof(lck_path), "%s" MDBX_LOCK_SUFFIX, g_db_path);
    unlink(g_db_path);
    unlink(lck_path);
  }
}

/* write the fuzz data verbatim into the temp file; returns 1 on success */
static int harness_stage_input(const uint8_t *data, size_t size) {
  if (ftruncate(g_db_fd, 0) != 0)
    return 0;
  size_t off = 0;
  while (off < size) {
    const ssize_t n = pwrite(g_db_fd, data + off, size - off, (off_t)off);
    if (n > 0) {
      off += (size_t)n;
      continue;
    }
    if (n < 0 && errno == EINTR)
      continue;
    return 0;
  }
  return ftruncate(g_db_fd, (off_t)size) == 0;
}

#if defined(__cplusplus)
extern "C" {
#endif

/* one-time global initialization: silence libmdbx logging, prepare the temp file carrying the fuzz data */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  /* install an empty logger (globals.logger is only modified here, setting it once takes effect persistently) */
  (void)mdbx_setup_debug(MDBX_LOG_FATAL, MDBX_DBG_NONE, harness_silent_logger);
  g_db_fd = harness_open_backing_file();
  if (g_db_fd >= 0)
    atexit(harness_cleanup);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* empty/too-small input cannot form any mdbx structure; oversized input is skipped to bound the mmap size */
  if (data == NULL || size < 8 || size > HARNESS_MAX_INPUT_SIZE)
    return 0;
  if (g_db_fd < 0)
    return 0;
  if (!harness_stage_input(data, size))
    return 0;

  MDBX_env *env = NULL;
  if (mdbx_env_create(&env) != MDBX_SUCCESS || env == NULL)
    return 0;

  /* identical to upstream mdbx_chk.c:592: allow 2 named sub-databases (CORE_DBS == 2) */
  (void)mdbx_env_set_maxdbs(env, 2);

  /* open flags exactly matching upstream mdbx_chk.c:68: read-only + exclusive + deep structural check */
  const MDBX_env_flags_t env_flags = (MDBX_env_flags_t)(MDBX_RDONLY | MDBX_EXCLUSIVE | MDBX_VALIDATION);
  const int rc = mdbx_env_open(env, g_db_path, env_flags, 0);
  if (rc == MDBX_SUCCESS) {
    /* ctx must be zero-initialized: mdbx_env_chk requires ctx->internal == NULL (mdbx.c:13915),
     * and the same ctx must not be reused across calls (internally it osal_callocs a new struct and writes it back to ctx->internal) */
    MDBX_chk_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    /* do not set MDBX_CHK_SKIP_BTREE_TRAVERSAL / MDBX_CHK_SKIP_KV_TRAVERSAL, keep the full page-tree traversal */
    const MDBX_chk_flags_t chk_flags = MDBX_CHK_DEFAULTS;
    /* verbosity = MDBX_chk_fatal(0): the log is already swallowed by the empty logger; use the lowest level to save overhead */
    (void)mdbx_env_chk(env, &g_chk_callbacks, &ctx, chk_flags, MDBX_chk_fatal, 0);
  }

  /* close regardless of whether the open succeeded: release the mmap and file lock, avoiding leaks across iterations */
  (void)mdbx_env_close_ex(env, true);
  return 0;
}

#if defined(__cplusplus)
}
#endif
