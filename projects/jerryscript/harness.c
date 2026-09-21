/* Copyright JS Foundation and other contributors, http://js.foundation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * <system> fuzz harness for JerryScript 3.0.0 (commit b706935).
 *
 * covers three target functions (dispatched by the first 4 bytes of input):
 *   - prefix "SNAP" + valid snapshot bytes -> jerry_exec_snapshot (snapshot bytecode deserialization surface)
 *   - prefix "EVAL" + JS source   -> jerry_eval (eval-dedicated execution surface)
 *   - other inputs                -> jerry_validate_string + jerry_parse + jerry_run
 *                                    + jerry_run_jobs (JS source parse+execution surface)
 *
 * build requirements:
 *   - the snapshot surface requires the build-time option: tools/build.py --snapshot-exec=ON
 *     (equivalent to -DJERRY_SNAPSHOT_EXEC=1); when not enabled, a "SNAP" input degrades to the JS parse path.
 *   - the snapshot seed corpus must be prefixed with "SNAP" followed by a fully valid snapshot (magic 0x5952524A,
 *     version=70), otherwise the snapshot surface always stops at the leading format check.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "jerryscript.h"
#include "jerryscript-snapshot.h"

/* snapshot execution compile switch. Must match jerry-core at build time (--snapshot-exec=ON).
 * if the macro is not passed to this compilation unit at build time, it falls back to 0 (the snapshot branch is not compiled). */
#ifndef JERRY_SNAPSHOT_EXEC
#define JERRY_SNAPSHOT_EXEC 0
#endif

/* input dispatch prefix; libFuzzer learns these three magics via mutation to switch fuzz paths */
#define FUZZ_PREFIX_SNAP "SNAP"
#define FUZZ_PREFIX_EVAL "EVAL"
#define FUZZ_PREFIX_LEN 4

/**
 * path 1: JS source parse + execution.
 * jerry_validate_string first filters non-UTF-8 input, then jerry_parse compiles it,
 * on success, jerry_run executes + jerry_run_jobs drains the microtasks.
 */
static void
fuzz_parse_execute (const uint8_t *data, size_t size)
{
  if (size == 0)
  {
    return;
  }

  if (!jerry_validate_string ((const jerry_char_t *) data, (jerry_size_t) size, JERRY_ENCODING_UTF8))
  {
    return;
  }

  jerry_parse_options_t parse_options;
  memset (&parse_options, 0, sizeof (parse_options));
  parse_options.options = JERRY_PARSE_NO_OPTS;

  jerry_value_t parse_value = jerry_parse ((const jerry_char_t *) data, size, &parse_options);

  if (jerry_value_is_exception (parse_value))
  {
    jerry_value_free (parse_value);
    return;
  }

  jerry_value_t run_value = jerry_run (parse_value);
  jerry_value_free (run_value);

  run_value = jerry_run_jobs ();
  jerry_value_free (run_value);

  jerry_value_free (parse_value);
} /* fuzz_parse_execute */

/**
 * path 2: direct eval.
 * strips the "EVAL" prefix and feeds it to jerry_eval.
 * jerry_eval's flags only accept 0 or JERRY_PARSE_STRICT_MODE, selected by bit0 of the source's first byte.
 */
static void
fuzz_eval (const uint8_t *data, size_t size)
{
  const uint8_t *src = data + FUZZ_PREFIX_LEN;
  size_t src_size = size - FUZZ_PREFIX_LEN;

  if (src_size == 0)
  {
    return;
  }

  uint32_t flags = (src[0] & 1u) ? JERRY_PARSE_STRICT_MODE : JERRY_PARSE_NO_OPTS;

  jerry_value_t eval_value = jerry_eval ((const jerry_char_t *) src, src_size, flags);
  jerry_value_free (eval_value);

  jerry_value_t run_value = jerry_run_jobs ();
  jerry_value_free (run_value);
} /* fuzz_eval */

#if JERRY_SNAPSHOT_EXEC
/**
 * path 3: snapshot bytecode deserialization + execution.
 * strips the "SNAP" prefix and feeds the remaining bytes as the snapshot buffer (const uint32_t * view) into
 * jerry_exec_snapshot. func_index is derived from the first 2 bytes of the snapshot into 0..3, covering multi-function snapshot branches.
 */
static void
fuzz_snapshot (const uint8_t *data, size_t size)
{
  const uint8_t *snap = data + FUZZ_PREFIX_LEN;
  size_t snap_size = size - FUZZ_PREFIX_LEN;

  if (snap_size == 0)
  {
    return;
  }

  size_t func_index = 0;
  if (snap_size >= 2)
  {
    func_index = (snap[0] + (size_t) snap[1]) % 4;
  }

  jerry_value_t value = jerry_exec_snapshot ((const uint32_t *) snap,
                                             snap_size,
                                             func_index,
                                             0,
                                             NULL);
  jerry_value_free (value);

  value = jerry_run_jobs ();
  jerry_value_free (value);
} /* fuzz_snapshot */
#endif /* JERRY_SNAPSHOT_EXEC */

/**
 * process-level one-time initialization. Called once by libFuzzer at startup.
 * the JerryScript engine context is init/cleaned per round, so only a deterministic random seed is prepared here.
 */
int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
  (void) argc;
  (void) argv;
  srand (0);
  return 0;
} /* LLVMFuzzerInitialize */

/**
 * fuzz entry each round.
 */
int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size == 0)
  {
    return 0;
  }

  /* jerry_size_t is uint32_t, oversized input is ignored directly */
  if (size > (size_t) UINT32_MAX)
  {
    return 0;
  }

  jerry_init (JERRY_INIT_EMPTY);

  if (size >= FUZZ_PREFIX_LEN && memcmp (data, FUZZ_PREFIX_SNAP, FUZZ_PREFIX_LEN) == 0)
  {
#if JERRY_SNAPSHOT_EXEC
    fuzz_snapshot (data, size);
#else /* !JERRY_SNAPSHOT_EXEC */
    /* build without snapshot execution: degrade to the JS parse path instead of wasting the input */
    fuzz_parse_execute (data + FUZZ_PREFIX_LEN, size - FUZZ_PREFIX_LEN);
#endif /* JERRY_SNAPSHOT_EXEC */
  }
  else if (size >= FUZZ_PREFIX_LEN && memcmp (data, FUZZ_PREFIX_EVAL, FUZZ_PREFIX_LEN) == 0)
  {
    fuzz_eval (data, size);
  }
  else
  {
    fuzz_parse_execute (data, size);
  }

  jerry_cleanup ();

  return 0;
} /* LLVMFuzzerTestOneInput */
