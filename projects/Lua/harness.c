/*
 * libFuzzer harness for Lua 5.4.4
 *
 * Target function: luaL_loadbufferx (lauxlib.c:828)
 *   int luaL_loadbufferx(lua_State *L, const char *buff, size_t size,
 *                        const char *name, const char *mode)
 *
 * Coverage:
 *   - mode="bt" lets fuzzer input be EITHER text source (dispatched to
 *     luaY_parser) OR precompiled bytecode chunk starting with LUA_SIGNATURE
 *     ("\x1bLua", dispatched to luaU_undump). One entry point therefore
 *     reaches both parser chains.
 *   - On successful load, lua_pcall executes the chunk so runtime paths are
 *     reached too (e.g. string.format -> str_format, VM opcodes in lvm.c).
 *
 * State management:
 *   - lua_State is created once in LLVMFuzzerInitialize (expensive one-time
 *     setup) and reused across inputs.
 *   - lua_settop(L, 0) after every input resets the stack (drops the loaded
 *     function / error object) so the state stays stable between iterations.
 *   - The state is rebuilt every REBUILD_STATE_INTERVAL iterations to bound
 *     memory growth from global variables/objects created by executed chunks.
 */
#include <stdint.h>
#include <stddef.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

/* Recreate the lua_State every N inputs to bound long-run memory growth. */
#define REBUILD_STATE_INTERVAL 1024u

static lua_State *L;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc; /* libFuzzer may pass real argc/argv; unused here */
  (void)argv;
  L = luaL_newstate();
  if (L == NULL)
    return 1; /* abort fuzzing if the state cannot be created */
  /* Register the standard libraries so executed chunks can reach runtime
   * code such as string.format (str_format), table, coroutine, etc. */
  luaL_openlibs(L);
  return 0;
}

/* Close and recreate the global state (called periodically). */
static void rebuild_state(void) {
  if (L != NULL) {
    lua_close(L);
    L = NULL;
  }
  L = luaL_newstate();
  if (L != NULL)
    luaL_openlibs(L);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static unsigned long long iter = 0;

  if (size == 0)
    return 0; /* guard empty input */

  if ((iter++ % REBUILD_STATE_INTERVAL) == 0)
    rebuild_state();
  if (L == NULL)
    return 0; /* state creation failed; skip this input */

  /* "bt" = allow both binary chunk and text source. f_parser dispatches on
   * the first byte: LUA_SIGNATURE[0] (0x1b) -> luaU_undump, otherwise ->
   * luaY_parser. "@fuzz" gives the chunk a "file-like" name for error msgs. */
  if (luaL_loadbufferx(L, (const char *)data, size, "@fuzz", "bt") == LUA_OK) {
    /* Execute the chunk: triggers VM + library runtime code (e.g. the
     * string.format path). Errors are caught by pcall and discarded. */
    lua_pcall(L, 0, 0, 0);
  }
  lua_settop(L, 0); /* drop loaded function / error object from the stack */
  return 0;
}
