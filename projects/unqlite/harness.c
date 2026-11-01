/*
 * Fuzz harness for the UnQLite Jx9 script compiler.
 *
 * Target API:
 *   int unqlite_compile(unqlite *pDb, const char *zJx9, int nByte, unqlite_vm **ppOut)
 *   int unqlite_vm_exec(unqlite_vm *pVm)
 *
 * The fuzz input is treated as a raw Jx9 script. Each iteration opens a fresh
 * in-memory database (":mem:"), compiles the script, and - when compilation
 * succeeds - executes the resulting bytecode before releasing the VM and
 * closing the database. This keeps script side effects from leaking between
 * inputs while exercising the lexer, the parser/code generator, the bytecode
 * interpreter and the Jx9 builtin table (json_decode, sprintf,
 * base64_decode, db_* wrappers, ...).
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "unqlite.h"

/* Swallow script output (print/echo/exit messages) so fuzzing stays quiet. */
static int Jx9OutputSink(const void *pData, unsigned int nLen, void *pUserData) {
  (void)pData;
  (void)nLen;
  (void)pUserData;
  return UNQLITE_OK;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  /* Idempotent one-time library setup: allocator, mutex subsystem, VFS and
   * the Jx9 engine (unqlite_open() would also do this lazily). */
  if (unqlite_lib_init() != UNQLITE_OK) {
    return 1;
  }
  return 0;
}

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  unqlite *pDb = NULL;
  unqlite_vm *pVm = NULL;
  char *zScript;
  int rc;

  /* Ignore empty inputs and lengths that cannot be represented as int. */
  if (data == NULL || size == 0 || size > (size_t)INT_MAX) {
    return 0;
  }

  /* unqlite_compile() takes an explicit length, but the Jx9 lexer is happiest
   * with a NUL-terminated copy; the length passed below is still size. */
  zScript = (char *)malloc(size + 1);
  if (zScript == NULL) {
    return 0;
  }
  memcpy(zScript, data, size);
  zScript[size] = '\0';

  /* Fresh hermetic database per input: no file I/O, no cross-input state. */
  if (unqlite_open(&pDb, ":mem:", UNQLITE_OPEN_CREATE) != UNQLITE_OK) {
    free(zScript);
    return 0;
  }

  rc = unqlite_compile(pDb, zScript, (int)size, &pVm);
  if (rc == UNQLITE_OK && pVm != NULL) {
    /* Discard VM output; exec drives the interpreter and builtins. */
    (void)unqlite_vm_config(pVm, UNQLITE_VM_CONFIG_OUTPUT, Jx9OutputSink, NULL);
    (void)unqlite_vm_exec(pVm);
    (void)unqlite_vm_release(pVm);
  }

  (void)unqlite_close(pDb);
  free(zScript);
  return 0;
}
