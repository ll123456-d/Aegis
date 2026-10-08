/*
** VulnPilot SQLite fuzz harness
**
** Main target function: sqlite3_exec()  (src/legacy.c:30)
**   int sqlite3_exec(sqlite3 *db, const char *zSql,
**                    sqlite3_callback xCallback, void *pArg, char **pzErrMsg)
**
** Treat the fuzz input bytes directly as SQL text and execute the full pipeline in an in-memory database:
**   sqlite3_exec -> sqlite3_prepare_v2 (tokenize/parse/analyze/resolve)
**                -> sqlite3_step (VDBE execution) -> btree page read/write / memcpy sinks
**
** Structure references official OSS-Fuzz harness: test/ossfuzz.c
** Improvement: one-time global initialization (before opening the database) placed into LLVMFuzzerInitialize.
**
** Build (done by Environment Agent):
**   clang -fsanitize=fuzzer,address -I<sqlite_source_root> harness.c <sqlite_source_root>/sqlite3.c -o fuzz_target
*/
#include <stddef.h>
#if !defined(_MSC_VER)
# include <stdint.h>
#endif
#include <stdio.h>
#include <string.h>
#include "sqlite3.h"

#if defined(_MSC_VER)
typedef unsigned char uint8_t;
#endif

/* Global debug flag. Disabled for OSS-Fuzz; can be enabled when called interactively from ossshell. */
static unsigned mDebug = 0;
#define FUZZ_SQL_TRACE       0x0001   /* Set sqlite3_trace() callback */
#define FUZZ_SHOW_MAX_DELAY  0x0002   /* Show maximum progress callback delay */
#define FUZZ_SHOW_ERRORS     0x0004   /* print SQLite error messages */

/* ossshell tool calls this interface to set debug flags. Not used by OSS-Fuzz. */
void ossfuzz_set_debug_flags(unsigned x){
  mDebug = x;
}

/* Returns the current real time (milliseconds, Julian epoch). */
static sqlite3_int64 timeOfDay(void){
  static sqlite3_vfs *clockVfs = 0;
  sqlite3_int64 t;
  if( clockVfs==0 ){
    clockVfs = sqlite3_vfs_find(0);
    if( clockVfs==0 ) return 0;
  }
  if( clockVfs->iVersion>=2 && clockVfs->xCurrentTimeInt64!=0 ){
    clockVfs->xCurrentTimeInt64(clockVfs, &t);
  }else{
    double r;
    clockVfs->xCurrentTime(clockVfs, &r);
    t = (sqlite3_int64)(r*86400000.0);
  }
  return t;
}

/* Context passed to each callback. */
typedef struct FuzzCtx {
  sqlite3 *db;               /* database connection */
  sqlite3_int64 iCutoffTime; /* stop processing after this time */
  sqlite3_int64 iLastCb;     /* Last progress callback record time */
  sqlite3_int64 mxInterval;  /* maximum interval between two progress callbacks */
  unsigned nCb;              /* progress callback count */
  unsigned execCnt;          /* sqlite3_exec callback remaining invocation count */
} FuzzCtx;

/*
** Progress handling callback. Returns non-zero after exceeding the deadline, interrupts subsequent processing, and prevents fuzz infinite loop.
*/
static int progress_handler(void *pClientData) {
  FuzzCtx *p = (FuzzCtx*)pClientData;
  sqlite3_int64 iNow = timeOfDay();
  int rc = iNow>=p->iCutoffTime;
  sqlite3_int64 iDiff = iNow - p->iLastCb;
  if( iDiff > p->mxInterval ) p->mxInterval = iDiff;
  p->nCb++;
  return rc;
}

/*
** Forbid debug-type pragma(such as PRAGMA vdbe_debug、PRAGMA parser_trace)，
** They can produce massive output but have no value for fuzz.
*/
static int block_debug_pragmas(
  void *Notused,
  int eCode,
  const char *zArg1,
  const char *zArg2,
  const char *zArg3,
  const char *zArg4
){
  (void)Notused; (void)zArg2; (void)zArg3; (void)zArg4;
  if( eCode==SQLITE_PRAGMA
   && (sqlite3_strnicmp("vdbe_", zArg1, 5)==0
        || sqlite3_stricmp("parser_trace", zArg1)==0)
  ){
    return SQLITE_DENY;
  }
  return SQLITE_OK;
}

/*
** Result row callback for sqlite3_exec(). For each row, reformat argv and release it,
** Mainly used to consume output and impose a cap on exec count.
*/
static int exec_handler(void *pClientData, int argc, char **argv, char **namev){
  FuzzCtx *p = (FuzzCtx*)pClientData;
  int i;
  (void)namev;
  if( argv ){
    for(i=0; i<argc; i++) sqlite3_free(sqlite3_mprintf("%s", argv[i]));
  }
  return (p->execCnt--)<=0 || progress_handler(pClientData);
}

/*
** One-time global initialization(called by libFuzzer at process startup)。
** Put expensive/process-level setup here to avoid repeating it for every fuzz input.
*/
int LLVMFuzzerInitialize(int *pArgc, char ***pArgv){
  (void)pArgc; (void)pArgv;
  /* Initialize SQLite global state (idempotent, thread-safe). */
  if( sqlite3_initialize() ) return -1;
  /* Limit SQLite global allocatable heap to 20MB to prevent memory explosion. */
  sqlite3_hard_heap_limit64(20000000);
  return 0;
}

/*
** Main entry point. libFuzzer/AFL++ calls this function with fuzz input each time.
** data/size is passed directly as SQL text to sqlite3_exec().
*/
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  char *zErrMsg = 0;       /* error message returned by sqlite3_exec */
  uint8_t uSelector;       /* First input byte as selector (only when the second byte is \n) */
  int rc;                  /* return code for various interfaces */
  char *zSql;              /* zero-terminated copy of data[] */
  FuzzCtx cx;              /* fuzz context */

  memset(&cx, 0, sizeof(cx));
  if( size<3 ) return 0;   /* Exit early when data is insufficient */

  /* Extract the first byte of input as a selector. Only if the second byte is \n when using；
  ** Otherwise use the default selector 0xfd. */
  if( data[1]=='\n' ){
    uSelector = data[0];  data += 2; size -= 2;
  }else{
    uSelector = 0xfd;
  }

  /* Open in-memory database connection. */
  rc = sqlite3_open_v2("fuzz.db", &cx.db,
           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, 0);
  if( rc ) return 0;

  /* Frequently trigger the progress callback to check for timeout. If it exceeds 10 seconds, interrupt the processing. */
  cx.iLastCb = timeOfDay();
  cx.iCutoffTime = cx.iLastCb + 10000;  /* current time + 10 seconds */
#ifndef SQLITE_OMIT_PROGRESS_CALLBACK
  sqlite3_progress_handler(cx.db, 10, progress_handler, (void*)&cx);
#endif

  /* Limit the number of VDBE instructions for a single prepared statement. */
  sqlite3_limit(cx.db, SQLITE_LIMIT_VDBE_OP, 25000);

  /* Limit maximum length of strings/BLOBs to prevent large N in randomblob(N) from causing timeout. */
  sqlite3_limit(cx.db, SQLITE_LIMIT_LENGTH, 50000);

  /* Selector bit0 controls whether foreign key constraints are enabled. */
  sqlite3_db_config(cx.db, SQLITE_DBCONFIG_ENABLE_FKEY, uSelector&1, &rc);
  uSelector >>= 1;

  /* Disable debug pragmas that may produce massive output. */
  sqlite3_set_authorizer(cx.db, block_debug_pragmas, 0);

  /* The remaining bits of the selector determine the maximum number of output rows. */
  cx.execCnt = uSelector + 1;

  /* sqlite3_exec() requires a null-terminated string, so copy it. */
  zSql = sqlite3_mprintf("%.*s", (int)size, data);
#ifndef SQLITE_OMIT_COMPLETE
  sqlite3_complete(zSql);
#endif
  sqlite3_exec(cx.db, zSql, exec_handler, (void*)&cx, &zErrMsg);

  /* Print error message (interactive debugging only). */
  if( (mDebug & FUZZ_SHOW_ERRORS)!=0 && zErrMsg ){
    printf("Error: %s\n", zErrMsg);
  }

  /* Clean up and return. */
  sqlite3_free(zErrMsg);
  sqlite3_free(zSql);
  sqlite3_exec(cx.db, "PRAGMA temp_store_directory=''", 0, 0, 0);
  sqlite3_close(cx.db);

  if( mDebug & FUZZ_SHOW_MAX_DELAY ){
    printf("Progress callback count....... %d\n", cx.nCb);
    printf("Max time between callbacks.... %d ms\n", (int)cx.mxInterval);
  }
  return 0;
}
