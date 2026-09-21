/*
** SQLCipher fuzz harness - targeting sqlite3_key_v2 / sqlite3_rekey_v2 / sqlite3_exec
**
** Target attack surface (from vulnerability_hints in project_profile.json):
**   1. sqlite3_key_v2 / sqlite3_rekey_v2 derive the length via strlen(pKey) when nKey<0.
**      If the fuzz input constructs a "non-NUL-terminated" key buffer, strlen will read out of bounds (ASAN heap-buffer-overflow).
**      This is the core target vulnerability path of this harness.
**   2. sqlite3_exec executes fuzz-controlled SQL text, covering the SQL parser and the codec page-encryption write path.
**
** Design constraint: when nKey>=0 the API contract requires pKey to have at least nKey readable bytes; therefore nKey is strictly
** Truncate to [0, keyLen] to avoid caller-side false positives from "nKey>keyLen" causing an out-of-bounds memcpy read inside the codec.
** Passed through as-is only when nKey<0, triggering the library-internal strlen(pKey) path (the real defect surface).
**
** Input layout (byte stream passed in by libFuzzer/AFL++):
**   [0..3]   int32  nKey1  (little-endian)  - nKey passed to sqlite3_key_v2
**   [4]      uint8  uSel   - bit0: additionally call sqlite3_rekey_v2; bit1: enable foreign keys;
**                            bit2: main sqlite3_key_v2 uses the truncated safe nKey,
**                                  Pass the raw nKey1 (possibly negative) through to sqlite3_rekey_v2
**   [5..]    key material, optionally followed by a '\n' separator, then the SQL text
**
** Example:  05 00 00 00 01 mykey\nCREATE TABLE t(a);
*/
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#ifndef SQLITE_HAS_CODEC
#define SQLITE_HAS_CODEC
#endif
#include "sqlite3.h"

#if defined(_MSC_VER)
typedef unsigned char uint8_t;
#endif

/* Max wall-clock time per single execution (milliseconds), to prevent fuzz input from driving infinite loops / excessively long queries */
#define FUZZ_CUTOFF_MS 10000

typedef struct FuzzCtx {
  sqlite3_int64 iCutoffTime; /* deadline for progress handler */
} FuzzCtx;

/* Return the current real time (milliseconds, Julian epoch). Copied from timeOfDay() in test/ossfuzz.c. */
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

/* progress handler: abort once the deadline is exceeded, to avoid a single input running too long. */
static int progress_handler(void *pClientData){
  FuzzCtx *p = (FuzzCtx*)pClientData;
  return timeOfDay() >= p->iCutoffTime;
}

/*
** Process-level one-time initialization: limit SQLite total heap memory to 20MB, and initialize SQLite/SQLCipher.
** SQLCipher hooks into sqlite3_initialize() via SQLITE_EXTRA_INIT=sqlcipher_extra_init
** internally, so calling it once here completes all codec/provider/PRNG initialization.
*/
int LLVMFuzzerInitialize(int *pArgc, char ***pArgv){
  (void)pArgc; (void)pArgv;
  /* Limit SQLite total heap memory to 20MB to prevent fuzz input from driving runaway allocation */
  sqlite3_hard_heap_limit64(20000000);
  sqlite3_initialize();
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  sqlite3 *db = 0;
  FuzzCtx cx;
  int rc = SQLITE_OK;
  int nKey1;                 /* raw nKey parsed from first 4 bytes of input */
  unsigned char uSel;        /* data[4] selector */
  const uint8_t *pKeyData;   /* pointer to key material region */
  size_t keyLen;             /* key material length */
  const uint8_t *pSql;       /* pointer to SQL text */
  size_t sqlLen;             /* SQL text length */
  void *pKeyBuf = 0;         /* non-NUL-terminated key buffer */
  int nKeyRaw = 0;           /* raw nKey (may be negative) */
  int nKeySafe = 0;          /* safe nKey clamped to [0,keyLen] */
  int keyNKey;               /* nKey ultimately passed to sqlite3_key_v2 */
  int rekeyNKey;             /* nKey ultimately passed to sqlite3_rekey_v2 */
  char *zSql = 0;            /* NUL-terminated SQL copy */
  const uint8_t *pSep;

  memset(&cx, 0, sizeof(cx));
  if( size < 5 ) return 0;   /* at least need nKey(4) + selector(1) */

  memcpy(&nKey1, data, sizeof(nKey1));  /* little-endian parse int32 */
  uSel = data[4];

  /* data[5..] is split by the first 0x0A('\n') into key material and SQL text */
  pKeyData = data + 5;
  pSep = memchr(pKeyData, '\n', size - 5);
  if( pSep ){
    keyLen = (size_t)(pSep - pKeyData);
    pSql = pSep + 1;
    sqlLen = size - 5 - keyLen - 1;
  }else{
    keyLen = size - 5;
    pSql = 0;
    sqlLen = 0;
  }

  if( sqlite3_initialize() ) return 0;
  rc = sqlite3_open_v2(":memory:", &db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, 0);
  if( rc ) return 0;

  /* Prevent timeout + prevent runaway resource consumption (aligned with test/ossfuzz.c protections) */
  cx.iCutoffTime = timeOfDay() + FUZZ_CUTOFF_MS;
  sqlite3_progress_handler(db, 10, progress_handler, &cx);
  sqlite3_limit(db, SQLITE_LIMIT_VDBE_OP, 25000);
  sqlite3_limit(db, SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 250);
  sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 50000);
  sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_FKEY, (uSel>>1)&1, &rc);

  /* Build the key buffer: memcpy rather than string copy, deliberately not appending NUL.
  ** This way, when nKey<0, strlen(pKey) inside sqlite3_key_v2 will read past the heap boundary,
  ** Detected by ASAN (corresponds to vulnerability hint #1). */
  pKeyBuf = sqlite3_malloc64(keyLen ? keyLen : 1);
  if( pKeyBuf==0 ){ sqlite3_close(db); return 0; }
  if( keyLen ) memcpy(pKeyBuf, pKeyData, keyLen);

  /* nKey calculation:
  **   nKeyRaw  - key material empty -> 0; nKey1<0 -> pass through as-is (triggers the strlen path);
  **              nKey1<=len -> exact length; nKey1>len -> truncate to keyLen.
  **   nKeySafe - also truncate negative values in nKeyRaw to keyLen, for use by non-target calls,
  **              Avoid both APIs taking the strlen path in the same input (the first to crash masks the latter). */
  if( keyLen==0 ){
    nKeyRaw = 0;
  }else if( nKey1 < 0 ){
    nKeyRaw = nKey1;
  }else if( nKey1 <= (int)keyLen ){
    nKeyRaw = nKey1;
  }else{
    nKeyRaw = (int)keyLen;
  }
  nKeySafe = (nKeyRaw < 0) ? (int)keyLen : nKeyRaw;

  /* Default: main sqlite3_key_v2 uses nKeyRaw (triggers its strlen path when negative).
  ** uSel bit2=1: the main call switches to the safe nKey, handing off the negative nKey to rekey (triggering rekey's strlen path). */
  keyNKey   = (uSel & 4) ? nKeySafe : nKeyRaw;
  rekeyNKey = (uSel & 4) ? nKeyRaw : nKeySafe;

  /* Primary target: attach encryption codec to main database (sqlite3_key_v2 -> sqlcipherCodecAttach) */
  sqlite3_key_v2(db, "main", pKeyBuf, keyNKey);

  /* selector bit0: perform rekey on the database with the codec already attached, covering the per-page decrypt + write encrypt path */
  if( uSel & 1 ){
    sqlite3_rekey_v2(db, "main", pKeyBuf, rekeyNKey);
  }

  /* Execute SQL text: covers sqlite3_exec -> SQL parser + codec page encryption write */
  if( pSql ){
    zSql = sqlite3_malloc64(sqlLen + 1);
    if( zSql ){
      memcpy(zSql, pSql, sqlLen);
      zSql[sqlLen] = 0;
      sqlite3_exec(db, zSql, 0, 0, 0);
      sqlite3_free(zSql);
    }
  }

  sqlite3_free(pKeyBuf);
  sqlite3_close(db);
  return 0;
}
