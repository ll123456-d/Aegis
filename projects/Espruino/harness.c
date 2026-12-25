/*
 * Espruino (Linux simulator) libFuzzer harness.
 *
 * Target function: jspEvaluate(const char *str, bool stringIsStatic)
 *   (src/jsparse.c:3279) -- top-level JS source execution entry point.
 *   Driving this single string entry point exercises the full interpreter
 *   path:  lexer (jslGetNextToken) -> parser (jspParse) -> executor
 *   (jspeBlockOrStatement), which is where the historical fuzz crashes
 *   (ChangeLog #2121/#2122 buffer overflow + segv, jsvGetAddressOf OOB)
 *   live.
 *
 * Initialisation recipe mirrors targets/linux/main.c run_test():
 *   jshInit(); jswHWInit(); jsvInit(JSVAR_CACHE_SIZE); jsiInit(false);
 *   addNativeFunction("quit"/"interrupt");  jsfSetFlag(JSF_PRETOKENISE,0);
 *
 * Notes:
 *  - The input buffer is NUL-terminated before being handed to
 *    jspEvaluate() (which internally uses strlen()); stringIsStatic=false
 *    so the engine copies the source into a JsVar string.
 *  - Per round we take/discard the JS exception and stack trace and reset
 *    execInfo.execute to EXEC_YES. jspEvaluateVar restores execInfo with
 *    EXEC_PERSIST semantics, so EXEC_EXCEPTION/EXEC_ERROR/EXEC_INTERRUPTED
 *    would otherwise leak into the next round and cause inputs to be parsed
 *    but not executed.
 *  - A SIGALRM watchdog breaks infinite JS loops (while(1){} etc). The first
 *    alarm just sets EXEC_INTERRUPTED so the interpreter unwinds naturally at
 *    its loop/statement checks. If a second alarm fires the engine is stuck
 *    in a non-interruptible spot; we longjmp out and schedule a full engine
 *    rebuild (shutdown + reinit) so later inputs are not poisoned.
 *  - Root-scope variables / timers / event-queue entries accumulate over
 *    time, so we run jsvGarbageCollect() periodically and fully rebuild the
 *    engine every RESET_EVERY rounds.
 *
 * This harness only drives the engine as a client; it does not modify any
 * Espruino source.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>

#include "jslex.h"
#include "jsparse.h"
#include "jsvar.h"
#include "jshardware.h"
#include "jsinteractive.h"
#include "jswrapper.h"
#include "jsflags.h"

#ifndef JSVAR_CACHE_SIZE
#define JSVAR_CACHE_SIZE 0
#endif

/* Number of seconds of execution allowed before we ask the interpreter to
 * stop (first alarm = cooperative interrupt, second alarm = hard longjmp). */
#define WATCHDOG_SECS 2
/* How often (in fuzz rounds) to tear down and recreate the whole engine so
 * accumulated root-scope state / timers / event queue cannot grow forever. */
#define RESET_EVERY 4096

/* Normally defined in targets/linux/main.c:414 and initialised in main().
 * A libFuzzer binary does not link main.c, but src/jsutils.c:944 references
 * the symbol unconditionally, so we must provide it ourselves. It is only
 * used as an address anchor to compute the free stack space, so we point it
 * at a stack variable inside LLVMFuzzerInitialize(). */
void *STACK_BASE;

static sigjmp_buf g_watchdog_jmp;          /* setjmp target for 2nd alarm    */
static volatile sig_atomic_t g_alarm_fired; /* set by 1st alarm               */
static volatile sig_atomic_t g_need_reset;  /* engine must be rebuilt         */
static unsigned int g_rounds;               /* round counter                  */
static bool g_isRunning = true;             /* mirrors targets/linux main.c   */

/* Called from the SIGALRM handler. The interpreter checks EXEC_INTERRUPTED at
 * statement/loop boundaries, so a plain flag set unwinds it cleanly. */
static void watchdog_handler(int sig) {
  (void)sig;
  if (g_alarm_fired) {
    /* Second alarm: engine is stuck somewhere with no interrupt check.
     * Force our way back to LLVMFuzzerTestOneInput and rebuild the engine. */
    siglongjmp(g_watchdog_jmp, 1);
  }
  g_alarm_fired = 1;
  jspSetInterrupted(true);
}

/* Native functions registered on execInfo.root so that fuzz-generated JS that
 * calls quit()/interrupt() behaves like it does in targets/linux/main.c. */
static void nativeQuit(void) { g_isRunning = false; }
static void nativeInterrupt(void) { jspSetInterrupted(true); }

static void addNativeFunction(const char *name, void (*callbackPtr)(void)) {
  jsvObjectSetChildAndUnLock(execInfo.root, name,
                             jsvNewNativeFunction(callbackPtr, JSWAT_VOID));
}

/* Boot the engine exactly like targets/linux/main.c run_test(). */
static void espruino_init(void) {
  jshInit();
  jswHWInit();
  jsvInit(JSVAR_CACHE_SIZE); /* 0 => RESIZABLE_JSVARS pool on LINUX */
  jsiInit(false /* do not autoload */);

  addNativeFunction("quit", nativeQuit);
  addNativeFunction("interrupt", nativeInterrupt);
  /* Make sure pre-tokenisation is off, as in run_test(). */
  jsfSetFlag(JSF_PRETOKENISE, 0);
}

/* Tear the engine down. Order matches run_test(): jsiKill, GC, jsvKill,
 * jshKill. */
static void espruino_shutdown(void) {
  jsiKill();
  jsvGarbageCollect();
  jsvKill();
  jshKill();
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry points                                             */
/* ------------------------------------------------------------------ */

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  /* Address anchor for jsuGetFreeStack() (see STACK_BASE comment above). */
  char stack_marker = 0;
  STACK_BASE = (void *)&stack_marker;

  espruino_init();
  g_rounds = 0;
  g_need_reset = 0;
  g_alarm_fired = 0;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* If a previous input wedged the engine hard, rebuild it before doing
   * anything else so we start from a clean interpreter. */
  if (g_need_reset) {
    espruino_shutdown();
    espruino_init();
    g_need_reset = 0;
    g_rounds = 0;
  }

  if (size == 0)
    return 0; /* nothing to evaluate */

  /* jspEvaluate() uses strlen() on its input, so make a NUL-terminated copy.
   * stringIsStatic=false => the engine copies the source into a JsVar. */
  char *src = (char *)malloc(size + 1);
  if (!src)
    return 0;
  memcpy(src, data, size);
  src[size] = '\0';

  /* Install our watchdog for the duration of this round only, preserving the
   * caller's (libFuzzer's) SIGALRM handler for its own -timeout logic. */
  struct sigaction old_sa, sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = watchdog_handler;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGALRM, &sa, &old_sa);

  if (sigsetjmp(g_watchdog_jmp, 1) == 0) {
    g_alarm_fired = 0;
    alarm(WATCHDOG_SECS);

    JsVar *result = jspEvaluate(src, false);
    if (result)
      jsvUnLock(result);

    alarm(0); /* disarm the watchdog */

    /* Take and release the exception/stack-trace left in execInfo.hiddenRoot.
     * jspGetException() may legitimately return 0 even when EXEC_EXCEPTION
     * was set (e.g. 'throw undefined'), so always reset the flags below. */
    JsVar *ex = jspGetException();
    if (ex)
      jsvUnLock(ex);
    JsVar *st = jspGetStackTrace();
    if (st)
      jsvUnLock(st);

    /* jspEvaluateVar() restores execInfo with EXEC_PERSIST semantics, so the
     * error/interrupt flags leak into the outer (next-round) state. Clear them
     * so the next input is actually parsed and executed. */
    execInfo.execute = EXEC_YES;

    /* Periodic maintenance: GC every 256 rounds, full rebuild every
     * RESET_EVERY rounds to drop accumulated root globals/timers/events. */
    g_rounds++;
    if (g_rounds >= RESET_EVERY) {
      espruino_shutdown();
      espruino_init();
      g_rounds = 0;
    } else if ((g_rounds & 0xFF) == 0) {
      jsvGarbageCollect();
    }
  } else {
    /* Second SIGALRM fired: the interpreter did not unwind from an infinite
     * loop in time. Its internal state is no longer trustworthy, so disarm
     * the watchdog and schedule a full engine rebuild for the next round. */
    alarm(0);
    g_need_reset = 1;
  }

  /* Restore the previous SIGALRM handler (libFuzzer's). */
  sigaction(SIGALRM, &old_sa, NULL);

  free(src);
  return 0;
}
