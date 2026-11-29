/* Harness-only stubs. The struct and matchhere body are byte-exact vendor
 * slices from src/pinned/jswrap_regexp-2v29.c (or the fixed variant). */
#ifndef ESPR_REGEXP_SCAFFOLD_H
#define ESPR_REGEXP_SCAFFOLD_H

#ifndef JSET_ERROR
#define JSET_ERROR 0
#endif
#ifndef ALWAYS_INLINE
#define ALWAYS_INLINE inline
#endif
typedef struct JsVar { int unused; } JsVar;
typedef struct {
  JsVar *var;
  size_t varIndex;
  size_t charIdx;
} JsvStringIterator;

/* JsvStringIteratorGetIndex() -> varIndex+charIdx in the vendor runtime.
 * The harness exposes that single value as a controllable input. */
static size_t g_index = 65;

static ALWAYS_INLINE size_t jsvStringIteratorGetIndex(JsvStringIterator *it) {
  (void)it;
  return g_index;
}
static ALWAYS_INLINE bool jspIsInterrupted(void) { return false; }
static ALWAYS_INLINE bool jspCheckStackPosition(void) { return true; }
static ALWAYS_INLINE bool jsvStringIteratorHasChar(JsvStringIterator *it) {
  (void)it;
  return false;
}
static ALWAYS_INLINE void jsvStringIteratorNext(JsvStringIterator *it) {
  (void)it;
  g_index++;
}
static ALWAYS_INLINE void jsvStringIteratorClone(JsvStringIterator *d, JsvStringIterator *s) {
  *d = *s;
}
static ALWAYS_INLINE void jsvStringIteratorFree(JsvStringIterator *it) { (void)it; }
static ALWAYS_INLINE void jsExceptionHere(int type, const char *fmt, ...) {
  (void)type; (void)fmt;
}

#endif
