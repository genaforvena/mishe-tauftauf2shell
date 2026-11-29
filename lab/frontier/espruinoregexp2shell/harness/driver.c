/* Harness driver for CVE-2026-138304: verbatim pinned Espruino 2v29
 * matchInfo + matchhere slices, with harness-only stubs for the runtime
 * services the function calls. All inputs are local argv data; no network. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "scaffold.h"

#include "slices/struct.inc"
/* Runtime services the verbatim function calls; harness-only behavior. */
static JsVar *matchfound(JsvStringIterator *it, matchInfo info) {
  (void)it; (void)info; return (JsVar *)1;
}
static JsVar *nomatchfound(char *regexp, matchInfo info) {
  (void)regexp; (void)info; return 0;
}
static bool matchcharacter(char *regexp, JsvStringIterator *it, int *length, matchInfo *info) {
  (void)regexp; (void)it; (void)info; *length = 1; return true;
}
static void jsvUnLock(JsVar *v) { (void)v; }
#include "slices/matchhere-active.inc"

int main(int argc, char **argv) {
  const char *mode = argc > 1 ? argv[1] : "attack";
  unsigned long index = argc > 2 ? strtoul(argv[2], 0, 0) : 65UL;
  size_t n = strcmp(mode, "safe") == 0 ? 9 : 10;
  char regexp[32];
  if (n >= sizeof(regexp)) return 2;
  memset(regexp, '(', n);
  regexp[n] = '\0';
  g_index = (size_t)index;
  JsvStringIterator it = {0, 0, 0};
  matchInfo info;
  memset(&info, 0, sizeof(info));
  JsVar *r = matchhere(regexp, &it, info);
  printf("CASE_DONE %s groups=%zu index=%lu result=%d\n",
         mode, n, index, r != 0);
  return 0;
}
