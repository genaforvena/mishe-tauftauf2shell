/* Minimal netpbm API stand-ins so the pinned sgitopnm-r5316.c/r5317.c source
   can be compiled VERBATIM.  Only the call surface used by those files is
   provided; the vulnerable readChannels()/readTable() bodies come from the
   pinned source itself, never from here. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "pm_c_util.h"
#include "shhopt.h"
#include "pnm.h"
#include "sgi.h"

void pm_error(const char * fmt, ...) {
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    fputc('\n', stderr); exit(1);
}
void pm_message(const char * fmt, ...) {
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    fputc('\n', stderr);
}
void pm_proginit(int * argcP, const char ** argv) { (void)argcP; (void)argv; }

FILE * pm_openr_seekable(const char * name) {
    FILE * f;
    if (!strcmp(name, "-")) return stdin;
    f = fopen(name, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", name); exit(1); }
    return f;
}
void pm_close(FILE * f) { if (f != stdin) fclose(f); }

void pm_seek2(FILE * f, const pm_filepos * posP, size_t size) {
    (void)size;
    if (fseeko(f, (off_t)*posP, SEEK_SET)) { perror("fseeko"); exit(1); }
}
int pm_readbigshort(FILE * f, short * sP) {
    int hi = fgetc(f), lo = fgetc(f);
    if (hi == EOF || lo == EOF) return -1;
    *sP = (short)((unsigned short)((hi << 8) | lo));
    return 0;
}
int pm_readbiglong(FILE * f, long * lP) {
    unsigned long v = 0;
    for (int i = 0; i < 4; ++i) {
        int c = fgetc(f);
        if (c == EOF) return -1;
        v = (v << 8) | (unsigned)c;
    }
    *lP = (long)v;
    return 0;
}

void pm_optParseOptions4(int * argcP, const char ** argv,
                         optStruct3 opt, size_t sz, int ignore) {
    (void)argcP; (void)argv; (void)sz; (void)ignore;
    for (unsigned i = 0; i < 100; ++i) {
        optEntry * e = &opt.opt_table[i];
        if (!e->name) break;
        if (e->specifiedPtr) *(unsigned int *)e->specifiedPtr = 0;
        if (e->valuePtr)  *(unsigned int *)e->valuePtr  = 0;
    }
}

xel * pnm_allocrow(unsigned int cols) { return calloc(cols, sizeof(xel)); }
void pnm_writepnminit(FILE * f, unsigned int cols, unsigned int rows,
                      xelval maxval, int format, int plain) {
    (void)f; (void)plain;
    printf("PNM_INIT format=%u cols=%u rows=%u maxval=%d\n",
           (unsigned)format, cols, rows, maxval);
}
void pnm_writepnmrow(FILE * f, xel * row, unsigned int cols,
                     xelval maxval, int format, int plain) {
    (void)f; (void)maxval; (void)format; (void)plain;
    printf("PNM_ROW");
    for (unsigned i = 0; i < cols; ++i) printf(" %d", row[i]);
    printf("\n");
}
void pnm_freerow(xel * row) { free(row); }

#ifdef LAYOUT_PROBE
typedef struct { void * ptr; size_t bytes; unsigned line; const char * label; } Rec;
static Rec  g_rec[64];
static int  g_nrec;
static int  g_dumped;
static void * g_temp;

void __real_free(void *);
static void npb_atexit(void);

void * npb_alloc(size_t n, size_t sz, const char * label, unsigned line) {
    void * p = calloc(n, sz);
    if (!p) abort();
    if (g_nrec < 64) {
        g_rec[g_nrec].ptr = p; g_rec[g_nrec].bytes = n * sz;
        g_rec[g_nrec].line = line; g_rec[g_nrec].label = label;
        ++g_nrec;
    }
    if (!strcmp(label, "temp")) g_temp = p;
    atexit(npb_atexit);
    return p;
}

static void npb_atexit(void);
static void npb_dump(void) {
    unsigned char * b = g_temp;
    if (g_dumped) return;
    g_dumped = 1;
    if (!b) {
        fprintf(stderr, "LAYOUT_PROBE NO_TEMP_ALLOCATION CHOSEN_BYTES_PAST_CAPACITY=0\n");
        return;
    }
    fprintf(stderr, "LAYOUT_PROBE temp=%p logical_capacity=20 usable_capacity=24\n", b);
    int chosen = 0, first = -1, last = -1;
    /* Count only bytes past the 20-byte logical WORSTCOMPR(4) capacity. */
    for (int off = 20; off < 2100; ++off)
        if (b[off] == 0x44) {
            if (first < 0) first = off;
            last = off; ++chosen;
        }
    fprintf(stderr, "LAYOUT_PROBE CHOSEN_BYTES_PAST_CAPACITY=%d FIRST_OFFSET=%d LAST_OFFSET=%d\n",
           chosen, first, last);
    for (int i = 0; i < g_nrec; ++i) {
        long off = (long)((unsigned char *)g_rec[i].ptr - b);
        if (off >= 0 && off < 2100)
            fprintf(stderr, "LAYOUT_PROBE VICTIM %s line=%u ptr=%p bytes=%zu offset_from_temp=%ld\n",
                   g_rec[i].label, g_rec[i].line, g_rec[i].ptr,
                   g_rec[i].bytes, off);
    }
}

static void npb_atexit(void) { npb_dump(); }
void __wrap_free(void * p) {
    if (p == g_temp) npb_dump();
    __real_free(p);
}
#endif
