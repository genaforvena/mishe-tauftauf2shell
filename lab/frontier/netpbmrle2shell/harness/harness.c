/* Netpbm CVE-2026-120431 harness (W397).
 *
 * The functions readTable(), rleDecompress(), readChannels() and (on the
 * fixed pin) readLineViaTableEntry() below are sliced verbatim from the two
 * pinned sgitopnm.c revisions by extract.py.  This file supplies only the
 * surrounding types and stubs they reference, plus a crafted SGI file reader
 * in main().  No netpbm code is reimplemented in the data path.
 */
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

typedef struct {
    unsigned int xsize;
    unsigned int ysize;
    unsigned int zsize;
    unsigned char bpc;
} Header;

typedef struct {
    long start;     /* offset in file */
    long length;    /* length of compressed scanline */
} TabEntry;

typedef short ScanElem;
typedef ScanElem * ScanLine;

#define WORSTCOMPR(x)   (2*(x) + 2)

typedef off_t pm_filepos;

static void
pm_error(const char * const format, ...) {
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fprintf(stderr, "\n");
    exit(2);
}

static void
readerr(FILE * const f) {
    if (ferror(f))
        pm_error("read error");
    else
        pm_error("premature EOF");
}

static unsigned char
getByte(FILE * const ifP) {
    int const i = getc(ifP);
    if (i == EOF)
        readerr(ifP);
    return (unsigned char) i;
}

static short
getByteAsShort(FILE * const ifP) {
    return (short)getByte(ifP);
}

static short
getBigShort(FILE * const ifP) {
    unsigned char b[2];
    if (fread(b, 1, 2, ifP) != 2)
        readerr(ifP);
    return (short)((int)b[0] << 8 | (int)b[1]);
}

static long
getBigLong(FILE * const ifP) {
    unsigned char b[4];
    if (fread(b, 1, 4, ifP) != 4)
        readerr(ifP);
    return (long)((unsigned long)b[0] << 24 | (unsigned long)b[1] << 16 |
                  (unsigned long)b[2] << 8 | (unsigned long)b[3]);
}

static void
pm_seek2(FILE * const ifP, const pm_filepos * const offset, size_t const n) {
    (void)n;
    if (fseeko(ifP, *offset, SEEK_SET) != 0)
        pm_error("seek failed");
}

/* Array allocator used by the pinned MALLOCARRAY macros.  In LAYOUT_PROBE
 * builds each array gets a 4096-byte tail and every allocation is recorded,
 * so chosen bytes written past the pinned WORSTCOMPR() capacity can be
 * inspected after the pinned function returns.  --wrap=free keeps the
 * recorded buffers alive for that inspection. */
#define MAX_RECORDS 16
struct AllocRec { void * p; size_t elem; size_t n; };
static struct AllocRec g_rec[MAX_RECORDS];
static int g_nrec;
static int g_track;

static void *
harness_array(size_t const elem, size_t const n) {
    size_t size = elem * n;
    void * p;
#ifdef LAYOUT_PROBE
    p = calloc(size + 4096, 1);
    if (p && g_track && g_nrec < MAX_RECORDS) {
        g_rec[g_nrec].p = p;
        g_rec[g_nrec].elem = elem;
        g_rec[g_nrec].n = n;
        ++g_nrec;
    }
#else
    p = calloc(size ? size : 1, 1);
#endif
    return p;
}

#define MALLOCARRAY(v, n)   ((v) = (__typeof__(v))harness_array(sizeof(*(v)), (size_t)(n)))
#define MALLOCARRAY_NOFAIL(v, n) MALLOCARRAY(v, n)

#ifdef LAYOUT_PROBE
extern void __real_free(void *);
void __wrap_free(void * const p) {
    int i;
    for (i = 0; i < g_nrec; ++i)
        if (g_rec[i].p == p)
            return;  /* keep the recorded buffer readable after return */
    __real_free(p);
}
#endif

#include PINNED_FN

static unsigned int
be16(const unsigned char * const p) {
    return (unsigned int)p[0] << 8 | (unsigned int)p[1];
}

static long
be32(const unsigned char * const p) {
    return (long)((unsigned long)p[0] << 24 | (unsigned long)p[1] << 16 |
                  (unsigned long)p[2] << 8 | (unsigned long)p[3]);
}

int
main(int argc, char ** argv) {
    unsigned char hdr[512];
    FILE * ifP;
    Header head;
    TabEntry * table;
    ScanLine * image;
    int i;

    if (argc != 2) {
        fprintf(stderr, "usage: %s crafted.sgi\n", argv[0]);
        return 64;
    }
    ifP = fopen(argv[1], "rb");
    if (!ifP) {
        perror("fopen");
        return 65;
    }
    if (fread(hdr, 1, sizeof(hdr), ifP) != sizeof(hdr))
        pm_error("short SGI header");
    if (be16(hdr) != 0x01da)
        pm_error("not an SGI image");
    head.bpc      = hdr[3];
    head.xsize    = be16(hdr + 6);
    head.ysize    = be16(hdr + 8);
    head.zsize    = be16(hdr + 10);
    (void)be32(hdr + 12);  /* pixmin */
    (void)be32(hdr + 16);  /* pixmax */

    table = readTable(ifP, head.ysize * head.zsize);
    g_track = 1;
    image = readChannels(ifP, &head, table, false, 0);
    (void)image;

#ifdef LAYOUT_PROBE
    for (i = 0; i < g_nrec; ++i) {
        if (g_rec[i].elem == sizeof(ScanElem) &&
            g_rec[i].n == WORSTCOMPR(head.xsize)) {
            unsigned char * const base = (unsigned char *)g_rec[i].p;
            size_t const logical = g_rec[i].elem * g_rec[i].n;
            int count = 0;
            size_t first = 0;
            size_t off;
            for (off = logical; off < logical + 4096; off += 2) {
                if (base[off] == 0x44) {
                    if (count == 0) first = off - logical;
                    ++count;
                }
            }
            printf("CHOSEN_BYTES_AT_PLANTED_OFFSET=%s COUNT=%d FIRST_OFFSET=%zu\n",
                   count > 0 ? "YES" : "NO", count, first);
            fclose(ifP);
            return 0;  /* run.sh judges the CHOSEN_BYTES line, not rc */
        }
    }
    printf("CHOSEN_BYTES_AT_PLANTED_OFFSET=NO NO_TEMP_RECORD\n");
    return 0;
#endif
    fclose(ifP);
    return 0;
}
