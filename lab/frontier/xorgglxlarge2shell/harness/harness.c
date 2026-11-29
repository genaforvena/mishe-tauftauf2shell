/*
 * xorgglxlarge2shell harness: the only data path under test is the verbatim
 * __glXDisp_RenderLarge() sliced from a pinned glx/glxcmds.c into fn-*.inc.
 * Everything else below is a minimal type/stub scaffold: no GLX logic is
 * reimplemented. Wire bytes come from make_wire.py's upstream-format request.
 */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char CARD8;
typedef uint16_t CARD16;
typedef uint32_t CARD32;
typedef char GLbyte;
typedef int32_t GLint;
typedef uint32_t GLXContextTag;
typedef int Bool;

/* Pin: /usr/include/GL/glxproto.h xGLXRenderLargeReq, sz_xGLXRenderLargeReq 16 */
typedef struct {
    CARD8 reqType;
    CARD8 glxCode;
    CARD16 length;
    GLXContextTag contextTag;
    CARD16 requestNumber;
    CARD16 requestTotal;
    CARD32 dataBytes;
} xGLXRenderLargeReq;
#define sz_xGLXRenderLargeReq 16

typedef struct { CARD32 length; CARD32 opcode; } __GLXrenderLargeHeader;
#define __GLX_RENDER_LARGE_HDR_SIZE 8
#define __GLX_RENDER_HDR_SIZE 8
#define Success 0
#define BadLength 1
#define BadAlloc 2
#define GLXBadLargeRequest 3

typedef struct ClientRec { int swapped; unsigned long errorValue; } ClientRec, *ClientPtr;
typedef struct __GLXclientStateRec { ClientPtr client; } __GLXclientState;
typedef struct {
    GLint largeCmdBytesSoFar;
    GLint largeCmdBytesTotal;
    GLint largeCmdRequestsSoFar;
    GLint largeCmdRequestsTotal;
    GLbyte *largeCmdBuf;
    GLint largeCmdBufSize;
} __GLXcontext;

typedef int (*gl_proto_size_func) (const GLbyte *, Bool, int);
typedef struct { int bytes; gl_proto_size_func varsize; } __GLXrenderSizeData;
typedef void (*__GLXdispatchRenderProcPtr) (GLbyte *);
typedef struct { int count; } __glXDispatchInfo;
static __glXDispatchInfo Render_dispatch_info;

#define __GLX_DECLARE_SWAP_VARIABLES do { } while (0)
#define __GLX_SWAP_SHORT(x) do { } while (0)
#define __GLX_SWAP_INT(x) do { } while (0)
#define REQUEST_AT_LEAST_SIZE(x) do { } while (0)
#define ResetLargeCommandStatus(glxc) do { \
    (glxc)->largeCmdBytesSoFar = 0; \
    (glxc)->largeCmdBytesTotal = 0; \
    (glxc)->largeCmdRequestsSoFar = 0; \
    (glxc)->largeCmdRequestsTotal = 0; \
} while (0)

static int safe_pad(int n)
{
    if (n < 0 || n > INT_MAX - 3)
        return -1;
    return (n + 3) & ~3;
}

static int safe_add(int a, int b)
{
    if (a < 0 || b < 0 || a > INT_MAX - b)
        return -1;
    return a + b;
}

static int __glXError(int code) { return 100 + code; }
static __GLXcontext testctx;

static __GLXcontext *__glXForceCurrent(__GLXclientState *cl, GLXContextTag tag,
                                       int *error)
{
    (void) cl;
    (void) tag;
    *error = Success;
    return &testctx;
}

/* Pin: Render_size_table[1] = {8, ~0} in glx/indirect_table.c (no varsize). */
static int __glXGetProtocolSizeData(__glXDispatchInfo *d, CARD16 opcode,
                                    __GLXrenderSizeData *entry)
{
    (void) d;
    if (opcode != 1)
        return -1;
    entry->bytes = 8;
    entry->varsize = NULL;
    return 0;
}

static void *__glXGetProtocolDecodeFunction(__glXDispatchInfo *d, CARD16 opcode,
                                            Bool swapped)
{
    (void) d;
    (void) opcode;
    (void) swapped;
    return NULL;               /* not reached: requestTotal=2 stops after request 1 */
}

#ifdef LAYOUT
#define PAD_SIZE 8192
extern void __real_free(void *);
static struct { void *base; size_t requested; } rec;
void *__wrap_realloc(void *ptr, size_t size)
{
    void *p = malloc(size + PAD_SIZE);
    if (p && ptr)
        memcpy(p, ptr, size < rec.requested ? size : rec.requested);
    if (ptr)
        __real_free(ptr);
    rec.base = p;
    rec.requested = size;
    return p;
}
void __wrap_free(void *ptr)
{
    if (ptr == rec.base)
        rec.base = NULL;
    __real_free(ptr);
}
#endif

#include FN_INC

int main(int argc, char **argv)
{
    FILE *f;
    long n;
    unsigned char *wire;
    ClientRec client = {0, 0};
    __GLXclientState cl = {&client};
    int rc;

    if (argc != 2) {
        fprintf(stderr, "usage: %s wire.bin\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 2; }
    if (fseek(f, 0, SEEK_END) || (n = ftell(f)) < 16 || fseek(f, 0, SEEK_SET)) {
        fprintf(stderr, "bad wire file\n");
        return 2;
    }
    wire = malloc((size_t) n);
    if (!wire || fread(wire, 1, (size_t) n, f) != (size_t) n) {
        fprintf(stderr, "wire read failed\n");
        return 2;
    }
    fclose(f);
    memset(&testctx, 0, sizeof(testctx));

    rc = __glXDisp_RenderLarge(&cl, (GLbyte *) wire);
    printf("RETURN=%d largeCmdBufSize=%d largeCmdBytesSoFar=%d "
           "largeCmdRequestsSoFar=%d\n",
           rc, testctx.largeCmdBufSize, (int) testctx.largeCmdBytesSoFar,
           (int) testctx.largeCmdRequestsSoFar);

#ifdef LAYOUT
    {
        size_t count = 0, first = 0, i;
        size_t total = rec.requested + PAD_SIZE;
        for (i = (size_t) testctx.largeCmdBufSize;
             testctx.largeCmdBuf && i < total; ++i) {
            if (((unsigned char *) testctx.largeCmdBuf)[i] == 0x44) {
                if (!count) first = i;
                ++count;
            }
        }
        printf("CHOSEN_BYTES_AT_PLANTED_OFFSET=%s COUNT=%zu FIRST_OFFSET=%zu "
               "ALLOC=%zu SCAN=%zu\n",
               count ? "YES" : "NO", count, first, rec.requested, total);
    }
    free(testctx.largeCmdBuf);
#endif
    free(wire);
    return 0;
}
