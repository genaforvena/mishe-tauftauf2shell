#ifndef MALLOCVAR_H
#define MALLOCVAR_H
#include <stdlib.h>

#ifdef LAYOUT_PROBE
/* Record each real sgitopnm.c allocation so the post-overflow dump can name
   the natural victim that sits after temp.  The pinned source is untouched. */
void * npb_alloc(size_t n, size_t sz, const char * label, unsigned line);
#define MALLOCARRAY(v, n) \
    do { (v) = npb_alloc((size_t)(n), sizeof(*(v)), #v, __LINE__); } while (0)
#define MALLOCARRAY_NOFAIL(v, n) \
    do { (v) = npb_alloc((size_t)(n), sizeof(*(v)), #v, __LINE__); } while (0)
#define MALLOCVAR_NOFAIL(v) \
    do { (v) = npb_alloc(1, sizeof(*(v)), #v, __LINE__); } while (0)
#else
#define MALLOCARRAY_NOFAIL(v, n) \
    do { (v) = calloc((size_t)(n), sizeof(*(v))); if (!(v)) abort(); } while (0)
#define MALLOCVAR_NOFAIL(v) \
    do { (v) = calloc(1, sizeof(*(v))); if (!(v)) abort(); } while (0)
#define MALLOCARRAY(v, n) \
    do { (v) = calloc((size_t)(n), sizeof(*(v))); } while (0)
#endif
#endif
