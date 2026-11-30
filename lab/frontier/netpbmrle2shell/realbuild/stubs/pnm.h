#ifndef PNM_H
#define PNM_H
#include <stdio.h>

typedef int xel;
typedef int xelval;
typedef int pixval;
#define PGM_TYPE 5
#define PPM_TYPE 6
#define PNM_OVERALLMAXVAL 65535

xel * pnm_allocrow(unsigned int cols);
void pnm_writepnminit(FILE * f, unsigned int cols, unsigned int rows,
                      xelval maxval, int format, int plain);
void pnm_writepnmrow(FILE * f, xel * row, unsigned int cols,
                     xelval maxval, int format, int plain);
void pnm_freerow(xel * row);

#define PNM_ASSIGN1(e, v)  ((e) = (xel)(v))
#define PPM_ASSIGN(e, r, g, b) ((e) = (xel)(r))
#endif
