#ifndef PM_C_UTIL_H
#define PM_C_UTIL_H
#include <stdio.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdbool.h>
#define FALSE 0
#define TRUE 1

typedef long long pm_filepos;

void pm_error(const char * fmt, ...);
void pm_message(const char * fmt, ...);
void pm_proginit(int * argcP, const char ** argv);
FILE * pm_openr_seekable(const char * name);
void pm_close(FILE * f);
void pm_seek2(FILE * f, const pm_filepos * posP, size_t size);
int pm_readbigshort(FILE * f, short * sP);
int pm_readbiglong(FILE * f, long * lP);
#endif
