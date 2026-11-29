/* Harness-only scaffolding for the verbatim AST source slices.
 * Nothing in this file is copied from AST; the three .inc files under
 * slices/ are byte-exact extractions from the pinned frame.c sources.
 * This file supplies stand-ins for the AST globals/methods the slices call.
 */
#ifndef ASTFRAME2SHELL_SCAFFOLD_H
#define ASTFRAME2SHELL_SCAFFOLD_H

#include <stddef.h>

#define AST__PRMIN 402

typedef struct {
   int naxes;
   int *perm;
} AstFrameLike;

#define DUMP_MAX_ITEMS 32
#define DUMP_KEY_LEN 32

typedef struct {
   char key[ DUMP_KEY_LEN ];
   int value;
} DumpItem;

typedef struct {
   DumpItem item[ DUMP_MAX_ITEMS ];
   int nitem;
} Dump;

extern int astOK;                /* stand-in for AST's global status macro */
extern int harness_status;       /* 0 == ok, non-zero == AST-style error */

void *astMalloc( size_t n );
void *astFree( void *p );
int astReadInt( void *channel, const char *key, int def );
void astError( int code, const char *fmt, int *status, ... );
const char *astGetClass( const void *this );

int dump_load( const char *path, Dump *dump );
int dump_value( const Dump *dump, const char *key, int def );

#ifdef MARKER
extern unsigned char harness_arena[];
extern unsigned char *harness_alloc_base;
#endif

#endif
