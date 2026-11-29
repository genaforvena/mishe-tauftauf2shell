/* Harness-only stubs. Not AST source. The verbatim slices call these. */
#include "scaffold.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int astOK = 1;
int harness_status = 0;

#ifdef MARKER
/* Readback build: the single astMalloc() in the Dump sink returns a slot in
 * a static arena so chosen out-of-bounds offsets can be inspected safely.
 * No ASan is active in this build. */
unsigned char harness_arena[ 4096 ];
unsigned char *harness_alloc_base = NULL;

void *astMalloc( size_t n ) {
   if ( n > sizeof harness_arena ) {
      fprintf( stderr, "arena too small: %lu\n", (unsigned long) n );
      exit( 2 );
   }
   memset( harness_arena, 0, sizeof harness_arena );
   harness_alloc_base = harness_arena;
   printf( "SINK_ALLOC arena=%p nbytes=%lu\n", (void *) harness_arena,
           (unsigned long) n );
   return harness_arena;
}

void *astFree( void *p ) {
   if ( p != NULL && (void *) p != (void *) harness_arena ) free( p );
   return NULL;
}
#else
void *astMalloc( size_t n ) {
   void *p = malloc( n );
   printf( "SINK_ALLOC ptr=%p nbytes=%lu\n", p, (unsigned long) n );
   return p;
}

void *astFree( void *p ) {
   free( p );
   return NULL;
}
#endif

int astReadInt( void *channel, const char *key, int def ) {
   const Dump *dump = (const Dump *) channel;
   int value = dump_value( dump, key, def );
   printf( "LOADER_READ key=%s value=%d default=%d\n", key, value, def );
   return value;
}
void astError( int code, const char *fmt, int *status, ... ) {
   char msg[ 512 ];
   va_list ap;
   va_start( ap, status );
   (void) vsnprintf( msg, sizeof msg, fmt, ap );
   va_end( ap );
   printf( "AST_ERROR code=%d msg=%s\n", code, msg );
   if ( status ) *status = 1;
   harness_status = 1;
   astOK = 0;
}

const char *astGetClass( const void *this ) {
   (void) this;
   return "Frame";
}
