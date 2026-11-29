/* Harness main. All three #include'd .inc files under slices/ are byte-exact
 * extractions of the pinned AST frame.c; the #line directives map their
 * physical lines back to the original frame.c line numbers so ASan/GDB
 * report frame.c:15305 / frame.c:14397 / frame.c:2044 etc.
 * Everything else in this file and in scaffold.c/dump.c is harness-only.
 */
#include "scaffold.h"

#include <stdio.h>
#include <stdlib.h>

#ifdef FIXED
/* Released 9.6.0 helper: the verbatim slice includes its local declarations
 * and its closing brace; only the signature is harness scaffolding. */
static void astCheckPermArray_released( AstFrameLike *this, const int *perm,
                                        int naxes, const char *method,
                                        int *status ) {
#include "slices/validate-960.wrapped.inc"
#endif

int main( int argc, char **argv ) {
   const char *path = ( argc > 1 ) ? argv[ 1 ] : "dumps/dump-identity.txt";
   Dump dump;
   AstFrameLike frame;
   AstFrameLike *new = &frame;
   void *channel = &dump;
   int naxes;
   int *perm;
   int axis;
   char key[ 64 ];
   int *invperm = NULL;
   int isFrame;

   if ( dump_load( path, &dump ) ) return 2;

   naxes = dump_value( &dump, "naxes", 3 );
   if ( naxes < 1 || naxes > 64 ) {
      fprintf( stderr, "bad dump naxes=%d\n", naxes );
      return 2;
   }
   frame.naxes = naxes;
   frame.perm = (int *) malloc( sizeof( int ) * (size_t) naxes );
   if ( !frame.perm ) return 2;
   perm = frame.perm;

   printf( "DUMP_PATH=%s NAXES=%d\n", path, naxes );

/* The vulnerable 9.5.0 loader stores dump-derived 1-based prmN values,
 * converted to zero-based, into new->perm[axis] with no validation. */
   for ( axis = 0; axis < frame.naxes; axis++ ) {
#include "slices/loader-950.wrapped.inc"

   printf( "PERM" );
   for ( axis = 0; axis < naxes; axis++ ) printf( " %d", frame.perm[ axis ] );
   printf( "\n" );

#ifdef FIXED
   {
      const char *method = "astLoadFrame";
      astCheckPermArray_released( &frame, frame.perm, naxes, method,
                                  &harness_status );
   }
   printf( "FIXED_CHECK status=%d astOK=%d\n", harness_status, astOK );
   if ( !astOK ) {
      printf( "SINK_SKIPPED=%d\n", 1 );
      free( frame.perm );
      return 0;
   }
#endif

/* The verbatim 9.5.0 Dump() allocation plus inverse-permutation loop.
 * The enclosing if/else mirrors the branch the slice's first lines close. */
   isFrame = 1;
   if ( 1 ) {
#include "slices/sink-950.wrapped.inc"
   }
   printf( "SINK_DONE isFrame=%d status=%d\n", isFrame, harness_status );

#ifdef MARKER
   printf( "MARKER_BASE=%p MARKER_ALLOC_BYTES=%lu\n",
           (void *) harness_alloc_base, (unsigned long) ( 4 * naxes ) );
   for ( axis = 0; axis < naxes; axis++ ) {
      int offset = 4 * frame.perm[ axis ];
      int *slot = (int *) ( harness_alloc_base + offset );
      printf( "MARKER_WRITE axis=%d prm0=%d offset_bytes=%d value_written=%d\n",
              axis, frame.perm[ axis ], offset, *slot );
   }
#endif
   invperm = astFree( invperm );

   free( frame.perm );
   return 0;
}
