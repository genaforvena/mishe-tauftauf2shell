/* Real-API driver for CVE-2026-138373. Not a harness stub.
 *   gen <out-path>           create a 3-axis Frame and write a native dump
 *   rt  <in-path> <out-path> read a dump with astRead, then write it back with
 *                            astWrite, which invokes the Frame Dump() sink.
 * Uses only the public AST API: astFrame/astChannel/astWrite/astRead.
 */
#include <stdio.h>
#include <string.h>

#include "ast.h"

int main( int argc, char **argv ) {
   AstObject *obj;
   AstFrame *frame;
   AstChannel *ch;
   int status_value = 0;
   int ok;

   astWatch( &status_value );
   astBegin;

   if ( argc < 3 ) {
      fprintf( stderr, "usage: %s gen <out> | %s rt <in> <out>\n",
               argv[ 0 ], argv[ 0 ] );
      astEnd;
      return 2;
   }

   if ( !strcmp( argv[ 1 ], "gen" ) ) {
      frame = astFrame( 3, "Domain=GRID" );
      astSet( frame, "Title=lab frame" );
      ch = astChannel( NULL, NULL, "SinkFile=%s", argv[ 2 ] );
      ok = astWrite( ch, (AstObject *) frame );
      printf( "GEN result=%d astOK=%d status=%d path=%s\n", ok, astOK,
              status_value, argv[ 2 ] );
      astEnd;
      return ok ? 0 : 1;
   }

   if ( !strcmp( argv[ 1 ], "rt" ) && argc >= 4 ) {
      ch = astChannel( NULL, NULL, "SourceFile=%s", argv[ 2 ] );
      obj = astRead( ch );
      printf( "READ obj=%p astOK=%d status=%d\n", (void *) obj, astOK,
              status_value );
      if ( !obj ) {
         astEnd;
         return 1;
      }
      ch = astChannel( NULL, NULL, "SinkFile=%s", argv[ 3 ] );
      ok = astWrite( ch, obj );
      printf( "WRITE result=%d astOK=%d status=%d path=%s\n", ok, astOK,
              status_value, argv[ 3 ] );
      astEnd;
      return ok ? 0 : 1;
   }

   astEnd;
   return 2;
}
