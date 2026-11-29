/* Harness-only textual dump parser. Not AST source.
 * Accepts lines "key value", '#' comments and blank lines. The prmN lines
 * are attacker-supplied payload; astReadInt() in the verbatim loader slice
 * obtains them through this stand-in for an AST Channel.
 */
#include "scaffold.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int dump_load( const char *path, Dump *dump ) {
   FILE *fp = fopen( path, "r" );
   char line[ 256 ];
   int i;

   if ( !fp ) {
      perror( path );
      return -1;
   }
   memset( dump, 0, sizeof *dump );
   while ( fgets( line, sizeof line, fp ) ) {
      char key[ DUMP_KEY_LEN ];
      int value;
      char *hash = strchr( line, '#' );
      if ( hash ) *hash = '\0';
      if ( sscanf( line, "%31s %d", key, &value ) != 2 ) continue;
      for ( i = 0; i < dump->nitem; i++ ) {
         if ( !strcmp( dump->item[ i ].key, key ) ) {
            dump->item[ i ].value = value;
            break;
         }
      }
      if ( i == dump->nitem ) {
         if ( dump->nitem >= DUMP_MAX_ITEMS ) {
            fprintf( stderr, "too many dump keys\n" );
            fclose( fp );
            return -1;
         }
         (void) snprintf( dump->item[ dump->nitem ].key, DUMP_KEY_LEN,
                          "%s", key );
         dump->item[ dump->nitem ].value = value;
         dump->nitem++;
      }
   }
   fclose( fp );
   return 0;
}

int dump_value( const Dump *dump, const char *key, int def ) {
   int i;
   for ( i = 0; i < dump->nitem; i++ ) {
      if ( !strcmp( dump->item[ i ].key, key ) ) return dump->item[ i ].value;
   }
   return def;
}
