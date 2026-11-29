/* Local driver: reads one Kerberos hash line and invokes the verbatim
 * pinned module_hash_decode from either v7.1.2 or the fixed v8.0.0 file.
 * The esalt object is heap allocated so ASan reports the real overflow. */
#include "shim.h"

#ifdef POISON_FIELD
/* ASan does not model intra-object overflows by default. Poison everything
 * after the 2048-byte account_info field immediately after the upstream
 * function zeroes the struct, so the sink's memcpy is checked at the field
 * boundary the advisory names. Local instrumentation only; pinned slices
 * are unchanged. */
#include <sanitizer/asan_interface.h>

static int poison_pending = 0;

void *memset (void *s, int c, size_t n)
{
  unsigned char *p = (unsigned char *) s;

  for (size_t i = 0; i < n; i++) p[i] = (unsigned char) c;

  if (poison_pending && n == sizeof (krb5tgs_t))
  {
    const size_t field = sizeof (((krb5tgs_t *) 0)->account_info);
    const size_t legit = sizeof (((krb5tgs_t *) 0)->checksum) + 32 + 1;

    /* The parser itself writes checksum (16), 32 edata2 bytes and one
     * 0x80 terminator; only bytes beyond those are poisoned. */
    __asan_poison_memory_region (p + field + legit,
                                 sizeof (((krb5tgs_t *) 0)->edata2) - 33);
    poison_pending = 0;
  }

  return s;
}
#endif
static void show_bytes (const krb5tgs_t *e, int offset)
{
  const u8 *p = (const u8 *) e + offset;

  printf ("OFF_%d=%02x%02x%02x%02x%02x%02x%02x%02x\n", offset,
          p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
}

int main (int argc, char **argv)
{
  if (argc != 2)
  {
    fprintf (stderr, "usage: driver HASHFILE\n");
    return 2;
  }

  FILE *fp = fopen (argv[1], "rb");
  if (fp == NULL) return 2;

  static char line[65536];
  size_t len = fread (line, 1, sizeof (line) - 1, fp);
  fclose (fp);

  while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
  line[len] = 0;

  krb5tgs_t *esalt = (krb5tgs_t *) calloc (1, sizeof (krb5tgs_t));
  salt_t salt;
  memset (&salt, 0, sizeof (salt));
  u32 digest[4] = { 0, 0, 0, 0 };

#ifdef POISON_FIELD
  poison_pending = 1;
#endif
  const int rc = module_hash_decode (NULL, digest, &salt, esalt, NULL, NULL,
                                     line, (int) len);

  printf ("RC=%d SALT_LEN=%u FORMAT=%u EDATA_LEN=%u\n",
          rc, salt.salt_len, esalt->format, esalt->edata2_len);

  /* Past account_info[2048]: chosen bytes survive after the parser's own
   * checksum/edata writes, which occupy offsets 2048..2096. */
#ifdef POISON_FIELD
  __asan_unpoison_memory_region (
      (unsigned char *) esalt + sizeof (((krb5tgs_t *) 0)->account_info) + 16 + 32 + 1,
      sizeof (((krb5tgs_t *) 0)->edata2) - 33);
#endif
  show_bytes (esalt, 2100);
  show_bytes (esalt, 2200);
  show_bytes (esalt, 2500);
  show_bytes (esalt, 2992);

  free (esalt);
  return (rc == PARSER_OK) ? 0 : 1;
}
