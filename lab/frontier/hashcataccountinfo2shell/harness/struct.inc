/* verbatim struct and signature from module_13100-v712.c */
typedef struct krb5tgs
{
  u32 account_info[512];
  u32 checksum[4];
  u32 edata2[5120];
  u32 edata2_len;
  u32 format;

} krb5tgs_t;
static const char *SIGNATURE_KRB5TGS = "$krb5tgs$";
