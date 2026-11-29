/* verbatim from module_13100-v800.c sha256 b26d8dec4e79239b1122afea9faaaf908e30541539aedef6f910d78a704ec615 */
int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u32 *digest = (u32 *) digest_buf;

  krb5tgs_t *krb5tgs = (krb5tgs_t *) esalt_buf;

  hc_token_t token;

  memset (&token, 0, sizeof (hc_token_t));

  token.signatures_cnt    = 1;
  token.signatures_buf[0] = SIGNATURE_KRB5TGS;

  token.len[0]  = 9;
  token.attr[0] = TOKEN_ATTR_FIXED_LENGTH
                | TOKEN_ATTR_VERIFY_SIGNATURE;

  /**
   * hc
   * format 1: $krb5tgs$23$*user$realm$spn*$checksum$edata2
   * format 2: $krb5tgs$23$checksum$edata2
   *
   * jtr
   * format 3: $krb5tgs$spn:checksum$edata2
   */

  if (line_len < (int) strlen (SIGNATURE_KRB5TGS)) return (PARSER_SALT_LENGTH);

  memset (krb5tgs, 0, sizeof (krb5tgs_t));

  token.token_cnt = 4;

  // the bytes after the signature are read before they are known to be there: a line that is only
  // the signature has none of them, and the line is line_len bytes whatever follows it in the
  // caller's buffer

  if ((line_len > (token.len[0] + 2))
   && (line_buf[token.len[0]] == '2') && (line_buf[token.len[0] + 1] == '3') && (line_buf[token.len[0] + 2] == '$'))
  {
    if ((line_len > (token.len[0] + 3)) && (line_buf[token.len[0] + 3] == '*'))
    {
      const char *account_info_start = line_buf + 12; // we want the * char included

      // hc_strchr_next, not strchr: the field ends where the line ends, not at a NUL the caller
      // is not required to put there

      const int account_info_left = line_len - (int) (account_info_start + 1 - line_buf);

      const char *account_info_stop = (const char *) hc_strchr_next ((const u8 *) account_info_start + 1, account_info_left, '*');

      if (account_info_stop == NULL) return (PARSER_SEPARATOR_UNMATCHED);

      account_info_stop++; // we want the * char included
      account_info_stop++; // we want the $ char included

      const int account_info_len = account_info_stop - account_info_start;

      if (account_info_len >= (int) sizeof (krb5tgs->account_info)) return (PARSER_SALT_LENGTH);

      token.token_cnt++;

      // etype

      token.sep[1]     = '$';
      token.len[1]     = 2;
      token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // user$realm$spn

      token.len[2]     = account_info_len;
      token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH;

      // checksum

      token.sep[3]     = '$';
      token.len[3]     = 32;
      token.attr[3]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      // edata2

      token.sep[4]     = '$';
      token.len_min[4] = 64;
      token.len_max[4] = 40958;
      token.attr[4]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      krb5tgs->format = 1;
    }
    else
    {
      // etype

      token.sep[1]     = '$';
      token.len[1]     = 2;
      token.attr[1]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_DIGIT;

      // checksum

      token.sep[2]     = '$';
      token.len[2]     = 32;
      token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      // edata2

      token.sep[3]     = '$';
      token.len_min[3] = 64;
      token.len_max[3] = 40958;
      token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                       | TOKEN_ATTR_VERIFY_HEX;

      krb5tgs->format = 2;
    }
  }
  else
  {
    // spn

    token.sep[1]     = ':';
    token.len_min[1] = 0;
    token.len_max[1] = (int) sizeof (krb5tgs->account_info) - 1;
    token.attr[1]    = TOKEN_ATTR_VERIFY_LENGTH;

    // checksum

    token.sep[2]     = '$';
    token.len[2]     = 32;
    token.attr[2]    = TOKEN_ATTR_FIXED_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    // edata2

    token.sep[3]     = '$';
    token.len_min[3] = 64;
    token.len_max[3] = 40958;
    token.attr[3]    = TOKEN_ATTR_VERIFY_LENGTH
                     | TOKEN_ATTR_VERIFY_HEX;

    krb5tgs->format = 3;
  }

  const int rc_tokenizer = input_tokenizer ((const u8 *) line_buf, line_len, &token);

  if (rc_tokenizer != PARSER_OK) return (rc_tokenizer);

  const u8 *checksum_pos = NULL;
  const u8 *data_pos = NULL;

  int data_len = 0;

  if (krb5tgs->format == 1)
  {
    checksum_pos = token.buf[3];

    data_pos = token.buf[4];
    data_len = token.len[4];

    memcpy (krb5tgs->account_info, token.buf[2], token.len[2]);
  }
  else if (krb5tgs->format == 2)
  {
    checksum_pos = token.buf[2];

    data_pos = token.buf[3];
    data_len = token.len[3];

    krb5tgs->account_info[0] = 0;
  }
  else if (krb5tgs->format == 3)
  {
    checksum_pos = token.buf[2];

    data_pos = token.buf[3];
    data_len = token.len[3];

    memcpy (krb5tgs->account_info, token.buf[1], token.len[1]);
  }

  if (checksum_pos == NULL || data_pos == NULL) return (PARSER_SALT_VALUE);

  krb5tgs->checksum[0] = hex_to_u32 (checksum_pos +  0);
  krb5tgs->checksum[1] = hex_to_u32 (checksum_pos +  8);
  krb5tgs->checksum[2] = hex_to_u32 (checksum_pos + 16);
  krb5tgs->checksum[3] = hex_to_u32 (checksum_pos + 24);

  u8 *edata_ptr = (u8 *) krb5tgs->edata2;

  if (data_len & 1) return (PARSER_TOKEN_LENGTH);

  // i + 1, not i: the loop reads two characters per byte, so an odd data_len read one past the
  // token, which is the next field of the line or the caller's terminator

  for (int i = 0; (i + 1) < data_len; i += 2)
  {
    const u8 p0 = data_pos[i + 0];
    const u8 p1 = data_pos[i + 1];

    *edata_ptr++ = hex_convert (p1) << 0
                 | hex_convert (p0) << 4;
  }

  krb5tgs->edata2_len = data_len / 2;

  /* this is needed for hmac_md5 */
  *edata_ptr++ = 0x80;

  salt->salt_buf[0] = krb5tgs->checksum[0];
  salt->salt_buf[1] = krb5tgs->checksum[1];
  salt->salt_buf[2] = krb5tgs->checksum[2];
  salt->salt_buf[3] = krb5tgs->checksum[3];

  salt->salt_len = 16;

  digest[0] = krb5tgs->checksum[0];
  digest[1] = krb5tgs->checksum[1];
  digest[2] = krb5tgs->checksum[2];
  digest[3] = krb5tgs->checksum[3];

  return (PARSER_OK);
}

