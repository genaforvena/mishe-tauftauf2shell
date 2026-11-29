/* Local shim types for the verbatim pinned-function harness.
 * Values are copied from hashcat v7.1.2 include/types.h; the parser and
 * module functions themselves are byte-identical upstream slices. */
#ifndef HCSHIM_H
#define HCSHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define MAYBE_UNUSED

#define MAX_TOKENS 128
#define MAX_SIGNATURES 16

typedef int hashconfig_t;
typedef int hashinfo_t;
typedef int user_options_t;
typedef int user_options_extra_t;
typedef int hc_device_param_t;
typedef int hashes_t;

typedef struct salt_t
{
  u32 salt_buf[64];
  u32 salt_len;
} salt_t;

typedef struct hc_token
{
  int token_cnt;
  int signatures_cnt;
  const char *signatures_buf[MAX_SIGNATURES];
  int sep[MAX_TOKENS];
  const u8 *buf[MAX_TOKENS];
  int len[MAX_TOKENS];
  int len_min[MAX_TOKENS];
  int len_max[MAX_TOKENS];
  int attr[MAX_TOKENS];
  const u8 *opt_buf;
  int opt_len;
} hc_token_t;

enum
{
  PARSER_OK = 0,
  PARSER_COMMENT = -1,
  PARSER_GLOBAL_ZERO = -2,
  PARSER_GLOBAL_LENGTH = -3,
  PARSER_HASH_LENGTH = -4,
  PARSER_HASH_VALUE = -5,
  PARSER_SALT_LENGTH = -6,
  PARSER_SALT_VALUE = -7,
  PARSER_SALT_ITERATION = -8,
  PARSER_SEPARATOR_UNMATCHED = -9,
  PARSER_SIGNATURE_UNMATCHED = -10,
  PARSER_HCCAPX_FILE_SIZE = -11,
  PARSER_HCCAPX_EAPOL_LEN = -12,
  PARSER_PSAFE2_FILE_SIZE = -13,
  PARSER_PSAFE3_FILE_SIZE = -14,
  PARSER_TC_FILE_SIZE = -15,
  PARSER_VC_FILE_SIZE = -16,
  PARSER_SIP_AUTH_DIRECTIVE = -17,
  PARSER_HASH_FILE = -18,
  PARSER_HASH_ENCODING = -19,
  PARSER_SALT_ENCODING = -20,
  PARSER_LUKS_FILE_SIZE = -21,
  PARSER_LUKS_MAGIC = -22,
  PARSER_LUKS_VERSION = -23,
  PARSER_LUKS_CIPHER_TYPE = -24,
  PARSER_LUKS_CIPHER_MODE = -25,
  PARSER_LUKS_HASH_TYPE = -26,
  PARSER_LUKS_KEY_SIZE = -27,
  PARSER_LUKS_KEY_DISABLED = -28,
  PARSER_LUKS_KEY_STRIPES = -29,
  PARSER_LUKS_HASH_CIPHER = -30,
  PARSER_HCCAPX_SIGNATURE = -31,
  PARSER_HCCAPX_VERSION = -32,
  PARSER_HCCAPX_MESSAGE_PAIR = -33,
  PARSER_TOKEN_ENCODING = -34,
  PARSER_TOKEN_LENGTH = -35,
  PARSER_INSUFFICIENT_ENTROPY = -36,
  PARSER_PKZIP_CT_UNMATCHED = -37,
  PARSER_KEY_SIZE = -38,
  PARSER_BLOCK_SIZE = -39,
  PARSER_CIPHER = -40,
  PARSER_FILE_SIZE = -41,
  PARSER_IV_LENGTH = -42,
  PARSER_CT_LENGTH = -43,
  PARSER_PT_LENGTH = -44,
  PARSER_PT_OFFSET = -45,
  PARSER_CRYPTOAPI_KERNELTYPE = -46,
  PARSER_CRYPTOAPI_KEYSIZE = -47
};

enum
{
  TOKEN_ATTR_FIXED_LENGTH = 1 << 0,
  TOKEN_ATTR_SEPARATOR_FARTHEST = 1 << 1,
  TOKEN_ATTR_OPTIONAL_ROUNDS = 1 << 2,
  TOKEN_ATTR_VERIFY_SIGNATURE = 1 << 3,
  TOKEN_ATTR_VERIFY_LENGTH = 1 << 4,
  TOKEN_ATTR_VERIFY_DIGIT = 1 << 5,
  TOKEN_ATTR_VERIFY_FLOAT = 1 << 6,
  TOKEN_ATTR_VERIFY_HEX = 1 << 7,
  TOKEN_ATTR_VERIFY_BASE64A = 1 << 8,
  TOKEN_ATTR_VERIFY_BASE64B = 1 << 9,
  TOKEN_ATTR_VERIFY_BASE64C = 1 << 10,
  TOKEN_ATTR_VERIFY_BASE58 = 1 << 11,
  TOKEN_ATTR_VERIFY_BECH32 = 1 << 12
};

/* Unused upstream attributes: the pinned decode path never sets them.
 * These definitions only satisfy the linker for the extracted parser. */
static int rounds_count_length (const char *input_buf, const int input_len)
{ (void) input_buf; return input_len; }

static const u8 *hc_strchr_last (const u8 *input_buf, const int input_len, const u8 separator)
{ (void) input_buf; (void) input_len; (void) separator; return NULL; }

static int hc_asprintf (char **strp, const char *fmt, ...)
{ (void) strp; (void) fmt; return -1; }

static bool is_valid_float_string (const u8 *s, const size_t len)
{ (void) s; (void) len; return true; }

static bool is_valid_base64a_string (const u8 *s, const size_t len)
{ (void) s; (void) len; return true; }

static bool is_valid_base64b_string (const u8 *s, const size_t len)
{ (void) s; (void) len; return true; }

static bool is_valid_base64c_string (const u8 *s, const size_t len)
{ (void) s; (void) len; return true; }

static bool is_valid_base58_string (const u8 *s, const size_t len)
{ (void) s; (void) len; return true; }

static bool is_valid_bech32_string (const u8 *s, const size_t len)
{ (void) s; (void) len; return true; }

/* Verbatim upstream helpers (extracted into these include files). */
#include "bitops.inc"
#include "convert.inc"
#include "tokenizer.inc"
#include "struct.inc"

#ifdef USE_FIXED
#include "slice_fixed.inc"
#else
#include "slice_vuln.inc"
#endif

#endif
