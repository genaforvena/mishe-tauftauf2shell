/* verbatim from bitops-v712.c sha256 c9cbc22c96419b93995dfe1ba681a5c994669fac00bce2500b4bd2462d256004 */
u32 byte_swap_32 (const u32 n)
{
  #if defined (_MSC_VER)
  return _byteswap_ulong (n);
  #elif defined (__clang__) || defined (__GNUC__)
  return __builtin_bswap32 (n);
  #else
  return (n & 0xff000000) >> 24
       | (n & 0x00ff0000) >>  8
       | (n & 0x0000ff00) <<  8
       | (n & 0x000000ff) << 24;
  #endif
}

