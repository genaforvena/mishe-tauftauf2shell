// Control experiment (W312): replay the exact CabHandler.cpp call ordering
// against the verbatim pinned LZX decoder. Calls only the public API.
// argv: <marker> <stalePosHex> <order: harness|consumer>
//   harness  : Set_KeepHistory(true) stays true across the window shrink
//              (frontier harness ordering) -> expected ASan fault on vuln pin.
//   consumer : CabHandler.cpp:1035 sets the new window, then :1206 calls
//              Set_KeepHistory(false) before the first block of the new folder
//              -> decoder :1448 resets _pos -> expected ASan clean.
#include "StdAfx.h"
#include "LzxDecoder.h"
#include <stdio.h>
#include <string.h>
#include <vector>
#include <stdlib.h>

using namespace NCompress::NLzx;

static void PutBits(unsigned char *dst, unsigned bitPos, unsigned value, unsigned numBits)
{
  for (unsigned i = 0; i < numBits; i++)
  {
    const unsigned p = bitPos + i, w = p >> 4, q = p & 15;
    dst[2 * w + 1 - (q >> 3)] |= (unsigned char)(((value >> (numBits - 1 - i)) & 1) << (7 - (q & 7)));
  }
}

static void PutBlockHeader(unsigned char *dst, UInt32 size)
{
  PutBits(dst, 0, 3, 3);
  PutBits(dst, 3, size >> 8, 16);
  PutBits(dst, 19, size & 0xff, 8);
}

int main(int argc, char **argv)
{
  const UInt32 growBits = 21, shrinkBits = 15;
  const UInt32 stalePos = argc > 2 ? (UInt32)strtoul(argv[2], NULL, 0) : 0x14A420u;
  const UInt32 replayOut = 4096;
  const unsigned char marker = argc > 1 ? (unsigned char)atoi(argv[1]) : 0x41;
  const bool consumerOrder = argc > 3 && strcmp(argv[3], "consumer") == 0;

  std::vector<unsigned char> first(16 + stalePos, 0);
  PutBlockHeader(first.data(), stalePos);
  for (unsigned i = 0; i < 3; i++) first[4 + i * 4] = 1;
  memset(first.data() + 16, marker, stalePos);
  const size_t n1 = first.size();

  CDecoder dec;
  dec._pos = 0;
  dec.Set_KeepHistory(true);
  HRESULT r0 = dec.Set_DictBits_and_Alloc(growBits);
  HRESULT r1 = dec.Code_WithExceedReadWrite(first.data(), n1, stalePos);
  printf("PHASE1 set=0x%x decode=0x%x pos=%u winSize=%u\n",
      (unsigned)r0, (unsigned)r1, dec._pos, dec._winSize);
  fflush(stdout);

  // CabHandler.cpp:1035 sets the window for the new folder. At this instant
  // the decoder still has _keepHistory == true from the prior folder's last
  // block, and stales _pos. No decode happens before :1206.
  HRESULT r2 = dec.Set_DictBits_and_Alloc(shrinkBits);
  printf("PHASE2 set=0x%x pos=%u winSize=%u keep=%d\n",
      (unsigned)r2, dec._pos, dec._winSize, (int)dec._pos /* placeholder */);
  fflush(stdout);
  if (r2 != S_OK) return 3;

  if (consumerOrder)
  {
    // CabHandler.cpp:1059 re-declares keepHistory=false for the new folder,
    // and :1206 applies it before the first Code_WithExceedReadWrite call.
    dec.Set_KeepHistory(false);
    printf("PHASE2b Set_KeepHistory(false) applied (CabHandler.cpp:1206)\n");
    fflush(stdout);
  }

  first.resize(n1 + 16 + replayOut, 0);
  unsigned char *h = first.data() + n1 - 2;
  memset(h, 0, 4);
  PutBlockHeader(h, replayOut);
  for (unsigned i = 0; i < 3; i++) h[4 + i * 4] = 1;
  memset(h + 16, marker, replayOut);

  HRESULT r3 = dec.Code_WithExceedReadWrite(h, 4114, replayOut);
  printf("PHASE3 decode=0x%x pos=%u winSize=%u marker=%02x order=%s\n",
      (unsigned)r3, dec._pos, dec._winSize, marker,
      consumerOrder ? "consumer" : "harness");
  return 0;
}
