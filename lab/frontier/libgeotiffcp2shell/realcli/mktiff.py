"""Minimal little-endian TIFF writer for the real-CLI geometry sweep.

Throwaway provisioning for the lab only: it builds small uncompressed tiled
TIFFs whose TileWidth/TileLength may disagree with ImageWidth/ImageLength.
All bytes come from the local `fill` argument; no network or service.
"""
import struct, sys

def build(path, width, height, tw, th, spp=1, bps=8, planar=1, fill=0x51):
    tilebytes = ((tw * bps + 7) // 8) * th
    nplanes = spp if planar == 2 else 1
    ntiles = ((width + tw - 1) // tw) * ((height + th - 1) // th)
    nvalues = nplanes * ntiles
    tags = [
        (256, 4, 1, width), (257, 4, 1, height), (258, 3, 1, bps),
        (259, 3, 1, 1), (262, 3, 1, 1), (277, 3, 1, spp),
        (284, 3, 1, planar), (322, 4, 1, tw), (323, 4, 1, th),
    ]
    tags_off = 10
    values_off = tags_off + 12 * (len(tags) + 2) + 4
    tile_off = values_off + 8 * nvalues
    tags += [
        (324, 4, nvalues, [tile_off + i * tilebytes for i in range(nvalues)]),
        (325, 4, nvalues, [tilebytes] * nvalues),
    ]
    out = bytearray(b'II*\x00' + struct.pack('<I', 8))
    out += struct.pack('<H', len(tags))
    entries, data = [], b''
    for (t, typ, count, value) in tags:
        if isinstance(value, list):
            entries.append(struct.pack('<HHI', t, typ, count) + struct.pack('<I', values_off + len(data)))
            data += b''.join(struct.pack('<I', v) for v in value)
        else:
            valblob = struct.pack('<HH', value, 0) if typ == 3 and count == 1 else struct.pack('<I', value)
            entries.append(struct.pack('<HHI', t, typ, count) + valblob[:4])
    out += b''.join(entries) + struct.pack('<I', 0) + data
    assert len(out) == tile_off, (len(out), tile_off)
    out += bytes([fill]) * (tilebytes * nvalues)
    with open(path, 'wb') as f:
        f.write(out)
    return tile_off, tilebytes * nvalues

if __name__ == '__main__':
    print(build(sys.argv[1], *[int(x) for x in sys.argv[2:]]))
