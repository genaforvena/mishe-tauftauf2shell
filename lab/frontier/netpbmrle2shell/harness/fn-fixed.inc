static TabEntry *
readTable(FILE *       const ifP,
          unsigned int const tablen) {
/*----------------------------------------------------------------------------
   Read the offset table from the current position in file *ifP.  It is
   'tablen' entries long.

   Return a pointer to the table in newly malloced memory.
-----------------------------------------------------------------------------*/
    TabEntry * table;
    unsigned int i;

    MALLOCARRAY_NOFAIL(table, tablen);

    for (i = 0; i < tablen; ++i)
        table[i].start = getBigLong(ifP);
    for (i = 0; i < tablen; ++i)
        table[i].length = getBigLong(ifP);

    return table;
}



static void
rleDecompress(ScanElem * const srcStart,
              int        const srcleftStart,
              ScanElem * const destStart,
              int        const destleftStart) {

    ScanElem * src;
    int srcleft;
    ScanElem * dest;
    int destleft;

    for (src = srcStart,
             srcleft = srcleftStart,
             dest = destStart,
             destleft = destleftStart;
         srcleft; ) {

        unsigned char const el = (unsigned char)(*src++ & 0xff);
        unsigned int const count = (unsigned int)(el & 0x7f);

        --srcleft;

        if (count == 0)
            return;
        if (destleft < count)
            pm_error("RLE error: too much input data "
                     "(space left %d, need %d)", destleft, count);
        destleft -= count;
        if (el & 0x80) {
            unsigned int i;
            if (srcleft < count)
                pm_error("RLE error: not enough data for literal run "
                         "(data left %d, need %d)", srcleft, count);
            srcleft -= count;
            for (i = 0; i < count; ++i)
                *dest++ = *src++;
        } else {
            unsigned int i;
            if (srcleft == 0)
                pm_error("RLE error: not enough data for replicate run");
            for (i = 0; i < count; ++i)
                *dest++ = *src;
            ++src;
            --srcleft;
        }
    }
    pm_error("RLE error: no terminating 0-byte");
}



static void
readLineViaTableEntry(TabEntry     const tableEntry,
                      FILE *       const ifP,
                      unsigned int const bpc,
                      ScanLine     const imageLine,
                      unsigned int const maxLineSize) {
/*----------------------------------------------------------------------------
   Read the line from file *ifP described by RLE offset table entry
   'tableEntry'.

   Read it, decompressed, into *imageLine, but fail if it more than
   'maxLineSize' bytes.
-----------------------------------------------------------------------------*/
    pm_filepos const offset = (pm_filepos) tableEntry.start;
    long const length = bpc == 2 ? tableEntry.length / 2 : tableEntry.length;

    ScanElem * compressedLine;

    MALLOCARRAY(compressedLine, length);

    if (!compressedLine) {
        pm_error("Can't get memory for a buffer of %ld "
                 "scan elements", length);
    }

    unsigned int i;

    /* Note: (offset < currentPosition) can happen */

    pm_seek2(ifP, &offset, sizeof(offset));

    for (i = 0; i < length; ++i) {
        if (bpc == 1)
            compressedLine[i] = getByteAsShort(ifP);
        else
            compressedLine[i] = getBigShort(ifP);
    }
    rleDecompress(compressedLine, length, imageLine, maxLineSize);

    free(compressedLine);
}



static ScanLine *
readChannels(FILE *       const ifP,
             Header *     const head,
             TabEntry *   const table,
             bool         const outChannelSpec,
             unsigned int const outChannel) {

    ScanLine * image;
    unsigned int channel;
    unsigned int maxchannel;

    if (outChannelSpec) {
        maxchannel = outChannel + 1;
        MALLOCARRAY_NOFAIL(image, head->ysize);
    } else if (head->zsize <= 2) {
        maxchannel = 1;
        MALLOCARRAY_NOFAIL(image, head->ysize);
    } else {
        maxchannel = 3;
        MALLOCARRAY_NOFAIL(image, head->ysize * maxchannel);
    }

    for (channel = 0; channel < maxchannel; ++channel) {
        unsigned int row;
        for (row = 0; row < head->ysize; ++row) {
            unsigned int      const sgiIndex = channel * head->ysize + row;
            unsigned long int const iindex   = outChannelSpec ? row : sgiIndex;

            if (!outChannelSpec || outChannel == channel)
                MALLOCARRAY_NOFAIL(image[iindex], head->xsize);

            if (table) {
                if (!outChannelSpec || channel >= outChannel) {
                    readLineViaTableEntry(table[sgiIndex], ifP,
                                          (unsigned char)head->bpc,
                                          image[iindex], head->xsize);
                }
            } else {
                unsigned int i;
                for (i = 0; i < head->xsize; ++i) {
                    ScanElem p;
                    if (head->bpc == 1)
                        p = getByteAsShort(ifP);
                    else
                        p = getBigShort(ifP);

                    if (!outChannelSpec || outChannel == channel)
                        image[iindex][i] = p;
                }
            }
        }
    }
    return image;
}



