#ifndef SGI_H
#define SGI_H

#define SGI_MAGIC       0x01DA
#define STORAGE_VERBATIM 0
#define STORAGE_RLE      1
#define CMAP_NORMAL      0

/* Field order and widths match SGI 1.00 and the pinned readHeader() reads. */
typedef struct {
    short magic;
    unsigned char storage;
    unsigned char bpc;
    short dimension;
    short xsize;
    short ysize;
    short zsize;
    long pixmin;
    long pixmax;
    char dummy1[4];
    char name[80];
    long colormap;
    char dummy2[404];
} Header;
#endif
