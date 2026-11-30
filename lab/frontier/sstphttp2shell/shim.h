/* Minimal shim supplying only the declarations the pinned verbatim function
 * needs. Struct layouts are copied from pinned src/sstp-buff.h and
 * include/sstp-common.h; no sink code is retyped here. */
#ifndef SSTP_SHIM_H
#define SSTP_SHIM_H

#include <errno.h>

typedef enum { SSTP_FAIL = -1, SSTP_OKAY = 0 } status_t;

typedef struct { char name[32]; char value[128]; } http_header_st;

typedef struct { int len, max, off; char data[0]; } sstp_buff_st;

#endif
