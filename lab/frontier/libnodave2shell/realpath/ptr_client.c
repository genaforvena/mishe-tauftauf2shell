/* Real libnodave 0.8.5 connection path; no library source is modified.
 * Prints the live daveConnection fields after the wire-driven read.
 */
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "nodave.h"
#include "openSocket.h"


/* Fixed-address marker in a non-PIE build; its address is supplied to the
 * loopback endpoint so the wire bytes can point _resultPointer at it. */
const unsigned char marker_bytes[4] = { 0x5a, 0xa5, 0x11, 0xee };
static size_t msg_off(size_t field) { return field - offsetof(daveConnection, msgIn); }

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[1]));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { perror("connect"); return 2; }

    _daveOSserialType fds;
    fds.rfd = fds.wfd = fd;
    daveInterface *di = daveNewInterface(fds, "IF1", 0, daveProtoISOTCP, daveSpeed187k);
    di->timeout = 200000;
    daveConnection *dc = daveNewConnection(di, 2, 0, 2);

    printf("CLIENT_START dc=%p sizeof=%zu msgIn_off=%zu msgOut_off=%zu "
           "resultPtr_off=%zu PDUstartI_off=%zu hook_off=%zu cache_off=%zu\n",
           (void *)dc, sizeof(*dc), offsetof(daveConnection, msgIn),
           msg_off(offsetof(daveConnection, msgOut)),
           msg_off(offsetof(daveConnection, _resultPointer)),
           msg_off(offsetof(daveConnection, PDUstartI)),
           msg_off(offsetof(daveConnection, hook)),
           msg_off(offsetof(daveConnection, cache)));

    int res = daveConnectPLC(dc);
    printf("CLIENT_CONNECT_RES=%d\n", res);

    printf("CLIENT_FIELDS resultPointer=%p _resultPointer=%p "
           "PDUstartO=%d PDUstartI=%d rack=%d slot=%d hook=%p cache=%p "
           "TPDUsize=%d routing=%d\n",
           dc->resultPointer, dc->_resultPointer, dc->PDUstartO, dc->PDUstartI,
           dc->rack, dc->slot, dc->hook, dc->cache, dc->TPDUsize, dc->routing);

    /* Position pattern: msgIn[4+i] == (i+1)&0xff. Sweep the in-object
     * portion (through the end of the calloc'd daveConnection) separately
     * from bytes that land past the allocation. */
    size_t total = argc > 2 ? (size_t)strtoul(argv[2], NULL, 0) : 8192;
    size_t in_end = sizeof(*dc) - offsetof(daveConnection, msgIn);
    if (total > 8192) total = 8192;
    for (int pass = 0; pass < 2; pass++) {
        size_t lo = pass == 0 ? 2048 : in_end;
        size_t hi = pass == 0 ? (total < in_end ? total : in_end) : total;
        int wrong = 0, first_wrong = -1, nonzero = 0;
        for (size_t k = lo; k < hi; k++) {
            unsigned char expected = (unsigned char)((k - 3) & 0xff);
            if (dc->msgIn[k] != 0) nonzero++;
            if (dc->msgIn[k] != expected) {
                wrong++;
                if (first_wrong < 0) first_wrong = (int)k;
            }
        }
        printf("CLIENT_SWEEP %s first_off=%zu last_off=%zu wrong=%d nonzero=%d first_wrong=%d\n",
               pass == 0 ? "IN_OBJECT" : "PAST_OBJECT", lo, hi > 0 ? hi - 1 : 0,
               wrong, nonzero, first_wrong);
    }

    const unsigned char *rp = (const unsigned char *)&dc->_resultPointer;
    printf("CLIENT_PTR_BYTES");
    for (int i = 0; i < 8; i++) printf(" %02x", rp[i]);
    printf("\nCLIENT_PTR_EXPECTED");
    for (int i = 0; i < 8; i++)
        printf(" %02x", (unsigned char)((msg_off(offsetof(daveConnection, _resultPointer)) + i - 3) & 0xff));
    printf("\n");
    printf("CLIENT_MARKER_ADDR=%p CLIENT_DEREF_U16=%d CLIENT_DEREF_U8=%d\n",
           (void *)marker_bytes, daveGetU16At(dc, 0), daveGetU8At(dc, 0));
    close(fd);
    return 0;
}
