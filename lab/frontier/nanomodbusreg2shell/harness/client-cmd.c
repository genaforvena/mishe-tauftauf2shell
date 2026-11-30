/* Command-sink variant of client-wire.c for the bounded W383 experiment.
 * Same pinned library, same unmodified Linux platform transport, same
 * small read_two() frame and same wire-controlled saved-RIP slot. The only
 * change is the chosen control-flow destination: instead of writing a
 * label, it executes a lab-chosen benign command (touch of a unique path
 * supplied in NMBS_CMD_PATH) via execl, producing an observable file side
 * effect. The destination address is compiled in and located with nm -n
 * at replay time; it is NOT derived from wire bytes or a disclosure.
 */
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>

#include "nanomodbus.h"
#include "platform.h"

static void benign_cmd(void) {
    const char* path = getenv("NMBS_CMD_PATH");
    if (!path)
        _exit(3);
    execl("/usr/bin/touch", "touch", path, (char*)NULL);
    _exit(4);
}

static void read_two(nmbs_t* nmbs) {
    uint16_t regs[2] = {0, 0};
    nmbs_error err = nmbs_read_holding_registers(nmbs, 26, 2, regs);
    printf("READ_RC %d REG0 %04x REG1 %04x\n", err, regs[0], regs[1]);
}

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: client-cmd [address] [port]\n");
        return 2;
    }
    void* conn = connect_tcp(argv[1], argv[2]);
    if (!conn) {
        fprintf(stderr, "Error connecting to server\n");
        return 2;
    }
    nmbs_platform_conf pc;
    nmbs_platform_conf_create(&pc);
    pc.transport = NMBS_TRANSPORT_TCP;
    pc.read = read_fd_linux;
    pc.write = write_fd_linux;
    pc.arg = conn;

    nmbs_t nmbs;
    nmbs_error err = nmbs_client_create(&nmbs, &pc);
    if (err != NMBS_ERROR_NONE) {
        fprintf(stderr, "Error creating client\n");
        return 2;
    }
    nmbs_set_read_timeout(&nmbs, 1000);
    read_two(&nmbs);
    disconnect(conn);
    return 0;
}
