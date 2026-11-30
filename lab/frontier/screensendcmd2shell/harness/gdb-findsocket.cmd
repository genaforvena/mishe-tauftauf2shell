set pagination off
set confirm off
break socket.c:199
run -X echo hi
printf "SDIRLEN=%d SOCKETPATH_LEN=%lu NAMELEN=%lu\n", sdirlen, (unsigned long)strlen(SocketPath), (unsigned long)strlen(name)
printf "BYTES 4096,4097,4098,4100,4110,4120,4140,4150,4155,4156: %#x %#x %#x %#x %#x %#x %#x %#x %#x %#x\n", SocketPath[4096], SocketPath[4097], SocketPath[4098], SocketPath[4100], SocketPath[4110], SocketPath[4120], SocketPath[4140], SocketPath[4150], SocketPath[4155], SocketPath[4156]
printf "NEIGHBOR 0,16,64,200,239,240: %#x %#x %#x %#x %#x %#x\n", attach_tty_name_in_ns[0], attach_tty_name_in_ns[16], attach_tty_name_in_ns[64], attach_tty_name_in_ns[200], attach_tty_name_in_ns[239], attach_tty_name_in_ns[240]
quit
