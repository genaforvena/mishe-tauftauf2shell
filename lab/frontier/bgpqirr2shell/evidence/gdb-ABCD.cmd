set pagination off
set confirm off
break expander.c:754
run -h 127.0.0.1:54621 -S TEST AS-W382
tbreak *($pc + 0x35)
continue
printf "RECVPTR=%p\n", recvbuffer
x/48xb recvbuffer
bt 3
quit
