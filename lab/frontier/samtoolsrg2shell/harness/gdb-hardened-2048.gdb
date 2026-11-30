set pagination off
set confirm off
set environment LD_LIBRARY_PATH work-hard/htslib-hard/lib
break bam_plcmd.c:1299
run mpileup -G inputs/rg-2048.bin
printf "BUF_ADDRESS=%p\n", &buf
x/32bx buf+1024
printf "RSP=%p RBP=%p\n", $rsp, $rbp
printf "HASH_LOCAL_PTR rsp+0x68=%p\n", $rsp+0x68
x/gx $rsp+0x68
p mplp.rghash
x/8gx mplp.rghash
info frame
bt 8
continue
