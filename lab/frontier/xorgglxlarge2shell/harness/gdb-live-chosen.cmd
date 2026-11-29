set pagination off
set confirm off
directory /home/mesh-home/mishe-tauftauf2shell/lab/frontier/xorgglxlarge2shell/src-full-24/glx
break glxcmds.c:2207
commands
 silent
 printf "LIVE_MEMCPY_DST=%p BYTES=%d\n", glxc->largeCmdBuf, (int)dataBytes
 x/16bx glxc->largeCmdBuf
 x/16bx glxc->largeCmdBuf+12
 printf "OFFSET_4095=%02x\n", *(unsigned char *)(glxc->largeCmdBuf + 4095)
 continue
end
run
