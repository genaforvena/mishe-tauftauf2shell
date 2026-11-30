set pagination off
set confirm off
directory /home/mesh-home/mishe-tauftauf2shell/lab/frontier/xorgglxlarge2shell/src-full-24/glx
break glxcmds.c:2205
commands
 silent
 printf "PRE_DST=%p PRE_CHUNKSIZE=%#lx PRE_TOPSIZE=%#lx BYTES=%d\n", glxc->largeCmdBuf, *(unsigned long *)((char *)glxc->largeCmdBuf - 8), *(unsigned long *)((char *)glxc->largeCmdBuf + 24), (int)dataBytes
 continue
end
break glxcmds.c:2207
commands
 silent
 printf "POST_DST=%p POST_CHUNKSIZE=%#lx POST_TOPSIZE=%#lx BYTES=%d\n", glxc->largeCmdBuf, *(unsigned long *)((char *)glxc->largeCmdBuf - 8), *(unsigned long *)((char *)glxc->largeCmdBuf + 24), (int)dataBytes
 x/4gx glxc->largeCmdBuf - 16
 x/4gx glxc->largeCmdBuf + 16
 continue
end
run
