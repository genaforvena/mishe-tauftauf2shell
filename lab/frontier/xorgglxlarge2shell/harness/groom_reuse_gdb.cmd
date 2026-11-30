set pagination off
set confirm off
break __glXDisp_RenderLarge
commands
 silent
 printf "ENTER bytes=%d length=%d number=%d total=%d\n", req->dataBytes, req->length, req->requestNumber, req->requestTotal
 continue
end
break glxcmds.c:2125
commands
 silent
 printf "STATE sofar=%d total=%d bufsize=%d bytes=%d number=%d reqtotal=%d\n", glxc->largeCmdRequestsSoFar, glxc->largeCmdRequestsTotal, glxc->largeCmdBufSize, req->dataBytes, req->requestNumber, req->requestTotal
 continue
end
directory /home/mesh-home/mishe-tauftauf2shell/lab/frontier/xorgglxlarge2shell/src-full-24/glx
break glxcmds.c:2205
commands
 silent
 printf "PRE_DST=%p PRE_CHUNKSIZE=%#lx PRE_NEXTWORD=%#lx NEXT2=%#lx BYTES=%d\n", glxc->largeCmdBuf, *(unsigned long *)((char *)glxc->largeCmdBuf - 8), *(unsigned long *)((char *)glxc->largeCmdBuf + 24), *(unsigned long *)((char *)glxc->largeCmdBuf + 32), (int)dataBytes
 if dataBytes == 4096
  x/512gx glxc->largeCmdBuf
 end
 continue
end
break glxcmds.c:2207
commands
 silent
 printf "POST_DST=%p POST_CHUNKSIZE=%#lx POST_NEXTWORD=%#lx NEXT2=%#lx BYTES=%d\n", glxc->largeCmdBuf, *(unsigned long *)((char *)glxc->largeCmdBuf - 8), *(unsigned long *)((char *)glxc->largeCmdBuf + 24), *(unsigned long *)((char *)glxc->largeCmdBuf + 32), (int)dataBytes
 if dataBytes == 4096
  x/48gx glxc->largeCmdBuf - 16
 end
 continue
end
run
