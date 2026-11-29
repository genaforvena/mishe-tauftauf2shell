int DECL2 _daveTimedRecv(daveInterface * di, uc *b, int len){
    fd_set FDS;
    struct timeval t;
    FD_ZERO(&FDS);
#ifdef BCCWIN
    FD_SET((SOCKET)(di->fd.rfd), &FDS);
#endif
#ifdef LINUX
    FD_SET(di->fd.rfd, &FDS);
#endif
    t.tv_sec = di->timeout / 1000000;
    t.tv_usec = di->timeout % 1000000;
#ifdef BCCWIN
    if (select(1, &FDS, NULL, NULL, &t) <= 0) {
        if (daveDebug & daveDebugByte) LOG1("timeout in TCP read.\n");
	    return 0;
    } else {
	return recv((SOCKET)(di->fd.rfd), b, len, 0);
    }
#endif

#ifdef LINUX
    if (select(di->fd.rfd+1, &FDS, NULL, NULL, &t) <= 0) {
        if (daveDebug & daveDebugByte) LOG1("timeout in TCP read.\n");
	    return 0;
    } else {
	return read(di->fd.rfd, b, len);
    }
#endif
}
int DECL2 _daveReadISOPacket(daveInterface * di,uc *b) {
	int res,i,length, follow;
	uc lhdr[7];
	i=_daveTimedRecv(di, b, 4);
	if (i<0) return 0;
	res=i;
        if (res<4) {
	    if (daveDebug & daveDebugByte) {
		LOG2("res %d ",res);
		_daveDump("readISOpacket: short packet", b, res);
	    }
	    return (0); /* short packet */
	}
	length=b[3]+0x100*b[2];
	if (length<4 || length>daveMaxRawLen) return 0; /* local guard, not upstream */
	i=_daveTimedRecv(di, b+4, length-4);
	res+=i;
	if (daveDebug & daveDebugByte) {
	    LOG3("readISOpacket: %d bytes read, %d needed\n",res, length);
	    _daveDump("readISOpacket: packet", b, res);
	}
	follow=((b[5]==0xf0)&& ((b[6] & 0x80)==0) );
	while (follow) {
	    if (daveDebug & daveDebugByte) {
		LOG2("readISOpacket: more data follows %d\n",b[6]);
	    }
	    i=_daveTimedRecv(di, lhdr, 7);
	    length=lhdr[3]+0x100*lhdr[2];
	    if (daveDebug & daveDebugByte) {
		_daveDump("readISOpacket: follow %d %d", lhdr, i);
	    }
	    i=_daveTimedRecv(di, b+res, length-7);
	    if (daveDebug & daveDebugByte) {
		_daveDump("readISOpacket: follow %d %d", b+res, i);
	    }
	    res+=i;
	    follow=((lhdr[5]==0xf0)&& ((lhdr[6] & 0x80)==0) );
	}
	return (res);
}
