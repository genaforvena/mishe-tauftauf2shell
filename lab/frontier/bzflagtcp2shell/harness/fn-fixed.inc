RxStatus NetHandler::tcpReceive()
{
    // read header if we don't have it yet
    RxStatus e = receive(4);
    if (e != ReadAll)
    {
        // if header not ready yet then skip the read of the body
        return e;
    }

    // read body if we don't have it yet
    uint16_t len, code;
    const void *buf = tcpmsg;
    buf = nboUnpackUShort(buf, len);
    buf = nboUnpackUShort(buf, code);
//  logDebugMessage(1,"rcvd %s len %d\n",MsgStrings::strMsgCode(code),len);
    // tcpmsg holds the header *and* the body, so the payload can only be
    // MaxPacketLen - 4 bytes; anything more would make receive() write past
    // the buffer and into tcplen.
    if (len > MaxPacketLen - 4)
    {
        logDebugMessage(1,"Player [%d] sent huge packet length (len=%d), possible attack\n",
                        playerIndex, len);
        return ReadHuge;
    }
    // We haven't accounted for the header yet, so only ask receive() to get len (the payload) more bytes.
    e = receive(4 + (int) len);
    if (e != ReadAll)
    {
        // if body not ready yet then skip the command handling
        return e;
    }

    // clear out message
    tcplen = 0;
#ifdef NETWORK_STATS
    countMessage(code, len, 0);
#endif

    callNetworkDataLog (false, false, (const unsigned char*)buf,len,this);

    if (code == MsgUDPLinkEstablished)
    {
        if (!acceptUDP)
        {
            closing();
            return ReadError;
        }
        else
        {
            udpout = true;
            logDebugMessage(2,"Player %s [%d] outbound UDP up\n", info->getCallSign(), playerIndex);
        }
    }
    return ReadAll;
}

RxStatus NetHandler::receive(size_t length, bool *retry)
{
    RxStatus returnValue(ReadError);

    if (retry)
        *retry = false;

    // Degenerate case, because a closed socket should not be sending data, but be paranoid and test for it anyway
    if (closed) return returnValue;

    // tcplen is the read offset into tcpmsg, and every caller's length is a
    // count of bytes *including* what is already buffered.  Reject an offset
    // outside the buffer, since it would become the destination of the recv()
    // below.  tcplen greater than length is not an error: it means more bytes
    // are already buffered than this call needs, and the ReadAll path below
    // handles it.
    if ((tcplen < 0) || ((size_t)tcplen > sizeof(tcpmsg)) || (length > sizeof(tcpmsg)))
        return returnValue;

    if ((int)length <= tcplen) return ReadAll;
    int size = recv(fd, tcpmsg + tcplen, (int)length - tcplen, 0);
    if (size > 0)
    {
        tcplen += size;
        if (tcplen == (int)length)
            returnValue = ReadAll;
        else
            returnValue = ReadPart;
    }
    else if (size < 0)
    {
        // handle errors
        // get error code
        const int err = getErrno();

        // ignore if it's one of these errors
        if (err == EAGAIN || err == EINTR)
        {
            if (retry)
                *retry = true;
            returnValue = ReadPart;
        }
        else if (err == ECONNRESET || err == EPIPE)
        {
            // if socket is closed then give up
            returnValue = ReadReset;
        }
        else
            returnValue = ReadError;
    }
    else     // if (size == 0)
        returnValue = ReadDiscon;
    return returnValue;
}

