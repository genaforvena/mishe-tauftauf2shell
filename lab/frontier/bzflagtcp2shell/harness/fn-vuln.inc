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
    if (len > MaxPacketLen)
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

    // Degenerate case, becase a closed socket should not be sending data, but be paranoid and test for it anyway
    if (closed) return returnValue;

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

