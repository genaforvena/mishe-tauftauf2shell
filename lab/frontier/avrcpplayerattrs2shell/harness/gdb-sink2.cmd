set pagination off
set confirm off
set print elements 0
break avctp_send_vendordep_req
run sink2
printf "STOPPED_AT_SEND_AFTER_MEMCPY\n"
frame 1
printf "BUF_BASE=%p\n", &buf[0]
printf "SECOND_SINK_INBOUNDS_0_11="
x/12bx &buf[0]
printf "SECOND_SINK_OOB_12_23="
x/12bx &buf[12]
printf "SECOND_SINK_OOB_252_259="
x/8bx &buf[252]
printf "COUNT_BYTE="
x/bx &buf[7]
bt 3
quit
