set pagination off
set confirm off
break avrcp-v587.c:2386
commands
silent
printf "FULL_SEND count=%u length=%u buf=%p &buf=%p &length=%p attrs=%p\n", count, length, buf, &buf, &length, attrs
x/20bx buf
continue
end
break avrcp-v587.c:2418
commands
silent
printf "FULL_WRITE k=%u byte=%02x i=%d len=%u attrs=%p &i=%p &len=%p &count=%p\n", count, pdu->params[i + 1], i, len, attrs, &i, &len, &count
continue
end
run 128
