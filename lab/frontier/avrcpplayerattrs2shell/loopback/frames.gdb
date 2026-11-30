set pagination off
break ../src/avrcp-v587.c:2421
break ../src/avrcp-v587.c:2386
run 128
printf "PARSER_RETURN count=%d len=%u i=%d attrs=%p\n", count, len, i, attrs
printf "PARSER_SLOTS &i=%p &count=%p &len=%p\n", &i, &count, &len
continue
printf "AFTER_MEMCPY count=%d length=%u\n", count, length
printf "SINK_SLOTS &length=%p &buf12=%p\n", &length, &buf[12]
x/16bx buf
bt 4
