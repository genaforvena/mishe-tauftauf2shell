set pagination off
set confirm off
break fn-vuln.inc:27
run 0x10000
printf "SINK_PRE detail=0x%x idx=%u\n", detail, detail >> 5
next
printf "SINK_POST word=0x%x offset=%u\n", mask[detail >> 5], (detail >> 5) * 4
quit
