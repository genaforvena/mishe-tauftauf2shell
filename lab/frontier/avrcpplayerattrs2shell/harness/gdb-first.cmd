set pagination off
set confirm off
set print elements 0
break slice_vuln.inc:52 if count == 5
run rsp 255
printf "STOPPED_AT_FIRST_SINK_AFTER_5_WRITES\n"
printf "ATTRS_BASE=%p\n", &attrs[0]
printf "FIRST_SINK_INBOUNDS_0_3="
x/4bx &attrs[0]
printf "FIRST_SINK_OOB_4_15="
x/12bx &attrs[4]
printf "OBSERVED_COUNT=%d\n", count
bt 3
quit
