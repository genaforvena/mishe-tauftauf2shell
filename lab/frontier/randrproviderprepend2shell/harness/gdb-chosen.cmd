break fn-vuln.inc:83
run 128 4 2 0x41
printf "SINK_PRE len=%lu old_size=%ld delta=%ld\n", len, prop_value->size, (char *) old_data - (char *) new_value.data
continue
