set pagination off
set confirm off
break driver.cpp:74
run marker
printf "GDB_AFTER_SINK len=%u num_digits=%u\n", len, ie->imsi.num_digits
x/12xb &ie->imsi.u1.b[8]
set $i = 12
set $n = 0
while $i < 255
  if ie->imsi.u1.b[$i] == 65 || ie->imsi.u1.b[$i] == 81
    set $n = $n + 1
  end
  set $i = $i + 1
end
printf "GDB_CHOSEN count=%d\n", $n
quit
