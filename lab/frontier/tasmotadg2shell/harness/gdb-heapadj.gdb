# Bounded read-only GDB probe: identify allocations adjacent to the sink's
# malloc(512) in the real-loopback plain build. Run from the lab root:
#   gdb -q -batch -x harness/gdb-heapadj.gdb --args harness/gen/dgr.vuln.wire.plain 65 1
set pagination off
set confirm off
break main_wire.vuln.cpp:25
commands
  silent
  printf "ALLOC log_buffer=%p received=%d\n", log_buffer, received
  continue
end
break main_wire.vuln.cpp:177 if item == 193
run 65 1
printf "SINK log_buffer=%p log_ptr=%p offset=%ld remaining=%d len=%d item=%u\n", log_buffer, log_ptr, log_ptr - log_buffer, log_remaining, log_length, item
printf "member=%p group=%p\n", device_group_member, device_group
x/16gx log_buffer+512
x/40bx log_buffer+512
printf "word at user offset 528 = %p\n", *(void **)(log_buffer+528)
printf "member->flink = %p\n", device_group_member->flink
printf "group->members = %p\n", device_group->device_group_members
bt 4
info proc mappings
kill
