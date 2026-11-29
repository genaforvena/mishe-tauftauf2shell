# Harness-only GDB readback at the verbatim Dump() sink.
# Break at the verbatim allocation line (frame.c:14395), step past the
# inversion loop (frame.c:14397), then read back chosen write slots.
set pagination off
set confirm off
break frame.c:14395
run dumps/dump-oob.txt
next
next
next
printf "GDB_AFTER_SINK naxes=%d perm0=%d perm1=%d perm2=%d\n", naxes, perm[0], perm[1], perm[2]
print invperm
print *(int *)((char *)invperm + 32)
print *(int *)((char *)invperm + 4)
print *(int *)((char *)invperm + 8)
quit
