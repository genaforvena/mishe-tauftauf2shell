set pagination off
set confirm off
set breakpoint pending on
set debuginfod enabled off
set startup-with-shell off
set logging file gdb-watch.log
set logging overwrite on
set logging enabled on
shell echo GDB_READY
break XKBMAlloc.c:404 if nSyms + (new_num_lvls * g) >= xkb->map->size_syms
run
set $dest = &newSyms[nSyms + (new_num_lvls * g)]
printf "FIRST_OOB dest=%p src=%p nSyms=%d g=%d width=%d size_syms=%u\n", $dest, &pOld[width*g], nSyms, g, width, xkb->map->size_syms
x/4gx &pOld[width*g]
watch -l *(unsigned long *)$dest
continue
printf "WATCH_HIT_PC\n"
x/8gx $dest - 32
bt 4
kill
quit
