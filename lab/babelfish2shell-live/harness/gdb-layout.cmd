# gdb script: inspect the real BABEL_4_8_0 parser's neighbours right after the
# unbounded TdsGetbytes copy lands. Launched with postgres as gdb's child so
set pagination off
set breakpoint pending on
set pagination off
directory /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/src/ext-4.8/contrib/babelfishpg_tds/src/backend/tds
set confirm off
set print pretty on
set logging file /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/harness/evidence/gdb-noasan-layout.txt
set logging overwrite on
set logging enabled on
set follow-fork-mode child
set detach-on-fork off
set $hit = 0
break tdslogin.c:380
commands
  silent
  printf "\n=== BEFORE COPY hit=%d prev=%p length=%u data=%p maxlen=%d next=%p ===\n", $hit, prev, prev->length, prev->val.data, prev->val.maxlen, prev->next
  set $hit = $hit + 1
  continue
end
break tdslogin.c:382
commands
  silent
  printf "\n=== AFTER COPY prev=%p length=%u data=%p maxlen=%d next=%p ===\n", prev, prev->length, prev->val.data, prev->val.maxlen, prev->next
  printf "opt0=%p opt1=%p opt1_data=%p opt1_len=%u opt2=%p\n", TdsPreLoginRequest, TdsPreLoginRequest->next, TdsPreLoginRequest->next->val.data, TdsPreLoginRequest->next->length, TdsPreLoginRequest->next->next
  printf "delta opt1struct - opt0data = %ld\n", (char *) TdsPreLoginRequest->next - (char *) TdsPreLoginRequest->val.data
  printf "delta opt1data   - opt0data = %ld\n", (char *) TdsPreLoginRequest->next->val.data - (char *) TdsPreLoginRequest->val.data
  printf "ctx=%s\n", CurrentMemoryContext->name
  x/160gx TdsPreLoginRequest->val.data + 960
  printf "=== DUMP COMPLETE ===\n"
  quit
end
run -D /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/data-noasan
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
continue -a
