break tdslogin.c:380
commands
  silent
  printf "\n=== BEFORE COPY prev=%p length=%u data=%p maxlen=%d next=%p ===\n", prev, prev->length, prev->val.data, prev->val.maxlen, prev->next
  continue
end
break tdslogin.c:382
commands
  silent
  printf "\n=== AFTER COPY prev=%p length=%u data=%p next=%p ===\n", prev, prev->length, prev->val.data, prev->next
  printf "opt0=%p opt1=%p opt1_data=%p opt1_len=%u opt2=%p\n", TdsPreLoginRequest, TdsPreLoginRequest->next, TdsPreLoginRequest->next->val.data, TdsPreLoginRequest->next->length, TdsPreLoginRequest->next->next
  printf "delta opt1struct - opt0data = %ld\n", (char *) TdsPreLoginRequest->next - (char *) TdsPreLoginRequest->val.data
  printf "delta opt1data   - opt0data = %ld\n", (char *) TdsPreLoginRequest->next->val.data - (char *) TdsPreLoginRequest->val.data
  printf "ctx=%s\n", CurrentMemoryContext->name
  x/160gx TdsPreLoginRequest->val.data + 960
  printf "=== DUMP COMPLETE ===\n"
  quit
end
