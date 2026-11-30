set pagination off
set confirm off
set breakpoint pending on
set disable-randomization on
handle SIGPIPE nostop noprint pass
handle SIGSEGV stop nopass
break ___pthread_mutex_lock if mutex == 0x300000000000
commands
silent
printf "GROOM_LOCK mutex=%p\n", mutex
bt 4
continue
end
run
echo === RUN STOPPED ===
info registers rdi rsi rip
bt 8
printf "raw si_addr = %p\n", $_siginfo._sifields._sigfault.si_addr
quit
