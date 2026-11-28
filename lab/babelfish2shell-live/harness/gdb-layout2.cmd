set pagination off
set breakpoint pending on
set confirm off
set print pretty on
set logging file /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/harness/evidence/gdb-noasan-layout.txt
set logging overwrite on
set logging enabled on
set follow-fork-mode child
set detach-on-fork off
directory /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/src/ext-4.8/contrib/babelfishpg_tds/src/backend/tds
break ParsePreLoginRequest
run -D /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/data-noasan
printf "\n=== AT ParsePreLoginRequest entry ===\n"
source /home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/harness/gdb-dump-commands.cmd
continue
