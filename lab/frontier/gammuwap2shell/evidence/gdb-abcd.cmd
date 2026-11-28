set pagination off
set confirm off
set breakpoint pending on
break /home/mesh-home/mishe-tauftauf2shell/lab/frontier/gammuwap2shell/build/gammu-883554058310be3a28d7234e7f08c04488b93cef/libgammu/service/backup/backtext.c:2815 if settings->Number >= 5
run convertbackup evidence/wap-20-abcd.backup evidence/gdb-abcd.out.backup
printf "NUM=%d TITLEPTR=%p\n", settings->Number, &settings->Settings[settings->Number].Title[0]
x/48xb &settings->Settings[settings->Number].Title[0]
bt 3
quit
