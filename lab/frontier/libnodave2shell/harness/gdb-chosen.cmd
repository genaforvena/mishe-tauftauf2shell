set pagination off
set confirm off
break fn-vuln.inc:46
run 0x2000 0x41
printf "LENGTH=%d RES_BEFORE_ADD=%d READ=%d B2048=%#x B2049=%#x B2050=%#x\n", length, res, i, b[2048], b[2049], b[2050]
continue
quit
