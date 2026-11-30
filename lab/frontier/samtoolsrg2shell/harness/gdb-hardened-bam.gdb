set pagination off
set confirm off
set environment LD_LIBRARY_PATH work-hard/htslib-hard/lib
run mpileup -G inputs/rg-2048.bin work/htslib/test/mpileup/small.bam
info registers rip
bt 3
