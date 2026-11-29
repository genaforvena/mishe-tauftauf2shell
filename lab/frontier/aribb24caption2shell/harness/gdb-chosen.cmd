set pagination off
set confirm off
break parser.c:75
run 64 16 0x41
print i_data_unit_size
print p_parser->i_subtitle_data_size
print/x p_parser->psz_subtitle_data[17]
print/x p_parser->psz_subtitle_data[18]
quit
