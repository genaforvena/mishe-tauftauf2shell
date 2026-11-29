break fn-vuln.inc:138 if nSyms > 28209
run 248 63 0x41414141
print nSyms
print xkb->map->size_syms
print new_num_lvls
continue
