#ifndef SHHOPT_H
#define SHHOPT_H
#include <stddef.h>

#define OPT_UINT 1
#define OPT_FLAG 2

typedef struct {
    const char * name;
    int kind;
    void * valuePtr;
    void * specifiedPtr;
} optEntry;

typedef struct optStruct3Tag {
    optEntry * opt_table;
    int short_allowed;
    int allowNegNum;
} optStruct3;

/* Mirrors netpbm's macro calling convention: writes the option definition
   into the caller's local option_def[] / option_def_index[]. */
#define OPTENT3(shortOpt, longName, type, valP, specP, flags) \
    do { \
        optEntry * const ep = &option_def[option_def_index++]; \
        ep->name = (longName); ep->kind = (type); \
        ep->valuePtr = (valP); ep->specifiedPtr = (specP); \
    } while (0)
void pm_optParseOptions4(int * argcP, const char ** argv,
                         optStruct3 opt, size_t optStructSize,
                         int ignoreUnknown);
#endif
