#line 143 "patch-cce285327.patch"
void stringAndBytes(char **s, int *l, const char *t, int cnt)
{
    char *p = *s;
    int oldlen, newlen, x;
    oldlen = *l;
    // reject lengths that would overflow the signed int growth test below
    if ((long long)oldlen + (long long)cnt + 1 > (long long)INT_MAX)
        i_printfExit(MSG_ErrorRealloc, (size_t)oldlen + (size_t)cnt);
    newlen = oldlen + cnt;
    *l = newlen;
    ++newlen;
    x = oldlen ^ newlen;
    if (x > oldlen) { // must realloc
        newlen |= (newlen >> 1);
        newlen |= (newlen >> 2);
        newlen |= (newlen >> 4);
        newlen |= (newlen >> 8);
        newlen |= (newlen >> 16);
        p = reallocString(p, newlen);
        *s = p;
    }
    memcpy(p + oldlen, t, cnt);
    p[oldlen + cnt] = 0;
}
