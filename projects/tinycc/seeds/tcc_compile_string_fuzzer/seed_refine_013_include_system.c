#include <stddef.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

int refine_use(size_t n, const char *s)
{
    bool ok = true;
    if (s == NULL || n == 0)
        ok = false;
    printf("%s %zu %d\n", ok ? s : "nil", n, (int)ok);
    return (int)strlen(s);
}
