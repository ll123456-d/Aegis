typedef int (*fp_int_int)(int);
typedef void (*sighandler_t)(int);

static int seed023_impl(int x) { return x; }

/* function returning pointer to array of 8 pointers to function */
static int (*(*seed023_a(void))[8])(void);

/* function -> ptr -> func(char) -> ptr -> func(short) -> int */
static int (*(*seed023_b(double))(char))(short);

/* array of 4 pointers to functions taking a pointer to array of 3 */
static int (*seed023_c[4])(int (*)[3]);

/* array of 2 pointers to arrays of 3 function pointers */
static int (*(*seed023_d[2])[3])(void);

/* two function-pointer parameters, function pointer result */
static int (*seed023_e(int (*)(void),
                       int (*(*)(char))(short)))(long);

/* redundant parentheses around a declarator, deeply nested */
static int ((((((((((seed023_f))))))))));

struct seed023_s {
    int (*(*m1)(int))(char);
    int (*m2[3])(void);
    int (*(*m3[2])(void))(double);
};

int seed023_main(void)
{
    struct seed023_s s;
    int (*local_fp)(int) = seed023_impl;
    int (*(*local_pp)(void))(char) = 0;

    s.m1 = 0;
    s.m2[0] = seed023_impl;
    s.m3[0] = 0;

    if (local_pp)
        return local_pp()(0);

    (void)seed023_a;
    (void)seed023_b;
    (void)seed023_c;
    (void)seed023_d;
    (void)seed023_e;
    (void)seed023_f;
    return local_fp(1) + (s.m2[0] ? s.m2[0]() : 0);
}
