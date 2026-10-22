_Static_assert(sizeof(int) >= 2, "int too small");
_Static_assert(1, "");

_Thread_local int tls_counter = 7;
_Atomic int atomic_global = 0;
_Atomic(long long) atomic_ll = 1;
_Atomic unsigned char atomic_uc = 2;

_Alignas(64) static char aligned_buf[128];
_Alignas(int) static int aligned_int;

typedef struct { _Atomic int ref; char pad[12]; } refcounted_t;

_Noreturn void seed022_abort(void);

_Noreturn void seed022_abort(void)
{
    for (;;)
        ;
}

#define TYPE_NAME(x) _Generic((x), \
        int: "int", \
        unsigned int: "unsigned int", \
        long: "long", \
        long long: "long long", \
        float: "float", \
        double: "double", \
        char *: "char *", \
        const char *: "const char *", \
        void *: "void *", \
        default: "other")

int seed022_main(void)
{
    int i = 0;
    unsigned int u = 0;
    long l = 0;
    float f = 0;
    double d = 0;
    char *cp = 0;
    void *vp = 0;
    struct { int a; } s = { 0 };
    int *ip = &i;

    atomic_global += 1;
    atomic_ll *= 2;
    atomic_uc |= 1;

    i = (int)sizeof(aligned_buf) + (int)sizeof(refcounted_t);

    return (int)(TYPE_NAME(i)[0] + TYPE_NAME(u)[0]
                 + TYPE_NAME(l)[0] + TYPE_NAME(f)[0]
                 + TYPE_NAME(d)[0] + TYPE_NAME(cp)[0]
                 + TYPE_NAME(vp)[0] + TYPE_NAME(s)[0]
                 + TYPE_NAME(ip)[0] + TYPE_NAME(1.5)[0]
                 + tls_counter + aligned_int);
}
