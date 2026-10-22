int (*f(int(*)(int)))(void);
typedef int (*cb_t)(int,void*);
static int g(cb_t c,void*p){return c(1,p);}
