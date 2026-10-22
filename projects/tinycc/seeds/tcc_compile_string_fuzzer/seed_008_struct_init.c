struct S{int a;char b[4];};
static struct S s={.a=1,.b={2,3,4,5}};
int f(void){return s.a;}
