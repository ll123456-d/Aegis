struct S{int a;int b;};
static struct S t[]={{1,2},{3,4},{.a=5}};
static char m[3][4]={{"ab"},{"cd"},{"ef"}};
int f(void){return t[2].a+m[1][1];}
