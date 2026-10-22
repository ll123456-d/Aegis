#define CAT(a,b) a##b
#define STR(x) #x
#define XSTR(x) STR(x)
int CAT(fo,o)=1;
char *s=XSTR(CAT(ba,r));
