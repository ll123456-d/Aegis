int a[256][256];
struct S{char pad[4096];};
static struct S s[16];
int f(void){return a[1][1]+s[1].pad[1];}
