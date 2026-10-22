_Pragma("pack(1)")
struct __attribute__((packed)) S{char a;int b;};
int f(struct S*s){return s->b;}
