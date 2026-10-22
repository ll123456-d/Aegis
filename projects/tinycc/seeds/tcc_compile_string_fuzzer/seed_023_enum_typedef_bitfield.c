typedef enum {A,B=5,C} E;
struct S{unsigned a:1;unsigned b:7;int c:17;E e;};
typedef struct S T;
int f(T*t){return t->b;}
