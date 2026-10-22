#define A(x) ((x)+1)
#define B(x) A(A(x))
int f(int a){return B(a);}
