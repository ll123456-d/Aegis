#define LONG_MACRO(a,b) \
  ((a) + \
   (b))
int f(int x){return LONG_MACRO(x, \
  1);}
