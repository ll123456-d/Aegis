_Static_assert(sizeof(int)==4,"int");
int f(int x){return _Generic(x,int:1,default:0);}
_Atomic int a; int g(void){return a;}
