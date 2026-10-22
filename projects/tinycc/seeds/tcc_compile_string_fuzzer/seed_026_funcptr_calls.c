static int add(int a,int b){return a+b;}
static int (*tbl[2])(int,int)={add,add};
int f(int i){return tbl[i&1](1,2);}
