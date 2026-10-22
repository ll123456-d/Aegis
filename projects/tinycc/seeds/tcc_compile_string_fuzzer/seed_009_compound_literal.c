struct S{int a[4];};
static struct S x={.a={1,2,3,4}};
static struct S y=(struct S){.a={5,6,7,8}};
int main(void){return y.a[0];}
