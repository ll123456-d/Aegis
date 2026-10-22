#if defined(__TINYC__)
#define OK 1
#else
#error no
#endif
#undef OK
int f(void){return OK;}
