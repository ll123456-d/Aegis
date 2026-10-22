#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct point { int x, y; };
static int dist2(struct point *p){return p->x*p->x + p->y*p->y;}
int main(int argc, char **argv){
  struct point p = { 3, 4 };
  char buf[64];
  snprintf(buf, sizeof buf, "%d\n", dist2(&p));
  return (int)strlen(buf) + argc;
}
