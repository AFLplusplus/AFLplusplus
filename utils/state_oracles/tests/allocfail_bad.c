/* The return value of malloc() is not checked. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {

  volatile size_t n = 64;
  char           *a = (char *)malloc(n);
  volatile size_t i;

  for (i = 0; i < n; i++) {

    a[i] = 'x';

  }

  a[n - 1] = 0;

  printf("allocfail_bad: NOT DETECTED, %zu bytes\n", strlen(a));

  free(a);

  return 0;

}

