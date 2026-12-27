/* Prints uninitialized memory. The free() before is needed, otherwise the
   memory can be all zero. */

#include <stdio.h>
#include <stdlib.h>

int main(void) {

  volatile size_t n = 32;
  unsigned char  *warm = (unsigned char *)malloc(n);
  unsigned char  *buf;
  volatile size_t i;

  if (!warm) { return 1; }
  free(warm);

  buf = (unsigned char *)malloc(n);
  if (!buf) { return 1; }

  for (i = 0; i < n; i++) {

    printf("%02x", buf[i]);

  }

  printf("\n");

  free(buf);

  return 0;

}

