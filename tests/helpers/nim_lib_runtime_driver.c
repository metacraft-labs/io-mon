/* Driver for nim_lib_runtime_probe: linked against the Nim library, it
 * initialises the library's runtime one of two ways and prints the length of
 * the library's runtime-initialised `greeting` (0 if it was never set).
 *
 *   driver caller   calls NimMain() itself, as a C host of a Nim library does
 *   driver self     asks the library to call its own NimMain through its PLT
 *
 * Both calls are resolved by the dynamic loader in the global lookup scope,
 * where an LD_PRELOADed object precedes the library. */
#include <stdio.h>
#include <string.h>

extern void NimMain(void);
extern int nim_probe_greeting_len(void);
extern int nim_probe_self_init(void);

int main(int argc, char **argv) {
  int len;
  if (argc == 2 && strcmp(argv[1], "caller") == 0) {
    NimMain();
    len = nim_probe_greeting_len();
  } else if (argc == 2 && strcmp(argv[1], "self") == 0) {
    len = nim_probe_self_init();
  } else {
    fprintf(stderr, "usage: %s caller|self\n", argv[0]);
    return 2;
  }
  printf("GREETING_LEN=%d\n", len);
  return 0;
}
