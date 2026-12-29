#include <stdbool.h>
#include <stdint.h>

// Paths stand one after the other, each with a zero at its end, and one more zero after the last. Whoever gets such
// a text back frees it. board is the name of a clipboard, "" the one of this Mac.
long pi_number(const char *board);
char *pi_files(const char *board);
long pi_set_files(const char *board, const char *paths);
char *pi_dropped(void);
bool pi_show_folder(const char *path);
bool pi_drag(uintptr_t drag, const char *paths);
// The same without a mouse, for tests: as if Finder wants all of them in this folder.
void pi_give(uintptr_t drag, const char *paths, const char *folder);
