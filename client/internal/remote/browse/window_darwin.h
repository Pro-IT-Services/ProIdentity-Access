#include <stdbool.h>
#include <stdint.h>

// Everything here runs on the main thread, but pi_later. Tabs have numbers. What happens in the window comes back
// through the exported functions of window_darwin.go.
void pi_run(const char *settings);      // JSON, see window_darwin.go. It never returns
void pi_later(void);                    // calls piDo there
void pi_bar(const char *state);         // JSON for the bar
void pi_layout(int bar, int front);     // so many points of the screen for the bar
void pi_area(int *wide, int *high);     // of the page
bool pi_hidden(void);
void pi_front(void);
int pi_tab(void);                       // a new one, empty. piEmpty says whether it is as it has to be
void pi_open(int tab, const char *address);
void pi_show(int tab, bool on);
void pi_back(int tab);
bool pi_may_go_back(int tab);
void pi_again(int tab);
void pi_shut(int tab);
void pi_photo(int tab, int photo);      // piPhoto has it then. 0 is the bar
uint64_t pi_memory(int tab);            // of the process that shows the page
void pi_kill(int tab);                  // that process
void pi_click(int tab, const char *script); // for tests: as if somebody had clicked
int pi_may_drag(int tab, bool out);     // for tests: what may be done with something that is dragged from the page
