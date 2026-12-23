// The program of the uninstaller app: it only starts the script next to it. The
// script can't be the program itself. On Apple silicon macOS takes an app without a
// compiled program for an Intel app, and may ask to install Rosetta first.
#include <libgen.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    char self[PATH_MAX], script[PATH_MAX + 64];
    uint32_t size = sizeof self;
    if (_NSGetExecutablePath(self, &size) != 0) return 1;
    snprintf(script, sizeof script, "%s/../Resources/uninstall.sh", dirname(self));
    execl("/bin/bash", "bash", script, (char *)NULL);
    return 1;
}
