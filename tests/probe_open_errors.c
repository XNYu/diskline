/* Deterministic directory-open failures, including disappearance after enumeration. */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

/* TEST_OPEN_FAILS=N fails only the first N opens of the folder, as a
   transient error would; unset, every open fails. */
static int force_error(const char *path) {
    static int failed;
    const char *name = strrchr(path, '/');
    const char *error = getenv("TEST_OPEN_ERRNO");
    const char *fails = getenv("TEST_OPEN_FAILS");
    if (!error || strcmp(name ? name + 1 : path, "changing")) return 0;
    if (fails && failed >= atoi(fails)) return 0;
    failed++;
    errno = atoi(error);
    return 1;
}

static int test_open(const char *path, int flags) {
    return force_error(path) ? -1 : open(path, flags);
}

static int test_openat(int fd, const char *name, int flags) {
    return force_error(name) ? -1 : openat(fd, name, flags);
}

#define open test_open
#define openat test_openat
#ifdef __linux__
#include "../native/probe_linux.c"
#else
#include "../native/probe.c"
#endif
