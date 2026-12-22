#define _POSIX_C_SOURCE 200809L
/* Release UI helpers live beside the main binary; resolve them at runtime so
 * no build-tree path is embedded in the binary (E5). */
#include <string.h>
#include <unistd.h>

#include "ui.h"

const char *ui_sibling_binary(const char *name, char *out, size_t cap)
{
    ssize_t n;
    char *slash;
    size_t dirlen;
    size_t nlen;

    if (!out || cap == 0)
        return "";
    out[0] = '\0';
    n = readlink("/proc/self/exe", out, cap - 1);
    if (n <= 0 || (size_t)n >= cap - 1) {
        out[0] = '\0';
        return out;
    }
    out[n] = '\0';
    slash = strrchr(out, '/');
    if (!slash) {
        out[0] = '\0';
        return out;
    }
    dirlen = (size_t)(slash - out) + 1;
    nlen = strlen(name);
    if (dirlen + nlen >= cap) {
        out[0] = '\0';
        return out;
    }
    memcpy(out + dirlen, name, nlen + 1);
    return out;
}
