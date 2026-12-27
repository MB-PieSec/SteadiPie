#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/random.h>
#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stddef.h>

mw_err mw_random_bytes(void *buf, size_t len)
{
    unsigned char *p = (unsigned char *)buf;

    if (!p && len > 0)
        return MW_ERR_INVALID;
    while (len > 0) {
        ULONG chunk = len > (size_t)ULONG_MAX ? ULONG_MAX : (ULONG)len;
        NTSTATUS st = BCryptGenRandom(NULL, p, chunk,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);

        if (st < 0)
            return MW_ERR_IO;
        p += chunk;
        len -= chunk;
    }
    return MW_OK;
}
