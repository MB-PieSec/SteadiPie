/* libFuzzer harness for the settings/config text parser. The only public
 * loader takes a path, so each input is written to a reusable memfd. Clang
 * only; -DMW_BUILD_FUZZER=ON. */
#define _GNU_SOURCE
#include <mw/config.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int g_fd = -1;
static char g_path[64];

int mw_fuzz_config_one_input(const uint8_t *data, size_t size)
{
    size_t off = 0;
    mw_config *cfg = NULL;

    if (g_fd < 0) {
        g_fd = memfd_create("mw-fuzz-config", MFD_CLOEXEC);
        if (g_fd < 0)
            abort();
        if (snprintf(g_path, sizeof g_path, "/proc/self/fd/%d", g_fd) < 0)
            abort();
    }
    if (ftruncate(g_fd, 0) != 0)
        abort();
    while (off < size) {
        ssize_t n = pwrite(g_fd, data + off, size - off, (off_t)off);

        if (n <= 0)
            abort();
        off += (size_t)n;
    }
    if (mw_config_load(g_path, &cfg) == MW_OK && cfg) {
        (void)mw_config_get(cfg, "interval");
        (void)mw_config_get(cfg, "endpoint0");
        mw_config_free(cfg);
    }
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_config_one_input(data, size);
}
#endif
