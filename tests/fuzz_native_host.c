#define _GNU_SOURCE
/* libFuzzer harness for the native-messaging stdio frame reader. The real
 * native-host main loop is included (renamed) and driven with each input on a
 * memfd stdin; the daemon socket path is nonexistent so allowed commands fail
 * fast with a framed error instead of contacting anything. Clang only;
 * -DMW_BUILD_FUZZER=ON. */
#define main mw_native_host_main
#include "../src/native_host/main.c"
#undef main

#include <fcntl.h>
#include <sys/mman.h>

static int g_in = -1;
static int g_devnull = -1;
static char g_socket[128];

int mw_fuzz_native_host_one_input(const uint8_t *data, size_t size)
{
    size_t off = 0;
    int save_in, save_out, save_err;
    char *av[3];

    if (g_in < 0) {
        g_in = memfd_create("mw-fuzz-native", MFD_CLOEXEC);
        g_devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (g_in < 0 || g_devnull < 0)
            abort();
        if (snprintf(g_socket, sizeof g_socket, "/tmp/mw-fuzz-native-%ld.sock",
                     (long)getpid()) < 0)
            abort();
    }
    if (ftruncate(g_in, 0) != 0)
        abort();
    while (off < size) {
        ssize_t n = pwrite(g_in, data + off, size - off, (off_t)off);

        if (n <= 0)
            abort();
        off += (size_t)n;
    }
    if (lseek(g_in, 0, SEEK_SET) < 0)
        abort();
    save_in = dup(STDIN_FILENO);
    save_out = dup(STDOUT_FILENO);
    save_err = dup(STDERR_FILENO);
    if (save_in < 0 || save_out < 0 || save_err < 0)
        abort();
    if (dup2(g_in, STDIN_FILENO) < 0 ||
        dup2(g_devnull, STDOUT_FILENO) < 0 ||
        dup2(g_devnull, STDERR_FILENO) < 0)
        abort();
    av[0] = (char *)"native-host";
    av[1] = (char *)"--socket";
    av[2] = g_socket;
    (void)mw_native_host_main(3, av);
    if (dup2(save_in, STDIN_FILENO) < 0 ||
        dup2(save_out, STDOUT_FILENO) < 0 ||
        dup2(save_err, STDERR_FILENO) < 0)
        abort();
    (void)close(save_in);
    (void)close(save_out);
    (void)close(save_err);
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_native_host_one_input(data, size);
}
#endif
