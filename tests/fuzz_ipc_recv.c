/* libFuzzer harness for the IPC framing parser. Input bytes travel through a
 * real socket from a client, the same path a hostile client takes. Clang only;
 * built with -DMW_BUILD_FUZZER=ON (see scripts/fuzz.sh). */
#define _POSIX_C_SOURCE 200809L

#include <mw/err.h>
#include <mw/ipc.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static mw_ipc_server *g_server;
static char g_path[64];

static void cleanup(void)
{
    mw_ipc_server_close(g_server);
}

static int init(void)
{
    if (g_server)
        return 0;
    if (snprintf(g_path, sizeof g_path, "/tmp/mw-fuzz-%ld.sock",
                 (long)getpid()) < 0)
        return -1;
    if (mw_ipc_server_open(g_path, &g_server) != MW_OK)
        return -1;
    atexit(cleanup);
    return 0;
}

int mw_fuzz_ipc_recv_one_input(const uint8_t *data, size_t size)
{
    mw_ipc_conn *client = NULL;
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    size_t off = 0;

    if (init() != 0) {
        fprintf(stderr, "fuzz_ipc_recv: harness init failed\n");
        abort();
    }
    if (mw_ipc_client_connect(g_path, &client) != MW_OK) {
        fprintf(stderr, "fuzz_ipc_recv: client connect failed\n");
        abort();
    }
    if (mw_ipc_server_accept(g_server, &conn) != MW_OK) {
        mw_ipc_conn_close(client);
        fprintf(stderr, "fuzz_ipc_recv: server accept failed\n");
        abort();
    }

    /* Non-blocking so a large input can never deadlock this single process: if
     * the socket buffer fills, the parser sees a prefix followed by EOF. */
    {
        int flags = fcntl(mw_ipc_conn_fd(client), F_GETFL, 0);

        if (flags >= 0)
            (void)fcntl(mw_ipc_conn_fd(client), F_SETFL, flags | O_NONBLOCK);
    }
    while (off < size) {
        ssize_t n = write(mw_ipc_conn_fd(client), data + off, size - off);

        if (n <= 0)
            break;
        off += (size_t)n;
    }
    mw_ipc_conn_close(client);

    /* Drain every complete frame the input contained, like the daemon's
     * frame loop, stopping at the first framing/EOF error or a frame cap. */
    {
        int frames = 0;
        mw_err rc;

        do {
            rc = mw_ipc_conn_recv(conn, &body, &len);
            if (rc == MW_OK)
                frames++;
        } while (rc == MW_OK && frames < 64);
    }
    mw_ipc_conn_close(conn);
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_ipc_recv_one_input(data, size);
}
#endif
