/* Framing edge cases for the IPC parser, exercised through a real socket. */
#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/err.h>
#include <mw/ipc.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

static char g_path[512];

static void make_header(uint8_t *h, uint16_t version, uint32_t len)
{
    h[0] = (uint8_t)(version >> 8);
    h[1] = (uint8_t)version;
    h[2] = (uint8_t)(len >> 24);
    h[3] = (uint8_t)(len >> 16);
    h[4] = (uint8_t)(len >> 8);
    h[5] = (uint8_t)len;
}

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;

    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n <= 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

/* Feed raw bytes from a fresh client, close it, then return the server side. */
static mw_ipc_conn *pump(mw_ipc_server *server, const void *data, size_t len)
{
    mw_ipc_conn *client = NULL;
    mw_ipc_conn *conn = NULL;

    if (mw_ipc_client_connect(g_path, &client) != MW_OK)
        return NULL;
    if (write_all(mw_ipc_conn_fd(client), data, len) != 0 ||
        mw_ipc_server_accept(server, &conn) != MW_OK) {
        mw_ipc_conn_close(client);
        return NULL;
    }
    mw_ipc_conn_close(client);
    return conn;
}

static void expect_ok(mw_ipc_server *server, const void *data, size_t len,
                      const void *want, size_t want_len)
{
    mw_ipc_conn *conn = pump(server, data, len);
    const void *body = NULL;
    size_t got = 0;

    MW_CHECK(conn != NULL);
    if (!conn)
        return;
    MW_CHECK(mw_ipc_conn_recv(conn, &body, &got) == MW_OK);
    MW_CHECK(got == want_len);
    MW_CHECK(want_len == 0 || (body != NULL && memcmp(body, want, want_len) == 0));
    mw_ipc_conn_close(conn);
}

static void expect_err(mw_ipc_server *server, const void *data, size_t len,
                       mw_err want)
{
    mw_ipc_conn *conn = pump(server, data, len);
    const void *body = NULL;
    size_t got = 0;

    MW_CHECK(conn != NULL);
    if (!conn)
        return;
    MW_CHECK(mw_ipc_conn_recv(conn, &body, &got) == want);
    mw_ipc_conn_close(conn);
}

int main(void)
{
    mw_ipc_server *server = NULL;
    uint8_t f[6 + 16];

    if (snprintf(g_path, sizeof g_path, "%s/ipc_frames_%ld.sock",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof g_path)
        return 1;
    memset(f, 0, sizeof f);
    MW_CHECK(mw_ipc_server_open(g_path, &server) == MW_OK);
    if (!server)
        return 1;

    /* Valid frame; body is preserved byte for byte, NULs included. */
    make_header(f, MW_IPC_FRAME_VERSION, 3);
    memcpy(f + 6, "\0a\0", 3);
    expect_ok(server, f, 9, "\0a\0", 3);

    /* Zero-length body is valid. */
    make_header(f, MW_IPC_FRAME_VERSION, 0);
    expect_ok(server, f, 6, NULL, 0);

    /* Any other version is rejected. */
    make_header(f, MW_IPC_FRAME_VERSION + 1, 0);
    expect_err(server, f, 6, MW_ERR_PARSE);
    make_header(f, 0, 0);
    expect_err(server, f, 6, MW_ERR_PARSE);

    /* Length over the cap (and 0xFFFFFFFF) is rejected before the body. */
    make_header(f, MW_IPC_FRAME_VERSION, (uint32_t)MW_IPC_MAX_BODY + 1u);
    expect_err(server, f, 6, MW_ERR_RANGE);
    make_header(f, MW_IPC_FRAME_VERSION, 0xFFFFFFFFu);
    expect_err(server, f, 6, MW_ERR_RANGE);

    /* Truncated header, and a header claiming a body that never arrives. */
    make_header(f, MW_IPC_FRAME_VERSION, 0);
    expect_err(server, f, 3, MW_ERR_IO);
    make_header(f, MW_IPC_FRAME_VERSION, 10);
    expect_err(server, f, 9, MW_ERR_IO);

    /* Exactly at the cap: the buffer is allowed, EOF is still an error. */
    make_header(f, MW_IPC_FRAME_VERSION, MW_IPC_MAX_BODY);
    expect_err(server, f, 6, MW_ERR_IO);

    /* Two frames in one write are split correctly, then EOF. */
    {
        mw_ipc_conn *conn;
        const void *body = NULL;
        size_t len = 0;

        make_header(f, MW_IPC_FRAME_VERSION, 3);
        memcpy(f + 6, "one", 3);
        make_header(f + 9, MW_IPC_FRAME_VERSION, 3);
        memcpy(f + 15, "two", 3);
        conn = pump(server, f, 18);
        MW_CHECK(conn != NULL);
        if (conn) {
            MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) == MW_OK);
            MW_CHECK(len == 3 && memcmp(body, "one", 3) == 0);
            MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) == MW_OK);
            MW_CHECK(len == 3 && memcmp(body, "two", 3) == 0);
            MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) == MW_ERR_IO);
            mw_ipc_conn_close(conn);
        }
    }

    mw_ipc_server_close(server);
    return mw_test_failures ? 1 : 0;
}
