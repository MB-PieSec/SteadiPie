/* steadipie-native-host: bridge between the browser extension and the
 * daemon (Tier 3, F-section 7, M10.1).
 *
 * Browsers speak native messaging on stdio: a 4-byte little-endian length
 * followed by that many bytes of JSON, in both directions. Anything else on
 * stdout would corrupt the protocol, so diagnostics go to stderr only.
 *
 * The host is a validating relay, not a translator: a message must be one
 * flat JSON object (the daemon's own parser shape) carrying a string "cmd"
 * and a numeric "id", the cmd must be one of the six browser commands
 * the extension sends, and it is then forwarded to the daemon byte for
 * byte over the usual IPC, and the daemon's reply (id checked) is sent
 * back. The daemon re-validates everything and authenticates the peer
 * uid (TD2), so a hostile extension page gets only those six commands,
 * only from an authorized uid. One daemon
 * connection per message, like the launcher's.
 *
 * Chromium launches the host with the extension origin as argv[1]; Firefox
 * with no arguments. Both are accepted and ignored; only --socket PATH is
 * parsed (tests and non-default installs). */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <unistd.h>
#else
#include <io.h>
#include <fcntl.h>
#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#include "win_register.h"
#endif

#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_HOST_MAX_MSG MW_IPC_MAX_BODY

/* Reads exactly n bytes. Returns 1 on success, 0 on a clean EOF before the
 * first byte, -1 on error or a truncated stream. */
static int read_exact(int fd, unsigned char *buf, size_t n)
{
    size_t got = 0;

    while (got < n) {
#ifdef _WIN32
        int r = _read(fd, buf + got,
                      (unsigned)((n - got) > 0x7fffffffu ? 0x7fffffffu
                                                         : n - got));
#else
        ssize_t r = read(fd, buf + got, n - got);
#endif

        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return got == 0 ? 0 : -1;
        got += (size_t)r;
    }
    return 1;
}

static int write_all(int fd, const unsigned char *buf, size_t n)
{
    size_t sent = 0;

    while (sent < n) {
#ifdef _WIN32
        int w = _write(fd, buf + sent,
                       (unsigned)((n - sent) > 0x7fffffffu ? 0x7fffffffu
                                                           : n - sent));
#else
        ssize_t w = write(fd, buf + sent, n - sent);
#endif

        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        sent += (size_t)w;
    }
    return 0;
}

/* Sends one framed reply. The body is always a flat JSON object here. */
static int reply_framed(const char *body, size_t len)
{
    unsigned char hdr[4];
    uint32_t n = (uint32_t)len;

    hdr[0] = (unsigned char)(n & 0xffu);
    hdr[1] = (unsigned char)((n >> 8) & 0xffu);
    hdr[2] = (unsigned char)((n >> 16) & 0xffu);
    hdr[3] = (unsigned char)((n >> 24) & 0xffu);
    if (write_all(STDOUT_FILENO, hdr, sizeof hdr) != 0)
        return -1;
    return write_all(STDOUT_FILENO, (const unsigned char *)body, len);
}

/* A fixed-shape error reply; code and msg are always one of our own
 * contract literals from mw/ipc_proto.h. */
static int reply_error(uint64_t id, const char *code, const char *msg)
{
    char body[MW_IPC_MAX_ERROR + MW_IPC_MAX_CODE + 96];
    int n = snprintf(body, sizeof body,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
                     "\"" MW_IPC_F_CODE "\":\"%s\",\"" MW_IPC_F_ERROR
                     "\":\"%s\"}",
                     (unsigned long long)id, code, msg);

    if (n < 0 || (size_t)n >= sizeof body)
        return -1;
    return reply_framed(body, (size_t)n);
}

/* Forwards one validated message to the daemon and frames its reply back.
 * Returns 0 to keep serving, -1 when stdout is broken (exit). */
static int handle_message(const char *socket_path, const char *body,
                          size_t len, uint64_t id)
{
    mw_ipc_conn *conn = NULL;
    const void *reply_body = NULL;
    size_t reply_len = 0;
    mw_json_obj reply;
    uint64_t reply_id;
    mw_err rc;
    int out;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-native-host: daemon unreachable\n",
                MW_PRODUCT_SLUG);
        return reply_error(id, MW_IPC_CODE_DAEMON_UNREACHABLE,
                           MW_IPC_ERR_DAEMON_UNREACHABLE) == 0 ? 0 : -1;
    }
    rc = mw_ipc_conn_send(conn, body, len);
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &reply_body, &reply_len);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-native-host: daemon did not answer\n",
                MW_PRODUCT_SLUG);
        mw_ipc_conn_close(conn);
        return reply_error(id, MW_IPC_CODE_DAEMON_NO_ANSWER,
                           MW_IPC_ERR_DAEMON_NO_ANSWER) == 0 ? 0 : -1;
    }
    /* The reply must be a flat object carrying our id; anything else is a
     * daemon-side fault, reported in the same shape the extension expects. */
    if (mw_json_parse(reply_body, reply_len, &reply) != MW_OK ||
        !mw_json_uint(&reply, MW_IPC_F_ID, &reply_id) || reply_id != id) {
        fprintf(stderr, "%s-native-host: bad daemon reply\n", MW_PRODUCT_SLUG);
        mw_ipc_conn_close(conn);
        return reply_error(id, MW_IPC_CODE_BAD_REPLY,
                           MW_IPC_ERR_BAD_DAEMON_REPLY) == 0 ? 0 : -1;
    }
    out = reply_framed(reply_body, reply_len);
    mw_ipc_conn_close(conn);
    return out == 0 ? 0 : -1;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %s-native-host [--socket PATH]\n"
            "  Validating stdio relay between the browser extension and the\n"
            "  daemon; Chromium's origin argument is accepted and ignored.\n"
#ifdef _WIN32
            "  Windows: --register writes per-user browser registry entries and\n"
            "  manifests; --unregister removes them; --purge-user-data safely\n"
            "  deletes this user's staged extension data; --copy-extension\n"
            "  DEST copies the sibling extension bundle.\n"
#endif
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG);
}

int main(int argc, char **argv)
{
    char socket_path[512];
    const char *given_socket = NULL;
    unsigned char hdr[4];
    static char body[MW_HOST_MAX_MSG];
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        }
#ifdef _WIN32
        if (strcmp(argv[i], "--register") == 0)
            return mw_native_host_win_register(0);
        if (strcmp(argv[i], "--unregister") == 0)
            return mw_native_host_win_register(1);
        if (strcmp(argv[i], "--purge-user-data") == 0)
            return mw_native_host_win_purge_user_data();
        if (strcmp(argv[i], "--copy-extension") == 0) {
            if (i + 1 >= argc) {
                usage();
                return 2;
            }
            return mw_native_host_win_copy_extension(argv[i + 1]);
        }
#endif
        if (strcmp(argv[i], "--socket") == 0) {
            if (i + 1 >= argc) {
                usage();
                return 2;
            }
            given_socket = argv[++i];
        }
        /* Anything else (Chromium's origin argument) is ignored. */
    }
    if (given_socket) {
        if (strlen(given_socket) >= sizeof socket_path)
            return 1;
        (void)snprintf(socket_path, sizeof socket_path, "%s", given_socket);
    } else if (mw_ipc_default_path(socket_path, sizeof socket_path) != MW_OK) {
        return 1;
    }
#ifdef _WIN32
    (void)_setmode(_fileno(stdin), _O_BINARY);
    (void)_setmode(_fileno(stdout), _O_BINARY);
#endif

    for (;;) {
        uint32_t len;
        mw_json_obj req;
        uint64_t id = 0;
        const char *cmd;
        int r = read_exact(STDIN_FILENO, hdr, sizeof hdr);

        if (r == 0)
            return 0; /* browser closed the port: clean exit */
        if (r < 0)
            return 1;
        len = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
              ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        if (len == 0 || len > MW_HOST_MAX_MSG) {
            /* Cannot resync a stream we refuse to drain; exit loudly
             * (stderr) instead of guessing at a frame boundary. */
            fprintf(stderr, "%s-native-host: message too large (%lu bytes)\n",
                    MW_PRODUCT_SLUG, (unsigned long)len);
            return 1;
        }
        if (read_exact(STDIN_FILENO, (unsigned char *)body, len) != 1)
            return 1;

        /* Validate before forwarding: one flat object, numeric id, string
         * cmd. Shape errors are answered (id 0 when none is readable) and
         * the host keeps serving; framing errors above are fatal. */
        if (mw_json_parse(body, len, &req) != MW_OK ||
            !mw_json_uint(&req, MW_IPC_F_ID, &id) ||
            !(cmd = mw_json_str(&req, MW_IPC_F_CMD)) || !cmd[0]) {
            if (reply_error(id, MW_IPC_CODE_INVALID_MESSAGE,
                            MW_IPC_ERR_INVALID_MESSAGE) != 0)
                return 1;
            continue;
        }
        /* Least privilege (BUG-024): the extension only ever sends these
         * six commands; anything else is refused here, before the daemon
         * connection is opened. `rules` is a read-only list for the Sites
         * popup tab; mutating commands stay out of the allow-list. */
        {
            static const char *const allowed[] = {
                MW_IPC_CMD_BROWSER_CONTEXT, MW_IPC_CMD_SITE_VISIT,
                MW_IPC_CMD_SITE_ACTION, MW_IPC_CMD_BROWSER_STATUS,
                MW_IPC_CMD_SITE_MISMATCHES, MW_IPC_CMD_RULES,
            };
            size_t ai;
            int allowed_cmd = 0;

            for (ai = 0; ai < sizeof allowed / sizeof allowed[0]; ai++) {
                if (strcmp(cmd, allowed[ai]) == 0)
                    allowed_cmd = 1;
            }
            if (!allowed_cmd) {
                if (reply_error(id, MW_IPC_CODE_COMMAND_NOT_ALLOWED,
                                MW_IPC_ERR_COMMAND_NOT_ALLOWED) != 0)
                    return 1;
                continue;
            }
        }
        if (handle_message(socket_path, body, len, id) != 0)
            return 1;
    }
}
