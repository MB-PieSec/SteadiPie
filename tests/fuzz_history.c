/* libFuzzer harness for the encrypted history file format and authenticated
 * plaintext parser. Even input bytes are treated as a raw file; odd input is
 * treated as plaintext and encrypted into a valid envelope (minimal Argon2id
 * cost) so mw_history_unlock reaches parse_plaintext with attacker-controlled
 * records. Clang only; -DMW_BUILD_FUZZER=ON. */
#define _GNU_SOURCE
#include <mw/history.h>
#include <sodium.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define FUZZ_PASS "fuzzpass"
#define FUZZ_OPS  1ULL
#define FUZZ_MEM  8192ULL
#define FUZZ_MAGIC "MWHIST01"
#define FUZZ_HEAD  40u
#define FUZZ_STREAM_HEAD crypto_secretstream_xchacha20poly1305_HEADERBYTES
#define FUZZ_ABYTES crypto_secretstream_xchacha20poly1305_ABYTES
#define FUZZ_FILE_MAX (512u * 1024u)

static int g_fd = -1;
static char g_path[64];
static unsigned char g_key[crypto_secretstream_xchacha20poly1305_KEYBYTES];
static unsigned char g_salt[crypto_pwhash_SALTBYTES];
static unsigned char g_hdr[FUZZ_HEAD + FUZZ_STREAM_HEAD];

static void put_le64(unsigned char *p, unsigned long long v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (unsigned char)(v >> (8 * i));
}

static void init(void)
{
    int i;

    if (g_fd >= 0)
        return;
    if (sodium_init() < 0)
        abort();
    for (i = 0; i < (int)sizeof g_salt; i++)
        g_salt[i] = (unsigned char)(0xa0 + i);
    if (crypto_pwhash(g_key, sizeof g_key, FUZZ_PASS, strlen(FUZZ_PASS),
                      g_salt, FUZZ_OPS, FUZZ_MEM,
                      crypto_pwhash_ALG_ARGON2ID13) != 0)
        abort();
    memcpy(g_hdr, FUZZ_MAGIC, 8);
    memcpy(g_hdr + 8, g_salt, sizeof g_salt);
    put_le64(g_hdr + 24, FUZZ_OPS);
    put_le64(g_hdr + 32, FUZZ_MEM);
    g_fd = memfd_create("mw-fuzz-history", MFD_CLOEXEC);
    if (g_fd < 0)
        abort();
    if (snprintf(g_path, sizeof g_path, "/proc/self/fd/%d", g_fd) < 0)
        abort();
}

static void write_file(const unsigned char *buf, size_t len)
{
    size_t off = 0;

    if (ftruncate(g_fd, 0) != 0)
        abort();
    while (off < len) {
        ssize_t n = pwrite(g_fd, buf + off, len - off, (off_t)off);

        if (n <= 0)
            abort();
        off += (size_t)n;
    }
}

int mw_fuzz_history_one_input(const uint8_t *data, size_t size)
{
    mw_history h;
    size_t len;
    int mode;

    init();
    if (size == 0)
        return 0;
    mode = data[0] & 1;
    data++;
    size--;
    if (mode == 0) {
        write_file(data, size);
    } else {
        unsigned char *file;
        unsigned char *cipher;
        unsigned long long clen = 0;
        crypto_secretstream_xchacha20poly1305_state st;
        size_t total;

        if (size > FUZZ_FILE_MAX - FUZZ_HEAD - FUZZ_STREAM_HEAD -
                       FUZZ_ABYTES)
            return 0;
        clen = (unsigned long long)size + FUZZ_ABYTES;
        total = FUZZ_HEAD + FUZZ_STREAM_HEAD + (size_t)clen;
        file = malloc(total);
        cipher = malloc(total);
        if (!file || !cipher) {
            free(file);
            free(cipher);
            return 0;
        }
        memcpy(file, g_hdr, FUZZ_HEAD);
        if (crypto_secretstream_xchacha20poly1305_init_push(
                &st, file + FUZZ_HEAD, g_key) != 0)
            abort();
        if (crypto_secretstream_xchacha20poly1305_push(
                &st, cipher, &clen, data, (unsigned long long)size, NULL, 0,
                crypto_secretstream_xchacha20poly1305_TAG_FINAL) != 0)
            abort();
        memcpy(file + FUZZ_HEAD + FUZZ_STREAM_HEAD, cipher, (size_t)clen);
        len = FUZZ_HEAD + FUZZ_STREAM_HEAD + (size_t)clen;
        write_file(file, len);
        free(file);
        free(cipher);
    }
    if (mw_history_open(&h, g_path) == MW_OK) {
        if (mw_history_unlock(&h, FUZZ_PASS) == MW_OK) {
            (void)mw_history_count(&h);
            (void)mw_history_find(&h, "example.com");
        }
        (void)mw_history_lock(&h);
    }
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_history_one_input(data, size);
}
#endif
