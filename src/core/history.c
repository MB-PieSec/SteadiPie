/* Encrypted site memory (F6, task M7.1). See include/mw/history.h for the
 * file layout and the unlock model. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include <mw/history.h>
#include <mw/atomic_file.h>
#include <mw/file_io.h>
#include <mw/mem.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <sodium.h>

#define MW_HISTORY_MAGIC     "MWHIST01"
#define MW_HISTORY_MAGIC_LEN 8
#define MW_HISTORY_SALT_LEN  16
#define MW_HISTORY_HEAD_LEN  (MW_HISTORY_MAGIC_LEN + MW_HISTORY_SALT_LEN + 16)
#define MW_HISTORY_STREAM_HEAD crypto_secretstream_xchacha20poly1305_HEADERBYTES
#define MW_HISTORY_KEY_PATH_MAX (MW_HISTORY_PATH_MAX + 8)
/* Bounds a file from a hostile disk: > MW_HISTORY_MAX records can never be
 * legitimate, and Argon2id must not be asked for absurd memory. */
#define MW_HISTORY_FILE_MAX  (512u * 1024u)
#define MW_HISTORY_OPS_MAX   4ull
#define MW_HISTORY_MEM_MAX   (128ull * 1024ull * 1024ull)

/* The generated key has to fit the store's fixed-size field. */
typedef char mw_history_key_fits[
    MW_HISTORY_KEY_MAX == crypto_secretstream_xchacha20poly1305_KEYBYTES ? 1
                                                                         : -1];
typedef char mw_history_salt_fits[
    MW_HISTORY_SALT_LEN == crypto_pwhash_SALTBYTES ? 1 : -1];

/* Printable ASCII without a tab or line break, so a record is exactly one
 * "host<TAB>ip" line. Hostnames are lower case after parsing in M7.3; here the
 * store keeps what it is given. */
static int history_field_ok(const char *s, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];

        if (ch <= 0x20 || ch >= 0x7f)
            return 0;
    }
    return 1;
}

static int site_valid(const char *host, const char *ip)
{
    size_t hlen = strlen(host);
    size_t ilen = strlen(ip);

    return hlen > 0 && hlen < MW_HISTORY_HOST_MAX &&
           ilen < MW_HISTORY_IP_MAX && history_field_ok(host, hlen) &&
           history_field_ok(ip, ilen);
}

static void put_le64(unsigned char *out, unsigned long long value)
{
    int i;

    for (i = 0; i < 8; i++)
        out[i] = (unsigned char)(value >> (8 * i));
}

static unsigned long long get_le64(const unsigned char *in)
{
    unsigned long long value = 0;
    int i;

    for (i = 7; i >= 0; i--)
        value = (value << 8) | in[i];
    return value;
}

static void free_sites(mw_history *h)
{
    if (h->sites) {
        mw_memzero(h->sites, h->capacity * sizeof h->sites[0]);
        free(h->sites);
    }
    h->sites = NULL;
    h->count = 0;
    h->capacity = 0;
}

/* Writes data to path atomically (temp file in the same directory, temp fsync,
 * rename, parent-directory fsync) and mode 0600, the same way the profile and
 * rule files are saved. */
static mw_err write_atomic(const char *path, const unsigned char *data,
                           size_t len)
{
    return mw_atomic_write(path, data, len);
}

/* Reads the whole file into a heap buffer. A missing file is MW_ERR_NOTFOUND;
 * anything larger than MW_HISTORY_FILE_MAX is MW_ERR_RANGE. */
static mw_err read_all(const char *path, unsigned char **out, size_t *out_len)
{
    return mw_file_read_all(path, out, out_len, MW_HISTORY_FILE_MAX);
}

static int history_sodium_ready(void)
{
    return sodium_init() >= 0;
}

static int history_secret_ok(const char *secret, size_t len)
{
    size_t i;

    if (!secret || len < MW_HISTORY_PASS_MIN || len >= MW_HISTORY_PASS_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)secret[i];

        if (ch < 0x20 || ch >= 0x7f)
            return 0;
    }
    return 1;
}

static mw_err history_key_path(const char *path, char *out, size_t cap)
{
    int n;

    if (!path || !out || cap == 0)
        return MW_ERR_INVALID;
    n = snprintf(out, cap, "%s.key", path);
    if (n < 0 || (size_t)n >= cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

#ifndef _WIN32
/* The key file is part of the trust boundary: open it once with O_NOFOLLOW,
 * then check and copy the same fd so a swapped path or symlink cannot redirect
 * the read. The daemon runs as root (or the test user), so owner == euid and
 * no group/world permission bits are required. */
static mw_err history_read_key(const char *path,
                               char out[MW_HISTORY_PASS_MAX])
{
    struct stat st;
    char tmp[MW_HISTORY_PASS_MAX];
    size_t used = 0;
    size_t want;
    int fd;
    mw_err rc = MW_ERR_IO;

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 ||
        st.st_size <= 0 || st.st_size >= MW_HISTORY_PASS_MAX) {
        rc = MW_ERR_INVALID;
        goto out;
    }
    want = (size_t)st.st_size;
    while (used < want) {
        ssize_t n = read(fd, tmp + used, want - used);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            rc = MW_ERR_IO;
            goto out;
        }
        used += (size_t)n;
    }
    {
        char extra = 0;
        ssize_t n;

        do {
            n = read(fd, &extra, 1);
        } while (n < 0 && errno == EINTR);
        if (n != 0) {
            rc = n < 0 ? MW_ERR_IO : MW_ERR_INVALID;
            goto out;
        }
    }
    if (!history_secret_ok(tmp, used)) {
        rc = MW_ERR_INVALID;
        goto out;
    }
    memcpy(out, tmp, used);
    out[used] = '\0';
    rc = MW_OK;
out:
    mw_memzero(tmp, sizeof tmp);
    (void)close(fd);
    return rc;
}
#else
static mw_err history_read_key(const char *path,
                               char out[MW_HISTORY_PASS_MAX])
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc;

    rc = mw_file_read_all(path, &buf, &len, MW_HISTORY_PASS_MAX - 1);
    if (rc != MW_OK)
        return rc;
    if (!history_secret_ok((const char *)buf, len))
        rc = MW_ERR_INVALID;
    else {
        memcpy(out, buf, len);
        out[len] = '\0';
        rc = MW_OK;
    }
    mw_memzero(buf, len);
    free(buf);
    return rc;
}
#endif

static mw_err history_write_key(const char *path, const char *secret)
{
    size_t len = strlen(secret);

    if (!history_secret_ok(secret, len))
        return MW_ERR_INVALID;
    return mw_atomic_write(path, secret, len);
}

static mw_err derive_key(const char *passphrase, const unsigned char *salt,
                         unsigned long long opslimit,
                         unsigned long long memlimit,
                         unsigned char key[MW_HISTORY_KEY_MAX])
{
    if (crypto_pwhash(key, MW_HISTORY_KEY_MAX, passphrase,
                      strlen(passphrase), salt, opslimit, memlimit,
                      crypto_pwhash_ALG_ARGON2ID13) != 0)
        return MW_ERR_NOMEM;
    return MW_OK;
}

/* Builds the plaintext image of the record list into a heap buffer. */
static mw_err build_plaintext(const mw_history *h, unsigned char **out,
                              size_t *out_len)
{
    size_t cap = 1;
    size_t used = 0;
    char *text;
    size_t i;

    for (i = 0; i < h->count; i++)
        cap += strlen(h->sites[i].host) + strlen(h->sites[i].ip) + 2;
    text = mw_calloc(cap, 1);
    if (!text)
        return MW_ERR_NOMEM;
    for (i = 0; i < h->count; i++) {
        int n = snprintf(text + used, cap - used, "%s\t%s\n",
                         h->sites[i].host, h->sites[i].ip);

        if (n < 0 || (size_t)n >= cap - used) {
            free(text);
            return MW_ERR_RANGE;
        }
        used += (size_t)n;
    }
    *out = (unsigned char *)text;
    *out_len = used;
    return MW_OK;
}

/* Parses the plaintext image into a new record array. The caller swaps it in
 * only after this succeeds, so a damaged file leaves the store untouched. */
static mw_err parse_plaintext(mw_history *h, const char *text, size_t len)
{
    mw_history_site *sites;
    size_t count = 0;
    size_t line = 0;
    size_t i;

    sites = mw_calloc(MW_HISTORY_MAX, sizeof sites[0]);
    if (!sites)
        return MW_ERR_NOMEM;
    for (i = 0; i <= len; i++) {
        if (i == len || text[i] == '\n') {
            size_t line_len = i - line;
            const char *tab;
            size_t host_len;

            if (line_len == 0) {
                line = i + 1;
                continue;
            }
            tab = memchr(text + line, '\t', line_len);
            if (!tab || count == MW_HISTORY_MAX) {
                mw_memzero(sites, MW_HISTORY_MAX * sizeof sites[0]);
                free(sites);
                return MW_ERR_PARSE;
            }
            host_len = (size_t)(tab - (text + line));
            /* An empty ip after the tab is valid; a missing or oversized host
             * or ip is not. */
            if (host_len == 0 || host_len >= MW_HISTORY_HOST_MAX ||
                line_len - host_len - 1 >= MW_HISTORY_IP_MAX) {
                mw_memzero(sites, MW_HISTORY_MAX * sizeof sites[0]);
                free(sites);
                return MW_ERR_PARSE;
            }
            memcpy(sites[count].host, text + line, host_len);
            sites[count].host[host_len] = '\0';
            memcpy(sites[count].ip, tab + 1, line_len - host_len - 1);
            sites[count].ip[line_len - host_len - 1] = '\0';
            if (!site_valid(sites[count].host, sites[count].ip)) {
                mw_memzero(sites, MW_HISTORY_MAX * sizeof sites[0]);
                free(sites);
                return MW_ERR_PARSE;
            }
            count++;
            line = i + 1;
        }
    }
    free_sites(h);
    h->sites = sites;
    h->count = count;
    h->capacity = MW_HISTORY_MAX;
    return MW_OK;
}

mw_err mw_history_open(mw_history *h, const char *path)
{
    if (!h || !path || strlen(path) >= sizeof h->path)
        return MW_ERR_INVALID;
    if (!history_sodium_ready())
        return MW_ERR_IO;
    memset(h, 0, sizeof *h);
    (void)snprintf(h->path, sizeof h->path, "%s", path);
    h->locked = 1;
    h->exists = mw_file_exists(path);
    return MW_OK;
}

mw_err mw_history_create(mw_history *h, const char *passphrase)
{
    size_t len;
    mw_err rc;

    if (!h || !passphrase || h->path[0] == '\0')
        return MW_ERR_INVALID;
    if (!history_sodium_ready())
        return MW_ERR_IO;
    if (h->locked != 1 || h->exists)
        return MW_ERR_INVALID;
    len = strlen(passphrase);
    if (len < MW_HISTORY_PASS_MIN || len >= MW_HISTORY_PASS_MAX)
        return MW_ERR_INVALID;

    randombytes_buf(h->salt, sizeof h->salt);
    h->opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    h->memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
    rc = derive_key(passphrase, h->salt, h->opslimit, h->memlimit, h->key);
    if (rc != MW_OK)
        return rc;
    free_sites(h);
    h->locked = 0;
    rc = mw_history_save(h);
    if (!mw_err_committed(rc)) {
        (void)mw_history_lock(h);
        return rc;
    }
    return rc;
}

mw_err mw_history_save_key(mw_history *h, const char *passphrase)
{
    char keypath[MW_HISTORY_KEY_PATH_MAX];
    mw_err rc;

    if (!h || !passphrase || h->path[0] == '\0')
        return MW_ERR_INVALID;
    if (!history_secret_ok(passphrase, strlen(passphrase)))
        return MW_ERR_INVALID;
    rc = history_key_path(h->path, keypath, sizeof keypath);
    if (rc != MW_OK)
        return rc;
    return history_write_key(keypath, passphrase);
}

int mw_history_has_saved_key(const mw_history *h)
{
    char keypath[MW_HISTORY_KEY_PATH_MAX];

    if (!h || h->path[0] == '\0' ||
        history_key_path(h->path, keypath, sizeof keypath) != MW_OK)
        return 0;
    return mw_file_exists(keypath);
}

int mw_history_passphrase_matches(const mw_history *h, const char *passphrase)
{
    unsigned char key[MW_HISTORY_KEY_MAX] = {0};
    int match = 0;

    if (!h || h->locked || !passphrase)
        return 0;
    if (derive_key(passphrase, h->salt, h->opslimit, h->memlimit, key) ==
        MW_OK)
        match = sodium_memcmp(key, h->key, sizeof key) == 0;
    mw_memzero(key, sizeof key);
    return match;
}

mw_err mw_history_auto_unlock(mw_history *h)
{
    char keypath[MW_HISTORY_KEY_PATH_MAX];
    char key[MW_HISTORY_PASS_MAX] = {0};
    mw_err rc;

    if (!h || h->path[0] == '\0' || h->locked != 1)
        return MW_ERR_INVALID;
    if (!history_sodium_ready())
        return MW_ERR_IO;
    rc = history_key_path(h->path, keypath, sizeof keypath);
    if (rc != MW_OK)
        return rc;
    rc = history_read_key(keypath, key);
    if (rc == MW_ERR_NOTFOUND) {
        unsigned char raw[32];
        static const char digits[] = "0123456789abcdef";
        size_t i;

        if (h->exists) {
            rc = MW_ERR_NOTFOUND;
            goto out;
        }
        randombytes_buf(raw, sizeof raw);
        for (i = 0; i < sizeof raw; i++) {
            key[2 * i] = digits[raw[i] >> 4];
            key[2 * i + 1] = digits[raw[i] & 0x0f];
        }
        key[sizeof raw * 2] = '\0';
        mw_memzero(raw, sizeof raw);
        rc = history_write_key(keypath, key);
        if (!mw_err_committed(rc))
            goto out;
        rc = mw_history_create(h, key);
        goto out;
    }
    if (rc != MW_OK)
        goto out;
    if (h->exists)
        rc = mw_history_unlock(h, key);
    else
        rc = mw_history_create(h, key);
out:
    mw_memzero(key, sizeof key);
    return rc;
}

mw_err mw_history_unlock(mw_history *h, const char *passphrase)
{
    unsigned char *file = NULL;
    size_t file_len = 0;
    unsigned char *plain = NULL;
    unsigned char key[MW_HISTORY_KEY_MAX] = {0};
    unsigned char salt[MW_HISTORY_SALT_LEN] = {0};
    unsigned long long opslimit = 0, memlimit = 0;
    crypto_secretstream_xchacha20poly1305_state st;
    unsigned char tag = 0;
    unsigned long long plain_len = 0;
    mw_err rc = MW_ERR_INVALID;

    memset(&st, 0, sizeof st);
    if (!h || !passphrase || h->locked != 1)
        goto out;
    if (!history_sodium_ready()) {
        rc = MW_ERR_IO;
        goto out;
    }
    rc = read_all(h->path, &file, &file_len);
    if (rc != MW_OK)
        goto out;
    if (file_len < MW_HISTORY_HEAD_LEN + MW_HISTORY_STREAM_HEAD +
                       crypto_secretstream_xchacha20poly1305_ABYTES ||
        memcmp(file, MW_HISTORY_MAGIC, MW_HISTORY_MAGIC_LEN) != 0) {
        rc = MW_ERR_PARSE;
        goto out;
    }
    memcpy(salt, file + MW_HISTORY_MAGIC_LEN, sizeof salt);
    opslimit = get_le64(file + MW_HISTORY_MAGIC_LEN + sizeof salt);
    memlimit = get_le64(file + MW_HISTORY_MAGIC_LEN + sizeof salt + 8);
    if (opslimit < 1 || opslimit > MW_HISTORY_OPS_MAX || memlimit < 8192 ||
        memlimit > MW_HISTORY_MEM_MAX) {
        rc = MW_ERR_PARSE;
        goto out;
    }

    rc = derive_key(passphrase, salt, opslimit, memlimit, key);
    if (rc != MW_OK)
        goto out;

    /* One message: any single changed byte fails the tag check, which is why
     * a wrong passphrase and a tampered file need no separate detection. */
    if (crypto_secretstream_xchacha20poly1305_init_pull(
            &st, file + MW_HISTORY_HEAD_LEN, key) != 0) {
        rc = MW_ERR_INVALID;
        goto out;
    }
    plain = mw_calloc((size_t)file_len, 1);
    if (!plain) {
        rc = MW_ERR_NOMEM;
        goto out;
    }
    if (crypto_secretstream_xchacha20poly1305_pull(
            &st, plain, &plain_len, &tag,
            file + MW_HISTORY_HEAD_LEN + MW_HISTORY_STREAM_HEAD,
            file_len - MW_HISTORY_HEAD_LEN - MW_HISTORY_STREAM_HEAD,
            NULL, 0) != 0 ||
        tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
        rc = MW_ERR_INVALID;
        goto out;
    }
    rc = parse_plaintext(h, (const char *)plain, (size_t)plain_len);
    if (rc == MW_ERR_PARSE) {
        rc = MW_ERR_INVALID; /* authenticated but unparseable: damage */
        goto out;
    }
    if (rc != MW_OK)
        goto out;
    memcpy(h->key, key, sizeof h->key);
    memcpy(h->salt, salt, sizeof h->salt);
    h->opslimit = opslimit;
    h->memlimit = memlimit;
    h->locked = 0;
    h->exists = 1;
    rc = MW_OK;

out:
    mw_memzero(&st, sizeof st);
    mw_memzero(key, sizeof key);
    if (file) {
        mw_memzero(file, file_len);
        free(file);
    }
    if (plain) {
        mw_memzero(plain, (size_t)file_len);
        free(plain);
    }
    return rc;
}

mw_err mw_history_lock(mw_history *h)
{
    if (!h)
        return MW_ERR_INVALID;
    free_sites(h);
    mw_memzero(h->key, sizeof h->key);
    mw_memzero(h->salt, sizeof h->salt);
    h->opslimit = 0;
    h->memlimit = 0;
    h->locked = 1;
    return MW_OK;
}

mw_err mw_history_save(mw_history *h)
{
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    unsigned char *file = NULL;
    size_t file_cap;
    size_t used = MW_HISTORY_HEAD_LEN + MW_HISTORY_STREAM_HEAD;
    crypto_secretstream_xchacha20poly1305_state st;
    mw_err rc;

    if (!h || h->locked)
        return MW_ERR_INVALID;
    rc = build_plaintext(h, &plain, &plain_len);
    if (rc != MW_OK)
        return rc;
    file_cap = used + plain_len + crypto_secretstream_xchacha20poly1305_ABYTES;
    file = mw_calloc(file_cap, 1);
    if (!file) {
        mw_memzero(plain, plain_len);
        free(plain);
        return MW_ERR_NOMEM;
    }
    memcpy(file, MW_HISTORY_MAGIC, MW_HISTORY_MAGIC_LEN);
    memcpy(file + MW_HISTORY_MAGIC_LEN, h->salt, sizeof h->salt);
    put_le64(file + MW_HISTORY_MAGIC_LEN + sizeof h->salt, h->opslimit);
    put_le64(file + MW_HISTORY_MAGIC_LEN + sizeof h->salt + 8, h->memlimit);
    (void)crypto_secretstream_xchacha20poly1305_init_push(
        &st, file + MW_HISTORY_HEAD_LEN, h->key);
    (void)crypto_secretstream_xchacha20poly1305_push(
        &st, file + used, NULL, plain, (unsigned long long)plain_len, NULL, 0,
        crypto_secretstream_xchacha20poly1305_TAG_FINAL);
    mw_memzero(&st, sizeof st);
    used += plain_len + crypto_secretstream_xchacha20poly1305_ABYTES;

    rc = write_atomic(h->path, file, used);
    if (mw_err_committed(rc))
        h->exists = 1;
    mw_memzero(plain, plain_len);
    free(plain);
    mw_memzero(file, file_cap);
    free(file);
    return rc;
}

/* Copies the record list so a mutator can work on it without touching the
 * live store until the encrypted file write commits. */
static mw_err clone_record_list(const mw_history *h, mw_history *copy)
{
    *copy = *h;
    copy->sites = NULL;
    copy->count = 0;
    copy->capacity = 0;
    if (h->capacity > 0) {
        copy->sites = mw_calloc(h->capacity, sizeof copy->sites[0]);
        if (!copy->sites) {
            mw_memzero(copy, sizeof *copy);
            return MW_ERR_NOMEM;
        }
        if (h->count > 0)
            memcpy(copy->sites, h->sites, h->count * sizeof copy->sites[0]);
        copy->count = h->count;
        copy->capacity = h->capacity;
    }
    return MW_OK;
}

/* Moves a successfully saved record list from the working copy into h. */
static void adopt_record_list(mw_history *h, mw_history *copy)
{
    free_sites(h);
    h->sites = copy->sites;
    h->count = copy->count;
    h->capacity = copy->capacity;
    h->exists = copy->exists;
    copy->sites = NULL;
    copy->count = 0;
    copy->capacity = 0;
    mw_memzero(copy, sizeof *copy);
}

static mw_err save_updated_copy(mw_history *h, mw_history *copy)
{
    mw_err rc = mw_history_save(copy);

    if (!mw_err_committed(rc)) {
        free_sites(copy);
        mw_memzero(copy, sizeof *copy);
        return rc;
    }
    adopt_record_list(h, copy);
    return rc;
}

mw_err mw_history_put(mw_history *h, const char *host, const char *ip)
{
    mw_history_site *grown;
    size_t i;

    if (!h || !host || !ip || h->locked || !site_valid(host, ip))
        return MW_ERR_INVALID;
    for (i = 0; i < h->count; i++) {
        if (strcmp(h->sites[i].host, host) == 0) {
            (void)snprintf(h->sites[i].ip, sizeof h->sites[i].ip, "%s", ip);
            return MW_OK;
        }
    }
    if (h->count == h->capacity) {
        size_t capacity = h->capacity ? h->capacity * 2 : 16;

        if (capacity > MW_HISTORY_MAX)
            capacity = MW_HISTORY_MAX;
        if (h->count == capacity)
            return MW_ERR_RANGE;
        grown = mw_realloc_array(h->sites, capacity, sizeof h->sites[0]);
        if (!grown)
            return MW_ERR_NOMEM;
        memset(grown + h->capacity, 0,
               (capacity - h->capacity) * sizeof grown[0]);
        h->sites = grown;
        h->capacity = capacity;
    }
    memset(&h->sites[h->count], 0, sizeof h->sites[0]);
    (void)snprintf(h->sites[h->count].host, sizeof h->sites[0].host, "%s",
                   host);
    (void)snprintf(h->sites[h->count].ip, sizeof h->sites[0].ip, "%s", ip);
    h->count++;
    return MW_OK;
}

const mw_history_site *mw_history_find(const mw_history *h, const char *host)
{
    size_t i;

    if (!h || h->locked || !host)
        return NULL;
    for (i = 0; i < h->count; i++) {
        if (strcmp(h->sites[i].host, host) == 0)
            return &h->sites[i];
    }
    return NULL;
}

mw_err mw_history_forget(mw_history *h, const char *host)
{
    size_t i;

    if (!h || !host || h->locked)
        return MW_ERR_INVALID;
    for (i = 0; i < h->count; i++) {
        if (strcmp(h->sites[i].host, host) == 0) {
            memmove(&h->sites[i], &h->sites[i + 1],
                    (h->count - i - 1) * sizeof h->sites[0]);
            h->count--;
            memset(&h->sites[h->count], 0, sizeof h->sites[0]);
            return MW_OK;
        }
    }
    return MW_ERR_NOTFOUND;
}

mw_err mw_history_wipe(mw_history *h)
{
    if (!h || h->locked)
        return MW_ERR_INVALID;
    free_sites(h); /* zeroes the records before freeing them */
    return MW_OK;
}

mw_err mw_history_put_save(mw_history *h, const char *host, const char *ip)
{
    mw_history copy;
    mw_err rc;

    if (!h || !host || !ip || h->locked || !site_valid(host, ip))
        return MW_ERR_INVALID;
    rc = clone_record_list(h, &copy);
    if (rc != MW_OK)
        return rc;
    rc = mw_history_put(&copy, host, ip);
    if (rc != MW_OK) {
        free_sites(&copy);
        mw_memzero(&copy, sizeof copy);
        return rc;
    }
    return save_updated_copy(h, &copy);
}

mw_err mw_history_forget_save(mw_history *h, const char *host)
{
    mw_history copy;
    mw_err rc;

    if (!h || !host || h->locked)
        return MW_ERR_INVALID;
    rc = clone_record_list(h, &copy);
    if (rc != MW_OK)
        return rc;
    rc = mw_history_forget(&copy, host);
    if (rc != MW_OK) {
        free_sites(&copy);
        mw_memzero(&copy, sizeof copy);
        return rc;
    }
    return save_updated_copy(h, &copy);
}

mw_err mw_history_wipe_save(mw_history *h)
{
    mw_history copy;
    mw_err rc;

    if (!h || h->locked)
        return MW_ERR_INVALID;
    copy = *h;
    copy.sites = NULL;
    copy.count = 0;
    copy.capacity = 0;
    rc = mw_history_save(&copy);
    if (!mw_err_committed(rc)) {
        mw_memzero(&copy, sizeof copy);
        return rc;
    }
    free_sites(h);
    h->exists = copy.exists;
    mw_memzero(&copy, sizeof copy);
    return rc;
}

int mw_history_unlocked(const mw_history *h)
{
    return h && !h->locked;
}

size_t mw_history_count(const mw_history *h)
{
    return h ? h->count : 0;
}
