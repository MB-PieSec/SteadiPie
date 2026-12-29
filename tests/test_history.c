/* Encrypted site history (M7.1): round trip, wrong passphrase, tampering,
 * atomic file mode, and locking wiping the key and the records. */
#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/history.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static char test_file[512];
#define TEST_FILE test_file

static const char passphrase[] = "correct horse battery staple";
static const char wrong[] = "incorrect horse battery staple";

static size_t file_size(const char *path)
{
    struct stat st;

    if (stat(path, &st) != 0)
        return 0;
    return (size_t)st.st_size;
}

/* Flips the last byte of the ciphertext, which breaks the whole
 * secretstream message but leaves the magic readable. */
static int corrupt_byte(const char *path)
{
    unsigned char byte = 0;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    int ok = 0;

    if (fd < 0)
        return 0;
    if (lseek(fd, -1, SEEK_END) >= 0 && read(fd, &byte, 1) == 1) {
        byte ^= 0x01;
        if (lseek(fd, -1, SEEK_END) >= 0 && write(fd, &byte, 1) == 1)
            ok = 1;
    }
    if (close(fd) != 0)
        ok = 0;
    return ok;
}

static int copy_file(const char *from, const char *to)
{
    char buf[4096];
    int in = open(from, O_RDONLY | O_CLOEXEC);
    int out = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ssize_t n;
    int ok = 1;

    if (in < 0 || out < 0) {
        if (in >= 0)
            (void)close(in);
        if (out >= 0)
            (void)close(out);
        return 0;
    }
    while ((n = read(in, buf, sizeof buf)) > 0) {
        if (write(out, buf, (size_t)n) < 0) {
            ok = 0;
            break;
        }
    }
    if (n < 0)
        ok = 0;
    if (close(in) != 0)
        ok = 0;
    if (close(out) != 0)
        ok = 0;
    return ok;
}

int main(void)
{
    mw_history h;
    const mw_history_site *site;
    struct stat st;
    int i;

    if (snprintf(test_file, sizeof test_file, "%s/history_test-%ld.bin",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof test_file)
        return 1;
    (void)unlink(TEST_FILE);

    /* NULL arguments are refused before touching any file. */
    MW_CHECK(mw_history_open(NULL, "x") == MW_ERR_INVALID);
    MW_CHECK(mw_history_open(&h, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_history_create(NULL, passphrase) == MW_ERR_INVALID);
    MW_CHECK(mw_history_unlock(NULL, passphrase) == MW_ERR_INVALID);
    MW_CHECK(mw_history_lock(NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_history_save(NULL) == MW_ERR_INVALID);

    /* A missing file is not an error until an unlock is attempted. */
    MW_CHECK(mw_history_open(&h, TEST_FILE) == MW_OK);
    MW_CHECK(h.locked == 1 && h.exists == 0 && h.count == 0);
    MW_CHECK(!mw_history_unlocked(&h));
    MW_CHECK(mw_history_count(&h) == 0);
    MW_CHECK(mw_history_unlock(&h, passphrase) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_history_save(&h) == MW_ERR_INVALID); /* nothing to encrypt */
    MW_CHECK(mw_history_put(&h, "example.com", "203.0.113.7") ==
             MW_ERR_INVALID); /* locked */
    MW_CHECK(mw_history_forget(&h, "example.com") == MW_ERR_INVALID);
    MW_CHECK(mw_history_wipe(&h) == MW_ERR_INVALID);

    /* Creating needs a real passphrase (MW_HISTORY_PASS_MIN). */
    MW_CHECK(mw_history_create(&h, "short") == MW_ERR_INVALID);
    MW_CHECK(mw_history_create(&h, passphrase) == MW_OK);
    MW_CHECK(mw_history_unlocked(&h));
    MW_CHECK(file_size(TEST_FILE) > 0);

    /* The file is private, regardless of the umask. */
    MW_CHECK(stat(TEST_FILE, &st) == 0 && (st.st_mode & 0777) == 0600);

    MW_CHECK(mw_history_put(&h, "example.com", "203.0.113.7") == MW_OK);
    MW_CHECK(mw_history_put(&h, "bank.example", "203.0.113.7") == MW_OK);
    MW_CHECK(mw_history_passphrase_matches(&h, passphrase) == 1);
    MW_CHECK(mw_history_passphrase_matches(&h, wrong) == 0);
    /* Same host updates its IP instead of adding a second record. */
    MW_CHECK(mw_history_put(&h, "example.com", "198.51.100.4") == MW_OK);
    MW_CHECK(mw_history_count(&h) == 2);
    site = mw_history_find(&h, "example.com");
    MW_CHECK(site != NULL);
    if (site)
        MW_CHECK_STR(site->ip, "198.51.100.4");
    MW_CHECK(mw_history_find(&h, "unknown.example") == NULL);

    /* Line breaks and control bytes would break the record format. */
    MW_CHECK(mw_history_put(&h, "bad\nhost", "") == MW_ERR_INVALID);
    MW_CHECK(mw_history_put(&h, "bad\thost", "") == MW_ERR_INVALID);
    MW_CHECK(mw_history_put(&h, "", "") == MW_ERR_INVALID);
    MW_CHECK(mw_history_put(&h, "example.com", "bad\nip") ==
             MW_ERR_INVALID);
    MW_CHECK(mw_history_put(&h, "example.com", "bad ip") == MW_ERR_INVALID);

    /* Forget drops one record (M7.4); wipe drops the rest but keeps the key so
     * the empty store can still be saved. */
    MW_CHECK(mw_history_forget(&h, "unknown.example") == MW_ERR_NOTFOUND);
    MW_CHECK(mw_history_forget(&h, "example.com") == MW_OK);
    MW_CHECK(mw_history_count(&h) == 1);
    MW_CHECK(mw_history_find(&h, "example.com") == NULL);
    MW_CHECK(mw_history_put(&h, "example.com", "198.51.100.4") == MW_OK);
    MW_CHECK(mw_history_wipe(&h) == MW_OK);
    MW_CHECK(mw_history_count(&h) == 0);
    MW_CHECK(mw_history_find(&h, "bank.example") == NULL);
    MW_CHECK(mw_history_save(&h) == MW_OK);
    MW_CHECK(mw_history_put(&h, "example.com", "198.51.100.4") == MW_OK);
    MW_CHECK(mw_history_put(&h, "bank.example", "203.0.113.7") == MW_OK);

    MW_CHECK(mw_history_save(&h) == MW_OK);

    /* A saved store survives lock/reopen/unlock with the same records, and
     * locking wipes the key and drops the records from memory. */
    MW_CHECK(mw_history_lock(&h) == MW_OK);
    MW_CHECK(!mw_history_unlocked(&h));
    MW_CHECK(mw_history_count(&h) == 0);
    for (i = 0; i < MW_HISTORY_KEY_MAX && h.key[i] == 0; i++)
        ;
    MW_CHECK(i == MW_HISTORY_KEY_MAX); /* whole key is zero */
    for (i = 0; i < (int)sizeof h.salt && h.salt[i] == 0; i++)
        ;
    MW_CHECK(i == (int)sizeof h.salt); /* whole salt is zero */

    /* An empty store round-trips too: create a second file with no records. */
    {
        char empty[1024];

        (void)snprintf(empty, sizeof empty, "%s.empty", TEST_FILE);
        (void)unlink(empty);
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        MW_CHECK(mw_history_open(&h, empty) == MW_OK);
        MW_CHECK(mw_history_create(&h, passphrase) == MW_OK);
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        MW_CHECK(mw_history_open(&h, empty) == MW_OK);
        MW_CHECK(mw_history_unlock(&h, passphrase) == MW_OK);
        MW_CHECK(mw_history_count(&h) == 0);
        MW_CHECK(mw_history_save(&h) == MW_OK); /* still writable */
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        (void)unlink(empty);
    }

    MW_CHECK(mw_history_open(&h, TEST_FILE) == MW_OK);
    MW_CHECK(h.exists == 1);
    MW_CHECK(mw_history_unlock(&h, wrong) == MW_ERR_INVALID);
    MW_CHECK(!mw_history_unlocked(&h));
    MW_CHECK(mw_history_unlock(&h, passphrase) == MW_OK);
    MW_CHECK(mw_history_count(&h) == 2);
    site = mw_history_find(&h, "bank.example");
    MW_CHECK(site != NULL);
    if (site)
        MW_CHECK_STR(site->ip, "203.0.113.7");

    /* One flipped byte anywhere fails the tag check. */
    {
        char corrupt[1024];

        (void)snprintf(corrupt, sizeof corrupt, "%s.bad", TEST_FILE);
        MW_CHECK(copy_file(TEST_FILE, corrupt));
        MW_CHECK(corrupt_byte(corrupt));
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        MW_CHECK(mw_history_open(&h, corrupt) == MW_OK);
        MW_CHECK(mw_history_unlock(&h, passphrase) == MW_ERR_INVALID);
        MW_CHECK(!mw_history_unlocked(&h));
        (void)unlink(corrupt);
    }

    /* Truncation and a wrong magic are rejected before any decryption. */
    {
        char cut[1024];
        int fd;

        (void)snprintf(cut, sizeof cut, "%s.cut", TEST_FILE);
        MW_CHECK(copy_file(TEST_FILE, cut));
        fd = open(cut, O_WRONLY | O_TRUNC | O_CLOEXEC);
        if (fd >= 0)
            (void)close(fd);
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        MW_CHECK(mw_history_open(&h, cut) == MW_OK);
        MW_CHECK(mw_history_unlock(&h, passphrase) == MW_ERR_PARSE);
        (void)unlink(cut);
    }

    /* Hostile/corrupt KDF parameters above the bounded interactive ceiling
     * are rejected before Argon2 runs (no 1 GiB allocation). */
    {
        char badkdf[1024];
        int fd;
        unsigned char huge_mem[8] = { 0, 0, 0, 0x40, 0, 0, 0, 0 };

        (void)snprintf(badkdf, sizeof badkdf, "%s.kdf", TEST_FILE);
        MW_CHECK(copy_file(TEST_FILE, badkdf));
        fd = open(badkdf, O_WRONLY | O_CLOEXEC);
        MW_CHECK(fd >= 0);
        if (fd >= 0) {
            MW_CHECK(lseek(fd, 32, SEEK_SET) == 32);
            MW_CHECK(write(fd, huge_mem, sizeof huge_mem) ==
                     (ssize_t)sizeof huge_mem);
            MW_CHECK(close(fd) == 0);
        }
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        MW_CHECK(mw_history_open(&h, badkdf) == MW_OK);
        MW_CHECK(mw_history_unlock(&h, passphrase) == MW_ERR_PARSE);
        MW_CHECK(!mw_history_unlocked(&h));
        (void)unlink(badkdf);
    }

    /* A wrong magic is rejected even when the length is valid. */
    {
        char badmagic[1024];
        int fd;

        (void)snprintf(badmagic, sizeof badmagic, "%s.magic", TEST_FILE);
        MW_CHECK(copy_file(TEST_FILE, badmagic));
        fd = open(badmagic, O_WRONLY | O_CLOEXEC);
        MW_CHECK(fd >= 0);
        if (fd >= 0) {
            MW_CHECK(write(fd, "BADMAGIC", 8) == 8);
            MW_CHECK(close(fd) == 0);
        }
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        MW_CHECK(mw_history_open(&h, badmagic) == MW_OK);
        MW_CHECK(mw_history_unlock(&h, passphrase) == MW_ERR_PARSE);
        MW_CHECK(!mw_history_unlocked(&h));
        (void)unlink(badmagic);
    }

    /* A second create is refused: only an unlock can open an existing file. */
    MW_CHECK(mw_history_lock(&h) == MW_OK);
    MW_CHECK(mw_history_open(&h, TEST_FILE) == MW_OK);
    MW_CHECK(mw_history_create(&h, passphrase) == MW_ERR_INVALID);

    /* Creating where the file could not be written leaves the store locked. */
    MW_CHECK(mw_history_lock(&h) == MW_OK);
    MW_CHECK(mw_history_open(&h, MW_TEST_TMP_DIR "/no-such-dir/x.bin") ==
             MW_OK);
    MW_CHECK(mw_history_create(&h, passphrase) == MW_ERR_IO);
    MW_CHECK(!mw_history_unlocked(&h));

    /* Transactional put/forget/wipe helpers (Batch J, BUG-037): success
     * updates memory and disk together; a pre-commit save failure leaves the
     * in-memory records and the on-disk file unchanged. */
    {
        char txdir[1024], txold[1024], txpath[2048], txoldpath[2048];
        mw_history tx;
        const mw_history_site *txsite;
        int fd;

        (void)snprintf(txdir, sizeof txdir, "%s.tx", TEST_FILE);
        (void)snprintf(txold, sizeof txold, "%s.old", TEST_FILE);
        (void)snprintf(txpath, sizeof txpath, "%s/hist.bin", txdir);
        (void)snprintf(txoldpath, sizeof txoldpath, "%s/hist.bin", txold);
        (void)rmdir(txdir);
        (void)unlink(txdir);
        (void)unlink(txpath);
        (void)unlink(txoldpath);
        (void)rmdir(txold);
        MW_CHECK(mkdir(txdir, 0700) == 0);
        (void)unlink(txpath);
        MW_CHECK(mw_history_open(&tx, txpath) == MW_OK);
        MW_CHECK(mw_history_create(&tx, passphrase) == MW_OK);
        MW_CHECK(mw_history_put_save(&tx, "a.example", "203.0.113.7") ==
                 MW_OK);
        MW_CHECK(mw_history_put_save(&tx, "b.example", "203.0.113.7") ==
                 MW_OK);
        MW_CHECK(mw_history_count(&tx) == 2);
        MW_CHECK(mw_history_forget_save(&tx, "missing.example") ==
                 MW_ERR_NOTFOUND);
        MW_CHECK(mw_history_count(&tx) == 2);

        /* Swap the parent directory with a regular file so atomic temp
         * creation fails before rename, regardless of test privileges. */
        MW_CHECK(rename(txdir, txold) == 0);
        fd = open(txdir, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        MW_CHECK(fd >= 0);
        if (fd >= 0)
            (void)close(fd);
        MW_CHECK(mw_history_put_save(&tx, "a.example", "198.51.100.4") ==
                 MW_ERR_IO);
        txsite = mw_history_find(&tx, "a.example");
        MW_CHECK(txsite != NULL && strcmp(txsite->ip, "203.0.113.7") == 0);
        MW_CHECK(mw_history_forget_save(&tx, "a.example") == MW_ERR_IO);
        MW_CHECK(mw_history_count(&tx) == 2);
        MW_CHECK(mw_history_wipe_save(&tx) == MW_ERR_IO);
        MW_CHECK(mw_history_count(&tx) == 2);
        /* Direct save after unlock also fails without dropping memory. */
        MW_CHECK(mw_history_save(&tx) == MW_ERR_IO);
        MW_CHECK(mw_history_count(&tx) == 2);
        MW_CHECK(mw_history_unlocked(&tx));
        (void)unlink(txdir);
        MW_CHECK(rename(txold, txdir) == 0);

        MW_CHECK(mw_history_forget_save(&tx, "a.example") == MW_OK);
        MW_CHECK(mw_history_count(&tx) == 1);
        MW_CHECK(mw_history_lock(&tx) == MW_OK);
        MW_CHECK(mw_history_open(&tx, txpath) == MW_OK);
        MW_CHECK(mw_history_unlock(&tx, passphrase) == MW_OK);
        MW_CHECK(mw_history_count(&tx) == 1);
        MW_CHECK(mw_history_find(&tx, "a.example") == NULL);
        MW_CHECK(mw_history_wipe_save(&tx) == MW_OK);
        MW_CHECK(mw_history_count(&tx) == 0);
        MW_CHECK(mw_history_lock(&tx) == MW_OK);
        MW_CHECK(mw_history_open(&tx, txpath) == MW_OK);
        MW_CHECK(mw_history_unlock(&tx, passphrase) == MW_OK);
        MW_CHECK(mw_history_count(&tx) == 0);
        MW_CHECK(mw_history_lock(&tx) == MW_OK);
        (void)unlink(txpath);
        MW_CHECK(rmdir(txdir) == 0);
    }

    /* Auto-unlock key file (M7.5): fresh store creates key 0600 and history;
     * restart auto-unlocks; bad permissions/symlink/key content stay locked;
     * legacy passphrase-only store unlocks once and saves a key. */
    {
        char auto_path[1024], auto_key[1024], legacy_path[1024];
        char legacy_key[1024], moved_key[1024];
        mw_history ah;
        struct stat kst;

        (void)snprintf(auto_path, sizeof auto_path, "%s.auto.bin", TEST_FILE);
        (void)snprintf(auto_key, sizeof auto_key, "%s.auto.bin.key", TEST_FILE);
        (void)snprintf(legacy_path, sizeof legacy_path, "%s.legacy.bin",
                       TEST_FILE);
        (void)snprintf(legacy_key, sizeof legacy_key, "%s.legacy.bin.key",
                       TEST_FILE);
        (void)snprintf(moved_key, sizeof moved_key, "%s.auto.bin.key.save",
                       TEST_FILE);
        (void)unlink(auto_path);
        (void)unlink(auto_key);
        (void)unlink(moved_key);
        (void)unlink(legacy_path);
        (void)unlink(legacy_key);

        MW_CHECK(mw_history_open(&ah, auto_path) == MW_OK);
        MW_CHECK(!mw_history_has_saved_key(&ah));
        MW_CHECK(mw_history_auto_unlock(&ah) == MW_OK);
        MW_CHECK(mw_history_unlocked(&ah));
        MW_CHECK(ah.exists == 1);
        MW_CHECK(mw_history_has_saved_key(&ah));
        MW_CHECK(stat(auto_key, &kst) == 0 && (kst.st_mode & 0777) == 0600);
        MW_CHECK(mw_history_put(&ah, "auto.example", "203.0.113.7") == MW_OK);
        MW_CHECK(mw_history_save(&ah) == MW_OK);
        MW_CHECK(mw_history_lock(&ah) == MW_OK);

        MW_CHECK(mw_history_open(&ah, auto_path) == MW_OK);
        MW_CHECK(mw_history_auto_unlock(&ah) == MW_OK);
        MW_CHECK(mw_history_unlocked(&ah));
        MW_CHECK(mw_history_count(&ah) == 1);
        MW_CHECK(mw_history_find(&ah, "auto.example") != NULL);
        MW_CHECK(mw_history_lock(&ah) == MW_OK);

        /* Group-readable key file is refused. */
        MW_CHECK(chmod(auto_key, 0644) == 0);
        MW_CHECK(mw_history_open(&ah, auto_path) == MW_OK);
        MW_CHECK(mw_history_auto_unlock(&ah) == MW_ERR_INVALID);
        MW_CHECK(!mw_history_unlocked(&ah));
        MW_CHECK(chmod(auto_key, 0600) == 0);

        /* A symlink at the key path is refused even if its target is valid. */
        MW_CHECK(rename(auto_key, moved_key) == 0);
        MW_CHECK(symlink(moved_key, auto_key) == 0);
        MW_CHECK(mw_history_open(&ah, auto_path) == MW_OK);
        MW_CHECK(mw_history_auto_unlock(&ah) != MW_OK);
        MW_CHECK(!mw_history_unlocked(&ah));
        (void)unlink(auto_key);
        MW_CHECK(rename(moved_key, auto_key) == 0);

        /* Legacy passphrase-only file stays locked until one manual unlock
         * saves the key. */
        MW_CHECK(mw_history_open(&ah, legacy_path) == MW_OK);
        MW_CHECK(mw_history_create(&ah, passphrase) == MW_OK);
        MW_CHECK(mw_history_lock(&ah) == MW_OK);
        (void)unlink(legacy_key);
        MW_CHECK(mw_history_open(&ah, legacy_path) == MW_OK);
        MW_CHECK(mw_history_auto_unlock(&ah) == MW_ERR_NOTFOUND);
        MW_CHECK(!mw_history_unlocked(&ah));
        MW_CHECK(mw_history_unlock(&ah, passphrase) == MW_OK);
        MW_CHECK(mw_history_save_key(&ah, passphrase) == MW_OK);
        MW_CHECK(mw_history_has_saved_key(&ah));
        MW_CHECK(mw_history_lock(&ah) == MW_OK);
        MW_CHECK(mw_history_open(&ah, legacy_path) == MW_OK);
        MW_CHECK(mw_history_auto_unlock(&ah) == MW_OK);
        MW_CHECK(mw_history_unlocked(&ah));
        MW_CHECK(mw_history_lock(&ah) == MW_OK);

        (void)unlink(auto_path);
        (void)unlink(auto_key);
        (void)unlink(legacy_path);
        (void)unlink(legacy_key);
    }

    (void)unlink(TEST_FILE);
    if (mw_test_failures)
        fprintf(stderr, "%d failure(s)\n", mw_test_failures);
    else
        printf("history: all checks passed\n");
    return mw_test_failures != 0;
}
