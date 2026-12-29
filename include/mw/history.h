#ifndef MW_HISTORY_H
#define MW_HISTORY_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <stddef.h>

/* Encrypted site memory (F6). One record per registrable domain: the hostname
 * and the public IP it was last visited with. Nothing else is stored — no
 * paths, no query strings, no timestamps yet.
 *
 * The whole file is one XChaCha20-Poly1305 secretstream message. The key comes
 * from a passphrase with Argon2id (salt and cost parameters in the file), so a
 * copy of the file is useless without the passphrase. By default the daemon
 * keeps the passphrase in a root-only/private key file (<path>.key, mode 0600
 * on Linux) and calls mw_history_auto_unlock() at startup so remembered sites
 * work without a manual unlock. While locked the daemon's resolver keeps site
 * checks off (F6); the kill switch is unaffected.
 *
 * File layout (little-endian integers, fixed widths):
 *     8   magic "MWHIST01"
 *    16   Argon2id salt
 *     8   opslimit
 *     8   memlimit
 *    24   secretstream header
 *     n   one secretstream message, tag FINAL
 * The plaintext is one "host<TAB>ip\n" line per site (ip may be empty).
 */

#define MW_HISTORY_MAX MW_IPC_HISTORY_MAX
#define MW_HISTORY_HOST_MAX MW_IPC_HISTORY_HOST_MAX
#define MW_HISTORY_IP_MAX MW_IPC_HISTORY_IP_MAX
#define MW_HISTORY_PASS_MIN MW_IPC_HISTORY_PASS_MIN
#define MW_HISTORY_PASS_MAX MW_IPC_HISTORY_PASS_MAX
#define MW_HISTORY_KEY_MAX    32
#define MW_HISTORY_PATH_MAX   512

typedef struct mw_history_site {
    char host[MW_HISTORY_HOST_MAX];
    char ip[MW_HISTORY_IP_MAX];
} mw_history_site;

typedef struct mw_history {
    char path[MW_HISTORY_PATH_MAX];
    int locked;  /* 1 until a successful unlock or create */
    int exists;  /* the file was found (or written) */
    unsigned char key[MW_HISTORY_KEY_MAX];
    unsigned char salt[16];
    unsigned long long opslimit;
    unsigned long long memlimit;
    mw_history_site *sites; /* NULL while locked */
    size_t count;
    size_t capacity;
} mw_history;

/* Prepares an empty, locked store for path. Expects unused or already locked
 * storage (lock first to drop an open store's records). The file is not read
 * here; that happens on unlock, so a wrong passphrase costs nothing at
 * startup. */
mw_err mw_history_open(mw_history *h, const char *path);

/* Derives a fresh key from passphrase (at least MW_HISTORY_PASS_MIN bytes) and
 * writes an empty history. MW_ERR_INVALID when the file already exists.
 * MW_ERR_DURABILITY means the file was replaced and the store stays unlocked
 * with h->exists set, but directory durability was not confirmed; treat as
 * committed-with-warning. Pre-commit write failures leave the store locked. */
mw_err mw_history_create(mw_history *h, const char *passphrase);

/* Auto-unlock key file (D3 key-file mode). <path>.key holds the passphrase in
 * mode 0600 (private ACL on Windows). auto_unlock:
 *  - key file readable: unlock existing history or create an empty one;
 *  - neither history nor key file exists: generate a random key, save it, and
 *    create an empty history;
 *  - history exists but key file is missing: return MW_ERR_NOTFOUND and leave
 *    the store locked (legacy passphrase-only file; unlock once to save a key).
 * The key file is validated (regular, owner, no group/world bits, printable
 * passphrase) before use. */
mw_err mw_history_auto_unlock(mw_history *h);
mw_err mw_history_save_key(mw_history *h, const char *passphrase);
int mw_history_has_saved_key(const mw_history *h);
/* 1 when passphrase derives the key of an unlocked store (used when the
 * daemon already auto-unlocked it but the UI list is locked and the user
 * elects to type a passphrase instead of the saved key). */
int mw_history_passphrase_matches(const mw_history *h, const char *passphrase);

/* Reads and decrypts path. MW_ERR_NOTFOUND when there is no file,
 * MW_ERR_INVALID for a wrong passphrase or a modified file (the two are
 * deliberately indistinguishable). */
mw_err mw_history_unlock(mw_history *h, const char *passphrase);

/* Wipes the key and every record. Safe on an already locked store. */
mw_err mw_history_lock(mw_history *h);

/* Re-encrypts and writes the store atomically (mode 0600, plus parent-dir
 * fsync). Fails while locked: there is no key to encrypt with.
 * MW_ERR_DURABILITY means the file was replaced and h->exists is set, but
 * directory durability was not confirmed; treat as committed-with-warning. */
mw_err mw_history_save(mw_history *h);

/* Adds host or replaces its IP when it is already known. The host is stored
 * as given; it must be 1..MW_HISTORY_HOST_MAX-1 printable ASCII bytes without
 * tabs or line breaks, and ip 0..MW_HISTORY_IP_MAX-1 of the same kind. */
mw_err mw_history_put(mw_history *h, const char *host, const char *ip);

/* The record for host, or NULL when it is unknown or the store is locked. */
const mw_history_site *mw_history_find(const mw_history *h, const char *host);

/* Removes host's record from memory (MW_ERR_NOTFOUND when it is not there).
 * Call mw_history_save afterwards to persist the change. */
mw_err mw_history_forget(mw_history *h, const char *host);

/* Drops every record from memory, keeping the key so an empty store can be
 * saved over the old file. MW_ERR_INVALID while locked. */
mw_err mw_history_wipe(mw_history *h);

/* Transactional variants of put/forget/wipe: first apply the same validation
 * and limit checks as the non-save counterpart, then work on a copy and adopt
 * the new record list only when the save committed (MW_OK or MW_ERR_DURABILITY,
 * with exists set). put_save can return MW_ERR_INVALID/MW_ERR_RANGE/NOMEM,
 * forget_save returns MW_ERR_NOTFOUND when absent, and all return
 * MW_ERR_INVALID while locked; a pre-commit save failure leaves both memory
 * and disk unchanged and returns the save error. */
mw_err mw_history_put_save(mw_history *h, const char *host, const char *ip);
mw_err mw_history_forget_save(mw_history *h, const char *host);
mw_err mw_history_wipe_save(mw_history *h);

int mw_history_unlocked(const mw_history *h);
size_t mw_history_count(const mw_history *h);

#endif /* MW_HISTORY_H */
