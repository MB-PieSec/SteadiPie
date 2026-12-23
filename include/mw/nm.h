#ifndef MW_NM_H
#define MW_NM_H

#include <mw/err.h>
#include <mw/resolvconf.h>
#include <stddef.h>

/* NetworkManager DNS suppression (M4.2c), through the nmcli CLI: the same
 * exec-with-argv rule as the nft and resolved backends, no libnm dependency.
 *
 * NetworkManager owns DNS for its connections and overwrites both resolv.conf
 * and resolved's per-link servers whenever a link changes. A drop-in with
 * "[main] dns=none" makes it leave DNS alone; "nmcli general reload" makes the
 * change live, and the reverse reload on stop returns DNS management to it.
 * The drop-in is saved and restored like resolv.conf, so a crash is recoverable
 * on the next start. Nothing else under /etc/NetworkManager is edited.
 *
 * Missing NetworkManager/nmcli returns MW_ERR_NOTFOUND and is recorded as
 * cleanly skipped; a running manager refusing reload returns MW_ERR_IO and
 * is an error/partial takeover, never silently skipped. nmcli exit 8
 * (NetworkManager not running yet, normal at boot before network-pre.target)
 * keeps the drop-in in place: the manager reads it on its next start. A
 * rollback or reload that cannot finish keeps the captured state so a later
 * mw_nm_restore() can retry it. After the drop-in itself has been restored
 * but the reload fails, a durable reload-pending marker beside the drop-in
 * survives process exit; the next mw_nm_apply() or mw_nm_restore() retries
 * the reload first. */

#define MW_NM_DEFAULT_DIR "/etc/NetworkManager/conf.d"

typedef struct mw_nm {
    mw_resolvconf conf; /* the drop-in: backup, marker, crash recovery */
    mw_resolvconf marker; /* durable reload-pending marker while retrying */
    char path[MW_RC_PATH_MAX];
    char marker_path[MW_RC_PATH_MAX];
    int active; /* the drop-in is in place and nmcli accepted it */
    int file_restored; /* file restore succeeded; only the reload retry remains */
    int marker_active; /* reload-pending marker is on disk and in marker */
} mw_nm;

/* Builds the product's default drop-in path into out. */
mw_err mw_nm_default_path(char *out, size_t cap);

/* Retries any durable reload-pending marker, then writes the drop-in and
 * reloads NetworkManager. MW_ERR_NOTFOUND means NM/nmcli is absent and the
 * drop-in was put back before returning; a reload refusal is MW_ERR_IO. When
 * the drop-in or backup could not be rolled back, MW_ERR_IO is returned with
 * active/conf retained so a later mw_nm_restore() can retry. */
mw_err mw_nm_apply(mw_nm *nm);

/* Puts the drop-in back, reloads NetworkManager, and clears the durable
 * reload-pending marker. Safe to repeat; active and the captured state are
 * kept unless both restore and reload and marker cleanup succeed. */
mw_err mw_nm_restore(mw_nm *nm);

/* Offline crash recovery for the CLI (the daemon is stopped or not holding
 * its lock): restores any leftover drop-in backup and clears any leftover
 * reload-pending marker, then reloads NetworkManager when one is running.
 * Passing NULL uses the default product drop-in path. MW_ERR_BUSY when the
 * daemon is alive; *recovered reports whether anything was changed. If the
 * reload fails, a durable reload-pending marker is kept/created so a later
 * recovery retries it. The _locked variant assumes the product daemon lock is
 * already held by the caller (for compound dns-restore). */
mw_err mw_nm_recover(const char *path, int *recovered);
mw_err mw_nm_recover_locked(const char *path, int *recovered);

void mw_nm_free(mw_nm *nm);

#endif /* MW_NM_H */
