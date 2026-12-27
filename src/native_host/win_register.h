#ifndef MW_NATIVE_HOST_WIN_REGISTER_H
#define MW_NATIVE_HOST_WIN_REGISTER_H

/* Windows per-user native messaging host registration and extension bundle
 * staging. Returns 0 on success, nonzero on error. */
int mw_native_host_win_register(int unregister);
int mw_native_host_win_copy_extension(const char *dest_root);

#endif /* MW_NATIVE_HOST_WIN_REGISTER_H */
