#include "mw_test.h"
#include <mw/config.h>
#include <mw/err.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Fsync fault injection for the fd-leak regression (BUG-009): the test
 * binary links with -Wl,--wrap=fsync (see tests/CMakeLists.txt). */
int __real_fsync(int fd);
static int mw_test_fsync_fail;

int __wrap_fsync(int fd)
{
    if (mw_test_fsync_fail) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *e;
    int n = 0;

    if (!d)
        return -1;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.')
            n++;
    }
    (void)closedir(d);
    return n;
}

#ifndef MW_TEST_DATA_DIR
#error "MW_TEST_DATA_DIR must be defined by CMake"
#endif

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

int main(void)
{
    mw_config *cfg = NULL;
    mw_config *out = NULL;
    char path[256];
    int n;

    MW_CHECK(mw_config_load(NULL, &cfg) == MW_ERR_INVALID);
    MW_CHECK(mw_config_load(MW_TEST_DATA_DIR "/missing.conf", NULL) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_config_new(NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_config_load(MW_TEST_DATA_DIR "/missing.conf", &cfg) ==
             MW_ERR_NOTFOUND);
    MW_CHECK(cfg == NULL);

    MW_CHECK(mw_config_load(MW_TEST_DATA_DIR "/config_bad.conf", &cfg) ==
             MW_ERR_PARSE);
    MW_CHECK(cfg == NULL);

    MW_CHECK(mw_config_load(MW_TEST_DATA_DIR "/config_basic.conf", &cfg) ==
             MW_OK);
    MW_CHECK(cfg != NULL);
    MW_CHECK_STR(mw_config_get(cfg, "name"), "my app");
    MW_CHECK_STR(mw_config_get(cfg, "dup"), "two"); /* last duplicate wins */
    MW_CHECK_STR(mw_config_get(cfg, "empty"), "");
    MW_CHECK_STR(mw_config_get(cfg, "spaced"), "value with spaces");
    MW_CHECK(mw_config_get(cfg, "missing") == NULL);
    mw_config_free(cfg);
    cfg = NULL;

    /* Save -> load round trip, including a replaced key and an empty value. */
    n = snprintf(path, sizeof path, "%s/config-roundtrip-%ld.conf",
                 MW_TEST_TMP_DIR, (long)getpid());
    MW_CHECK(n > 0 && (size_t)n < sizeof path);
    MW_CHECK(mw_config_new(&cfg) == MW_OK);
    MW_CHECK(mw_config_set(cfg, "interval", "7") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "endpoint0", "https://example.org/ip") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "interval", "9") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "empty", "") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "", "x") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(NULL, "k", "v") == MW_ERR_INVALID);
    MW_CHECK(mw_config_get(NULL, "k") == NULL);
    MW_CHECK(mw_config_save(NULL, cfg) == MW_ERR_INVALID);
    MW_CHECK(mw_config_save(MW_TEST_TMP_DIR "/config-no-such-dir/x.conf",
                             cfg) == MW_ERR_IO);
    mw_config_free(NULL);
    MW_CHECK(mw_config_save(path, cfg) == MW_OK);
    {
        struct stat st;

        MW_CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
                 (st.st_mode & 0777) == 0600);
    }
    mw_config_free(cfg);

    MW_CHECK(mw_config_load(path, &out) == MW_OK);
    MW_CHECK_STR(mw_config_get(out, "interval"), "9");
    MW_CHECK_STR(mw_config_get(out, "endpoint0"), "https://example.org/ip");
    MW_CHECK_STR(mw_config_get(out, "empty"), "");
    mw_config_free(out);
    out = NULL;

    /* Values/keys that cannot round-trip the line format are rejected
     * at set time (BUG-008): newlines inject extra config lines, edge
     * whitespace is trimmed on load, '=' in a key breaks parsing. */
    MW_CHECK(mw_config_new(&cfg) == MW_OK);
    MW_CHECK(mw_config_set(cfg, "geo_db", "x\ninjected = 1") ==
             MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "geo_db", "x\ry") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "bad\nkey", "v") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "a=b", "v") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "k", " vpn") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "k", "vpn ") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "k", "\tvpn") == MW_ERR_INVALID);
    MW_CHECK(mw_config_set(cfg, "k", "a=b") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "k2", "value with spaces") == MW_OK);
    MW_CHECK(mw_config_value_valid("value with spaces") == 1);
    MW_CHECK(mw_config_value_valid("") == 1);
    MW_CHECK(mw_config_value_valid(NULL) == 0);
    MW_CHECK(mw_config_value_valid(" vpn") == 0);
    MW_CHECK(mw_config_value_valid("vpn ") == 0);
    MW_CHECK(mw_config_value_valid("\tvpn") == 0);
    MW_CHECK(mw_config_value_valid("x\ny") == 0);
    mw_config_free(cfg);
    cfg = NULL;

    /* Max-length key+value must round-trip (BUG-010). */
    {
        char key[129];
        char val[1025];

        memset(key, 'k', 128);
        key[128] = '\0';
        memset(val, 'v', 1024);
        val[1024] = '\0';
        MW_CHECK(mw_config_new(&cfg) == MW_OK);
        MW_CHECK(mw_config_set(cfg, key, val) == MW_OK);
        MW_CHECK(mw_config_save(path, cfg) == MW_OK);
        mw_config_free(cfg);
        cfg = NULL;
        MW_CHECK(mw_config_load(path, &out) == MW_OK);
        MW_CHECK_STR(mw_config_get(out, key), val);
        mw_config_free(out);
        out = NULL;

        /* Same maximum line with CRLF endings (Windows text files). */
        {
            FILE *fp = fopen(path, "wb");

            MW_CHECK(fp != NULL);
            if (fp) {
                MW_CHECK(fprintf(fp, "%s = %s\r\n", key, val) > 0);
                MW_CHECK(fclose(fp) == 0);
            }
        }
        MW_CHECK(mw_config_load(path, &out) == MW_OK);
        MW_CHECK_STR(mw_config_get(out, key), val);
        mw_config_free(out);
        out = NULL;
    }

    /* Failed fsync must not leak the temp fd (BUG-009). */
    MW_CHECK(mw_config_new(&cfg) == MW_OK);
    MW_CHECK(mw_config_set(cfg, "interval", "7") == MW_OK);
    {
        int before = count_fds();
        int i;

        MW_CHECK(before >= 0);
        mw_test_fsync_fail = 1;
        for (i = 0; i < 5; i++)
            MW_CHECK(mw_config_save(path, cfg) == MW_ERR_IO);
        mw_test_fsync_fail = 0;
        MW_CHECK(count_fds() == before);
    }
    mw_config_free(cfg);
    (void)remove(path);

    return mw_test_failures ? 1 : 0;
}
