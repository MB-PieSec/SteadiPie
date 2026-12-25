#define _POSIX_C_SOURCE 200809L
#include "mw_test.h"
#include <mw/branding.h>
#include <mw/err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/ui/desktop.h"

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static int read_text(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    size_t got;

    if (!f)
        return 0;
    got = fread(buf, 1, cap - 1, f);
    buf[got] = '\0';
    (void)fclose(f);
    return 1;
}

int main(void)
{
    char dir[] = MW_TEST_TMP_DIR "/desktop-test-XXXXXX";
    char path[512];
    char content[4096];
    char exe[1024];
    struct stat st;
    ssize_t n;

    MW_CHECK(mkdtemp(dir) != NULL);
    (void)setenv("XDG_CONFIG_HOME", dir, 1);
    (void)unsetenv("HOME");
    MW_CHECK(ui_autostart_available() == 1);
    MW_CHECK(ui_autostart_enabled() == 0);
    MW_CHECK(ui_autostart_set(1) == MW_OK);
    MW_CHECK(ui_autostart_enabled() == 1);
    (void)snprintf(path, sizeof path, "%s/autostart/%s.desktop", dir,
                   MW_PRODUCT_SLUG);
    MW_CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode));
    MW_CHECK((st.st_mode & 0777) == 0600);
    MW_CHECK(read_text(path, content, sizeof content));
    MW_CHECK(strstr(content, "[Desktop Entry]\n") != NULL);
    MW_CHECK(strstr(content, "Name=" MW_PRODUCT_NAME "\n") != NULL);
    MW_CHECK(strstr(content, "Icon=" MW_PRODUCT_SLUG "\n") != NULL);
    MW_CHECK(strstr(content, "Exec=\"") != NULL);
    MW_CHECK(strstr(content, "\" --minimized\n") != NULL);
    n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    MW_CHECK(n > 0);
    if (n > 0) {
        exe[n] = '\0';
        MW_CHECK(strstr(content, exe) != NULL);
    }
    MW_CHECK(strstr(content, "X-GNOME-Autostart-enabled=true\n") != NULL);

    MW_CHECK(ui_autostart_set(0) == MW_OK);
    MW_CHECK(ui_autostart_enabled() == 0);
    MW_CHECK(access(path, F_OK) != 0);

    /* A desktop-written Hidden=true entry counts as disabled. */
    {
        FILE *f;

        MW_CHECK(mkdir(dir, 0700) == 0 || access(dir, F_OK) == 0);
        (void)snprintf(path, sizeof path, "%s/autostart", dir);
        MW_CHECK(mkdir(path, 0700) == 0 || errno == EEXIST);
        (void)snprintf(path, sizeof path, "%s/autostart/%s.desktop", dir,
                       MW_PRODUCT_SLUG);
        f = fopen(path, "wb");
        MW_CHECK(f != NULL);
        if (f) {
            (void)fputs("[Desktop Entry]\nHidden=true\n", f);
            (void)fclose(f);
        }
        MW_CHECK(ui_autostart_enabled() == 0);
        MW_CHECK(ui_autostart_set(1) == MW_OK);
        MW_CHECK(ui_autostart_enabled() == 1);
    }

    /* Fallback path: HOME/.config when XDG_CONFIG_HOME is unset. */
    (void)unsetenv("XDG_CONFIG_HOME");
    (void)setenv("HOME", dir, 1);
    MW_CHECK(ui_autostart_set(0) == MW_OK);
    MW_CHECK(ui_autostart_set(1) == MW_OK);
    MW_CHECK(ui_autostart_enabled() == 1);
    (void)snprintf(path, sizeof path, "%s/.config/autostart/%s.desktop", dir,
                   MW_PRODUCT_SLUG);
    MW_CHECK(access(path, F_OK) == 0);

    /* No usable home/config path means the option is unavailable. */
    (void)unsetenv("HOME");
    MW_CHECK(ui_autostart_available() == 0);
    MW_CHECK(ui_autostart_enabled() == 0);
    MW_CHECK(ui_autostart_set(1) != MW_OK);

    if (mw_test_failures) {
        fprintf(stderr, "desktop: %d check(s) failed\n", mw_test_failures);
        return 1;
    }
    printf("desktop: all checks passed\n");
    return 0;
}
