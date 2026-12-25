#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "mw_test.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/ui/instance.h"

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

int main(void)
{
    char dir[] = MW_TEST_TMP_DIR "/instance-test-XXXXXX";
    ui_instance *primary = NULL;
    ui_instance *second = NULL;
    int rc;

    MW_CHECK(mkdtemp(dir) != NULL);
    MW_CHECK(setenv("XDG_RUNTIME_DIR", dir, 1) == 0);
    rc = ui_instance_acquire(&primary);
    MW_CHECK(rc == 1 && primary != NULL);
    if (rc == 1) {
        /* A second launch notices the lock, activates the first, and exits. */
        MW_CHECK(ui_instance_acquire(&second) == 0);
        MW_CHECK(second == NULL);
        MW_CHECK(ui_instance_poll(primary) == 1);
        MW_CHECK(ui_instance_poll(primary) == 0);
        ui_instance_close(primary);
        /* Closing released the lock: a new primary can start. */
        rc = ui_instance_acquire(&primary);
        MW_CHECK(rc == 1 && primary != NULL);
        if (rc == 1)
            ui_instance_close(primary);
    }
    MW_CHECK(unsetenv("XDG_RUNTIME_DIR") == 0);
    /* The fallback /run/user/<uid> may exist with another live UI instance. */
    rc = ui_instance_acquire(&second);
    MW_CHECK(rc >= -1 && rc <= 1);
    if (rc == 1)
        ui_instance_close(second);

    if (mw_test_failures) {
        fprintf(stderr, "instance: %d check(s) failed\n", mw_test_failures);
        return 1;
    }
    printf("instance: all checks passed\n");
    return 0;
}
