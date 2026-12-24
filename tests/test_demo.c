/* Demo-state helpers (BUG-062): fill_profiles must only populate the second
 * profile when count >= 2, matching fill_rules/fill_apps. */
#define main ui_main_unused
#include "../src/ui/demo.c"
#undef main

#include "mw_test.h"
#include <string.h>

int main(void)
{
#ifndef NDEBUG
    dashboard_state d;
    memset(&d, 0, sizeof d);
    fill_profiles(&d, 1);
    MW_CHECK(d.profiles.set.count == 1);
    MW_CHECK(d.profiles.set.items[0].name[0] != '\0');
    MW_CHECK(d.profiles.set.items[1].name[0] == '\0');
    MW_CHECK(d.profiles.set.items[1].expect_ip[0] == '\0');
    fill_profiles(&d, 2);
    MW_CHECK(d.profiles.set.count == 2);
    MW_CHECK(strcmp(d.profiles.set.items[1].name, "united-states") == 0);
    fill_profiles(&d, 0);
    MW_CHECK(d.profiles.set.count == 0);
    /* Demo refreshes reset the state but keep the cached sidebar textures. */
    {
        int ctx = 0;

        d.brand_logo_light = (cui_texture)11;
        d.brand_logo_dark = (cui_texture)14;
        d.brand_github = (cui_texture)22;
        d.brand_heart = (cui_texture)33;
        d.brand_ui = (const cui_ctx *)&ctx;
        MW_CHECK(demo_apply(&d, "dashboard-protected") == 1);
        MW_CHECK(d.brand_logo_light == (cui_texture)11);
        MW_CHECK(d.brand_logo_dark == (cui_texture)14);
        MW_CHECK(d.brand_github == (cui_texture)22);
        MW_CHECK(d.brand_heart == (cui_texture)33);
        MW_CHECK(d.brand_ui == (const cui_ctx *)&ctx);
    }
#else
    printf("demo: demo states compiled out in NDEBUG build\n");
#endif
    return mw_test_failures ? 1 : 0;
}
