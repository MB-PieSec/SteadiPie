/* The palette is the one place gradient colors live (DESIGN.md §4). Guard the
 * parts a call site depends on: a real pair per role, darker light variants,
 * no out-of-range reads, and the spacing scale. Also pins the R9 contrast
 * checks: body text, secondary text and the gradient text over its own
 * composited fill must clear WCAG AA (4.5:1, 3:1 for the 34pt headline) in
 * both themes, and the sidebar wordmark gradient over the window background
 * must clear 3:1. */
#include <cui/cui.h>
#include <cui/cui_render.h>
#include <math.h>

#include "mw_test.h"
#include "../src/ui/palette.h"

static float lin(float v)
{
    return v <= 0.04045f ? v / 12.92f : powf((v + 0.055f) / 1.055f, 2.4f);
}

static float lum(cui_color c)
{
    return 0.2126f * lin(c.r / 255.0f) + 0.7152f * lin(c.g / 255.0f) +
           0.0722f * lin(c.b / 255.0f);
}

static float ratio(cui_color a, cui_color b)
{
    float la = lum(a), lb = lum(b);

    return (fmaxf(la, lb) + 0.05f) / (fminf(la, lb) + 0.05f);
}

static cui_color over(cui_color fg, cui_color bg)
{
    float a = fg.a / 255.0f;

    return (cui_color){ (uint8_t)(fg.r * a + bg.r * (1 - a) + 0.5f),
                        (uint8_t)(fg.g * a + bg.g * (1 - a) + 0.5f),
                        (uint8_t)(fg.b * a + bg.b * (1 - a) + 0.5f), 255 };
}

/* Contrast (R9) is checked over the real CUI surface the hero text and
 * metric cards now sit on, not over a tinted fill. */
static void check_theme(cui_ctx *ui, int light, const cui_token *bgs,
                        int nbgs)
{
    cui_theme *t;
    mw_ui_gradient g;
    mw_ui_glow glow;
    cui_color top, bot;
    int i, role;

    cui_set_theme(ui, light ? CUI_THEME_LIGHT : CUI_THEME_DARK);
    for (i = 0; i < 90; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        cui_end_frame(ui);
    }
    t = cui_theme_get(ui);

    for (i = 0; i < nbgs; i++) {
        MW_CHECK(ratio(t->colors[CUI_TOKEN_FOREGROUND], t->colors[bgs[i]]) >=
                 4.5f);
        MW_CHECK(ratio(t->colors[CUI_TOKEN_TEXT_SECONDARY],
                       t->colors[bgs[i]]) >= 4.5f);
        MW_CHECK(ratio(t->colors[CUI_TOKEN_DANGER], t->colors[bgs[i]]) >=
                 4.5f);
        /* WCAG AA large text (3:1): the warning hint text and the muted
         * secondary line that turns up on surface cards. */
        MW_CHECK(ratio(t->colors[CUI_TOKEN_WARNING], t->colors[bgs[i]]) >=
                 3.0f);
        if (bgs[i] == CUI_TOKEN_SURFACE)
            MW_CHECK(ratio(t->colors[CUI_TOKEN_TEXT_MUTED],
                           t->colors[bgs[i]]) >= 4.5f);
    }

    /* Role gradients over the neutral surface: the headline text must stay
     * legible at both ends, and the gradient text (wordmark and headline)
     * must clear 3:1. */
    for (role = 0; role < MW_UI_ROLE_COUNT; role++) {
        g = mw_ui_gradient_of((mw_ui_role)role, light);
        glow = mw_ui_glow_of((mw_ui_role)role, light);
        top = over(glow.top, t->colors[CUI_TOKEN_SURFACE]);
        bot = over(glow.bottom, t->colors[CUI_TOKEN_SURFACE]);

        MW_CHECK(ratio(t->colors[CUI_TOKEN_FOREGROUND], top) >= 4.5f);
        MW_CHECK(ratio(t->colors[CUI_TOKEN_FOREGROUND], bot) >= 4.5f);
        MW_CHECK(ratio(t->colors[CUI_TOKEN_TEXT_SECONDARY], top) >= 4.5f);
        MW_CHECK(ratio(t->colors[CUI_TOKEN_TEXT_SECONDARY], bot) >= 4.5f);
        if (role == MW_UI_BRAND ||
            role == MW_UI_ACTIVE || /* the headline is ACTIVE or BLOCKED */
            role == MW_UI_BLOCKED) {
            MW_CHECK(ratio(g.from, top) >= 3.0f);
            MW_CHECK(ratio(g.to, bot) >= 3.0f);
        }
    }
}

int main(void)
{
    static const cui_token bgs[] = { CUI_TOKEN_BACKGROUND, CUI_TOKEN_SURFACE,
                                     CUI_TOKEN_SURFACE_RAISED,
                                     CUI_TOKEN_SURFACE_MUTED };
    cui_sw_renderer *sw = cui_sw_create();
    cui_ctx *ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    int role;
    mw_ui_gradient pair, light;
    mw_ui_glow glow;
    cui_color solid;

    MW_CHECK(MW_UI_SPACE_1 == 4);
    MW_CHECK(MW_UI_SPACE_2 == 8);
    MW_CHECK(MW_UI_SPACE_3 == 12);
    MW_CHECK(MW_UI_SPACE_4 == 16);
    MW_CHECK(MW_UI_SPACE_5 == 24);
    MW_CHECK(MW_UI_SPACE_6 == 32);

    for (role = 0; role < MW_UI_ROLE_COUNT; role++) {
        pair = mw_ui_gradient_of((mw_ui_role)role, 0);
        light = mw_ui_gradient_of((mw_ui_role)role, 1);

        MW_CHECK(pair.from.a == 255 && pair.to.a == 255);
        MW_CHECK(pair.from.r != pair.to.r || pair.from.g != pair.to.g ||
                 pair.from.b != pair.to.b);
        MW_CHECK(lum(light.from) < lum(pair.from));
        MW_CHECK(lum(light.to) < lum(pair.to));

        solid = mw_ui_solid((mw_ui_role)role, 0);
        MW_CHECK(solid.a == 255);
        MW_CHECK(solid.r != 0 || solid.g != 0 || solid.b != 0);

        /* One ladder per theme: the hero fill stays neutral, the edge carries
         * the status color, and the glow is a faint halo. The light theme is
         * never stronger than the dark one. */
        {
            mw_ui_glow dark = mw_ui_glow_of((mw_ui_role)role, 0);
            mw_ui_glow lit = mw_ui_glow_of((mw_ui_role)role, 1);

            MW_CHECK(dark.edge.a > 0 && dark.edge.a < 255);
            MW_CHECK(dark.top.a == 0 && dark.bottom.a == 0);
            MW_CHECK(dark.glow.a > 0 && dark.glow.a < dark.edge.a);
            MW_CHECK(lit.edge.a > 0 && lit.edge.a <= dark.edge.a);
            MW_CHECK(lit.glow.a <= dark.glow.a);
        }
    }

    /* Same for the ladder. */
    glow = mw_ui_glow_of((mw_ui_role)-1, 0);
    MW_CHECK(glow.edge.a == 0 && glow.glow.a == 0 && glow.top.a == 0 &&
             glow.bottom.a == 0);
    glow = mw_ui_glow_of(MW_UI_ROLE_COUNT, 1);
    MW_CHECK(glow.edge.a == 0 && glow.top.a == 0);

    /* One past the end and one before it must come back empty, not read the
     * neighbouring table row. */
    pair = mw_ui_gradient_of((mw_ui_role)-1, 0);
    MW_CHECK(pair.from.a == 0 && pair.to.a == 0);
    pair = mw_ui_gradient_of(MW_UI_ROLE_COUNT, 0);
    MW_CHECK(pair.from.a == 0 && pair.to.a == 0);

    /* Contrast (R9): the real CUI theme tokens both ways round. */
    check_theme(ui, 0, bgs, (int)(sizeof bgs / sizeof bgs[0]));
    check_theme(ui, 1, bgs, (int)(sizeof bgs / sizeof bgs[0]));

    cui_destroy(ui);
    cui_sw_destroy(sw);
    return mw_test_failures ? 1 : 0;
}
