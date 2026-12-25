/* Starting values from DESIGN.md §4, in one place. Tune them by eye against
 * docs/screenshots/, never by editing colors at a call site. */
#include <string.h>

#include "palette.h"

typedef struct mw_ui_oklch {
    float l, c, h;
} mw_ui_oklch;

static const mw_ui_oklch pairs[MW_UI_ROLE_COUNT][2] = {
    /* from                       to */
    { { 0.72f, 0.124f, 214.0f }, { 0.787f, 0.168f, 157.5f } }, /* BRAND (cyan -> green, logo match) */
    { { 0.78f, 0.18f, 155.0f }, { 0.74f, 0.13f, 200.0f } }, /* ACTIVE */
    { { 0.80f, 0.16f, 85.0f }, { 0.75f, 0.16f, 55.0f } },   /* PAUSED */
    { { 0.70f, 0.20f, 28.0f }, { 0.64f, 0.22f, 5.0f } },    /* BLOCKED */
    { { 0.62f, 0.02f, 265.0f }, { 0.48f, 0.02f, 265.0f } }, /* INACTIVE */
};

/* Darkening for the light theme: the same hues, lower lightness, so text over
 * a gradient keeps contrast on a light background. */
#define MW_UI_LIGHT_DROP 0.18f
#define MW_UI_LIGHT_FLOOR 0.30f

static cui_color resolve(const mw_ui_oklch *v, int light)
{
    float l = light ? v->l - MW_UI_LIGHT_DROP : v->l;

    if (l < MW_UI_LIGHT_FLOOR)
        l = MW_UI_LIGHT_FLOOR;
    return cui_oklch(l, v->c, v->h, 1.0f);
}

mw_ui_gradient mw_ui_gradient_of(mw_ui_role role, int light)
{
    mw_ui_gradient g;
    const mw_ui_oklch *p;

    memset(&g, 0, sizeof g);
    if (role < 0 || role >= MW_UI_ROLE_COUNT)
        return g;
    p = pairs[role];
    g.from = resolve(&p[0], light);
    g.to = resolve(&p[1], light);
    return g;
}

cui_color mw_ui_solid(mw_ui_role role, int light)
{
    mw_ui_gradient g = mw_ui_gradient_of(role, light);

    return cui_mix(g.from, g.to, 0.5f);
}

/* The ladder the hero card uses: the fill stays neutral surface, so the
 * edge carries the status color and the halo stays a faint glow behind it.
 * Top/bottom remain reserved for a gradient fill and are zero here. */
static const float ladder[2][4] = {
    /* edge, glow, top, bottom */
    { 0.40f, 0.08f, 0.00f, 0.00f }, /* dark */
    { 0.30f, 0.06f, 0.00f, 0.00f }, /* light */
};

mw_ui_glow mw_ui_glow_of(mw_ui_role role, int light)
{
    mw_ui_glow v;
    mw_ui_gradient g = mw_ui_gradient_of(role, light);
    const float *a = ladder[light ? 1 : 0];

    v.edge = cui_alpha(g.from, a[0]);
    v.glow = cui_alpha(g.from, a[1]);
    v.top = cui_alpha(g.from, a[2]);
    v.bottom = cui_alpha(g.to, a[3]);
    return v;
}
