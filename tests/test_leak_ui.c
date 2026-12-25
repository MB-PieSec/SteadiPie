/* Drives the Leak test screen against a fake daemon that answers the paged
 * self-test like the real one, plus the failure path and the drill switch.
 * The daemon-side checks themselves are covered by test_leakcheck. */
#define _DEFAULT_SOURCE
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_leak.c"
#undef main

#include <cui/cui_render.h>
#include "ui_test_ids.h"
#include <mw/ipc.h>
#include <mw/json.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failed;
static const char *g_socket = "/tmp/no-such-socket";

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

#define CHECK_STR(got, want) do { \
    const char *g_ = (got); \
    if (!g_ || strcmp(g_, (want)) != 0) { \
        printf("FAIL %s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, \
               g_ ? g_ : "(null)", (want)); \
        failed++; \
    } \
} while (0)

/* Serves 2 checks, or 3 with drill=1, in the daemon's flat reply shape. */
static void fake_daemon(const char *path)
{
    mw_ipc_server *server = NULL;

    if (mw_ipc_server_open(path, &server) != MW_OK)
        _exit(1);
    for (;;) {
        mw_ipc_conn *conn = NULL;
        const void *body = NULL;
        size_t len = 0;
        mw_json_obj req;
        uint64_t id = 0, index = 0, drill = 0, count = 2;
        const char *status = "pass";
        const char *title = "Public IP";
        const char *name = "public-ip";
        char reply[512];
        int n;

        if (mw_ipc_server_accept(server, &conn) != MW_OK)
            _exit(1);
        if (mw_ipc_conn_recv(conn, &body, &len) != MW_OK ||
            mw_json_parse(body, len, &req) != MW_OK ||
            !mw_json_uint(&req, "id", &id) ||
            !mw_json_uint(&req, "index", &index)) {
            mw_ipc_conn_close(conn);
            continue;
        }
        (void)mw_json_uint(&req, "drill", &drill);
        if (drill)
            count = 3;
        if (drill && index == 2) {
            title = "Kill switch drill";
            name = "drill";
        } else if (index == 1) {
            status = "warn";
            title = "DNS";
            name = "dns";
        }
        n = snprintf(reply, sizeof reply,
                     "{\"id\":%llu,\"ok\":1,\"count\":%llu,\"index\":%llu,"
                     "\"name\":\"%s\",\"status\":\"%s\",\"title\":\"%s\","
                     "\"detail\":\"detail %llu\",\"fix\":\"fix %llu\"}",
                     (unsigned long long)id, (unsigned long long)count,
                     (unsigned long long)index, name, status, title,
                     (unsigned long long)index, (unsigned long long)index);
        if (n > 0 && (size_t)n < sizeof reply)
            (void)mw_ipc_conn_send(conn, reply, (size_t)n);
        mw_ipc_conn_close(conn);
    }
}

static int wait_for_socket(const char *path)
{
    struct timespec ts = { 0, 10000000L };
    int i;

    for (i = 0; i < 200; i++) {
        if (access(path, F_OK) == 0)
            return 1;
        nanosleep(&ts, NULL);
    }
    return 0;
}

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_leak(ui, g_socket, d);
        cui_end_frame(ui);
    }
}

static void click_at(cui_ctx *ui, dashboard_state *d, float x, float y)
{
    cui_input_mouse_move(ui, x, y);
    frames(ui, d, 1);
    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
    frames(ui, d, 1);
    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
    frames(ui, d, 3);
}

static void click_id(cui_ctx *ui, dashboard_state *d, cui_id id)
{
    cui_rect r = cui_get_rect(ui, id);

    if (r.w <= 0 || r.h <= 0) {
        printf("FAIL %s:%d: click target has zero rect\n", __FILE__, __LINE__);
        failed++;
        return;
    }
    click_at(ui, d, r.x + r.w / 2, r.y + r.h / 2);
}

static void click(cui_ctx *ui, dashboard_state *d, const char *id)
{
    cui_rect r = cui_get_rect(ui, cui_make_id(ui, id));

    if (r.w <= 0 || r.h <= 0) {
        printf("FAIL %s:%d: click target has zero rect\n", __FILE__, __LINE__);
        failed++;
        return;
    }
    click_at(ui, d, r.x + r.w / 2, r.y + r.h / 2);
}

int main(void)
{
    cui_sw_renderer *sw = cui_sw_create();
    cui_ctx *ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    dashboard_state d;
    char path[128];
    pid_t child;

    (void)snprintf(path, sizeof path, "/tmp/mw-leak-ui-%ld.sock",
                   (long)getpid());
    unlink(path);
    child = fork();
    if (child == 0)
        fake_daemon(path);
    CHECK(child > 0);
    CHECK(wait_for_socket(path));
    g_socket = path;

    memset(&d, 0, sizeof d);
    d.connected = 1;
    cui_set_viewport(ui, 900, 2000, 1);
    cui_set_reduced_motion(ui, true);

    /* First visit: the page shows the loading skeleton until a run lands. */
    frames(ui, &d, 3);
    CHECK(!d.leak.checked);

    /* A run pages through the fake daemon (one request per check). */
    leak_refresh(path, &d.leak);
    CHECK(d.leak.checked == 1 && d.leak.ok == 1);
    CHECK(d.leak.count == 2);
    CHECK(d.leak.passed == 1 && d.leak.warned == 1);
    CHECK_STR(d.leak.checks[1].title, "DNS");

    /* The drill is a third check, requested only when the switch is on. */
    d.leak.drill = 1;
    leak_refresh(path, &d.leak);
    CHECK(d.leak.count == 3);
    CHECK_STR(d.leak.checks[2].name, "drill");
    CHECK_STR(d.leak.checks[2].title, "Kill switch drill");
    CHECK_STR(status_label(MW_LEAK_FAIL), text.leak_status_fail);

    /* Drawing the results offers "Run again" and a drill switch that flips
     * the stored choice. */
    frames(ui, &d, 3);
    {
        cui_rect summary = cui_get_rect(ui, cui_make_id(ui, "leak-summary"));
        cui_rect options = cui_get_rect(ui, cui_make_id(ui, "leak-options"));
        cui_rect issue = cui_get_rect(ui, cui_make_id(ui, "leak-issue-1"));
        cui_rect passed = cui_get_rect(ui, cui_make_id(ui, "leak-passed"));

        CHECK(summary.h > 0 && options.h > 0);
        CHECK(issue.h > 0 && passed.h > 0);
        CHECK(summary.y < options.y);
        CHECK(options.y < issue.y);
        CHECK(issue.y < passed.y);
    }
    click_id(ui, &d, ui_switch_id(text.leak_drill));
    CHECK(d.leak.drill == 0);
    click_id(ui, &d, ui_switch_id(text.leak_drill));
    CHECK(d.leak.drill == 1);

    /* Button spamming: start an async run and hammer Run again while it is
     * in flight; the running guard/disabled button must reject duplicates,
     * and polling once completes leaves one coherent result. */
    d.leak.drill = 0;
    frames(ui, &d, 2);
    ui_action_set_async(1);
    click(ui, &d, text.leak_run_again);
    CHECK(d.leak.running == 1);
    {
        int k;

        for (k = 0; k < 10; k++)
            click(ui, &d, text.leak_run_again);
    }
    CHECK(d.leak.running == 1);
    {
        int loops = 0;

        while (d.leak.running && loops++ < 300) {
            ui_action_poll(ui, &d);
            frames(ui, &d, 1);
            usleep(10000);
        }
    }
    CHECK(!d.leak.running);
    CHECK(d.leak.checked == 1 && d.leak.ok == 1 && d.leak.count == 2);
    ui_action_set_async(0);

    /* A dead daemon leaves an explicit unreachable state, never stale
     * results presented as current. Point the page at the dead socket first. */
    g_socket = "/tmp/no-such-socket";
    click(ui, &d, text.leak_run_again);
    CHECK(d.leak.checked == 1 && d.leak.ok == 0);
    CHECK(d.leak.count == 0);
    frames(ui, &d, 2);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "leak-unavailable")).h > 0);

    kill(child, SIGTERM);
    waitpid(child, NULL, 0);
    unlink(path);
    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("leak UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("leak UI: all checks passed\n");
    return 0;
}
