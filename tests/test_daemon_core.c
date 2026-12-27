#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/daemon_core.h>
#include <mw/event_loop.h>
#include <mw/net_job.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int dispatch_hits;
static const char *dispatch_cmd;

static int test_handler(void *ctx, const char *cmd, mw_ipc_conn *conn,
                        const mw_json_obj *req, uint64_t id)
{
    int *value = ctx;

    (void)conn;
    (void)req;
    *value += (int)id;
    dispatch_hits++;
    dispatch_cmd = cmd;
    return 1;
}

static void test_core_state(void)
{
    mw_daemon_core core;

    mw_daemon_core_init(&core);
    MW_CHECK(mw_daemon_core_stop_requested(&core) == 0);
    MW_CHECK(mw_daemon_core_service_stop_requested(&core) == 0);
    mw_daemon_core_request_stop(&core);
    MW_CHECK(mw_daemon_core_stop_requested(&core) == 1);

    mw_daemon_core_init(&core);
    mw_daemon_core_request_service_stop(&core, 1000);
    MW_CHECK(mw_daemon_core_service_stop_requested(&core) == 1);
    MW_CHECK(mw_daemon_core_service_stop_due(&core, 1499, 0) == 1);
    MW_CHECK(mw_daemon_core_service_stop_due(&core, 1499, 1) == 0);
    MW_CHECK(mw_daemon_core_service_stop_due(&core, 1500, 1) == 1);
    mw_daemon_core_request_service_stop(&core, 9999);
    MW_CHECK(mw_daemon_core_service_stop_due(&core, 1500, 1) == 1);
    MW_CHECK(mw_daemon_core_stop_requested(NULL) == 0);
    MW_CHECK(mw_daemon_core_service_stop_due(NULL, 9999, 0) == 0);
}

static void test_dispatch(void)
{
    static const mw_daemon_cmd table[] = {
        { "alpha", test_handler },
    };
    mw_json_obj req;
    int value = 0;

    memset(&req, 0, sizeof req);
    dispatch_hits = 0;
    dispatch_cmd = NULL;
    MW_CHECK(mw_daemon_dispatch(table, 1, "alpha", &value, NULL, &req,
                                7) == 1);
    MW_CHECK(dispatch_hits == 1 && value == 7);
    MW_CHECK_STR(dispatch_cmd, "alpha");
    MW_CHECK(mw_daemon_dispatch(table, 1, "unknown", &value, NULL, &req,
                                7) == 0);
    MW_CHECK(mw_daemon_dispatch(NULL, 0, "alpha", &value, NULL, &req,
                                7) == 0);
}

static void test_event_loop(void)
{
    mw_event_loop loop;
    int pipefd[2];
    int read_index = -1;
    int write_index = -1;
    unsigned ready = 99;
    char byte = 'x';
    char out = 0;

    MW_CHECK(pipe(pipefd) == 0);
    mw_event_loop_init(&loop);
    MW_CHECK(mw_event_loop_add_fd(&loop, pipefd[0], MW_LOOP_READ,
                                  &read_index) == MW_OK);
    MW_CHECK(read_index == 0);
    MW_CHECK(mw_event_loop_add_fd(&loop, -1, MW_LOOP_READ, &read_index) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_event_loop_add_fd(&loop, pipefd[0], 0, &read_index) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_event_loop_add_handle(&loop, NULL, MW_LOOP_READ,
                                      &read_index) == MW_ERR_UNSUPPORTED);

    MW_CHECK(mw_event_loop_wait(&loop, 0, &ready) == MW_OK);
    MW_CHECK(ready == 0);
    MW_CHECK(mw_event_loop_revents(&loop, read_index) == 0);

    MW_CHECK(write(pipefd[1], &byte, 1) == 1);
    MW_CHECK(mw_event_loop_wait(&loop, 100, &ready) == MW_OK);
    MW_CHECK(ready >= 1);
    MW_CHECK(mw_event_loop_revents(&loop, read_index) & MW_LOOP_READ);
    MW_CHECK(read(pipefd[0], &out, 1) == 1 && out == byte);
    MW_CHECK(mw_event_loop_wait(&loop, 0, &ready) == MW_OK);
    MW_CHECK(ready == 0);
    MW_CHECK(mw_event_loop_add_fd(&loop, pipefd[1], MW_LOOP_WRITE,
                                  &write_index) == MW_OK);
    MW_CHECK(write_index == 1);
    MW_CHECK(mw_event_loop_wait(&loop, 0, &ready) == MW_OK);
    MW_CHECK(ready == 1);
    MW_CHECK(mw_event_loop_revents(&loop, write_index) & MW_LOOP_WRITE);
    MW_CHECK(mw_event_loop_revents(&loop, -1) == 0);
    MW_CHECK(mw_event_loop_revents(&loop, 99) == 0);
    MW_CHECK(mw_event_loop_wait(NULL, 0, &ready) == MW_ERR_INVALID);
    MW_CHECK(mw_event_loop_wait(&loop, 0, NULL) == MW_ERR_INVALID);

    (void)close(pipefd[0]);
    (void)close(pipefd[1]);
}

struct fake_io {
    const mw_net_job_request *req;
    int read_ok;
    int write_called;
};

static int fake_read(void *ctx, void *buf, size_t len)
{
    struct fake_io *fake = ctx;

    if (!fake->read_ok || len != sizeof *fake->req)
        return 0;
    memcpy(buf, fake->req, len);
    return 1;
}

static int fake_write(void *ctx, const void *buf, size_t len)
{
    struct fake_io *fake = ctx;

    (void)buf;
    (void)len;
    fake->write_called = 1;
    return 1;
}

static void test_net_job(void)
{
    mw_net_job_request req;
    mw_net_job_io io;
    struct fake_io fake;
    const char *ip_args[] = { "https://example.org/ip" };
    const char *bad_args[] = { "https://example.org/ip", "two", "three",
                               "four", "five" };
    const char *geo_args[] = { "https://example.org/{ip}", "203.0.113.9" };

    MW_CHECK(mw_net_job_request_build(MW_NET_JOB_IP, ip_args, 1, &req) ==
             MW_OK);
    MW_CHECK(req.count == 1);
    MW_CHECK_STR(req.items[0], "https://example.org/ip");
    MW_CHECK(mw_net_job_request_build(MW_NET_JOB_IP, bad_args, 5, &req) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_net_job_request_build(MW_NET_JOB_GEO, geo_args, 2, &req) ==
             MW_OK);
    MW_CHECK_STR(req.ip, "203.0.113.9");
    MW_CHECK(mw_net_job_request_build(MW_NET_JOB_GEO, geo_args, 1, &req) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_net_job_request_build((mw_net_job_kind)99, ip_args, 1,
                                      &req) == MW_ERR_INVALID);
    MW_CHECK(mw_net_job_timeout_ms(MW_NET_JOB_IP) == 60000);
    MW_CHECK(mw_net_job_timeout_ms(MW_NET_JOB_GEO) == 20000);
    MW_CHECK(setenv("MW_TEST_NET_JOB_TIMEOUT_MS", "123", 1) == 0);
    MW_CHECK(mw_net_job_timeout_ms(MW_NET_JOB_IP) == 123);
    MW_CHECK(unsetenv("MW_TEST_NET_JOB_TIMEOUT_MS") == 0);

    memset(&req, 0, sizeof req);
    req.kind = (int)MW_NET_JOB_IP;
    req.count = 0; /* malformed: no network operation is attempted */
    memset(&fake, 0, sizeof fake);
    fake.req = &req;
    fake.read_ok = 1;
    io.ctx = &fake;
    io.read_exact = fake_read;
    io.write_exact = fake_write;
    MW_CHECK(mw_net_job_worker_run(&io) == MW_ERR_INVALID);
    MW_CHECK(fake.write_called == 0);
    fake.read_ok = 0;
    MW_CHECK(mw_net_job_worker_run(&io) == MW_ERR_IO);
    MW_CHECK(mw_net_job_worker_run(NULL) == MW_ERR_INVALID);
}

int main(void)
{
    test_core_state();
    test_dispatch();
    test_event_loop();
    test_net_job();
    return mw_test_failures ? 1 : 0;
}
