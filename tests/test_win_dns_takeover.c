/* WP10b tests: per-interface DNS takeover, durable journal recovery, reapply
 * on new interfaces, cache flush, leak truth and rollback. Uses the internal
 * platform vtable so no real adapter DNS is changed on the build host. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include "../src/net/win_dns_internal.h"
#include <mw/atomic_file.h>
#include <mw/random.h>
#include <mw/win_path.h>
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FAKE_MAX 8
#define TEST_RAW_MAX (256u * 1024u)

static unsigned char raw[TEST_RAW_MAX];

struct fake_iface {
    unsigned char guid[MW_WIN_DNS_GUID_LEN];
    int has_v4;
    int has_v6;
    char v4_name[MW_WIN_DNS_ORIG_MAX];
    char v4_profile[MW_WIN_DNS_ORIG_MAX];
    char v6_name[MW_WIN_DNS_ORIG_MAX];
    char v6_profile[MW_WIN_DNS_ORIG_MAX];
    char eff_v4[MW_WIN_DNS_ORIG_MAX];
    char eff_v6[MW_WIN_DNS_ORIG_MAX];
};

struct fake_state {
    struct fake_iface items[FAKE_MAX];
    size_t count;
    int flush_calls;
    int flush_fail_remaining;
    int set_calls;
    int fail_set_remaining;
    int fail_item;
    int fail_family;
};

static struct fake_state *g_fake;

static int fake_find(const unsigned char guid[MW_WIN_DNS_GUID_LEN])
{
    size_t i;

    for (i = 0; i < g_fake->count; i++) {
        if (memcmp(g_fake->items[i].guid, guid, MW_WIN_DNS_GUID_LEN) == 0)
            return (int)i;
    }
    return -1;
}

static mw_err fake_list(mw_win_dns_iface_rt *out, size_t max, size_t *count)
{
    size_t i;

    if (!g_fake || !out || !count)
        return MW_ERR_INVALID;
    if (g_fake->count > max)
        return MW_ERR_RANGE;
    for (i = 0; i < g_fake->count; i++) {
        memset(&out[i], 0, sizeof out[i]);
        memcpy(out[i].guid, g_fake->items[i].guid, MW_WIN_DNS_GUID_LEN);
        (void)snprintf(out[i].eff_v4, sizeof out[i].eff_v4, "%s",
                       g_fake->items[i].eff_v4);
        (void)snprintf(out[i].eff_v6, sizeof out[i].eff_v6, "%s",
                       g_fake->items[i].eff_v6);
    }
    *count = g_fake->count;
    return MW_OK;
}

static mw_err fake_get(const unsigned char guid[MW_WIN_DNS_GUID_LEN], int v6,
                       char *name, size_t name_cap, char *profile,
                       size_t profile_cap)
{
    int idx;

    if (!g_fake || !name || !profile)
        return MW_ERR_INVALID;
    idx = fake_find(guid);
    if (idx < 0 || (v6 ? !g_fake->items[idx].has_v6
                       : !g_fake->items[idx].has_v4))
        return MW_ERR_NOTFOUND;
    if (snprintf(name, name_cap, "%s",
                 v6 ? g_fake->items[idx].v6_name
                    : g_fake->items[idx].v4_name) >= (int)name_cap ||
        snprintf(profile, profile_cap, "%s",
                 v6 ? g_fake->items[idx].v6_profile
                    : g_fake->items[idx].v4_profile) >= (int)profile_cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

static mw_err fake_set(const unsigned char guid[MW_WIN_DNS_GUID_LEN], int v6,
                       const char *name, const char *profile)
{
    struct fake_iface *it;
    int idx;

    if (!g_fake || !name || !profile)
        return MW_ERR_INVALID;
    g_fake->set_calls++;
    if (g_fake->fail_set_remaining > 0) {
        g_fake->fail_set_remaining--;
        return MW_ERR_IO;
    }
    idx = fake_find(guid);
    if (idx < 0)
        return MW_ERR_NOTFOUND;
    if (g_fake->fail_item == idx && g_fake->fail_family == v6)
        return MW_ERR_IO;
    it = &g_fake->items[idx];
    if (strlen(name) >= MW_WIN_DNS_ORIG_MAX ||
        strlen(profile) >= MW_WIN_DNS_ORIG_MAX)
        return MW_ERR_RANGE;
    if (v6) {
        (void)snprintf(it->v6_name, sizeof it->v6_name, "%s", name);
        (void)snprintf(it->v6_profile, sizeof it->v6_profile, "%s",
                       profile);
        (void)snprintf(it->eff_v6, sizeof it->eff_v6, "%s", name);
    } else {
        (void)snprintf(it->v4_name, sizeof it->v4_name, "%s", name);
        (void)snprintf(it->v4_profile, sizeof it->v4_profile, "%s",
                       profile);
        (void)snprintf(it->eff_v4, sizeof it->eff_v4, "%s", name);
    }
    return MW_OK;
}

static mw_err fake_flush(void)
{
    if (!g_fake)
        return MW_ERR_INVALID;
    g_fake->flush_calls++;
    if (g_fake->flush_fail_remaining > 0) {
        g_fake->flush_fail_remaining--;
        return MW_ERR_IO;
    }
    return MW_OK;
}

static const mw_win_dns_platform fake_platform = {
    fake_list, fake_get, fake_set, fake_flush
};

static void fake_reset(struct fake_state *s)
{
    memset(s, 0, sizeof *s);
    s->fail_item = -1;
    s->fail_family = -1;
    g_fake = s;
    /* Interface A: static IPv4 and IPv6 with a profile server. */
    for (int i = 0; i < MW_WIN_DNS_GUID_LEN; i++)
        s->items[0].guid[i] = (unsigned char)(0x10 + i);
    s->items[0].has_v4 = 1;
    s->items[0].has_v6 = 1;
    (void)snprintf(s->items[0].v4_name, sizeof s->items[0].v4_name,
                   "192.0.2.53, 198.51.100.53");
    (void)snprintf(s->items[0].v4_profile, sizeof s->items[0].v4_profile,
                   "192.0.2.54");
    (void)snprintf(s->items[0].v6_name, sizeof s->items[0].v6_name,
                   "2001:db8::53");
    (void)snprintf(s->items[0].eff_v4, sizeof s->items[0].eff_v4,
                   "192.0.2.53,198.51.100.53");
    (void)snprintf(s->items[0].eff_v6, sizeof s->items[0].eff_v6,
                   "2001:db8::53");
    /* Interface B: DHCP IPv4 (empty static nameserver), no IPv6 key. */
    for (int i = 0; i < MW_WIN_DNS_GUID_LEN; i++)
        s->items[1].guid[i] = (unsigned char)(0x20 + i);
    s->items[1].has_v4 = 1;
    (void)snprintf(s->items[1].eff_v4, sizeof s->items[1].eff_v4,
                   "203.0.113.53");
    s->count = 2;
}

static void fake_add(struct fake_state *s, unsigned char tag,
                     const char *eff)
{
    struct fake_iface *it;

    if (s->count >= FAKE_MAX)
        return;
    it = &s->items[s->count++];
    memset(it, 0, sizeof *it);
    for (int i = 0; i < MW_WIN_DNS_GUID_LEN; i++)
        it->guid[i] = (unsigned char)(tag + i);
    it->has_v4 = 1;
    (void)snprintf(it->v4_name, sizeof it->v4_name, "%s", eff);
    (void)snprintf(it->eff_v4, sizeof it->eff_v4, "%s", eff);
}

static int path_exists(const char *path)
{
    wchar_t wide[1400];

    if (mw_win_utf8_to_wide(path, wide, 1400) != MW_OK)
        return 0;
    return GetFileAttributesW(wide) != INVALID_FILE_ATTRIBUTES;
}

static int read_bytes(const char *path, unsigned char *buf, size_t cap,
                      size_t *len)
{
    wchar_t wide[1400];
    HANDLE h;
    DWORD got = 0;
    size_t total = 0;

    if (mw_win_utf8_to_wide(path, wide, 1400) != MW_OK)
        return 0;
    h = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    while (total < cap) {
        if (!ReadFile(h, buf + total, (DWORD)(cap - total), &got, NULL))
            break;
        if (got == 0)
            break;
        total += got;
    }
    CloseHandle(h);
    *len = total;
    return 1;
}

static int find_bytes(const unsigned char *buf, size_t len,
                      const unsigned char *pat, size_t plen)
{
    size_t i;

    if (plen == 0 || plen > len)
        return -1;
    for (i = 0; i + plen <= len; i++) {
        if (memcmp(buf + i, pat, plen) == 0)
            return (int)i;
    }
    return -1;
}

static uint64_t test_fnv1a(const unsigned char *buf, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void test_put_u64(unsigned char *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (unsigned char)(v >> (56 - i * 8));
}

static void delete_file(const char *path)
{
    wchar_t wide[1400];

    if (mw_win_utf8_to_wide(path, wide, 1400) == MW_OK)
        (void)DeleteFileW(wide);
}

static void remove_dir(const char *path)
{
    wchar_t wide[1400];

    if (mw_win_utf8_to_wide(path, wide, 1400) == MW_OK)
        (void)RemoveDirectoryW(wide);
}

static int is_takeover_v4(const struct fake_iface *it)
{
    return strcmp(it->v4_name, "127.0.0.1") == 0 &&
           strcmp(it->v4_profile, "127.0.0.1") == 0;
}

static int is_takeover_v6(const struct fake_iface *it)
{
    return strcmp(it->v6_name, "::1") == 0 &&
           strcmp(it->v6_profile, "::1") == 0;
}

int main(void)
{
    char temp[900], leaf[128], root[1200], journal[1400], lockpath[1400];
    uint64_t nonce = 0;
    struct fake_state fake;
    mw_win_dns_truth truth;
    size_t rawlen = 0;

    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    (void)snprintf(leaf, sizeof leaf, "steadipie-wp10b-%lu-%016llx",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)nonce);
    MW_CHECK(mw_win_path_join(temp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    MW_CHECK(mw_win_path_join(root, MW_WIN_DNS_JOURNAL_FILE, journal,
                              sizeof journal) == MW_OK);
    MW_CHECK(mw_win_path_join(root, MW_WIN_DNS_LOCK_FILE, lockpath,
                              sizeof lockpath) == MW_OK);
    delete_file(journal);
    delete_file(lockpath);
    fake_reset(&fake);

    /* Argument validation and no-journal no-ops. */
    MW_CHECK(mw_win_dns_takeover_apply_plat(NULL, root, "127.0.0.1",
                                            NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, NULL,
                                            "127.0.0.1", NULL) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root, NULL,
                                            NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root, "not-ip",
                                            NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root, "::1",
                                            NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root, NULL,
                                            "127.0.0.1") == MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, NULL) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, NULL) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, NULL) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    memset(&truth, 0xa5, sizeof truth);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.journal_present == 0 && truth.journal_valid == 1);
    MW_CHECK(truth.active == 0 && truth.leaks == 0 && truth.recorded == 0);
    MW_CHECK(fake.set_calls == 0 && fake.flush_calls == 0);

    /* A stale lock file from a crashed process is reused and removed; the
     * per-operation lock is released on return. */
    MW_CHECK(mw_atomic_write(lockpath, "", 0) == MW_OK);
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    MW_CHECK(!path_exists(lockpath));
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(!path_exists(lockpath));

    /* A live interface with neither IPv4 nor IPv6 DNS settings is an error,
     * not a silently unprotected interface. */
    fake_reset(&fake);
    fake_add(&fake, 0x50, "");
    fake.items[2].has_v4 = 0;
    fake.items[2].has_v6 = 0;
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") ==
             MW_ERR_NOTFOUND);
    MW_CHECK(!path_exists(journal));
    MW_CHECK(fake.set_calls == 0);
    fake_reset(&fake);

    /* Apply, truth, reapply new/changed interfaces, then restore. */
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    MW_CHECK(path_exists(journal));
    MW_CHECK(fake.set_calls == 3 && fake.flush_calls == 1);
    MW_CHECK(is_takeover_v4(&fake.items[0]) && is_takeover_v6(&fake.items[0]));
    MW_CHECK(is_takeover_v4(&fake.items[1]));
    MW_CHECK(strcmp(fake.items[0].eff_v4, "127.0.0.1") == 0);
    MW_CHECK(strcmp(fake.items[0].eff_v6, "::1") == 0);
    MW_CHECK(strcmp(fake.items[1].eff_v4, "127.0.0.1") == 0);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.journal_present == 1 && truth.journal_valid == 1 &&
             truth.active == 1);
    MW_CHECK(truth.recorded == 2 && truth.live == 2 &&
             truth.managed == 2 && truth.applied == 2 && truth.leaks == 0);
    MW_CHECK_STR(truth.v4_server, "127.0.0.1");
    MW_CHECK_STR(truth.v6_server, "::1");

    fake_add(&fake, 0x50, "");
    fake.items[2].has_v4 = 0;
    fake.items[2].has_v6 = 0;
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, root) ==
             MW_ERR_NOTFOUND);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.recorded == 2 && truth.live == 3 &&
             truth.managed == 2 && truth.leaks == 1 && truth.active == 0);
    fake.count = 2;

    fake_add(&fake, 0x30, "198.51.100.77");
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(is_takeover_v4(&fake.items[2]));
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.recorded == 3 && truth.live == 3 &&
             truth.managed == 3 && truth.applied == 3 &&
             truth.leaks == 0 && truth.active == 1);

    /* A DHCP reset on an existing interface is repaired without overwriting
     * the saved original journal entry. */
    (void)snprintf(fake.items[0].v4_name, sizeof fake.items[0].v4_name,
                   "10.0.0.53");
    (void)snprintf(fake.items[0].eff_v4, sizeof fake.items[0].eff_v4,
                   "10.0.0.53");
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.active == 0 && truth.leaks == 1);
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(is_takeover_v4(&fake.items[0]));
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.active == 1 && truth.leaks == 0);

    /* Unmanaged and mismatching effective DNS are leaks. */
    fake_add(&fake, 0x40, "198.51.100.99");
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.live == 4 && truth.managed == 3 && truth.leaks == 1 &&
             truth.applied == 3 && truth.active == 0);
    fake.count = 3;
    (void)snprintf(fake.items[0].eff_v4, sizeof fake.items[0].eff_v4,
                   "127.0.0.1,8.8.8.8");
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.leaks == 1 && truth.applied == 2 && truth.active == 0);
    (void)snprintf(fake.items[0].eff_v4, sizeof fake.items[0].eff_v4,
                   "127.0.0.1");
    (void)snprintf(fake.items[1].eff_v6, sizeof fake.items[1].eff_v6,
                   "2001:db8::99");
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.leaks == 1 && truth.applied == 2 && truth.active == 0);
    (void)snprintf(fake.items[1].eff_v6, sizeof fake.items[1].eff_v6, "%s",
                   "");

    /* Partial restore failure keeps the journal; retry restores all. */
    fake.fail_item = 0;
    fake.fail_family = 0;
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) ==
             MW_ERR_IO);
    MW_CHECK(path_exists(journal));
    fake.fail_item = -1;
    fake.fail_family = -1;
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(!path_exists(journal));
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");
    MW_CHECK_STR(fake.items[0].v4_profile, "192.0.2.54");
    MW_CHECK_STR(fake.items[0].v6_name, "2001:db8::53");
    MW_CHECK_STR(fake.items[0].v6_profile, "");
    MW_CHECK_STR(fake.items[1].v4_name, "");
    MW_CHECK_STR(fake.items[1].v4_profile, "");
    MW_CHECK_STR(fake.items[2].v4_name, "198.51.100.77");
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.journal_present == 0 && truth.active == 0);

    /* A vanished interface is treated as already removed on restore. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    fake.count = 1;
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(!path_exists(journal));
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");
    MW_CHECK_STR(fake.items[1].v4_name, "127.0.0.1");

    /* Zero live interfaces with a valid journal is not "active" truth. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    fake.count = 0;
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.journal_present == 1 && truth.journal_valid == 1);
    MW_CHECK(truth.recorded == 2 && truth.live == 0 &&
             truth.managed == 0 && truth.applied == 0 &&
             truth.leaks == 0 && truth.active == 0);
    fake.count = 2;
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(!path_exists(journal));

    /* Apply failures roll back and remove the journal; a failed rollback
     * retains the journal for recover(). */
    fake_reset(&fake);
    fake.flush_fail_remaining = 1;
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") ==
             MW_ERR_IO);
    MW_CHECK(!path_exists(journal));
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");
    MW_CHECK_STR(fake.items[1].v4_name, "");
    fake_reset(&fake);
    fake.fail_set_remaining = 1;
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") ==
             MW_ERR_IO);
    MW_CHECK(!path_exists(journal));
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");
    fake_reset(&fake);
    fake.fail_item = 1;
    fake.fail_family = 0;
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") ==
             MW_ERR_IO);
    MW_CHECK(path_exists(journal));
    fake.fail_item = -1;
    fake.fail_family = -1;
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(!path_exists(journal));
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");
    MW_CHECK_STR(fake.items[1].v4_name, "");

    /* Cache flush failure during restore keeps the journal for retry. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    fake.flush_fail_remaining = 1;
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) ==
             MW_ERR_IO);
    MW_CHECK(path_exists(journal));
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(!path_exists(journal));
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");
    MW_CHECK_STR(fake.items[1].v4_name, "");

    /* Reapply failure on a new interface keeps the expanded journal. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    fake_add(&fake, 0x30, "198.51.100.77");
    fake.fail_item = 2;
    fake.fail_family = 0;
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, root) ==
             MW_ERR_IO);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.recorded == 3);
    fake.fail_item = -1;
    fake.fail_family = -1;
    MW_CHECK(mw_win_dns_takeover_reapply_plat(&fake_platform, root) == MW_OK);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.active == 1 && truth.recorded == 3);
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK_STR(fake.items[2].v4_name, "198.51.100.77");

    /* A stale journal is restored before a new apply captures originals. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.2", "::1") == MW_OK);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK_STR(truth.v4_server, "127.0.0.2");
    MW_CHECK_STR(fake.items[0].v4_name, "127.0.0.2");
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);
    MW_CHECK_STR(fake.items[0].v4_name, "192.0.2.53, 198.51.100.53");

    /* Non-canonical IPv6 input is canonicalized and matches truth/effective. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1",
                                            "0:0:0:0:0:0:0:1") == MW_OK);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK_STR(truth.v6_server, "::1");
    MW_CHECK(truth.active == 1 && truth.leaks == 0);
    MW_CHECK_STR(fake.items[0].v6_name, "::1");
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);

    /* IPv4-only takeover cannot hide an existing IPv6 server from truth. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", NULL) == MW_OK);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_OK);
    MW_CHECK(truth.active == 0 && truth.leaks >= 1);
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) == MW_OK);

    /* Corrupt/truncated journals are refused without touching DNS. */
    MW_CHECK(mw_atomic_write(journal, "garbage", 7) == MW_OK);
    MW_CHECK(mw_win_dns_takeover_truth_plat(&fake_platform, root, &truth) ==
             MW_ERR_PARSE);
    MW_CHECK(truth.journal_present == 1 && truth.journal_valid == 0 &&
             truth.active == 0);
    MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) ==
             MW_ERR_PARSE);
    {
        int set_calls = fake.set_calls;

        MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                                "127.0.0.1", "::1") ==
                 MW_ERR_PARSE);
        MW_CHECK(fake.set_calls == set_calls);
    }
    MW_CHECK(path_exists(journal));
    delete_file(journal);

    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    MW_CHECK(read_bytes(journal, raw, TEST_RAW_MAX, &rawlen));
    MW_CHECK(rawlen > 16);
    if (rawlen > 16) {
        raw[rawlen - 1] ^= 0xff;
        MW_CHECK(mw_atomic_write(journal, raw, rawlen) == MW_OK);
        MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) ==
                 MW_ERR_PARSE);
        MW_CHECK(path_exists(journal));
        MW_CHECK(is_takeover_v4(&fake.items[0]));
    }
    delete_file(journal);

    /* Duplicate GUIDs in a checksum-valid journal are refused. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_apply_plat(&fake_platform, root,
                                            "127.0.0.1", "::1") == MW_OK);
    MW_CHECK(read_bytes(journal, raw, TEST_RAW_MAX, &rawlen));
    if (rawlen > 16) {
        int off = find_bytes(raw, rawlen, fake.items[1].guid,
                             MW_WIN_DNS_GUID_LEN);

        MW_CHECK(off >= 0);
        if (off >= 0) {
            memcpy(raw + off, fake.items[0].guid, MW_WIN_DNS_GUID_LEN);
            test_put_u64(raw + rawlen - 8,
                         test_fnv1a(raw, rawlen - 8));
            MW_CHECK(mw_atomic_write(journal, raw, rawlen) == MW_OK);
            MW_CHECK(mw_win_dns_takeover_restore_plat(&fake_platform, root) ==
                     MW_ERR_PARSE);
            MW_CHECK(path_exists(journal));
        }
    }
    delete_file(journal);
    fake_reset(&fake);

    /* Default backend smoke: missing journal is a no-op and cache flush
     * works where dnsapi provides it. */
    fake_reset(&fake);
    MW_CHECK(mw_win_dns_takeover_restore(root) == MW_OK);
    MW_CHECK(mw_win_dns_takeover_truth(root, &truth) == MW_OK);
    MW_CHECK(truth.journal_present == 0 && truth.active == 0);
    MW_CHECK(mw_win_dns_flush_cache() == MW_OK);

    delete_file(journal);
    delete_file(lockpath);
    remove_dir(root);
    return mw_test_failures ? 1 : 0;
}
