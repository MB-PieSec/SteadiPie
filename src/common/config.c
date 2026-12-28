#include <mw/atomic_file.h>
#include <mw/config.h>
#include <mw/file_io.h>
#include <mw/mem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_CONFIG_MAX_ENTRIES 256
#define MW_CONFIG_MAX_KEY     128
#define MW_CONFIG_MAX_VALUE   1024
/* One full line: key + " = " + value + newline (+ NUL slack), so every
 * value mw_config_set accepts also loads back (BUG-010). */
#define MW_CONFIG_MAX_LINE    (MW_CONFIG_MAX_KEY + 3 + MW_CONFIG_MAX_VALUE + 2)

struct mw_config_entry {
    char *key;
    char *value;
};

struct mw_config {
    struct mw_config_entry *entries;
    size_t count;
};

/* Trims ASCII whitespace in place and returns the new start. */
static char *trim(char *s)
{
    char *end;

    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
                       end[-1] == '\r' || end[-1] == '\n'))
        *--end = '\0';
    return s;
}

static mw_err set_entry(mw_config *config, const char *key, const char *value)
{
    size_t i;
    char *k;
    char *v;
    struct mw_config_entry *grown;

    for (i = 0; i < config->count; i++) {
        if (strcmp(config->entries[i].key, key) == 0) {
            v = mw_strdup(value);
            if (!v)
                return MW_ERR_NOMEM;
            free(config->entries[i].value);
            config->entries[i].value = v;
            return MW_OK;
        }
    }

    if (config->count >= MW_CONFIG_MAX_ENTRIES)
        return MW_ERR_RANGE;

    k = mw_strdup(key);
    v = mw_strdup(value);
    if (!k || !v) {
        free(k);
        free(v);
        return MW_ERR_NOMEM;
    }
    grown = mw_realloc_array(config->entries, config->count + 1, sizeof *grown);
    if (!grown) {
        free(k);
        free(v);
        return MW_ERR_NOMEM;
    }
    config->entries = grown;
    config->entries[config->count].key = k;
    config->entries[config->count].value = v;
    config->count++;
    return MW_OK;
}

mw_err mw_config_load(const char *path, mw_config **out)
{
    FILE *f;
    mw_config *config;
    mw_err rc = MW_OK;
    char line[MW_CONFIG_MAX_LINE + 1];

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;

    {
        mw_err open_rc = mw_file_open_read(path, &f);

        if (open_rc != MW_OK)
            return open_rc;
    }

    config = mw_calloc(1, sizeof *config);
    if (!config) {
        fclose(f);
        return MW_ERR_NOMEM;
    }

    while (fgets(line, sizeof line, f)) {
        size_t len = strlen(line);
        char *text;
        char *eq;
        char *key;
        char *value;

        /* A full buffer without a newline means the line is too long. */
        if (len == sizeof line - 1 && line[len - 1] != '\n') {
            rc = MW_ERR_RANGE;
            break;
        }

        text = trim(line);
        if (*text == '\0' || *text == '#')
            continue;

        eq = strchr(text, '=');
        if (!eq) {
            rc = MW_ERR_PARSE;
            break;
        }
        *eq = '\0';
        key = trim(text);
        value = trim(eq + 1);
        if (*key == '\0' ||
            strlen(key) > MW_CONFIG_MAX_KEY ||
            strlen(value) > MW_CONFIG_MAX_VALUE) {
            rc = *key == '\0' ? MW_ERR_PARSE : MW_ERR_RANGE;
            break;
        }

        rc = set_entry(config, key, value);
        if (rc != MW_OK)
            break;
    }

    if (rc == MW_OK && ferror(f))
        rc = MW_ERR_IO;
    fclose(f);

    if (rc != MW_OK) {
        mw_config_free(config);
        return rc;
    }
    *out = config;
    return MW_OK;
}

mw_err mw_config_new(mw_config **out)
{
    mw_config *config;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    config = mw_calloc(1, sizeof *config);
    if (!config)
        return MW_ERR_NOMEM;
    *out = config;
    return MW_OK;
}

/* Text that cannot round-trip the "key = value" line format (BUG-008):
 * control bytes (a newline would inject extra config lines), '=' in a
 * key, and leading/trailing blanks that load-time trimming would eat. */
static int config_text_bad(const char *s, int is_key)
{
    size_t len = strlen(s);
    size_t i;

    if (len > 0 && (s[0] == ' ' || s[0] == '\t' ||
                    s[len - 1] == ' ' || s[len - 1] == '\t'))
        return 1;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c < 0x20 || c == 0x7f)
            return 1;
        if (is_key && c == '=')
            return 1;
    }
    return 0;
}

mw_err mw_config_set(mw_config *config, const char *key, const char *value)
{
    if (!config || !key || !value || *key == '\0' ||
        strlen(key) > MW_CONFIG_MAX_KEY ||
        strlen(value) > MW_CONFIG_MAX_VALUE ||
        config_text_bad(key, 1) || config_text_bad(value, 0))
        return MW_ERR_INVALID;
    return set_entry(config, key, value);
}

int mw_config_value_valid(const char *value)
{
    return value && strlen(value) <= MW_CONFIG_MAX_VALUE &&
           !config_text_bad(value, 0);
}

void mw_config_free(mw_config *config)
{
    size_t i;

    if (!config)
        return;
    for (i = 0; i < config->count; i++) {
        free(config->entries[i].key);
        free(config->entries[i].value);
    }
    free(config->entries);
    mw_memzero(config, sizeof *config);
    free(config);
}

const char *mw_config_get(const mw_config *config, const char *key)
{
    size_t i;

    if (!config || !key)
        return NULL;
    for (i = 0; i < config->count; i++) {
        if (strcmp(config->entries[i].key, key) == 0)
            return config->entries[i].value;
    }
    return NULL;
}

static mw_err config_fill(int fd, void *ctx)
{
    const mw_config *config = ctx;
    size_t i;

    for (i = 0; i < config->count; i++) {
        const char *val = config->entries[i].value
                              ? config->entries[i].value
                              : "";

        if (mw_write_all_fd(fd, config->entries[i].key,
                            strlen(config->entries[i].key)) != MW_OK ||
            mw_write_all_fd(fd, " = ", 3) != MW_OK ||
            mw_write_all_fd(fd, val, strlen(val)) != MW_OK ||
            mw_write_all_fd(fd, "\n", 1) != MW_OK)
            return MW_ERR_IO;
    }
    return MW_OK;
}

/* Writes the entries as "key = value" lines, atomically: temp file + fsync +
 * rename, mode 0600. An existing file at path is replaced. */
mw_err mw_config_copy_prefix(mw_config *dst, const mw_config *src,
                             const char *prefix)
{
    size_t plen, i;

    if (!dst || !src || !prefix)
        return MW_ERR_INVALID;
    plen = strlen(prefix);
    for (i = 0; i < src->count; i++) {
        if (strncmp(src->entries[i].key, prefix, plen) != 0)
            continue;
        {
            mw_err rc = set_entry(dst, src->entries[i].key,
                                  src->entries[i].value);

            if (rc != MW_OK)
                return rc;
        }
    }
    return MW_OK;
}

mw_err mw_config_save(const char *path, const mw_config *config)
{
    if (!path || !config)
        return MW_ERR_INVALID;
    return mw_atomic_save(path, config_fill, (void *)config);
}
