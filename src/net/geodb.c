#include "geo_internal.h"
#include <mw/geodb.h>
#include <maxminddb.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

struct mw_geodb {
    MMDB_s mmdb;
};

/* Strings in an MMDB are length-delimited, not NUL-terminated. */
static int field_str(const MMDB_entry_data_s *d, char *dst, size_t cap)
{
    if (!d->has_data || d->type != MMDB_DATA_TYPE_UTF8_STRING)
        return 0;
    mw_geo_text_copy_n(dst, cap, d->utf8_string, d->data_size);
    return dst[0] != '\0';
}

static int field_double(const MMDB_entry_data_s *d, double *out)
{
    if (!d->has_data || d->type != MMDB_DATA_TYPE_DOUBLE ||
        !isfinite(d->double_value))
        return 0;
    *out = d->double_value;
    return 1;
}

mw_err mw_geodb_open(const char *path, mw_geodb **out)
{
    mw_geodb *db;

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    db = calloc(1, sizeof *db);
    if (!db)
        return MW_ERR_NOMEM;
    if (MMDB_open(path, MMDB_MODE_MMAP, &db->mmdb) != MMDB_SUCCESS) {
        free(db);
        return MW_ERR_IO;
    }
    *out = db;
    return MW_OK;
}

void mw_geodb_close(mw_geodb *db)
{
    if (!db)
        return;
    MMDB_close(&db->mmdb);
    free(db);
}

mw_err mw_geodb_lookup(const mw_geodb *db, const char *ip, mw_geo *out)
{
    MMDB_lookup_result_s res;
    MMDB_entry_data_s d;
    int gai_error = 0;
    int mmdb_error = 0;
    double lat = 0.0;
    double lon = 0.0;
    int has_lat;
    int has_lon;

    if (!db || !ip || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);

    res = MMDB_lookup_string(&db->mmdb, ip, &gai_error, &mmdb_error);
    if (gai_error != 0)
        return MW_ERR_INVALID;
    if (mmdb_error != MMDB_SUCCESS)
        return MW_ERR_IO;
    if (!res.found_entry)
        return MW_ERR_NOTFOUND;

    if (MMDB_get_value(&res.entry, &d, "country", "iso_code", NULL) ==
        MMDB_SUCCESS)
        (void)field_str(&d, out->country, sizeof out->country);
    if (MMDB_get_value(&res.entry, &d, "subdivisions", "0", "names", "en",
                       NULL) == MMDB_SUCCESS)
        (void)field_str(&d, out->region, sizeof out->region);
    if (MMDB_get_value(&res.entry, &d, "city", "names", "en", NULL) ==
        MMDB_SUCCESS)
        (void)field_str(&d, out->city, sizeof out->city);
    if (MMDB_get_value(&res.entry, &d, "location", "time_zone", NULL) ==
        MMDB_SUCCESS)
        (void)field_str(&d, out->timezone, sizeof out->timezone);

    has_lat = MMDB_get_value(&res.entry, &d, "location", "latitude", NULL) ==
                  MMDB_SUCCESS &&
              field_double(&d, &lat) && lat >= -90.0 && lat <= 90.0;
    has_lon = MMDB_get_value(&res.entry, &d, "location", "longitude", NULL) ==
                  MMDB_SUCCESS &&
              field_double(&d, &lon) && lon >= -180.0 && lon <= 180.0;
    if (has_lat && has_lon) {
        out->lat = lat;
        out->lon = lon;
        out->has_coords = 1;
    }

    if (!mw_geo_has_data(out))
        return MW_ERR_NOTFOUND;
    return MW_OK;
}
