#include <mw/text.h>

int mw_text_field_ok(const char *s, size_t len)
{
    size_t i;

    if (!s && len > 0)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];

        if (ch < 0x20 || ch >= 0x7f || ch == '|' || ch == '"' || ch == '\\')
            return 0;
    }
    return 1;
}
