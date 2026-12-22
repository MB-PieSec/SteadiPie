#ifndef MW_TEXT_H
#define MW_TEXT_H

#include <stddef.h>

/* Printable ASCII minus the three characters that need escaping in the
 * line config formats or JSON ('|', '"', '\\'). Empty fields are the
 * caller's business. */
int mw_text_field_ok(const char *s, size_t len);

#endif /* MW_TEXT_H */
