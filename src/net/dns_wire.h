#ifndef MW_DNS_WIRE_H
#define MW_DNS_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define MW_DNS_WIRE_TYPE_A 1
#define MW_DNS_WIRE_TYPE_AAAA 28

/* Builds an A/AAAA query for host with the given transaction ID. Returns the
 * query length or 0 on invalid input/short buffer. */
size_t mw_dns_wire_build_query(unsigned char *buf, size_t cap, uint16_t id,
                               const char *host, unsigned qtype);

#endif /* MW_DNS_WIRE_H */
