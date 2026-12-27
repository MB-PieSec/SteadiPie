#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#else
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <mw/win_path.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <mw/ipcheck.h>
#include <ctype.h>
#include <string.h>

#define MW_IPCHECK_BODY_MAX 128

mw_err mw_ip_parse(const char *text, size_t len, mw_public_ip *out)
{
    char buf[MW_IP_TEXT_MAX];
    unsigned char raw[16];
    int family;

    if (!text || !out)
        return MW_ERR_INVALID;
    while (len > 0 && isspace((unsigned char)text[0])) {
        text++;
        len--;
    }
    while (len > 0 && isspace((unsigned char)text[len - 1]))
        len--;
    if (len == 0 || len >= sizeof buf)
        return MW_ERR_PARSE;

    memcpy(buf, text, len);
    buf[len] = '\0';

#ifdef _WIN32
    {
        WSADATA wsa;
        wchar_t wide[MW_IP_TEXT_MAX];
        wchar_t wout[MW_IP_TEXT_MAX];
        mw_err rc = MW_OK;

        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
            return MW_ERR_IO;
        if (mw_win_utf8_to_wide(buf, wide, MW_IP_TEXT_MAX) != MW_OK) {
            WSACleanup();
            return MW_ERR_PARSE;
        }
        if (InetPtonW(AF_INET, wide, raw) == 1) {
            family = AF_INET;
            out->family = MW_IP_V4;
        } else if (InetPtonW(AF_INET6, wide, raw) == 1) {
            family = AF_INET6;
            out->family = MW_IP_V6;
        } else {
            WSACleanup();
            return MW_ERR_PARSE;
        }
        if (InetNtopW(family, raw, wout, MW_IP_TEXT_MAX) == NULL)
            rc = MW_ERR_IO;
        else if (mw_win_wide_to_utf8(wout, out->address,
                                     sizeof out->address) != MW_OK)
            rc = MW_ERR_IO;
        WSACleanup();
        return rc;
    }
#else
    if (inet_pton(AF_INET, buf, raw) == 1) {
        family = AF_INET;
        out->family = MW_IP_V4;
    } else if (inet_pton(AF_INET6, buf, raw) == 1) {
        family = AF_INET6;
        out->family = MW_IP_V6;
    } else {
        return MW_ERR_PARSE;
    }

    if (!inet_ntop(family, raw, out->address, sizeof out->address))
        return MW_ERR_IO;
    return MW_OK;
#endif
}
