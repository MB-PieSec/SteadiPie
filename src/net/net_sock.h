#ifndef MW_NET_SOCK_H
#define MW_NET_SOCK_H

/* Minimal nonblocking socket helpers shared by the DNS forwarder and the
 * Windows bootstrap resolver. Deadlines use mw_mono_ms() milliseconds. */

#include <mw/err.h>
#include <mw/mono.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET mw_sock_t;
#define MW_SOCK_INVALID INVALID_SOCKET
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int mw_sock_t;
#define MW_SOCK_INVALID (-1)
#endif

static inline mw_err net_sock_start(void)
{
#ifdef _WIN32
    WSADATA wsa;

    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? MW_OK : MW_ERR_IO;
#else
    return MW_OK;
#endif
}

static inline void net_sock_stop(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

static inline void net_sock_close(mw_sock_t s)
{
    if (s == MW_SOCK_INVALID)
        return;
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

static inline int net_sock_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static inline int net_sock_interrupted(int e)
{
#ifdef _WIN32
    return e == WSAEINTR;
#else
    return e == EINTR;
#endif
}

static inline int net_sock_would_block(int e)
{
#ifdef _WIN32
    return e == WSAEWOULDBLOCK;
#else
    return e == EAGAIN || e == EWOULDBLOCK;
#endif
}

static inline int net_sock_in_progress(int e)
{
#ifdef _WIN32
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
#else
    return e == EINPROGRESS;
#endif
}

static inline int net_sock_in_use(int e)
{
#ifdef _WIN32
    return e == WSAEADDRINUSE;
#else
    return e == EADDRINUSE;
#endif
}

static inline int net_sock_denied(int e)
{
#ifdef _WIN32
    return e == WSAEACCES;
#else
    return e == EACCES;
#endif
}

static inline mw_sock_t net_sock_socket(int family, int type, int proto)
{
#ifdef _WIN32
    return socket(family, type, proto);
#else
    return socket(family, type | SOCK_CLOEXEC, proto);
#endif
}

static inline int net_sock_set_nonblock(mw_sock_t s)
{
#ifdef _WIN32
    u_long on = 1;

    return ioctlsocket(s, FIONBIO, &on) == 0;
#else
    int flags = fcntl(s, F_GETFL, 0);

    return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static inline mw_err net_sock_wait(mw_sock_t s, int write, uint64_t deadline)
{
    for (;;) {
        int rem;

        if (!mw_mono_remaining_ms(deadline, &rem))
            return MW_ERR_TIMEOUT;
#ifdef _WIN32
        fd_set set, except;
        struct timeval tv;
        int n;

        FD_ZERO(&set);
        FD_ZERO(&except);
        FD_SET(s, &set);
        FD_SET(s, &except);
        tv.tv_sec = rem / 1000;
        tv.tv_usec = (rem % 1000) * 1000;
        n = select(0, write ? NULL : &set, write ? &set : NULL, &except,
                   &tv);
        if (n < 0) {
            if (net_sock_interrupted(net_sock_error()))
                continue;
            return MW_ERR_IO;
        }
        if (n == 0)
            return MW_ERR_TIMEOUT;
        if (FD_ISSET(s, &except))
            return MW_ERR_IO;
        return MW_OK;
#else
        struct pollfd p;

        p.fd = s;
        p.events = write ? POLLOUT : POLLIN;
        p.revents = 0;
        {
            int n = poll(&p, 1, rem);

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                return MW_ERR_IO;
            }
            if (n == 0)
                return MW_ERR_TIMEOUT;
            if ((p.revents & (POLLERR | POLLNVAL)) != 0)
                return MW_ERR_IO;
            if ((p.revents & (write ? POLLOUT : POLLIN)) == 0)
                return MW_ERR_IO;
            return MW_OK;
        }
#endif
    }
}

static inline mw_err net_sock_connect(mw_sock_t s, const struct sockaddr *sa,
                                      socklen_t len, uint64_t deadline)
{
    int rc;
    int err = 0;
    socklen_t elen = sizeof err;

    if (!net_sock_set_nonblock(s))
        return MW_ERR_IO;
    rc = connect(s, sa, len);
    if (rc == 0)
        return MW_OK;
#ifdef _WIN32
    if (rc == SOCKET_ERROR && net_sock_in_progress(net_sock_error())) {
#else
    if (rc != 0 && errno == EINPROGRESS) {
#endif
        mw_err w = net_sock_wait(s, 1, deadline);

        if (w != MW_OK)
            return w;
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &elen) != 0 ||
            err != 0)
            return MW_ERR_IO;
        return MW_OK;
    }
    return MW_ERR_IO;
}

static inline mw_err net_sock_send_all(mw_sock_t s, const void *buf,
                                       size_t len, uint64_t deadline)
{
    const unsigned char *p = buf;

    while (len > 0) {
        size_t chunk = len > (size_t)INT_MAX ? (size_t)INT_MAX : len;
#ifdef _WIN32
        int n;
#else
        ssize_t n;
#endif
#ifdef _WIN32
        n = send(s, (const char *)p, (int)chunk, 0);
        if (n == SOCKET_ERROR) {
            int e = net_sock_error();

            if (net_sock_interrupted(e))
                continue;
            if (net_sock_would_block(e)) {
                mw_err w = net_sock_wait(s, 1, deadline);

                if (w != MW_OK)
                    return w;
                continue;
            }
            return MW_ERR_IO;
        }
#else
        n = send(s, p, chunk, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                mw_err w = net_sock_wait(s, 1, deadline);

                if (w != MW_OK)
                    return w;
                continue;
            }
            return MW_ERR_IO;
        }
#endif
        if (n <= 0)
            return MW_ERR_IO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return MW_OK;
}

static inline mw_err net_sock_recv_some(mw_sock_t s, void *buf, size_t cap,
                                        size_t *got, uint64_t deadline)
{
    for (;;) {
        int n;

        if (!got || cap == 0)
            return MW_ERR_INVALID;
#ifdef _WIN32
        n = recv(s, (char *)buf, (int)cap, 0);
        if (n == SOCKET_ERROR) {
            int e = net_sock_error();

            if (net_sock_interrupted(e))
                continue;
            if (net_sock_would_block(e)) {
                mw_err w = net_sock_wait(s, 0, deadline);

                if (w != MW_OK)
                    return w;
                continue;
            }
            return MW_ERR_IO;
        }
#else
        n = (int)recv(s, buf, cap, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                mw_err w = net_sock_wait(s, 0, deadline);

                if (w != MW_OK)
                    return w;
                continue;
            }
            return MW_ERR_IO;
        }
#endif
        if (n == 0)
            return MW_ERR_IO;
        *got = (size_t)n;
        return MW_OK;
    }
}

static inline mw_err net_sock_recv_exact(mw_sock_t s, void *buf, size_t len,
                                         uint64_t deadline)
{
    unsigned char *p = buf;

    while (len > 0) {
        size_t got = 0;
        mw_err rc = net_sock_recv_some(s, p, len, &got, deadline);

        if (rc != MW_OK)
            return rc;
        p += got;
        len -= got;
    }
    return MW_OK;
}

static inline mw_err net_sock_udp_recv(mw_sock_t s, void *buf, size_t cap,
                                       size_t *len, uint64_t deadline)
{
    for (;;) {
#ifdef _WIN32
        int n;

        n = recv(s, (char *)buf, (int)cap, 0);
        if (n == SOCKET_ERROR) {
            int e = net_sock_error();

            if (net_sock_interrupted(e))
                continue;
            if (e == WSAEMSGSIZE)
                return MW_ERR_RANGE;
            if (net_sock_would_block(e)) {
                mw_err w = net_sock_wait(s, 0, deadline);

                if (w != MW_OK)
                    return w;
                continue;
            }
            return MW_ERR_IO;
        }
        if (n < 0)
            return MW_ERR_IO;
        *len = (size_t)n;
        return MW_OK;
#else
        ssize_t n;
        mw_err w = net_sock_wait(s, 0, deadline);

        if (w != MW_OK)
            return w;
        n = recv(s, buf, cap, MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return MW_ERR_IO;
        }
        if ((size_t)n > cap)
            return MW_ERR_RANGE;
        *len = (size_t)n;
        return MW_OK;
#endif
    }
}

#endif /* MW_NET_SOCK_H */
