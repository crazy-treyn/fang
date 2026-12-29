// Keep native descriptors pointer-sized on Windows. Blood's Win32 file
// descriptor is a slot in its own table, so the TLS session takes ownership
// of a Winsock duplicate while that slot is pinned.
#include <stdint.h>
#include <errno.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
typedef SOCKET ftls_socket;
typedef WSAPOLLFD ftls_pollfd;
#define FTLS_BAD_SOCKET INVALID_SOCKET
#define ftls_close closesocket
#define ftls_poll WSAPoll
#define FTLS_SEND_FLAGS 0

uint64_t fang_tls_duplicate_socket(uint64_t socket) {
    WSAPROTOCOL_INFOW info;
    if (WSADuplicateSocketW((SOCKET)socket, GetCurrentProcessId(), &info) != 0)
        return INVALID_SOCKET;
    return WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0,
                      WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}

static int interrupted(void) { return WSAGetLastError() == WSAEINTR; }
static int would_block(void) { return WSAGetLastError() == WSAEWOULDBLOCK; }
static uint64_t mono_ms(void) { return GetTickCount64(); }
static int set_nonblocking(ftls_socket fd) {
    u_long enabled = 1;
    return ioctlsocket(fd, FIONBIO, &enabled);
}
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int ftls_socket;
typedef struct pollfd ftls_pollfd;
#define FTLS_BAD_SOCKET (-1)
#define ftls_close close
#define ftls_poll poll
#ifdef __APPLE__
#define FTLS_SEND_FLAGS 0
#else
#define FTLS_SEND_FLAGS MSG_NOSIGNAL
#endif

static int interrupted(void) { return errno == EINTR; }
static int would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK; }
static uint64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}
static int set_nonblocking(ftls_socket fd) {
#ifdef __APPLE__
    int enabled = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) return -1;
#endif
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
}
#endif
