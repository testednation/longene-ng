/* Wine-side device client: forwards CreateFile/DeviceIoControl/CloseHandle
 * on registered device paths to longened over a Unix socket using the
 * binary-safe Longene-ng IPC protocol (see include/longene/ipc.hpp).
 * Plain C so it can drop into a Wine DLL shim unchanged. */
#include "device_client.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define LONGENE_MAGIC 0x4c4f4e47u
#define LONGENE_IPC_VERSION 1
#define MSG_OPEN 1
#define MSG_IOCTL 2
#define MSG_CLOSE 3
#define RESP_WITH_MESSAGE 0x8000u

static int g_socket = -1;
static uint32_t g_next_request = 1;
static int g_next_handle = 1;
static int g_open_handles[64];

static int write_all(const void* buf, size_t len) {
    const char* p = (const char*)buf;
    while (len > 0) {
        ssize_t n = write(g_socket, p, len);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}
static int read_all(void* buf, size_t len) {
    char* p = (char*)buf;
    while (len > 0) {
        ssize_t n = read(g_socket, p, len);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}
static void put_u16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static uint16_t get_u16(const uint8_t* p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}
static void put_u32(uint8_t* p, uint32_t v) {
    memcpy(p, &v, 4);
}
static uint32_t get_u32(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static int drain_bytes(size_t n) {
    uint8_t sink[256];
    while (n > 0) {
        size_t chunk = n < sizeof(sink) ? n : sizeof(sink);
        if (read_all(sink, chunk) != 0) return -1;
        n -= chunk;
    }
    return 0;
}

/* Send one framed message, read one binary-safe framed response.
 * Returns NTSTATUS (0 = success) or -1 on transport failure. */
static long transact(uint16_t type, uint32_t ioctl_code,
                     const void* payload, uint32_t payload_len,
                     void* out, unsigned long out_len,
                     unsigned long* bytes_returned) {
    if (g_socket < 0) return -1;
    uint8_t header[20];
    put_u32(header, LONGENE_MAGIC);
    put_u16(header + 4, LONGENE_IPC_VERSION);
    put_u16(header + 6, type);
    put_u32(header + 8, g_next_request++);
    put_u32(header + 12, ioctl_code);
    put_u32(header + 16, payload_len);
    if (write_all(header, sizeof(header)) != 0) return -1;
    if (payload_len > 0 && write_all(payload, payload_len) != 0) return -1;

    uint8_t resp_header[20];
    if (read_all(resp_header, sizeof(resp_header)) != 0) return -1;
    if (get_u32(resp_header) != LONGENE_MAGIC) return -1;
    uint16_t resp_type = get_u16(resp_header + 6);
    long status = (long)(int32_t)get_u32(resp_header + 12);
    uint32_t resp_len = get_u32(resp_header + 16);
    if (resp_len > 16u * 1024 * 1024) return -1;

    uint32_t data_len = resp_len;
    uint32_t trailing = 0;
    if (resp_type == RESP_WITH_MESSAGE) {
        if (resp_len < 4) return -1;
        uint8_t len_bytes[4];
        if (read_all(len_bytes, 4) != 0) return -1;
        data_len = get_u32(len_bytes);
        if (4u + data_len > resp_len) return -1;
        trailing = resp_len - 4u - data_len;
    }

    uint32_t to_copy = data_len;
    if (!out) to_copy = 0;
    else if (to_copy > out_len) to_copy = (uint32_t)out_len;

    if (to_copy > 0 && read_all(out, to_copy) != 0) return -1;
    if (data_len > to_copy && drain_bytes(data_len - to_copy) != 0) return -1;
    if (trailing > 0 && drain_bytes(trailing) != 0) return -1;

    if (bytes_returned) *bytes_returned = to_copy;
    return status;
}

int longene_client_connect(const char* broker_socket_path) {
    if (g_socket >= 0) {
        close(g_socket);
        g_socket = -1;
    }
    memset(g_open_handles, 0, sizeof(g_open_handles));
    g_socket = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_socket < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, broker_socket_path, sizeof(addr.sun_path) - 1);
    if (connect(g_socket, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        close(g_socket);
        g_socket = -1;
        return -1;
    }
    return 0;
}

void longene_client_disconnect(void) {
    if (g_socket >= 0) {
        close(g_socket);
        g_socket = -1;
    }
    memset(g_open_handles, 0, sizeof(g_open_handles));
}

int longene_client_open_device(const char* nt_device_path) {
    if (!nt_device_path) return -1;
    long status = transact(MSG_OPEN, 0, nt_device_path,
                           (uint32_t)strlen(nt_device_path), NULL, 0, NULL);
    if (status != 0) return -1;
    int h = g_next_handle++;
    if (g_next_handle <= 0) g_next_handle = 1;
    for (size_t i = 0; i < 64; ++i) {
        if (g_open_handles[i] == 0) {
            g_open_handles[i] = h;
            break;
        }
    }
    return h;
}

int longene_client_close_device(int handle) {
    if (handle <= 0) return -1;
    int found = 0;
    for (size_t i = 0; i < 64; ++i) {
        if (g_open_handles[i] == handle) {
            g_open_handles[i] = 0;
            found = 1;
            break;
        }
    }
    if (!found) return -1;
    long status = transact(MSG_CLOSE, (uint32_t)handle, NULL, 0, NULL, 0, NULL);
    return (int)status;
}

int longene_client_ioctl(int handle, unsigned long code,
                         const void* in, unsigned long in_len,
                         void* out, unsigned long out_len,
                         unsigned long* bytes_returned) {
    if (handle <= 0) return -1;
    long status = transact(MSG_IOCTL, (uint32_t)code, in, (uint32_t)in_len,
                           out, out_len, bytes_returned);
    return (int)status;
}
