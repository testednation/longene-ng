/* Wine-side device client: forwards CreateFile/DeviceIoControl on
 * registered device paths to longened over a Unix socket using the
 * Longene-ng IPC protocol (see include/longene/ipc.hpp).
 * Plain C so it can drop into a Wine DLL shim unchanged. */
#include "device_client.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define LONGENE_MAGIC 0x4c4f4e47u
#define LONGENE_IPC_VERSION 1
#define MSG_OPEN 1
#define MSG_IOCTL 2
#define MSG_CLOSE 3

static int g_socket = -1;
static uint32_t g_next_request = 1;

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
static void put_u32(uint8_t* p, uint32_t v) {
    memcpy(p, &v, 4);
}
static uint32_t get_u32(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

/* Send one framed message, read one framed response.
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
    long status = (long)(int32_t)get_u32(resp_header + 12);
    uint32_t resp_len = get_u32(resp_header + 16);
    if (resp_len > 16u * 1024 * 1024) return -1;
    uint32_t to_copy = resp_len;
    if (out && to_copy > out_len) to_copy = (uint32_t)out_len;
    /* Payload may carry a NUL + plain-language message after the data;
     * copy only up to the NUL into the caller's buffer. */
    uint32_t copied = 0;
    int seen_nul = 0;
    for (uint32_t i = 0; i < resp_len; ++i) {
        uint8_t byte;
        if (read_all(&byte, 1) != 0) return -1;
        if (byte == 0) seen_nul = 1;
        if (!seen_nul && out && copied < to_copy)
            ((uint8_t*)out)[copied++] = byte;
    }
    if (bytes_returned) *bytes_returned = copied;
    return status;
}

int longene_client_connect(const char* broker_socket_path) {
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

int longene_client_open_device(const char* nt_device_path) {
    long status = transact(MSG_OPEN, 0, nt_device_path,
                           (uint32_t)strlen(nt_device_path), NULL, 0, NULL);
    return status == 0 ? 1 : -1;
}

int longene_client_ioctl(int handle, unsigned long code,
                         const void* in, unsigned long in_len,
                         void* out, unsigned long out_len,
                         unsigned long* bytes_returned) {
    (void)handle;
    long status = transact(MSG_IOCTL, (uint32_t)code, in, (uint32_t)in_len,
                           out, out_len, bytes_returned);
    return (int)status;
}
