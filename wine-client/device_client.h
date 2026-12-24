#pragma once
/* Wine-side device client ABI (stub, M1).
 * Forwards CreateFile/DeviceIoControl on registered device paths to the
 * broker/driver host over a Unix socket + shared-memory ring. */
#ifdef __cplusplus
extern "C" {
#endif
int longene_client_connect(const char* broker_socket_path);
void longene_client_disconnect(void);
int longene_client_open_device(const char* nt_device_path);
int longene_client_close_device(int handle);
int longene_client_ioctl(int handle, unsigned long code,
                         const void* in, unsigned long in_len,
                         void* out, unsigned long out_len,
                         unsigned long* bytes_returned);
#ifdef __cplusplus
}
#endif
