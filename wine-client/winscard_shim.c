/* PlugWine / Longene-ng Smart Card Wine shim DLL (winscard_longene{,32}.dll).
 * Closes Wine's winscard.dll CCID smart-card dongle gap (SafeNet eToken,
 * Gemalto, Aladdin, Feitian, YubiKey) by routing SCard* calls over PlugWine IPC
 * (MessageType::SmartCard = 8) to longened / Linux pcscd. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LONGENE_IPC_MAGIC   0x4c4f4e47u
#define LONGENE_IPC_VERSION 1u
#define LONGENE_MSG_SCARD   8u
#define LONGENE_RESP_MSG    0x8000u

#ifndef SCARD_S_SUCCESS
#define SCARD_S_SUCCESS             ((LONG)0x00000000L)
#endif
#ifndef SCARD_E_INVALID_HANDLE
#define SCARD_E_INVALID_HANDLE      ((LONG)0x80100003L)
#endif
#ifndef SCARD_E_INVALID_PARAMETER
#define SCARD_E_INVALID_PARAMETER   ((LONG)0x80100004L)
#endif
#ifndef SCARD_E_INSUFFICIENT_BUFFER
#define SCARD_E_INSUFFICIENT_BUFFER ((LONG)0x80100008L)
#endif
#ifndef SCARD_E_NO_READERS_AVAILABLE
#define SCARD_E_NO_READERS_AVAILABLE ((LONG)0x8010002EL)
#endif
#ifndef SCARD_E_NO_SMARTCARD
#define SCARD_E_NO_SMARTCARD        ((LONG)0x8010000CL)
#endif
#ifndef SCARD_AUTOALLOCATE
#define SCARD_AUTOALLOCATE          ((DWORD)-1)
#endif
#define SCARD_PROTOCOL_T0           0x00000001u
#define SCARD_PROTOCOL_T1           0x00000002u
#define SCARD_PROTOCOL_RAW          0x00010000u
#define SCARD_PRESENT               0x00000002u

typedef const BYTE* LPCBYTE;
typedef ULONG_PTR SCARDCONTEXT;
typedef SCARDCONTEXT* LPSCARDCONTEXT;
typedef ULONG_PTR SCARDHANDLE;
typedef SCARDHANDLE* LPSCARDHANDLE;

typedef struct _SCARD_IO_REQUEST {
    DWORD dwProtocol;
    DWORD cbPciLength;
} SCARD_IO_REQUEST, *LPSCARD_IO_REQUEST;
typedef const SCARD_IO_REQUEST* LPCSCARD_IO_REQUEST;

__declspec(dllexport) const SCARD_IO_REQUEST g_rgSCardT0Pci = {SCARD_PROTOCOL_T0, sizeof(SCARD_IO_REQUEST)};
__declspec(dllexport) const SCARD_IO_REQUEST g_rgSCardT1Pci = {SCARD_PROTOCOL_T1, sizeof(SCARD_IO_REQUEST)};
__declspec(dllexport) const SCARD_IO_REQUEST g_rgSCardRawPci = {SCARD_PROTOCOL_RAW, sizeof(SCARD_IO_REQUEST)};

static int send_all(SOCKET s, const uint8_t* buf, size_t len) {
    while (len > 0) {
        int n = send(s, (const char*)buf, (int)len, 0);
        if (n <= 0) return 0;
        buf += n;
        len -= (size_t)n;
    }
    return 1;
}

static int recv_all(SOCKET s, uint8_t* buf, size_t len) {
    while (len > 0) {
        int n = recv(s, (char*)buf, (int)len, 0);
        if (n <= 0) return 0;
        buf += n;
        len -= (size_t)n;
    }
    return 1;
}

static int scard_ipc(uint32_t op, const void* in_buf, uint32_t in_len,
                     uint8_t** out_buf, uint32_t* out_len) {
    *out_buf = NULL;
    *out_len = 0;
    char host_port[128] = {0};
    if (!GetEnvironmentVariableA("LONGENE_BROKER_TCP", host_port, sizeof(host_port)))
        return -1;
    char* colon = strchr(host_port, ':');
    if (!colon) return -1;
    *colon = '\0';
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535) return -1;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { WSACleanup(); return -1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = inet_addr(host_port);
    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(s); WSACleanup(); return -1;
    }

    uint8_t hdr[20];
    uint32_t magic = LONGENE_IPC_MAGIC;
    uint16_t ver = LONGENE_IPC_VERSION;
    uint16_t type = LONGENE_MSG_SCARD;
    uint32_t req = 1;
    memcpy(hdr + 0, &magic, 4);
    memcpy(hdr + 4, &ver, 2);
    memcpy(hdr + 6, &type, 2);
    memcpy(hdr + 8, &req, 4);
    memcpy(hdr + 12, &op, 4);
    memcpy(hdr + 16, &in_len, 4);

    int status = -1;
    if (send_all(s, hdr, sizeof(hdr)) &&
        (in_len == 0 || send_all(s, (const uint8_t*)in_buf, in_len)) &&
        recv_all(s, hdr, sizeof(hdr))) {
        uint16_t rtype = 0;
        uint32_t rstatus = 0, rlen = 0;
        memcpy(&rtype, hdr + 6, 2);
        memcpy(&rstatus, hdr + 12, 4);
        memcpy(&rlen, hdr + 16, 4);
        status = (int)(int32_t)rstatus;
        if (rlen > 0 && rlen < 1024u * 1024u) {
            uint8_t* raw = (uint8_t*)malloc(rlen);
            if (raw && recv_all(s, raw, rlen)) {
                if (rtype == LONGENE_RESP_MSG && rlen >= 4) {
                    uint32_t dlen = 0;
                    memcpy(&dlen, raw, 4);
                    if (4u + dlen <= rlen) {
                        uint8_t* d = (uint8_t*)malloc(dlen ? dlen : 1);
                        if (d) {
                            if (dlen) memcpy(d, raw + 4, dlen);
                            *out_buf = d;
                            *out_len = dlen;
                        }
                    }
                    free(raw);
                } else {
                    *out_buf = raw;
                    *out_len = rlen;
                }
            } else if (raw) {
                free(raw);
            }
        }
    }
    closesocket(s);
    WSACleanup();
    return status;
}

__declspec(dllexport) LONG WINAPI SCardEstablishContext(
    DWORD dwScope, LPCVOID pvReserved1, LPCVOID pvReserved2, LPSCARDCONTEXT phContext) {
    (void)dwScope; (void)pvReserved1; (void)pvReserved2;
    if (!phContext) return SCARD_E_INVALID_PARAMETER;
    *phContext = (SCARDCONTEXT)0x50575343u;  /* "PWSC" */
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardReleaseContext(SCARDCONTEXT hContext) {
    return hContext == (SCARDCONTEXT)0x50575343u ? SCARD_S_SUCCESS : SCARD_E_INVALID_HANDLE;
}

__declspec(dllexport) LONG WINAPI SCardIsValidContext(SCARDCONTEXT hContext) {
    return hContext == (SCARDCONTEXT)0x50575343u ? SCARD_S_SUCCESS : SCARD_E_INVALID_HANDLE;
}

__declspec(dllexport) LONG WINAPI SCardFreeMemory(SCARDCONTEXT hContext, LPCVOID pvMem) {
    (void)hContext;
    free((void*)pvMem);
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardListReadersA(
    SCARDCONTEXT hContext, LPCSTR mszGroups, LPSTR mszReaders, LPDWORD pcchReaders) {
    (void)hContext; (void)mszGroups;
    if (!pcchReaders) return SCARD_E_INVALID_PARAMETER;
    uint8_t* data = NULL;
    uint32_t len = 0;
    if (scard_ipc(1, NULL, 0, &data, &len) != 0 || !data || len == 0) {
        free(data);
        return SCARD_E_NO_READERS_AVAILABLE;
    }
    if (*pcchReaders == SCARD_AUTOALLOCATE) {
        char* copy = (char*)malloc(len);
        if (!copy) { free(data); return SCARD_E_INSUFFICIENT_BUFFER; }
        memcpy(copy, data, len);
        *(LPSTR*)mszReaders = copy;
        *pcchReaders = len;
        free(data);
        return SCARD_S_SUCCESS;
    }
    if (!mszReaders) {
        *pcchReaders = len;
        free(data);
        return SCARD_S_SUCCESS;
    }
    if (*pcchReaders < len) {
        *pcchReaders = len;
        free(data);
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    memcpy(mszReaders, data, len);
    *pcchReaders = len;
    free(data);
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardListReadersW(
    SCARDCONTEXT hContext, LPCWSTR mszGroups, LPWSTR mszReaders, LPDWORD pcchReaders) {
    (void)mszGroups;
    if (!pcchReaders) return SCARD_E_INVALID_PARAMETER;
    char tmp[1024] = {0};
    DWORD alen = sizeof(tmp);
    LONG rc = SCardListReadersA(hContext, NULL, tmp, &alen);
    if (rc != SCARD_S_SUCCESS) return rc;
    if (*pcchReaders == SCARD_AUTOALLOCATE) {
        WCHAR* copy = (WCHAR*)malloc(alen * sizeof(WCHAR));
        if (!copy) return SCARD_E_INSUFFICIENT_BUFFER;
        for (DWORD i = 0; i < alen; ++i) copy[i] = (WCHAR)(unsigned char)tmp[i];
        *(LPWSTR*)mszReaders = copy;
        *pcchReaders = alen;
        return SCARD_S_SUCCESS;
    }
    if (!mszReaders) { *pcchReaders = alen; return SCARD_S_SUCCESS; }
    if (*pcchReaders < alen) { *pcchReaders = alen; return SCARD_E_INSUFFICIENT_BUFFER; }
    for (DWORD i = 0; i < alen; ++i) mszReaders[i] = (WCHAR)(unsigned char)tmp[i];
    *pcchReaders = alen;
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardConnectA(
    SCARDCONTEXT hContext, LPCSTR szReader, DWORD dwShareMode,
    DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol) {
    (void)hContext; (void)dwShareMode;
    if (!szReader || !phCard) return SCARD_E_INVALID_PARAMETER;
    uint8_t* atr = NULL;
    uint32_t atr_len = 0;
    int st = scard_ipc(2, szReader, (uint32_t)strlen(szReader), &atr, &atr_len);
    free(atr);
    if (st != 0) return SCARD_E_NO_SMARTCARD;
    *phCard = (SCARDHANDLE)0x50574344u;  /* "PWCD" */
    if (pdwActiveProtocol)
        *pdwActiveProtocol = (dwPreferredProtocols & SCARD_PROTOCOL_T1)
                                 ? SCARD_PROTOCOL_T1
                                 : SCARD_PROTOCOL_T0;
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardConnectW(
    SCARDCONTEXT hContext, LPCWSTR szReader, DWORD dwShareMode,
    DWORD dwPreferredProtocols, LPSCARDHANDLE phCard, LPDWORD pdwActiveProtocol) {
    char utf8[256] = {0};
    if (szReader) WideCharToMultiByte(CP_UTF8, 0, szReader, -1, utf8, sizeof(utf8), NULL, NULL);
    return SCardConnectA(hContext, utf8, dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
}

__declspec(dllexport) LONG WINAPI SCardReconnect(
    SCARDHANDLE hCard, DWORD dwShareMode, DWORD dwPreferredProtocols,
    DWORD dwInitialization, LPDWORD pdwActiveProtocol) {
    (void)dwShareMode; (void)dwInitialization;
    if (hCard != (SCARDHANDLE)0x50574344u) return SCARD_E_INVALID_HANDLE;
    if (pdwActiveProtocol)
        *pdwActiveProtocol = (dwPreferredProtocols & SCARD_PROTOCOL_T1)
                                 ? SCARD_PROTOCOL_T1
                                 : SCARD_PROTOCOL_T0;
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardDisconnect(SCARDHANDLE hCard, DWORD dwDisposition) {
    (void)dwDisposition;
    if (hCard != (SCARDHANDLE)0x50574344u) return SCARD_E_INVALID_HANDLE;
    uint8_t* dummy = NULL;
    uint32_t len = 0;
    scard_ipc(4, NULL, 0, &dummy, &len);
    free(dummy);
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardBeginTransaction(SCARDHANDLE hCard) {
    return hCard == (SCARDHANDLE)0x50574344u ? SCARD_S_SUCCESS : SCARD_E_INVALID_HANDLE;
}

__declspec(dllexport) LONG WINAPI SCardEndTransaction(SCARDHANDLE hCard, DWORD dwDisposition) {
    (void)dwDisposition;
    return hCard == (SCARDHANDLE)0x50574344u ? SCARD_S_SUCCESS : SCARD_E_INVALID_HANDLE;
}

__declspec(dllexport) LONG WINAPI SCardStatusA(
    SCARDHANDLE hCard, LPSTR mszReaderNames, LPDWORD pcchReaderLen,
    LPDWORD pdwState, LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen) {
    if (hCard != (SCARDHANDLE)0x50574344u) return SCARD_E_INVALID_HANDLE;
    if (pdwState) *pdwState = SCARD_PRESENT;
    if (pdwProtocol) *pdwProtocol = SCARD_PROTOCOL_T1;
    if (mszReaderNames && pcchReaderLen) {
        const char* name = "PlugWine CCID Reader";
        DWORD n = (DWORD)strlen(name) + 2;
        if (*pcchReaderLen >= n) {
            memcpy(mszReaderNames, name, n - 1);
            mszReaderNames[n - 1] = '\0';
        }
        *pcchReaderLen = n;
    }
    if (pbAtr && pcbAtrLen) {
        uint8_t* atr = NULL;
        uint32_t atr_len = 0;
        if (scard_ipc(2, NULL, 0, &atr, &atr_len) == 0 && atr) {
            DWORD copy = atr_len < *pcbAtrLen ? atr_len : *pcbAtrLen;
            memcpy(pbAtr, atr, copy);
            *pcbAtrLen = copy;
            free(atr);
        }
    }
    return SCARD_S_SUCCESS;
}

__declspec(dllexport) LONG WINAPI SCardStatusW(
    SCARDHANDLE hCard, LPWSTR mszReaderNames, LPDWORD pcchReaderLen,
    LPDWORD pdwState, LPDWORD pdwProtocol, LPBYTE pbAtr, LPDWORD pcbAtrLen) {
    char tmp[256] = {0};
    DWORD alen = sizeof(tmp);
    LONG rc = SCardStatusA(hCard, mszReaderNames ? tmp : NULL,
                           pcchReaderLen ? &alen : NULL, pdwState, pdwProtocol,
                           pbAtr, pcbAtrLen);
    if (rc == SCARD_S_SUCCESS && mszReaderNames && pcchReaderLen) {
        DWORD copy = alen < *pcchReaderLen ? alen : *pcchReaderLen;
        for (DWORD i = 0; i < copy; ++i) mszReaderNames[i] = (WCHAR)(unsigned char)tmp[i];
        *pcchReaderLen = copy;
    }
    return rc;
}

__declspec(dllexport) LONG WINAPI SCardTransmit(
    SCARDHANDLE hCard, LPCSCARD_IO_REQUEST pioSendPci, LPCBYTE pbSendBuffer,
    DWORD cbSendLength, LPSCARD_IO_REQUEST pioRecvPci, LPBYTE pbRecvBuffer,
    LPDWORD pcbRecvLength) {
    (void)pioSendPci; (void)pioRecvPci;
    if (hCard != (SCARDHANDLE)0x50574344u) return SCARD_E_INVALID_HANDLE;
    if (!pbSendBuffer || !pbRecvBuffer || !pcbRecvLength) return SCARD_E_INVALID_PARAMETER;
    uint8_t* out = NULL;
    uint32_t out_len = 0;
    int st = scard_ipc(3, pbSendBuffer, cbSendLength, &out, &out_len);
    if (st != 0) { free(out); return SCARD_E_NO_SMARTCARD; }
    if (*pcbRecvLength < out_len) {
        *pcbRecvLength = out_len;
        free(out);
        return SCARD_E_INSUFFICIENT_BUFFER;
    }
    if (out && out_len > 0) memcpy(pbRecvBuffer, out, out_len);
    *pcbRecvLength = out_len;
    free(out);
    return SCARD_S_SUCCESS;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst; (void)reason; (void)reserved;
    return TRUE;
}
