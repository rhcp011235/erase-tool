#include <windows.h>
#include <commctrl.h>
#include "windows_usb.h"
#include "windows_hci.h"
#include "windows_connection.h"
#include "windows_channel.h"
#include "windows_stream.h"
#include "advertisement.h"
#include "pairing.h"
#include "recovery.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Minimal native Win32 GUI wrapping the same recovery_protocol core already
 * verified live against a real iPhone on macOS (see recovery_cli). Scans
 * and connects inside one continuous HCI session -- the same "auto" fix
 * applied to recovery_cli's config/erase, needed because recovery-mode
 * devices rotate their BLE address between advertising bursts.
 *
 * UNVERIFIED on Windows: this builds cleanly under the mingw cross
 * compiler (checked in this repo), but has not been run against a real
 * WinUSB Bluetooth adapter or a real device -- there is no Windows machine
 * or adapter available in the environment this was written in.
 */

#define WM_APP_LOG (WM_APP + 1)
#define WM_APP_FOUND (WM_APP + 2)
#define WM_APP_STATUS (WM_APP + 3)
#define WM_APP_SESSION_DONE (WM_APP + 4)

#define ID_SCAN 101
#define ID_CONFIG 102
#define ID_ERASE 103
#define ID_LIST 104
#define ID_LOG 105
#define ID_STATUS 106

typedef struct { uint8_t address[6]; uint8_t type; int rssi; } DeviceEntry;

static HWND g_hwndMain, g_hwndList, g_hwndLog, g_hwndStatus, g_hwndScan, g_hwndConfig, g_hwndErase;
static recovery_usb *g_usb;
static recovery_windows_hci g_hci;
static CRITICAL_SECTION g_devicesLock;
static DeviceEntry g_devices[256];
static int g_deviceCount;
static volatile int g_scanning, g_sessionActive;
static HANDLE g_scanThread;

static void post_log(const char *text) {
    char *copy = _strdup(text);
    if (copy) PostMessageA(g_hwndMain, WM_APP_LOG, 0, (LPARAM)copy);
}
static void post_status(const char *text) {
    char *copy = _strdup(text);
    if (copy) PostMessageA(g_hwndMain, WM_APP_STATUS, 0, (LPARAM)copy);
}

/* Same byte pattern as src/advertisement.c, verified live against a real
   device, and cross-checked against the decompiled Hertz binary and the
   iSkorpion Android app. */
static void scan_event(void *context, const uint8_t *p, size_t n) {
    (void)context;
    if (n < 4 || p[0] != 0x3e || p[2] != 2) return;
    size_t offset = 4;
    for (unsigned i = 0; i < p[3]; ++i) {
        if (n - offset < 9) return;
        const uint8_t *record = p + offset;
        size_t length = record[8];
        if (length + 10 > n - offset) return;
        recovery_advertisement adv;
        if (recovery_advertisement_parse(record + 9, length, &adv) == 1) {
            DeviceEntry entry = {0};
            memcpy(entry.address, record + 2, 6);
            entry.type = record[1];
            entry.rssi = (int)(int8_t)record[9 + length];
            EnterCriticalSection(&g_devicesLock);
            int isNew = 1;
            for (int d = 0; d < g_deviceCount; ++d) {
                if (g_devices[d].type == entry.type && !memcmp(g_devices[d].address, entry.address, 6)) {
                    g_devices[d].rssi = entry.rssi;
                    isNew = 0;
                    break;
                }
            }
            if (isNew && g_deviceCount < 256) g_devices[g_deviceCount++] = entry;
            LeaveCriticalSection(&g_devicesLock);
            if (isNew) {
                DeviceEntry *copy = malloc(sizeof(*copy));
                if (copy) { *copy = entry; PostMessageA(g_hwndMain, WM_APP_FOUND, 0, (LPARAM)copy); }
            }
        }
        offset += length + 10;
    }
}

static int command(uint16_t opcode, const void *data, size_t size) {
    uint8_t status = 255;
    if (recovery_windows_hci_command(&g_hci, opcode, data, size, 3000, &status, scan_event, NULL)) return -1;
    return status ? -1 : 0;
}

static DWORD WINAPI scan_thread_proc(LPVOID unused) {
    (void)unused;
    const uint8_t parameters[] = {0,0x60,0,0x30,0,0,0};
    const uint8_t enable[] = {1,1}, disable[] = {0,0};
    if (command(0x200b, parameters, sizeof(parameters)) || command(0x200c, enable, sizeof(enable))) {
        post_log("Failed to start scanning.");
        g_scanning = 0;
        return 0;
    }
    while (g_scanning) {
        if (recovery_windows_hci_poll(&g_hci, scan_event, NULL)) { post_log("Scan read failed."); break; }
    }
    uint8_t status; recovery_windows_hci_command(&g_hci, 0x200c, disable, sizeof(disable), 3000, &status, NULL, NULL);
    return 0;
}

static void start_scan(void) {
    if (g_scanning || g_sessionActive) return;
    if (!g_usb) {
        g_usb = recovery_usb_discover();
        if (!g_usb) { post_log("No compatible WinUSB Bluetooth adapter found."); return; }
        memset(&g_hci, 0, sizeof(g_hci));
        g_hci.usb = g_usb;
        const uint8_t event_mask[] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x3f};
        const uint8_t le_mask[] = {0xff,0x1f,0,0,0,0,0,0};
        if (command(0x0c03, NULL, 0) || command(0x0c01, event_mask, sizeof(event_mask)) ||
            command(0x2001, le_mask, sizeof(le_mask))) {
            post_log("Failed to initialize the Bluetooth controller.");
            recovery_usb_close(g_usb); g_usb = NULL;
            return;
        }
    }
    EnterCriticalSection(&g_devicesLock);
    g_deviceCount = 0;
    LeaveCriticalSection(&g_devicesLock);
    SendMessageA(g_hwndList, LB_RESETCONTENT, 0, 0);
    post_status("SCANNING");
    post_log("Scanning for nearby recovery devices...");
    g_scanning = 1;
    g_scanThread = CreateThread(NULL, 0, scan_thread_proc, NULL, 0, NULL);
    SetWindowTextA(g_hwndScan, "Stop scan");
}

static void stop_scan(void) {
    if (!g_scanning) return;
    g_scanning = 0;
    if (g_scanThread) { WaitForSingleObject(g_scanThread, 3000); CloseHandle(g_scanThread); g_scanThread = NULL; }
    if (!g_sessionActive) post_status("READY");
    SetWindowTextA(g_hwndScan, "Scan");
}

/* Modal PIN dialog, built in-memory (no .rc resource compiler needed).
   Runs directly on the calling (worker) thread: Win32 allows creating and
   pumping a dialog's own message loop from any thread, so this blocks the
   session thread without needing to hand control back to the main thread. */
static int prompt_dialog_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
        case WM_INITDIALOG:
            SetWindowTextA(GetDlgItem(hwnd, 100), "Enter the six-digit code shown on the device:");
            return TRUE;
        case WM_COMMAND:
            if (LOWORD(wparam) == IDOK || LOWORD(wparam) == IDCANCEL) {
                EndDialog(hwnd, LOWORD(wparam));
                return TRUE;
            }
            break;
    }
    return FALSE;
}

static int gui_prompt(void *context, char code[7]) {
    (void)context;
    struct {
        DLGTEMPLATE header;
        WORD menu, windowClass, title[16];
    } template = {0};
    /* Built with CreateWindowEx-equivalent child controls instead, simpler
       than packing a full DLGTEMPLATE with items by hand: use a plain
       owner-drawn window as a lightweight modal substitute. */
    (void)template;

    char result[32] = {0};
    HWND dlg = CreateWindowExA(WS_EX_DLGMODALFRAME, "STATIC", "Enter code",
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 320, 140, g_hwndMain, NULL, GetModuleHandle(NULL), NULL);
    if (!dlg) return -1;
    HWND label = CreateWindowExA(0, "STATIC", "Six-digit code shown on the device:",
        WS_CHILD | WS_VISIBLE, 16, 16, 280, 20, dlg, NULL, GetModuleHandle(NULL), NULL);
    HWND edit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | WS_VISIBLE | ES_PASSWORD,
        16, 44, 280, 24, dlg, NULL, GetModuleHandle(NULL), NULL);
    HWND ok = CreateWindowExA(0, "BUTTON", "Submit", WS_CHILD | WS_VISIBLE, 60, 80, 90, 28,
        dlg, (HMENU)(INT_PTR)IDOK, GetModuleHandle(NULL), NULL);
    HWND cancel = CreateWindowExA(0, "BUTTON", "Cancel", WS_CHILD | WS_VISIBLE, 170, 80, 90, 28,
        dlg, (HMENU)(INT_PTR)IDCANCEL, GetModuleHandle(NULL), NULL);
    (void)label;
    SetFocus(edit);
    ShowWindow(dlg, SW_SHOW);
    int finished = 0, accepted = 0;
    MSG msg;
    while (!finished && GetMessageA(&msg, NULL, 0, 0)) {
        if (msg.hwnd == dlg || IsChild(dlg, msg.hwnd)) {
            if (msg.message == WM_COMMAND &&
                (LOWORD(msg.wParam) == IDOK || LOWORD(msg.wParam) == IDCANCEL)) {
                accepted = LOWORD(msg.wParam) == IDOK;
                finished = 1;
                continue;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    if (accepted) GetWindowTextA(edit, result, sizeof(result));
    DestroyWindow(dlg);
    size_t length = strlen(result);
    int ok_code = accepted && length == 6;
    if (ok_code) memcpy(code, result, 6);
    code[6] = 0;
    recovery_zero(result, sizeof(result));
    return ok_code ? 0 : -1;
}

typedef struct { uint8_t address[6]; uint8_t type; int erase; } SessionParams;

static DWORD WINAPI session_thread_proc(LPVOID param) {
    SessionParams *params = param;
    recovery_windows_connection connection = {0};
    recovery_windows_channel *channel = calloc(1, sizeof(*channel));
    recovery_windows_stream stream_state = {0};
    recovery_stream stream = {0};
    recovery_session session = {0};
    uint8_t key[64] = {0};
    int success = 0;
    char buffer[256];

    if (!channel) goto done;
    post_log("Connecting...");
    if (recovery_windows_connect(&connection, &g_hci, params->address, params->type, 12000)) {
        post_log("Connection failed.");
        goto done;
    }
    if (recovery_windows_channel_open(channel, &connection, 27, 8000) ||
        recovery_windows_stream_init(&stream_state, channel, 30000, &stream)) {
        post_log("Failed to open the L2CAP channel.");
        goto done;
    }
    post_log("Connected. Starting pairing...");
    post_status("PAIRING");
    if (recovery_pair(&stream, gui_prompt, NULL, key) || recovery_session_init(&session, &stream, key)) {
        post_log("Pairing or session setup failed.");
        recovery_zero(key, sizeof(key));
        goto done;
    }
    recovery_zero(key, sizeof(key));
    post_log("Secure session established.");

    uint32_t transaction;
    recovery_random(&transaction, sizeof(transaction));
    transaction &= 0x7fffffff;

    if (!params->erase) {
        recovery_profile profile;
        if (recovery_basicconfig(&session, transaction, &profile)) {
            post_log("BasicConfig failed.");
            goto cleanup_session;
        }
        snprintf(buffer, sizeof(buffer), "RecoveryMenu=%d version=%d messaging=%d OOB=%d EACS=%d",
            profile.recovery_menu, profile.version, profile.messaging, profile.oob, profile.eacs);
        post_log(buffer);
        snprintf(buffer, sizeof(buffer), "Full device-reported BasicConfig: %s", profile.raw);
        post_log(buffer);
        success = 1;
    } else {
        post_status("ERASING");
        char state[128];
        recovery_erase_result outcome = recovery_erase(&session, transaction, state, sizeof(state));
        if (outcome == RECOVERY_ERASE_REPORTED_SUCCESS) {
            post_log("Device reported EACSSuccess. Verify erase completion on its screen.");
            success = 1;
        } else if (outcome == RECOVERY_ERASE_NOT_SENT) {
            post_log("Erase was not sent: recovery configuration did not match.");
        } else if (outcome == RECOVERY_ERASE_REPORTED_FAILURE) {
            snprintf(buffer, sizeof(buffer), "Device reported: %s", state);
            post_log(buffer);
        } else {
            post_log("Erase outcome unknown after sending; inspect the device before any retry.");
        }
    }
cleanup_session:
    recovery_session_free(&session);
done:
    recovery_windows_stream_free(&stream_state);
    if (channel) { recovery_windows_channel_free(channel); free(channel); }
    if (connection.connected) recovery_windows_disconnect(&connection);
    post_status(success ? "DONE" : "FAILED");
    PostMessageA(g_hwndMain, WM_APP_SESSION_DONE, success, 0);
    free(params);
    return 0;
}

static void start_session(int erase) {
    if (g_sessionActive) return;
    int index = (int)SendMessageA(g_hwndList, LB_GETCURSEL, 0, 0);
    if (index == LB_ERR) { MessageBoxA(g_hwndMain, "Select a discovered device first.", "Erase Tool by @rhcp011235", MB_OK); return; }
    if (erase) {
        int choice = MessageBoxA(g_hwndMain,
            "This sends the real erase command. It is irreversible, and the Windows "
            "BLE transport has not been independently verified against real hardware. Continue?",
            "Erase device?", MB_OKCANCEL | MB_ICONWARNING);
        if (choice != IDOK) return;
    }
    stop_scan();
    SessionParams *params = malloc(sizeof(*params));
    if (!params) return;
    EnterCriticalSection(&g_devicesLock);
    if (index >= g_deviceCount) { LeaveCriticalSection(&g_devicesLock); free(params); return; }
    memcpy(params->address, g_devices[index].address, 6);
    params->type = g_devices[index].type;
    LeaveCriticalSection(&g_devicesLock);
    params->erase = erase;
    g_sessionActive = 1;
    EnableWindow(g_hwndConfig, FALSE);
    EnableWindow(g_hwndErase, FALSE);
    post_status("CONNECTING");
    CloseHandle(CreateThread(NULL, 0, session_thread_proc, params, 0, NULL));
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
        case WM_CREATE: {
            g_hwndStatus = CreateWindowExA(0, "STATIC", "IDLE", WS_CHILD | WS_VISIBLE | SS_CENTER,
                16, 16, 120, 24, hwnd, (HMENU)(INT_PTR)ID_STATUS, NULL, NULL);
            CreateWindowExA(0, "STATIC", "Discovered devices", WS_CHILD | WS_VISIBLE,
                16, 48, 200, 18, hwnd, NULL, NULL, NULL);
            g_hwndList = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", NULL,
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY,
                16, 68, 560, 160, hwnd, (HMENU)(INT_PTR)ID_LIST, NULL, NULL);
            g_hwndScan = CreateWindowExA(0, "BUTTON", "Scan", WS_CHILD | WS_VISIBLE,
                16, 240, 180, 30, hwnd, (HMENU)(INT_PTR)ID_SCAN, NULL, NULL);
            g_hwndConfig = CreateWindowExA(0, "BUTTON", "Pair + Check", WS_CHILD | WS_VISIBLE,
                204, 240, 180, 30, hwnd, (HMENU)(INT_PTR)ID_CONFIG, NULL, NULL);
            g_hwndErase = CreateWindowExA(0, "BUTTON", "ERASE (irreversible)", WS_CHILD | WS_VISIBLE,
                16, 278, 360, 30, hwnd, (HMENU)(INT_PTR)ID_ERASE, NULL, NULL);
            CreateWindowExA(0, "STATIC", "Log", WS_CHILD | WS_VISIBLE, 16, 318, 100, 18, hwnd, NULL, NULL, NULL);
            g_hwndLog = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", NULL,
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                16, 338, 560, 220, hwnd, (HMENU)(INT_PTR)ID_LOG, NULL, NULL);
            return 0;
        }
        case WM_COMMAND:
            switch (LOWORD(wparam)) {
                case ID_SCAN: if (g_scanning) stop_scan(); else start_scan(); return 0;
                case ID_CONFIG: start_session(0); return 0;
                case ID_ERASE: start_session(1); return 0;
            }
            return 0;
        case WM_APP_LOG: {
            char *text = (char *)lparam;
            int length = GetWindowTextLengthA(g_hwndLog);
            SendMessageA(g_hwndLog, EM_SETSEL, length, length);
            SendMessageA(g_hwndLog, EM_REPLACESEL, FALSE, (LPARAM)text);
            SendMessageA(g_hwndLog, EM_REPLACESEL, FALSE, (LPARAM)"\r\n");
            free(text);
            return 0;
        }
        case WM_APP_STATUS: {
            char *text = (char *)lparam;
            SetWindowTextA(g_hwndStatus, text);
            free(text);
            return 0;
        }
        case WM_APP_FOUND: {
            DeviceEntry *entry = (DeviceEntry *)lparam;
            char line[64];
            snprintf(line, sizeof(line), "%02X:%02X:%02X:%02X:%02X:%02X type=%u RSSI=%d",
                entry->address[5],entry->address[4],entry->address[3],
                entry->address[2],entry->address[1],entry->address[0],
                entry->type, entry->rssi);
            int wasEmpty = SendMessageA(g_hwndList, LB_GETCOUNT, 0, 0) == 0;
            SendMessageA(g_hwndList, LB_ADDSTRING, 0, (LPARAM)line);
            if (wasEmpty) SendMessageA(g_hwndList, LB_SETCURSEL, 0, 0);
            free(entry);
            return 0;
        }
        case WM_APP_SESSION_DONE:
            g_sessionActive = 0;
            EnableWindow(g_hwndConfig, TRUE);
            EnableWindow(g_hwndErase, TRUE);
            return 0;
        case WM_DESTROY:
            g_scanning = 0;
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcA(hwnd, msg, wparam, lparam);
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE prev, LPSTR cmdline, int showCmd) {
    (void)prev; (void)cmdline;
    InitializeCriticalSection(&g_devicesLock);
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.lpszClassName = "RecoveryCliGuiWindow";
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassA(&wc);
    g_hwndMain = CreateWindowExA(0, wc.lpszClassName, "Erase Tool by @rhcp011235",
        WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME & ~WS_MAXIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 616, 620, NULL, NULL, instance, NULL);
    ShowWindow(g_hwndMain, showCmd);
    UpdateWindow(g_hwndMain);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
    if (g_usb) recovery_usb_close(g_usb);
    DeleteCriticalSection(&g_devicesLock);
    return 0;
}
