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
#define ID_DISCONNECT 107

typedef struct { uint8_t address[6]; uint8_t type; int rssi; } DeviceEntry;

static HWND g_hwndMain, g_hwndList, g_hwndLog, g_hwndStatus, g_hwndScan, g_hwndConfig, g_hwndErase, g_hwndDisconnect;
static recovery_usb *g_usb;
static recovery_windows_hci g_hci;
static CRITICAL_SECTION g_devicesLock;
static DeviceEntry g_devices[256];
static int g_deviceCount;
static volatile int g_scanning, g_sessionActive;
static HANDLE g_scanThread;

// A paired, config-checked session kept open after "Pair + Check" so "Erase" can
// reuse it without a second pairing. Its fields reference each other by address,
// so the whole struct is heap-allocated and freed together in free_held.
typedef struct {
    recovery_windows_connection connection;
    recovery_windows_channel *channel;
    recovery_windows_stream stream_state;
    recovery_stream stream;
    recovery_session session;
} HeldSession;
static HeldSession *g_held;
static volatile int g_sessionHeld;

// Defined with the session helpers below; declared here so start_scan (above
// them) can drop a held session before it reuses the controller to scan.
static void teardown_held_sync(void);
static void update_controls(void);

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
    if (g_sessionHeld) teardown_held_sync();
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

/* Modal PIN dialog, built from plain child controls (no .rc resource
   compiler and no hand-packed DLGTEMPLATE needed). Runs directly on the
   calling (worker) thread: Win32 allows creating and pumping a window's own
   message loop from any thread, so this blocks the session thread without
   handing control back to the main thread. */
static int gui_prompt(void *context, char code[7]) {
    (void)context;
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
    /* Created for their side effect only; driven by their IDOK/IDCANCEL child
       IDs in the message loop below, so the handles themselves go unused. */
    (void)label; (void)ok; (void)cancel;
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

typedef struct { uint8_t address[6]; uint8_t type; } SessionParams;

// Connect, open the L2CAP channel, and run Pair-Setup into h. Returns 0 on a
// verified, key-initialised session; on failure the caller frees h via free_held.
static int connect_and_pair(HeldSession *h, const uint8_t address[6], uint8_t type) {
    h->channel = calloc(1, sizeof(*h->channel));
    if (!h->channel) { post_log("Out of memory."); return -1; }
    post_log("Connecting...");
    if (recovery_windows_connect(&h->connection, &g_hci, address, type, 12000)) {
        post_log("Connection failed.");
        return -1;
    }
    if (recovery_windows_channel_open(h->channel, &h->connection, 27, 8000) ||
        recovery_windows_stream_init(&h->stream_state, h->channel, 30000, &h->stream)) {
        post_log("Failed to open the L2CAP channel.");
        return -1;
    }
    post_log("Connected. Starting pairing...");
    post_status("PAIRING");
    uint8_t key[64] = {0};
    if (recovery_pair(&h->stream, gui_prompt, NULL, key) || recovery_session_init(&h->session, &h->stream, key)) {
        post_log("Pairing or session setup failed.");
        recovery_zero(key, sizeof(key));
        return -1;
    }
    recovery_zero(key, sizeof(key));
    post_log("Secure session established.");
    return 0;
}

static void free_held(HeldSession *h) {
    if (!h) return;
    recovery_session_free(&h->session);
    recovery_windows_stream_free(&h->stream_state);
    if (h->channel) { recovery_windows_channel_free(h->channel); free(h->channel); }
    if (h->connection.connected) recovery_windows_disconnect(&h->connection);
    free(h);
}

static int report_erase_outcome(recovery_erase_result outcome, const char *state) {
    char buffer[256];
    if (outcome == RECOVERY_ERASE_REPORTED_SUCCESS) {
        post_log("Device reported EACSSuccess. Verify erase completion on its screen.");
        return 1;
    }
    if (outcome == RECOVERY_ERASE_NOT_SENT) {
        post_log("Erase was not sent: recovery configuration did not match.");
    } else if (outcome == RECOVERY_ERASE_REPORTED_FAILURE) {
        snprintf(buffer, sizeof(buffer), "Device reported: %s", state);
        post_log(buffer);
    } else {
        post_log("Erase outcome unknown after sending; inspect the device before any retry.");
    }
    return 0;
}

// "Pair + Check": pair, read BasicConfig, and keep the session open in g_held so
// a later Erase can reuse it without pairing again.
static DWORD WINAPI config_thread_proc(LPVOID param) {
    SessionParams *params = param;
    HeldSession *h = calloc(1, sizeof(*h));
    int held = 0;
    if (!h) { post_log("Out of memory."); goto done; }
    if (connect_and_pair(h, params->address, params->type)) { free_held(h); goto done; }
    uint32_t transaction;
    recovery_random(&transaction, sizeof(transaction));
    transaction &= 0x7fffffff;
    recovery_profile profile;
    if (recovery_basicconfig(&h->session, transaction, &profile)) {
        post_log("BasicConfig failed.");
        free_held(h);
        goto done;
    }
    /* Fits the prefix plus the full recovery_profile.raw dump (1024 bytes). */
    char buffer[1152];
    snprintf(buffer, sizeof(buffer), "RecoveryMenu=%d version=%d messaging=%d OOB=%d EACS=%d",
        profile.recovery_menu, profile.version, profile.messaging, profile.oob, profile.eacs);
    post_log(buffer);
    snprintf(buffer, sizeof(buffer), "Full device-reported BasicConfig: %s", profile.raw);
    post_log(buffer);
    g_held = h;
    g_sessionHeld = 1;
    held = 1;
    post_log("Session kept open. Erase will reuse this pairing with no second code.");
done:
    post_status(held ? "PAIRED" : "FAILED");
    PostMessageA(g_hwndMain, WM_APP_SESSION_DONE, 0, 0);
    free(params);
    return 0;
}

// "Erase" with no prior check: pair fresh, erase, tear down. recovery_erase runs
// its own BasicConfig gate first, so the config check still precedes EACS.
static DWORD WINAPI fresh_erase_thread_proc(LPVOID param) {
    SessionParams *params = param;
    HeldSession *h = calloc(1, sizeof(*h));
    int success = 0;
    if (!h) { post_log("Out of memory."); goto done; }
    if (connect_and_pair(h, params->address, params->type)) { free_held(h); goto done; }
    post_status("ERASING");
    uint32_t transaction;
    recovery_random(&transaction, sizeof(transaction));
    transaction &= 0x7fffffff;
    char state[128];
    success = report_erase_outcome(recovery_erase(&h->session, transaction, state, sizeof(state)), state);
    free_held(h);
done:
    post_status(success ? "DONE" : "FAILED");
    PostMessageA(g_hwndMain, WM_APP_SESSION_DONE, 0, 0);
    free(params);
    return 0;
}

// "Erase" reusing the session kept open by "Pair + Check": no second pairing.
static DWORD WINAPI held_erase_thread_proc(LPVOID unused) {
    (void)unused;
    HeldSession *h = g_held;
    int success = 0;
    if (h) {
        post_status("ERASING");
        uint32_t transaction;
        recovery_random(&transaction, sizeof(transaction));
        transaction &= 0x7fffffff;
        char state[128];
        success = report_erase_outcome(recovery_erase(&h->session, transaction, state, sizeof(state)), state);
    }
    g_sessionHeld = 0;
    g_held = NULL;
    free_held(h);
    post_status(success ? "DONE" : "FAILED");
    PostMessageA(g_hwndMain, WM_APP_SESSION_DONE, 0, 0);
    return 0;
}

// Drop a held session on the UI thread. Safe because g_sessionActive gates any
// concurrent controller use, so this is the only operation touching the HCI.
static void teardown_held_sync(void) {
    HeldSession *h = g_held;
    g_held = NULL;
    g_sessionHeld = 0;
    free_held(h);
}

static void update_controls(void) {
    int hasSel = SendMessageA(g_hwndList, LB_GETCURSEL, 0, 0) != LB_ERR;
    EnableWindow(g_hwndConfig, !g_sessionActive && !g_sessionHeld && hasSel);
    EnableWindow(g_hwndErase, !g_sessionActive && (g_sessionHeld || hasSel));
    EnableWindow(g_hwndDisconnect, g_sessionHeld && !g_sessionActive);
    SetWindowTextA(g_hwndScan, g_scanning ? "Stop scan" : "Scan");
}

static SessionParams *params_from_selection(void) {
    int index = (int)SendMessageA(g_hwndList, LB_GETCURSEL, 0, 0);
    if (index == LB_ERR) { MessageBoxA(g_hwndMain, "Select a discovered device first.", "Erase Tool by @rhcp011235", MB_OK); return NULL; }
    SessionParams *params = malloc(sizeof(*params));
    if (!params) return NULL;
    EnterCriticalSection(&g_devicesLock);
    if (index >= g_deviceCount) { LeaveCriticalSection(&g_devicesLock); free(params); return NULL; }
    memcpy(params->address, g_devices[index].address, 6);
    params->type = g_devices[index].type;
    LeaveCriticalSection(&g_devicesLock);
    return params;
}

static void start_config(void) {
    if (g_sessionActive || g_sessionHeld) return;
    SessionParams *params = params_from_selection();
    if (!params) return;
    stop_scan();
    g_sessionActive = 1;
    update_controls();
    post_status("CONNECTING");
    CloseHandle(CreateThread(NULL, 0, config_thread_proc, params, 0, NULL));
}

static void start_erase(void) {
    if (g_sessionActive) return;
    SessionParams *params = NULL;
    if (!g_sessionHeld) {
        params = params_from_selection();
        if (!params) return;
    }
    int choice = MessageBoxA(g_hwndMain,
        g_sessionHeld
            ? "This sends the real erase command over the pairing you already established. "
              "It is irreversible, and the Windows BLE transport has not been independently "
              "verified against real hardware. Continue?"
            : "This will pair with the selected device and then send the real erase command. "
              "It is irreversible, and the Windows BLE transport has not been independently "
              "verified against real hardware. Continue?",
        "Erase device?", MB_OKCANCEL | MB_ICONWARNING);
    if (choice != IDOK) { free(params); return; }
    stop_scan();
    g_sessionActive = 1;
    update_controls();
    if (g_sessionHeld) {
        CloseHandle(CreateThread(NULL, 0, held_erase_thread_proc, NULL, 0, NULL));
    } else {
        post_status("CONNECTING");
        CloseHandle(CreateThread(NULL, 0, fresh_erase_thread_proc, params, 0, NULL));
    }
}

static void do_disconnect(void) {
    if (!g_sessionHeld || g_sessionActive) return;
    post_log("Disconnecting held session.");
    teardown_held_sync();
    post_status("READY");
    update_controls();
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
                16, 278, 266, 30, hwnd, (HMENU)(INT_PTR)ID_ERASE, NULL, NULL);
            g_hwndDisconnect = CreateWindowExA(0, "BUTTON", "Disconnect", WS_CHILD | WS_VISIBLE,
                296, 278, 280, 30, hwnd, (HMENU)(INT_PTR)ID_DISCONNECT, NULL, NULL);
            CreateWindowExA(0, "STATIC", "Log", WS_CHILD | WS_VISIBLE, 16, 318, 100, 18, hwnd, NULL, NULL, NULL);
            g_hwndLog = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", NULL,
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                16, 338, 560, 220, hwnd, (HMENU)(INT_PTR)ID_LOG, NULL, NULL);
            update_controls();
            return 0;
        }
        case WM_COMMAND:
            // A held session belongs to one device; picking another drops it.
            if (HIWORD(wparam) == LBN_SELCHANGE && LOWORD(wparam) == ID_LIST) {
                if (g_sessionHeld && !g_sessionActive) {
                    post_log("Selection changed; dropping the held session.");
                    teardown_held_sync();
                }
                update_controls();
                return 0;
            }
            switch (LOWORD(wparam)) {
                case ID_SCAN: if (g_scanning) stop_scan(); else start_scan(); update_controls(); return 0;
                case ID_CONFIG: start_config(); return 0;
                case ID_ERASE: start_erase(); return 0;
                case ID_DISCONNECT: do_disconnect(); return 0;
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
            update_controls();
            return 0;
        }
        case WM_APP_SESSION_DONE:
            g_sessionActive = 0;
            update_controls();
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
