package com.recoverycli;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothSocket;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanRecord;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.recoverycli.protocol.NearbyRecoverySession;

import java.io.IOException;
import java.util.Map;

/**
 * Full scan / select / pair / (optional) erase GUI.
 *
 * Transport: BluetoothLeScanner filtered for Apple (company ID 0x4C)
 * manufacturer data carrying AD type 0x0F ("Nearby Action"), subtype
 * 0x25 -- the exact byte pattern verified live against a real iPhone on
 * macOS (src/advertisement.c), and cross-confirmed against the decompiled
 * Hertz Windows binary and the iSkorpion Android app's own filter.
 *
 * Connects using the BluetoothDevice object from the SAME scan session
 * that found it (stopping the scan right before connecting), not a
 * remembered MAC address from an earlier scan -- recovery-mode devices
 * rotate their BLE address between advertising bursts, so a stale address
 * simply never connects (this is the same bug independently found and
 * fixed on the macOS and Windows clients in this repo).
 *
 * UNVERIFIED: the protocol logic in NearbyRecoverySession/CryptoUtils/
 * OpackCodec/SkConnectionFraming mirrors the C implementation already
 * proven live against a real device on macOS, and matches the decompiled
 * Hertz binary and the iSkorpion APK byte for byte. The BLE/L2CAP glue in
 * this file has not been run against real hardware yet.
 */
public final class MainActivity extends Activity {
    private static final int APPLE_COMPANY_ID = 0x4C;
    private static final int L2CAP_PSM_NERD = 0x82;
    private static final int REQUEST_BLE_PERMS = 1001;

    private static final int COLOR_BG = Color.parseColor("#000000");
    private static final int COLOR_CARD = Color.parseColor("#0D1117");
    private static final int COLOR_SURFACE = Color.parseColor("#161B22");
    private static final int COLOR_GOLD = Color.parseColor("#E5B84B");
    private static final int COLOR_TEXT_MAIN = Color.parseColor("#F8FAFC");
    private static final int COLOR_TEXT_MUTED = Color.parseColor("#94A3B8");
    private static final int COLOR_CYAN_DARK = Color.parseColor("#0284C7");
    private static final int COLOR_GREEN = Color.parseColor("#22C55E");
    private static final int COLOR_RED = Color.parseColor("#EF4444");
    private static final int COLOR_AMBER = Color.parseColor("#F59E0B");

    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private BluetoothAdapter bluetoothAdapter;
    private BluetoothLeScanner bleScanner;
    private volatile boolean scanning = false;
    private volatile boolean sessionActive = false;

    private TextView statusBadge;
    private TextView emptyListLabel;
    private ListView deviceListView;
    private DeviceListAdapter deviceAdapter;
    private TextView logView;
    private ScrollView logScroll;
    private Button scanButton, configButton, eraseButton, disconnectButton;

    // A paired, config-checked session kept open after "Pair + Check" so "Erase"
    // can reuse it with no second pairing. The socket is held open until erase,
    // disconnect, a new scan, or a different selection drops it.
    private volatile boolean sessionHeld = false;
    private BluetoothSocket heldSocket;
    private NearbyRecoverySession heldSession;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().getDecorView().setBackgroundColor(COLOR_BG);
        setContentView(buildLayout());

        BluetoothManager manager = (BluetoothManager) getSystemService(BLUETOOTH_SERVICE);
        bluetoothAdapter = manager != null ? manager.getAdapter() : null;
        requestBlePermissionsIfNeeded();
        updateControlsState();
    }

    // ---------------------------------------------------------------- UI build

    private View buildLayout() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COLOR_BG);
        root.setPadding(32, 72, 32, 32);

        TextView title = new TextView(this);
        title.setText("Erase Tool by @rhcp011235");
        title.setTextColor(COLOR_GOLD);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextSize(24);
        root.addView(title);

        statusBadge = new TextView(this);
        statusBadge.setPadding(24, 12, 24, 12);
        statusBadge.setTextColor(COLOR_TEXT_MAIN);
        setStatus("IDLE", COLOR_SURFACE);
        LinearLayout.LayoutParams badgeParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        badgeParams.topMargin = 16;
        badgeParams.bottomMargin = 24;
        root.addView(statusBadge, badgeParams);

        TextView listLabel = new TextView(this);
        listLabel.setText("Discovered devices");
        listLabel.setTextColor(COLOR_TEXT_MUTED);
        listLabel.setTextSize(13);
        root.addView(listLabel);

        deviceAdapter = new DeviceListAdapter(this);
        deviceListView = new ListView(this);
        deviceListView.setAdapter(deviceAdapter);
        deviceListView.setBackgroundColor(COLOR_CARD);
        deviceListView.setDivider(null);
        deviceListView.setOnItemClickListener((AdapterView<?> parent, View view, int position, long id) -> {
            // A held session belongs to one device; picking another drops it.
            if (sessionHeld && !sessionActive) {
                log("Selection changed; dropping the held session.");
                closeHeld();
            }
            DeviceListAdapter.Entry entry = (DeviceListAdapter.Entry) deviceAdapter.getItem(position);
            deviceAdapter.setSelected(entry.device);
            updateControlsState();
        });
        LinearLayout.LayoutParams listParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 320);
        listParams.topMargin = 8;
        listParams.bottomMargin = 16;
        root.addView(deviceListView, listParams);

        emptyListLabel = new TextView(this);
        emptyListLabel.setText("No devices yet. Tap Scan, then put the target device on its\nBluetooth recovery screen.");
        emptyListLabel.setTextColor(COLOR_TEXT_MUTED);
        emptyListLabel.setGravity(Gravity.CENTER);
        emptyListLabel.setPadding(0, 32, 0, 32);
        root.addView(emptyListLabel, listParams);

        LinearLayout buttonRow = new LinearLayout(this);
        buttonRow.setOrientation(LinearLayout.HORIZONTAL);

        scanButton = new Button(this);
        scanButton.setText("Scan");
        scanButton.setOnClickListener(v -> toggleScan());
        buttonRow.addView(scanButton, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        configButton = new Button(this);
        configButton.setText("Pair + Check");
        configButton.setOnClickListener(v -> startCheck());
        buttonRow.addView(configButton, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        root.addView(buttonRow);

        LinearLayout eraseRow = new LinearLayout(this);
        eraseRow.setOrientation(LinearLayout.HORIZONTAL);

        eraseButton = new Button(this);
        eraseButton.setText("ERASE (irreversible)");
        eraseButton.setTextColor(COLOR_RED);
        eraseButton.setOnClickListener(v -> confirmErase());
        eraseRow.addView(eraseButton, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2f));

        disconnectButton = new Button(this);
        disconnectButton.setText("Disconnect");
        disconnectButton.setOnClickListener(v -> disconnectHeld());
        eraseRow.addView(disconnectButton, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        LinearLayout.LayoutParams eraseRowParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        eraseRowParams.topMargin = 8;
        root.addView(eraseRow, eraseRowParams);

        TextView logLabel = new TextView(this);
        logLabel.setText("Log");
        logLabel.setTextColor(COLOR_TEXT_MUTED);
        logLabel.setTextSize(13);
        LinearLayout.LayoutParams logLabelParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        logLabelParams.topMargin = 16;
        root.addView(logLabel, logLabelParams);

        logScroll = new ScrollView(this);
        logScroll.setBackgroundColor(COLOR_CARD);
        logView = new TextView(this);
        logView.setTextColor(COLOR_TEXT_MUTED);
        logView.setPadding(16, 16, 16, 16);
        logView.setTextIsSelectable(true);
        logScroll.addView(logView);
        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        scrollParams.topMargin = 8;
        root.addView(logScroll, scrollParams);

        return root;
    }

    private void setStatus(String text, int color) {
        statusBadge.setText(text);
        statusBadge.setBackgroundColor(color);
    }

    private void updateControlsState() {
        mainHandler.post(() -> {
            boolean hasSelection = deviceAdapter.getSelected() != null;
            boolean empty = deviceAdapter.getCount() == 0;
            emptyListLabel.setVisibility(empty ? View.VISIBLE : View.GONE);
            deviceListView.setVisibility(empty ? View.GONE : View.VISIBLE);
            configButton.setEnabled(hasSelection && !sessionActive && !sessionHeld);
            eraseButton.setEnabled(!sessionActive && (sessionHeld || hasSelection));
            disconnectButton.setEnabled(sessionHeld && !sessionActive);
            scanButton.setText(scanning ? "Stop scan" : "Scan");
        });
    }

    private void log(String message) {
        mainHandler.post(() -> {
            logView.append(message + "\n");
            // Keep the newest line in view as a session fills the log.
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    private void requestBlePermissionsIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            String[] perms = {Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT};
            boolean allGranted = true;
            for (String p : perms) if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) allGranted = false;
            if (!allGranted) requestPermissions(perms, REQUEST_BLE_PERMS);
        } else if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION}, REQUEST_BLE_PERMS);
        }
    }

    // ---------------------------------------------------------------- Scanning

    private final ScanCallback scanCallback = new ScanCallback() {
        @Override
        public void onScanResult(int callbackType, ScanResult result) {
            ScanRecord record = result.getScanRecord();
            if (record == null) return;
            byte[] manufacturerData = record.getManufacturerSpecificData(APPLE_COMPANY_ID);
            if (!isNearbyRecoveryAdvertisement(manufacturerData)) return;
            BluetoothDevice device = result.getDevice();
            int rssi = result.getRssi();
            mainHandler.post(() -> {
                boolean isNew = deviceAdapter.upsert(device, rssi);
                if (isNew) log("Recovery device detected: " + safeAddress(device) + " RSSI=" + rssi);
                updateControlsState();
            });
        }

        @Override
        public void onScanFailed(int errorCode) {
            log("Scan failed (error " + errorCode + ").");
            mainHandler.post(() -> { scanning = false; updateControlsState(); });
        }
    };

    private String safeAddress(BluetoothDevice device) {
        try { return device.getAddress(); } catch (SecurityException e) { return "(unknown)"; }
    }

    /** Same byte pattern as src/advertisement.c, the decompiled Hertz binary, and the iSkorpion APK. */
    private static boolean isNearbyRecoveryAdvertisement(byte[] data) {
        if (data == null || data.length < 2) return false;
        int offset = 0;
        while (offset + 2 <= data.length) {
            int type = data[offset] & 255;
            int length = data[offset + 1] & 255;
            int valueStart = offset + 2;
            if (length > data.length - valueStart) return false;
            if (type == 0x0F && length >= 3) {
                int flags = data[valueStart] & 255;
                int subtype = data[valueStart + 1] & 255;
                if (subtype == 0x25) return (flags & 0x80) == 0 || length >= 5;
            }
            offset = valueStart + length;
        }
        return false;
    }

    private void toggleScan() {
        if (scanning) { stopScan(); return; }
        if (bluetoothAdapter == null || !bluetoothAdapter.isEnabled()) {
            Toast.makeText(this, "Turn on Bluetooth first", Toast.LENGTH_SHORT).show();
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
                && checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) != PackageManager.PERMISSION_GRANTED) {
            requestBlePermissionsIfNeeded();
            return;
        }
        bleScanner = bluetoothAdapter.getBluetoothLeScanner();
        if (bleScanner == null) { log("BLE scanner unavailable on this phone."); return; }
        if (sessionHeld) closeHeld();
        deviceAdapter.clear();
        setStatus("SCANNING", COLOR_CYAN_DARK);
        log("Scanning for nearby recovery devices...");
        try {
            bleScanner.startScan(null, new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), scanCallback);
            scanning = true;
        } catch (SecurityException e) {
            log("Missing Bluetooth permission.");
        }
        updateControlsState();
    }

    private void stopScan() {
        if (scanning && bleScanner != null) {
            try { bleScanner.stopScan(scanCallback); } catch (Exception ignored) { }
            scanning = false;
            if (!sessionActive) setStatus("READY", COLOR_SURFACE);
        }
        updateControlsState();
    }

    // ---------------------------------------------------------------- Connect / pair / erase

    private void confirmErase() {
        final boolean held = sessionHeld;
        if (!held && deviceAdapter.getSelected() == null) {
            Toast.makeText(this, "Select a discovered device first", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle("Erase device?")
                .setMessage(held
                        ? "This sends the real erase command over the pairing you already established. " +
                          "It is irreversible, and the Android BLE transport has not been independently " +
                          "verified against real hardware. Continue?"
                        : "This will pair with the selected device and then send the real erase command. " +
                          "It is irreversible, and the Android BLE transport has not been independently " +
                          "verified against real hardware. Continue?")
                .setPositiveButton("Erase", (d, w) -> { if (held) eraseHeld(); else connectAndRun(true); })
                .setNegativeButton("Cancel", null)
                .show();
    }

    /** Shared protocol callback: logs, prompts for the PIN, reports the outcome. */
    private NearbyRecoverySession.SessionCallback sessionCallback() {
        return new NearbyRecoverySession.SessionCallback() {
            @Override public void onLog(String message) { log(message); }

            @Override public String onRequestPairingPin() { return promptForSixDigitPin(); }

            @Override public void onBasicConfigReceived(Map<String, Object> profile, boolean audited) {
                log("BasicConfig: " + profile + " (audited=" + audited + ")");
            }

            @Override public void onSessionFinished(boolean success, String message) {
                log((success ? "DONE: " : "FAILED: ") + message);
                mainHandler.post(() -> setStatus(success ? "DONE" : "FAILED", success ? COLOR_GREEN : COLOR_RED));
            }
        };
    }

    // "Pair + Check": pair and read config, then keep the session open (heldSession).
    private void startCheck() {
        BluetoothDevice device = deviceAdapter.getSelected();
        if (device == null) {
            Toast.makeText(this, "Select a discovered device first", Toast.LENGTH_SHORT).show();
            return;
        }
        if (sessionActive || sessionHeld) return;
        stopScan();
        sessionActive = true;
        setStatus("CONNECTING", COLOR_AMBER);
        updateControlsState();
        new Thread(() -> runCheck(device), "RecoveryCheckThread").start();
    }

    private void runCheck(BluetoothDevice device) {
        BluetoothSocket socket = null;
        try {
            log("Connecting to " + safeAddress(device) + "...");
            socket = device.createInsecureL2capChannel(L2CAP_PSM_NERD);
            socket.connect();
            log("Connected. Starting pairing...");
            mainHandler.post(() -> setStatus("PAIRING", COLOR_CYAN_DARK));
            NearbyRecoverySession session = new NearbyRecoverySession(
                    socket.getInputStream(), socket.getOutputStream(), sessionCallback());
            if (session.pairAndCheck()) {
                heldSocket = socket;
                heldSession = session;
                sessionHeld = true;
                socket = null; // handed off; keep it open for the reused erase
                mainHandler.post(() -> setStatus("PAIRED", COLOR_GREEN));
            }
        } catch (IOException | SecurityException e) {
            log("Connection failed: " + e.getMessage());
            mainHandler.post(() -> setStatus("FAILED", COLOR_RED));
        } finally {
            if (socket != null) try { socket.close(); } catch (IOException ignored) { }
            sessionActive = false;
            updateControlsState();
        }
    }

    // "Erase" reusing the session kept open by "Pair + Check": no second pairing.
    private void eraseHeld() {
        if (!sessionHeld || heldSession == null) return;
        final NearbyRecoverySession session = heldSession;
        sessionActive = true;
        mainHandler.post(() -> setStatus("ERASING", COLOR_RED));
        updateControlsState();
        new Thread(() -> {
            try {
                session.eraseOnHeldSession();
            } finally {
                closeHeld();
                sessionActive = false;
                updateControlsState();
            }
        }, "RecoveryEraseThread").start();
    }

    private void disconnectHeld() {
        if (!sessionHeld || sessionActive) return;
        log("Disconnecting held session.");
        closeHeld();
        setStatus("READY", COLOR_SURFACE);
        updateControlsState();
    }

    private void closeHeld() {
        sessionHeld = false;
        heldSession = null;
        BluetoothSocket socket = heldSocket;
        heldSocket = null;
        if (socket != null) try { socket.close(); } catch (IOException ignored) { }
    }

    private void connectAndRun(boolean erase) {
        BluetoothDevice device = deviceAdapter.getSelected();
        if (device == null) {
            Toast.makeText(this, "Select a discovered device first", Toast.LENGTH_SHORT).show();
            return;
        }
        if (sessionActive) return;
        stopScan();
        sessionActive = true;
        setStatus("CONNECTING", COLOR_AMBER);
        updateControlsState();
        new Thread(() -> runSession(device, erase), "RecoverySessionThread").start();
    }

    private void runSession(BluetoothDevice device, boolean erase) {
        BluetoothSocket socket = null;
        try {
            log("Connecting to " + safeAddress(device) + "...");
            socket = device.createInsecureL2capChannel(L2CAP_PSM_NERD);
            socket.connect();
            log("Connected. Starting pairing...");
            mainHandler.post(() -> setStatus("PAIRING", COLOR_CYAN_DARK));
            NearbyRecoverySession session = new NearbyRecoverySession(
                    socket.getInputStream(), socket.getOutputStream(), sessionCallback());
            if (erase) mainHandler.post(() -> setStatus("ERASING", COLOR_RED));
            session.run(erase);
        } catch (IOException | SecurityException e) {
            log("Connection failed: " + e.getMessage());
            mainHandler.post(() -> setStatus("FAILED", COLOR_RED));
        } finally {
            if (socket != null) try { socket.close(); } catch (IOException ignored) { }
            sessionActive = false;
            updateControlsState();
        }
    }

    /** Blocks the worker thread until the user submits a PIN dialog on the main thread. */
    private String promptForSixDigitPin() {
        final String[] result = new String[1];
        final Object lock = new Object();
        final boolean[] answered = {false};
        mainHandler.post(() -> {
            EditText input = new EditText(this);
            input.setInputType(InputType.TYPE_CLASS_NUMBER);
            input.setGravity(Gravity.CENTER);
            new AlertDialog.Builder(this)
                    .setTitle("Enter the six-digit code shown on the device")
                    .setView(input)
                    .setCancelable(false)
                    .setPositiveButton("Submit", (d, w) -> {
                        synchronized (lock) { result[0] = input.getText().toString(); answered[0] = true; lock.notifyAll(); }
                    })
                    .setNegativeButton("Cancel", (d, w) -> {
                        synchronized (lock) { result[0] = null; answered[0] = true; lock.notifyAll(); }
                    })
                    .show();
        });
        synchronized (lock) {
            while (!answered[0]) {
                try { lock.wait(); } catch (InterruptedException ignored) { }
            }
        }
        return result[0];
    }
}
