package com.recoverycli.protocol;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pair-Setup (SRP-6a, M1-M4) + BasicConfig audit gate + NeRDCommandEACS,
 * over an already-open L2CAP socket's streams. Mirrors src/recovery.c and
 * src/pairing.c (verified against a real device), and matches the
 * decompiled Hertz Windows binary's required profile gate:
 *   NeRDIntentRecoveryMenu, version 2, messaging + OOB messaging enabled.
 * The binary (and this session) sends NeRDCommandEACS even when the
 * device just reported NeRDSupportsEACS=false -- that is the actual
 * erase trigger, confirmed irreversible, not yet independently verified
 * as to what "unsupported" really means on the device side.
 */
public final class NearbyRecoverySession {
    private final SkConnectionFraming framing;
    private final SessionCallback callback;
    private SkConnectionFraming.StreamCipherState cipherState;
    private int transactionId;
    private boolean eacsAlreadySent = false;

    public interface SessionCallback {
        void onLog(String message);
        String onRequestPairingPin();
        void onBasicConfigReceived(Map<String, Object> profile, boolean audited);
        void onSessionFinished(boolean success, String message);
    }

    public NearbyRecoverySession(InputStream in, OutputStream out, SessionCallback callback) {
        this.framing = new SkConnectionFraming(in, out);
        this.callback = callback;
        int seed = new SecureRandom().nextInt() & Integer.MAX_VALUE;
        this.transactionId = seed == 0 ? 1 : seed;
    }

    private int nextTransactionId() {
        transactionId = (transactionId + 1) & Integer.MAX_VALUE;
        if (transactionId == 0) transactionId = 1;
        return transactionId;
    }

    public static boolean isAuditedBasicConfig(Map<String, Object> profile) {
        if (profile == null
                || !"NeRDIntentRecoveryMenu".equals(profile.get("NeRDIntent"))
                || !Boolean.TRUE.equals(profile.get("NeRDSupportsMessaging"))
                || !Boolean.TRUE.equals(profile.get("NeRDSupportsOOBMessaging"))) {
            return false;
        }
        Object version = profile.get("NeRDVersionKey");
        long versionValue = version instanceof Number ? ((Number) version).longValue() : -1;
        if (versionValue != 2) return false;
        return Boolean.FALSE.equals(profile.get("NeRDSupportsEACS"));
    }

    /** Pairs, reads BasicConfig, and -- ONLY if explicitly asked -- sends NeRDCommandEACS (the erase). */
    public void run(boolean sendEraseCommand) {
        try {
            establishSession();
            Map<String, Object> profile = fetchBasicConfig();
            boolean audited = isAuditedBasicConfig(profile);
            callback.onBasicConfigReceived(profile, audited);
            if (!audited) {
                callback.onSessionFinished(false, "Target device is not ready for recovery erase. No action was taken.");
                return;
            }
            if (!sendEraseCommand) {
                callback.onSessionFinished(true, "BasicConfig read successfully. No erase command was sent.");
                return;
            }
            sendEacsAndAwait();
        } catch (Exception e) {
            callback.onSessionFinished(false, describe(e));
        }
    }

    /**
     * Pairs and reads BasicConfig, then leaves the encrypted session OPEN so a
     * later eraseOnHeldSession() can reuse it without pairing again (no second
     * code). Returns true only if the device passed the audit gate. The caller
     * keeps the underlying socket open; call eraseOnHeldSession() or drop it.
     */
    public boolean pairAndCheck() {
        try {
            establishSession();
            Map<String, Object> profile = fetchBasicConfig();
            boolean audited = isAuditedBasicConfig(profile);
            callback.onBasicConfigReceived(profile, audited);
            if (!audited) {
                callback.onSessionFinished(false, "Target device is not ready for recovery erase. No action was taken.");
                return false;
            }
            callback.onLog("Session kept open. Erase will reuse this pairing with no second code.");
            return true;
        } catch (Exception e) {
            callback.onSessionFinished(false, describe(e));
            return false;
        }
    }

    /**
     * Sends the erase over a session already established by pairAndCheck(). It
     * re-reads and re-audits BasicConfig immediately before EACS, so the gate
     * still runs right before the command even on the reused path.
     */
    public void eraseOnHeldSession() {
        try {
            Map<String, Object> profile = fetchBasicConfig();
            boolean audited = isAuditedBasicConfig(profile);
            callback.onBasicConfigReceived(profile, audited);
            if (!audited) {
                callback.onSessionFinished(false, "Target device is not ready for recovery erase. No action was taken.");
                return;
            }
            sendEacsAndAwait();
        } catch (Exception e) {
            callback.onSessionFinished(false, describe(e));
        }
    }

    private String describe(Exception e) {
        return (e.getMessage() != null ? e.getMessage() : "Connection interrupted.")
                + (eacsAlreadySent ? " (Erase command was already sent -- please watch the target screen.)" : "");
    }

    /** Pair-Setup (SRP M1-M4) through to a keyed, encrypted session. */
    private void establishSession() throws IOException, GeneralSecurityException {
        ByteArrayOutputStream m1Tlv = new ByteArrayOutputStream();
        writeTlv8(m1Tlv, 0, new byte[]{0});
        writeTlv8(m1Tlv, 6, new byte[]{1});
        writeTlv8(m1Tlv, 19, new byte[]{16});
        callback.onLog("Requesting pairing code from target device...");
        sendUnencryptedPairSetup(SkConnectionFraming.FRAME_PS_START, m1Tlv.toByteArray());

        Map<Integer, byte[]> m2 = readPairSetupTlv(SkConnectionFraming.FRAME_PS_START);
        byte[] salt = m2.get(2);
        byte[] serverPublicB = m2.get(3);
        if (salt == null || serverPublicB == null)
            throw new IOException("Target device did not send valid pairing information.");

        callback.onLog("Pairing code is now shown on the target device screen.");
        String code = callback.onRequestPairingPin();
        if (code == null) throw new IOException("Erase cancelled by user.");
        if (!code.matches("^[0-9]{6}$")) throw new IOException("Invalid PIN format. Please enter 6 digits.");

        callback.onLog("Verifying 6-digit pairing code...");
        CryptoUtils.SrpSessionKeys srp = CryptoUtils.computeSrpClientKeys(salt, serverPublicB, code);

        ByteArrayOutputStream m3Tlv = new ByteArrayOutputStream();
        writeTlv8(m3Tlv, 6, new byte[]{3});
        writeTlv8(m3Tlv, 3, srp.clientPublicA);
        writeTlv8(m3Tlv, 4, srp.clientProofM1);
        sendUnencryptedPairSetup(SkConnectionFraming.FRAME_PS_NEXT, m3Tlv.toByteArray());

        byte[] serverProofM2 = readPairSetupTlv(SkConnectionFraming.FRAME_U_OPACK).get(4);
        if (serverProofM2 == null || !MessageDigest.isEqual(serverProofM2, srp.expectedServerProofM2))
            throw new IOException("Incorrect pairing PIN. Please check the screen and try again.");
        callback.onLog("Pairing verified successfully.");

        cipherState = new SkConnectionFraming.StreamCipherState(
                CryptoUtils.hkdfSha512(srp.sharedSecretK, null, CryptoUtils.HKDF_CLIENT_ENCRYPT_INFO),
                CryptoUtils.hkdfSha512(srp.sharedSecretK, null, CryptoUtils.HKDF_SERVER_ENCRYPT_INFO));
        callback.onLog("Secure session established.");
    }

    private Map<String, Object> fetchBasicConfig() throws IOException, GeneralSecurityException {
        LinkedHashMap<String, Object> basicConfigRequest = new LinkedHashMap<>();
        basicConfigRequest.put("NeRDVersionKey", 2L);
        basicConfigRequest.put("NeRDSupportsMessaging", Boolean.TRUE);
        basicConfigRequest.put("NeRDSupportsOOBMessaging", Boolean.TRUE);
        int basicConfigTransaction = nextTransactionId();
        callback.onLog("Checking device recovery readiness...");
        LinkedHashMap<Object, Object> basicConfigMessage = new LinkedHashMap<>();
        basicConfigMessage.put(1L, 2L);
        basicConfigMessage.put(2L, basicConfigRequest);
        basicConfigMessage.put(3L, "_bsCf");
        basicConfigMessage.put(4L, (long) basicConfigTransaction);
        sendEncryptedOpack(basicConfigMessage);
        return readBasicConfigResponse(basicConfigTransaction);
    }

    private void sendEacsAndAwait() throws IOException, GeneralSecurityException {
        if (eacsAlreadySent) throw new IllegalStateException("Erase request already sent.");
        eacsAlreadySent = true;
        LinkedHashMap<String, Object> eacsCommand = new LinkedHashMap<>();
        eacsCommand.put("NeRDCommand", "NeRDCommandEACS");
        int eacsTransaction = nextTransactionId();
        callback.onLog("Sending erase command to device...");
        LinkedHashMap<Object, Object> eacsMessage = new LinkedHashMap<>();
        eacsMessage.put(1L, 1L);
        eacsMessage.put(2L, eacsCommand);
        eacsMessage.put(3L, "osrEventID");
        eacsMessage.put(4L, (long) eacsTransaction);
        sendEncryptedOpack(eacsMessage);

        callback.onLog("Waiting for device confirmation...");
        Object reportedState = null;
        while (true) {
            Map<Object, Object> message = readEncryptedOpack();
            Object type = message.get(1L);
            if ((type instanceof Number ? ((Number) type).longValue() : -1L) != 1) continue;
            Object event = message.get(3L);
            Object body = message.get(2L);
            if ("osrEventID".equals(event) && body instanceof Map) {
                Object state = ((Map<?, ?>) body).get("NeRDState");
                if (state instanceof String) { reportedState = state; break; }
            }
        }
        String state = (String) reportedState;
        if ("NeRDStateEACSSuccess".equals(state)) {
            callback.onLog("Device confirmed erase request. Finalizing...");
            callback.onSessionFinished(true, "Erase started successfully. Your device will now reboot and wipe.");
        } else if ("NeRDStateEACSFailed".equals(state)) {
            callback.onSessionFinished(false, "Device declined the erase request.");
        } else {
            callback.onSessionFinished(false, "Unexpected device status received.");
        }
    }

    private void sendUnencryptedPairSetup(int frameType, byte[] tlv) throws IOException {
        LinkedHashMap<String, Object> wrapper = new LinkedHashMap<>();
        wrapper.put("_pd", tlv);
        byte[] encoded = OpackCodec.encode(wrapper);
        framing.writeFrame(SkConnectionFraming.buildHeader(frameType, encoded.length), encoded);
    }

    private Map<Integer, byte[]> readPairSetupTlv(int expectedStep) throws IOException {
        SkConnectionFraming.Frame frame;
        do {
            frame = framing.readFrame();
        } while (frame.frameType == SkConnectionFraming.FRAME_NOOP || frame.frameType == SkConnectionFraming.FRAME_PS_CONFIG);
        if (frame.frameType != SkConnectionFraming.FRAME_PS_NEXT)
            throw new IOException("Unexpected response from target device during pairing.");
        Object decoded = OpackCodec.decode(frame.payload);
        if (!(decoded instanceof Map)) throw new IOException("Invalid pairing response format.");
        Map<?, ?> wrapper = (Map<?, ?>) decoded;
        if (wrapper.containsKey("_ec") || wrapper.containsKey("_em"))
            throw new IOException("Target device rejected pairing request.");
        Object pairingData = wrapper.get("_pd");
        if (!(pairingData instanceof byte[])) throw new IOException("Missing pairing data from target device.");
        Map<Integer, byte[]> tlv = parseTlv8((byte[]) pairingData);
        byte[] errorCode = tlv.get(7);
        if (errorCode != null && errorCode.length >= 1) throw new IOException(pairSetupErrorName(errorCode[0] & 255));
        byte[] step = tlv.get(6);
        if (step != null && step.length == 1 && (step[0] & 255) == expectedStep) return tlv;
        throw new IOException("Unexpected pairing step received.");
    }

    private void sendEncryptedOpack(Map<Object, Object> message) throws GeneralSecurityException, IOException {
        byte[] encoded = OpackCodec.encode(message);
        byte[] header = SkConnectionFraming.buildHeader(SkConnectionFraming.FRAME_E_OPACK, encoded.length + 16);
        byte[] ciphertext = CryptoUtils.chacha20Poly1305Encrypt(cipherState.encryptKey, cipherState.txNonce, header, encoded);
        cipherState.incrementTxNonce();
        framing.writeFrame(header, ciphertext);
    }

    private Map<Object, Object> readEncryptedOpack() throws GeneralSecurityException, IOException {
        SkConnectionFraming.Frame frame;
        do {
            frame = framing.readFrame();
        } while (frame.frameType == SkConnectionFraming.FRAME_NOOP);
        if (frame.frameType != SkConnectionFraming.FRAME_E_OPACK)
            throw new IOException("Unexpected frame type while reading encrypted response.");
        byte[] plaintext = CryptoUtils.chacha20Poly1305Decrypt(cipherState.decryptKey, cipherState.rxNonce, frame.header4, frame.payload);
        cipherState.incrementRxNonce();
        Object decoded = OpackCodec.decode(plaintext);
        if (!(decoded instanceof Map)) throw new IOException("Invalid encrypted response from target device.");
        @SuppressWarnings("unchecked") Map<Object, Object> result = (Map<Object, Object>) decoded;
        return result;
    }

    private Map<String, Object> readBasicConfigResponse(int transaction) throws GeneralSecurityException, IOException {
        Map<Object, Object> message;
        while (true) {
            message = readEncryptedOpack();
            Object type = message.get(1L);
            Object id = message.get(4L);
            long typeValue = type instanceof Number ? ((Number) type).longValue() : -1L;
            long idValue = id instanceof Number ? ((Number) id).longValue() : -1L;
            if (typeValue == 3 && idValue == transaction) break;
        }
        if (message.containsKey("_ec") || message.containsKey("_em")) throw new IOException("Device declined status check.");
        Object body = message.get(2L);
        if (!(body instanceof Map)) throw new IOException("Missing status details from target device.");
        LinkedHashMap<String, Object> profile = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) body).entrySet())
            if (entry.getKey() instanceof String) profile.put((String) entry.getKey(), entry.getValue());
        return profile;
    }

    private static void writeTlv8(ByteArrayOutputStream out, int type, byte[] value) {
        if (value == null || value.length == 0) { out.write(type & 255); out.write(0); return; }
        for (int offset = 0; offset < value.length; ) {
            int chunk = Math.min(255, value.length - offset);
            out.write(type & 255);
            out.write(chunk);
            out.write(value, offset, chunk);
            offset += chunk;
        }
    }

    private static Map<Integer, byte[]> parseTlv8(byte[] data) {
        LinkedHashMap<Integer, ByteArrayOutputStream> chunks = new LinkedHashMap<>();
        int offset = 0;
        while (offset < data.length) {
            if (data.length - offset < 2) throw new IllegalArgumentException("Incomplete pairing data received.");
            int type = data[offset] & 255;
            int length = data[offset + 1] & 255;
            offset += 2;
            if (length > data.length - offset) throw new IllegalArgumentException("Incomplete pairing data received.");
            chunks.computeIfAbsent(type, k -> new ByteArrayOutputStream()).write(data, offset, length);
            offset += length;
        }
        LinkedHashMap<Integer, byte[]> result = new LinkedHashMap<>();
        for (Map.Entry<Integer, ByteArrayOutputStream> e : chunks.entrySet()) result.put(e.getKey(), e.getValue().toByteArray());
        return result;
    }

    private static String pairSetupErrorName(int code) {
        switch (code) {
            case SkConnectionFraming.FRAME_PS_START: return "Incorrect PIN entered. Please try again.";
            case SkConnectionFraming.FRAME_PS_NEXT: return "Too many attempts. Please wait a moment and retry.";
            case SkConnectionFraming.FRAME_U_OPACK: return "Maximum pairing sessions reached on target device.";
            case SkConnectionFraming.FRAME_E_OPACK: return "Maximum PIN attempts exceeded.";
            case SkConnectionFraming.FRAME_PV_START: return "Pairing unavailable on target device.";
            case SkConnectionFraming.FRAME_PV_NEXT: return "Target device is currently busy.";
            default: return "Pairing failed (code " + code + ").";
        }
    }
}
