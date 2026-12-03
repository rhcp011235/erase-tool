package com.recoverycli.protocol;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;

/**
 * Frame layer over the L2CAP stream: 1-byte frame type + 3-byte big-endian
 * length, then payload. Matches src/framing.c, verified against a real
 * device, and matches the frame layout used by the decompiled Hertz binary
 * and the iSkorpion Android app.
 */
public final class SkConnectionFraming {
    public static final int FRAME_INVALID = 0;
    public static final int FRAME_NOOP = 1;
    public static final int FRAME_PS_START = 2;
    public static final int FRAME_PS_NEXT = 3;
    public static final int FRAME_U_OPACK = 4;
    public static final int FRAME_E_OPACK = 5;
    public static final int FRAME_PV_START = 6;
    public static final int FRAME_PV_NEXT = 7;
    public static final int FRAME_PS_CONFIG = 8;

    private final InputStream inputStream;
    private final OutputStream outputStream;

    public static final class Frame {
        public final int frameType;
        public final byte[] header4;
        public final byte[] payload;

        public Frame(int frameType, byte[] header4, byte[] payload) {
            this.frameType = frameType;
            this.header4 = header4;
            this.payload = payload;
        }
    }

    /** ChaCha20-Poly1305 session keys plus little-endian incrementing nonces, one per direction. */
    public static final class StreamCipherState {
        public final byte[] encryptKey;
        public final byte[] decryptKey;
        public final byte[] txNonce = new byte[12];
        public final byte[] rxNonce = new byte[12];

        public StreamCipherState(byte[] encryptKey, byte[] decryptKey) {
            if (encryptKey.length != 32 || decryptKey.length != 32)
                throw new IllegalArgumentException("Keys must be 32 bytes");
            this.encryptKey = Arrays.copyOf(encryptKey, 32);
            this.decryptKey = Arrays.copyOf(decryptKey, 32);
        }

        public void incrementTxNonce() { incrementLittleEndianNonce(txNonce); }
        public void incrementRxNonce() { incrementLittleEndianNonce(rxNonce); }

        private static void incrementLittleEndianNonce(byte[] nonce) {
            for (int i = 0; i < nonce.length; i++) {
                int v = (nonce[i] & 255) + 1;
                nonce[i] = (byte) v;
                if ((v & 255) != 0) return;
            }
        }
    }

    public SkConnectionFraming(InputStream inputStream, OutputStream outputStream) {
        this.inputStream = inputStream;
        this.outputStream = outputStream;
    }

    public static byte[] buildHeader(int frameType, int frameLength) {
        if (frameLength < 0 || frameLength > 0xFFFFFF)
            throw new IllegalArgumentException("Invalid frame length: " + frameLength);
        return new byte[]{
                (byte) (frameType & 255),
                (byte) ((frameLength >>> 16) & 255),
                (byte) ((frameLength >>> 8) & 255),
                (byte) (frameLength & 255)
        };
    }

    public Frame readFrame() throws IOException {
        byte[] header = readExact(4);
        int frameType = header[0] & 255;
        int length = ((header[1] & 255) << 16) | ((header[2] & 255) << 8) | (header[3] & 255);
        return new Frame(frameType, header, length > 0 ? readExact(length) : new byte[0]);
    }

    public synchronized void writeFrame(byte[] header, byte[] payload) throws IOException {
        outputStream.write(header);
        if (payload != null && payload.length > 0) outputStream.write(payload);
        outputStream.flush();
    }

    private byte[] readExact(int size) throws IOException {
        byte[] result = new byte[size];
        int read = 0;
        while (read < size) {
            int n = inputStream.read(result, read, size - read);
            if (n < 0) throw new EOFException("Stream closed while reading " + size + " bytes (got " + read + ")");
            read += n;
        }
        return result;
    }
}
