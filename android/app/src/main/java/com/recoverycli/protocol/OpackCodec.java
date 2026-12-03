package com.recoverycli.protocol;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * OPACK encode/decode. Byte-for-byte compatible with the C implementation in
 * src/opack.c and src/opack_decode.c (verified against a real device), and
 * cross-checked against the decompiled Hertz Windows binary and the
 * iSkorpion Android APK's own OpackCodec, which use the same tag scheme.
 */
public final class OpackCodec {
    private OpackCodec() {
    }

    public static byte[] encode(Object value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        encodeObject(value, out);
        return out.toByteArray();
    }

    public static Object decode(byte[] data) {
        return new Decoder(data).readObject();
    }

    private static void encodeObject(Object obj, ByteArrayOutputStream out) {
        if (obj == null) {
            out.write(4);
            return;
        }
        if (obj instanceof Boolean) {
            out.write(((Boolean) obj) ? 1 : 2);
            return;
        }
        if (obj instanceof Number) {
            long v = ((Number) obj).longValue();
            if (v >= -1 && v <= 39) {
                out.write((int) (v + 8));
            } else if (v >= -128 && v <= 127) {
                out.write(48);
                out.write((int) (v & 255));
            } else if (v >= -32768 && v <= 32767) {
                out.write(49);
                writeLittleEndian(out, v, 2);
            } else if (v >= -2147483648L && v <= 2147483647L) {
                out.write(50);
                writeLittleEndian(out, v, 4);
            } else {
                out.write(51);
                writeLittleEndian(out, v, 8);
            }
            return;
        }
        if (obj instanceof String) {
            byte[] bytes = ((String) obj).getBytes(StandardCharsets.UTF_8);
            int length = bytes.length;
            if (length <= 32) {
                out.write(length | 64);
            } else if (length <= 255) {
                out.write(97);
                out.write(length);
            } else if (length <= 65535) {
                out.write(98);
                writeLittleEndian(out, length, 2);
            } else {
                out.write(99);
                writeLittleEndian(out, length, 4);
            }
            out.write(bytes, 0, length);
            return;
        }
        if (obj instanceof byte[]) {
            byte[] data = (byte[]) obj;
            int length = data.length;
            if (length <= 32) {
                out.write(length + 112);
            } else if (length <= 255) {
                out.write(145);
                out.write(length);
            } else if (length <= 65535) {
                out.write(146);
                writeLittleEndian(out, length, 2);
            } else {
                out.write(147);
                writeLittleEndian(out, length, 4);
            }
            out.write(data, 0, length);
            return;
        }
        if (obj instanceof List) {
            List<?> list = (List<?>) obj;
            int size = list.size();
            if (size < 15) {
                out.write(size | 208);
                for (Object item : list) encodeObject(item, out);
                return;
            }
            out.write(223);
            for (Object item : list) encodeObject(item, out);
            out.write(3);
            return;
        }
        if (obj instanceof Map) {
            Map<?, ?> map = (Map<?, ?>) obj;
            int size = map.size();
            if (size < 15) {
                out.write(size | 224);
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    encodeObject(e.getKey(), out);
                    encodeObject(e.getValue(), out);
                }
                return;
            }
            out.write(239);
            for (Map.Entry<?, ?> e : map.entrySet()) {
                encodeObject(e.getKey(), out);
                encodeObject(e.getValue(), out);
            }
            out.write(3);
            return;
        }
        throw new IllegalArgumentException("Unsupported OPACK type: " + obj.getClass().getName());
    }

    private static void writeLittleEndian(ByteArrayOutputStream out, long value, int size) {
        for (int i = 0; i < size; i++) out.write((int) ((value >>> (i * 8)) & 255));
    }

    private static final class Decoder {
        private final byte[] buffer;
        private final List<Object> uidTable = new ArrayList<>();
        private int offset = 0;

        Decoder(byte[] buffer) {
            this.buffer = buffer;
        }

        Object readObject() {
            int tag = readByte();
            if (tag == 1) return Boolean.TRUE;
            if (tag == 2) return Boolean.FALSE;
            if (tag == 4) return null;
            if (tag >= 7 && tag <= 47) return (long) (tag - 8);
            if (tag == 48) { Long v = (long) readSignedInt(1); uidTable.add(v); return v; }
            if (tag == 49) { Long v = (long) readSignedInt(2); uidTable.add(v); return v; }
            if (tag == 50) { Long v = (long) readSignedInt(4); uidTable.add(v); return v; }
            if (tag == 51) { Long v = readSignedInt(8); uidTable.add(v); return v; }
            if (tag == 53) { Float v = Float.intBitsToFloat((int) readUnsignedInt(4)); uidTable.add(v); return v; }
            if (tag == 54) { Double v = Double.longBitsToDouble(readUnsignedInt(8)); uidTable.add(v); return v; }
            if (tag >= 64 && tag <= 100) {
                int length;
                if (tag <= 96) length = tag - 64;
                else if (tag == 97) length = (int) readUnsignedInt(1);
                else if (tag == 98) length = (int) readUnsignedInt(2);
                else if (tag == 99) length = (int) readUnsignedInt(4);
                else length = (int) readUnsignedInt(8);
                String s = new String(readBytes(length), StandardCharsets.UTF_8);
                if (!s.isEmpty()) uidTable.add(s);
                return s;
            }
            if (tag >= 112 && tag <= 148) {
                int length;
                if (tag <= 144) length = tag - 112;
                else if (tag == 145) length = (int) readUnsignedInt(1);
                else if (tag == 146) length = (int) readUnsignedInt(2);
                else if (tag == 147) length = (int) readUnsignedInt(4);
                else length = (int) readUnsignedInt(8);
                byte[] bytes = readBytes(length);
                if (bytes.length >= 2) uidTable.add(bytes);
                return bytes;
            }
            if (tag >= 160 && tag <= 196) {
                int index;
                if (tag <= 192) index = tag - 160;
                else if (tag == 193) index = (int) readUnsignedInt(1);
                else if (tag == 194) index = (int) readUnsignedInt(2);
                else if (tag == 195) index = (int) readUnsignedInt(3);
                else index = (int) readUnsignedInt(4);
                if (index >= 0 && index < uidTable.size()) return uidTable.get(index);
                throw new IllegalArgumentException("Invalid OPACK UID index: " + index);
            }
            if (tag >= 208 && tag <= 223) {
                ArrayList<Object> list = new ArrayList<>();
                if (tag < 223) {
                    int count = tag - 208;
                    for (int i = 0; i < count; i++) list.add(readObject());
                } else {
                    while (offset < buffer.length && (buffer[offset] & 255) != 3) list.add(readObject());
                    readByte();
                }
                return list;
            }
            if (tag >= 224 && tag <= 239) {
                LinkedHashMap<Object, Object> map = new LinkedHashMap<>();
                if (tag < 239) {
                    int count = tag - 224;
                    for (int i = 0; i < count; i++) map.put(readObject(), readObject());
                } else {
                    while (offset < buffer.length && (buffer[offset] & 255) != 3) map.put(readObject(), readObject());
                    readByte();
                }
                return map;
            }
            throw new IllegalArgumentException("Unsupported OPACK tag: 0x" + Integer.toHexString(tag));
        }

        private int readByte() {
            if (offset >= buffer.length) throw new IllegalArgumentException("Unexpected EOF in OPACK stream");
            return buffer[offset++] & 255;
        }

        private byte[] readBytes(int length) {
            if (length < 0 || buffer.length - offset < length)
                throw new IllegalArgumentException("Unexpected EOF reading " + length + " OPACK bytes");
            byte[] result = new byte[length];
            System.arraycopy(buffer, offset, result, 0, length);
            offset += length;
            return result;
        }

        private long readUnsignedInt(int size) {
            if (buffer.length - offset < size) throw new IllegalArgumentException("Unexpected EOF in OPACK integer");
            long value = 0;
            for (int i = 0; i < size; i++) value |= ((long) (buffer[offset++] & 255)) << (i * 8);
            return value;
        }

        private long readSignedInt(int size) {
            long value = readUnsignedInt(size);
            if (size >= 8) return value;
            long signBit = 1L << ((size * 8) - 1);
            return (value & signBit) != 0 ? value | (-(signBit << 1)) : value;
        }
    }
}
