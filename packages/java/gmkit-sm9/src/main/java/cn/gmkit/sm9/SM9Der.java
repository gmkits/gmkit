package cn.gmkit.sm9;

import java.io.IOException;
import java.util.Arrays;

/**
 * 零第三方依赖的严格 ASN.1 DER 编解码工具，供门面、密钥包与各后端共用。
 */
final class SM9Der {

    private SM9Der() {
    }

    private static int derLengthBytes(int len) {
        return len < 128 ? 1 : 1 + (32 - Integer.numberOfLeadingZeros(len) + 7) / 8;
    }

    private static byte[] derAllocate(int tag, int len) {
        int header = 1 + derLengthBytes(len);
        byte[] out = new byte[Math.addExact(header, len)];
        out[0] = (byte) tag;
        if (len < 128) {
            out[1] = (byte) len;
        } else {
            out[1] = (byte) (0x80 | (header - 2));
            for (int i = header - 1; i >= 2; i--) {
                out[i] = (byte) len;
                len >>>= 8;
            }
        }
        return out;
    }

    static byte[] derTlv(int tag, byte[] content) {
        byte[] out = derAllocate(tag, content.length);
        System.arraycopy(content, 0, out, out.length - content.length, content.length);
        return out;
    }

    static byte[] derSeq(byte[]... elements) {
        int total = 0;
        for (byte[] e : elements) {
            total = Math.addExact(total, e.length);
        }
        byte[] seq = derAllocate(0x30, total);
        int pos = seq.length - total;
        for (byte[] e : elements) {
            System.arraycopy(e, 0, seq, pos, e.length);
            pos += e.length;
        }
        return seq;
    }

    static byte[] derOid(byte[] oidBytes) {
        return derTlv(0x06, oidBytes);
    }

    static byte[] derOctetString(byte[] octets) {
        return derTlv(0x04, octets);
    }

    static byte[] derBitOctets(byte[] octets) {
        byte[] body = new byte[Math.addExact(octets.length, 1)];
        body[0] = 0x00;
        System.arraycopy(octets, 0, body, 1, octets.length);
        byte[] res = derTlv(0x03, body);
        Arrays.fill(body, (byte) 0);
        return res;
    }

    static byte[] derSmallInt(int value) {
        if (value >= 0 && value < 128) {
            return new byte[]{0x02, 0x01, (byte) value};
        }
        int v = value;
        byte[] bytes = new byte[4];
        int count = 0;
        while (v > 0) {
            bytes[3 - count] = (byte) (v & 0xff);
            v >>>= 8;
            count++;
        }
        int start = 4 - count;
        boolean padZero = (bytes[start] & 0x80) != 0;
        byte[] content = new byte[count + (padZero ? 1 : 0)];
        System.arraycopy(bytes, start, content, padZero ? 1 : 0, count);
        return derTlv(0x02, content);
    }

    static byte[] derUnsignedInteger(byte[] unsignedBigEndian) {
        int start = 0;
        while (start < unsignedBigEndian.length - 1 && unsignedBigEndian[start] == 0) {
            start++;
        }
        int len = unsignedBigEndian.length - start;
        boolean padZero = (unsignedBigEndian[start] & 0x80) != 0;
        byte[] content = new byte[len + (padZero ? 1 : 0)];
        System.arraycopy(unsignedBigEndian, start, content, padZero ? 1 : 0, len);
        byte[] encoded = derTlv(0x02, content);
        Arrays.fill(content, (byte) 0);
        return encoded;
    }

    static final class DerReader {
        private final byte[] buf;
        private int pos;
        private final int end;

        DerReader(byte[] buf, int pos, int end) {
            this.buf = buf;
            this.pos = pos;
            this.end = end;
        }

        boolean isAtEnd() {
            return pos == end;
        }

        int peekTag() {
            return pos < end ? (buf[pos] & 0xff) : -1;
        }

        private int readTagLength(int expectedTag) throws IOException {
            if (pos >= end || (buf[pos] & 0xff) != expectedTag) {
                throw new IOException("Unexpected DER tag");
            }
            pos++;
            if (pos >= end) {
                throw new IOException("Truncated DER length");
            }
            int firstLen = buf[pos++] & 0xff;
            int len;
            if (firstLen < 128) {
                len = firstLen;
            } else {
                int numBytes = firstLen & 0x7f;
                if (numBytes == 0 || numBytes > 4 || numBytes > end - pos) {
                    throw new IOException("Invalid DER length form");
                }
                if ((buf[pos] & 0xff) == 0) {
                    throw new IOException("Non-minimal DER length");
                }
                len = 0;
                for (int i = 0; i < numBytes; i++) {
                    len = (len << 8) | (buf[pos++] & 0xff);
                }
                if (len < 128) {
                    throw new IOException("Non-canonical short DER length");
                }
            }
            if (len < 0 || len > end - pos) {
                throw new IOException("DER value exceeds parent boundary");
            }
            return len;
        }

        private byte[] readTagValue(int expectedTag, int maxLength) throws IOException {
            int len = readTagLength(expectedTag);
            if (len > maxLength) {
                throw new IOException("DER element exceeds allowed length");
            }
            byte[] slice = Arrays.copyOfRange(buf, pos, pos + len);
            pos += len;
            return slice;
        }

        DerReader readSequence() throws IOException {
            int len = readTagLength(0x30);
            int start = pos;
            pos += len;
            return new DerReader(buf, start, start + len);
        }

        void readNull() throws IOException {
            int len = readTagLength(0x05);
            if (len != 0) {
                throw new IOException("Invalid DER NULL length");
            }
        }

        byte[] readOid() throws IOException {
            byte[] oid = readTagValue(0x06, 64);
            if (oid.length == 0) {
                throw new IOException("Empty OID");
            }
            return oid;
        }

        byte[] readOctetString() throws IOException {
            return readOctetString(Integer.MAX_VALUE);
        }

        byte[] readOctetString(int maxLength) throws IOException {
            return readTagValue(0x04, maxLength);
        }

        byte[] readBitOctets() throws IOException {
            int len = readTagLength(0x03);
            if (len < 2 || len > 130 || buf[pos] != 0x00) {
                throw new IOException("Invalid BIT STRING unused bits");
            }
            byte[] slice = Arrays.copyOfRange(buf, pos + 1, pos + len);
            pos += len;
            return slice;
        }

        int readSmallInt() throws IOException {
            byte[] raw = readTagValue(0x02, 4);
            if (raw.length == 0 || raw.length > 4 || (raw[0] & 0x80) != 0) {
                throw new IOException("Invalid non-negative DER integer");
            }
            if (raw.length > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0) {
                throw new IOException("Redundant leading zero in DER integer");
            }
            int v = 0;
            for (byte b : raw) {
                v = (v << 8) | (b & 0xff);
            }
            return v;
        }

        byte[] readScalar32() throws IOException {
            byte[] raw = readTagValue(0x02, 33);
            if (raw.length == 0 || (raw[0] & 0x80) != 0) {
                throw new IOException("Negative or empty scalar");
            }
            if (raw.length > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0) {
                throw new IOException("Non-canonical DER scalar");
            }
            int start = (raw.length > 1 && raw[0] == 0x00) ? 1 : 0;
            int sigLen = raw.length - start;
            if (sigLen == 0 || sigLen > 32 || (sigLen == 1 && raw[start] == 0x00)) {
                throw new IOException("Scalar out of 1..32 byte range");
            }
            byte[] out = new byte[32];
            System.arraycopy(raw, start, out, 32 - sigLen, sigLen);
            Arrays.fill(raw, (byte) 0);
            return out;
        }
    }
}
