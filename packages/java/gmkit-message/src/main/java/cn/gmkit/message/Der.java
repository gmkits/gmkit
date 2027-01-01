package cn.gmkit.message;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.crypto.digests.SM3Digest;

/** All input passes through the bounded framing scan before BC constructs an object graph. */
final class Der {
    static final int MAX_BYTES = 16 * 1024 * 1024 + 4096;
    private static final int MAX_NODES = 32768;
    private static final int MAX_DEPTH = 24;
    private static final int MAX_SET_SIZE = 256;

    private Der() {}

    static void require(boolean ok, String field) {
        if (!ok) throw new IllegalArgumentException("Invalid " + field);
    }

    static byte[] encode(ASN1Encodable value) {
        try {
            return value.toASN1Primitive().getEncoded(ASN1Encoding.DER);
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot encode DER", e);
        }
    }

    static ASN1Primitive read(byte[] input) {
        return read(input, false);
    }

    static ASN1Primitive read(byte[] input, boolean allowBer) {
        require(input != null && input.length > 0 && input.length <= MAX_BYTES, "DER size");
        byte[] snapshot = input.clone();
        new Framing(snapshot, allowBer).scan(0, snapshot.length, 0, false);
        try {
            ASN1Primitive object = ASN1Primitive.fromByteArray(snapshot);
            if (!allowBer) require(Arrays.equals(snapshot, encode(object)), "canonical DER");
            return object;
        } catch (IOException | IllegalStateException | ArithmeticException e) {
            throw new IllegalArgumentException("Invalid ASN.1", e);
        }
    }

    // Enforce budgets before parsing / sorting sets, including IMPLICIT context-specific sets.
    private static final class Framing {
        private final byte[] bytes;
        private final boolean allowBer;
        private int nodes;

        Framing(byte[] bytes, boolean allowBer) {
            this.bytes = bytes;
            this.allowBer = allowBer;
        }

        int scan(int offset, int end, int depth, boolean indefinite) {
            int items = 0;
            while (offset < end) {
                require(end - offset >= 2, "truncated ASN.1 header");
                int tag = bytes[offset++] & 255;
                int length = bytes[offset++] & 255;
                if (indefinite && tag == 0 && length == 0) return offset;
                require(++items <= MAX_SET_SIZE && ++nodes <= MAX_NODES && depth <= MAX_DEPTH, "ASN.1 budget");
                require((tag & 31) != 31 && tag != 0 && (tag & 64) == 0, "ASN.1 tag");
                if (length == 128) {
                    require(allowBer && (tag == 0x30 || tag == 0xa0), "indefinite length");
                    offset = scan(offset, end, depth + 1, true);
                    continue;
                }
                if (length > 127) {
                    int n = length & 127;
                    require(n <= 4 && n <= end - offset && bytes[offset] != 0, "DER length");
                    length = 0;
                    while (n-- > 0) length = (length << 8) | (bytes[offset++] & 255);
                    require(length >= 128, "non-minimal or overflowing DER length");
                }
                require(length <= end - offset, "truncated DER");
                if (tag == 6) require(length <= 128, "OID length");
                if (tag == 2) require(length <= 256, "INTEGER length");
                if ((tag & 32) != 0) {
                    require(tag == 0x30 || tag == 0x31 || (tag & 128) != 0, "constructed tag");
                    scan(offset, offset + length, depth + 1, false);
                }
                offset += length;
            }
            require(!indefinite, "missing end-of-contents");
            return offset;
        }
    }

    static ASN1Sequence seq(ASN1Encodable... values) {
        return new DERSequence(values);
    }

    static ASN1Sequence sequence(ASN1Encodable value, int min, int max) {
        ASN1Sequence data = ASN1Sequence.getInstance(value);
        require(data.size() >= min && data.size() <= max, "SEQUENCE size");
        return data;
    }

    static ASN1Set set(ASN1Encodable value) {
        ASN1Set data = ASN1Set.getInstance(value);
        require(data.size() >= 1 && data.size() <= MAX_SET_SIZE, "SET size");
        return data;
    }

    static ASN1TaggedObject explicit(int number, ASN1Encodable value) {
        return new DERTaggedObject(true, number, value);
    }

    static ASN1TaggedObject implicit(int number, ASN1Encodable value) {
        return new DERTaggedObject(false, number, value);
    }

    static ASN1Encodable unwrap(ASN1Encodable field, int number) {
        return ASN1TaggedObject.getContextInstance(field, number).getExplicitBaseObject();
    }

    static boolean tagged(ASN1Encodable value, int number) {
        return value instanceof ASN1TaggedObject && ((ASN1TaggedObject) value).hasContextTag(number);
    }

    static ASN1Set implicitSet(ASN1Encodable field, int number) {
        ASN1TaggedObject tagged = ASN1TaggedObject.getContextInstance(field, number);
        ASN1Set set = set(ASN1Set.getInstance(tagged, false));
        require(Arrays.equals(encode(implicit(number, set)), encode(tagged)), "SET order");
        return set;
    }

    static ASN1Set attributes(ASN1Set attrs) {
        Set<String> oids = new HashSet<>();
        for (ASN1Encodable attr : set(attrs)) {
            ASN1Sequence pair = sequence(attr, 2, 2);
            require(oids.add(oid(pair.getObjectAt(0))), "duplicate attribute");
            set(pair.getObjectAt(1));
        }
        return attrs;
    }

    static ASN1ObjectIdentifier oid(String value) {
        return new ASN1ObjectIdentifier(value);
    }

    static String oid(ASN1Encodable value) {
        return ASN1ObjectIdentifier.getInstance(value).getId();
    }

    static ASN1Sequence algorithm(String oid) {
        return seq(oid(oid));
    }

    static String algorithmId(ASN1Encodable value) {
        ASN1Sequence alg = sequence(value, 1, 2);
        require(alg.size() == 1 || DERNull.INSTANCE.equals(alg.getObjectAt(1)), "algorithm parameters");
        return oid(alg.getObjectAt(0));
    }

    static ASN1Integer integer(int n) {
        return new ASN1Integer(n);
    }

    static int number(ASN1Encodable value) {
        ASN1Integer n = ASN1Integer.getInstance(value);
        require(n.getValue().bitLength() <= 31, "integer");
        return n.intValueExact();
    }

    static DEROctetString octets(byte[] data) {
        require(data != null && data.length <= MAX_BYTES, "OCTET STRING size");
        return new DEROctetString(data.clone());
    }

    static byte[] bytes(ASN1Encodable value) {
        return ASN1OctetString.getInstance(value).getOctets().clone();
    }

    static byte[] bits(ASN1Encodable value) {
        ASN1BitString point = ASN1BitString.getInstance(value);
        require(point.getPadBits() == 0, "point pad bits");
        return point.getOctets();
    }

    static byte[] sm3(byte[] data) {
        SM3Digest hash = new SM3Digest();
        hash.update(data, 0, data.length);
        byte[] digest = new byte[hash.getDigestSize()];
        hash.doFinal(digest, 0);
        return digest;
    }
}
