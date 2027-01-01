package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9Der.DerReader;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.engines.SM4Engine;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.util.Pack;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * 使用 BC 轻量 API 实现 SM9 对称密码操作，保留 GMKit 的 KDF 输入顺序和 GmSSL 兼容 DER/PEM 格式。
 */
final class SM9PurePrimitives {

    /** OID 1.2.840.113549.1.5.13 (id-PBES2) */
    static final byte[] OID_PBES2 = new byte[]{
        0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x05, 0x0d
    };

    /** OID 1.2.840.113549.1.5.12 (id-PBKDF2) */
    static final byte[] OID_PBKDF2 = new byte[]{
        0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x05, 0x0c
    };

    /** OID 1.2.156.10197.1.401.2 (hmacWithSM3) */
    static final byte[] OID_HMAC_SM3 = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x83, 0x11, 0x02
    };

    /** OID 1.2.156.10197.1.104.2 (sm4-cbc) */
    static final byte[] OID_SM4_CBC = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, 0x68, 0x02
    };

    /** OID 1.2.156.10197.1.302 (sm9) */
    static final byte[] OID_SM9 = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x82, 0x2e
    };

    /** OID 1.2.156.10197.1.302.1 (sm9sign) */
    static final byte[] OID_SM9_SIGN = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x82, 0x2e, 0x01
    };

    /** OID 1.2.156.10197.1.302.3 (sm9encrypt) */
    static final byte[] OID_SM9_ENCRYPT = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x82, 0x2e, 0x03
    };

    static final String PEM_SIGN_MASTER_KEY = "ENCRYPTED SM9 SIGN MASTER KEY";
    static final String PEM_SIGN_MASTER_PUBLIC_KEY = "SM9 SIGN MASTER PUBLIC KEY";
    static final String PEM_SIGN_PRIVATE_KEY = "ENCRYPTED SM9 SIGN PRIVATE KEY";
    static final String PEM_ENC_MASTER_KEY = "ENCRYPTED SM9 ENC MASTER KEY";
    static final String PEM_ENC_MASTER_PUBLIC_KEY = "SM9 ENC MASTER PUBLIC KEY";
    static final String PEM_ENC_PRIVATE_KEY = "ENCRYPTED SM9 ENC PRIVATE KEY";

    private static final int PBKDF2_DEFAULT_ITERATIONS = 65536;
    /** PBKDF2 迭代上限（1,000,000 次，防止恶意构造超大迭代参数导致单请求 CPU / 虚拟线程载体阻塞）。 */
    private static final int PBKDF2_MAX_ITERATIONS = 1_000_000;
    /** 对齐 GmSSL SM9_MAX_ENCED_PRIVATE_KEY_INFO_SIZE，限制密文区字节上限。 */
    private static final int MAX_ENCRYPTED_PRIVATE_KEY_INFO_BYTES = 512;
    /** 对齐 GmSSL SM9_MAX_PRIVATE_KEY_SIZE（含主密钥标量或 G2 私钥 + 主公钥的 DER 序列上限）。 */
    private static final int MAX_INNER_PRIVATE_KEY_BYTES = 204;
    /** PEM 文本文件最大允许读取字节数（写入读入前先通过 Files.size 拦截超大文件防 OOM）。 */
    private static final long MAX_PEM_FILE_BYTES = 16384L;

    private SM9PurePrimitives() {
    }

    static byte[] hmacSm3(byte[] key, int keyOff, int keyLen, byte[] data, int dataOff, int dataLen) {
        HMac mac = new HMac(new SM3Digest());
        KeyParameter parameter = new KeyParameter(key, keyOff, keyLen);
        try {
            mac.init(parameter);
            mac.update(data, dataOff, dataLen);
            byte[] tag = new byte[mac.getMacSize()];
            mac.doFinal(tag, 0);
            return tag;
        } finally {
            Arrays.fill(parameter.getKey(), (byte) 0);
        }
    }

    static byte[] pbkdf2HmacSm3(byte[] password, byte[] salt, int iterations, int dkLen) {
        if (iterations < 1 || iterations > PBKDF2_MAX_ITERATIONS || dkLen < 1) {
            throw new IllegalArgumentException("Invalid PBKDF2 parameters");
        }
        // 口令已由门面编码为 UTF-8，直接使用原始字节，避免 PBE 字符转换差异。
        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(new SM3Digest());
        generator.init(password, salt, iterations);
        KeyParameter key = (KeyParameter) generator.generateDerivedParameters(Math.multiplyExact(dkLen, 8));
        return key.getKey(); // 调用方在 finally 中清零
    }

    static byte[] sm3Kdf(byte[] xy, byte[] w, byte[] id, int len) {
        return sm3Kdf(len, xy, w, id);
    }

    static byte[] sm3Kdf(int len, byte[]... parts) {
        byte[] out = new byte[len];
        byte[] ct = new byte[4];
        byte[] digest = new byte[32];
        SM3Digest base = new SM3Digest();
        SM3Digest round = new SM3Digest();
        try {
            for (byte[] part : parts) {
                base.update(part, 0, part.length);
            }
            for (int pos = 0, i = 1; pos < len; pos += 32, i++) {
                Pack.intToBigEndian(i, ct, 0);
                round.reset(base);
                round.update(ct, 0, 4);
                round.doFinal(digest, 0);
                System.arraycopy(digest, 0, out, pos, Math.min(32, len - pos));
            }
            return out;
        } finally {
            Arrays.fill(digest, (byte) 0);
            base.reset();
            round.reset();
        }
    }

    static byte[] sm3(byte[]... parts) {
        SM3Digest state = new SM3Digest();
        for (byte[] part : parts) {
            state.update(part, 0, part.length);
        }
        return finishSm3(state);
    }

    static byte[] finishSm3(SM3Digest state) {
        byte[] digest = new byte[state.getDigestSize()];
        state.doFinal(digest, 0);
        return digest;
    }

    private static PaddedBufferedBlockCipher sm4(boolean encrypt, byte[] key, byte[] iv) {
        BlockCipher engine = new SM4Engine();
        if (iv != null) {
            engine = CBCBlockCipher.newInstance(engine);
        }
        PaddedBufferedBlockCipher cipher = new PaddedBufferedBlockCipher(engine);
        // IBE 的派生密钥可能包含 K2，SM4 只使用前 16 字节。
        KeyParameter k1 = new KeyParameter(key, 0, 16);
        try {
            cipher.init(encrypt, iv == null ? k1 : new ParametersWithIV(k1, iv));
            return cipher;
        } finally {
            Arrays.fill(k1.getKey(), (byte) 0);
        }
    }

    static byte[] sm4EncryptPkcs7(byte[] key, byte[] iv, byte[] plain, boolean prefixIv) {
        PaddedBufferedBlockCipher cipher = sm4(true, key, iv);
        int start = prefixIv ? 16 : 0;
        byte[] out = new byte[Math.addExact(start, cipher.getOutputSize(plain.length))];
        if (prefixIv) {
            System.arraycopy(iv, 0, out, 0, start);
        }
        try {
            int written = cipher.processBytes(plain, 0, plain.length, out, start);
            cipher.doFinal(out, start + written);
            return out;
        } catch (InvalidCipherTextException ex) {
            throw new SM9Exception("SM4 encryption failed", ex);
        }
    }

    static byte[] sm4DecryptPkcs7(byte[] key, byte[] iv, byte[] cipher, int start) {
        if (cipher == null || start < 0 || cipher.length <= start || (cipher.length - start) % 16 != 0) {
            return null;
        }
        PaddedBufferedBlockCipher decryptor = sm4(false, key, iv);
        byte[] plain = new byte[cipher.length - start];
        try {
            int written = decryptor.processBytes(cipher, start, plain.length, plain, 0);
            written += decryptor.doFinal(plain, written);
            return Arrays.copyOf(plain, written);
        } catch (InvalidCipherTextException ex) {
            return null;
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    // -----------------------------------------------------------------
    // 严格 ASN.1 DER 读写与 PKCS#8 PBES2 / PEM 编解码
    // -----------------------------------------------------------------

    static byte[] derTlv(int tag, byte[] content) {
        return SM9Der.derTlv(tag, content);
    }

    static byte[] derSeq(byte[]... elements) {
        return SM9Der.derSeq(elements);
    }

    static byte[] derOid(byte[] oidBytes) {
        return SM9Der.derOid(oidBytes);
    }

    static byte[] derOctetString(byte[] octets) {
        return SM9Der.derOctetString(octets);
    }

    static byte[] derBitOctets(byte[] octets) {
        return SM9Der.derBitOctets(octets);
    }

    static byte[] derSmallInt(int value) {
        return SM9Der.derSmallInt(value);
    }

    static byte[] derUnsignedInteger(byte[] unsignedBigEndian) {
        return SM9Der.derUnsignedInteger(unsignedBigEndian);
    }

    static byte[] encryptPkcs8ToDer(
        byte[] algOid,
        byte[] paramOidOrNull,
        byte[] innerPrivateKeyDer,
        byte[] passUtf8,
        SecureRandom random
    ) {
        byte[] algSeq = paramOidOrNull != null
            ? derSeq(derOid(algOid), derOid(paramOidOrNull))
            : derSeq(derOid(algOid));
        byte[] wrappedInner = derOctetString(innerPrivateKeyDer);
        byte[] privateKeyInfo;
        try {
            privateKeyInfo = derSeq(derSmallInt(0), algSeq, wrappedInner);
        } finally {
            Arrays.fill(wrappedInner, (byte) 0);
        }

        byte[] key = null;
        try {
            byte[] salt = new byte[16];
            byte[] iv = new byte[16];
            random.nextBytes(salt);
            random.nextBytes(iv);
            key = pbkdf2HmacSm3(passUtf8, salt, PBKDF2_DEFAULT_ITERATIONS, 16);
            byte[] encryptedData = sm4EncryptPkcs7(key, iv, privateKeyInfo, false);
            byte[] pbkdf2Params = derSeq(
                derOctetString(salt),
                derSmallInt(PBKDF2_DEFAULT_ITERATIONS),
                derSmallInt(16),
                derSeq(derOid(OID_HMAC_SM3)));
            byte[] kdfAlg = derSeq(derOid(OID_PBKDF2), pbkdf2Params);
            byte[] encAlg = derSeq(derOid(OID_SM4_CBC), derOctetString(iv));
            byte[] pbes2Params = derSeq(kdfAlg, encAlg);
            byte[] pbes2Alg = derSeq(derOid(OID_PBES2), pbes2Params);
            return derSeq(pbes2Alg, derOctetString(encryptedData));
        } finally {
            Arrays.fill(privateKeyInfo, (byte) 0);
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
        }
    }

    static byte[] decryptPkcs8FromDer(
        byte[] encryptedPkcs8Der,
        byte[] passUtf8,
        byte[] expectedAlgOid,
        byte[] expectedParamOidOrNull
    ) {
        byte[] key = null;
        byte[] plainInfo = null;
        try {
            DerReader top = new DerReader(encryptedPkcs8Der, 0, encryptedPkcs8Der.length);
            DerReader epki = top.readSequence();
            if (!top.isAtEnd()) {
                return null;
            }
            DerReader pbes2Alg = epki.readSequence();
            byte[] encryptedData = epki.readOctetString();
            if (!epki.isAtEnd() || encryptedData.length == 0 || (encryptedData.length % 16) != 0
                || encryptedData.length > MAX_ENCRYPTED_PRIVATE_KEY_INFO_BYTES) {
                return null;
            }

            if (!Arrays.equals(pbes2Alg.readOid(), OID_PBES2)) {
                return null;
            }
            DerReader pbes2Params = pbes2Alg.readSequence();
            if (!pbes2Alg.isAtEnd()) {
                return null;
            }

            DerReader kdfAlg = pbes2Params.readSequence();
            DerReader encAlg = pbes2Params.readSequence();
            if (!pbes2Params.isAtEnd()) {
                return null;
            }

            if (!Arrays.equals(kdfAlg.readOid(), OID_PBKDF2)) {
                return null;
            }
            DerReader pbkdf2Params = kdfAlg.readSequence();
            if (!kdfAlg.isAtEnd()) {
                return null;
            }
            byte[] salt = pbkdf2Params.readOctetString();
            int iter = pbkdf2Params.readSmallInt();
            if (salt.length == 0 || iter <= 0 || iter > PBKDF2_MAX_ITERATIONS) {
                return null;
            }
            if (pbkdf2Params.peekTag() == 0x02) {
                int keyLen = pbkdf2Params.readSmallInt();
                if (keyLen != 16) {
                    return null;
                }
            }
            if (pbkdf2Params.peekTag() == 0x30) {
                DerReader prfSeq = pbkdf2Params.readSequence();
                byte[] prfOid = prfSeq.readOid();
                if (!prfSeq.isAtEnd()) {
                    // 兼容 RFC 8018 标准 AlgorithmIdentifier 显式携带 ASN.1 NULL (05 00) 参数的编码。
                    prfSeq.readNull();
                }
                if (!prfSeq.isAtEnd() || !Arrays.equals(prfOid, OID_HMAC_SM3)) {
                    return null;
                }
            }
            if (!pbkdf2Params.isAtEnd()) {
                return null;
            }

            if (!Arrays.equals(encAlg.readOid(), OID_SM4_CBC)) {
                return null;
            }
            byte[] iv = encAlg.readOctetString();
            if (!encAlg.isAtEnd() || iv.length != 16) {
                return null;
            }

            key = pbkdf2HmacSm3(passUtf8, salt, iter, 16);
            plainInfo = sm4DecryptPkcs7(key, iv, encryptedData, 0);
            if (plainInfo == null) {
                return null;
            }

            DerReader infoOuter = new DerReader(plainInfo, 0, plainInfo.length);
            DerReader pki = infoOuter.readSequence();
            if (!infoOuter.isAtEnd() || pki.readSmallInt() != 0) {
                return null;
            }
            DerReader algSeq = pki.readSequence();
            if (!Arrays.equals(algSeq.readOid(), expectedAlgOid)) {
                return null;
            }
            if (expectedParamOidOrNull != null) {
                if (algSeq.isAtEnd() || !Arrays.equals(algSeq.readOid(), expectedParamOidOrNull)) {
                    return null;
                }
            }
            if (!algSeq.isAtEnd()) {
                return null;
            }
            byte[] innerKey = pki.readOctetString();
            if (!pki.isAtEnd() || innerKey.length == 0 || innerKey.length > MAX_INNER_PRIVATE_KEY_BYTES) {
                Arrays.fill(innerKey, (byte) 0);
                return null;
            }
            return innerKey;
        } catch (IOException | RuntimeException ex) {
            return null;
        } finally {
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (plainInfo != null) {
                Arrays.fill(plainInfo, (byte) 0);
            }
        }
    }

    static Path toCheckedPath(byte[] fileUtf8) {
        if (fileUtf8 == null || fileUtf8.length == 0) {
            return null;
        }
        for (byte b : fileUtf8) {
            if (b == 0) {
                return null;
            }
        }
        try {
            return Paths.get(new String(fileUtf8, StandardCharsets.UTF_8));
        } catch (RuntimeException ex) {
            return null;
        }
    }

    static boolean checkPasswordBytes(byte[] passUtf8) {
        if (passUtf8 == null || passUtf8.length == 0) {
            return false;
        }
        for (byte b : passUtf8) {
            if (b == 0) {
                return false;
            }
        }
        return true;
    }

    static byte[] encodePem(String label, byte[] der) {
        if (der == null) {
            return null;
        }
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder(b64.length() + 96);
        sb.append("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END ").append(label).append("-----\n");
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    static int writePemFile(byte[] fileUtf8, String label, byte[] der, boolean privateWrite) {
        return writePemFile(fileUtf8, encodePem(label, der), privateWrite);
    }

    static int writePemFile(byte[] fileUtf8, byte[] pemBytes, boolean privateWrite) {
        Path path = toCheckedPath(fileUtf8);
        if (path == null || pemBytes == null || pemBytes.length == 0 || pemBytes.length > MAX_PEM_FILE_BYTES) {
            return 0;
        }
        try {
            try {
                if (!Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
                        .isRegularFile()) {
                    return 0;
                }
            } catch (NoSuchFileException absent) {
                // A new destination is allowed. Neither path below follows a final symlink.
            }
            if (privateWrite) {
                writePrivateOwnerOnlyFile(path.toAbsolutePath(), pemBytes);
            } else {
                // Preserve the permissions of existing files, including writable
                // file mounts. New public files use ordinary creation permissions.
                try (FileChannel out = FileChannel.open(path, StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                    out.truncate(0);
                    writeFully(out, pemBytes);
                }
            }
            return 1;
        } catch (IOException | RuntimeException ex) {
            return 0;
        }
    }

    private static void writeFully(FileChannel out, byte[] bytes) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(bytes);
        while (buf.hasRemaining()) {
            out.write(buf);
        }
        out.force(true);
    }

    // On ACL filesystems, deny access at creation. The new file owner can
    // grant itself access without relying on a user-supplied account name.
    private static final class EmptyAcl implements FileAttribute<List<AclEntry>> {
        @Override public String name() { return "acl:acl"; }
        @Override public List<AclEntry> value() { return Collections.emptyList(); }
    }

    private static void restrictAcl(Path temporary) throws IOException {
        AclFileAttributeView view = Files.getFileAttributeView(
            temporary, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new IOException("Owner-only ACLs unavailable");
        }
        UserPrincipal owner = view.getOwner();
        AclEntry entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
            .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build();
        view.setAcl(Collections.singletonList(entry));
        List<AclEntry> acl = view.getAcl();
        if (acl.size() != 1 || acl.get(0).type() != AclEntryType.ALLOW
                || !owner.equals(acl.get(0).principal())) {
            throw new IOException("Failed to restrict private PEM to its owner");
        }
    }

    private static void writePrivateOwnerOnlyFile(Path path, byte[] bytes) throws IOException {
        Path dir = path.getParent();
        boolean posix = Files.getFileStore(dir).supportsFileAttributeView(PosixFileAttributeView.class);
        Set<PosixFilePermission> permissions = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
        FileAttribute<?> initial = posix ? PosixFilePermissions.asFileAttribute(permissions) : new EmptyAcl();
        Path temporary = Files.createTempFile(dir, ".gmkit-", ".tmp", initial);
        boolean moved = false;
        try {
            if (posix) {
                Files.getFileAttributeView(temporary, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                    .setPermissions(permissions);
            } else {
                restrictAcl(temporary);
            }
            try (FileChannel out = FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                writeFully(out, bytes);
            }
            // Never truncate a private destination in place or fall back to
            // writing without owner-only permissions.
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            moved = true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(temporary);
            }
        }
    }

    static byte[] readPemFile(byte[] fileUtf8) {
        Path path = toCheckedPath(fileUtf8);
        if (path == null || !Files.isRegularFile(path)) {
            return null;
        }
        try {
            if (Files.size(path) > MAX_PEM_FILE_BYTES) {
                return null;
            }
            return Files.readAllBytes(path);
        } catch (IOException | IllegalArgumentException ex) {
            return null;
        }
    }

    static byte[] decodePem(byte[] raw, String label, int maxDerLength) {
        if (raw == null || raw.length == 0 || raw.length > MAX_PEM_FILE_BYTES) {
            return null;
        }
        try {
            for (byte b : raw) {
                int v = b & 0xff;
                if (v != '\r' && v != '\n' && v != '\t' && (v < 0x20 || v > 0x7e)) {
                    return null;
                }
            }
            String text = new String(raw, StandardCharsets.US_ASCII).trim();
            String begin = "-----BEGIN " + label + "-----";
            String end = "-----END " + label + "-----";
            if (!text.startsWith(begin) || !text.endsWith(end)) {
                return null;
            }
            String base64Body = text.substring(begin.length(), text.length() - end.length());
            StringBuilder compactB64 = new StringBuilder(base64Body.length());
            for (int i = 0; i < base64Body.length(); i++) {
                char ch = base64Body.charAt(i);
                if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') {
                    continue;
                }
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=') {
                    compactB64.append(ch);
                } else {
                    return null;
                }
            }
            if (compactB64.length() == 0) {
                return null;
            }
            byte[] decoded = Base64.getDecoder().decode(compactB64.toString());
            return decoded.length > 0 && decoded.length <= maxDerLength
                && Base64.getEncoder().encodeToString(decoded).contentEquals(compactB64) ? decoded : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
