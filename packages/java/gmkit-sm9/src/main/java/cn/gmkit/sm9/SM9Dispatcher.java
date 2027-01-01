package cn.gmkit.sm9;

import java.util.Arrays;

/**
 * SM9 运行时分派中心：持有当前激活的 {@link SM9Backend}（JNI / Panama FFM / 零警告 Pure-Java），
 * 并统一负责口令缓冲区清零与错误诊断。
 */
final class SM9Dispatcher {

    /** 对齐 GmSSL SM9_MAX_PLAINTEXT_SIZE：单次 IBE 加密允许的最大明文字节数（255B）。 */
    static final int SM9_MAX_PLAINTEXT_SIZE = 255;
    /** 对齐 GmSSL SM9_MAX_CIPHERTEXT_SIZE：255B 明文对应的 ASN.1 DER 密文最大编码字节数（367B）。 */
    static final int SM9_MAX_CIPHERTEXT_SIZE = 367;

    private static final SM9Backend BACKEND;
    private static final String PLATFORM;

    static {
        SecurityException platformError = null;
        String platform;
        try {
            platform = SM9NativeLoader.detectPlatform();
        } catch (SM9UnsupportedPlatformException ex) {
            platform = "unsupported";
        } catch (SecurityException ex) {
            platform = "unsupported";
            platformError = ex;
        }
        PLATFORM = platform;
        SM9Backend selected = SM9RuntimeSelector.select(platformError);
        try {
            if (selected.isAvailable() && Boolean.getBoolean("gmkit.sm9.requireAbiv2")
                    && selected.capabilityLevel() < 2) {
                selected = unavailableBackend(selected.unavailableVersion(), new SM9Exception("SM9 v2 required"), null);
            }
        } catch (SecurityException ex) {
            selected = unavailableBackend(selected.unavailableVersion(), ex, null);
        }
        BACKEND = selected;
    }

    private SM9Dispatcher() {
    }

    static SM9Backend javaBackend() {
        try {
            // BC 1.86 已有 SM9Curve 和生成元，但缺少 1.87 的 g1FromUncompressed 等方法。
            // 用公开生成元走一次实际解码，避免因依赖降级而在首次业务调用才抛 NoSuchMethodError。
            SM9PureMath.G1Point generator = SM9PureMath.G1Point.fromOctets(SM9PureMath.P1.toUncompressedOctets());
            if (!SM9PureMath.P1.equalsAffine(generator) || SM9PureMath.P2.isInfinity()) {
                throw new SM9Exception("Invalid BC SM9 generator");
            }
            return new SM9PureBackend();
        } catch (LinkageError ex) {
            return unavailableBackend(SM9PureBackend.VERSION,
                new SM9Exception("SM9 Java backend requires bcprov-jdk18on with the BC 1.87 SM9 API: "
                    + ex.getMessage(), ex), null);
        } catch (SecurityException | SM9Exception ex) {
            return unavailableBackend(SM9PureBackend.VERSION, ex, null);
        }
    }

    static SM9Backend backend() { return BACKEND; }

    static boolean isAvailable() {
        return BACKEND.isAvailable();
    }

    static String version() {
        return BACKEND.version();
    }

    static SM9Backend unavailableBackend(String reportedVersion, Throwable rootError, Throwable platformError) {
        if (platformError != null && rootError != null && platformError != rootError) {
            rootError.addSuppressed(platformError);
        }
        return new UnavailableBackend(
            reportedVersion != null ? reportedVersion : SM9JniBackend.VERSION,
            rootError != null ? rootError : platformError);
    }

    private static final class UnavailableBackend implements SM9Backend {
        private final String reportedVersion;
        private final Throwable rootError;

        UnavailableBackend(String reportedVersion, Throwable rootError) {
            this.reportedVersion = reportedVersion;
            this.rootError = rootError;
        }

        @Override public String version() { return reportedVersion; }
        @Override public boolean isAvailable() { return false; }
        @Override public boolean isNative() { return false; }
        @Override public Throwable loadError() { return rootError; }
        @Override public long signMasterKeyGenerate() { return 0L; }
        @Override public void signMasterKeyFree(long masterKey) {}
        @Override public int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) { return 0; }
        @Override public long signMasterPublicKeyFromPem(byte[] fileUtf8) { return 0L; }
        @Override public long signMasterKeyExtractKey(long masterKey, byte[] idUtf8) { return 0L; }
        @Override public void signKeyFree(long signKey) {}
        @Override public int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public long signCtxNew() { return 0L; }
        @Override public void signCtxFree(long ctx) {}
        @Override public int signInit(long ctx) { return 0; }
        @Override public int signUpdate(long ctx, byte[] data, int offset, int length) { return 0; }
        @Override public byte[] signFinish(long ctx, long signKey) { return null; }
        @Override public int verifyInit(long ctx) { return 0; }
        @Override public int verifyUpdate(long ctx, byte[] data, int offset, int length) { return 0; }
        @Override public int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8) { return 0; }
        @Override public long encMasterKeyGenerate() { return 0L; }
        @Override public void encMasterKeyFree(long masterKey) {}
        @Override public int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) { return 0; }
        @Override public long encMasterPublicKeyFromPem(byte[] fileUtf8) { return 0L; }
        @Override public long encMasterKeyExtractKey(long masterKey, byte[] idUtf8) { return 0L; }
        @Override public void encKeyFree(long encKey) {}
        @Override public int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext) { return null; }
        @Override public byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext) { return null; }
    }

    static String platform() {
        return PLATFORM;
    }

    static Throwable loadError() {
        return BACKEND.loadError();
    }

    static String loadErrorMessage() {
        Throwable error = BACKEND.loadError();
        return error == null ? null : SM9Messages.nativeUnavailable(error);
    }

    static void requireAvailable() {
        if (!BACKEND.isAvailable()) {
            Throwable err = BACKEND.loadError();
            throw new SM9UnsupportedPlatformException(SM9Messages.nativeUnavailable(err), err);
        }
    }

    static long sm9SignMasterKeyGenerate() {
        return BACKEND.signMasterKeyGenerate();
    }

    static void sm9SignMasterKeyFree(long masterKey) {
        BACKEND.signMasterKeyFree(masterKey);
    }

    static int sm9SignMasterKeyInfoEncryptToPem(long masterKey, String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.signMasterKeyInfoEncryptToPem(masterKey, passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static long sm9SignMasterKeyInfoDecryptFromPem(String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.signMasterKeyInfoDecryptFromPem(passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static int sm9SignMasterPublicKeyToPem(long masterKey, String file) {
        return BACKEND.signMasterPublicKeyToPem(masterKey, SM9Checks.utf8CString(file, "file"));
    }

    static long sm9SignMasterPublicKeyFromPem(String file) {
        return BACKEND.signMasterPublicKeyFromPem(SM9Checks.utf8CString(file, "file"));
    }

    static long sm9SignMasterKeyExtractKey(long masterKey, byte[] id) {
        return BACKEND.signMasterKeyExtractKey(masterKey, id);
    }

    static void sm9SignKeyFree(long signKey) {
        BACKEND.signKeyFree(signKey);
    }

    static int sm9SignKeyInfoEncryptToPem(long signKey, String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.signKeyInfoEncryptToPem(signKey, passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static long sm9SignKeyInfoDecryptFromPem(String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.signKeyInfoDecryptFromPem(passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static long sm9SignCtxNew() {
        return BACKEND.signCtxNew();
    }

    static void sm9SignCtxFree(long ctx) {
        BACKEND.signCtxFree(ctx);
    }

    static int sm9SignInit(long ctx) {
        return BACKEND.signInit(ctx);
    }

    static int sm9SignUpdate(long ctx, byte[] data, int offset, int length) {
        return BACKEND.signUpdate(ctx, data, offset, length);
    }

    static byte[] sm9SignFinish(long ctx, long signKey) {
        return BACKEND.signFinish(ctx, signKey);
    }

    static int sm9VerifyInit(long ctx) {
        return BACKEND.verifyInit(ctx);
    }

    static int sm9VerifyUpdate(long ctx, byte[] data, int offset, int length) {
        return BACKEND.verifyUpdate(ctx, data, offset, length);
    }

    static int sm9VerifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] id) {
        return BACKEND.verifyFinish(ctx, signature, masterPublicKey, id);
    }

    static long sm9EncMasterKeyGenerate() {
        return BACKEND.encMasterKeyGenerate();
    }

    static void sm9EncMasterKeyFree(long masterKey) {
        BACKEND.encMasterKeyFree(masterKey);
    }

    static int sm9EncMasterKeyInfoEncryptToPem(long masterKey, String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.encMasterKeyInfoEncryptToPem(masterKey, passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static long sm9EncMasterKeyInfoDecryptFromPem(String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.encMasterKeyInfoDecryptFromPem(passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static int sm9EncMasterPublicKeyToPem(long masterKey, String file) {
        return BACKEND.encMasterPublicKeyToPem(masterKey, SM9Checks.utf8CString(file, "file"));
    }

    static long sm9EncMasterPublicKeyFromPem(String file) {
        return BACKEND.encMasterPublicKeyFromPem(SM9Checks.utf8CString(file, "file"));
    }

    static long sm9EncMasterKeyExtractKey(long masterKey, byte[] id) {
        return BACKEND.encMasterKeyExtractKey(masterKey, id);
    }

    static void sm9EncKeyFree(long encKey) {
        BACKEND.encKeyFree(encKey);
    }

    static int sm9EncKeyInfoEncryptToPem(long encKey, String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.encKeyInfoEncryptToPem(encKey, passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static long sm9EncKeyInfoDecryptFromPem(String pass, String file) {
        byte[] passBytes = SM9Checks.utf8CString(pass, "password");
        byte[] fileBytes = SM9Checks.utf8CString(file, "file");
        try {
            return BACKEND.encKeyInfoDecryptFromPem(passBytes, fileBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    static byte[] sm9Encrypt(long masterPublicKey, byte[] id, byte[] plaintext) {
        return BACKEND.encrypt(masterPublicKey, id, plaintext);
    }

    static byte[] sm9Decrypt(long encKey, byte[] id, byte[] ciphertext) {
        return BACKEND.decrypt(encKey, id, ciphertext);
    }
}
