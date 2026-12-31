package cn.gmkit.sm9;

/**
 * SM9 JNI 原生符号宿主类（保留 {@code Java_cn_gmkit_sm9_SM9NativeBridge_*} 全部原始 JNI 符号名以保证向后二进制兼容）。
 * <p>
 * 动态库加载已交由 {@link SM9JniBackend} 按运行时策略按需执行，本类的静态初始化不再无条件调用
 * {@code System.loadLibrary}，从而在 JDK 22/24/25+ 下走 FFM 或纯 Java 后端时避免触发受限方法告警。
 */
final class SM9NativeBridge {

    static final int SM9_MAX_PLAINTEXT_SIZE = SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE;
    static final int SM9_MAX_CIPHERTEXT_SIZE = SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE;

    private SM9NativeBridge() {
    }

    static boolean isAvailable() {
        return SM9Dispatcher.isAvailable();
    }

    static String platform() {
        return SM9Dispatcher.platform();
    }

    static Throwable loadError() {
        return SM9Dispatcher.loadError();
    }

    static String loadErrorMessage() {
        return SM9Dispatcher.loadErrorMessage();
    }

    static void requireAvailable() {
        SM9Dispatcher.requireAvailable();
    }

    static native long sm9SignMasterKeyGenerate();

    static native void sm9SignMasterKeyFree(long masterKey);

    static int sm9SignMasterKeyInfoEncryptToPemRaw(long masterKey, byte[] pass, byte[] file) {
        return sm9SignMasterKeyInfoEncryptToPem0(masterKey, pass, file);
    }

    private static native int sm9SignMasterKeyInfoEncryptToPem0(long masterKey, byte[] pass, byte[] file);

    static long sm9SignMasterKeyInfoDecryptFromPemRaw(byte[] pass, byte[] file) {
        return sm9SignMasterKeyInfoDecryptFromPem0(pass, file);
    }

    private static native long sm9SignMasterKeyInfoDecryptFromPem0(byte[] pass, byte[] file);

    static int sm9SignMasterPublicKeyToPemRaw(long masterKey, byte[] file) {
        return sm9SignMasterPublicKeyToPem0(masterKey, file);
    }

    private static native int sm9SignMasterPublicKeyToPem0(long masterKey, byte[] file);

    static long sm9SignMasterPublicKeyFromPemRaw(byte[] file) {
        return sm9SignMasterPublicKeyFromPem0(file);
    }

    private static native long sm9SignMasterPublicKeyFromPem0(byte[] file);

    static native long sm9SignMasterKeyExtractKey(long masterKey, byte[] id);

    static native void sm9SignKeyFree(long signKey);

    static int sm9SignKeyInfoEncryptToPemRaw(long signKey, byte[] pass, byte[] file) {
        return sm9SignKeyInfoEncryptToPem0(signKey, pass, file);
    }

    private static native int sm9SignKeyInfoEncryptToPem0(long signKey, byte[] pass, byte[] file);

    static long sm9SignKeyInfoDecryptFromPemRaw(byte[] pass, byte[] file) {
        return sm9SignKeyInfoDecryptFromPem0(pass, file);
    }

    private static native long sm9SignKeyInfoDecryptFromPem0(byte[] pass, byte[] file);

    static native long sm9SignCtxNew();

    static native void sm9SignCtxFree(long ctx);

    static native int sm9SignInit(long ctx);

    static native int sm9SignUpdate(long ctx, byte[] data, int offset, int length);

    static native byte[] sm9SignFinish(long ctx, long signKey);

    static native int sm9VerifyInit(long ctx);

    static native int sm9VerifyUpdate(long ctx, byte[] data, int offset, int length);

    static native int sm9VerifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] id);

    static native long sm9EncMasterKeyGenerate();

    static native void sm9EncMasterKeyFree(long masterKey);

    static int sm9EncMasterKeyInfoEncryptToPemRaw(long masterKey, byte[] pass, byte[] file) {
        return sm9EncMasterKeyInfoEncryptToPem0(masterKey, pass, file);
    }

    private static native int sm9EncMasterKeyInfoEncryptToPem0(long masterKey, byte[] pass, byte[] file);

    static long sm9EncMasterKeyInfoDecryptFromPemRaw(byte[] pass, byte[] file) {
        return sm9EncMasterKeyInfoDecryptFromPem0(pass, file);
    }

    private static native long sm9EncMasterKeyInfoDecryptFromPem0(byte[] pass, byte[] file);

    static int sm9EncMasterPublicKeyToPemRaw(long masterKey, byte[] file) {
        return sm9EncMasterPublicKeyToPem0(masterKey, file);
    }

    private static native int sm9EncMasterPublicKeyToPem0(long masterKey, byte[] file);

    static long sm9EncMasterPublicKeyFromPemRaw(byte[] file) {
        return sm9EncMasterPublicKeyFromPem0(file);
    }

    private static native long sm9EncMasterPublicKeyFromPem0(byte[] file);

    static native long sm9EncMasterKeyExtractKey(long masterKey, byte[] id);

    static native void sm9EncKeyFree(long encKey);

    static int sm9EncKeyInfoEncryptToPemRaw(long encKey, byte[] pass, byte[] file) {
        return sm9EncKeyInfoEncryptToPem0(encKey, pass, file);
    }

    private static native int sm9EncKeyInfoEncryptToPem0(long encKey, byte[] pass, byte[] file);

    static long sm9EncKeyInfoDecryptFromPemRaw(byte[] pass, byte[] file) {
        return sm9EncKeyInfoDecryptFromPem0(pass, file);
    }

    private static native long sm9EncKeyInfoDecryptFromPem0(byte[] pass, byte[] file);

    static native byte[] sm9Encrypt(long masterPublicKey, byte[] id, byte[] plaintext);

    static native byte[] sm9Decrypt(long encKey, byte[] id, byte[] ciphertext);
}
