package cn.gmkit.sm9;

import java.util.Arrays;

/**
 * SM9 运行时分派中心：持有当前激活的 {@link SM9Backend}（JNI / Panama FFM / 零警告 Pure-Java），
 * 并统一负责口令缓冲区清零与错误诊断。
 */
final class SM9Dispatcher {

    static final int SM9_MAX_PLAINTEXT_SIZE = 255;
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
        BACKEND = SM9RuntimeSelector.select(platformError);
    }

    private SM9Dispatcher() {
    }

    static boolean isAvailable() {
        return BACKEND.isAvailable();
    }

    static boolean isNativeBackend() {
        return BACKEND.isNative();
    }

    static String version() {
        return BACKEND.version();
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
