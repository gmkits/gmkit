package cn.gmkit.sm9;

/**
 * JDK 8~21 JNI 后端实现，调用 {@link SM9NativeBridge} 中的 JNI {@code native} 方法。
 */
final class SM9JniBackend implements SM9Backend {

    static final String VERSION = "GmKit SM9 JNI (GmSSL 3.1.1)";

    private final boolean available;
    private final Throwable loadError;

    SM9JniBackend(Throwable platformError) {
        Throwable err = null;
        boolean ok;
        try {
            SM9NativeLoader.load();
            ok = true;
        } catch (SM9Exception | SecurityException ex) {
            ok = false;
            err = ex;
            if (platformError != null && platformError != ex) {
                err.addSuppressed(platformError);
            }
        }
        this.available = ok;
        this.loadError = err;
    }

    @Override
    public String version() {
        return VERSION;
    }

    @Override
    public boolean isAvailable() {
        return available;
    }

    @Override
    public boolean isNative() {
        return true;
    }

    @Override
    public Throwable loadError() {
        return loadError;
    }

    @Override
    public long signMasterKeyGenerate() {
        return SM9NativeBridge.sm9SignMasterKeyGenerate();
    }

    @Override
    public void signMasterKeyFree(long masterKey) {
        SM9NativeBridge.sm9SignMasterKeyFree(masterKey);
    }

    @Override
    public int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9SignMasterKeyInfoEncryptToPemRaw(masterKey, passUtf8, fileUtf8);
    }

    @Override
    public long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9SignMasterKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
    }

    @Override
    public int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        return SM9NativeBridge.sm9SignMasterPublicKeyToPemRaw(masterKey, fileUtf8);
    }

    @Override
    public long signMasterPublicKeyFromPem(byte[] fileUtf8) {
        return SM9NativeBridge.sm9SignMasterPublicKeyFromPemRaw(fileUtf8);
    }

    @Override
    public long signMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        return SM9NativeBridge.sm9SignMasterKeyExtractKey(masterKey, idUtf8);
    }

    @Override
    public void signKeyFree(long signKey) {
        SM9NativeBridge.sm9SignKeyFree(signKey);
    }

    @Override
    public int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9SignKeyInfoEncryptToPemRaw(signKey, passUtf8, fileUtf8);
    }

    @Override
    public long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9SignKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
    }

    @Override
    public long signCtxNew() {
        return SM9NativeBridge.sm9SignCtxNew();
    }

    @Override
    public void signCtxFree(long ctx) {
        SM9NativeBridge.sm9SignCtxFree(ctx);
    }

    @Override
    public int signInit(long ctx) {
        return SM9NativeBridge.sm9SignInit(ctx);
    }

    @Override
    public int signUpdate(long ctx, byte[] data, int offset, int length) {
        return SM9NativeBridge.sm9SignUpdate(ctx, data, offset, length);
    }

    @Override
    public byte[] signFinish(long ctx, long signKey) {
        return SM9NativeBridge.sm9SignFinish(ctx, signKey);
    }

    @Override
    public int verifyInit(long ctx) {
        return SM9NativeBridge.sm9VerifyInit(ctx);
    }

    @Override
    public int verifyUpdate(long ctx, byte[] data, int offset, int length) {
        return SM9NativeBridge.sm9VerifyUpdate(ctx, data, offset, length);
    }

    @Override
    public int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8) {
        return SM9NativeBridge.sm9VerifyFinish(ctx, signature, masterPublicKey, idUtf8);
    }

    @Override
    public long encMasterKeyGenerate() {
        return SM9NativeBridge.sm9EncMasterKeyGenerate();
    }

    @Override
    public void encMasterKeyFree(long masterKey) {
        SM9NativeBridge.sm9EncMasterKeyFree(masterKey);
    }

    @Override
    public int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9EncMasterKeyInfoEncryptToPemRaw(masterKey, passUtf8, fileUtf8);
    }

    @Override
    public long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9EncMasterKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
    }

    @Override
    public int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        return SM9NativeBridge.sm9EncMasterPublicKeyToPemRaw(masterKey, fileUtf8);
    }

    @Override
    public long encMasterPublicKeyFromPem(byte[] fileUtf8) {
        return SM9NativeBridge.sm9EncMasterPublicKeyFromPemRaw(fileUtf8);
    }

    @Override
    public long encMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        return SM9NativeBridge.sm9EncMasterKeyExtractKey(masterKey, idUtf8);
    }

    @Override
    public void encKeyFree(long encKey) {
        SM9NativeBridge.sm9EncKeyFree(encKey);
    }

    @Override
    public int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9EncKeyInfoEncryptToPemRaw(encKey, passUtf8, fileUtf8);
    }

    @Override
    public long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return SM9NativeBridge.sm9EncKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
    }

    @Override
    public byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext) {
        return SM9NativeBridge.sm9Encrypt(masterPublicKey, idUtf8, plaintext);
    }

    @Override
    public byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext) {
        return SM9NativeBridge.sm9Decrypt(encKey, idUtf8, ciphertext);
    }
}
