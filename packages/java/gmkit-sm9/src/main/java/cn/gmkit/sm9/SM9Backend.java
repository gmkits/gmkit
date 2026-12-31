package cn.gmkit.sm9;

/**
 * SM9 运行时内部后端统一抽象，屏蔽 JDK 8~21 JNI、JDK 22+ Panama FFM 与零警告纯 Java 回退层的调用差异。
 */
interface SM9Backend {

    String version();

    boolean isAvailable();

    boolean isNative();

    Throwable loadError();

    long signMasterKeyGenerate();

    void signMasterKeyFree(long masterKey);

    int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8);

    long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8);

    int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8);

    long signMasterPublicKeyFromPem(byte[] fileUtf8);

    long signMasterKeyExtractKey(long masterKey, byte[] idUtf8);

    void signKeyFree(long signKey);

    int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8);

    long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8);

    long signCtxNew();

    void signCtxFree(long ctx);

    int signInit(long ctx);

    int signUpdate(long ctx, byte[] data, int offset, int length);

    byte[] signFinish(long ctx, long signKey);

    int verifyInit(long ctx);

    int verifyUpdate(long ctx, byte[] data, int offset, int length);

    int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8);

    long encMasterKeyGenerate();

    void encMasterKeyFree(long masterKey);

    int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8);

    long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8);

    int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8);

    long encMasterPublicKeyFromPem(byte[] fileUtf8);

    long encMasterKeyExtractKey(long masterKey, byte[] idUtf8);

    void encKeyFree(long encKey);

    int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8);

    long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8);

    byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext);

    byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext);
}
