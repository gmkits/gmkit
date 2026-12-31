package cn.gmkit.sm9;

/**
 * JDK 8~21 JNI 后端实现，调用 {@link SM9NativeBridge} 中的 JNI {@code native} 方法。
 */
final class SM9JniBackend implements SM9Backend {

    static final String VERSION = SM9Backend.nativeVersion("JNI", 0);

    private final boolean available;
    private final int abi;

    private static int probe() {
        try {
            if (SM9NativeBridgeV2.sm9AbiVersion() != 2) throw new SM9Exception("Unknown SM9 ABI");
            return 2;
        } catch (UnsatisfiedLinkError absent) {
            if (SM9NativeLoader.loadedBundle()) throw new SM9Exception("Missing SM9 v2 ABI", absent);
            long ctx = SM9NativeBridge.sm9SignCtxNew();
            if (ctx == 0) throw new SM9Exception("SM9 v1 probe failed");
            try {
                if (SM9NativeBridge.sm9SignInit(ctx) != 1) throw new SM9Exception("SM9 v1 init failed");
            } finally {
                SM9NativeBridge.sm9SignCtxFree(ctx);
            }
            return 1;
        }
    }

    @Override public int nativeAbiVersion() { return abi; }
    private final Throwable loadError;

    SM9JniBackend(Throwable platformError) {
        Throwable err = null;
        int version = 0;
        try {
            SM9NativeLoader.load();
            version = probe();
        } catch (RuntimeException | UnsatisfiedLinkError ex) {
            err = ex;
            if (platformError != null && platformError != ex) {
                err.addSuppressed(platformError);
            }
        }
        this.abi = version;
        this.available = version > 0;
        this.loadError = err;
    }

    @Override
    public String version() {
        return SM9Backend.nativeVersion("JNI", nativeAbiVersion());
    }

    @Override
    public String unavailableVersion() { return VERSION; }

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
        try {
            return SM9NativeBridge.sm9SignMasterKeyGenerate();
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public void signMasterKeyFree(long masterKey) {
        try {
            SM9NativeBridge.sm9SignMasterKeyFree(masterKey);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9SignMasterKeyInfoEncryptToPemRaw(masterKey, passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9SignMasterKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9SignMasterPublicKeyToPemRaw(masterKey, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long signMasterPublicKeyFromPem(byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9SignMasterPublicKeyFromPemRaw(fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long signMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        try {
            return SM9NativeBridge.sm9SignMasterKeyExtractKey(masterKey, idUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public void signKeyFree(long signKey) {
        try {
            SM9NativeBridge.sm9SignKeyFree(signKey);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9SignKeyInfoEncryptToPemRaw(signKey, passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9SignKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long signCtxNew() {
        try {
            return SM9NativeBridge.sm9SignCtxNew();
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public void signCtxFree(long ctx) {
        try {
            SM9NativeBridge.sm9SignCtxFree(ctx);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int signInit(long ctx) {
        try {
            return SM9NativeBridge.sm9SignInit(ctx);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int signUpdate(long ctx, byte[] data, int offset, int length) {
        try {
            return SM9NativeBridge.sm9SignUpdate(ctx, data, offset, length);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public byte[] signFinish(long ctx, long signKey) {
        try {
            return SM9NativeBridge.sm9SignFinish(ctx, signKey);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int verifyInit(long ctx) {
        try {
            return SM9NativeBridge.sm9VerifyInit(ctx);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int verifyUpdate(long ctx, byte[] data, int offset, int length) {
        try {
            return SM9NativeBridge.sm9VerifyUpdate(ctx, data, offset, length);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8) {
        try {
            return SM9NativeBridge.sm9VerifyFinish(ctx, signature, masterPublicKey, idUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long encMasterKeyGenerate() {
        try {
            return SM9NativeBridge.sm9EncMasterKeyGenerate();
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public void encMasterKeyFree(long masterKey) {
        try {
            SM9NativeBridge.sm9EncMasterKeyFree(masterKey);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9EncMasterKeyInfoEncryptToPemRaw(masterKey, passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9EncMasterKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9EncMasterPublicKeyToPemRaw(masterKey, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long encMasterPublicKeyFromPem(byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9EncMasterPublicKeyFromPemRaw(fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long encMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        try {
            return SM9NativeBridge.sm9EncMasterKeyExtractKey(masterKey, idUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public void encKeyFree(long encKey) {
        try {
            SM9NativeBridge.sm9EncKeyFree(encKey);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9EncKeyInfoEncryptToPemRaw(encKey, passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        try {
            return SM9NativeBridge.sm9EncKeyInfoDecryptFromPemRaw(passUtf8, fileUtf8);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext) {
        try {
            return SM9NativeBridge.sm9Encrypt(masterPublicKey, idUtf8, plaintext);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext) {
        try {
            return SM9NativeBridge.sm9Decrypt(encKey, idUtf8, ciphertext);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public long sm9Open(int op, long handle, int flags, byte[] a, byte[] b) {
        try {
            return SM9NativeBridgeV2.sm9Open(op, handle, flags, a, b);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public byte[] sm9Call(int op, long handle, int flags, byte[] a, byte[] b) {
        try {
            return SM9NativeBridgeV2.sm9Call(op, handle, flags, a, b);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }

    @Override
    public void sm9Close(long handle) {
        try {
            SM9NativeBridgeV2.sm9Close(handle);
        } catch (UnsatisfiedLinkError ex) {
            throw new SM9Exception("Missing SM9 JNI entry", ex);
        }
    }
}
