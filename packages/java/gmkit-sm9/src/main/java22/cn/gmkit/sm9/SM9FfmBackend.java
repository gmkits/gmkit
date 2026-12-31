package cn.gmkit.sm9;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * JDK 22+ Project Panama FFM（JEP 454 {@code java.lang.foreign}）原生 SM9 后端实现。
 * <p>
 * 直接通过 {@link SymbolLookup#libraryLookup(Path, Arena)} 与 {@link Linker#nativeLinker()} 绑定
 * {@code gmkitsm9} 动态库导出的平坦 C-ABI（{@code gmkit_sm9_*}），无需经过 JNI 或 {@code System.load}。
 */
final class SM9FfmBackend implements SM9Backend {

    static final String VERSION = SM9Backend.nativeVersion("FFM", 0);
    /** GmSSL SM9 DER 签名约 104~107 字节，预留 128 字节安全输出缓冲上限。 */
    private static final int SM9_MAX_SIGNATURE_SIZE = 128;

    private final boolean available;
    private int abi;
    private MethodHandle open, call, close;

    @Override public int nativeAbiVersion() { return available ? abi : 0; }
    private final Throwable loadError;
    private final boolean missingCAbiSymbols;

    private final MethodHandle mhSignMasterKeyGenerate;
    private final MethodHandle mhSignMasterKeyFree;
    private final MethodHandle mhSignMasterKeyInfoEncryptToPem;
    private final MethodHandle mhSignMasterKeyInfoDecryptFromPem;
    private final MethodHandle mhSignMasterPublicKeyToPem;
    private final MethodHandle mhSignMasterPublicKeyFromPem;
    private final MethodHandle mhSignMasterKeyExtractKey;
    private final MethodHandle mhSignKeyFree;
    private final MethodHandle mhSignKeyInfoEncryptToPem;
    private final MethodHandle mhSignKeyInfoDecryptFromPem;
    private final MethodHandle mhSignCtxNew;
    private final MethodHandle mhSignCtxFree;
    private final MethodHandle mhSignInit;
    private final MethodHandle mhSignUpdate;
    private final MethodHandle mhSignFinish;
    private final MethodHandle mhVerifyInit;
    private final MethodHandle mhVerifyUpdate;
    private final MethodHandle mhVerifyFinish;
    private final MethodHandle mhEncMasterKeyGenerate;
    private final MethodHandle mhEncMasterKeyFree;
    private final MethodHandle mhEncMasterKeyInfoEncryptToPem;
    private final MethodHandle mhEncMasterKeyInfoDecryptFromPem;
    private final MethodHandle mhEncMasterPublicKeyToPem;
    private final MethodHandle mhEncMasterPublicKeyFromPem;
    private final MethodHandle mhEncMasterKeyExtractKey;
    private final MethodHandle mhEncKeyFree;
    private final MethodHandle mhEncKeyInfoEncryptToPem;
    private final MethodHandle mhEncKeyInfoDecryptFromPem;
    private final MethodHandle mhEncrypt;
    private final MethodHandle mhDecrypt;

    SM9FfmBackend(Throwable platformError) {
        Throwable err = null;
        boolean ok = false;
        boolean missingSymbols = false;

        MethodHandle signMskGen = null, signMskFree = null, signMskEncPem = null, signMskDecPem = null;
        MethodHandle signMpkToPem = null, signMpkFromPem = null, signMskExtract = null;
        MethodHandle signKeyFree = null, signKeyEncPem = null, signKeyDecPem = null;
        MethodHandle signCtxNew = null, signCtxFree = null, signInit = null, signUpdate = null, signFinish = null;
        MethodHandle verifyInit = null, verifyUpdate = null, verifyFinish = null;
        MethodHandle encMskGen = null, encMskFree = null, encMskEncPem = null, encMskDecPem = null;
        MethodHandle encMpkToPem = null, encMpkFromPem = null, encMskExtract = null;
        MethodHandle encKeyFree = null, encKeyEncPem = null, encKeyDecPem = null;
        MethodHandle encrypt = null, decrypt = null;

        try {
            SymbolLookup lookup = openVerifiedLookup();

            Linker linker = Linker.nativeLinker();
            FunctionDescriptor fdGen = FunctionDescriptor.of(JAVA_LONG);
            FunctionDescriptor fdFree = FunctionDescriptor.ofVoid(JAVA_LONG);
            FunctionDescriptor fdInit = FunctionDescriptor.of(JAVA_INT, JAVA_LONG);
            FunctionDescriptor fdEncPem = FunctionDescriptor.of(
                JAVA_INT, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdDecPem = FunctionDescriptor.of(
                JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdPubToPem = FunctionDescriptor.of(
                JAVA_INT, JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdPubFromPem = FunctionDescriptor.of(
                JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdExtract = FunctionDescriptor.of(
                JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdUpdate = FunctionDescriptor.of(
                JAVA_INT, JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdSignFinish = FunctionDescriptor.of(
                JAVA_INT, JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);
            FunctionDescriptor fdVerifyFinish = FunctionDescriptor.of(
                JAVA_INT, JAVA_LONG, ADDRESS, JAVA_LONG, JAVA_LONG, ADDRESS, JAVA_LONG);
            FunctionDescriptor fdIbe = FunctionDescriptor.of(
                JAVA_INT, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS);

            signMskGen = bind(linker, lookup, "gmkit_sm9_sign_master_key_generate", fdGen);
            signMskFree = bind(linker, lookup, "gmkit_sm9_sign_master_key_free", fdFree);
            signMskEncPem = bind(linker, lookup, "gmkit_sm9_sign_master_key_info_encrypt_to_pem", fdEncPem);
            signMskDecPem = bind(linker, lookup, "gmkit_sm9_sign_master_key_info_decrypt_from_pem", fdDecPem);
            signMpkToPem = bind(linker, lookup, "gmkit_sm9_sign_master_public_key_to_pem", fdPubToPem);
            signMpkFromPem = bind(linker, lookup, "gmkit_sm9_sign_master_public_key_from_pem", fdPubFromPem);
            signMskExtract = bind(linker, lookup, "gmkit_sm9_sign_master_key_extract_key", fdExtract);

            signKeyFree = bind(linker, lookup, "gmkit_sm9_sign_key_free", fdFree);
            signKeyEncPem = bind(linker, lookup, "gmkit_sm9_sign_key_info_encrypt_to_pem", fdEncPem);
            signKeyDecPem = bind(linker, lookup, "gmkit_sm9_sign_key_info_decrypt_from_pem", fdDecPem);

            signCtxNew = bind(linker, lookup, "gmkit_sm9_sign_ctx_new", fdGen);
            signCtxFree = bind(linker, lookup, "gmkit_sm9_sign_ctx_free", fdFree);
            signInit = bind(linker, lookup, "gmkit_sm9_sign_init", fdInit);
            signUpdate = bind(linker, lookup, "gmkit_sm9_sign_update", fdUpdate);
            signFinish = bind(linker, lookup, "gmkit_sm9_sign_finish", fdSignFinish);
            verifyInit = bind(linker, lookup, "gmkit_sm9_verify_init", fdInit);
            verifyUpdate = bind(linker, lookup, "gmkit_sm9_verify_update", fdUpdate);
            verifyFinish = bind(linker, lookup, "gmkit_sm9_verify_finish", fdVerifyFinish);

            encMskGen = bind(linker, lookup, "gmkit_sm9_enc_master_key_generate", fdGen);
            encMskFree = bind(linker, lookup, "gmkit_sm9_enc_master_key_free", fdFree);
            encMskEncPem = bind(linker, lookup, "gmkit_sm9_enc_master_key_info_encrypt_to_pem", fdEncPem);
            encMskDecPem = bind(linker, lookup, "gmkit_sm9_enc_master_key_info_decrypt_from_pem", fdDecPem);
            encMpkToPem = bind(linker, lookup, "gmkit_sm9_enc_master_public_key_to_pem", fdPubToPem);
            encMpkFromPem = bind(linker, lookup, "gmkit_sm9_enc_master_public_key_from_pem", fdPubFromPem);
            encMskExtract = bind(linker, lookup, "gmkit_sm9_enc_master_key_extract_key", fdExtract);

            encKeyFree = bind(linker, lookup, "gmkit_sm9_enc_key_free", fdFree);
            encKeyEncPem = bind(linker, lookup, "gmkit_sm9_enc_key_info_encrypt_to_pem", fdEncPem);
            encKeyDecPem = bind(linker, lookup, "gmkit_sm9_enc_key_info_decrypt_from_pem", fdDecPem);

            encrypt = bind(linker, lookup, "gmkit_sm9_encrypt", fdIbe);
            decrypt = bind(linker, lookup, "gmkit_sm9_decrypt", fdIbe);
            if (lookup.find("gmkit_sm9_abi_version").isPresent()) {
                MethodHandle probe = bind(linker, lookup, "gmkit_sm9_abi_version", FunctionDescriptor.of(JAVA_INT));
                try {
                    abi = (int) probe.invokeExact();
                } catch (Throwable ex) {
                    throw new SM9Exception("SM9 ABI probe failed", ex);
                }
                if (abi != 2) throw new SM9Exception("Unknown SM9 ABI " + abi);
                open = bind(linker, lookup, "gmkit_sm9_open", FunctionDescriptor.of(JAVA_LONG,
                    JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
                call = bind(linker, lookup, "gmkit_sm9_call", FunctionDescriptor.of(JAVA_INT,
                    JAVA_INT, JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG,
                    ADDRESS, JAVA_LONG, ADDRESS));
                close = bind(linker, lookup, "gmkit_sm9_close", fdFree);
            } else {
                abi = 1;
            }
            ok = true;
        } catch (MissingCAbiSymbolsException ex) {
            missingSymbols = true;
            err = ex;
        } catch (SM9Exception ex) {
            err = ex;
        } catch (RuntimeException ex) {
            err = new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
        }
        if (err != null && platformError != null && platformError != err) {
            err.addSuppressed(platformError);
        }

        this.available = ok;
        this.loadError = err;
        this.missingCAbiSymbols = missingSymbols;

        this.mhSignMasterKeyGenerate = signMskGen;
        this.mhSignMasterKeyFree = signMskFree;
        this.mhSignMasterKeyInfoEncryptToPem = signMskEncPem;
        this.mhSignMasterKeyInfoDecryptFromPem = signMskDecPem;
        this.mhSignMasterPublicKeyToPem = signMpkToPem;
        this.mhSignMasterPublicKeyFromPem = signMpkFromPem;
        this.mhSignMasterKeyExtractKey = signMskExtract;
        this.mhSignKeyFree = signKeyFree;
        this.mhSignKeyInfoEncryptToPem = signKeyEncPem;
        this.mhSignKeyInfoDecryptFromPem = signKeyDecPem;
        this.mhSignCtxNew = signCtxNew;
        this.mhSignCtxFree = signCtxFree;
        this.mhSignInit = signInit;
        this.mhSignUpdate = signUpdate;
        this.mhSignFinish = signFinish;
        this.mhVerifyInit = verifyInit;
        this.mhVerifyUpdate = verifyUpdate;
        this.mhVerifyFinish = verifyFinish;
        this.mhEncMasterKeyGenerate = encMskGen;
        this.mhEncMasterKeyFree = encMskFree;
        this.mhEncMasterKeyInfoEncryptToPem = encMskEncPem;
        this.mhEncMasterKeyInfoDecryptFromPem = encMskDecPem;
        this.mhEncMasterPublicKeyToPem = encMpkToPem;
        this.mhEncMasterPublicKeyFromPem = encMpkFromPem;
        this.mhEncMasterKeyExtractKey = encMskExtract;
        this.mhEncKeyFree = encKeyFree;
        this.mhEncKeyInfoEncryptToPem = encKeyEncPem;
        this.mhEncKeyInfoDecryptFromPem = encKeyDecPem;
        this.mhEncrypt = encrypt;
        this.mhDecrypt = decrypt;
    }

    private static final class MissingCAbiSymbolsException extends SM9Exception {
        MissingCAbiSymbolsException(String message) {
            super(message);
        }
    }

    private static SymbolLookup openVerifiedLookup() {
        // 1. 显式路径优先且失败即报错（禁止静默回退）。
        Path[] explicit = SM9NativeLoader.resolveExplicitPathsForFfm();
        if (explicit != null) {
            return lookupPair(explicit, false);
        }

        // 2. 优先加载经过 SHA-256 校验的 JAR 内置资源，防止 PATH / java.library.path 未校验库劫持。
        SM9UnsupportedPlatformException unbundledError;
        try {
            Path[] bundled = SM9NativeLoader.extractBundledPathsForFfm();
            return lookupPair(bundled, true);
        } catch (SM9UnsupportedPlatformException ex) {
            unbundledError = ex;
        }

        // 3. JAR 未内置当前平台资源时（如本地开发/其他架构系统预装），尝试非当前工作目录的绝对 java.library.path。
        Path[] systemPaths = SM9NativeLoader.findSystemLibraryPathsForFfm();
        if (systemPaths == null) {
            throw unbundledError;
        }
        try {
            return lookupPair(systemPaths, false);
        } catch (SM9Exception ex) {
            ex.addSuppressed(unbundledError);
            throw ex;
        }
    }

    private static SymbolLookup lookupPair(Path[] paths, boolean bundled) {
        try {
            Arena global = Arena.global();
            if (paths[0] != null) {
                SymbolLookup.libraryLookup(paths[0], global);
            }
            SymbolLookup lookup = SymbolLookup.libraryLookup(paths[1], global);
            if (bundled && lookup.find("gmkit_sm9_abi_version").isEmpty()) {
                throw new SM9Exception("Missing bundled SM9 v2 ABI");
            }
            if (lookup.find("gmkit_sm9_sign_master_key_generate").isEmpty()) {
                for (String name : new String[] {
                    "gmkit_sm9_sign_master_key_free",
                    "gmkit_sm9_sign_master_key_info_encrypt_to_pem",
                    "gmkit_sm9_sign_master_key_info_decrypt_from_pem",
                    "gmkit_sm9_sign_master_public_key_to_pem",
                    "gmkit_sm9_sign_master_public_key_from_pem",
                    "gmkit_sm9_sign_master_key_extract_key",
                    "gmkit_sm9_sign_key_free",
                    "gmkit_sm9_sign_key_info_encrypt_to_pem",
                    "gmkit_sm9_sign_key_info_decrypt_from_pem",
                    "gmkit_sm9_sign_ctx_new",
                    "gmkit_sm9_sign_ctx_free",
                    "gmkit_sm9_sign_init",
                    "gmkit_sm9_sign_update",
                    "gmkit_sm9_sign_finish",
                    "gmkit_sm9_verify_init",
                    "gmkit_sm9_verify_update",
                    "gmkit_sm9_verify_finish",
                    "gmkit_sm9_enc_master_key_generate",
                    "gmkit_sm9_enc_master_key_free",
                    "gmkit_sm9_enc_master_key_info_encrypt_to_pem",
                    "gmkit_sm9_enc_master_key_info_decrypt_from_pem",
                    "gmkit_sm9_enc_master_public_key_to_pem",
                    "gmkit_sm9_enc_master_public_key_from_pem",
                    "gmkit_sm9_enc_master_key_extract_key",
                    "gmkit_sm9_enc_key_free",
                    "gmkit_sm9_enc_key_info_encrypt_to_pem",
                    "gmkit_sm9_enc_key_info_decrypt_from_pem",
                    "gmkit_sm9_encrypt",
                    "gmkit_sm9_decrypt",
                    "gmkit_sm9_abi_version",
                    "gmkit_sm9_open",
                    "gmkit_sm9_call",
                    "gmkit_sm9_close"
                }) {
                    if (lookup.find(name).isPresent()) throw new SM9Exception("Incomplete SM9 C ABI");
                }
                throw new MissingCAbiSymbolsException(
                    "已加载的 gmkitsm9 动态库未包含 0.10.3+ FFM C-ABI 符号 / "
                        + "loaded gmkitsm9 library lacks gmkit_sm9_* FFM C-ABI symbols");
            }
            return lookup;
        } catch (SM9Exception ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
        }
    }

    private static MethodHandle bind(Linker linker, SymbolLookup lookup, String name, FunctionDescriptor fd) {
        MemorySegment symbol = lookup.find(name)
            .orElseThrow(() -> new SM9Exception("缺少 FFM 导出符号 / missing FFM symbol: " + name));
        return linker.downcallHandle(symbol, fd);
    }

    boolean isMissingCAbiSymbols() {
        return missingCAbiSymbols;
    }

    @Override
    public String version() {
        return SM9Backend.nativeVersion("FFM", nativeAbiVersion());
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

    private static long invokeLong0(MethodHandle mh) {
        try {
            return (long) mh.invokeExact();
        } catch (Throwable t) {
            throw new SM9Exception("FFM 调用异常 / FFM downcall failed", t);
        }
    }

    private static void invokeFree(MethodHandle mh, long handle) {
        try {
            mh.invokeExact(handle);
        } catch (Throwable t) {
            throw new SM9Exception("FFM 释放句柄异常 / FFM free failed", t);
        }
    }

    private static int invokeInit(MethodHandle mh, long handle) {
        try {
            return (int) mh.invokeExact(handle);
        } catch (Throwable t) {
            throw new SM9Exception("FFM 初始化异常 / FFM init failed", t);
        }
    }

    private static int invokeEncryptToPem(MethodHandle mh, long handle, byte[] passUtf8, byte[] fileUtf8) {
        if (passUtf8 == null || passUtf8.length == 0 || fileUtf8 == null || fileUtf8.length == 0) {
            return 0;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment passSeg = arena.allocateFrom(JAVA_BYTE, passUtf8);
            MemorySegment fileSeg = arena.allocateFrom(JAVA_BYTE, fileUtf8);
            try {
                return (int) mh.invokeExact(
                    handle, passSeg, (long) passUtf8.length, fileSeg, (long) fileUtf8.length);
            } finally {
                passSeg.fill((byte) 0);
            }
        } catch (Throwable t) {
            throw new SM9Exception("FFM PEM 导出调用异常 / FFM PEM export failed", t);
        }
    }

    private static long invokeDecryptFromPem(MethodHandle mh, byte[] passUtf8, byte[] fileUtf8) {
        if (passUtf8 == null || passUtf8.length == 0 || fileUtf8 == null || fileUtf8.length == 0) {
            return 0L;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment passSeg = arena.allocateFrom(JAVA_BYTE, passUtf8);
            MemorySegment fileSeg = arena.allocateFrom(JAVA_BYTE, fileUtf8);
            try {
                return (long) mh.invokeExact(
                    passSeg, (long) passUtf8.length, fileSeg, (long) fileUtf8.length);
            } finally {
                passSeg.fill((byte) 0);
            }
        } catch (Throwable t) {
            throw new SM9Exception("FFM PEM 导入调用异常 / FFM PEM import failed", t);
        }
    }

    private static int invokePubToPem(MethodHandle mh, long handle, byte[] fileUtf8) {
        if (fileUtf8 == null || fileUtf8.length == 0) {
            return 0;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment fileSeg = arena.allocateFrom(JAVA_BYTE, fileUtf8);
            return (int) mh.invokeExact(handle, fileSeg, (long) fileUtf8.length);
        } catch (Throwable t) {
            throw new SM9Exception("FFM 公钥 PEM 导出异常 / FFM public PEM export failed", t);
        }
    }

    private static long invokePubFromPem(MethodHandle mh, byte[] fileUtf8) {
        if (fileUtf8 == null || fileUtf8.length == 0) {
            return 0L;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment fileSeg = arena.allocateFrom(JAVA_BYTE, fileUtf8);
            return (long) mh.invokeExact(fileSeg, (long) fileUtf8.length);
        } catch (Throwable t) {
            throw new SM9Exception("FFM 公钥 PEM 导入异常 / FFM public PEM import failed", t);
        }
    }

    private static long invokeExtract(MethodHandle mh, long handle, byte[] idUtf8) {
        if (idUtf8 == null || idUtf8.length == 0) {
            return 0L;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment idSeg = arena.allocateFrom(JAVA_BYTE, idUtf8);
            return (long) mh.invokeExact(handle, idSeg, (long) idUtf8.length);
        } catch (Throwable t) {
            throw new SM9Exception("FFM 派生私钥异常 / FFM key extraction failed", t);
        }
    }

    private static int invokeUpdate(MethodHandle mh, long ctx, byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length || length > data.length - offset) {
            return 0;
        }
        if (length == 0) {
            try {
                return (int) mh.invokeExact(ctx, MemorySegment.NULL, 0L);
            } catch (Throwable t) {
                throw new SM9Exception("FFM update 异常 / FFM update failed", t);
            }
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment seg = arena.allocate(length);
            MemorySegment.copy(data, offset, seg, JAVA_BYTE, 0L, length);
            return (int) mh.invokeExact(ctx, seg, (long) length);
        } catch (Throwable t) {
            throw new SM9Exception("FFM update 异常 / FFM update failed", t);
        }
    }

    @Override public long signMasterKeyGenerate() { return invokeLong0(mhSignMasterKeyGenerate); }
    @Override public void signMasterKeyFree(long masterKey) { invokeFree(mhSignMasterKeyFree, masterKey); }
    @Override public int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        return invokeEncryptToPem(mhSignMasterKeyInfoEncryptToPem, masterKey, passUtf8, fileUtf8);
    }
    @Override public long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return invokeDecryptFromPem(mhSignMasterKeyInfoDecryptFromPem, passUtf8, fileUtf8);
    }
    @Override public int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        return invokePubToPem(mhSignMasterPublicKeyToPem, masterKey, fileUtf8);
    }
    @Override public long signMasterPublicKeyFromPem(byte[] fileUtf8) {
        return invokePubFromPem(mhSignMasterPublicKeyFromPem, fileUtf8);
    }
    @Override public long signMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        return invokeExtract(mhSignMasterKeyExtractKey, masterKey, idUtf8);
    }

    @Override public void signKeyFree(long signKey) { invokeFree(mhSignKeyFree, signKey); }
    @Override public int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8) {
        return invokeEncryptToPem(mhSignKeyInfoEncryptToPem, signKey, passUtf8, fileUtf8);
    }
    @Override public long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return invokeDecryptFromPem(mhSignKeyInfoDecryptFromPem, passUtf8, fileUtf8);
    }

    @Override public long signCtxNew() { return invokeLong0(mhSignCtxNew); }
    @Override public void signCtxFree(long ctx) { invokeFree(mhSignCtxFree, ctx); }
    @Override public int signInit(long ctx) { return invokeInit(mhSignInit, ctx); }
    @Override public int signUpdate(long ctx, byte[] data, int offset, int length) {
        return invokeUpdate(mhSignUpdate, ctx, data, offset, length);
    }

    @Override
    public byte[] signFinish(long ctx, long signKey) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment sigOut = arena.allocate(SM9_MAX_SIGNATURE_SIZE);
            MemorySegment lenOut = arena.allocate(JAVA_INT);
            int code = (int) mhSignFinish.invokeExact(
                ctx, signKey, sigOut, (long) SM9_MAX_SIGNATURE_SIZE, lenOut);
            int len = lenOut.get(JAVA_INT, 0L);
            if (code != 1 || len <= 0 || len > SM9_MAX_SIGNATURE_SIZE) {
                return null;
            }
            return sigOut.asSlice(0L, len).toArray(JAVA_BYTE);
        } catch (Throwable t) {
            throw new SM9Exception("FFM signFinish 异常 / FFM signFinish failed", t);
        }
    }

    @Override public int verifyInit(long ctx) { return invokeInit(mhVerifyInit, ctx); }
    @Override public int verifyUpdate(long ctx, byte[] data, int offset, int length) {
        return invokeUpdate(mhVerifyUpdate, ctx, data, offset, length);
    }

    @Override
    public int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8) {
        if (signature == null || signature.length == 0 || idUtf8 == null || idUtf8.length == 0) {
            return 0;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment sigSeg = arena.allocateFrom(JAVA_BYTE, signature);
            MemorySegment idSeg = arena.allocateFrom(JAVA_BYTE, idUtf8);
            return (int) mhVerifyFinish.invokeExact(
                ctx, sigSeg, (long) signature.length, masterPublicKey, idSeg, (long) idUtf8.length);
        } catch (Throwable t) {
            throw new SM9Exception("FFM verifyFinish 异常 / FFM verifyFinish failed", t);
        }
    }

    @Override public long encMasterKeyGenerate() { return invokeLong0(mhEncMasterKeyGenerate); }
    @Override public void encMasterKeyFree(long masterKey) { invokeFree(mhEncMasterKeyFree, masterKey); }
    @Override public int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        return invokeEncryptToPem(mhEncMasterKeyInfoEncryptToPem, masterKey, passUtf8, fileUtf8);
    }
    @Override public long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return invokeDecryptFromPem(mhEncMasterKeyInfoDecryptFromPem, passUtf8, fileUtf8);
    }
    @Override public int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        return invokePubToPem(mhEncMasterPublicKeyToPem, masterKey, fileUtf8);
    }
    @Override public long encMasterPublicKeyFromPem(byte[] fileUtf8) {
        return invokePubFromPem(mhEncMasterPublicKeyFromPem, fileUtf8);
    }
    @Override public long encMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        return invokeExtract(mhEncMasterKeyExtractKey, masterKey, idUtf8);
    }

    @Override public void encKeyFree(long encKey) { invokeFree(mhEncKeyFree, encKey); }
    @Override public int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8) {
        return invokeEncryptToPem(mhEncKeyInfoEncryptToPem, encKey, passUtf8, fileUtf8);
    }
    @Override public long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return invokeDecryptFromPem(mhEncKeyInfoDecryptFromPem, passUtf8, fileUtf8);
    }

    @Override
    public byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext) {
        if (idUtf8 == null || idUtf8.length == 0 || plaintext == null || plaintext.length == 0
            || plaintext.length > SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE) {
            return null;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment idSeg = arena.allocateFrom(JAVA_BYTE, idUtf8);
            MemorySegment inSeg = arena.allocateFrom(JAVA_BYTE, plaintext);
            MemorySegment outSeg = arena.allocate(SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE);
            MemorySegment lenOut = arena.allocate(JAVA_INT);
            try {
                int code = (int) mhEncrypt.invokeExact(
                    masterPublicKey,
                    idSeg, (long) idUtf8.length,
                    inSeg, (long) plaintext.length,
                    outSeg, (long) SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE,
                    lenOut);
                int len = lenOut.get(JAVA_INT, 0L);
                if (code != 1 || len <= 0 || len > SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE) {
                    return null;
                }
                return outSeg.asSlice(0L, len).toArray(JAVA_BYTE);
            } finally {
                inSeg.fill((byte) 0);
            }
        } catch (Throwable t) {
            throw new SM9Exception("FFM encrypt 异常 / FFM encrypt failed", t);
        }
    }

    @Override
    public byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext) {
        if (idUtf8 == null || idUtf8.length == 0 || ciphertext == null || ciphertext.length == 0
            || ciphertext.length > SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE) {
            return null;
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment idSeg = arena.allocateFrom(JAVA_BYTE, idUtf8);
            MemorySegment inSeg = arena.allocateFrom(JAVA_BYTE, ciphertext);
            MemorySegment outSeg = arena.allocate(SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE);
            MemorySegment lenOut = arena.allocate(JAVA_INT);
            try {
                int code = (int) mhDecrypt.invokeExact(
                    encKey,
                    idSeg, (long) idUtf8.length,
                    inSeg, (long) ciphertext.length,
                    outSeg, (long) SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE,
                    lenOut);
                int len = lenOut.get(JAVA_INT, 0L);
                if (code != 1 || len <= 0 || len > SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE) {
                    return null;
                }
                return outSeg.asSlice(0L, len).toArray(JAVA_BYTE);
            } finally {
                outSeg.fill((byte) 0);
            }
        } catch (Throwable t) {
            throw new SM9Exception("FFM decrypt 异常 / FFM decrypt failed", t);
        }
    }

    private static MemorySegment copy(Arena arena, byte[] bytes) {
        return bytes.length == 0 ? MemorySegment.NULL : arena.allocateFrom(JAVA_BYTE, bytes);
    }

    @Override
    public long sm9Open(int op, long handle, int flags, byte[] a, byte[] b) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment first = copy(arena, a);
            MemorySegment second = copy(arena, b);
            try {
                return (long) open.invokeExact(op, handle, flags, first, (long) a.length, second, (long) b.length);
            } finally {
                if (a.length != 0) first.fill((byte) 0);
                if (b.length != 0) second.fill((byte) 0);
            }
        } catch (Throwable ex) {
            throw new SM9Exception("SM9 FFM open failed", ex);
        }
    }

    @Override
    public byte[] sm9Call(int op, long handle, int flags, byte[] a, byte[] b) {
        boolean success = false;
        try (Arena arena = Arena.ofConfined()) {
            if (a == null || b == null) return null;
            MemorySegment first = copy(arena, a);
            MemorySegment second = copy(arena, b);
            MemorySegment size = arena.allocate(JAVA_LONG);
            MemorySegment output = null;
            try {
                int status = (int) call.invokeExact(op, handle, flags, first, (long) a.length, second,
                    (long) b.length, MemorySegment.NULL, 0L, size);
                long capacity = size.get(JAVA_LONG, 0L);
                if (status != 1 || capacity < 1 || capacity > 16777365) return null;
                output = arena.allocate(capacity);
                status = (int) call.invokeExact(op, handle, flags, first, (long) a.length, second,
                    (long) b.length, output, capacity, size);
                long length = size.get(JAVA_LONG, 0L);
                if (status != 1 || length < 1 || length > capacity) return null;
                byte[] result = output.asSlice(0, length).toArray(JAVA_BYTE);
                success = true;
                return result;
            } finally {
                if (output != null) output.fill((byte) 0);
                if (a.length != 0) first.fill((byte) 0);
                if (b.length != 0) second.fill((byte) 0);
            }
        } catch (Throwable ex) {
            success = false;
            throw new SM9Exception("SM9 FFM call failed", ex);
        } finally {
            // Native size queries never consume state. This Java operation
            // still represents an actual receive/confirm attempt.
            if (!success && (op == 22 || op == 23)) sm9Close(handle);
        }
    }

    @Override
    public void sm9Close(long handle) { invokeFree(close, handle); }
}
