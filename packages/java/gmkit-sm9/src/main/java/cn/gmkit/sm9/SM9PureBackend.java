package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9Der.DerReader;
import cn.gmkit.sm9.SM9PureMath.Fp12;
import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.util.BigIntegers;

import java.io.IOException;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * GMKit 负责 SM9 协议、身份和编码，底层运算通过 Bouncy Castle 轻量 API 执行。
 * 不注册全局 JCA 提供者，也不需要原生访问权限。
 */
final class SM9PureBackend implements SM9Backend {

    static final String VERSION = "GmKit SM9 Pure-Java (BC 1.87 API, GM/T 0044-2025)";
    /** 加密私钥 PEM 解码后允许的 EncryptedPrivateKeyInfo DER 最大字节数。 */
    private static final int MAX_ENCRYPTED_KEY_PEM_DER = 1024;
    /** 公开主密钥 PEM 解码后允许的 DER 最大字节数（G2 未压缩点 129B + SEQUENCE/BIT STRING 头 < 512B）。 */
    private static final int MAX_PUBLIC_KEY_PEM_DER = 512;

    private static final byte HID_SIGN = 0x01;
    private static final byte HID_ENC = 0x03;
    private static final byte HASH1_PREFIX = 0x01;
    private static final byte HASH2_PREFIX = 0x02;

    private static final int MAX_DERIVED_KEY_BYTES = 1024;
    // 与 Rust 的 random_scalar 一致，避免故障随机源持续返回无效值时阻塞调用方。
    private static final int MAX_SCALAR_DRAWS = 128;
    private static final int COMPRESSED = 1 << 16;
    private static final int RESPONDER = 1 << 17;
    private static final int CONFIRM = 1 << 18;

    private final SecureRandom random;
    private final Kdf kdf;

    SM9PureBackend() {
        this(new SecureRandom(), SM9PurePrimitives::sm3Kdf);
    }

    // 仅包级测试可实例化独立后端，固定标准向量随机数或覆盖全零 K1 分支。
    interface Kdf {
        byte[] derive(byte[] xy, byte[] w, byte[] id, int len);
    }

    SM9PureBackend(SecureRandom random, Kdf kdf) {
        this.random = random;
        this.kdf = kdf;
    }

    private final AtomicLong nextHandle = new AtomicLong(1000L);
    private final ConcurrentHashMap<Long, SignMasterState> signMasters = new ConcurrentHashMap<Long, SignMasterState>();
    private final ConcurrentHashMap<Long, SignKeyState> signKeys = new ConcurrentHashMap<Long, SignKeyState>();
    private final ConcurrentHashMap<Long, EncMasterState> encMasters = new ConcurrentHashMap<Long, EncMasterState>();
    private final ConcurrentHashMap<Long, EncKeyState> encKeys = new ConcurrentHashMap<Long, EncKeyState>();
    private final ConcurrentHashMap<Long, SignCtxState> signCtxs = new ConcurrentHashMap<Long, SignCtxState>();

    private final ConcurrentHashMap<Long, SM9PureExchange> exchanges = new ConcurrentHashMap<>();

    private static final class SignMasterState {
        volatile byte[] ksBytes;
        final G2Point ppubs;
        private volatile Fp12 cachedG;

        SignMasterState(byte[] ksBytes, G2Point ppubs) {
            this.ksBytes = ksBytes;
            this.ppubs = ppubs;
        }

        Fp12 pairingG() {
            Fp12 g = cachedG;
            if (g == null) {
                g = SM9PureMath.pairing(ppubs, SM9PureMath.P1);
                cachedG = g;
            }
            return g;
        }

        void wipe() {
            byte[] ks = ksBytes;
            ksBytes = null;
            cachedG = null;
            if (ks != null) {
                Arrays.fill(ks, (byte) 0);
            }
        }
    }

    private static final class SignKeyState {
        volatile G1Point ds;
        final G2Point ppubs;
        private volatile Fp12 cachedG;

        SignKeyState(G1Point ds, G2Point ppubs, Fp12 cachedG) {
            this.ds = ds;
            this.ppubs = ppubs;
            this.cachedG = cachedG;
        }

        Fp12 pairingG() {
            Fp12 g = cachedG;
            if (g == null) {
                g = SM9PureMath.pairing(ppubs, SM9PureMath.P1);
                cachedG = g;
            }
            return g;
        }

        void wipe() {
            ds = null;
            cachedG = null;
        }
    }

    private static final class EncMasterState {
        volatile byte[] keBytes;
        final G1Point ppube;
        private volatile Fp12 cachedG;

        EncMasterState(byte[] keBytes, G1Point ppube) {
            this.keBytes = keBytes;
            this.ppube = ppube;
        }

        Fp12 pairingG() {
            Fp12 g = cachedG;
            if (g == null) {
                g = SM9PureMath.pairing(SM9PureMath.P2, ppube);
                cachedG = g;
            }
            return g;
        }

        void wipe() {
            byte[] ke = keBytes;
            keBytes = null;
            cachedG = null;
            if (ke != null) {
                Arrays.fill(ke, (byte) 0);
            }
        }
    }

    private static final class EncKeyState {
        volatile G2Point de;
        final G1Point ppube;
        private volatile Fp12 cachedG;

        EncKeyState(G2Point de, G1Point ppube, Fp12 cachedG) {
            this.de = de;
            this.ppube = ppube;
            this.cachedG = cachedG;
        }

        Fp12 pairingG() {
            Fp12 g = cachedG;
            if (g == null) {
                g = SM9PureMath.pairing(SM9PureMath.P2, ppube);
                cachedG = g;
            }
            return g;
        }

        void wipe() {
            de = null;
            cachedG = null;
        }
    }

    private static final class SignCtxState {
        final SM3Digest sm3 = new SM3Digest();
        boolean initialized;

        void init() {
            sm3.reset();
            sm3.update(HASH2_PREFIX);
            initialized = true;
        }

        void wipe() {
            sm3.reset();
            initialized = false;
        }
    }

    @Override
    public String version() {
        return VERSION;
    }

    @Override
    public boolean isAvailable() {
        return true;
    }

    @Override
    public boolean isNative() {
        return false;
    }

    @Override
    public Throwable loadError() {
        return null;
    }

    private BigInteger randomScalar() {
        byte[] buf = new byte[32];
        for (int attempt = 0; attempt < MAX_SCALAR_DRAWS; attempt++) {
            try {
                random.nextBytes(buf);
                BigInteger k = new BigInteger(1, buf);
                if (k.signum() > 0 && k.compareTo(SM9PureMath.N) < 0) {
                    return k;
                }
            } catch (RuntimeException ex) {
                throw new SM9Exception("SM9 随机源异常 / SM9 random source failed", ex);
            } finally {
                Arrays.fill(buf, (byte) 0);
            }
        }
        throw new SM9Exception("SM9 随机标量采样超限 / SM9 scalar sampling limit exceeded");
    }

    /**
     * H1 / H2 规约：取 Ha 前 40 字节大端整数，计算 {@code (Ha mod (N - 1)) + 1}。
     *
     * @param ha64 64 字节 SM3 扩展哈希输出
     * @return {@code [1, N - 1]} 范围内的标量
     */
    private static BigInteger fnFromHash40(byte[] ha64) {
        byte[] ha40 = Arrays.copyOf(ha64, 40);
        BigInteger z = new BigInteger(1, ha40);
        Arrays.fill(ha40, (byte) 0);
        return z.mod(SM9PureMath.N_MINUS_ONE).add(SM9PureMath.ONE);
    }

    private static BigInteger hash1(byte[] id, byte hid) {
        SM3Digest prefix = new SM3Digest();
        prefix.update(HASH1_PREFIX);
        prefix.update(id, 0, id.length);
        prefix.update(hid);
        return hashToScalar(prefix);
    }

    private static BigInteger hash2FromCtx(SM3Digest msgPrefixCtx, byte[] w384) {
        SM3Digest prefix = new SM3Digest(msgPrefixCtx);
        prefix.update(w384, 0, w384.length);
        return hashToScalar(prefix);
    }

    private static BigInteger hashToScalar(SM3Digest prefix) {
        SM3Digest second = new SM3Digest(prefix);
        byte[] ha = new byte[64];
        try {
            prefix.update(new byte[]{0, 0, 0, 1}, 0, 4);
            prefix.doFinal(ha, 0);
            second.update(new byte[]{0, 0, 0, 2}, 0, 4);
            second.doFinal(ha, 32);
            return fnFromHash40(ha);
        } finally {
            Arrays.fill(ha, (byte) 0);
        }
    }

    // -----------------------------------------------------------------
    // 签名主密钥与用户签名私钥
    // -----------------------------------------------------------------

    @Override
    public long signMasterKeyGenerate() {
        BigInteger ks = randomScalar();
        G2Point ppubs = SM9PureMath.P2.mul(ks);
        long h = nextHandle.incrementAndGet();
        signMasters.put(Long.valueOf(h), new SignMasterState(SM9PureMath.toBytes32(ks), ppubs));
        return h;
    }

    @Override
    public void signMasterKeyFree(long masterKey) {
        SignMasterState state = signMasters.remove(Long.valueOf(masterKey));
        if (state != null) {
            state.wipe();
        }
    }

    @Override
    public int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9PurePrimitives.writePemFile(fileUtf8, exportSignMaster(masterKey, passUtf8), true);
    }

    private byte[] exportSignMaster(long masterKey, byte[] passUtf8) {
        SignMasterState state = signMasters.get(Long.valueOf(masterKey));
        if (state == null || state.ksBytes == null || !SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return null;
        }
        byte[] ksDer = SM9PurePrimitives.derUnsignedInteger(state.ksBytes);
        byte[] inner = SM9PurePrimitives.derSeq(
            ksDer,
            SM9PurePrimitives.derBitOctets(state.ppubs.toUncompressedOctets()));
        Arrays.fill(ksDer, (byte) 0);
        try {
            byte[] epki = SM9PurePrimitives.encryptPkcs8ToDer(
                SM9PurePrimitives.OID_SM9,
                SM9PurePrimitives.OID_SM9_SIGN,
                inner,
                passUtf8,
                random);
            return SM9PurePrimitives.encodePem(SM9PurePrimitives.PEM_SIGN_MASTER_KEY, epki);
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
    }

    @Override
    public long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return importSignMaster(passUtf8, SM9PurePrimitives.readPemFile(fileUtf8));
    }

    private long importSignMaster(byte[] passUtf8, byte[] pem) {
        if (!SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return 0L;
        }
        byte[] epki = SM9PurePrimitives.decodePem(
            pem, SM9PurePrimitives.PEM_SIGN_MASTER_KEY, MAX_ENCRYPTED_KEY_PEM_DER);
        if (epki == null) {
            return 0L;
        }
        byte[] inner = SM9PurePrimitives.decryptPkcs8FromDer(
            epki, passUtf8, SM9PurePrimitives.OID_SM9, SM9PurePrimitives.OID_SM9_SIGN);
        if (inner == null) {
            return 0L;
        }
        try {
            DerReader top = new DerReader(inner, 0, inner.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0L;
            }
            byte[] ksBytes = seq.readScalar32();
            byte[] pointBytes = seq.readBitOctets();
            if (!seq.isAtEnd()) {
                Arrays.fill(ksBytes, (byte) 0);
                return 0L;
            }
            BigInteger ks = new BigInteger(1, ksBytes);
            if (ks.signum() <= 0 || ks.compareTo(SM9PureMath.N) >= 0) {
                Arrays.fill(ksBytes, (byte) 0);
                return 0L;
            }
            G2Point ppubs = G2Point.fromOctets(pointBytes);
            // 校验主公私钥配对一致性 Ppub-s == [ks]P2（同时覆盖 G2 子群校验）。
            if (ppubs == null || !SM9PureMath.P2.mul(ks).equalsAffine(ppubs)) {
                Arrays.fill(ksBytes, (byte) 0);
                return 0L;
            }
            long h = nextHandle.incrementAndGet();
            signMasters.put(Long.valueOf(h), new SignMasterState(ksBytes, ppubs));
            return h;
        } catch (IOException ex) {
            return 0L;
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
    }

    @Override
    public int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        return SM9PurePrimitives.writePemFile(fileUtf8, exportSignPublic(masterKey, false), false);
    }

    private byte[] exportSignPublic(long masterKey, boolean compressed) {
        SignMasterState state = signMasters.get(Long.valueOf(masterKey));
        if (state == null) {
            return null;
        }
        byte[] der = SM9PurePrimitives.derSeq(
            SM9PurePrimitives.derBitOctets(state.ppubs.toOctets(compressed)));
        return SM9PurePrimitives.encodePem(SM9PurePrimitives.PEM_SIGN_MASTER_PUBLIC_KEY, der);
    }

    @Override
    public long signMasterPublicKeyFromPem(byte[] fileUtf8) {
        return importSignPublic(SM9PurePrimitives.readPemFile(fileUtf8));
    }

    private long importSignPublic(byte[] pem) {
        byte[] der = SM9PurePrimitives.decodePem(
            pem, SM9PurePrimitives.PEM_SIGN_MASTER_PUBLIC_KEY, MAX_PUBLIC_KEY_PEM_DER);
        if (der == null) {
            return 0L;
        }
        try {
            DerReader top = new DerReader(der, 0, der.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0L;
            }
            byte[] pointBytes = seq.readBitOctets();
            if (!seq.isAtEnd()) {
                return 0L;
            }
            G2Point ppubs = G2Point.fromOctets(pointBytes);
            if (ppubs == null) {
                return 0L;
            }
            long h = nextHandle.incrementAndGet();
            signMasters.put(Long.valueOf(h), new SignMasterState(null, ppubs));
            return h;
        } catch (IOException ex) {
            return 0L;
        }
    }

    @Override
    public long signMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        SignMasterState state = signMasters.get(Long.valueOf(masterKey));
        if (state == null || state.ksBytes == null || idUtf8 == null || idUtf8.length == 0) {
            return 0L;
        }
        BigInteger ks = new BigInteger(1, state.ksBytes);
        BigInteger t1 = BigIntegers.modAdd(SM9PureMath.N, hash1(idUtf8, HID_SIGN), ks);
        if (t1.signum() == 0) {
            return 0L;
        }
        BigInteger t2 = BigIntegers.modMult(SM9PureMath.N, ks, BigIntegers.modOddInverse(SM9PureMath.N, t1));
        G1Point ds = SM9PureMath.P1.mul(t2);
        long h = nextHandle.incrementAndGet();
        signKeys.put(Long.valueOf(h), new SignKeyState(ds, state.ppubs, state.cachedG));
        return h;
    }

    @Override
    public void signKeyFree(long signKey) {
        SignKeyState state = signKeys.remove(Long.valueOf(signKey));
        if (state != null) {
            state.wipe();
        }
    }

    @Override
    public int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9PurePrimitives.writePemFile(fileUtf8, exportSignUser(signKey, passUtf8), true);
    }

    private byte[] exportSignUser(long signKey, byte[] passUtf8) {
        SignKeyState state = signKeys.get(Long.valueOf(signKey));
        if (state == null || state.ds == null || !SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return null;
        }
        byte[] dsOctets = state.ds.toUncompressedOctets();
        byte[] dsBitDer = SM9PurePrimitives.derBitOctets(dsOctets);
        byte[] inner = SM9PurePrimitives.derSeq(
            dsBitDer,
            SM9PurePrimitives.derBitOctets(state.ppubs.toUncompressedOctets()));
        Arrays.fill(dsOctets, (byte) 0);
        Arrays.fill(dsBitDer, (byte) 0);
        try {
            byte[] epki = SM9PurePrimitives.encryptPkcs8ToDer(
                SM9PurePrimitives.OID_SM9_SIGN,
                null,
                inner,
                passUtf8,
                random);
            return SM9PurePrimitives.encodePem(SM9PurePrimitives.PEM_SIGN_PRIVATE_KEY, epki);
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
    }

    @Override
    public long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return importSignUser(passUtf8, SM9PurePrimitives.readPemFile(fileUtf8));
    }

    private long importSignUser(byte[] passUtf8, byte[] pem) {
        if (!SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return 0L;
        }
        byte[] epki = SM9PurePrimitives.decodePem(
            pem, SM9PurePrimitives.PEM_SIGN_PRIVATE_KEY, MAX_ENCRYPTED_KEY_PEM_DER);
        if (epki == null) {
            return 0L;
        }
        byte[] inner = SM9PurePrimitives.decryptPkcs8FromDer(
            epki, passUtf8, SM9PurePrimitives.OID_SM9_SIGN, null);
        if (inner == null) {
            return 0L;
        }
        byte[] dsBytes = null;
        try {
            DerReader top = new DerReader(inner, 0, inner.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0L;
            }
            dsBytes = seq.readBitOctets();
            G1Point ds = G1Point.fromOctets(dsBytes);
            G2Point ppubs = G2Point.fromOctets(seq.readBitOctets());
            if (!seq.isAtEnd() || ds == null || ppubs == null) {
                return 0L;
            }
            long h = nextHandle.incrementAndGet();
            signKeys.put(Long.valueOf(h), new SignKeyState(ds, ppubs, null));
            return h;
        } catch (IOException ex) {
            return 0L;
        } finally {
            if (dsBytes != null) {
                Arrays.fill(dsBytes, (byte) 0);
            }
            Arrays.fill(inner, (byte) 0);
        }
    }

    // -----------------------------------------------------------------
    // 签名 / 验签流式上下文
    // -----------------------------------------------------------------

    @Override
    public long signCtxNew() {
        long h = nextHandle.incrementAndGet();
        signCtxs.put(Long.valueOf(h), new SignCtxState());
        return h;
    }

    @Override
    public void signCtxFree(long ctx) {
        SignCtxState state = signCtxs.remove(Long.valueOf(ctx));
        if (state != null) {
            state.wipe();
        }
    }

    @Override
    public int signInit(long ctx) {
        SignCtxState state = signCtxs.get(Long.valueOf(ctx));
        if (state == null) {
            return 0;
        }
        state.init();
        return 1;
    }

    @Override
    public int signUpdate(long ctx, byte[] data, int offset, int length) {
        SignCtxState state = signCtxs.get(Long.valueOf(ctx));
        if (state == null || !state.initialized || data == null
            || offset < 0 || length < 0 || offset > data.length || length > data.length - offset) {
            return 0;
        }
        if (length > 0) {
            state.sm3.update(data, offset, length);
        }
        return 1;
    }

    @Override
    public byte[] signFinish(long ctx, long signKey) {
        return signFinish(ctx, signKey, false);
    }

    private byte[] signFinish(long ctx, long signKey, boolean compressed) {
        SignCtxState ctxState = signCtxs.get(Long.valueOf(ctx));
        SignKeyState keyState = signKeys.get(Long.valueOf(signKey));
        if (ctxState == null || !ctxState.initialized || keyState == null || keyState.ds == null) {
            return null;
        }
        ctxState.initialized = false;
        Fp12 g = keyState.pairingG();
        BigInteger h;
        BigInteger l;
        while (true) {
            BigInteger r = randomScalar();
            byte[] wBytes = g.powPublicBase(r).toBytes();
            try {
                h = hash2FromCtx(ctxState.sm3, wBytes);
            } finally {
                Arrays.fill(wBytes, (byte) 0);
            }
            l = BigIntegers.modSubtract(SM9PureMath.N, r, h);
            if (l.signum() != 0) {
                break;
            }
        }
        G1Point s = keyState.ds.mul(l);
        return SM9PurePrimitives.derSeq(
            SM9PurePrimitives.derOctetString(SM9PureMath.toBytes32(h)),
            SM9PurePrimitives.derBitOctets(s.toOctets(compressed)));
    }

    @Override
    public int verifyInit(long ctx) {
        return signInit(ctx);
    }

    @Override
    public int verifyUpdate(long ctx, byte[] data, int offset, int length) {
        return signUpdate(ctx, data, offset, length);
    }

    @Override
    public int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8) {
        SignCtxState ctxState = signCtxs.get(Long.valueOf(ctx));
        SignMasterState mpkState = signMasters.get(Long.valueOf(masterPublicKey));
        if (ctxState == null || !ctxState.initialized || mpkState == null
            || signature == null || signature.length == 0 || signature.length > 104
            || idUtf8 == null || idUtf8.length == 0) {
            return 0;
        }
        try {
            DerReader top = new DerReader(signature, 0, signature.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0;
            }
            byte[] hBytes = seq.readOctetString();
            byte[] sBytes = seq.readBitOctets();
            if (!seq.isAtEnd() || hBytes.length != 32) {
                return 0;
            }
            BigInteger h = new BigInteger(1, hBytes);
            if (h.signum() <= 0 || h.compareTo(SM9PureMath.N) >= 0) {
                return 0;
            }
            G1Point s = G1Point.fromOctets(sBytes);
            if (s == null) {
                return 0;
            }

            Fp12 g = mpkState.pairingG();
            Fp12 t = g.powPublicBase(h);
            BigInteger h1 = hash1(idUtf8, HID_SIGN);
            G2Point p = SM9PureMath.P2.mul(h1).addFull(mpkState.ppubs);
            if (p.isInfinity()) {
                return 0;
            }
            Fp12 u = SM9PureMath.pairing(p, s);
            byte[] wBytes = u.mul(t).toBytes();
            BigInteger h2 = hash2FromCtx(ctxState.sm3, wBytes);
            Arrays.fill(wBytes, (byte) 0);
            return h.equals(h2) ? 1 : 0;
        } catch (IOException ex) {
            return 0;
        }
    }

    // -----------------------------------------------------------------
    // 加密主密钥、用户解密私钥与 IBE 加解密
    // -----------------------------------------------------------------

    @Override
    public long encMasterKeyGenerate() {
        BigInteger ke = randomScalar();
        G1Point ppube = SM9PureMath.P1.mul(ke);
        long h = nextHandle.incrementAndGet();
        encMasters.put(Long.valueOf(h), new EncMasterState(SM9PureMath.toBytes32(ke), ppube));
        return h;
    }

    @Override
    public void encMasterKeyFree(long masterKey) {
        EncMasterState state = encMasters.remove(Long.valueOf(masterKey));
        if (state != null) {
            state.wipe();
        }
    }

    @Override
    public int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9PurePrimitives.writePemFile(fileUtf8, exportEncMaster(masterKey, passUtf8), true);
    }

    private byte[] exportEncMaster(long masterKey, byte[] passUtf8) {
        EncMasterState state = encMasters.get(Long.valueOf(masterKey));
        if (state == null || state.keBytes == null || !SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return null;
        }
        byte[] keDer = SM9PurePrimitives.derUnsignedInteger(state.keBytes);
        byte[] inner = SM9PurePrimitives.derSeq(
            keDer,
            SM9PurePrimitives.derBitOctets(state.ppube.toUncompressedOctets()));
        Arrays.fill(keDer, (byte) 0);
        try {
            byte[] epki = SM9PurePrimitives.encryptPkcs8ToDer(
                SM9PurePrimitives.OID_SM9,
                SM9PurePrimitives.OID_SM9_ENCRYPT,
                inner,
                passUtf8,
                random);
            return SM9PurePrimitives.encodePem(SM9PurePrimitives.PEM_ENC_MASTER_KEY, epki);
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
    }

    @Override
    public long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return importEncMaster(passUtf8, SM9PurePrimitives.readPemFile(fileUtf8));
    }

    private long importEncMaster(byte[] passUtf8, byte[] pem) {
        if (!SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return 0L;
        }
        byte[] epki = SM9PurePrimitives.decodePem(
            pem, SM9PurePrimitives.PEM_ENC_MASTER_KEY, MAX_ENCRYPTED_KEY_PEM_DER);
        if (epki == null) {
            return 0L;
        }
        byte[] inner = SM9PurePrimitives.decryptPkcs8FromDer(
            epki, passUtf8, SM9PurePrimitives.OID_SM9, SM9PurePrimitives.OID_SM9_ENCRYPT);
        if (inner == null) {
            return 0L;
        }
        try {
            DerReader top = new DerReader(inner, 0, inner.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0L;
            }
            byte[] keBytes = seq.readScalar32();
            byte[] pointBytes = seq.readBitOctets();
            if (!seq.isAtEnd()) {
                Arrays.fill(keBytes, (byte) 0);
                return 0L;
            }
            BigInteger ke = new BigInteger(1, keBytes);
            if (ke.signum() <= 0 || ke.compareTo(SM9PureMath.N) >= 0) {
                Arrays.fill(keBytes, (byte) 0);
                return 0L;
            }
            G1Point ppube = G1Point.fromOctets(pointBytes);
            // 校验主公私钥配对一致性 Ppub-e == [ke]P1。
            if (ppube == null || !SM9PureMath.P1.mul(ke).equalsAffine(ppube)) {
                Arrays.fill(keBytes, (byte) 0);
                return 0L;
            }
            long h = nextHandle.incrementAndGet();
            encMasters.put(Long.valueOf(h), new EncMasterState(keBytes, ppube));
            return h;
        } catch (IOException ex) {
            return 0L;
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
    }

    @Override
    public int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) {
        return SM9PurePrimitives.writePemFile(fileUtf8, exportEncPublic(masterKey, false), false);
    }

    private byte[] exportEncPublic(long masterKey, boolean compressed) {
        EncMasterState state = encMasters.get(Long.valueOf(masterKey));
        if (state == null) {
            return null;
        }
        byte[] der = SM9PurePrimitives.derSeq(
            SM9PurePrimitives.derBitOctets(state.ppube.toOctets(compressed)));
        return SM9PurePrimitives.encodePem(SM9PurePrimitives.PEM_ENC_MASTER_PUBLIC_KEY, der);
    }

    @Override
    public long encMasterPublicKeyFromPem(byte[] fileUtf8) {
        return importEncPublic(SM9PurePrimitives.readPemFile(fileUtf8));
    }

    private long importEncPublic(byte[] pem) {
        byte[] der = SM9PurePrimitives.decodePem(
            pem, SM9PurePrimitives.PEM_ENC_MASTER_PUBLIC_KEY, MAX_PUBLIC_KEY_PEM_DER);
        if (der == null) {
            return 0L;
        }
        try {
            DerReader top = new DerReader(der, 0, der.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0L;
            }
            G1Point ppube = G1Point.fromOctets(seq.readBitOctets());
            if (!seq.isAtEnd() || ppube == null) {
                return 0L;
            }
            long h = nextHandle.incrementAndGet();
            encMasters.put(Long.valueOf(h), new EncMasterState(null, ppube));
            return h;
        } catch (IOException ex) {
            return 0L;
        }
    }

    @Override
    public long encMasterKeyExtractKey(long masterKey, byte[] idUtf8) {
        return extractEncKey(masterKey, idUtf8, HID_ENC);
    }

    long extractEncKey(long masterKey, byte[] idUtf8, byte hid) {
        EncMasterState state = encMasters.get(Long.valueOf(masterKey));
        if (state == null || state.keBytes == null || idUtf8 == null || idUtf8.length == 0) {
            return 0L;
        }
        BigInteger ke = new BigInteger(1, state.keBytes);
        BigInteger t1 = BigIntegers.modAdd(SM9PureMath.N, hash1(idUtf8, hid), ke);
        if (t1.signum() == 0) {
            return 0L;
        }
        BigInteger t2 = BigIntegers.modMult(SM9PureMath.N, ke, BigIntegers.modOddInverse(SM9PureMath.N, t1));
        G2Point de = SM9PureMath.P2.mul(t2);
        long h = nextHandle.incrementAndGet();
        encKeys.put(Long.valueOf(h), new EncKeyState(de, state.ppube, state.cachedG));
        return h;
    }

    @Override
    public void encKeyFree(long encKey) {
        EncKeyState state = encKeys.remove(Long.valueOf(encKey));
        if (state != null) {
            state.wipe();
        }
    }

    @Override
    public int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8) {
        return SM9PurePrimitives.writePemFile(fileUtf8, exportEncUser(encKey, passUtf8), true);
    }

    private byte[] exportEncUser(long encKey, byte[] passUtf8) {
        EncKeyState state = encKeys.get(Long.valueOf(encKey));
        if (state == null || state.de == null || !SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return null;
        }
        byte[] deOctets = state.de.toUncompressedOctets();
        byte[] deBitDer = SM9PurePrimitives.derBitOctets(deOctets);
        byte[] inner = SM9PurePrimitives.derSeq(
            deBitDer,
            SM9PurePrimitives.derBitOctets(state.ppube.toUncompressedOctets()));
        Arrays.fill(deOctets, (byte) 0);
        Arrays.fill(deBitDer, (byte) 0);
        try {
            byte[] epki = SM9PurePrimitives.encryptPkcs8ToDer(
                SM9PurePrimitives.OID_SM9_ENCRYPT,
                null,
                inner,
                passUtf8,
                random);
            return SM9PurePrimitives.encodePem(SM9PurePrimitives.PEM_ENC_PRIVATE_KEY, epki);
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
    }

    @Override
    public long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) {
        return importEncUser(passUtf8, SM9PurePrimitives.readPemFile(fileUtf8));
    }

    private long importEncUser(byte[] passUtf8, byte[] pem) {
        if (!SM9PurePrimitives.checkPasswordBytes(passUtf8)) {
            return 0L;
        }
        byte[] epki = SM9PurePrimitives.decodePem(
            pem, SM9PurePrimitives.PEM_ENC_PRIVATE_KEY, MAX_ENCRYPTED_KEY_PEM_DER);
        if (epki == null) {
            return 0L;
        }
        byte[] inner = SM9PurePrimitives.decryptPkcs8FromDer(
            epki, passUtf8, SM9PurePrimitives.OID_SM9_ENCRYPT, null);
        if (inner == null) {
            return 0L;
        }
        byte[] deBytes = null;
        try {
            DerReader top = new DerReader(inner, 0, inner.length);
            DerReader seq = top.readSequence();
            if (!top.isAtEnd()) {
                return 0L;
            }
            deBytes = seq.readBitOctets();
            G2Point de = G2Point.fromOctets(deBytes);
            G1Point ppube = G1Point.fromOctets(seq.readBitOctets());
            if (!seq.isAtEnd() || de == null || ppube == null) {
                return 0L;
            }
            long h = nextHandle.incrementAndGet();
            encKeys.put(Long.valueOf(h), new EncKeyState(de, ppube, null));
            return h;
        } catch (IOException ex) {
            return 0L;
        } finally {
            if (deBytes != null) {
                Arrays.fill(deBytes, (byte) 0);
            }
            Arrays.fill(inner, (byte) 0);
        }
    }

    // v2 的控制字与 JNI、FFM 共用，长度以字节为单位。
    public long sm9Open(int op, long handle, int flags, byte[] a, byte[] b) {
        if (op == 20) {
            return openExchange(handle, flags, a, b, HID_ENC);
        }
        if (handle != 0L || flags != 0 || a == null || b == null) {
            return 0L;
        }
        switch (op) {
            case 1: return importSignMaster(a, b);
            case 2: return a.length == 0 ? importSignPublic(b) : 0L;
            case 3: return importSignUser(a, b);
            case 4: return importEncMaster(a, b);
            case 5: return a.length == 0 ? importEncPublic(b) : 0L;
            case 6: return importEncUser(a, b);
            default: return 0L;
        }
    }

    public byte[] sm9Call(int op, long handle, int flags, byte[] a, byte[] b) {
        if (op >= 21 && op <= 23) {
            return exchange(op, handle, flags, a, b);
        }
        if (a == null || b == null) {
            return null;
        }
        if (op >= 1 && op <= 6) {
            if (b.length != 0 || (flags != 0 && (flags != 256 || (op != 2 && op != 5)))) {
                return null;
            }
            switch (op) {
                case 1: return exportSignMaster(handle, a);
                case 2: return a.length == 0 ? exportSignPublic(handle, flags == 256) : null;
                case 3: return exportSignUser(handle, a);
                case 4: return exportEncMaster(handle, a);
                case 5: return a.length == 0 ? exportEncPublic(handle, flags == 256) : null;
                default: return exportEncUser(handle, a);
            }
        }
        if (a.length == 0) {
            return null;
        }
        if (op == SM9V2.SIGN_KEY_MATCHES_ID) {
            if (flags != 0 || b.length != 0) return null;
            SignKeyState key = signKeys.get(Long.valueOf(handle));
            if (key == null || key.ds == null) return null;
            // 与 Rust SignUser::matches_identity 一致，核对内嵌主公钥下的用户私钥归属。
            G2Point p = SM9PureMath.P2.mul(hash1(a, HID_SIGN)).addFull(key.ppubs);
            boolean matches = !p.isInfinity() && SM9PureMath.pairing(p, key.ds).sameValue(key.pairingG());
            return new byte[]{(byte) (matches ? 1 : 0)};
        }
        if (op == SM9V2.ENC_KEY_MATCHES_ID) {
            if (flags != 0 || b.length != 0) return null;
            EncKeyState key = encKeys.get(Long.valueOf(handle));
            if (key == null || key.de == null) return null;
            // 与 Rust EncUser::matches_identity 一致，核对内嵌主公钥下的用户解密私钥归属。
            G1Point q = SM9PureMath.P1.mul(hash1(a, HID_ENC)).add(key.ppube);
            boolean matches = !q.isInfinity() && SM9PureMath.pairing(key.de, q).sameValue(key.pairingG());
            return new byte[]{(byte) (matches ? 1 : 0)};
        }
        if (op == 14) {
            if (flags != 0 || a.length != Long.BYTES || b.length != 0) return null;
            return signFinish(handle, java.nio.ByteBuffer.wrap(a).getLong(), true);
        }
        if (op == 10 || op == 11) {
            SM9PureIbe options = SM9PureIbe.options(flags, op == 10);
            if (options == null) {
                return null;
            }
            return op == 10 ? encrypt(handle, a, b, options) : decrypt(handle, a, b, options);
        }
        if (op == 12 && b.length == 0 && validLength(flags & ~COMPRESSED)) {
            int len = flags & ~COMPRESSED;
            Encapsulation enc = encapsulate(handle, a, len, len, (flags & COMPRESSED) != 0);
            if (enc == null) {
                return null;
            }
            try {
                byte[] result = Arrays.copyOf(enc.point, enc.point.length + len);
                System.arraycopy(enc.key, 0, result, enc.point.length, len);
                return result;
            } finally {
                Arrays.fill(enc.key, (byte) 0);
            }
        }
        if (op == 13 && validLength(flags)) {
            return decapsulate(handle, a, b, flags, flags);
        }
        return null;
    }

    public void sm9Close(long handle) {
        SM9PureExchange session = exchanges.remove(handle);
        if (session != null) {
            session.close();
        }
    }

    private static boolean validLength(int len) {
        return len >= 1 && len <= MAX_DERIVED_KEY_BYTES;
    }

    private static final class Encapsulation {
        final byte[] point;
        final byte[] key;

        Encapsulation(byte[] point, byte[] key) {
            this.point = point;
            this.key = key;
        }
    }

    // KEM 检查整个 K，IBE 只检查 K1，密文点的压缩方式不改变 KDF 转录。
    private Encapsulation encapsulate(long master, byte[] id, int len, int checkedLen, boolean compressed) {
        EncMasterState state = encMasters.get(master);
        if (state == null) {
            return null;
        }
        G1Point q = SM9PureMath.P1.mul(hash1(id, HID_ENC)).add(state.ppube);
        if (q.isInfinity()) {
            return null;
        }
        Fp12 g = state.pairingG();
        while (true) {
            BigInteger r = randomScalar();
            G1Point c = q.mul(r);
            byte[] key = derive(c, g.powPublicBase(r), id, len, checkedLen);
            if (key != null) {
                return new Encapsulation(c.toOctets(compressed), key);
            }
        }
    }

    private byte[] decapsulate(long user, byte[] id, byte[] encoded, int len, int checkedLen) {
        EncKeyState state = encKeys.get(user);
        G2Point de = state == null ? null : state.de;
        if (de == null) {
            return null;
        }
        G1Point c = G1Point.fromOctets(encoded);
        return c == null ? null : derive(c, SM9PureMath.pairing(de, c), id, len, checkedLen);
    }

    private byte[] derive(G1Point c, Fp12 w, byte[] id, int len, int checkedLen) {
        byte[] wBytes = w.toBytes();
        try {
            byte[] key = kdf.derive(c.xyBytes(), wBytes, id, len);
            if (isAllZero(key, checkedLen)) {
                Arrays.fill(key, (byte) 0);
                return null;
            }
            return key;
        } finally {
            Arrays.fill(wBytes, (byte) 0);
        }
    }

    // 只在包内历史向量测试传 02，公开入口固定与加密私钥相同的 03。
    long openExchange(long user, int flags, byte[] self, byte[] peer, byte hid) {
        int len = flags & ~(COMPRESSED | RESPONDER | CONFIRM);
        EncKeyState state = encKeys.get(user);
        G2Point de = state == null ? null : state.de;
        if (de == null || !validLength(len) || self == null || self.length == 0 || peer == null || peer.length == 0) {
            return 0L;
        }
        byte[] peerId = peer.clone();
        G1Point q = SM9PureMath.P1.mul(hash1(peerId, hid)).add(state.ppube);
        if (q.isInfinity()) {
            return 0L;
        }
        BigInteger r = randomScalar();
        SM9PureExchange session = new SM9PureExchange(self.clone(), peerId, state.pairingG(), de, r, q.mul(r), len,
            (flags & RESPONDER) != 0, (flags & CONFIRM) != 0, (flags & COMPRESSED) != 0);
        long h = nextHandle.incrementAndGet();
        exchanges.put(h, session);
        return h;
    }

    private byte[] exchange(int op, long handle, int flags, byte[] a, byte[] b) {
        SM9PureExchange session = exchanges.get(handle);
        if (session == null) {
            return null;
        }
        synchronized (session) {
            // Reading the public point never consumes a session, even on
            // invalid input. Every failed receive or confirm is terminal.
            boolean keep = op == 21;
            try {
                if (flags != 0 || a == null || b == null) {
                    return null;
                }
                if (op == 21 && a.length == 0 && b.length == 0) {
                    return session.publicPoint();
                }
                if (op == 22) {
                    byte[] result = session.receive(a, b);
                    keep = result != null && session.awaitingConfirmation();
                    return result;
                }
                return op == 23 && b.length == 0 ? session.confirm(a) : null;
            } finally {
                if (!keep) {
                    // 即使并发 close 已摘掉句柄，也须在当前临界区内销毁状态。
                    exchanges.remove(handle, session);
                    session.close();
                }
            }
        }
    }

    private static boolean isAllZero(byte[] buf, int len) {
        int acc = 0;
        for (int i = 0; i < len; i++) {
            acc |= (buf[i] & 0xff);
        }
        return acc == 0;
    }

    @Override
    public byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext) {
        return encrypt(masterPublicKey, idUtf8, plaintext, SM9PureIbe.LEGACY_WRITE);
    }

    private byte[] encrypt(long master, byte[] id, byte[] plain, SM9PureIbe options) {
        if (id == null || id.length == 0 || plain == null || !options.validPlainLength(plain.length)) {
            return null;
        }
        int k1Len = options.keyLength(plain.length);
        Encapsulation enc = encapsulate(master, id, Math.addExact(k1Len, 32), k1Len, options.compressed);
        if (enc == null) {
            return null;
        }
        try {
            return options.encrypt(enc.point, enc.key, plain, random);
        } finally {
            Arrays.fill(enc.key, (byte) 0);
        }
    }

    @Override
    public byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext) {
        return decrypt(encKey, idUtf8, ciphertext, SM9PureIbe.LEGACY_READ);
    }

    private byte[] decrypt(long user, byte[] id, byte[] cipher, SM9PureIbe options) {
        if (id == null || id.length == 0 || cipher == null) {
            return null;
        }
        SM9PureIbe.Ciphertext ct;
        try {
            ct = options.parse(cipher);
        } catch (IOException ex) {
            return null;
        }
        if (ct == null) {
            return null;
        }
        int k1Len = options.keyLength(ct.c2.length);
        byte[] key = decapsulate(user, id, ct.c1, Math.addExact(k1Len, 32), k1Len);
        if (key == null) {
            return null;
        }
        try {
            return options.decrypt(ct, key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
