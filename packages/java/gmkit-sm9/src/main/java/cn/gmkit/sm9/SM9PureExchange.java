package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.Fp12;
import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

import static cn.gmkit.sm9.SM9PurePrimitives.sm3;
import static cn.gmkit.sm9.SM9PurePrimitives.sm3Kdf;

/** 一次 SM9 交换。后端持有本对象监视器时才推进状态，关闭操作与推进互斥。 */
final class SM9PureExchange {
    private final byte[] self;
    private final byte[] peer;
    private final Fp12 publicPairing;
    private final G1Point local;
    private final int len;
    private final boolean responder;
    private final boolean confirm;
    private final boolean compressed;
    private final byte[] scalar;
    private G2Point de;
    private byte[] pendingKey;
    private byte[] expected;

    SM9PureExchange(byte[] self, byte[] peer, Fp12 publicPairing, G2Point de, BigInteger r, G1Point local,
                    int len, boolean responder, boolean confirm, boolean compressed) {
        this.self = self;
        this.peer = peer;
        this.publicPairing = publicPairing;
        this.de = de;
        this.scalar = SM9PureMath.toBytes32(r);
        this.local = local;
        this.len = len;
        this.responder = responder;
        this.confirm = confirm;
        this.compressed = compressed;
    }

    byte[] publicPoint() {
        return de == null && pendingKey == null ? null : local.toOctets(compressed);
    }

    boolean awaitingConfirmation() {
        return pendingKey != null;
    }

    byte[] receive(byte[] encoded, byte[] proof) {
        if (de == null || proof.length != (confirm && !responder ? 32 : 0)) {
            return null;
        }
        G1Point remote = G1Point.fromOctets(encoded);
        if (remote == null) {
            return null;
        }

        BigInteger r = new BigInteger(1, scalar);
        Fp12 localPair = publicPairing.powPublicBase(r);
        Fp12 remotePair = SM9PureMath.pairing(de, remote);
        Fp12 shared = remotePair.pow(r);
        de = null;
        Arrays.fill(scalar, (byte) 0);

        // 双方都按 A、B 顺序转录，点格式仅影响传输，不进入确认值和会话密钥。
        byte[] a = responder ? peer : self;
        byte[] b = responder ? self : peer;
        byte[] ra = (responder ? remote : local).xyBytes();
        byte[] rb = (responder ? local : remote).xyBytes();
        byte[] g1 = (responder ? remotePair : localPair).toBytes();
        byte[] g2 = (responder ? localPair : remotePair).toBytes();
        byte[] g3 = shared.toBytes();
        byte[] inner = null;
        byte[] s1 = null;
        byte[] s2 = null;
        byte[] key = null;
        try {
            if (!confirm) {
                return sm3Kdf(len, a, b, ra, rb, g1, g2, g3);
            }
            inner = sm3(g2, g3, a, b, ra, rb);
            s1 = sm3(new byte[]{(byte) 0x82}, g1, inner);
            if (!responder && !MessageDigest.isEqual(s1, proof)) {
                return null;
            }
            s2 = sm3(new byte[]{(byte) 0x83}, g1, inner);
            key = sm3Kdf(len, a, b, ra, rb, g1, g2, g3);
            if (responder) {
                // 响应方保留候选密钥直至 S2 通过验证。这里只允许返回 S1。
                pendingKey = key;
                expected = s2;
                return s1.clone();
            }
            byte[] result = Arrays.copyOf(key, len + 32);
            System.arraycopy(s2, 0, result, len, 32);
            return result;
        } finally {
            wipe(g1);
            wipe(g2);
            wipe(g3);
            wipe(inner);
            wipe(s1);
            if (pendingKey == null) {
                wipe(s2);
                wipe(key);
            }
        }
    }

    byte[] confirm(byte[] proof) {
        return pendingKey != null && proof.length == 32 && MessageDigest.isEqual(expected, proof)
            ? pendingKey.clone() : null;
    }

    synchronized void close() {
        de = null;
        wipe(scalar);
        wipe(pendingKey);
        wipe(expected);
        pendingKey = null;
        expected = null;
        wipe(self);
        wipe(peer);
    }

    private static void wipe(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }
}
