package cn.gmkit.sm9.consumer;

import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9Exception;
import cn.gmkit.sm9.SM9KeyPackage;
import cn.gmkit.sm9.SM9SignKey;
import cn.gmkit.sm9.SM9SignMasterKey;
import cn.gmkit.sm9.Sm9KemEncapsulation;

import java.security.Provider;
import java.security.Security;
import java.util.Arrays;

/** 只调用公开 API，独立验证模块依赖解析和手工 classpath 诊断。 */
public final class SM9ConsumerSmoke {
    private static final String KEM_RAW_HEX =
            "041edee2c3f465914491de44cefb2cb434ab02c308d9dc5e2067b4fed5aaac8a0f"
                    + "1c9b4c435eca35ab83bb734174c0f78fde81a53374aff3b3602bbc5e37be9a4c";
    private static final String KEM_COMPRESSED_HEX =
            "021edee2c3f465914491de44cefb2cb434ab02c308d9dc5e2067b4fed5aaac8a0f";
    private static final String KEM_LOCAL_HEX =
            "306604204ff5cf86d2ad40c8f4bac98d76abdbde0c0e2f0a829d3f911ef5b2bce0695480"
                    + "034200" + KEM_RAW_HEX;

    private SM9ConsumerSmoke() {
    }

    public static void main(String[] args) {
        if ("missing".equals(args[0])) {
            if (SM9.isAvailable() || SM9.nativeLoadErrorMessage() == null
                    || !SM9.nativeLoadErrorMessage().contains("bcprov-jdk18on")) {
                throw new AssertionError("Expected a missing or incompatible bcprov diagnostic");
            }
            verifyOfflineKeyPackageWithoutBc();
            System.out.println("SM9 dependency diagnostic passed");
            return;
        }

        Provider[] before = Security.getProviders();
        if (!SM9.isAvailable() || !SM9.nativeVersion().contains("Pure-Java")) {
            throw new AssertionError(SM9.nativeVersion() + " " + SM9.nativeLoadErrorMessage());
        }
        String id = "consumer@gmkit.cn";
        byte[] message = {1, 2, 3};
        try (SM9SignMasterKey master = SM9.generateSignMasterKey();
             SM9SignKey key = master.extractKey(id)) {
            if (!SM9.verify(master, id, message, SM9.sign(key, message))) {
                throw new AssertionError("Signature verification failed");
            }
        }
        if (!Arrays.equals(before, Security.getProviders())) {
            throw new AssertionError("Global JCA providers changed");
        }
        System.out.println("SM9 consumer passed on " + args[0]);
    }

    private static void verifyOfflineKeyPackageWithoutBc() {
        byte[] raw = hex(KEM_RAW_HEX);
        byte[] compressed = hex(KEM_COMPRESSED_HEX);
        byte[] local = hex(KEM_LOCAL_HEX);
        try (Sm9KemEncapsulation pkg = SM9KeyPackage.decode(local)) {
            if (!Arrays.equals(local, SM9KeyPackage.encode(pkg))
                    || !Arrays.equals(raw, SM9KeyPackage.fromDer(pkg.ciphertextDer()))
                    || !Arrays.equals(compressed, SM9KeyPackage.fromDer(SM9KeyPackage.toDer(compressed)))) {
                throw new AssertionError("Offline SM9KeyPackage codec mismatch without bcprov");
            }
        }
        byte[] offCurve = Arrays.copyOf(raw, raw.length);
        offCurve[offCurve.length - 1] ^= 1;
        try {
            SM9KeyPackage.toDer(offCurve);
            throw new AssertionError("Expected off-curve G1 rejection without bcprov");
        } catch (SM9Exception expected) {
            // Expected without requiring Bouncy Castle on the classpath.
        }
    }

    private static byte[] hex(String text) {
        byte[] out = new byte[text.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(text.charAt(i * 2), 16);
            int lo = Character.digit(text.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
