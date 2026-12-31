package cn.gmkit.sm9.consumer;

import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9SignKey;
import cn.gmkit.sm9.SM9SignMasterKey;

import java.security.Provider;
import java.security.Security;
import java.util.Arrays;

/** 只调用公开 API，独立验证模块依赖解析和手工 classpath 诊断。 */
public final class SM9ConsumerSmoke {
    private SM9ConsumerSmoke() {
    }

    public static void main(String[] args) {
        if ("missing".equals(args[0])) {
            if (SM9.isAvailable() || SM9.nativeLoadErrorMessage() == null
                    || !SM9.nativeLoadErrorMessage().contains("bcprov-jdk18on")) {
                throw new AssertionError("Expected a missing or incompatible bcprov diagnostic");
            }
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
}
