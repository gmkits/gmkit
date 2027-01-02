package cn.gmkit.sm9;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.stream.Stream;

/**
 * 针对打包后 {@code gmkit-sm9} Multi-Release JAR 的无 JUnit 依赖独立进程冒烟验收工具，
 * 覆盖 JNI（JDK 8~21）、Panama FFM（JDK 22+ 开启原生访问）与零警告 Pure-Java 三种运行时模式。
 */
public final class SM9PackagedRuntimeSmoke {

    private SM9PackagedRuntimeSmoke() {
    }

    public static void main(String[] args) throws Exception {
        if (!SM9.isAvailable()) {
            throw new IllegalStateException(SM9.nativeLoadErrorMessage());
        }
        String expectedBackend = System.getProperty("gmkit.sm9.expectBackend");
        SM9Backend backend = SM9Dispatcher.backend();
        String actual = backend instanceof SM9PureBackend ? "Pure-Java"
                : backend instanceof SM9JniBackend ? "JNI" : "FFM";
        if (expectedBackend != null && !expectedBackend.equals(actual)) {
            throw new IllegalStateException("Expected " + expectedBackend + ", got " + actual);
        }
        if (SM9.capabilityLevel() != 2 || SM9.nativeAbiVersion() != (backend.isNative() ? 2 : 0)) {
            throw new IllegalStateException("SM9 v2 required, got " + SM9.nativeVersion());
        }
        // Exercise public-key import before generation, also on a cold Java 8 VM.
        SM9PublicVectorsTest.main(new String[0]);
        verifyV2();
        String expectedVersion = System.getProperty("gmkit.sm9.expectVersion");
        if (expectedVersion != null && !expectedVersion.trim().isEmpty()) {
            String actualVersion = SM9.nativeVersion();
            if (actualVersion == null || !actualVersion.contains(expectedVersion.trim())) {
                throw new IllegalStateException(
                    "Unexpected SM9 backend version: expected substring [" + expectedVersion
                        + "], got [" + actualVersion + "]");
            }
        }

        String[] identities = {"用户-发布", "release-😊", "  spaced-release  ", "release\u0000id"};
        byte[] message = "gmkit-sm9-packaged-runtime".getBytes(StandardCharsets.UTF_8);
        for (String id : identities) {
            try (SM9SignMasterKey master = SM9.generateSignMasterKey();
                 SM9SignKey signKey = master.extractKey(id)) {
                byte[] signature = SM9.sign(signKey, message);
                if (!SM9.verify(master, id, message, signature)) {
                    throw new IllegalStateException("SM9 packaged signature verification failed for identity");
                }
            }

            byte[] plaintext = "gmkit-sm9-packaged-ibe".getBytes(StandardCharsets.UTF_8);
            try (SM9EncMasterKey master = SM9.generateEncMasterKey();
                 SM9EncKey encKey = master.extractKey(id)) {
                byte[] ciphertext = SM9.encrypt(master, id, plaintext);
                if (!Arrays.equals(plaintext, SM9.decrypt(encKey, ciphertext))) {
                    throw new IllegalStateException("SM9 packaged encryption round-trip failed for identity");
                }
            }
        }

        // 最终聚合 JAR 必须能处理标准 UTF-8 口令和 Unicode 文件路径，并在退出前清理临时目录。
        Path pemDirectory = Files.createTempDirectory("gmkit-sm9-发布-😊-");
        try {
            String masterFile = pemDirectory.resolve("签名主密钥.pem").toString();
            String password = "密钥-😊-Passw0rd!";
            try (SM9SignMasterKey master = SM9.generateSignMasterKey()) {
                master.exportEncryptedMasterKeyInfoPem(password, masterFile);
            }
            try (SM9SignMasterKey imported =
                     SM9SignMasterKey.importEncryptedMasterKeyInfoPem(password, masterFile);
                 SM9SignKey signKey = imported.extractKey("用户-发布")) {
                byte[] signature = SM9.sign(signKey, message);
                if (!SM9.verify(imported, "用户-发布", message, signature)) {
                    throw new IllegalStateException("SM9 packaged Unicode PEM round-trip failed");
                }

                String userKeyFile = pemDirectory.resolve("用户签名私钥.pem").toString();
                signKey.exportEncryptedPrivateKeyInfoPem(password, userKeyFile);
                try (SM9SignKey importedUserKey =
                         SM9SignKey.importEncryptedPrivateKeyInfoPem(password, userKeyFile, "用户-发布");
                     SM9Signature streaming = new SM9Signature(true)) {
                    streaming.update(message, 0, 10);
                    streaming.update(message, 10, message.length - 10);
                    byte[] streamedSig = streaming.sign(importedUserKey);
                    streaming.reset(false);
                    streaming.update(message);
                    if (!streaming.verify(streamedSig, imported, "用户-发布")) {
                        throw new IllegalStateException("SM9 packaged streaming signature/reset verification failed");
                    }
                }
            }
        } finally {
            try (Stream<Path> walk = Files.walk(pemDirectory)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                    try {
                        Files.deleteIfExists(p);
                    } catch (IOException ignored) {
                        // Windows 文件句柄延迟释放时忽略
                    }
                });
            }
        }

        SM9SignMasterKey closedHandle = SM9.generateSignMasterKey();
        closedHandle.close();
        closedHandle.close();
        boolean postCloseRejected = false;
        try {
            closedHandle.extractKey("closed-check");
        } catch (SM9Exception expected) {
            postCloseRejected = true;
        }
        if (!postCloseRejected) {
            throw new IllegalStateException("Closed SM9 handle must reject native operations");
        }

        System.out.println("SM9 packaged runtime passed: " + SM9.nativePlatform() + " [" + SM9.nativeVersion() + "]");
    }

    private static void verifyV2() {
        byte[] message = "sm9-0.11".getBytes(StandardCharsets.UTF_8);
        try (SM9SignMasterKey master = SM9.generateSignMasterKey();
             SM9SignKey user = master.extractKey("Bob");
             SM9SignKey copy = SM9SignKey.fromEncryptedPem("password", user.toEncryptedPem("password"), null);
             SM9Signature signer = new SM9Signature(true)) {
            if (!copy.matchesIdentity("Bob".getBytes(StandardCharsets.UTF_8))
                    || copy.matchesIdentity("Alice".getBytes(StandardCharsets.UTF_8))) {
                throw new IllegalStateException("SM9 imported signing key identity mismatch");
            }
            byte[] compressed = signer.update(message, 0, 1).update(message, 1, message.length - 1).sign(copy, true);
            if (copy.getId() != null || compressed.length != 72 || !SM9.verify(master, "Bob", message, compressed)) {
                throw new IllegalStateException("SM9 compressed streaming signature mismatch");
            }
        }
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey alice = master.extractKey("Alice");
             SM9EncKey bob = master.extractKey("Bob");
             Sm9KemEncapsulation kem = SM9.kemEncapsulate(master, "Bob", 32);
             SM9KeyExchange a = SM9.keyExchange(alice, "Bob", true, 16, true, true);
             SM9KeyExchange b = SM9.keyExchange(bob, "Alice", false, 16, true, false)) {
            if (!Arrays.equals(kem.keyBytes(), SM9.kemDecapsulate(bob, kem.ciphertextBytes(), 32))) {
                throw new IllegalStateException("SM9 KEM mismatch");
            }
            byte[] ra = a.publicPoint(), rb = b.publicPoint();
            byte[] s1 = b.receive(ra, new byte[0]);
            b.confirm(a.receive(rb, s1));
            if (!Arrays.equals(a.keyBytes(), b.keyBytes())) throw new IllegalStateException("SM9 KEX mismatch");
            for (Sm9CipherScheme scheme : Sm9CipherScheme.values()) {
                byte[] ct = SM9.encrypt(master, "Bob", message,
                    new SM9EncryptOptions(scheme, Sm9MacMode.STANDARD_SM3, true));
                SM9DecryptOptions options = new SM9DecryptOptions(scheme, Sm9DecryptMacPolicy.STRICT_STANDARD_SM3);
                if (!Arrays.equals(message, SM9.decrypt(bob, ct, options))) {
                    throw new IllegalStateException("SM9 IBE mismatch " + scheme);
                }
            }
        }
    }
}
