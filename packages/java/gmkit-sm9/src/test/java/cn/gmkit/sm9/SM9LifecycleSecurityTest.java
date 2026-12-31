package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SM9LifecycleSecurityTest {

    @TempDir
    Path tempDir;

    @Test
    void publicOnlyMasterKeysRejectPrivateOperationsWithoutTouchingNativeScalar() {
        // 使用非零占位句柄且不触发 close()，验证在进入 JNI 层之前即被 Java 层状态拦截（无论本机是否已编译 native 库均可执行）。
        SM9SignMasterKey pubSign = new SM9SignMasterKey(1L, true);
        assertThrows(SM9Exception.class, () -> pubSign.extractKey("alice@gmkit.cn"));
        assertThrows(
            SM9Exception.class,
            () -> pubSign.exportEncryptedMasterKeyInfoPem("secret", tempDir.resolve("sign-msk.pem").toString()));

        SM9EncMasterKey pubEnc = new SM9EncMasterKey(1L, true);
        assertThrows(SM9Exception.class, () -> pubEnc.extractKey("bob@gmkit.cn"));
        assertThrows(
            SM9Exception.class,
            () -> pubEnc.exportEncryptedMasterKeyInfoPem("secret", tempDir.resolve("enc-msk.pem").toString()));
    }

    @Test
    void concurrentCloseAndAccessNeverRaceOrThrowUnexpectedExceptions() throws Exception {
        final SM9SignMasterKey closedSignMaster = new SM9SignMasterKey(0L, false);
        final SM9EncMasterKey closedEncMaster = new SM9EncMasterKey(0L, false);
        final SM9SignKey closedSignKey = new SM9SignKey(0L, "alice@gmkit.cn");
        final SM9EncKey closedEncKey = new SM9EncKey(0L, "bob@gmkit.cn");

        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Callable<Void>> tasks = new ArrayList<Callable<Void>>();
            for (int i = 0; i < 16; i++) {
                tasks.add(new Callable<Void>() {
                    @Override
                    public Void call() {
                        closedSignMaster.close();
                        closedEncMaster.close();
                        closedSignKey.close();
                        closedEncKey.close();
                        assertThrows(SM9Exception.class, () -> closedSignMaster.extractKey("alice@gmkit.cn"));
                        assertThrows(SM9Exception.class, () -> closedEncMaster.extractKey("bob@gmkit.cn"));
                        assertThrows(SM9Exception.class, () -> closedEncKey.decrypt(new byte[]{1, 2, 3}));
                        return null;
                    }
                });
            }
            for (Future<Void> future : pool.invokeAll(tasks)) {
                future.get();
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void onlyNativeBuildsIncludeTheRustInventory() throws Exception {
        try (InputStream in = SM9LifecycleSecurityTest.class.getClassLoader()
                .getResourceAsStream("META-INF/licenses/rust/THIRD-PARTY.txt")) {
            if (!SM9NativeLoader.hasBundledRuntime()) {
                assertNull(in, "Java-only build must not claim to bundle Rust dependencies");
                return;
            }
            assertNotNull(in, "META-INF/licenses/rust/THIRD-PARTY.txt must be present on classpath");
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[1024];
            int read;
            while ((read = in.read(chunk)) != -1) {
                buffer.write(chunk, 0, read);
            }
            String text = new String(buffer.toByteArray(), StandardCharsets.UTF_8);
            assertTrue(text.contains("crypto-bigint ") && text.contains("zeroize "), "Missing runtime attribution");
            assertFalse(text.contains("sm9_core "), "Unexpected external SM9 implementation");
        }
    }
}
