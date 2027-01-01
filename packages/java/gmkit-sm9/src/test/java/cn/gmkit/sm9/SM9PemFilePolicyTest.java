package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SM9PemFilePolicyTest {
    private static final byte[] PASSWORD = "fixture-password".getBytes(StandardCharsets.UTF_8);
    private static final byte[] ORIGINAL = {1, 2, 3};

    @TempDir Path directory;

    @Test
    void exportsUseTheSamePolicyForPureAndNative() throws Exception {
        check(new SM9PureBackend(), Files.createDirectory(directory.resolve("pure")));
        if (SM9.isAvailable() && SM9.nativeAbiVersion() == 2) {
            check(SM9Dispatcher.backend(), Files.createDirectory(directory.resolve("native")));
        }
    }

    private static byte[] path(Path file) {
        return file.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void check(SM9Backend backend, Path dir) throws Exception {
        long sign = backend.signMasterKeyGenerate();
        long enc = backend.encMasterKeyGenerate();
        try {
            boolean posix = Files.getFileStore(dir).supportsFileAttributeView(PosixFileAttributeView.class);
            Path control = Files.write(dir.resolve("ordinary"), ORIGINAL);
            Path pub = dir.resolve("主公钥.pem");
            assertEquals(1, backend.signMasterPublicKeyToPem(sign, path(pub)));
            if (posix) {
                assertEquals(Files.getPosixFilePermissions(control), Files.getPosixFilePermissions(pub));
                Files.setPosixFilePermissions(pub, PosixFilePermissions.fromString("rw-r-----"));
            }
            Path sameFile = Files.createLink(dir.resolve("public-link"), pub);
            assertEquals(1, backend.encMasterPublicKeyToPem(enc, path(pub)));
            assertTrue(Files.isSameFile(sameFile, pub));
            if (posix) {
                assertEquals("rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(pub)));
            }

            Path privatePem = Files.createLink(dir.resolve("private.pem"), control);
            assertEquals(1, backend.signMasterKeyInfoEncryptToPem(sign, PASSWORD, path(privatePem)));
            assertFalse(Files.isSameFile(privatePem, control));
            assertArrayEquals(ORIGINAL, Files.readAllBytes(control));
            assertTrue(Files.size(privatePem) > ORIGINAL.length);
            if (posix) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(privatePem)));
            } else {
                AclFileAttributeView view = Files.getFileAttributeView(privatePem, AclFileAttributeView.class);
                assertNotNull(view);
                List<AclEntry> acl = view.getAcl();
                assertEquals(1, acl.size());
                assertEquals(AclEntryType.ALLOW, acl.get(0).type());
                assertEquals(view.getOwner(), acl.get(0).principal());
            }

            // Windows may require a privileged token for symlink creation.
            if (posix) {
                Path link = Files.createSymbolicLink(dir.resolve("symlink.pem"), control);
                assertEquals(0, backend.signMasterPublicKeyToPem(sign, path(link)));
                assertEquals(0, backend.encMasterKeyInfoEncryptToPem(enc, PASSWORD, path(link)));
                assertArrayEquals(ORIGINAL, Files.readAllBytes(control));
                assertTrue(Files.isSymbolicLink(link));
                Files.delete(control);
                assertEquals(0, backend.encMasterPublicKeyToPem(enc, path(link)));
                assertFalse(Files.exists(control));
            }
        } finally {
            backend.signMasterKeyFree(sign);
            backend.encMasterKeyFree(enc);
        }
    }
}
