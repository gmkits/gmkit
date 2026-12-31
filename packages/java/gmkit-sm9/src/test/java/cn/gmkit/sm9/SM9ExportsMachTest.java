package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** No library is loaded. The same synthetic Mach-O fixtures run on non-macOS hosts. */
class SM9ExportsMachTest {
    private static final int ARM = 0x0100000c;
    private static final int X86 = 0x01000007;
    private static final int EXPORTS = 0x80000033;
    private static final int LEAVES = 4096;
    private static final String PREFIX = "_Java_cn_gmkit_sm9_SM9NativeBridge";

    @TempDir Path directory;

    private void check(byte[] image, boolean v2) throws IOException {
        SM9Exports.check(Files.write(directory.resolve("test.dylib"), image), v2);
    }

    private void reject(byte[] image) {
        assertThrows(SM9Exception.class, () -> check(image, false));
    }

    private static List<String> symbols(boolean v2) {
        List<String> names = new ArrayList<>();
        for (Class<?> type : new Class<?>[]{SM9NativeBridge.class, SM9NativeBridgeV2.class}) {
            if (type == SM9NativeBridgeV2.class && !v2) continue;
            for (Method method : type.getDeclaredMethods()) {
                if (Modifier.isNative(method.getModifiers())) {
                    names.add((type == SM9NativeBridge.class ? "_" : "V2_") + method.getName());
                }
            }
        }
        return names;
    }

    private static ByteBuffer header(int cpu, int commands, int size, int end) {
        ByteBuffer b = ByteBuffer.allocate(end).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0xfeedfacf).putInt(cpu).putInt(cpu == X86 ? 3 : 0).putInt(6);
        b.putInt(commands).putInt(size).putLong(0);
        return b;
    }

    // A shared edge followed by a suffix for each JNI method. Child offsets are
    // relative to the trie root and intentionally require multi-byte ULEB128.
    private static byte[] trie(List<String> names) {
        ByteBuffer b = ByteBuffer.allocate(LEAVES + 4 * names.size());
        b.put((byte) 0).put((byte) 1).put(PREFIX.getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        b.put((byte) (b.position() + 1));
        b.put((byte) 0).put((byte) names.size());
        int offset = LEAVES;
        for (String name : names) {
            b.put(name.getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
            b.put((byte) (0x80 | (offset & 127))).put((byte) (offset >>> 7));
            b.putInt(offset, 0x02000100); // size 2, regular, address 1, no children
            offset += 4;
        }
        return b.array();
    }

    private static byte[] image(int cpu, int command, byte[] trie) {
        int size = command == EXPORTS ? 16 : 48;
        ByteBuffer b = header(cpu, 1, size, 32 + size + trie.length);
        b.putInt(command).putInt(size);
        ((Buffer) b).position(32 + size - 8);
        b.putInt(32 + size).putInt(trie.length).put(trie);
        return b.array();
    }

    private static byte[] symtab(int cpu, byte[] exports) {
        List<String> names = symbols(true);
        int commands = exports == null ? 24 : 40;
        int table = 32 + commands;
        int strings = table + 16 * names.size();
        int end = strings + 4096;
        ByteBuffer b = header(cpu, exports == null ? 1 : 2, commands, end + (exports == null ? 0 : exports.length));
        b.putInt(2).putInt(24).putInt(table).putInt(names.size()).putInt(strings).putInt(end - strings);
        if (exports != null) {
            b.putInt(EXPORTS).putInt(16).putInt(end).putInt(exports.length);
            ((Buffer) b).position(end);
            b.put(exports);
        }
        ((Buffer) b).position(strings + 1);
        for (String name : names) {
            b.putInt(table, b.position() - strings);
            b.put(table + 4, (byte) 0x0f);
            b.put(table + 5, (byte) 1);
            b.put((PREFIX + name).getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
            table += 16;
        }
        return b.array();
    }

    private static byte[] universal(ByteOrder order, boolean wide, byte[]... images) {
        int size = 8 + images.length * (wide ? 32 : 20);
        int end = size;
        for (byte[] image : images) end += image.length;
        ByteBuffer b = ByteBuffer.allocate(end).order(order);
        b.putInt(wide ? 0xcafebabf : 0xcafebabe).putInt(images.length);
        int offset = size;
        for (byte[] image : images) {
            ByteBuffer slice = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
            b.putInt(slice.getInt(4)).putInt(slice.getInt(8));
            if (wide) b.putLong(offset).putLong(image.length).putLong(0);
            else b.putInt(offset).putInt(image.length).putInt(0);
            offset += image.length;
        }
        for (byte[] image : images) b.put(image);
        return b.array();
    }

    @Test
    void dynamicCommandsAndLegacyTable() throws IOException {
        for (int kind : new int[]{EXPORTS, 0x22, 0x80000022}) {
            check(image(ARM, kind, trie(symbols(true))), true);
            byte[] legacy = image(X86, kind, trie(symbols(false)));
            check(legacy, false);
            assertThrows(SM9Exception.class, () -> check(legacy, true));
        }
        check(symtab(ARM, null), true);
        List<String> partial = symbols(false);
        partial.add("V2_sm9AbiVersion");
        reject(image(ARM, EXPORTS, trie(partial)));
        reject(symtab(ARM, trie(partial)));
        partial.remove(0);
        reject(symtab(X86, trie(partial)));
    }

    @Test
    void universalChecksOnlyJvmArchitecture() throws IOException {
        String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        boolean arm = arch.equals("aarch64") || arch.equals("arm64");
        int current = arm ? ARM : X86;
        int other = arm ? X86 : ARM;
        byte[] selected = image(current, EXPORTS, trie(symbols(true)));
        byte[] wrong = symtab(other, null);
        byte[] missing = image(current, EXPORTS, new byte[]{0, 0});
        for (ByteOrder order : new ByteOrder[]{ByteOrder.BIG_ENDIAN, ByteOrder.LITTLE_ENDIAN}) {
            for (boolean wide : new boolean[]{true, false}) {
                reject(universal(order, wide, wrong));
                reject(universal(order, wide, wrong, missing));
                reject(universal(order, wide, selected, selected));
                if (arm || arch.equals("amd64") || arch.equals("x86_64") || arch.equals("x64")) {
                    check(universal(order, wide, wrong, selected), true);
                    check(universal(order, wide, symtab(current, null), wrong), true);
                }
            }
        }
    }

    @Test
    void malformedHeadersAndOffsetsFailClosed() {
        byte[] valid = image(ARM, EXPORTS, trie(symbols(true)));
        byte[] x86 = image(X86, EXPORTS, trie(symbols(true)));
        byte[] fat = universal(ByteOrder.BIG_ENDIAN, false, valid, x86);
        reject(Arrays.copyOf(fat, 32));
        ByteBuffer.wrap(fat).putInt(16, 8).putInt(36, Integer.MAX_VALUE);
        reject(fat);
        fat = universal(ByteOrder.BIG_ENDIAN, false, valid, x86);
        ByteBuffer.wrap(fat).putInt(8, X86).putInt(28, ARM);
        reject(fat);
        fat = universal(ByteOrder.BIG_ENDIAN, false, valid, x86);
        ByteBuffer.wrap(fat).putInt(20, valid.length - 1).putInt(40, x86.length - 1);
        reject(fat);
        fat = universal(ByteOrder.BIG_ENDIAN, false, valid, x86);
        ByteBuffer.wrap(fat).putInt(20, valid.length + 1);
        reject(fat);
        for (int field : new int[]{16, 20, 36, 40, 44}) {
            byte[] invalid = valid.clone();
            ByteBuffer.wrap(invalid).order(ByteOrder.LITTLE_ENDIAN).putInt(field, Integer.MAX_VALUE);
            reject(invalid);
        }
        reject(image(ARM, EXPORTS, new byte[]{0, 1, '_', 0, 0}));
        reject(image(ARM, EXPORTS, new byte[]{0, 1, '_', 0, 127}));
        reject(image(ARM, EXPORTS, new byte[]{0, 1, '_'}));
        byte[] overflow = new byte[11];
        Arrays.fill(overflow, (byte) 0x80);
        reject(image(ARM, EXPORTS, overflow));
        byte[] malformed = trie(symbols(true));
        malformed[LEAVES] = 1; // missing address
        reject(image(ARM, EXPORTS, malformed));
        malformed[LEAVES] = 2;
        malformed[LEAVES + 1] = 8; // a re-export is not a local JNI definition
        reject(image(ARM, EXPORTS, malformed));
    }

    private static final String[] DARWIN_LIBS = {
        "/native/darwin-aarch64/libgmkitsm9.dylib", "/native/darwin-x86_64/libgmkitsm9.dylib"
    };

    static boolean hasDarwinImage() {
        if (System.getProperty("gmkit.sm9.test.dylib") != null) return true;
        for (String entry : DARWIN_LIBS) {
            if (SM9ExportsMachTest.class.getResource(entry) != null) return true;
        }
        return false;
    }

    @Test
    @EnabledIf("hasDarwinImage")
    void realDarwinLibrary() throws IOException {
        String external = System.getProperty("gmkit.sm9.test.dylib");
        if (external != null) SM9Exports.check(Paths.get(external), false);
        for (String entry : DARWIN_LIBS) {
            try (InputStream data = getClass().getResourceAsStream(entry)) {
                if (data == null) continue;
                Path file = Files.createTempFile(directory, "gmkit", ".dylib");
                Files.copy(data, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                SM9Exports.check(file, true);
            }
        }
    }
}
