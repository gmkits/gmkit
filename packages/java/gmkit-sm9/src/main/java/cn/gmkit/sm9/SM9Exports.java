package cn.gmkit.sm9;

import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

/** Inspect defined exports of the supported little-endian 64-bit native formats. */
final class SM9Exports {
    private final ByteBuffer file;
    private final Set<String> names = new HashSet<String>();

    static void check(Path path, boolean requireV2) {
        try {
            if (Files.size(path) > 64L * 1024 * 1024) throw new IOException("Oversized SM9 library");
            SM9Exports symbols = new SM9Exports(Files.readAllBytes(path));
            symbols.require(SM9NativeBridge.class);
            if (requireV2 || symbols.names.contains("Java_cn_gmkit_sm9_SM9NativeBridgeV2_sm9AbiVersion")) {
                symbols.require(SM9NativeBridgeV2.class);
            }
        } catch (IOException | RuntimeException ex) {
            throw new SM9Exception("Invalid SM9 library exports: " + ex.getMessage(), ex);
        }
    }

    private void require(Class<?> bridge) {
        for (Method method : bridge.getDeclaredMethods()) {
            if (!Modifier.isNative(method.getModifiers())) continue;
            String name = "Java_" + bridge.getName().replace('.', '_') + "_" + method.getName();
            if (!names.contains(name)) throw new SM9Exception("Missing JNI symbol " + name);
        }
    }

    private SM9Exports(byte[] bytes) throws IOException {
        file = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        if (file.getInt(0) == 0x464c457f && file.get(4) == 2 && file.get(5) == 1) elf();
        else if (file.getInt(0) == 0xfeedfacf) mach();
        else if (u16(0) == 0x5a4d) pe();
        else throw new IOException("Unsupported native format");
    }

    private int u16(int index) { return file.getShort(index) & 0xffff; }
    private int offset(int index) { return Math.toIntExact(file.getLong(index)); }

    private void symbol(int start) {
        int end = start;
        while (end - start < 192 && file.get(end) != 0) end++;
        if (end > start && end - start < 192 && file.get(start) == 'J') {
            names.add(new String(file.array(), start, end - start, StandardCharsets.US_ASCII));
        }
    }

    private void elf() {
        int table = offset(40);
        int stride = u16(58);
        for (int i = 0; i < u16(60); i++) {
            int section = table + i * stride;
            if (file.getInt(section + 4) != 11) continue; // SHT_DYNSYM
            int strings = offset(table + file.getInt(section + 40) * stride + 24);
            int begin = offset(section + 24);
            int size = offset(section + 32);
            if (offset(section + 56) != 24 || size > file.limit()) continue;
            for (int pos = begin; pos < begin + size; pos += 24) {
                int binding = (file.get(pos + 4) & 0xff) >>> 4;
                int visibility = file.get(pos + 5) & 3;
                if ((binding == 1 || binding == 2) && (visibility == 0 || visibility == 3)
                        && u16(pos + 6) != 0) symbol(strings + file.getInt(pos));
            }
        }
    }

    private void mach() {
        int pos = 32;
        int commands = file.getInt(16);
        for (int i = 0; i < commands; i++) {
            if (file.getInt(pos) == 2) { // LC_SYMTAB
                int strings = file.getInt(pos + 16);
                int start = file.getInt(pos + 8);
                for (int j = 0; j < file.getInt(pos + 12); j++) {
                    int entry = start + j * 16;
                    if ((file.get(entry + 4) & 0xff) != 0x0f) continue;
                    int name = strings + file.getInt(entry);
                    if (file.get(name) == '_') symbol(name + 1);
                }
                return;
            }
            int len = file.getInt(pos + 4);
            if (len < 8) return;
            pos = Math.addExact(pos, len);
        }
    }

    private int rva(int header, int address) {
        int table = header + 24 + u16(header + 20);
        for (int i = 0; i < u16(header + 6); i++) {
            int section = table + i * 40;
            int delta = address - file.getInt(section + 12);
            if (delta >= 0 && delta < file.getInt(section + 16)) {
                return Math.addExact(file.getInt(section + 20), delta);
            }
        }
        throw new IllegalArgumentException("Invalid PE RVA");
    }

    private void pe() {
        int header = file.getInt(0x3c);
        if (file.getInt(header) != 0x4550 || u16(header + 24) != 0x20b) return;
        int exports = rva(header, file.getInt(header + 136));
        int table = rva(header, file.getInt(exports + 32));
        for (int i = 0; i < file.getInt(exports + 24); i++) {
            symbol(rva(header, file.getInt(table + i * 4)));
        }
    }
}
