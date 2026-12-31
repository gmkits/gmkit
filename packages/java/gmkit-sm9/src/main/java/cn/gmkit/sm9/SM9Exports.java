package cn.gmkit.sm9;

import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Inspect defined exports of the supported little-endian 64-bit native formats. */
final class SM9Exports {
    private final ByteBuffer file;
    private ByteBuffer trie;
    private final Set<String> names = new HashSet<String>();

    static void check(Path path, boolean requireV2) {
        try {
            if (Files.size(path) > 64L * 1024 * 1024) throw new IOException("Oversized SM9 library");
            SM9Exports symbols = new SM9Exports(Files.readAllBytes(path));
            symbols.require(SM9NativeBridge.class);
            if (requireV2 || symbols.exported("Java_cn_gmkit_sm9_SM9NativeBridgeV2_sm9AbiVersion")) {
                symbols.require(SM9NativeBridgeV2.class);
            }
        } catch (IOException | RuntimeException ex) {
            throw new SM9Exception("Invalid SM9 library exports: " + ex.getMessage(), ex);
        }
    }

    private void require(Class<?> bridge) throws IOException {
        for (Method method : bridge.getDeclaredMethods()) {
            if (!Modifier.isNative(method.getModifiers())) continue;
            String name = "Java_" + bridge.getName().replace('.', '_') + "_" + method.getName();
            if (!exported(name)) throw new SM9Exception("Missing JNI symbol " + name);
        }
    }

    private SM9Exports(byte[] bytes) throws IOException {
        file = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int magic = file.getInt(0);
        if (magic == 0x464c457f && file.get(4) == 2 && file.get(5) == 1) elf();
        else if (magic == MH_MAGIC_64) mach(file);
        else if (magic == FAT_MAGIC || magic == FAT_MAGIC_64 || Integer.reverseBytes(magic) == FAT_MAGIC
                || Integer.reverseBytes(magic) == FAT_MAGIC_64) mach(universal(magic));
        else if (u16(0) == 0x5a4d) pe();
        else throw new IOException("Unsupported native format");
    }

    private int u16(int index) { return file.getShort(index) & 0xffff; }
    private int offset(int index) { return Math.toIntExact(file.getLong(index)); }

    private void symbol(int start) { symbol(file, start); }

    private void symbol(ByteBuffer data, int start) {
        int end = start;
        while (end - start < 192 && data.get(end) != 0) end++;
        if (end > start && end - start < 192 && data.get(start) == 'J') {
            names.add(new String(data.array(), data.arrayOffset() + start, end - start, StandardCharsets.US_ASCII));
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

    private static final int MH_MAGIC_64 = 0xfeedfacf;
    private static final int FAT_MAGIC = 0xcafebabe;
    private static final int FAT_MAGIC_64 = 0xcafebabf;
    private static final int LC_SYMTAB = 0x2;
    private static final int LC_DYLD_INFO = 0x22;
    private static final int LC_DYLD_INFO_ONLY = 0x80000022;
    private static final int LC_DYLD_EXPORTS_TRIE = 0x80000033;

    private static ByteBuffer region(ByteBuffer bytes, int start, int size) throws IOException {
        if (start < 0 || size < 0 || start > bytes.limit() - size) {
            throw new IOException("Invalid Mach-O range");
        }
        ByteBuffer view = bytes.duplicate();
        // Bind the Buffer setters available in Java 8 even when compiled on newer JDKs.
        Buffer bounds = view;
        bounds.position(start).limit(start + size);
        return view.slice().order(ByteOrder.LITTLE_ENDIAN);
    }

    private static int machCpu() throws IOException {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        if (arch.equals("amd64") || arch.equals("x86_64") || arch.equals("x64")) return 0x01000007;
        if (arch.equals("aarch64") || arch.equals("arm64")) return 0x0100000c;
        throw new IOException("Unsupported Mach-O architecture " + arch);
    }

    // A fat file contains independent Mach-O images. All load command offsets
    // are relative to the selected slice, never to the enclosing file.
    private ByteBuffer universal(int magic) throws IOException {
        ByteOrder order = magic == FAT_MAGIC || magic == FAT_MAGIC_64
                ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
        ByteBuffer fat = file.duplicate().order(order);
        boolean wide = fat.getInt(0) == FAT_MAGIC_64;
        int stride = wide ? 32 : 20;
        int count = fat.getInt(4);
        if (count < 1 || count > (fat.limit() - 8) / stride) {
            throw new IOException("Invalid universal architecture table");
        }
        int tableEnd = 8 + count * stride;
        int cpu = machCpu();
        int selected = -1;
        for (int pos = 8; pos < tableEnd; pos += stride) {
            if (fat.getInt(pos) != cpu) continue;
            if (selected >= 0) throw new IOException("Ambiguous universal architecture");
            selected = pos;
        }
        if (selected < 0) throw new IOException("No Mach-O slice for this JVM");
        int start = wide ? Math.toIntExact(fat.getLong(selected + 8)) : fat.getInt(selected + 8);
        int length = wide ? Math.toIntExact(fat.getLong(selected + 16)) : fat.getInt(selected + 12);
        ByteBuffer image = region(file, start, length);
        if (image.getInt(0) != MH_MAGIC_64 || image.getInt(4) != cpu) {
            throw new IOException("Universal slice architecture mismatch");
        }
        for (int pos = 8; pos < tableEnd; pos += stride) {
            int offset = wide ? Math.toIntExact(fat.getLong(pos + 8)) : fat.getInt(pos + 8);
            int size = wide ? Math.toIntExact(fat.getLong(pos + 16)) : fat.getInt(pos + 12);
            int shift = fat.getInt(pos + (wide ? 24 : 16));
            if (offset < tableEnd || size <= 0 || size > fat.limit() - offset
                    || shift < 0 || shift > 30 || (offset & ((1 << shift) - 1)) != 0) {
                throw new IOException("Invalid universal image range");
            }
            if (pos != selected && offset < start + length && offset + size > start) {
                throw new IOException("Overlapping universal images");
            }
        }
        return image;
    }

    private void mach(ByteBuffer image) throws IOException {
        int count = image.getInt(16);
        ByteBuffer cmds = region(image, 32, image.getInt(20));
        if (count < 0 || count > cmds.limit() / 8) throw new IOException("Invalid Mach-O command count");
        int pos = 0;
        int symtab = -1;
        for (int i = 0; i < count; i++) {
            int kind = cmds.getInt(pos);
            int size = cmds.getInt(pos + 4);
            if (size < 8 || (size & 7) != 0 || size > cmds.limit() - pos) {
                throw new IOException("Invalid Mach-O load command");
            }
            if (kind == LC_SYMTAB) {
                if (size < 24 || symtab >= 0) throw new IOException("Invalid LC_SYMTAB");
                symtab = pos;
            } else if (kind == LC_DYLD_EXPORTS_TRIE || kind == LC_DYLD_INFO || kind == LC_DYLD_INFO_ONLY) {
                int field = kind == LC_DYLD_EXPORTS_TRIE ? 8 : 40;
                if (size < field + 8) throw new IOException("Truncated Mach-O export command");
                int start = cmds.getInt(pos + field);
                int length = cmds.getInt(pos + field + 4);
                if (kind == LC_DYLD_EXPORTS_TRIE || length != 0) {
                    if (trie != null || length <= 0 || start < 32 + cmds.limit()) {
                        throw new IOException("Invalid Mach-O export trie");
                    }
                    trie = region(image, start, length);
                }
            }
            pos += size;
        }
        if (pos != cmds.limit()) throw new IOException("Incorrect Mach-O command size");
        // dyld uses the trie when present. A stale symbol table must never
        // supply a required export missing from the dynamic export set.
        if (trie == null && symtab >= 0) {
            ByteBuffer symbols = region(image, cmds.getInt(symtab + 8),
                    Math.multiplyExact(cmds.getInt(symtab + 12), 16));
            ByteBuffer strings = region(image, cmds.getInt(symtab + 16), cmds.getInt(symtab + 20));
            for (int entry = 0; entry < symbols.limit(); entry += 16) {
                if (symbols.get(entry + 4) != 0x0f) continue; // N_SECT | N_EXT
                int index = symbols.getInt(entry);
                if (strings.get(index) == '_') symbol(strings, index + 1);
            }
        }
    }

    private static long uleb(ByteBuffer cursor) throws IOException {
        long value = 0;
        for (int shift = 0; shift <= 63; shift += 7) {
            int b = cursor.get() & 0xff;
            if (shift == 63 && b > 1) throw new IOException("Invalid Mach-O ULEB128");
            value |= (long) (b & 0x7f) << shift;
            if ((b & 0x80) == 0) return value;
        }
        throw new IOException("Unterminated Mach-O ULEB128");
    }

    // Follow just the edges of the requested JNI spelling. Every matched edge
    // consumes at least one byte, so deep or cyclic input cannot recurse.
    private boolean exported(String name) throws IOException {
        if (trie == null) return names.contains(name);
        String target = "_" + name;
        ByteBuffer cursor = trie.duplicate();
        Buffer bounds = cursor;
        Set<Integer> visited = new HashSet<Integer>();
        int matched = 0;
        while (visited.add(cursor.position())) {
            int size = Math.toIntExact(uleb(cursor));
            ByteBuffer terminal = region(cursor, cursor.position(), size);
            bounds.position(cursor.position() + size);
            int edges = cursor.get() & 0xff;
            int next = -1;
            int length = 0;
            for (int i = 0; i < edges; i++) {
                int n = 0;
                boolean match = true;
                for (byte b; (b = cursor.get()) != 0; n++) {
                    if (matched + n >= target.length() || b != target.charAt(matched + n)) match = false;
                }
                int child = Math.toIntExact(uleb(cursor));
                if (n == 0 || child <= 0 || child >= cursor.limit() || visited.contains(child)) {
                    throw new IOException("Invalid Mach-O export edge");
                }
                if (match) {
                    if (next >= 0) throw new IOException("Ambiguous Mach-O export edge");
                    next = child;
                    length = n;
                }
            }
            if (matched == target.length()) {
                if (size == 0) return false;
                long flags = uleb(terminal);
                if ((flags & 0x0b) != 0) return false; // no TLS, absolute or re-exported symbols
                uleb(terminal); // image-relative address
                if ((flags & 0x10) != 0) uleb(terminal); // stub and resolver
                return !terminal.hasRemaining();
            }
            if (next < 0) return false;
            bounds.position(next);
            matched += length;
        }
        throw new IOException("Cyclic Mach-O export trie");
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
