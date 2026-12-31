package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class SM9PureVectorTest {
    private static final byte[] ALICE = "Alice".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BOB = "Bob".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EMPTY = new byte[0];
    private static final String KE = "0001EDEE3778F441F8DEA3D9FA0ACC4E07EE36C93F9A08618AF4AD85CEDE1C22";

    private static void observed(String id, String outcome, byte[]... parts) {
        StringBuilder hex = new StringBuilder();
        for (byte[] part : parts) {
            for (byte b : part) hex.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        }
        System.out.println("SM9CASE " + id + " " + outcome + " " + hex);
    }

    private static byte[] hex(String s) {
        byte[] result = new byte[s.length() / 2];
        assertEquals(2 * result.length, s.length());
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return result;
    }

    private static SM9PureBackend fixed(String... draws) {
        return new SM9PureBackend(new SecureRandom() {
            private static final long serialVersionUID = 1L;
            private int next;

            @Override
            public void nextBytes(byte[] bytes) {
                byte[] draw = hex(draws[next++]);
                assertEquals(bytes.length, draw.length);
                System.arraycopy(draw, 0, bytes, 0, bytes.length);
            }
        }, SM9PurePrimitives::sm3Kdf);
    }

    // GB/T 38635.2-2020 A.2，DER 封装 h、S。
    @Test
    void standardSignature() {
        SM9PureBackend backend = fixed(
            "000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4",
            "00033C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE");
        byte[] message = "Chinese IBS standard".getBytes(StandardCharsets.US_ASCII);
        byte[] expected = hex("30660420823C4B21E4BD2DFE1ED92C606653E996668563152FC33F55D7BFBB9BD9705ADB03420004"
            + "73BF96923CE58B6AD0E13E9643A406D8EB98417C50EF1B29CEF9ADB48B6D598C"
            + "856712F1C2E0968AB7769F42A99586AED139D5B8B3E15891827CC2ACED9BAA05");
        long master = backend.signMasterKeyGenerate();
        long user = backend.signMasterKeyExtractKey(master, ALICE);
        long ctx = backend.signCtxNew();
        backend.signInit(ctx);
        backend.signUpdate(ctx, message, 0, message.length);
        assertArrayEquals(expected, backend.signFinish(ctx, user));
        backend.verifyInit(ctx);
        backend.verifyUpdate(ctx, message, 0, message.length);
        assertEquals(1, backend.verifyFinish(ctx, expected, master, ALICE));
        observed("fixed-signature", "pass", ALICE, message, expected);
        backend.signCtxFree(ctx);
        backend.signKeyFree(user);
        backend.signMasterKeyFree(master);
    }

    // GB/T 38635.2-2020 A.4，印刷页 31。封装和解封均核对固定值。
    @Test
    void standardKem() {
        SM9PureBackend backend = fixed(KE, "000074015F8489C01EF4270456F9E6475BFB602BDE7F33FD482AB4E3684A6722");
        long master = backend.encMasterKeyGenerate();
        long user = backend.encMasterKeyExtractKey(master, BOB);
        byte[] c = hex("041EDEE2C3F465914491DE44CEFB2CB434AB02C308D9DC5E2067B4FED5AAAC8A0F"
            + "1C9B4C435ECA35AB83BB734174C0F78FDE81A53374AFF3B3602BBC5E37BE9A4C");
        byte[] k = hex("4FF5CF86D2AD40C8F4BAC98D76ABDBDE0C0E2F0A829D3F911EF5B2BCE0695480");
        byte[] sealed = backend.sm9Call(12, master, 32, BOB, EMPTY);
        assertArrayEquals(c, Arrays.copyOf(sealed, 65));
        assertArrayEquals(k, Arrays.copyOfRange(sealed, 65, sealed.length));
        assertArrayEquals(k, backend.sm9Call(13, user, 32, BOB, c));
        observed("fixed-kem", "pass", BOB, c, k);
        backend.encKeyFree(user);
        backend.encMasterKeyFree(master);
    }

    // GB/T 38635.2-2020 A.3，印刷页 21–29。使用公开的 03，核对印刷的 R、SK、确认值。
    @Test
    void standardExchange() {
        exchange((byte) 3,
            "04767A4BED09FFBB5229D9CAA165548FFA8284A315B15FBA864887A9AFA5B755FC"
                + "02A4E50351092133252BA61609779B455DF9C4A0109ACE241485A955D5B81726",
            "048168903E4A56DC4117387217C0AA55AB72A5F6A78973E612A58AABE2A5BBC828"
                + "7E07CE2D3B285A56148D66FC64FE0ED928BA902C1FDA056C0083AF2CB66528AE",
            "68B20D3077EA6E2B825315836FDBC633",
            "E122B3BFA8965562AA0A4A92B671A193352F28328A129BFF45C4DD262EBCB9EE",
            "6CD5231217E73D80548A1A65DED178493F4282E6E471FE3EF62271EA758470E6");
    }

    // GM/T 0044.5-2016 B.2，印刷页 9–17。仅包级路径启用历史 02。
    @Test
    void historicalExchangeHid02() {
        // y_RB 取第 13 页的确认值转录，第 10 页该行多印了一个开头的 3。
        exchange((byte) 2,
            "047CBA5B19069EE66AA79D490413D11846B9BA76DD22567F809CF23B6D964BB265"
                + "A9760C99CB6F706343FED05637085864958D6C90902ABA7D405FBEDF7B781599",
            "04861E91485FB7623D2794F495031A35598B493BD45BE37813ABC710FCC1F34482"
                + "32D906A469EBC1216A802A7052D5617CD430FB56FBA729D41D9BD668E9EB9600",
            "C5C13A8F59A97CDEAE64F16A2272A9E7",
            "3BB4BCEE8139C960B4D6566DB1E0D5F0B2767680E5E1BF934103E6C66E40FFEE",
            "195D1B7256BA7E0E67C71202A25F8C94FF8241702C2F55D613AE1C6B98215172");
    }

    private static void exchange(byte hid, String ra, String rb, String key, String s1, String s2) {
        SM9PureBackend backend = fixed(
            "0002E65B0762D042F51F0D23542B13ED8CFA2E9A0E7206361E013A283905E31F",
            "00005879DD1D51E175946F23B1B41E93BA31C584AE59A426EC1046A4D03B06C8",
            "00018B98C44BEF9F8537FB7D071B2C928B3BC65BD3D69E1EEE213564905634FE");
        long master = backend.encMasterKeyGenerate();
        long alice = hid == 3 ? backend.encMasterKeyExtractKey(master, ALICE) : backend.extractEncKey(master, ALICE, hid);
        long bob = hid == 3 ? backend.encMasterKeyExtractKey(master, BOB) : backend.extractEncKey(master, BOB, hid);
        int flagsA = 0x40000 | 16;
        int flagsB = 0x60000 | 16;
        long a = hid == 3 ? backend.sm9Open(20, alice, flagsA, ALICE, BOB)
            : backend.openExchange(alice, flagsA, ALICE, BOB, hid);
        long b = hid == 3 ? backend.sm9Open(20, bob, flagsB, BOB, ALICE)
            : backend.openExchange(bob, flagsB, BOB, ALICE, hid);
        assertArrayEquals(hex(ra), backend.sm9Call(21, a, 0, EMPTY, EMPTY));
        assertArrayEquals(hex(rb), backend.sm9Call(21, b, 0, EMPTY, EMPTY));
        assertArrayEquals(hex(s1), backend.sm9Call(22, b, 0, hex(ra), EMPTY));
        assertArrayEquals(hex(key + s2), backend.sm9Call(22, a, 0, hex(rb), hex(s1)));
        assertArrayEquals(hex(key), backend.sm9Call(23, b, 0, hex(s2), EMPTY));
        observed(hid == 3 ? "fixed-exchange" : "fixed-historical-exchange", "pass",
            new byte[]{hid}, ALICE, BOB, hex(key), hex(s1), hex(s2));
        backend.encKeyFree(alice);
        backend.encKeyFree(bob);
        backend.encMasterKeyFree(master);
    }

    private static final String IBE_R = "0000AAC0541779C8FC45E3E2CB25C12B5D2576B2129AE8BB5EE2CBE5EC9E785C";
    private static final String ZERO_IV = "00000000000000000000000000000000";
    private static final String CBC = "E05B6FAC6F11B965268C994F00DBA7A8132C95745B2CACB382FBFD906D9BA86A";
    private static final String CBC_TAG = "12AF121DE3795AA514D0C6E7949CE479807E8B03140DCA09D18DD075E47EB03C";

    @Test
    void standardIbeXor() {
        ibe(0, "1B5F5B0E951489682F3E64E1378CDD5DA9513B1C",
            "BA672387BCD6DE5016A158A52BB2E7FC429197BCAB70B25AFEE37A2B9DB9F367");
    }

    // GM/T 0044.5-2016 D.2，印刷页 24–26。
    @Test
    void historicalIbeEcb() {
        ibe(1, "E05B6FAC6F11B965268C994F00DBA7A8BB00FD60583546CBDF4649250863F10A",
            "FD3C98DD92C44C68332675A370CCEEDE31E0C5CD209C257601149D12B394A2BE");
    }

    @Test
    void projectIbeZeroIv() {
        ibe(2, CBC, CBC_TAG);
    }

    @Test
    void standardIbePrefixedIv() {
        // GB/T 38635.2-2020 A.5 印刷页 36 的 C3 只覆盖去掉 IV 后的内容。
        // 印刷 C2 连同印刷 C3 必须被拒绝。以下正例按完整 C2 重算，属于项目夹具。
        ibe(3, ZERO_IV + CBC, "97DBA4373F1BFD6849AA030868394FF0AF58AEDF8548FFC736C199376ABA9A34");
    }

    private static void ibe(int scheme, String c2, String c3) {
        SM9PureBackend backend = fixed(KE, IBE_R, ZERO_IV);
        long master = backend.encMasterKeyGenerate();
        long user = backend.encMasterKeyExtractKey(master, BOB);
        byte[] message = "Chinese IBE standard".getBytes(StandardCharsets.US_ASCII);
        byte[] expected = cipher(scheme, c2, c3);
        assertArrayEquals(expected, backend.sm9Call(10, master, scheme, BOB, message));
        assertArrayEquals(message, backend.sm9Call(11, user, scheme, BOB, expected));
        String[] profiles = {"xor", "ecb", "zero", "prefix"};
        observed("fixed-ibe-" + profiles[scheme], "pass", message, hex(c2), hex(c3));
        if (scheme == 3) {
            assertNull(backend.sm9Call(11, user, scheme, BOB, cipher(scheme, c2, CBC_TAG)));
            observed("fixed-ibe-printed", "reject", message, hex(c2), hex(CBC_TAG));
        }
        backend.encKeyFree(user);
        backend.encMasterKeyFree(master);
    }

    private static byte[] cipher(int scheme, String c2, String c3) {
        byte[] c1 = hex("042445471164490618E1EE20528FF1D545B0F14C8BCAA44544F03DAB5DAC07D8FF"
            + "42FFCA97D57CDDC05EA405F2E586FEB3A6930715532B8000759F13059ED59AC0");
        return SM9PurePrimitives.derSeq(SM9PurePrimitives.derSmallInt(Math.min(scheme, 2)),
            SM9PurePrimitives.derBitOctets(c1), SM9PurePrimitives.derOctetString(hex(c3)),
            SM9PurePrimitives.derOctetString(hex(c2)));
    }

    @Test
    void allZeroK1ForEachScheme() {
        for (int scheme = 0; scheme <= 3; scheme++) {
            final int[] rounds = {0};
            SM9PureBackend backend = new SM9PureBackend(new SecureRandom(), (xy, w, id, len) -> {
                byte[] k = SM9PurePrimitives.sm3Kdf(xy, w, id, len);
                if (++rounds[0] != 2) {
                    // 保留非零 K2，确保实现只检查 K1。
                    Arrays.fill(k, 0, len - 32, (byte) 0);
                }
                return k;
            });
            long master = backend.encMasterKeyGenerate();
            long user = backend.encMasterKeyExtractKey(master, BOB);
            byte[] cipher = backend.sm9Call(10, master, scheme, BOB, ALICE);
            assertNotNull(cipher);
            assertEquals(2, rounds[0]);
            assertNull(backend.sm9Call(11, user, scheme, BOB, cipher));
            assertEquals(3, rounds[0]);
            System.out.println("SM9CASE fixed-zero-k1-" + scheme + " pass " + scheme);
            backend.encKeyFree(user);
            backend.encMasterKeyFree(master);
        }
    }
}
