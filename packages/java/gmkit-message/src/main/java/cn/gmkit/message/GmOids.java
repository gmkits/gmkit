package cn.gmkit.message;

/** GB/T 33560—2026 表 A.1 的选用算法标识，勿与提供者的同号常量混用。 */
public final class GmOids {
    private static final String ROOT = "1.2.156.10197.1.";

    public static final String SM4_ECB = ROOT + "104.1";
    public static final String SM4_CBC = ROOT + "104.2";
    public static final String SM4_CFB = ROOT + "104.3";
    public static final String SM4_OFB = ROOT + "104.4";
    public static final String SM4_MAC = ROOT + "104.5";
    public static final String SM4_CTR = ROOT + "104.6";
    public static final String SM4_BC = ROOT + "104.7";
    public static final String SM4_OFBNLF = ROOT + "104.8";
    public static final String SM4_XTS = ROOT + "104.9";
    public static final String SM4_GCM = ROOT + "104.10";
    public static final String SM4_CCM = ROOT + "104.11";
    public static final String SM4_EAX = ROOT + "104.12";

    public static final String SM2 = ROOT + "301";
    public static final String SM2_SIGNATURE = ROOT + "301.1";
    public static final String SM2_EXCHANGE = ROOT + "301.2";
    public static final String SM2_ENCRYPTION = ROOT + "301.3";
    public static final String SM9 = ROOT + "302";
    public static final String SM9_SIGNATURE = ROOT + "302.1";
    public static final String SM9_EXCHANGE = ROOT + "302.2";
    public static final String SM9_ENCRYPTION = ROOT + "302.3";
    public static final String SM9_KEM = ROOT + "302.4";
    public static final String SM3 = ROOT + "401";
    public static final String SM3_256 = ROOT + "401.1";
    public static final String HMAC_SM3 = ROOT + "401.2";
    public static final String SM2_WITH_SM3 = ROOT + "501";
    public static final String SM9_WITH_SM3 = ROOT + "502";
    public static final String SM9_COMBINED_ENCRYPTION = ROOT + "503";
    public static final String SM9_XOR = ROOT + "503.0";
    public static final String SM9_SM4_ECB = ROOT + "503.1";
    public static final String SM9_SM4_CBC = ROOT + "503.2";
    public static final String SM9_SM4_CFB = ROOT + "503.3";
    public static final String SM9_SM4_OFB = ROOT + "503.4";

    private GmOids() {}
}
