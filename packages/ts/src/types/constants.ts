/**
 * GMKit 库的常量定义
 * 
 * 包含所有加密算法所需的常量、枚举和配置项。
 * 这些常量遵循中国国密标准和国际密码学标准。
 */

/**
 * 输出编码格式
 * 用于指定加密结果的编码方式
 *
 * - HEX: 十六进制编码（小写）- 默认格式，与现有 API 保持兼容
 * - BASE64: Base64 编码 - 更紧凑的表示方式，适合网络传输
 */
export const OutputFormat = {
  /** 小写十六进制编码。 */
  HEX: 'hex',
  /** RFC 4648 Base64 编码。 */
  BASE64: 'base64',
} as const;

/** 输出编码可选值：`hex` 或 `base64`。 */
export type OutputFormatType = typeof OutputFormat[keyof typeof OutputFormat];

/**
 * 输入编码格式
 * 用于指定密文/签名等二进制数据的输入编码方式
 *
 * - HEX: 十六进制编码（小写）
 * - BASE64: Base64 编码
 */
export const InputFormat = {
  /** 十六进制编码，输入可使用大小写字母。 */
  HEX: 'hex',
  /** RFC 4648 Base64 编码。 */
  BASE64: 'base64',
} as const;

/** 输入编码可选值：`hex` 或 `base64`。 */
export type InputFormatType = typeof InputFormat[keyof typeof InputFormat];

/**
 * 填充模式
 * Padding modes for block cipher operations
 *
 * - PKCS7: PKCS#7 填充 - 填充值为填充字节数 (Padding value equals number of padding bytes)
 * - NONE: 无填充 - 数据长度必须是块大小的倍数 (No padding - data length must be multiple of block size)
 * - ZERO: 零填充 - 用零字节填充到块大小 (Zero padding - pad with zero bytes to block size)
 */
export const PaddingMode = {
  /** PKCS#7 填充；解密会校验每个填充字节。 */
  PKCS7: 'pkcs7',
  /** 不填充；ECB/CBC 输入长度必须是 16 字节的倍数。 */
  NONE: 'none',
  /** 使用零字节补齐；不能无歧义还原以零字节结尾的原文。 */
  ZERO: 'zero',
} as const;

/** SM4 填充模式可选值。 */
export type PaddingModeType = typeof PaddingMode[keyof typeof PaddingMode];

/**
 * 加密模式
 * Cipher modes for SM4 block cipher
 *
 * 分组密码模式 (Block cipher modes):
 * - ECB: 电码本模式 - 每个块独立加密 (Electronic Codebook - each block encrypted independently)
 * - CBC: 分组链接模式 - 每个块与前一个密文块异或 (Cipher Block Chaining - each block XORed with previous ciphertext)
 *
 * 流密码模式 (Stream cipher modes):
 * - CTR: 计数器模式 - 加密计数器产生密钥流 (Counter mode - encrypts counter to produce keystream)
 * - CFB: 密文反馈模式 - 加密前一个密文块产生密钥流 (Cipher Feedback - encrypts previous ciphertext to produce keystream)
 * - OFB: 输出反馈模式 - 加密前一个输出块产生密钥流 (Output Feedback - encrypts previous output to produce keystream)
 *
 * 认证加密模式 (Authenticated Encryption with Associated Data modes):
 * - GCM: 伽罗瓦/计数器模式 - 提供加密和认证 (Galois/Counter Mode - provides encryption and authentication)
 * - CCM: 计数器与CBC-MAC模式 - 提供加密和认证 (Counter with CBC-MAC - provides encryption and authentication)
 *
 * 磁盘加密模式 (Disk encryption modes):
 * - XTS: 可调密码本模式 - 用于磁盘加密 (XEX-based tweaked-codebook mode - for disk encryption) [计划中 Planned]
 */
export const CipherMode = {
  /** ECB 分组模式，不使用 IV；新协议不应选择。 */
  ECB: 'ecb',
  /** CBC 分组链接模式，IV 必须为 16 字节。 */
  CBC: 'cbc',
  /** CTR 计数器模式，计数器初值必须为 16 字节。 */
  CTR: 'ctr',
  /** CFB 流式反馈模式，IV 必须为 16 字节。 */
  CFB: 'cfb',
  /** OFB 流式反馈模式，IV 必须为 16 字节。 */
  OFB: 'ofb',
  /** GCM 认证加密模式，输出密文和认证标签。 */
  GCM: 'gcm',
  /** CCM 认证加密模式，nonce 长度为 7 至 13 字节。 */
  CCM: 'ccm',
} as const;

/** SM4 工作模式可选值。 */
export type CipherModeType = typeof CipherMode[keyof typeof CipherMode];

/**
 * SM2 裸密文排列模式。
 *
 * SM2 原始拼接密文由三部分组成：
 * - `C1`：椭圆曲线临时公钥点（默认 65 字节非压缩格式 `04 || X || Y`，或 33 字节压缩点）
 * - `C2`：与明文等长的加密载荷
 * - `C3`：32 字节 SM3 校验杂凑值
 *
 * 两种裸密文排列：
 * - `C1C3C2`（默认）：当前标准裸密文排列（`C1 || C3 || C2`）
 * - `C1C2C3`：早期系统历史裸密文排列（`C1 || C2 || C3`）
 *
 * 注意：`GM/T 0009-2023` 第 7.2 节还定义了 ASN.1 DER `SM2Cipher`
 * （`SEQUENCE { XCoordinate, YCoordinate, HASH, CipherText }`），裸点拼接密文不能直接当作 DER 解析；
 * 需要 ASN.1 DER 编码时请显式使用 `sm2CiphertextToDer` / `sm2CiphertextFromDer`。
 */
export const SM2CipherMode = {
  /** 标准排列 `C1 || C3 || C2`，是当前默认值。 */
  C1C3C2: 'C1C3C2',
  /** 旧系统常见排列 `C1 || C2 || C3`，仅用于互操作。 */
  C1C2C3: 'C1C2C3',
} as const;

/** SM2 密文排列可选值。 */
export type SM2CipherModeType = typeof SM2CipherMode[keyof typeof SM2CipherMode];

/**
 * 国密与通用椭圆曲线公钥对象标识符（OID）常量。
 * 依据现行 `GB/T 33560-2026` 附录 A 表 A.1（替代已废止的 `GB/T 33560-2017`）与 `GM/T 0006-2023`（替代 `GM/T 0006-2012`）。
 *
 * 注册层级说明：
 * - `1.2.156`：中国（ISO/ITU-T 国家节点）
 * - `1.2.156.197`：国家密码管理局
 * - `1.2.156.10197`：密码行业标准化技术委员会
 * - `1.2.156.10197.1`：商用密码算法标识分支
 *
 * 公钥容器说明（RFC 5480 第 2.1 节与 `GB/T 35275-2026`）：
 * 标准 X.509 证书与 OpenSSL 3.x 生成的 SM2 `SubjectPublicKeyInfo` 均采用
 * `algorithm = id-ecPublicKey (1.2.840.10045.2.1)` 搭配曲线参数 `parameters = sm2 (1.2.156.10197.1.301)`；
 * 不能仅凭出现 `1.2.840.10045.2.1` 就将其判定为旧版或错误格式，具体曲线应结合 `parameters` OID 判断。
 */
export const OID = {
  /** SM2 椭圆曲线公钥密码算法及曲线参数 OID：`1.2.156.10197.1.301`。 */
  SM2: '1.2.156.10197.1.301',
  /** SM2-with-SM3 数字签名算法 OID：`1.2.156.10197.1.501`。 */
  SM2_SM3: '1.2.156.10197.1.501',
  /** SM3 密码杂凑算法 OID：`1.2.156.10197.1.401`。 */
  SM3: '1.2.156.10197.1.401',
  /** SM4 分组密码算法基础分支 OID：`1.2.156.10197.1.104`。 */
  SM4: '1.2.156.10197.1.104',
  /** RFC 5480 通用椭圆曲线公钥算法 OID（`id-ecPublicKey`，X.509 SPKI 中常与 `OID.SM2` 曲线参数配对使用）：`1.2.840.10045.2.1`。 */
  EC_PUBLIC_KEY: '1.2.840.10045.2.1',
} as const;

/**
 * SM2 签名、验签与密钥协商的默认用户身份标识（ID）。
 *
 * 标准依据：
 * 无特殊约定的情况下，SM2 用户身份标识默认使用 16 字节 ASCII `'1234567812345678'`
 * （`0x31..0x38, 0x31..0x38`），依据现行 `GB/T 35276-2017` 第 10 章与 `GM/T 0009-2023` 第 10 章
 * （接替已废止的 `GM/T 0009-2012` 第 10 章），`GM/T 0010-2023` 与 `GB/T 35275-2026` 亦沿用该默认值。
 *
 * 兼容约定：
 * `gmkitx 0.12.0` 的字符串入口省略 `userId` 或传入空字符串 `''` 都会选择该默认 ID。
 * 零长度原始字节 ID（`ENTL = 0`）属于需双方显式约定的特殊协议语义，当前普通字符串入口不能用 `''` 表达（Java 与 Rust 请使用 `signExact` / `verifyExact` 等原始字节入口）。
 * 签名与验签、密钥协商双方必须使用完全相同的身份字节。
 */
export const DEFAULT_USER_ID = '1234567812345678';
