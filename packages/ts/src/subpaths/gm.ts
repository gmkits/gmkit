/**
 * `gmkitx/gm` 纯国密子路径入口。
 *
 * 仅包含 SM2、SM3、SM4、ZUC（含 EEA3 / EIA3）与通用编解码/随机源工具，
 * 不打包后量子（ML-KEM / ML-DSA）模块，也不导出 `0.x` 无前缀历史弃用别名。
 */

import * as sm2Functions from '../crypto/sm2';
import * as sm3Functions from '../crypto/sm3';
import * as sm4Functions from '../crypto/sm4';
import * as zucFunctions from '../crypto/zuc';
import * as sm2Sm4HybridFunctions from '../crypto/sm2-sm4-hybrid';
import { SM2 as SM2Class } from '../crypto/sm2/class';
import { SM3 as SM3Class } from '../crypto/sm3/class';
import { SM4 as SM4Class } from '../crypto/sm4/class';
import { ZUC as ZUCClass } from '../crypto/zuc/class';

/** SM2 椭圆曲线公钥密码模块。 */
export const sm2 = {
  ...sm2Functions,
  SM2: SM2Class,
};

/** SM3 密码杂凑模块。 */
export const sm3 = {
  ...sm3Functions,
  /**
   * 已弃用，0.12.0 仍可用。请改用 `sm3.digest` 或具名导出 {@link sm3Digest}。
   * @deprecated 最迟见于 `ts-v0.10.1`，实际移除版本尚未发布。
   */
  sm3Digest: sm3Functions.sm3Digest,
  SM3: SM3Class,
};

/** SM4 分组密码模块。 */
export const sm4 = {
  ...sm4Functions,
  SM4: SM4Class,
};

/** ZUC 流密码模块（含 EEA3 / EIA3）。 */
export const zuc = {
  ...zucFunctions,
  ZUC: ZUCClass,
};

export const sm2GenerateKeyPair = sm2Functions.generateKeyPair;
export const sm2GenerateKeyPairBytes = sm2Functions.generateKeyPairBytes;
export const sm2GetPublicKeyFromPrivateKey = sm2Functions.getPublicKeyFromPrivateKey;
export const sm2GetPublicKeyFromPrivateKeyBytes = sm2Functions.getPublicKeyFromPrivateKeyBytes;
export const sm2CompressPublicKey = sm2Functions.compressPublicKey;
export const sm2DecompressPublicKey = sm2Functions.decompressPublicKey;
export const sm2Encrypt = sm2Functions.encrypt;
export const sm2EncryptBytes = sm2Functions.encryptBytes;
export const sm2Decrypt = sm2Functions.decrypt;
export const sm2DecryptBytes = sm2Functions.decryptBytes;
export const sm2CiphertextToDer = sm2Functions.ciphertextToDer;
export const sm2CiphertextFromDer = sm2Functions.ciphertextFromDer;
export const sm2Sign = sm2Functions.sign;
export const sm2SignBytes = sm2Functions.signBytes;
export const sm2Verify = sm2Functions.verify;
export const sm2KeyExchange = sm2Functions.keyExchange;

export const sm3Digest = sm3Functions.digest;
export const sm3DigestBytes = sm3Functions.digestBytes;
export const sm3Hmac = sm3Functions.hmac;
export const sm3HmacBytes = sm3Functions.hmacBytes;

export const sm4Encrypt = sm4Functions.encrypt;
export const sm4EncryptBytes = sm4Functions.encryptBytes;
export const sm4Decrypt = sm4Functions.decrypt;
export const sm4DecryptBytes = sm4Functions.decryptBytes;

export const zucEncrypt = zucFunctions.encrypt;
export const zucEncryptBytes = zucFunctions.encryptBytes;
export const zucDecrypt = zucFunctions.decrypt;
export const zucDecryptBytes = zucFunctions.decryptBytes;
export const zucKeystream = zucFunctions.getKeystream;
export const zucKeystreamBytes = zucFunctions.getKeystreamBytes;
export const zucKeystreamWords = zucFunctions.getKeystreamWords;
export const eea3 = zucFunctions.eea3;
export const eea3Encrypt = zucFunctions.eea3Encrypt;
export const eia3 = zucFunctions.eia3;
export const zucGenerateKeystream = zucFunctions.generateKeystream;

export const sm2Sm4HybridEncrypt = sm2Sm4HybridFunctions.sm2Sm4HybridEncrypt;
export const sm2Sm4HybridDecrypt = sm2Sm4HybridFunctions.sm2Sm4HybridDecrypt;
export const sm2Sm4HybridDecryptBytes = sm2Sm4HybridFunctions.sm2Sm4HybridDecryptBytes;

export { SM2 } from '../crypto/sm2/class';
export { SM3 } from '../crypto/sm3/class';
export { SM3HashState } from '../crypto/sm3';
export { SM4 } from '../crypto/sm4/class';
export { ZUC } from '../crypto/zuc/class';
export { ZUCState } from '../crypto/zuc';
export {
  SM2Sm4Hybrid,
  type SM2Sm4HybridMode,
  type SM2Sm4HybridOptions,
  type SM2Sm4HybridPayload,
} from '../crypto/sm2-sm4-hybrid';

export type {
  KeyPair,
  SM2ByteKeyPair,
  SignOptions,
  VerifyOptions,
  SM2CurveParams,
  SM2KeyExchangeParams,
  SM2KeyExchangeResult,
  SM2EncryptOptions,
  SM2DecryptOptions,
  SM2SignatureFormat,
  SM2SignatureInputFormat,
} from '../crypto/sm2';
export type { SM3Options } from '../crypto/sm3';
export type {
  SM4Options,
  SM4DecryptOptions,
  SM4CipherResult,
  SM4BytesCipherResult,
  SM4GCMResult,
  SM4CCMResult,
  SM4AEADResult,
} from '../crypto/sm4';
export type { ZUCOptions, ZUCDecryptOptions } from '../crypto/zuc';

export {
  CipherMode,
  PaddingMode,
  SM2CipherMode,
  OutputFormat,
  InputFormat,
  OID,
  DEFAULT_USER_ID,
  type CipherModeType,
  type PaddingModeType,
  type SM2CipherModeType,
  type OutputFormatType,
  type InputFormatType,
} from '../types/constants';

export {
  hexToBytes,
  bytesToHex,
  base64ToBytes,
  bytesToBase64,
  stringToBytes,
  bytesToString,
  configureRNG,
  setCustomRNG,
  clearCustomRNG,
  hasCustomRNG,
  getRandomBytes,
  setTextCodec,
  getEnvReport,
  constantTimeEqual,
  type BytesLike,
  type RNGPolicy,
  type TextCodec,
  type EnvReport,
} from '../core/utils';

export {
  encodeSignature,
  decodeSignature,
  rawToDer,
  derToRaw,
  asn1ToXml,
  signatureToXml,
} from '../core/asn1';
