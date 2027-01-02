// 使用 gmkitx 0.11.0 的公开类型和入口，保持此消费端独立于仓库源码。
import { configureCryptoBackend, getCryptoBackendReport, sm3DigestBytes } from 'gmkitx';
import {
  sm2CiphertextFromDer, sm2CiphertextToDer, sm2DecryptBytes, sm2EncryptBytes,
  sm2GenerateKeyPairBytes, sm2Sm4HybridDecryptBytes, sm2Sm4HybridEncrypt,
} from 'gmkitx/gm';
import { sha256Bytes, sm3DigestBytes as hashSm3 } from 'gmkitx/hash';

function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

const payload = new Uint8Array([0, 128, 255, 65]);
configureCryptoBackend('pure-ts');
const { sm3, sm4, sha2 } = getCryptoBackendReport().syncBackends;
if ([sm3, sm4, sha2].some(backend => backend !== 'pure-ts')) throw new Error('0.11.0 backend selection');
if (!same(sm3DigestBytes(payload), hashSm3(payload)) || sha256Bytes(payload).length !== 32) {
  throw new Error('0.11.0 hash entry');
}

configureCryptoBackend('auto');
const { privateKey, publicKey } = sm2GenerateKeyPairBytes();
const der = sm2CiphertextToDer(sm2EncryptBytes(publicKey, payload));
if (!same(sm2DecryptBytes(privateKey, sm2CiphertextFromDer(der)), payload)) {
  throw new Error('0.11.0 SM2 ciphertext');
}
const envelope = sm2Sm4HybridEncrypt(publicKey, payload, { aad: 'compat' });
if (!same(sm2Sm4HybridDecryptBytes(privateKey, envelope), payload)) {
  throw new Error('0.11.0 authenticated envelope');
}
