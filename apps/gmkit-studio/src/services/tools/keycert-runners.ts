import forge from 'node-forge';
import { base64ToBytes, bytesToBase64, bytesToHex, getRandomBytes, hexToBytes, sm2CompressPublicKey, sm2GenerateKeyPair } from 'gmkitx';

import { okFields, outputField, type ToolRunner, type ToolRunRequest, type ToolRunResult } from './types';
import { asArrayBuffer, textValue } from './shared';

export const keycertRunners: Record<string, ToolRunner> = {
  keygen: runKeygen,
  cert: runCert,
  csr: runCsr,
  pemder: runPemDer,
  jwk: runJwk,
  sshkey: runSshKey,
  pfx: runPfx,
};

function runKeygen(request: ToolRunRequest): ToolRunResult {
  const type = textValue(request.options, 'type', 'SM2');
  if (type === 'SM2') {
    const keyPair = sm2GenerateKeyPair();
    const compressed = sm2CompressPublicKey(keyPair.publicKey);
    return okFields(
      [
        outputField('privateKeyHex', '私钥 Hex', keyPair.privateKey, 'hex', { secret: true }),
        outputField('privateKeyBase64', '私钥 Base64', bytesToBase64(hexToBytes(keyPair.privateKey)), 'base64', { secret: true }),
        outputField('publicKeyHex', '公钥 Hex', keyPair.publicKey, 'hex', { primary: true }),
        outputField('publicKeyBase64', '公钥 Base64', bytesToBase64(hexToBytes(keyPair.publicKey)), 'base64'),
        outputField('compressedPublicKeyHex', '压缩公钥 Hex', compressed, 'hex'),
        outputField('compressedPublicKeyBase64', '压缩公钥 Base64', bytesToBase64(hexToBytes(compressed)), 'base64'),
      ],
      'SM2 密钥生成完成',
    );
  }
  if (type === 'SM4') return symmetricFields('SM4', 16, 16);
  if (type === 'AES') return symmetricFields('AES', 32, 16, 12);
  if (type === '3DES') return symmetricFields('3DES', 24, 8);
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 2048, workers: 0 });
  return okFields(
    [
      outputField('publicKeyPem', '公钥 PEM', forge.pki.publicKeyToPem(keyPair.publicKey), 'pem', { primary: true }),
      outputField('privateKeyPem', '私钥 PEM', forge.pki.privateKeyToPem(keyPair.privateKey), 'pem', { secret: true }),
      outputField('publicJwk', '公钥 JWK', rsaPublicJwk(keyPair.publicKey), 'json'),
      outputField('privateJwk', '私钥 JWK', rsaPrivateJwk(keyPair.privateKey), 'json', { secret: true }),
    ],
    'RSA 密钥生成完成',
  );
}

function runCert(request: ToolRunRequest): ToolRunResult {
  const cert = forge.pki.certificateFromPem(request.input);
  return okFields(
    [
      outputField('subject', 'Subject', cert.subject.attributes, 'json', { primary: true }),
      outputField('issuer', 'Issuer', cert.issuer.attributes, 'json'),
      outputField('serialNumber', '序列号', cert.serialNumber),
      outputField('validity', '有效期', { validFrom: cert.validity.notBefore.toISOString(), validTo: cert.validity.notAfter.toISOString() }, 'json'),
      outputField('fingerprintSha256', 'SHA-256 指纹', forge.md.sha256.create().update(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes()).digest().toHex(), 'hex'),
    ],
    '证书解析完成',
  );
}

function runCsr(request: ToolRunRequest): ToolRunResult {
  const trimmed = request.input.trim();
  if (request.tab === '解析') {
    if (!trimmed) {
      throw new Error('请输入待解析的 CSR PEM 内容');
    }
    const csr = forge.pki.certificationRequestFromPem(trimmed);
    return okFields(
      [outputField('subject', 'Subject', csr.subject.attributes, 'json', { primary: true }), outputField('verified', '签名校验', String(csr.verify()), 'boolean')],
      'CSR 解析完成',
    );
  }
  const optionCn = textValue(request.options, 'commonName').trim();
  const inputCn = trimmed && !trimmed.includes('-----BEGIN') ? trimmed : '';
  const commonName = optionCn || inputCn || 'gmkit.local';
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, workers: 0 });
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: 'commonName', value: commonName }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return okFields(
    [
      outputField('csrPem', 'CSR PEM', forge.pki.certificationRequestToPem(csr), 'pem', { primary: true }),
      outputField('privateKeyPem', '私钥 PEM', forge.pki.privateKeyToPem(keys.privateKey), 'pem', { secret: true }),
    ],
    'CSR 生成完成',
  );
}

type DerNode = forge.asn1.Asn1;
const { Class, Type } = forge.asn1;

function isSequence(node?: DerNode): node is DerNode & { value: DerNode[] } {
  return node?.tagClass === Class.UNIVERSAL && node.type === Type.SEQUENCE && node.constructed && Array.isArray(node.value);
}

function isPrimitive(node: DerNode | undefined, type: forge.asn1.Type): node is DerNode & { value: string } {
  return node?.tagClass === Class.UNIVERSAL && node.type === type && !node.constructed && typeof node.value === 'string' && node.value.length > 0;
}

function isVersion(node: DerNode, version: 0 | 1): boolean {
  return isPrimitive(node, Type.INTEGER) && node.value === String.fromCharCode(version);
}

function isPositiveInteger(node: DerNode): boolean {
  return isPrimitive(node, Type.INTEGER) && node.value.charCodeAt(0) < 128 && node.value !== '\x00';
}

function isBitString(node?: DerNode): boolean {
  // node-forge may expose a DER-encoded public key as children of its BIT STRING.
  return node?.tagClass === Class.UNIVERSAL && node.type === Type.BITSTRING && !node.constructed && node.value.length > 0;
}

function isAlgorithm(node?: DerNode): boolean {
  return isSequence(node) && node.value.length <= 2 && isPrimitive(node.value[0], Type.OID);
}

function isSpki(node?: DerNode): boolean {
  return isSequence(node) && node.value.length === 2 && isAlgorithm(node.value[0]) && isBitString(node.value[1]);
}

function isContext(node: DerNode | undefined, tag: number): boolean {
  return node?.tagClass === Class.CONTEXT_SPECIFIC && node.type === tag;
}

function isCertificateInfo(fields: DerNode[]): boolean {
  const offset = isContext(fields[0], 0) ? 1 : 0;
  const [serial, algorithm, issuer, validity, subject, key] = fields.slice(offset);
  return isPrimitive(serial, Type.INTEGER) && isAlgorithm(algorithm) && isSequence(issuer) &&
    isSequence(validity) && validity.value.length === 2 && isSequence(subject) && isSpki(key);
}

// PEM 转换只改外层编码。标签必须指向实际的容器，不能只按公钥和私钥两类匹配。
function expectedPemLabel(root: DerNode): string | undefined {
  if (!isSequence(root)) return;
  const items: DerNode[] = root.value;
  const [first, second, third] = items;

  // PKCS#1 双素数和多素数 RSA 私钥。
  const rsaVersion = (items.length === 9 && isVersion(first, 0)) ||
    (items.length === 10 && isVersion(first, 1) && isSequence(items[9]) && items[9].value.length > 0);
  if (rsaVersion && items.slice(1, 9).every(isPositiveInteger)) return 'RSA PRIVATE KEY';
  if (items.length === 6 && isVersion(first, 0) && items.slice(1).every(isPositiveInteger)) return 'DSA PRIVATE KEY';

  // PKCS#8 和 OneAsymmetricKey 可带 [0] 属性，后者还可带 [1] 公钥。
  if (isAlgorithm(second) && isPrimitive(third, Type.OCTETSTRING)) {
    const afterAttributes = isContext(items[3], 0) ? 4 : 3;
    if (items.length === afterAttributes && isVersion(first, 0)) return 'PRIVATE KEY';
    if (items.length === afterAttributes + 1 && isVersion(first, 1) && isContext(items[afterAttributes], 1)) return 'PRIVATE KEY';
  }
  if (items.length === 2 && isAlgorithm(first) && isPrimitive(second, Type.OCTETSTRING)) return 'ENCRYPTED PRIVATE KEY';

  // SEC1 ECPrivateKey 的附加字段按 [0] 参数、[1] 公钥排列，各至多一个。
  if (isVersion(first, 1) && isPrimitive(second, Type.OCTETSTRING)) {
    const afterParameters = isContext(third, 0) ? 3 : 2;
    if (items.length === afterParameters ||
      (items.length === afterParameters + 1 && isContext(items[afterParameters], 1))) return 'EC PRIVATE KEY';
  }

  if (items.length === 3 && isSequence(first) && isAlgorithm(second) && isBitString(third)) {
    const info = first.value;
    if (isCertificateInfo(info)) return 'CERTIFICATE';
    if ((info.length === 3 || (info.length === 4 && isContext(info[3], 0))) &&
      isVersion(info[0], 0) && isSequence(info[1]) && isSpki(info[2])) return 'CERTIFICATE REQUEST';
  }
  if (isSpki(root)) return 'PUBLIC KEY';
  if (items.length === 2 && isPositiveInteger(first) && first.value.length > 8 && isPositiveInteger(second)) return 'RSA PUBLIC KEY';
}

function assertCompatiblePemLabel(derBytes: Uint8Array, label: string): boolean {
  let root: DerNode;
  try {
    const input = forge.util.createBuffer(asArrayBuffer(derBytes));
    const original = input.bytes();
    root = forge.asn1.fromDer(input, true);
    if (input.length() !== 0 || forge.asn1.toDer(root).getBytes() !== original) throw new Error();
  } catch {
    throw new Error('输入不是有效的 ASN.1 DER 编码数据');
  }
  const expected = expectedPemLabel(root);
  if (!expected) {
    throw new Error('无法将该 ASN.1 DER 数据识别为受支持的证书、公钥、CSR 或私钥结构，已拒绝转换');
  }
  const secret = expected.endsWith('PRIVATE KEY');
  if (label !== expected && !(expected === 'CERTIFICATE REQUEST' && label === 'NEW CERTIFICATE REQUEST')) {
    throw new Error(`检测到的${secret ? '私钥' : ''} DER 结构与 PEM 标签 "${label}" 不匹配，请使用 ${expected}`);
  }
  return secret;
}

function decodeDerInput(compact: string): Uint8Array {
  if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
    return hexToBytes(compact);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact) || compact.length % 4 === 1) {
    throw new Error('无效的 DER 输入：请提供合法的 Base64 或偶数位 Hex 字符串');
  }
  return base64ToBytes(compact);
}

function runPemDer(request: ToolRunRequest): ToolRunResult {
  const input = request.input.trim();
  if (!input) {
    throw new Error('请输入待转换的 PEM 或 DER（Base64/Hex）内容');
  }
  const toDer = request.tab === 'PEM 转 DER' || (request.tab !== 'DER 转 PEM' && input.includes('-----BEGIN'));
  if (toDer) {
    const pem = /^-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\s]+)-----END ([A-Z0-9 ]+)-----$/.exec(input);
    if (!pem) {
      throw new Error('PEM 转 DER 需要单个首尾标签配对的 PEM 块和 Base64 正文');
    }
    if (pem[1] !== pem[3]) {
      throw new Error(`PEM 首尾标签不一致：${pem[1]} vs ${pem[3]}`);
    }
    const derBytes = base64ToBytes(pem[2].replace(/\s+/g, ''));
    const isPrivateKey = assertCompatiblePemLabel(derBytes, pem[1]);
    return okFields(
      [
        outputField('derBase64', 'DER Base64', bytesToBase64(derBytes), 'base64', { primary: true, secret: isPrivateKey }),
        outputField('derHex', 'DER Hex', bytesToHex(derBytes), 'hex', { secret: isPrivateKey }),
      ],
      'PEM 转 DER 完成',
    );
  }
  if (input.includes('-----BEGIN')) {
    throw new Error('DER 转 PEM 页签请传入 DER Base64 或 Hex 字符串，而非 PEM 文本');
  }
  const compact = input.replace(/\s+/g, '');
  const derBytes = decodeDerInput(compact);
  const label = textValue(request.options, 'pemLabel', 'CERTIFICATE').trim().toUpperCase();
  const isPrivateKey = assertCompatiblePemLabel(derBytes, label);
  const base64Body = bytesToBase64(derBytes);
  const pem = `-----BEGIN ${label}-----\n${base64Body.match(/.{1,64}/g)?.join('\n') ?? base64Body}\n-----END ${label}-----`;
  return okFields([outputField('pem', `${label} PEM`, pem, 'pem', { primary: true, secret: isPrivateKey })], 'DER 转 PEM 完成');
}

function runJwk(request: ToolRunRequest): ToolRunResult {
  const trimmed = request.input.trim();
  if (!trimmed) {
    throw new Error('请输入 JWK JSON 或 RSA PEM 内容');
  }
  if (request.tab === 'PEM 转 JWK') {
    if (trimmed.includes('PRIVATE KEY-----')) {
      const privateKey = forge.pki.privateKeyFromPem(trimmed);
      return okFields(
        [
          outputField('publicJwk', '公钥 JWK', rsaPublicJwk(privateKey), 'json', { primary: true }),
          outputField('privateJwk', '私钥 JWK', rsaPrivateJwk(privateKey), 'json', { secret: true }),
        ],
        'RSA 私钥 PEM 转 JWK 完成',
      );
    }
    const publicKey = forge.pki.publicKeyFromPem(trimmed);
    return okFields([outputField('publicJwk', '公钥 JWK', rsaPublicJwk(publicKey), 'json', { primary: true })], 'RSA 公钥 PEM 转 JWK 完成');
  }

  const value = JSON.parse(trimmed) as Record<string, any>;
  if (!value || typeof value !== 'object' || typeof value.kty !== 'string') {
    throw new Error('无效的 JWK：缺少字符串类型的 kty 字段');
  }

  if (request.tab === 'JWK 转 PEM') {
    if (value.kty !== 'RSA' || typeof value.n !== 'string' || typeof value.e !== 'string') {
      throw new Error('JWK 转 PEM 当前仅支持包含 n/e 字段的 RSA JWK');
    }
    const hasPrivateFields = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some((key) => value[key] !== undefined);
    const n = base64UrlToBigInt(value.n);
    const e = base64UrlToBigInt(value.e);
    if (hasPrivateFields) {
      if (typeof value.d !== 'string' || typeof value.p !== 'string' || typeof value.q !== 'string') {
        throw new Error('RSA 私钥 JWK 转 PEM 需要同时提供完整的字符串类型 d、p、q（CRT）参数');
      }
      const d = base64UrlToBigInt(value.d);
      const p = base64UrlToBigInt(value.p);
      const q = base64UrlToBigInt(value.q);
      const dP = typeof value.dp === 'string' ? base64UrlToBigInt(value.dp) : d.mod(p.subtract(forge.jsbn.BigInteger.ONE));
      const dQ = typeof value.dq === 'string' ? base64UrlToBigInt(value.dq) : d.mod(q.subtract(forge.jsbn.BigInteger.ONE));
      const qInv = typeof value.qi === 'string' ? base64UrlToBigInt(value.qi) : q.modInverse(p);
      const priv = forge.pki.rsa.setPrivateKey(n, e, d, p, q, dP, dQ, qInv);
      const pub = forge.pki.rsa.setPublicKey(n, e);
      return okFields(
        [
          outputField('publicKeyPem', '公钥 PEM', forge.pki.publicKeyToPem(pub), 'pem', { primary: true }),
          outputField('privateKeyPem', '私钥 PEM', forge.pki.privateKeyToPem(priv), 'pem', { secret: true }),
        ],
        'RSA 私钥 JWK 转 PEM 完成',
      );
    }
    const pub = forge.pki.rsa.setPublicKey(n, e);
    return okFields([outputField('publicKeyPem', '公钥 PEM', forge.pki.publicKeyToPem(pub), 'pem', { primary: true })], 'RSA 公钥 JWK 转 PEM 完成');
  }

  const isSecret = ['d', 'k', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some((key) => Boolean(value[key]));
  return okFields(
    [
      outputField('summary', 'JWK 摘要', {
        kty: value.kty,
        visibility: isSecret ? (value.kty === 'oct' ? 'secret' : 'private') : 'public',
        ...(value.crv ? { crv: value.crv } : {}),
        ...(value.alg ? { alg: value.alg } : {}),
        ...(value.use ? { use: value.use } : {}),
        ...(value.kid ? { kid: value.kid } : {}),
      }, 'json', { primary: !isSecret }),
      outputField('jwk', 'JWK JSON', value, 'json', { primary: isSecret, secret: isSecret }),
    ],
    'JWK JSON 解析完成',
  );
}

function runSshKey(_request: ToolRunRequest): ToolRunResult {
  const keyPair = forge.pki.rsa.generateKeyPair({ bits: 2048, workers: 0 });
  const opensshPublic = forge.ssh.publicKeyToOpenSSH(keyPair.publicKey, 'gmkit@studio');
  const opensshPrivate = forge.ssh.privateKeyToOpenSSH(keyPair.privateKey);
  return okFields(
    [
      outputField('opensshPublicKey', 'OpenSSH 公钥', opensshPublic, 'text', { primary: true }),
      outputField('publicKeyPem', '公钥 PEM', forge.pki.publicKeyToPem(keyPair.publicKey), 'pem'),
      outputField('privateKeyPem', '私钥 PEM', opensshPrivate, 'pem', { secret: true }),
    ],
    'SSH/RSA 密钥生成完成',
  );
}

function runPfx(request: ToolRunRequest): ToolRunResult {
  const password = textValue(request.options, 'password');
  const der = forge.util.decode64(request.input.replace(/\s+/g, ''));
  const asn1 = forge.asn1.fromDer(der);
  const p12 = forge.pkcs12.pkcs12FromAsn1(asn1, false, password);
  const bags = p12.getBags({ bagType: forge.pki.oids.certBag });
  return okFields([outputField('certBags', '证书数量', String(bags[forge.pki.oids.certBag]?.length ?? 0), 'number', { primary: true })], 'P12/PFX 解析完成');
}

function symmetricFields(label: string, keyLength: number, ivLength: number, nonceLength?: number): ToolRunResult {
  const key = getRandomBytes(keyLength);
  const iv = getRandomBytes(ivLength);
  const fields = [
    outputField('keyHex', `${label} Key Hex`, bytesToHex(key), 'hex', { primary: true, secret: true }),
    outputField('keyBase64', `${label} Key Base64`, bytesToBase64(key), 'base64', { secret: true }),
    outputField('ivHex', `${label} IV Hex`, bytesToHex(iv), 'hex'),
    outputField('ivBase64', `${label} IV Base64`, bytesToBase64(iv), 'base64'),
  ];
  if (nonceLength) {
    const nonce = getRandomBytes(nonceLength);
    fields.push(outputField('nonceHex', `${label} GCM Nonce Hex`, bytesToHex(nonce), 'hex'));
    fields.push(outputField('nonceBase64', `${label} GCM Nonce Base64`, bytesToBase64(nonce), 'base64'));
  }
  return okFields(fields, `${label} 密钥生成完成`);
}

function rsaPublicJwk(publicKey: { n: forge.jsbn.BigInteger; e: forge.jsbn.BigInteger }): Record<string, string> {
  return { kty: 'RSA', n: bigIntBase64Url(publicKey.n), e: bigIntBase64Url(publicKey.e) };
}

function rsaPrivateJwk(privateKey: forge.pki.rsa.PrivateKey): Record<string, string> {
  return {
    kty: 'RSA',
    n: bigIntBase64Url(privateKey.n),
    e: bigIntBase64Url(privateKey.e),
    d: bigIntBase64Url(privateKey.d),
    p: bigIntBase64Url(privateKey.p),
    q: bigIntBase64Url(privateKey.q),
    dp: bigIntBase64Url(privateKey.dP),
    dq: bigIntBase64Url(privateKey.dQ),
    qi: bigIntBase64Url(privateKey.qInv),
  };
}

function bigIntBase64Url(value: forge.jsbn.BigInteger): string {
  const rawHex = value.toString(16).replace(/^(?:00)+/, '') || '00';
  const hex = rawHex.length % 2 === 1 ? `0${rawHex}` : rawHex;
  return bytesToBase64(hexToBytes(hex)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBigInt(value: string): forge.jsbn.BigInteger {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  if (normalized.length % 4 === 1) {
    throw new Error('无效的 Base64URL 整数编码长度');
  }
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const hex = `00${bytesToHex(base64ToBytes(padded)) || '00'}`;
  return new forge.jsbn.BigInteger(hex, 16);
}
