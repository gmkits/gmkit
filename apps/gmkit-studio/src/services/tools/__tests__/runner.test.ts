import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { getTool, tools } from '@/data/studio-tools';
import { fetchVerifiedWasmBytes } from '@/services/tools/curl-web-parser';
import { runStudioTool } from '@/services/tools/runner';
import type { ToolOutputField, ToolRunResult, ToolValues } from '@/services/tools/types';
import { formatJsonTextForTest } from '@/workers/json.worker';

function tool(id: string) {
  const item = getTool(id);
  if (!item) throw new Error(`missing tool ${id}`);
  return item;
}

function field(result: ToolRunResult, key: string): ToolOutputField {
  const item = result.fields?.find((candidate) => candidate.key === key);
  if (!item) throw new Error(`missing field ${key}`);
  return item;
}

async function run(id: string, tab: string, input: string, options: ToolValues = {}) {
  return runStudioTool({ tool: tool(id), tab, input, output: '', options });
}

describe('studio tool runners', () => {
  it('formats JSON with the worker pure formatter', () => {
    expect(formatJsonTextForTest('{"b":1,"a":2}', '2')).toContain('\n  "b": 1');
  });

  it('runs Base64 encoding', async () => {
    const result = await run('base64', '编码', 'GMKit');
    expect(result.status).toBe('success');
    expect(result.output).toBe('R01LaXQ=');
    expect(field(result, 'base64').copyable).toBe(true);
  });

  it('runs SM3 digest through gmkitx', async () => {
    const result = await run('sm3', '摘要', 'abc', { outputEncoding: 'Hex', case: 'Lower' });
    expect(result.status).toBe('success');
    expect(result.output).toContain('66c7f0f4');
  });

  it('returns SM2 keys as copyable hex/base64 fields including compressed public key', async () => {
    const result = await run('sm2', '密钥', '');
    expect(result.status).toBe('success');
    expect(field(result, 'privateKeyHex').secret).toBe(true);
    expect(field(result, 'publicKeyBase64').value).toMatch(/^[A-Za-z0-9+/=]+$/);
    expect(field(result, 'compressedPublicKeyHex').value).toHaveLength(66);
  });

  it('generates symmetric keys as separate key and iv fields', async () => {
    const result = await run('keygen', '生成', '', { type: 'SM4' });
    expect(result.status).toBe('success');
    expect(field(result, 'keyHex').value).toHaveLength(32);
    expect(field(result, 'keyBase64').value).toBeTruthy();
    expect(field(result, 'ivHex').value).toHaveLength(32);
  });

  it('runs RSA OAEP encrypt/decrypt and PSS sign/verify', async () => {
    const oaep = await run('rsa', '生成密钥', '', { usage: 'OAEP 加解密', hash: 'SHA-256', keyLength: '2048' });
    const publicJwk = JSON.parse(field(oaep, 'publicJwk').value);
    const privateJwk = JSON.parse(field(oaep, 'privateJwk').value);
    const encrypted = await run('rsa', '加密', JSON.stringify({ publicJwk, message: 'GMKit' }), { hash: 'SHA-256' });
    const decrypted = await run('rsa', '解密', JSON.stringify({ privateJwk, ciphertext: field(encrypted, 'ciphertext').value }), { hash: 'SHA-256' });
    expect(field(decrypted, 'plaintext').value).toBe('GMKit');

    const pss = await run('rsa', '生成密钥', '', { usage: 'PSS 签名验签', hash: 'SHA-256', keyLength: '2048' });
    const signPublicJwk = JSON.parse(field(pss, 'publicJwk').value);
    const signPrivateJwk = JSON.parse(field(pss, 'privateJwk').value);
    const signed = await run('rsa', '签名', JSON.stringify({ privateJwk: signPrivateJwk, message: 'GMKit' }), { hash: 'SHA-256', saltLength: '32' });
    const verified = await run('rsa', '验签', JSON.stringify({ publicJwk: signPublicJwk, message: 'GMKit', signature: field(signed, 'signature').value }), { hash: 'SHA-256', saltLength: '32' });
    expect(field(verified, 'valid').value).toBe('true');
  });

  it('generates and verifies JWT with jose and rejects wrong secrets', async () => {
    const generated = await run('jwt', '生成', '{"name":"GMKit"}', { algorithm: 'HS256', secret: 'correct' });
    const token = field(generated, 'token').value;
    const verified = await run('jwt', '验签', token, { algorithm: 'HS256', secret: 'correct' });
    expect(field(verified, 'valid').value).toBe('true');

    const rejected = await run('jwt', '验签', token, { algorithm: 'HS256', secret: 'wrong' });
    expect(rejected.status).toBe('error');
  });

  it('uses mature libraries for text and status helpers', async () => {
    const diff = await run('diff', '转换', 'hello\n---\nhello world', { mode: '词' });
    expect(field(diff, 'diff').value).toContain('+ world');

    const casing = await run('case', '转换', 'gmkit studio');
    expect(field(casing, 'pascalCase').value).toBe('GmkitStudio');

    const slug = await run('slug', '转换', 'GMKit Studio!!');
    expect(field(slug, 'slug').value).toBe('gmkit-studio');

    const status = await run('httpstatus', '查询', '418');
    expect(field(status, 'status').value).toContain("I'm a Teapot");
  });

  it('reports SM9 runtime errors instead of fake success', async () => {
    const result = await run('sm9', 'Java API', '{"operation":"sign","payload":{"message":"abc"}}', { endpoint: '' });
    expect(result.status).toBe('error');
    expect(result.detail).toContain('endpoint');
  });

  it('calculates CIDR ranges offline', async () => {
    const result = await run('cidr', '解析', '192.168.1.0/24');
    expect(result.status).toBe('success');
    expect(field(result, 'broadcast').value).toBe('192.168.1.255');
  });

  it('does not expose stale boolean options in the generic workbench catalog', () => {
    expect(tools.flatMap((item) => item.options).filter((option) => option.kind === 'boolean')).toHaveLength(0);
    expect(tool('sm2').options.some((option) => option.key === 'compressPublicKey')).toBe(false);
  });

  it('generates and verifies CSR and converts PEM/DER with upgraded node-forge', async () => {
    const generated = await run('csr', '生成', '');
    expect(generated.status).toBe('success');
    const csrPem = field(generated, 'csrPem').value;
    expect(csrPem).toContain('-----BEGIN CERTIFICATE REQUEST-----');

    const parsed = await run('csr', '解析', csrPem);
    expect(parsed.status).toBe('success');
    expect(field(parsed, 'verified').value).toBe('true');

    const der = await run('pemder', 'PEM 转 DER', csrPem);
    expect(der.status).toBe('success');
    const roundTrip = await run('pemder', 'DER 转 PEM', field(der, 'derBase64').value, { pemLabel: 'CERTIFICATE REQUEST' });
    expect(roundTrip.status).toBe('success');
    expect(field(roundTrip, 'pem').value.replace(/\s+/g, '')).toBe(csrPem.replace(/\s+/g, ''));
  });

  it('preserves Base64 digest casing regardless of Lower/Upper hex case option', async () => {
    // SM3('abc') in Base64 is Zsfw9GLu7dnR8tRr3BDk4kFn... (mixed case!)
    const lowerOpt = await run('sm3', '摘要', 'abc', { outputEncoding: 'Base64', case: 'Lower' });
    const upperOpt = await run('sm3', '摘要', 'abc', { outputEncoding: 'Base64', case: 'Upper' });
    expect(field(lowerOpt, 'digest').value).toBe('Zsfw9GLu7dnR8tRr3BDk4kFnxIdc8veiKX2gK49LqOA=');
    expect(field(upperOpt, 'digest').value).toBe('Zsfw9GLu7dnR8tRr3BDk4kFnxIdc8veiKX2gK49LqOA=');
  });

  it('computes genuine RFC 2202 HMAC-SHA1 instead of falling back to HMAC-SHA256', async () => {
    const res = await run('sha1', 'HMAC', 'what do ya want for nothing?', {
      key: 'Jefe',
      outputEncoding: 'Hex',
      case: 'Lower',
    });
    expect(res.status).toBe('success');
    expect(field(res, 'digest').value).toBe('effcdf6ae5eb2fa2d27416d5f184df9c259a7c79');
  });

  it('computes ZUC EEA3 ciphertext over full UTF-8 byte length for CJK/Emoji messages', async () => {
    const res = await run('zuc', 'EEA3', '国密😊', {
      key: '00112233445566778899aabbccddeeff',
      count: '1',
      bearer: '2',
      direction: '0',
    });
    expect(res.status).toBe('success');
    // '国密😊' is 3 + 3 + 4 = 10 UTF-8 bytes = 20 hex chars
    expect(field(res, 'ciphertext').value).toHaveLength(20);
  });

  it('round-trips supplementary-plane Emoji in Unicode escape and unescape', async () => {
    const encoded = await run('unicode', '编码', '国密😊');
    expect(encoded.status).toBe('success');
    expect(field(encoded, 'escaped').value).toBe('\\u56fd\\u5bc6\\ud83d\\ude0a');

    const decoded = await run('unicode', '解码', field(encoded, 'escaped').value);
    expect(field(decoded, 'text').value).toBe('国密😊');

    const decodedBrace = await run('unicode', '解码', '\\u{1f60a}');
    expect(field(decodedBrace, 'text').value).toBe('😊');
  });

  it('ST-01: removes unsupported CRC32 HMAC tab, computes real RFC 2202 HMAC-MD5, and honors HMAC algorithm selector', async () => {
    expect(tool('crc32').tabs.map((t) => t.key)).toEqual(['摘要']);
    const crcHmac = await run('crc32', 'HMAC', 'abc');
    expect(crcHmac.status).toBe('error');

    const md5Hmac = await run('md5', 'HMAC', 'what do ya want for nothing?', {
      key: 'Jefe',
      outputEncoding: 'Hex',
      case: 'Lower',
    });
    expect(md5Hmac.status).toBe('success');
    expect(field(md5Hmac, 'digest').value).toBe('750c783e6ab0b503eaa86e310a5db738');

    const hmacMd5ViaSelector = await run('hmac', 'HMAC', 'what do ya want for nothing?', {
      algorithm: 'MD5',
      key: 'Jefe',
      outputEncoding: 'Hex',
      case: 'Lower',
    });
    expect(field(hmacMd5ViaSelector, 'digest').value).toBe('750c783e6ab0b503eaa86e310a5db738');

    const hmacSm3 = await run('hmac', 'HMAC', 'abc', {
      algorithm: 'SM3',
      key: 'key',
      outputEncoding: 'Hex',
      case: 'Lower',
    });
    expect(field(hmacSm3, 'digest').value).toBe('28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393');
  });

  it('ST-04: aligns keycert tabs with real implementations, round-trips RSA JWK <-> PEM, and emits OpenSSH keys', async () => {
    expect(tool('keygen').tabs.map((t) => t.key)).toEqual(['生成']);
    expect(tool('cert').tabs.map((t) => t.key)).toEqual(['解析']);
    expect(tool('csr').tabs.map((t) => t.key)).toEqual(['生成', '解析']);
    expect(tool('pemder').tabs.map((t) => t.key)).toEqual(['PEM 转 DER', 'DER 转 PEM']);
    expect(tool('jwk').tabs.map((t) => t.key)).toEqual(['解析', 'JWK 转 PEM', 'PEM 转 JWK']);
    expect(tool('sshkey').tabs.map((t) => t.key)).toEqual(['生成']);
    expect(tool('pfx').tabs.map((t) => t.key)).toEqual(['解析']);

    const csrWithSampleCn = await run('csr', '生成', 'studio.gmkit.cn');
    expect(csrWithSampleCn.status).toBe('success');
    const parsedCsr = await run('csr', '解析', field(csrWithSampleCn, 'csrPem').value);
    expect(field(parsedCsr, 'subject').value).toContain('studio.gmkit.cn');

    const sampleJwk = tool('jwk').sample;
    const jwkParsed = await run('jwk', '解析', sampleJwk);
    expect(jwkParsed.status).toBe('success');
    expect(field(jwkParsed, 'summary').value).toContain('"kty": "RSA"');

    const jwkToPem = await run('jwk', 'JWK 转 PEM', sampleJwk);
    expect(jwkToPem.status).toBe('success');
    const pem = field(jwkToPem, 'publicKeyPem').value;
    expect(pem).toContain('-----BEGIN PUBLIC KEY-----');

    const pemToJwk = await run('jwk', 'PEM 转 JWK', pem);
    expect(pemToJwk.status).toBe('success');
    expect(JSON.parse(field(pemToJwk, 'publicJwk').value)).toEqual(JSON.parse(sampleJwk));

    const ssh = await run('sshkey', '生成', '');
    expect(ssh.status).toBe('success');
    expect(field(ssh, 'opensshPublicKey').value).toMatch(/^ssh-rsa AAAA/);
    expect(field(ssh, 'privateKeyPem').secret).toBe(true);
  });

  it('ST-03: converts cURL commands across Fetch, Axios, Java, and JSON via bundled web-tree-sitter Wasm', async () => {
    const sampleCurl = tool('curl').sample;

    const fetchRes = await run('curl', '转换', sampleCurl, { target: 'Fetch' });
    expect(fetchRes.status).toBe('success');
    expect(field(fetchRes, 'fetch').value).toContain('fetch(');

    const axiosRes = await run('curl', '转换', sampleCurl, { target: 'Axios' });
    expect(axiosRes.status).toBe('success');
    expect(field(axiosRes, 'axios').value).toContain('axios');

    const javaRes = await run('curl', '转换', sampleCurl, { target: 'Java' });
    expect(javaRes.status).toBe('success');
    expect(field(javaRes, 'java').value).toContain('HttpClient');

    const jsonRes = await run('curl', '转换', sampleCurl, { target: 'JSON' });
    expect(jsonRes.status).toBe('success');
    expect(JSON.parse(field(jsonRes, 'json').value)).toMatchObject({
      url: 'https://api.example.com',
      method: 'post',
    });

    await expect(
      fetchVerifiedWasmBytes('/missing.wasm', async () => new Response('Not Found', { status: 404 })),
    ).rejects.toThrow(/HTTP 404/);
    await expect(
      fetchVerifiedWasmBytes('/spa-fallback.wasm', async () => new Response('<!doctype html><html></html>', { status: 200 })),
    ).rejects.toThrow(/不是有效的 WebAssembly 二进制/);
  });

  it('hashes raw JSON strings and "null" verbatim and always uses explicit sidebar HMAC keys', async () => {
    const msg = '{"key":"fake","message":"item","quantity":3}';
    const hmacA = await run('hmac', 'HMAC', msg, { key: 'sidebarA', algorithm: 'SHA-256' });
    const hmacB = await run('hmac', 'HMAC', msg, { key: 'sidebarB', algorithm: 'SHA-256' });
    const shaWhole = await run('sha256', '摘要', msg);
    const shaNull = await run('sha256', '摘要', 'null');

    expect(hmacA.status).toBe('success');
    expect(hmacB.status).toBe('success');
    expect(hmacA.output).not.toBe(hmacB.output);
    expect(hmacA.output).toBe(createHmac('sha256', 'sidebarA').update(msg).digest('hex'));
    expect(hmacB.output).toBe(createHmac('sha256', 'sidebarB').update(msg).digest('hex'));
    expect(shaWhole.status).toBe('success');
    expect(shaWhole.output).toBe(createHash('sha256').update(msg).digest('hex'));
    expect(shaNull.status).toBe('success');
    expect(shaNull.output).toBe(createHash('sha256').update('null').digest('hex'));
  });

  it('matches each key container to its own PEM label in both directions and round-trips via Node', async () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const options = tool('pemder').options.find((option) => option.key === 'pemLabel')?.options;
    const cases = [
      [rsa.privateKey, 'pkcs8', 'PRIVATE KEY'],
      [rsa.privateKey, 'pkcs1', 'RSA PRIVATE KEY'],
      [ec.privateKey, 'sec1', 'EC PRIVATE KEY'],
      [ec.privateKey, 'pkcs8', 'PRIVATE KEY'],
      [rsa.publicKey, 'spki', 'PUBLIC KEY'],
      [rsa.publicKey, 'pkcs1', 'RSA PUBLIC KEY'],
    ] as const;
    for (const [key, type, label] of cases) {
      expect(options).toContain(label);
      const der = key.export({ format: 'der', type });
      const pem = await run('pemder', 'DER 转 PEM', der.toString('hex'), { pemLabel: label });
      expect(pem.status).toBe('success');
      expect(field(pem, 'pem').secret).toBe(key.type === 'private');
      const imported = key.type === 'private' ? createPrivateKey(pem.output) : createPublicKey(pem.output);
      expect(imported.equals(key)).toBe(true);
      const back = await run('pemder', 'PEM 转 DER', pem.output);
      expect(back.output).toBe(der.toString('base64'));

      for (const wrong of new Set(cases.map((entry) => entry[2]))) {
        if (wrong === label) continue;
        const wrapped = await run('pemder', 'DER 转 PEM', back.output, { pemLabel: wrong });
        expect(wrapped.status).toBe('error');
        expect(wrapped.output).toBe('');
        const mislabeled = await run('pemder', 'PEM 转 DER', pem.output.replaceAll(label, wrong));
        expect(mislabeled.status).toBe('error');
        expect(mislabeled.output).toBe('');
      }
    }
    const pem = rsa.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    expect((await run('pemder', 'PEM 转 DER', pem + pem)).status).toBe('error');
  });

  it('marks private PEM/DER and oct JWK outputs as secret, rejects incomplete RSA private JWKs, and honors CSR input domain with default UI options', async () => {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const privPem = pair.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    const pubPem = pair.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    const privJwk = pair.privateKey.export({ format: 'jwk' });

    const privToDer = await run('pemder', 'PEM 转 DER', privPem);
    expect(privToDer.status).toBe('success');
    expect(field(privToDer, 'derBase64').secret).toBe(true);
    expect(field(privToDer, 'derHex').secret).toBe(true);

    // Default CERTIFICATE label must reject PKCS#8 private key DER
    const privAsDefaultCert = await run('pemder', 'DER 转 PEM', privToDer.output);
    expect(privAsDefaultCert.status).toBe('error');
    expect(privAsDefaultCert.detail).toContain('私钥');

    // Disguised PEM header wrapping PKCS#8 private key DER must be rejected
    const disguisedCertPem = privPem.replace(/PRIVATE KEY/g, 'CERTIFICATE');
    const disguisedRes = await run('pemder', 'PEM 转 DER', disguisedCertPem);
    expect(disguisedRes.status).toBe('error');

    // RSA PKCS#1 private key, EC SEC1 private key, Encrypted PKCS#8 private key
    const rsaPkcs1Pem = pair.privateKey.export({ format: 'pem', type: 'pkcs1' }).toString();
    const rsaPkcs1Der = await run('pemder', 'PEM 转 DER', rsaPkcs1Pem);
    expect(rsaPkcs1Der.status).toBe('success');
    expect(field(rsaPkcs1Der, 'derBase64').secret).toBe(true);
    expect((await run('pemder', 'DER 转 PEM', rsaPkcs1Der.output, { pemLabel: 'CERTIFICATE' })).status).toBe('error');
    const rsaPkcs1Back = await run('pemder', 'DER 转 PEM', rsaPkcs1Der.output, { pemLabel: 'RSA PRIVATE KEY' });
    expect(rsaPkcs1Back.status).toBe('success');
    expect(field(rsaPkcs1Back, 'pem').secret).toBe(true);

    const ecPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecSec1Pem = ecPair.privateKey.export({ format: 'pem', type: 'sec1' }).toString();
    const ecSec1Der = await run('pemder', 'PEM 转 DER', ecSec1Pem);
    expect(ecSec1Der.status).toBe('success');
    expect(field(ecSec1Der, 'derBase64').secret).toBe(true);
    expect((await run('pemder', 'DER 转 PEM', ecSec1Der.output)).status).toBe('error');
    const ecSec1Back = await run('pemder', 'DER 转 PEM', ecSec1Der.output, { pemLabel: 'EC PRIVATE KEY' });
    expect(ecSec1Back.status).toBe('success');
    expect(field(ecSec1Back, 'pem').secret).toBe(true);

    const encPkcs8Pem = pair.privateKey.export({
      format: 'pem',
      type: 'pkcs8',
      cipher: 'aes-256-cbc',
      passphrase: 'studio-ephemeral-test',
    }).toString();
    const encPkcs8Der = await run('pemder', 'PEM 转 DER', encPkcs8Pem);
    expect(encPkcs8Der.status).toBe('success');
    expect(field(encPkcs8Der, 'derBase64').secret).toBe(true);
    expect((await run('pemder', 'DER 转 PEM', encPkcs8Der.output, { pemLabel: 'CERTIFICATE' })).status).toBe('error');
    expect((await run('pemder', 'DER 转 PEM', encPkcs8Der.output, { pemLabel: 'PRIVATE KEY' })).status).toBe('error');
    const encPkcs8Back = await run('pemder', 'DER 转 PEM', encPkcs8Der.output, { pemLabel: 'ENCRYPTED PRIVATE KEY' });
    expect(encPkcs8Back.status).toBe('success');
    expect(field(encPkcs8Back, 'pem').secret).toBe(true);
    expect(createPrivateKey({ key: encPkcs8Back.output, passphrase: 'studio-ephemeral-test' }).equals(pair.privateKey)).toBe(true);

    const pubToDer = await run('pemder', 'PEM 转 DER', pubPem);
    expect(pubToDer.status).toBe('success');
    expect(Boolean(field(pubToDer, 'derBase64').secret)).toBe(false);
    expect(Boolean(field(pubToDer, 'derHex').secret)).toBe(false);
    expect((await run('pemder', 'DER 转 PEM', pubToDer.output, { pemLabel: 'CERTIFICATE' })).status).toBe('error');
    const derToPubPem = await run('pemder', 'DER 转 PEM', pubToDer.output, { pemLabel: 'PUBLIC KEY' });
    expect(derToPubPem.status).toBe('success');
    expect(Boolean(field(derToPubPem, 'pem').secret)).toBe(false);

    // Real ephemeral X.509 certificate round-trip and wrong-label rejection
    const forgeMod = await import('node-forge');
    const forge = forgeMod.default;
    const certKeys = forge.pki.rsa.generateKeyPair({ bits: 2048, workers: 0 });
    const x509 = forge.pki.createCertificate();
    x509.publicKey = certKeys.publicKey;
    x509.serialNumber = '01';
    x509.validity.notBefore = new Date('2026-01-01T00:00:00Z');
    x509.validity.notAfter = new Date('2027-01-01T00:00:00Z');
    x509.setSubject([{ name: 'commonName', value: 'ephemeral.gmkit.local' }]);
    x509.setIssuer([{ name: 'commonName', value: 'ephemeral.gmkit.local' }]);
    x509.sign(certKeys.privateKey, forge.md.sha256.create());
    const certPem = forge.pki.certificateToPem(x509);
    const certDer = await run('pemder', 'PEM 转 DER', certPem);
    expect(certDer.status).toBe('success');
    expect(Boolean(field(certDer, 'derBase64').secret)).toBe(false);
    const certBack = await run('pemder', 'DER 转 PEM', certDer.output);
    expect(certBack.status).toBe('success');
    expect(Boolean(field(certBack, 'pem').secret)).toBe(false);
    expect((await run('pemder', 'DER 转 PEM', certDer.output, { pemLabel: 'PUBLIC KEY' })).status).toBe('error');

    // Unrecognized ASN.1 sequence and non-DER random bytes must be rejected
    expect((await run('pemder', 'DER 转 PEM', '3003020101')).status).toBe('error');
    expect((await run('pemder', 'DER 转 PEM', 'deadbeef')).status).toBe('error');

    const derToPrivPem = await run('pemder', 'DER 转 PEM', privToDer.output, { pemLabel: 'PRIVATE KEY' });
    expect(derToPrivPem.status).toBe('success');
    expect(field(derToPrivPem, 'pem').secret).toBe(true);

    const octParsed = await run('jwk', '解析', JSON.stringify({ kty: 'oct', k: Buffer.alloc(32, 1).toString('base64url') }));
    expect(octParsed.status).toBe('success');
    expect(field(octParsed, 'jwk').secret).toBe(true);

    const incompleteRsaPriv = await run('jwk', 'JWK 转 PEM', JSON.stringify({
      kty: 'RSA',
      n: privJwk.n,
      e: privJwk.e,
      d: privJwk.d,
    }));
    expect(incompleteRsaPriv.status).toBe('error');
    expect(incompleteRsaPriv.detail).toContain('d、p、q');

    const csrUiDefaults = Object.fromEntries(tool('csr').options.map((option) => [option.key, option.defaultValue]));
    const csrFromInput = await run('csr', '生成', 'studio.gmkit.cn', csrUiDefaults);
    expect(csrFromInput.status).toBe('success');
    const parsedFromInput = await run('csr', '解析', field(csrFromInput, 'csrPem').value);
    expect(field(parsedFromInput, 'subject').value).toContain('studio.gmkit.cn');

    const csrFromExplicitOption = await run('csr', '生成', 'studio.gmkit.cn', { commonName: 'override.gmkit.cn' });
    const parsedFromOption = await run('csr', '解析', field(csrFromExplicitOption, 'csrPem').value);
    expect(field(parsedFromOption, 'subject').value).toContain('override.gmkit.cn');
  });
});
