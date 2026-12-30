import { describe, expect, it } from 'vitest';

import { getTool, tools } from '@/data/studio-tools';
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
});
