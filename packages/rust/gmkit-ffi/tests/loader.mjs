// Run with Node 22 after building the release wasm32-unknown-unknown module.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import {
  AgreementField, GmkitError, MessageAttrs, MessageContent, MessageFamily, MessageKind, loadGmkit,
} from '../js/gmkit.mjs';

assert.deepEqual(MessageKind, {
  Data: 1, SignedData: 2, EnvelopedData: 3, SignedAndEnvelopedData: 4,
  EncryptedData: 5, KeyAgreementInfo: 6, DigestedData: 7, AuthEnvelopedData: 8,
});
assert.deepEqual(AgreementField, {
  Point: 1, Certificate: 2, UserId: 3, Initiator: 4, Responder: 5, Hid: 6,
});

const path = process.argv[2] ??
  new URL('../../target/wasm32-unknown-unknown/release/gmkit_ffi.wasm', import.meta.url);
const wasm = await readFile(path);
const module = await WebAssembly.compile(wasm);
const gm = await loadGmkit(wasm);
const utf8 = s => new TextEncoder().encode(s);
const hex = s => Uint8Array.from(Buffer.from(s, 'hex'));
const error = code => e => e instanceof GmkitError && e.code === code;
const empty = new Uint8Array();
const abc = utf8('abc');
const hash = hex('66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0');
assert.deepEqual(gm.sm3(Buffer.from('_abc_').subarray(1, 4)), hash);
assert.deepEqual(gm.hmacSm3(utf8('key'), abc),
  hex('28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393'));
assert.equal(gm.hkdfSm3(48, abc, empty, empty).length, 48);
assert.throws(() => gm.hkdfSm3(8161, abc, empty, empty), error(-1));
assert.equal(gm.memory, undefined);
assert.ok(Object.isFrozen(gm));

const { Attached, Detached } = MessageContent;
const { AuthEnvelopedData, EnvelopedData } = MessageKind;
for (const family of [MessageFamily.SM2, MessageFamily.SM9]) {
  const cbcKey = new Uint8Array(16);
  const encrypted = gm.messageEncryptCbc(family, cbcKey, abc);
  assert.deepEqual(gm.messageInfo(encrypted), Uint8Array.of(family, MessageKind.EncryptedData, 2));
  assert.deepEqual(gm.messageDecryptCbc(family, cbcKey, encrypted), abc);
  for (const length of [0, 15, 17]) {
    const badKey = new Uint8Array(length);
    assert.throws(() => gm.messageEncryptCbc(family, badKey, abc), error(-1));
    assert.throws(() => gm.messageDecryptCbc(family, badKey, encrypted), error(-1));
  }
  assert.throws(() => gm.messageDecryptCbc(family === 2 ? 9 : 2, cbcKey, encrypted), error(-1));
  for (const value of [empty, abc, new Uint8Array(128), new Uint8Array(65536)]) {
    const data = gm.messageData(family, value);
    assert.deepEqual(gm.messageInfo(data), Uint8Array.of(family, MessageKind.Data, 0));
    assert.deepEqual(gm.messageReadData(family, data), value);
    const digest = gm.messageDigest(family, Attached, value);
    assert.deepEqual(gm.messageInfo(digest),
      Uint8Array.of(family, MessageKind.DigestedData, family === MessageFamily.SM2 ? 1 : 2));
    assert.deepEqual(gm.messageReadDigest(family, digest), value);
    assert.equal(gm.messageDigestVerify(family, Attached, digest, empty), true);
    const detached = gm.messageDigest(family, Detached, value);
    assert.equal(gm.messageDigestVerify(family, Detached, detached, value), true);
    assert.equal(gm.messageDigestVerify(family, Detached, detached, utf8('different')), false);
    assert.throws(() => gm.messageReadDigest(family, detached), GmkitError);
    assert.throws(() => gm.messageDigestVerify(family, Attached, digest, abc), error(-1));
    assert.throws(() => gm.messageReadData(family, digest), error(-1));
  }
}
assert.throws(() => gm.messageData(3, abc), error(-1));
assert.throws(() => gm.messageDigest(2, 2, abc), error(-1));
assert.throws(() => gm.messageSm9Identifier(abc, hex('ff')), error(-1));
assert.throws(() => gm.messageSm2Identifier(hex('3000'), new Uint8Array(21).fill(1)), error(-1));

const id = utf8('身份标识');
const sk = gm.sm2Generate();
try {
  const pk = gm.sm2Public(sk);
  const issuer = hex('3000');
  const signer = gm.messageSm2Identifier(issuer, hex('01'));
  const other = gm.messageSm2Identifier(issuer, hex('02'));
  const certificate = new Uint8Array(await readFile(
    new URL('../../../../vectors/messages/sm2-cert.der', import.meta.url)));
  assert.deepEqual(gm.messageSm2CertIdentifier(certificate),
    gm.messageSm2Identifier(hex('300f310d300b06035504030c04526f6f74'), hex('02')));
  const agreement = gm.messageSm2Agreement(pk, certificate, id);
  assert.deepEqual(gm.messageInfo(agreement), Uint8Array.of(2, MessageKind.KeyAgreementInfo, 1));
  assert.deepEqual(gm.messageAgreementField(2, AgreementField.Point, agreement), pk);
  assert.deepEqual(gm.messageAgreementField(2, AgreementField.Certificate, agreement), certificate);
  assert.deepEqual(gm.messageAgreementField(2, AgreementField.UserId, agreement), id);
  assert.throws(() => gm.messageAgreementField(2, AgreementField.Hid, agreement), error(-1));
  assert.throws(() => gm.messageAgreementField(9, AgreementField.Point, agreement), error(-1));
  for (const attrs of [MessageAttrs.None, MessageAttrs.Digest]) {
    const attached = gm.messageSm2Sign(Attached, attrs, sk, id, signer, abc);
    assert.deepEqual(gm.messageInfo(attached), Uint8Array.of(2, MessageKind.SignedData, 1));
    assert.equal(gm.messageSm2Verify(Attached, pk, id, signer, attached, empty), true);
    assert.equal(gm.messageSm2Verify(Attached, pk, id, other, attached, empty), false);
    for (const invalid of [empty, Uint8Array.of(0xff), issuer]) {
      assert.throws(() => gm.messageSm2Verify(Attached, pk, id, invalid, attached, empty), error(-1));
      assert.throws(() => gm.messageSm2ReadSigned(pk, id, invalid, attached), error(-1));
    }
    assert.equal(gm.messageSm2Verify(Attached, pk, empty, signer, attached, empty), false);
    assert.deepEqual(gm.messageSm2ReadSigned(pk, id, signer, attached), abc);
    assert.throws(() => gm.messageSm2ReadSigned(pk, id, other, attached), error(-2));

    const detached = gm.messageSm2Sign(Detached, attrs, sk, id, signer, abc);
    assert.equal(gm.messageSm2Verify(Detached, pk, id, signer, detached, abc), true);
    assert.equal(gm.messageSm2Verify(Detached, pk, id, signer, detached, empty), false);
    assert.throws(() => gm.messageSm2ReadSigned(pk, id, signer, detached), GmkitError);
  }
  const recipientKey = gm.sm2Generate();
  try {
    const recipientPublic = gm.sm2Public(recipientKey);
    const sealed = gm.messageSm2Seal(AuthEnvelopedData, recipientPublic, other, abc);
    assert.deepEqual(gm.messageInfo(sealed), Uint8Array.of(2, AuthEnvelopedData, 1));
    assert.deepEqual(gm.messageSm2Open(AuthEnvelopedData, recipientKey, other, sealed), abc);
    assert.throws(() => gm.messageSm2Open(AuthEnvelopedData, recipientKey, signer, sealed), GmkitError);
    assert.throws(() => gm.messageSm2Open(EnvelopedData, recipientKey, other, sealed), error(-1));
    sealed[sealed.length - 1] ^= 1;
    assert.throws(() => gm.messageSm2Open(AuthEnvelopedData, recipientKey, other, sealed), error(-2));

    const ordinary = gm.messageSm2Seal(EnvelopedData, recipientPublic, other, abc);
    assert.deepEqual(gm.messageInfo(ordinary), Uint8Array.of(2, EnvelopedData, 2));
    assert.deepEqual(gm.messageSm2Open(EnvelopedData, recipientKey, other, ordinary), abc);
    assert.throws(() => gm.messageSm2Open(AuthEnvelopedData, recipientKey, other, ordinary), error(-1));
    assert.throws(() => gm.messageSm2Seal(264, recipientPublic, other, abc), error(-1));

    const both = gm.messageSm2SignAndSeal(MessageAttrs.Digest, sk, id, signer, recipientPublic, other, abc);
    assert.deepEqual(gm.messageInfo(both), Uint8Array.of(2, MessageKind.SignedAndEnvelopedData, 1));
    assert.deepEqual(gm.messageSm2OpenSigned(pk, id, signer, recipientKey, other, both), abc);
    assert.throws(() => gm.messageSm2OpenSigned(pk, id, other, recipientKey, other, both), error(-2));
    assert.throws(() => gm.messageSm2OpenSigned(pk, id, empty, recipientKey, other, both), error(-1));
    assert.throws(() => gm.messageSm2OpenSigned(pk, id, signer, recipientKey, empty, both), error(-1));
  } finally {
    recipientKey.fill(0);
  }
  const sig = gm.sm2Sign(sk, id, abc);
  assert.equal(gm.sm2Verify(pk, id, abc, sig), true);
  assert.equal(gm.sm2Verify(pk, empty, abc, sig), false);
  const ct = gm.sm2Encrypt(pk, abc);
  assert.deepEqual(gm.sm2Decrypt(sk, ct), abc);
  ct[65] ^= 1;
  assert.throws(() => gm.sm2Decrypt(sk, ct), error(-2));

  for (const crypto of [null, {}, { getRandomValues: buf => buf },
    { getRandomValues() { throw new Error('unavailable'); } },
    { getRandomValues: buf => buf.subarray(1) }, { getRandomValues: async buf => buf }]) {
    const limited = await loadGmkit(module, { crypto });
    assert.throws(() => limited.sm2Generate(), error(-4));
    assert.throws(() => limited.sm2Sign(sk, id, abc), error(-4));
    assert.throws(() => limited.sm2Encrypt(pk, abc), error(-4));
    assert.equal(limited.sm2Verify(pk, id, abc, sig), true);
    assert.deepEqual(limited.sm3(abc), hash);
  }
} finally {
  sk.fill(0);
}

let randomBytes;
const guarded = await loadGmkit(module, {
  crypto: {
    getRandomValues(buf) {
      randomBytes = buf;
      assert.equal(buf.buffer.byteLength, buf.byteLength);
      assert.throws(() => guarded.sm3(abc), /re-enter/);
      return webcrypto.getRandomValues(buf);
    },
  },
});
guarded.sm2Generate().fill(0);
assert.ok(randomBytes.every(b => b === 0));
assert.deepEqual(guarded.sm3(abc), hash);

const key = new Uint8Array(16);
const options = [6, 0, 16, key, new Uint8Array(12), id];
const cipher = gm.sm4Encrypt(...options, abc);
assert.deepEqual(gm.sm4Decrypt(...options, cipher), abc);
cipher[cipher.length - 1] ^= 1;
assert.throws(() => gm.sm4Decrypt(...options, cipher), error(-2));
// Invalid parameters take precedence over a truncated ciphertext || tag.
for (const [mode, invalidTags] of [[6, [0, 11, 17]], [7, [0, 2, 5, 18]]]) {
  const nonce = new Uint8Array(12);
  const invalidOptions = [
    ...invalidTags.map(len => [mode, 0, len, key, nonce, id]),
    [mode, 0, 16, key, empty, id],
    [mode, 0, 16, key.subarray(1), nonce, id],
  ];
  for (const params of invalidOptions) {
    assert.throws(() => gm.sm4Encrypt(...params, empty), error(-1));
    for (const data of [empty, cipher]) {
      assert.throws(() => gm.sm4Decrypt(...params, data), error(-1));
    }
  }
  assert.throws(() => gm.sm4Decrypt(mode, 0, 16, key, nonce, id, abc), error(-2));
}
assert.deepEqual(gm.zuc128(key, key, new Uint8Array(8)), hex('27bede74018082da'));
assert.equal(gm.eea3(0xffffffff, 31, 1, 9, key, abc).length, 2);
assert.equal(gm.eia3(0xffffffff, 31, 1, 9, key, abc).length, 4);

// GB/T 38635.2-2020 A.2, also exercised by Java SM9PublicVectorsTest.
const master = utf8(`-----BEGIN SM9 SIGN MASTER PUBLIC KEY-----
MIGFA4GCAASfZAgLMIT3M+SK/0tBtWUBHOBxHF45LPsKsbZ5G5TECCnboRYVLR94
bOhD7SSjtXNBTSF3OGqS3Y8U1laW6l4yaYUJOKvqARK1cyn0R+Ogy60+L9sad/M1
6J4UCNDvHCVB4ApT3aUy2hp84Ce3pG90EAboX1zf8HMOdcBftOMhbQ==
-----END SM9 SIGN MASTER PUBLIC KEY-----
`);
const message = utf8('Chinese IBS standard');
const sig = hex('30660420823C4B21E4BD2DFE1ED92C606653E996668563152FC33F55D7BFBB9BD9705ADB' +
  '0342000473BF96923CE58B6AD0E13E9643A406D8EB98417C50EF1B29CEF9ADB48B6D598C' +
  '856712F1C2E0968AB7769F42A99586AED139D5B8B3E15891827CC2ACED9BAA05');
assert.equal(gm.sm9Verify(master, utf8('Alice'), message, sig), true);
assert.equal(gm.sm9Verify(master, utf8('Bob'), message, sig), false);
const point = hex('041EDEE2C3F465914491DE44CEFB2CB434AB02C308D9DC5E2067B4FED5AAAC8A0F' +
  '1C9B4C435ECA35AB83BB734174C0F78FDE81A53374AFF3B3602BBC5E37BE9A4C');
assert.deepEqual(gm.sm9KemFromDer(gm.sm9KemToDer(point)), point);
const validStart = utf8('20260101000000Z');
const initiator = gm.messageSm9Identifier(utf8('Alice'), validStart);
const responder = gm.messageSm9Identifier(utf8('Bob'), validStart);
for (const hid of [3, 2]) {
  const agreement = gm.messageSm9Agreement(hid, point, initiator, responder);
  assert.deepEqual(gm.messageInfo(agreement), Uint8Array.of(9, MessageKind.KeyAgreementInfo, 2));
  assert.deepEqual(gm.messageAgreementField(9, AgreementField.Point, agreement), point);
  assert.deepEqual(gm.messageAgreementField(9, AgreementField.Initiator, agreement), initiator);
  assert.deepEqual(gm.messageAgreementField(9, AgreementField.Responder, agreement), responder);
  assert.deepEqual(gm.messageAgreementField(9, AgreementField.Hid, agreement), Uint8Array.of(hid));
}
assert.throws(() => gm.messageSm9Agreement(259, point, initiator, responder), error(-1));

for (const n of [0x100000000, -1, 0.5, NaN, Infinity, '8', 8n]) {
  assert.throws(() => gm.hkdfSm3(n, abc, empty, empty), TypeError);
}
assert.throws(() => gm.sm2Sign(key, abc), TypeError);
assert.throws(() => gm.sm3('abc'), TypeError);
assert.throws(() => gm.sm3(new Uint16Array(1)), TypeError);
const shadowed = abc.slice();
Object.defineProperty(shadowed, 'byteLength', { value: gm.capacity + 1 });
assert.deepEqual(gm.sm3(shadowed), hash);
assert.throws(() => gm.sm3(new Uint8Array(gm.capacity + 1)), error(-3));
assert.throws(() => gm.hmacSm3(key, new Uint8Array(gm.capacity)), error(-3));
assert.throws(() => gm.sm3(new Uint8Array(gm.capacity - 31)), error(-3));
assert.equal(gm.sm3(new Uint8Array(gm.capacity - 32)).length, 32);
assert.deepEqual(gm.sm3(abc), hash);

// Cross-realm (vm / iframe) Uint8Array and WebAssembly.Module interoperability.
const vmAbc = vm.runInNewContext('new Uint8Array([97, 98, 99])');
const vmU16 = vm.runInNewContext('new Uint16Array([97, 98, 99])');
const vmClamped = vm.runInNewContext('new Uint8Array([1]).buffer');
const vmFake = vm.runInNewContext('({ [Symbol.toStringTag]: "Uint8Array", byteLength: 3 })');
assert.deepEqual(gm.sm3(vmAbc), hash);
assert.throws(() => gm.sm3(vmU16), TypeError);
assert.throws(() => gm.sm3(vm.runInNewContext('new Uint8ClampedArray([1, 2, 3])')), TypeError);
assert.throws(() => gm.sm3(vm.runInNewContext('new DataView(buf)', { buf: vmClamped })), TypeError);
assert.throws(() => gm.sm3(vmFake), TypeError);
const vmModule = await vm.runInNewContext('WebAssembly.compile(bytes)', { bytes: wasm });
assert.equal(vmModule instanceof WebAssembly.Module, false);
const vmLoaded = await loadGmkit(vmModule);
assert.deepEqual(vmLoaded.sm3(vmAbc), hash);
console.log('GMKit browser/Node loader passed');
