import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { Cbor, Cose, WebAuthn, WebAuthnError } from '../src/crypto/webauthn.js';
import { CborEncoder, FakeAuthenticator } from './webauthn-fixtures.js';

const reason = (/** @type {string} */ r) => (/** @type {any} */ e) => e instanceof WebAuthnError && e.reason === r;
const b64 = (/** @type {string} */ s) => Buffer.from(s, 'base64url');
const ORIGINS = ['https://shop.test.local', 'https://www.shop.test.local'];

test('Cbor decodes every WebAuthn shape and refuses what WebAuthn never sends', () => {
  const roundTrip = (/** @type {unknown} */ v) => Cbor.decode(CborEncoder.encode(v));
  assert.equal(roundTrip(0), 0);
  assert.equal(roundTrip(23), 23);
  assert.equal(roundTrip(24), 24);
  assert.equal(roundTrip(300), 300);
  assert.equal(roundTrip(70_000), 70_000);
  assert.equal(roundTrip(-7), -7);
  assert.equal(roundTrip(-257), -257);
  assert.equal(roundTrip('packed'), 'packed');
  assert.deepEqual(roundTrip(Buffer.from([1, 2, 3])), Buffer.from([1, 2, 3]));
  assert.deepEqual(roundTrip([1, 'a', true, null]), [1, 'a', true, null]);
  const m = /** @type {Map<unknown, unknown>} */ (roundTrip(new Map().set(1, 2).set('fmt', 'none').set(-1, Buffer.alloc(2))));
  assert.equal(m.get(1), 2);
  assert.equal(m.get('fmt'), 'none');
  assert.deepEqual(m.get(-1), Buffer.alloc(2));
  assert.equal(Cbor.decode(Buffer.from([0x1b, 0, 0, 0, 0, 0, 0, 1, 0])), 256, '8-byte length');
  assert.equal(Cbor.decode(Buffer.from([0xc0, 0x01])), 1, 'tags are skipped');
  assert.throws(() => Cbor.decode(Buffer.from([0x5f, 0x41, 0x01, 0xff])), reason('cbor'), 'indefinite length');
  assert.throws(() => Cbor.decode(Buffer.from([0xfa, 0, 0, 0, 0])), reason('cbor'), 'float');
  assert.throws(() => Cbor.decode(Buffer.from([0x01, 0x02])), reason('cbor'), 'trailing bytes');
  assert.throws(() => Cbor.decode(Buffer.from([0x42, 0x01])), reason('cbor'), 'truncated string');
  assert.throws(() => Cbor.decode(Buffer.from([0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])), reason('cbor'), 'too large');
  assert.throws(() => Cbor.decode(Buffer.from([0xa1, 0x41, 0x01, 0x01])), reason('cbor'), 'bytes as map key');
  assert.throws(() => Cbor.decode(Buffer.from([0xa2, 0x01, 0x01, 0x01, 0x02])), reason('cbor'), 'duplicate key');
  assert.throws(() => Cbor.decode(Buffer.concat([Buffer.alloc(17, 0x81), Buffer.from([0x01])])), reason('cbor'), 'nesting');
  const { value, end } = Cbor.decodeFirst(Buffer.concat([CborEncoder.encode('x'), Buffer.from([9, 9])]), 0);
  assert.equal(value, 'x');
  assert.equal(end, 2, 'decodeFirst reports where the item ends');
});

test('Cose turns EC2/P-256 and RSA keys into JWKs node:crypto accepts, nothing else', () => {
  const ec = new FakeAuthenticator({ alg: 'ES256' });
  const rsa = new FakeAuthenticator({ alg: 'RS256' });
  const ecJwk = Cose.toJwk(ec.coseKey());
  assert.equal(ecJwk.alg, -7);
  assert.deepEqual(ecJwk.jwk, ec.publicKey.export({ format: 'jwk' }));
  const rsaJwk = Cose.toJwk(rsa.coseKey());
  assert.equal(rsaJwk.alg, -257);
  assert.deepEqual(rsaJwk.jwk, rsa.publicKey.export({ format: 'jwk' }));
  assert.throws(() => Cose.toJwk('x'), reason('cose'));
  assert.throws(() => Cose.toJwk(new Map([[1, 2], [3, -8]])), reason('cose'), 'EdDSA is not accepted');
  const p384 = new Map(ec.coseKey()); p384.set(-1, 2);
  assert.throws(() => Cose.toJwk(p384), reason('cose'), 'only P-256');
  const shortX = new Map(ec.coseKey()); shortX.set(-2, Buffer.alloc(31));
  assert.throws(() => Cose.toJwk(shortX), reason('cose'));
  const mixed = new Map(ec.coseKey()); mixed.set(1, 3);
  assert.throws(() => Cose.toJwk(mixed), reason('cose'), 'kty must match alg');
  const smallRsa = new Map(rsa.coseKey()); smallRsa.set(-1, Buffer.alloc(128, 1));
  assert.throws(() => Cose.toJwk(smallRsa), reason('cose'), 'RSA below 2048 bits');
});

test('clientData: type, challenge and origin are checked; the challenge comes back as bytes', () => {
  const a = new FakeAuthenticator();
  const challenge = Buffer.alloc(32, 7).toString('base64url');
  const cd = WebAuthn.clientData(a.clientDataJSON('webauthn.create', challenge), 'webauthn.create', ORIGINS);
  assert.deepEqual(cd.challenge, Buffer.alloc(32, 7));
  assert.equal(cd.origin, 'https://shop.test.local');
  assert.throws(() => WebAuthn.clientData(a.clientDataJSON('webauthn.get', challenge), 'webauthn.create', ORIGINS), reason('client_data'));
  assert.throws(() => WebAuthn.clientData(a.clientDataJSON('webauthn.create', challenge, 'https://evil.test'), 'webauthn.create', ORIGINS), reason('origin'));
  assert.throws(() => WebAuthn.clientData(a.clientDataJSON('webauthn.create', challenge, 'http://shop.test.local'), 'webauthn.create', ORIGINS), reason('origin'), 'scheme matters');
  assert.throws(() => WebAuthn.clientData(Buffer.from('nope'), 'webauthn.create', ORIGINS), reason('client_data'));
  assert.throws(() => WebAuthn.clientData(Buffer.from('[1]'), 'webauthn.create', ORIGINS), reason('client_data'));
  assert.throws(() => WebAuthn.clientData(Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: 'short', origin: ORIGINS[0] })), 'webauthn.create', ORIGINS), reason('client_data'));
});

test('parseAuthenticatorData reads flags, counter and the attested credential; refuses junk', () => {
  const a = new FakeAuthenticator();
  const plain = WebAuthn.parseAuthenticatorData(a.authData({ signCount: 42 }));
  assert.deepEqual(plain.rpIdHash, createHash('sha256').update('shop.test.local').digest());
  assert.deepEqual(plain.flags, { up: true, uv: true, be: false, bs: false, at: false, ed: false });
  assert.equal(plain.signCount, 42);
  assert.equal(plain.credential, null);
  const attested = WebAuthn.parseAuthenticatorData(a.authData({ attested: true }));
  assert.ok(attested.flags.at);
  assert.deepEqual(attested.credential?.id, a.credentialId);
  assert.deepEqual(attested.credential?.aaguid, Buffer.alloc(16, 0xab));
  assert.equal(Cose.toJwk(attested.credential?.publicKey).alg, -7);
  const withExt = Buffer.concat([a.authData(), CborEncoder.encode(new Map([['credProtect', 2]]))]);
  withExt[32] |= 0x80;
  assert.ok(WebAuthn.parseAuthenticatorData(withExt).flags.ed, 'extensions are skipped');
  assert.throws(() => WebAuthn.parseAuthenticatorData(Buffer.alloc(36)), reason('authenticator_data'));
  assert.throws(() => WebAuthn.parseAuthenticatorData(Buffer.concat([a.authData(), Buffer.from([0])])), reason('authenticator_data'), 'trailing bytes');
  assert.throws(() => WebAuthn.parseAuthenticatorData(a.authData({ attested: true }).subarray(0, 60)), reason('authenticator_data'), 'cut inside the credential id');
  assert.throws(() => WebAuthn.parseAuthenticatorData(a.authData({ attested: true }).subarray(0, 90)), reason('cbor'), 'cut inside the COSE key');
  const zeroLen = a.authData({ attested: true }); zeroLen.writeUInt16BE(0, 53);
  assert.throws(() => WebAuthn.parseAuthenticatorData(zeroLen), reason('authenticator_data'));
});

test('verifyRegistration: none and packed (self, x5c) attestations for ES256 and RS256; every tampered field is refused', () => {
  const challenge = Buffer.alloc(32, 1).toString('base64url');
  for (const alg of /** @type {const} */ (['ES256', 'RS256'])) {
    const a = new FakeAuthenticator({ alg });
    const cred = a.create(challenge);
    const reg = WebAuthn.verifyRegistration({ clientDataJSON: b64(cred.response.clientDataJSON), attestationObject: b64(cred.response.attestationObject), rpId: 'shop.test.local', requireUv: true });
    assert.equal(reg.credentialId, a.id);
    assert.equal(reg.alg, alg === 'ES256' ? -7 : -257);
    assert.deepEqual(reg.publicKey, a.publicKey.export({ format: 'jwk' }));
    assert.equal(reg.format, 'none');
    assert.equal(reg.userVerified, true);
    assert.equal(reg.aaguid, 'ab'.repeat(16));
    const self = a.create(challenge, { fmt: 'packed' });
    assert.equal(WebAuthn.verifyRegistration({ clientDataJSON: b64(self.response.clientDataJSON), attestationObject: b64(self.response.attestationObject), rpId: 'shop.test.local', requireUv: false }).format, 'packed');
    const badSelf = a.create(challenge, { fmt: 'packed', badSig: true });
    assert.throws(() => WebAuthn.verifyRegistration({ clientDataJSON: b64(badSelf.response.clientDataJSON), attestationObject: b64(badSelf.response.attestationObject), rpId: 'shop.test.local', requireUv: false }), reason('attestation'));
  }
  const a = new FakeAuthenticator();
  const verify = (/** @type {ReturnType<FakeAuthenticator['create']>} */ cred, requireUv = false, rpId = 'shop.test.local') => WebAuthn.verifyRegistration({ clientDataJSON: b64(cred.response.clientDataJSON), attestationObject: b64(cred.response.attestationObject), rpId, requireUv });
  assert.equal(verify(a.create(challenge, { fmt: 'packed', x5c: true })).format, 'packed', 'statement signed by its certificate');
  assert.throws(() => verify(a.create(challenge, { fmt: 'packed', x5c: true, badSig: true })), reason('attestation'));
  assert.throws(() => verify(a.create(challenge, { fmt: 'fido-u2f' })), reason('attestation'), 'other formats are refused');
  assert.throws(() => verify(a.create(challenge), false, 'other.test'), reason('rp_id'));
  assert.throws(() => verify(a.create(challenge, { rpId: 'evil.test' })), reason('rp_id'));
  assert.throws(() => verify(a.create(challenge, { up: false })), reason('user_presence'));
  assert.throws(() => verify(a.create(challenge, { uv: false }), true), reason('user_verification'));
  assert.equal(verify(a.create(challenge, { uv: false }), false).userVerified, false);
  const edKey = new Map(a.coseKey()); edKey.set(3, -8);
  assert.throws(() => verify(a.create(challenge, { cose: edKey })), reason('cose'));
  const noneWithStmt = CborEncoder.encode(new Map().set('fmt', 'none').set('attStmt', new Map().set('x', 1)).set('authData', a.authData({ attested: true })));
  assert.throws(() => WebAuthn.verifyRegistration({ clientDataJSON: a.clientDataJSON('webauthn.create', challenge), attestationObject: noneWithStmt, rpId: 'shop.test.local', requireUv: false }), reason('attestation'));
  const notAttested = CborEncoder.encode(new Map().set('fmt', 'none').set('attStmt', new Map()).set('authData', a.authData()));
  assert.throws(() => WebAuthn.verifyRegistration({ clientDataJSON: a.clientDataJSON('webauthn.create', challenge), attestationObject: notAttested, rpId: 'shop.test.local', requireUv: false }), reason('authenticator_data'));
  assert.throws(() => WebAuthn.verifyRegistration({ clientDataJSON: a.clientDataJSON('webauthn.create', challenge), attestationObject: CborEncoder.encode([1]), rpId: 'shop.test.local', requireUv: false }), reason('attestation'));
});

test('verifyAssertion: ES256 and RS256 signatures over authenticatorData || sha256(clientDataJSON); tampering fails', () => {
  const challenge = Buffer.alloc(32, 2).toString('base64url');
  for (const alg of /** @type {const} */ (['ES256', 'RS256'])) {
    const a = new FakeAuthenticator({ alg });
    const jwk = a.publicKey.export({ format: 'jwk' });
    const coseAlg = alg === 'ES256' ? -7 : -257;
    const run = (/** @type {ReturnType<FakeAuthenticator['get']>} */ cred, requireUv = true, key = jwk, calg = coseAlg) => WebAuthn.verifyAssertion({ clientDataJSON: b64(cred.response.clientDataJSON), authenticatorData: b64(cred.response.authenticatorData), signature: b64(cred.response.signature), publicKey: key, alg: calg, rpId: 'shop.test.local', requireUv });
    const ok = run(a.get(challenge, { signCount: 5 }));
    assert.deepEqual(ok, { signCount: 5, userVerified: true, backedUp: false });
    assert.throws(() => run(a.get(challenge, { badSig: true })), reason('signature'));
    assert.throws(() => run(a.get(challenge, { uv: false })), reason('user_verification'));
    assert.equal(run(a.get(challenge, { uv: false }), false).userVerified, false);
    assert.throws(() => run(a.get(challenge, { rpId: 'evil.test' })), reason('rp_id'));
    const other = new FakeAuthenticator({ alg });
    assert.throws(() => run(a.get(challenge), true, other.publicKey.export({ format: 'jwk' })), reason('signature'), 'another key');
    assert.throws(() => run(a.get(challenge), true, jwk, alg === 'ES256' ? -257 : -7), reason('signature'), 'algorithm must match the key type');
    const tampered = a.get(challenge);
    tampered.response.clientDataJSON = a.clientDataJSON('webauthn.get', Buffer.alloc(32, 3).toString('base64url')).toString('base64url');
    assert.throws(() => run(tampered), reason('signature'), 'clientDataJSON is bound by the signature');
  }
  assert.throws(() => WebAuthn.verifyAssertion({ clientDataJSON: Buffer.alloc(1), authenticatorData: Buffer.alloc(37), signature: Buffer.alloc(1), publicKey: { kty: 'oct' }, alg: -7, rpId: 'x', requireUv: false }), reason('rp_id'));
});
