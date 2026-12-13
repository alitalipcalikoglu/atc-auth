import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign as signData } from 'node:crypto';

/**
 * Test-only CBOR encoder (the service only decodes): integers, byte and text strings, arrays,
 * maps, booleans and null, definite lengths.
 */
export class CborEncoder {
  /** @param {unknown} value @returns {Buffer} */
  static encode(value) {
    if (typeof value === 'number') return value >= 0 ? CborEncoder.#head(0, value) : CborEncoder.#head(1, -1 - value);
    if (Buffer.isBuffer(value)) return Buffer.concat([CborEncoder.#head(2, value.length), value]);
    if (typeof value === 'string') { const b = Buffer.from(value, 'utf8'); return Buffer.concat([CborEncoder.#head(3, b.length), b]); }
    if (Array.isArray(value)) return Buffer.concat([CborEncoder.#head(4, value.length), ...value.map((v) => CborEncoder.encode(v))]);
    if (value instanceof Map) return Buffer.concat([CborEncoder.#head(5, value.size), ...[...value.entries()].flatMap(([k, v]) => [CborEncoder.encode(k), CborEncoder.encode(v)])]);
    if (value === false) return Buffer.from([0xf4]);
    if (value === true) return Buffer.from([0xf5]);
    if (value === null) return Buffer.from([0xf6]);
    throw new Error(`cannot encode ${typeof value}`);
  }

  /** @param {number} major @param {number} n */
  static #head(major, n) {
    const m = major << 5;
    if (n < 24) return Buffer.from([m | n]);
    if (n < 0x100) return Buffer.from([m | 24, n]);
    if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = m | 25; b.writeUInt16BE(n, 1); return b; }
    const b = Buffer.alloc(5); b[0] = m | 26; b.writeUInt32BE(n, 1); return b;
  }
}

/** A self-signed EC P-256 attestation certificate and its key, for the packed/x5c vector. */
export const ATTESTATION_CERT = `-----BEGIN CERTIFICATE-----
MIICCTCCAbCgAwIBAgIUa1KSzJeDZn+DKhOqhRd9TaeLGVkwCgYIKoZIzj0EAwIw
azELMAkGA1UEBhMCVFIxFTATBgNVBAoMDGF0Yy13ZWIgdGVzdDEiMCAGA1UECwwZ
QXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEhMB8GA1UEAwwYYXRjLXdlYiB0ZXN0
IGF0dGVzdGF0aW9uMB4XDTI2MTIxMzExMzIwNVoXDTQ2MTIwODExMzIwNVowazEL
MAkGA1UEBhMCVFIxFTATBgNVBAoMDGF0Yy13ZWIgdGVzdDEiMCAGA1UECwwZQXV0
aGVudGljYXRvciBBdHRlc3RhdGlvbjEhMB8GA1UEAwwYYXRjLXdlYiB0ZXN0IGF0
dGVzdGF0aW9uMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERJHTOHQwiSeKz83w
5IVpnyO/8rdaSExt63JBwDsl7vT0oaE81Tr9V6di5FoXd8vOT4afEWgZsy2jy/4y
m3uidqMyMDAwHQYDVR0OBBYEFMrT6SzJtmjEbl4sp8Tg7MJbwWugMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgAZsczTZ2M/FBRiGkZ5d/aa+ax4Wk
+BR3l5zg6xwdyF4CICxip8CK7RVNMxEw4UwT7hhz6OuaWOQH/ADvop1VUypn
-----END CERTIFICATE-----`;
export const ATTESTATION_KEY = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgtSLkjM2di3d3Ao91
astHIw3QwgHp4N59r637iL59KbqhRANCAAREkdM4dDCJJ4rPzfDkhWmfI7/yt1pI
TG3rckHAOyXu9PShoTzVOv1Xp2LkWhd3y85Php8RaBmzLaPL/jKbe6J2
-----END PRIVATE KEY-----`;

/**
 * A software authenticator: makes the exact byte structures a browser hands back from
 * `navigator.credentials.create()` / `.get()`, in their `toJSON()` form (base64url fields).
 */
export class FakeAuthenticator {
  /** @param {{ alg?: 'ES256'|'RS256', rpId?: string, origin?: string, uv?: boolean, aaguid?: Buffer }} [o] */
  constructor({ alg = 'ES256', rpId = 'shop.test.local', origin = 'https://shop.test.local', uv = true, aaguid = Buffer.alloc(16, 0xab) } = {}) {
    this.alg = alg;
    this.rpId = rpId;
    this.origin = origin;
    this.uv = uv;
    this.aaguid = aaguid;
    this.signCount = 0;
    this.credentialId = randomBytes(32);
    const pair = alg === 'ES256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('rsa', { modulusLength: 2048 });
    this.privateKey = pair.privateKey;
    this.publicKey = pair.publicKey;
  }

  get id() { return this.credentialId.toString('base64url'); }

  /** The COSE_Key map for this credential's public key. @returns {Map<number, unknown>} */
  coseKey() {
    const jwk = /** @type {{ x?: string, y?: string, n?: string, e?: string }} */ (this.publicKey.export({ format: 'jwk' }));
    /** @type {Map<number, unknown>} */
    const m = new Map();
    if (this.alg === 'ES256') return m.set(1, 2).set(3, -7).set(-1, 1).set(-2, Buffer.from(/** @type {string} */ (jwk.x), 'base64url')).set(-3, Buffer.from(/** @type {string} */ (jwk.y), 'base64url'));
    return m.set(1, 3).set(3, -257).set(-1, Buffer.from(/** @type {string} */ (jwk.n), 'base64url')).set(-2, Buffer.from(/** @type {string} */ (jwk.e), 'base64url'));
  }

  /** @param {{ attested?: boolean, signCount?: number, up?: boolean, uv?: boolean, rpId?: string, cose?: Map<number, unknown> }} [o] */
  authData({ attested = false, signCount = this.signCount, up = true, uv = this.uv, rpId = this.rpId, cose = this.coseKey() } = {}) {
    let flags = (up ? 0x01 : 0) | (uv ? 0x04 : 0) | (attested ? 0x40 : 0);
    const head = Buffer.alloc(37);
    createHash('sha256').update(rpId).digest().copy(head, 0);
    head[32] = flags;
    head.writeUInt32BE(signCount, 33);
    if (!attested) return head;
    const len = Buffer.alloc(2);
    len.writeUInt16BE(this.credentialId.length);
    return Buffer.concat([head, this.aaguid, len, this.credentialId, CborEncoder.encode(cose)]);
  }

  /** @param {'webauthn.create'|'webauthn.get'} type @param {string} challenge @param {string} [origin] */
  clientDataJSON(type, challenge, origin = this.origin) {
    return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  /** @param {Buffer} data */
  sign(data) {
    return this.alg === 'ES256' ? signData('sha256', data, { key: this.privateKey, dsaEncoding: 'der' }) : signData('sha256', data, this.privateKey);
  }

  /**
   * Registration response.
   * @param {string} challenge base64url, from the options.
   * @param {{ fmt?: 'none'|'packed'|'fido-u2f', self?: boolean, x5c?: boolean, badSig?: boolean, origin?: string, rpId?: string, up?: boolean, uv?: boolean, cose?: Map<number, unknown>, idOverride?: string }} [o]
   */
  create(challenge, { fmt = 'none', self = false, x5c = false, badSig = false, origin, rpId, up, uv, cose, idOverride } = {}) {
    const clientDataJSON = this.clientDataJSON('webauthn.create', challenge, origin);
    const authData = this.authData({ attested: true, rpId, up, uv, cose });
    /** @type {Map<string, unknown>} */
    let attStmt = new Map();
    if (fmt === 'packed') {
      const signed = Buffer.concat([authData, createHash('sha256').update(clientDataJSON).digest()]);
      if (x5c) {
        const key = createPrivateKey(ATTESTATION_KEY);
        const sig = signData('sha256', signed, { key, dsaEncoding: 'der' });
        const der = Buffer.from(ATTESTATION_CERT.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
        attStmt = new Map().set('alg', -7).set('sig', badSig ? Buffer.alloc(sig.length, 1) : sig).set('x5c', [der]);
      } else {
        void self;
        const sig = this.sign(signed);
        attStmt = new Map().set('alg', this.alg === 'ES256' ? -7 : -257).set('sig', badSig ? Buffer.alloc(sig.length, 1) : sig);
      }
    }
    const attestationObject = CborEncoder.encode(new Map().set('fmt', fmt).set('attStmt', attStmt).set('authData', authData));
    return {
      id: idOverride ?? this.id, rawId: idOverride ?? this.id, type: /** @type {const} */ ('public-key'),
      response: { clientDataJSON: clientDataJSON.toString('base64url'), attestationObject: attestationObject.toString('base64url'), transports: ['internal', 'hybrid'] },
    };
  }

  /**
   * Assertion response; the counter advances by one unless `signCount` is given.
   * @param {string} challenge
   * @param {{ signCount?: number, userHandle?: string|null, origin?: string, rpId?: string, uv?: boolean, badSig?: boolean, type?: 'webauthn.create'|'webauthn.get' }} [o]
   */
  get(challenge, { signCount, userHandle = null, origin, rpId, uv, badSig = false, type = 'webauthn.get' } = {}) {
    this.signCount = signCount ?? this.signCount + 1;
    const clientDataJSON = this.clientDataJSON(type, challenge, origin);
    const authenticatorData = this.authData({ attested: false, signCount: this.signCount, rpId, uv });
    const sig = this.sign(Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]));
    return {
      id: this.id, rawId: this.id, type: /** @type {const} */ ('public-key'),
      response: { clientDataJSON: clientDataJSON.toString('base64url'), authenticatorData: authenticatorData.toString('base64url'), signature: (badSig ? Buffer.alloc(sig.length, 1) : sig).toString('base64url'), userHandle },
    };
  }
}
