import { createHash, createPublicKey, timingSafeEqual, verify as verifySignature, X509Certificate } from 'node:crypto';

/**
 * A WebAuthn response that does not verify. `reason` is a stable word for logs and the API's
 * `details`; the message says what was wrong without echoing any of the response.
 */
export class WebAuthnError extends Error {
  /** @param {string} reason @param {string} message */
  constructor(reason, message) {
    super(message);
    this.name = 'WebAuthnError';
    this.reason = reason;
  }
}

/**
 * The subset of CBOR (RFC 8949) that WebAuthn uses: definite-length integers, byte and text
 * strings, arrays, maps and the simple values, with tags skipped. Indefinite lengths, floats and
 * anything after the first item are refused: an attestation object or a COSE key is exactly one
 * item. Maps come back as `Map` so integer keys (COSE) and text keys (attestation) both survive.
 */
export class Cbor {
  static MAX_DEPTH = 16;

  /**
   * Decode one item that must fill the whole buffer.
   * @param {Buffer} buf
   * @returns {unknown}
   */
  static decode(buf) {
    const { value, end } = Cbor.decodeFirst(buf, 0);
    if (end !== buf.length) throw new WebAuthnError('cbor', 'trailing bytes after CBOR item');
    return value;
  }

  /**
   * Decode the item starting at `offset` and say where it ends (authenticator data has a CBOR key
   * followed by optional extensions, so the length is not known in advance).
   * @param {Buffer} buf @param {number} offset @param {number} [depth]
   * @returns {{ value: unknown, end: number }}
   */
  static decodeFirst(buf, offset, depth = 0) {
    if (depth > Cbor.MAX_DEPTH) throw new WebAuthnError('cbor', 'CBOR nesting too deep');
    if (offset >= buf.length) throw new WebAuthnError('cbor', 'truncated CBOR');
    const initial = buf[offset];
    const major = initial >> 5;
    const info = initial & 0x1f;
    let pos = offset + 1;
    /** @type {number} */
    let arg;
    if (info < 24) arg = info;
    else if (info === 24) { Cbor.#need(buf, pos, 1); arg = buf[pos]; pos += 1; }
    else if (info === 25) { Cbor.#need(buf, pos, 2); arg = buf.readUInt16BE(pos); pos += 2; }
    else if (info === 26) { Cbor.#need(buf, pos, 4); arg = buf.readUInt32BE(pos); pos += 4; }
    else if (info === 27) {
      Cbor.#need(buf, pos, 8);
      const big = buf.readBigUInt64BE(pos);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new WebAuthnError('cbor', 'CBOR integer too large');
      arg = Number(big);
      pos += 8;
    } else throw new WebAuthnError('cbor', 'indefinite-length or reserved CBOR item');
    switch (major) {
      case 0: return { value: arg, end: pos };
      case 1: return { value: -1 - arg, end: pos };
      case 2: Cbor.#need(buf, pos, arg); return { value: buf.subarray(pos, pos + arg), end: pos + arg };
      case 3: Cbor.#need(buf, pos, arg); return { value: buf.subarray(pos, pos + arg).toString('utf8'), end: pos + arg };
      case 4: {
        const out = [];
        for (let i = 0; i < arg; i++) { const item = Cbor.decodeFirst(buf, pos, depth + 1); out.push(item.value); pos = item.end; }
        return { value: out, end: pos };
      }
      case 5: {
        const out = new Map();
        for (let i = 0; i < arg; i++) {
          const k = Cbor.decodeFirst(buf, pos, depth + 1);
          if (typeof k.value !== 'number' && typeof k.value !== 'string') throw new WebAuthnError('cbor', 'CBOR map key must be an integer or text');
          if (out.has(k.value)) throw new WebAuthnError('cbor', 'duplicate CBOR map key');
          const v = Cbor.decodeFirst(buf, k.end, depth + 1);
          out.set(k.value, v.value);
          pos = v.end;
        }
        return { value: out, end: pos };
      }
      case 6: return Cbor.decodeFirst(buf, pos, depth + 1); // tag: content only
      case 7: {
        if (info === 20) return { value: false, end: pos };
        if (info === 21) return { value: true, end: pos };
        if (info === 22 || info === 23) return { value: null, end: pos };
        throw new WebAuthnError('cbor', 'unsupported CBOR simple value or float');
      }
      default: throw new WebAuthnError('cbor', 'unsupported CBOR major type');
    }
  }

  /** @param {Buffer} buf @param {number} pos @param {number} n */
  static #need(buf, pos, n) {
    if (pos + n > buf.length) throw new WebAuthnError('cbor', 'truncated CBOR');
  }
}

/**
 * COSE keys (RFC 9052/9053) as WebAuthn authenticators return them, converted to the JWK that
 * `node:crypto` accepts. Two algorithms: ES256 (EC2 on P-256) and RS256 (RSASSA-PKCS1-v1_5 with SHA-256).
 */
export class Cose {
  static ES256 = -7;
  static RS256 = -257;
  static ALGS = [Cose.ES256, Cose.RS256];

  /**
   * @param {unknown} key  The decoded COSE_Key map.
   * @returns {{ jwk: import('node:crypto').JsonWebKey, alg: number }}
   */
  static toJwk(key) {
    if (!(key instanceof Map)) throw new WebAuthnError('cose', 'credential public key is not a COSE map');
    const kty = key.get(1);
    const alg = key.get(3);
    if (typeof alg !== 'number' || !Cose.ALGS.includes(alg)) throw new WebAuthnError('cose', 'unsupported credential algorithm (ES256 and RS256 are accepted)');
    if (kty === 2 && alg === Cose.ES256) {
      if (key.get(-1) !== 1) throw new WebAuthnError('cose', 'ES256 key must be on P-256');
      const x = key.get(-2);
      const y = key.get(-3);
      if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) throw new WebAuthnError('cose', 'malformed EC2 coordinates');
      return { jwk: { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') }, alg };
    }
    if (kty === 3 && alg === Cose.RS256) {
      const n = key.get(-1);
      const e = key.get(-2);
      if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e) || n.length < 256 || n.length > 512 || e.length === 0 || e.length > 4) throw new WebAuthnError('cose', 'malformed RSA key (2048 to 4096 bits)');
      return { jwk: { kty: 'RSA', n: n.toString('base64url'), e: e.toString('base64url') }, alg };
    }
    throw new WebAuthnError('cose', 'key type does not match the algorithm');
  }
}

/**
 * @typedef {object} AuthenticatorData
 * @property {Buffer} rpIdHash
 * @property {{ up: boolean, uv: boolean, be: boolean, bs: boolean, at: boolean, ed: boolean }} flags
 * @property {number} signCount
 * @property {{ aaguid: Buffer, id: Buffer, publicKey: unknown }|null} credential  Present when the AT flag is set (registration).
 */

/**
 * @typedef {object} ClientData
 * @property {'webauthn.create'|'webauthn.get'} type
 * @property {Buffer} challenge
 * @property {string} origin
 */

/**
 * @typedef {object} RegisteredCredential
 * @property {string} credentialId  base64url
 * @property {import('node:crypto').JsonWebKey} publicKey
 * @property {number} alg
 * @property {number} signCount
 * @property {boolean} backedUp
 * @property {boolean} userVerified
 * @property {string} aaguid  Hex.
 * @property {string} format  Attestation statement format that was checked (`none`, `packed`).
 */

/**
 * WebAuthn Level 2 verification with `node:crypto` only. Registration accepts `none` attestation
 * and `packed` (self attestation, or a statement signed by the certificate it carries; the
 * certificate is *not* chained to a metadata root: this checks the response is well formed and
 * internally consistent, it is not a hardware-trust decision). Assertions are verified for ES256
 * and RS256. Nothing here touches storage: the service owns challenges, counters and users.
 */
export class WebAuthn {
  static CHALLENGE_BYTES = 32;
  static FLAG_UP = 0x01;
  static FLAG_UV = 0x04;
  static FLAG_BE = 0x08;
  static FLAG_BS = 0x10;
  static FLAG_AT = 0x40;
  static FLAG_ED = 0x80;

  /** @param {string} rpId */
  static rpIdHash(rpId) {
    return createHash('sha256').update(rpId).digest();
  }

  /**
   * Parse and check `clientDataJSON` for the expected ceremony and one of the allowed origins.
   * The challenge comes back as bytes for the caller to look up; it is not checked here.
   * @param {Buffer} clientDataJSON @param {'webauthn.create'|'webauthn.get'} type @param {string[]} origins
   * @returns {ClientData}
   */
  static clientData(clientDataJSON, type, origins) {
    /** @type {{ type?: unknown, challenge?: unknown, origin?: unknown }} */
    let data;
    try { data = JSON.parse(clientDataJSON.toString('utf8')); } catch { throw new WebAuthnError('client_data', 'clientDataJSON is not JSON'); }
    if (!data || typeof data !== 'object') throw new WebAuthnError('client_data', 'clientDataJSON is not an object');
    if (data.type !== type) throw new WebAuthnError('client_data', `clientDataJSON.type must be ${type}`);
    if (typeof data.challenge !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(data.challenge)) throw new WebAuthnError('client_data', 'clientDataJSON.challenge is not base64url');
    if (typeof data.origin !== 'string' || !origins.includes(data.origin)) throw new WebAuthnError('origin', 'clientDataJSON.origin is not an allowed origin');
    return { type, challenge: Buffer.from(data.challenge, 'base64url'), origin: data.origin };
  }

  /**
   * @param {Buffer} buf
   * @returns {AuthenticatorData}
   */
  static parseAuthenticatorData(buf) {
    if (buf.length < 37) throw new WebAuthnError('authenticator_data', 'authenticator data too short');
    const rpIdHash = buf.subarray(0, 32);
    const f = buf[32];
    const flags = { up: Boolean(f & WebAuthn.FLAG_UP), uv: Boolean(f & WebAuthn.FLAG_UV), be: Boolean(f & WebAuthn.FLAG_BE), bs: Boolean(f & WebAuthn.FLAG_BS), at: Boolean(f & WebAuthn.FLAG_AT), ed: Boolean(f & WebAuthn.FLAG_ED) };
    const signCount = buf.readUInt32BE(33);
    let pos = 37;
    /** @type {AuthenticatorData['credential']} */
    let credential = null;
    if (flags.at) {
      if (buf.length < pos + 18) throw new WebAuthnError('authenticator_data', 'attested credential data truncated');
      const aaguid = buf.subarray(pos, pos + 16);
      const idLen = buf.readUInt16BE(pos + 16);
      pos += 18;
      if (idLen === 0 || idLen > 1023 || buf.length < pos + idLen) throw new WebAuthnError('authenticator_data', 'credential id length out of range');
      const id = buf.subarray(pos, pos + idLen);
      pos += idLen;
      const key = Cbor.decodeFirst(buf, pos);
      pos = key.end;
      credential = { aaguid, id, publicKey: key.value };
    }
    if (flags.ed) pos = Cbor.decodeFirst(buf, pos).end;
    if (pos !== buf.length) throw new WebAuthnError('authenticator_data', 'trailing bytes in authenticator data');
    return { rpIdHash, flags, signCount, credential };
  }

  /**
   * Registration (`navigator.credentials.create`). The caller has already matched the challenge.
   * @param {{ clientDataJSON: Buffer, attestationObject: Buffer, rpId: string, requireUv: boolean }} r
   * @returns {RegisteredCredential}
   */
  static verifyRegistration({ clientDataJSON, attestationObject, rpId, requireUv }) {
    const att = Cbor.decode(attestationObject);
    if (!(att instanceof Map)) throw new WebAuthnError('attestation', 'attestationObject is not a CBOR map');
    const fmt = att.get('fmt');
    const attStmt = att.get('attStmt');
    const authData = att.get('authData');
    if (typeof fmt !== 'string' || !(attStmt instanceof Map) || !Buffer.isBuffer(authData)) throw new WebAuthnError('attestation', 'attestationObject is missing fmt, attStmt or authData');
    const auth = WebAuthn.parseAuthenticatorData(authData);
    WebAuthn.#checkAuthData(auth, rpId, requireUv);
    if (!auth.credential) throw new WebAuthnError('authenticator_data', 'registration response carries no credential');
    const { jwk, alg } = Cose.toJwk(auth.credential.publicKey);
    const clientDataHash = createHash('sha256').update(clientDataJSON).digest();
    const signed = Buffer.concat([authData, clientDataHash]);
    if (fmt === 'none') {
      if (attStmt.size !== 0) throw new WebAuthnError('attestation', 'none attestation must have an empty statement');
    } else if (fmt === 'packed') {
      const stmtAlg = attStmt.get('alg');
      const sig = attStmt.get('sig');
      const x5c = attStmt.get('x5c');
      if (typeof stmtAlg !== 'number' || !Buffer.isBuffer(sig)) throw new WebAuthnError('attestation', 'packed attestation is missing alg or sig');
      if (x5c === undefined) {
        // Self attestation: signed by the credential key itself, with its own algorithm.
        if (stmtAlg !== alg) throw new WebAuthnError('attestation', 'self attestation algorithm does not match the credential');
        if (!WebAuthn.#verify(alg, jwk, signed, sig)) throw new WebAuthnError('attestation', 'self attestation signature does not verify');
      } else {
        if (!Array.isArray(x5c) || x5c.length === 0 || !Buffer.isBuffer(x5c[0])) throw new WebAuthnError('attestation', 'packed attestation x5c is not a certificate list');
        if (!Cose.ALGS.includes(stmtAlg)) throw new WebAuthnError('attestation', 'unsupported attestation algorithm');
        /** @type {X509Certificate} */
        let cert;
        try { cert = new X509Certificate(x5c[0]); } catch { throw new WebAuthnError('attestation', 'attestation certificate does not parse'); }
        const ok = verifySignature('sha256', signed, { key: cert.publicKey, dsaEncoding: 'der' }, sig);
        if (!ok) throw new WebAuthnError('attestation', 'attestation signature does not verify against its certificate');
      }
    } else {
      throw new WebAuthnError('attestation', `unsupported attestation format ${fmt}; request attestation "none"`);
    }
    return {
      credentialId: auth.credential.id.toString('base64url'),
      publicKey: jwk, alg, signCount: auth.signCount, backedUp: auth.flags.bs, userVerified: auth.flags.uv,
      aaguid: auth.credential.aaguid.toString('hex'), format: fmt,
    };
  }

  /**
   * Assertion (`navigator.credentials.get`). The caller has already matched the challenge and
   * found the credential; this proves the signature and reads the counter.
   * @param {{ clientDataJSON: Buffer, authenticatorData: Buffer, signature: Buffer, publicKey: import('node:crypto').JsonWebKey, alg: number, rpId: string, requireUv: boolean }} a
   * @returns {{ signCount: number, userVerified: boolean, backedUp: boolean }}
   */
  static verifyAssertion({ clientDataJSON, authenticatorData, signature, publicKey, alg, rpId, requireUv }) {
    const auth = WebAuthn.parseAuthenticatorData(authenticatorData);
    WebAuthn.#checkAuthData(auth, rpId, requireUv);
    const signed = Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]);
    if (!WebAuthn.#verify(alg, publicKey, signed, signature)) throw new WebAuthnError('signature', 'assertion signature does not verify');
    return { signCount: auth.signCount, userVerified: auth.flags.uv, backedUp: auth.flags.bs };
  }

  /** @param {AuthenticatorData} auth @param {string} rpId @param {boolean} requireUv */
  static #checkAuthData(auth, rpId, requireUv) {
    const expected = WebAuthn.rpIdHash(rpId);
    if (!timingSafeEqual(auth.rpIdHash, expected)) throw new WebAuthnError('rp_id', 'response was made for another relying party');
    if (!auth.flags.up) throw new WebAuthnError('user_presence', 'user presence flag not set');
    if (requireUv && !auth.flags.uv) throw new WebAuthnError('user_verification', 'user verification required but not performed');
  }

  /**
   * @param {number} alg @param {import('node:crypto').JsonWebKey} jwk @param {Buffer} data @param {Buffer} sig
   */
  static #verify(alg, jwk, data, sig) {
    /** @type {import('node:crypto').KeyObject} */
    let key;
    try { key = createPublicKey({ key: jwk, format: 'jwk' }); } catch { throw new WebAuthnError('cose', 'stored public key does not load'); }
    if (alg === Cose.ES256) {
      if (key.asymmetricKeyType !== 'ec') return false;
      try { return verifySignature('sha256', data, { key, dsaEncoding: 'der' }, sig); } catch { return false; }
    }
    if (alg === Cose.RS256) {
      if (key.asymmetricKeyType !== 'rsa') return false;
      try { return verifySignature('sha256', data, key, sig); } catch { return false; }
    }
    return false;
  }
}
