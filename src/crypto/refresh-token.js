import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { OpaqueToken } from './opaque-token.js';

/**
 * Refresh tokens that name their session: `<session id>.<random>.<mac>`. Only the hash of the current one
 * is stored. The MAC is made with a key of that session, so a token it handed out earlier is recognised
 * however long ago that was, without storing it, while a made-up one says nothing. The key proves past
 * tokens only: signing in takes the token whose hash is stored.
 */
export class RefreshToken {
  static BYTES = 32;
  static #SHAPE = /^([a-z0-9_]{1,40})\.[A-Za-z0-9_-]{43}\.([A-Za-z0-9_-]{43})$/;

  /** A new session's MAC key. @returns {string} hex */
  static newKey() {
    return randomBytes(RefreshToken.BYTES).toString('hex');
  }

  /** @param {string} sessionId @param {string} key @returns {{ token: string, hash: string }} */
  static issue(sessionId, key) {
    const body = `${sessionId}.${randomBytes(RefreshToken.BYTES).toString('base64url')}`;
    const token = `${body}.${RefreshToken.#mac(body, key)}`;
    return { token, hash: OpaqueToken.hash(token) };
  }

  /** The session a presented token names; proves nothing by itself. @param {string} token @returns {string|null} */
  static sessionId(token) {
    return RefreshToken.#SHAPE.exec(token)?.[1] ?? null;
  }

  /** Whether the token was issued with this key. @param {string} token @param {string} key */
  static isGenuine(token, key) {
    const mac = RefreshToken.#SHAPE.exec(token)?.[2];
    if (!mac) return false;
    const expected = RefreshToken.#mac(token.slice(0, -mac.length - 1), key);
    return timingSafeEqual(Buffer.from(mac), Buffer.from(expected));
  }

  /** @param {string} body @param {string} key */
  static #mac(body, key) {
    return createHmac('sha256', Buffer.from(key, 'hex')).update(body).digest('base64url');
  }
}
