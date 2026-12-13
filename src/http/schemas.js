import { Ids } from '@atc-web/atc-service-core/ids';
/** JSON Schemas for the HTTP surface. */
export class Schemas {
  static userId = { type: 'string', pattern: Ids.pattern('usr') };
  static sessionId = { type: 'string', pattern: Ids.pattern('ses') };
  static email = { type: 'string', format: 'email', maxLength: 254 };
  static password = { type: 'string', minLength: 1, maxLength: 1024 };
  static opaqueToken = { type: 'string', minLength: 1, maxLength: 128 };
  static name = { type: 'string', minLength: 1, maxLength: 120, nullable: true };

  /**
   * @param {string[]} required
   * @param {Record<string, object>} properties
   */
  static body(required, properties) {
    return { type: 'object', additionalProperties: false, required, properties };
  }

  static deviceId = { type: 'string', pattern: Ids.pattern('dev') };
  static passkeyId = { type: 'string', pattern: Ids.pattern('pk') };
  static base64url = { type: 'string', pattern: '^[A-Za-z0-9_-]+$' };

  static idParams = { type: 'object', properties: { id: Schemas.userId }, required: ['id'] };
  static idSidParams = { type: 'object', properties: { id: Schemas.userId, sid: Schemas.sessionId }, required: ['id', 'sid'] };
  static idDeviceParams = { type: 'object', properties: { id: Schemas.userId, did: Schemas.deviceId }, required: ['id', 'did'] };
  static idPasskeyParams = { type: 'object', properties: { id: Schemas.userId, pkid: Schemas.passkeyId }, required: ['id', 'pkid'] };

  static listUsersQuery = {
    type: 'object',
    additionalProperties: false,
    properties: {
      email: Schemas.email,
      q: { type: 'string', minLength: 3, maxLength: 120 },
      limit: { type: 'string', pattern: '^([1-9]|[1-9][0-9]|100)$' },
      cursor: { type: 'string', maxLength: 128 },
    },
  };

  static listEventsQuery = {
    type: 'object',
    additionalProperties: false,
    properties: {
      limit: { type: 'string', pattern: '^([1-9]|[1-9][0-9]|100)$' },
      cursor: { type: 'string', pattern: '^[0-9]{1,15}$' },
    },
  };

  static register = Schemas.body(['email', 'password'], { email: Schemas.email, password: Schemas.password, name: Schemas.name });
  static deviceToken = { type: 'string', minLength: 16, maxLength: 128 };
  static login = Schemas.body(['email', 'password'], { email: Schemas.email, password: Schemas.password, deviceToken: Schemas.deviceToken });
  static refresh = Schemas.body(['refreshToken'], { refreshToken: Schemas.opaqueToken });
  static introspect = Schemas.body(['accessToken'], { accessToken: { type: 'string', minLength: 1, maxLength: 4096 } });
  static token = Schemas.body(['token'], { token: Schemas.opaqueToken });
  static emailOnly = Schemas.body(['email'], { email: Schemas.email });
  static resetPassword = Schemas.body(['token', 'password'], { token: Schemas.opaqueToken, password: Schemas.password });
  /** Either the signed-in form (`currentPassword`, with `X-Access-Token`) or the forced-change form (`changeToken`). */
  static changePassword = {
    type: 'object', additionalProperties: false, required: ['newPassword'],
    properties: { currentPassword: Schemas.password, newPassword: Schemas.password, changeToken: Schemas.opaqueToken },
    oneOf: [{ required: ['currentPassword'] }, { required: ['changeToken'] }],
  };
  static changeEmail = Schemas.body(['email', 'password', 'newEmail'], { email: Schemas.email, password: Schemas.password, newEmail: Schemas.email });
  static mfaCode = { type: 'string', minLength: 6, maxLength: 16 };
  static loginMfa = Schemas.body(['mfaToken', 'code'], { mfaToken: Schemas.opaqueToken, code: Schemas.mfaCode, rememberDevice: { type: 'boolean' } });
  static passwordOnly = Schemas.body(['password'], { password: Schemas.password });
  static codeOnly = Schemas.body(['code'], { code: Schemas.mfaCode });
  static disableMfa = Schemas.body(['password', 'code'], { password: Schemas.password, code: Schemas.mfaCode });
  static patchUser = {
    type: 'object', additionalProperties: false, minProperties: 1,
    properties: { name: Schemas.name, email: Schemas.email, status: { type: 'string', enum: ['active', 'disabled'] }, mustChangePassword: { type: 'boolean' }, password: Schemas.password },
  };

  /** The browser's `PublicKeyCredential.toJSON()`; the ceremony decides which response fields must be present. */
  static passkeyCredential = {
    type: 'object', additionalProperties: false, required: ['id', 'response'],
    properties: {
      id: { ...Schemas.base64url, maxLength: 1400 },
      rawId: { ...Schemas.base64url, maxLength: 1400 },
      type: { type: 'string', const: 'public-key' },
      authenticatorAttachment: { type: 'string', maxLength: 32 },
      clientExtensionResults: { type: 'object' },
      response: {
        type: 'object', additionalProperties: false, required: ['clientDataJSON'],
        properties: {
          clientDataJSON: { ...Schemas.base64url, maxLength: 4096 },
          attestationObject: { ...Schemas.base64url, maxLength: 12_000 },
          authenticatorData: { ...Schemas.base64url, maxLength: 4096 },
          signature: { ...Schemas.base64url, maxLength: 1024 },
          userHandle: { type: 'string', nullable: true, maxLength: 128 },
          transports: { type: 'array', maxItems: 8, items: { type: 'string', maxLength: 32 } },
          publicKey: { type: 'string', maxLength: 2048 },
          publicKeyAlgorithm: { type: 'integer' },
        },
      },
    },
  };
  static registerPasskey = Schemas.body(['credential'], { name: { type: 'string', minLength: 1, maxLength: 60, nullable: true }, credential: Schemas.passkeyCredential });
  static passkeySigninOptions = Schemas.body([], { mfaToken: Schemas.opaqueToken });
  static loginPasskey = Schemas.body(['credential'], { credential: Schemas.passkeyCredential, mfaToken: Schemas.opaqueToken, rememberDevice: { type: 'boolean' } });
}
