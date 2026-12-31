/** @typedef {import('@atc-web/atc-service-core/audit').AuditEvent} AuditEvent */

/**
 * Maps the security events this service stores per user onto audit-service events: every event
 * becomes `atc-auth.<type>`; attempts that did not succeed (every type that ends in `failed`) and signs of
 * an attack are `failure`, everything else `success`.
 */
export class AuditEvents {
  /** Failures whose type does not say so. */
  static FAILURES = new Set(['session.reuse_detected', 'account.locked', 'passkey.counter_regressed']);

  /** @param {string} type @returns {'success'|'failure'} */
  static outcome(type) {
    return /[._]failed$/.test(type) || AuditEvents.FAILURES.has(type) ? 'failure' : 'success';
  }

  /** Event types whose audit action is not simply `atc-auth.<type>`. */
  static ACTIONS = new Map([['user.unlocked', 'atc-auth.user.unlock']]);

  /**
   * @param {{ userId: string|null, type: string, ip: string|null, meta: object|null }} e
   * @param {number} at
   * @returns {AuditEvent & { at: string }}
   */
  static fromSecurityEvent(e, at) {
    return {
      action: AuditEvents.ACTIONS.get(e.type) ?? `atc-auth.${e.type}`,
      outcome: AuditEvents.outcome(e.type),
      actor: e.userId ? { type: 'user', id: e.userId } : undefined,
      target: e.userId ? { type: 'user', id: e.userId } : undefined,
      ip: e.ip ?? undefined,
      meta: e.meta ?? undefined,
      at: new Date(at).toISOString(),
    };
  }
}
