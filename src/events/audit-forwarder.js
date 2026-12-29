import { AuditClient } from '@atc-web/atc-service-core/audit';

/**
 * Forwards security events to the audit service from the transactional outbox, not from memory:
 * `EventStore.record()` writes the row in the transaction of the change it describes and this client
 * drains the table. A row leaves the backlog only when it was delivered or when the audit service
 * found that one event invalid; a refused key, a wrong URL or an outage keeps every row, across
 * restarts too.
 */
export class AuditForwarder extends AuditClient {
  /**
   * @param {object} o
   * @param {{ url: string, apiKey: string }|null} o.target
   * @param {import('../store/event-store.js').EventStore} o.events
   * @param {number} o.retentionDays  How long delivered rows are kept.
   * @param {typeof fetch} [o.fetch]
   * @param {(ms: number) => Promise<void>} [o.sleep]
   * @param {import('@atc-web/atc-service-core/audit').AuditLogger} [o.logger]
   */
  constructor({ target, events, retentionDays, ...rest }) {
    super({
      target,
      ...rest,
      outbox: {
        pending: (limit) => events.outboxPending(limit),
        markSent: (ids) => events.outboxMarkSent(ids),
        purge: () => { events.outboxPurge(retentionDays); },
        count: () => events.outboxCount(),
      },
    });
    this.events = events;
  }

  /** Undelivered rows, for the `audit_forward_pending` gauge (read by `AuditMetrics`). */
  get backlog() {
    return this.events.outboxCount();
  }
}
