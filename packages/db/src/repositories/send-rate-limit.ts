import { createId, nowIso } from "../utils.ts";

export interface SendRateCounts {
  userLastMinute: number;
  userLastHour: number;
  userLastDay: number;
  mailboxLastHour: number;
  mailboxLastDay: number;
}

export type SendRateWindow = "minute" | "hour" | "day";

export interface SendRateLimits {
  perMinute: number;
  perHour: number;
  perDay: number;
}

export class SendRateLimitExceededError extends Error {
  readonly status = 429 as const;
  readonly code = "RATE_LIMIT_EXCEEDED" as const;
  readonly exceededWindow: SendRateWindow;
  readonly counts: SendRateCounts;
  readonly limits: SendRateLimits;

  constructor(input: {
    exceededWindow: SendRateWindow;
    counts: SendRateCounts;
    limits: SendRateLimits;
  }) {
    super(`Sending rate limit per ${input.exceededWindow} exceeded`);
    this.name = "SendRateLimitExceededError";
    this.exceededWindow = input.exceededWindow;
    this.counts = input.counts;
    this.limits = input.limits;
  }
}

export interface SendRateReservationParams {
  eventId?: string;
  userId: string;
  mailboxId: string;
  recipientCount: number;
  perMinute: number;
  perHour: number;
  perDay: number;
  now?: string;
}

export interface NormalizedSendRateParams {
  eventId: string;
  userId: string;
  mailboxId: string;
  recipientCount: number;
  limits: SendRateLimits;
  now: string;
  nowMs: number;
  minuteAgo: string;
  hourAgo: string;
  dayAgo: string;
}

function normalizeUtcIso(value: string | null | undefined): string | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return value;
  return new Date(parsed).toISOString();
}

export function normalizeSendRateParams(
  input: SendRateReservationParams,
): NormalizedSendRateParams {
  const now = normalizeUtcIso(input.now) ?? nowIso();
  const parsedNowMs = Date.parse(now);
  const nowMs = Number.isNaN(parsedNowMs) ? Date.now() : parsedNowMs;
  return {
    eventId: input.eventId ?? createId("sre"),
    userId: input.userId,
    mailboxId: input.mailboxId,
    recipientCount: Math.max(1, Math.trunc(input.recipientCount)),
    limits: {
      perMinute: Math.max(0, Math.trunc(input.perMinute)),
      perHour: Math.max(0, Math.trunc(input.perHour)),
      perDay: Math.max(0, Math.trunc(input.perDay)),
    },
    now,
    nowMs,
    minuteAgo: new Date(nowMs - 60_000).toISOString(),
    hourAgo: new Date(nowMs - 3_600_000).toISOString(),
    dayAgo: new Date(nowMs - 86_400_000).toISOString(),
  };
}

export function isSendRateLimitConstraintError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return /NOT NULL constraint failed:\s*mail_send_rate_events\.created_at/i.test(message);
}

export function resolveExceededSendRateWindow(
  counts: SendRateCounts,
  recipientCount: number,
  limits: SendRateLimits,
): SendRateWindow {
  const count = Math.max(1, Math.trunc(recipientCount));
  if (limits.perMinute > 0 && counts.userLastMinute + count > limits.perMinute) {
    return "minute";
  }
  if (
    limits.perHour > 0 &&
    (counts.userLastHour + count > limits.perHour ||
      counts.mailboxLastHour + count > limits.perHour)
  ) {
    return "hour";
  }
  if (
    limits.perDay > 0 &&
    (counts.userLastDay + count > limits.perDay || counts.mailboxLastDay + count > limits.perDay)
  ) {
    return "day";
  }
  return "hour";
}

export function buildSendRateCountStatements(
  db: D1Database,
  userId: string,
  mailboxId: string,
  nowMs: number = Date.now(),
): [D1PreparedStatement, D1PreparedStatement] {
  const minuteAgo = new Date(nowMs - 60_000).toISOString();
  const hourAgo = new Date(nowMs - 3_600_000).toISOString();
  const dayAgo = new Date(nowMs - 86_400_000).toISOString();

  const userStmt = db
    .prepare(
      `SELECT
        COALESCE(SUM(CASE WHEN created_at >= ? THEN recipient_count ELSE 0 END), 0) AS last_minute,
        COALESCE(SUM(CASE WHEN created_at >= ? THEN recipient_count ELSE 0 END), 0) AS last_hour,
        COALESCE(SUM(recipient_count), 0) AS last_day
       FROM mail_send_rate_events
       WHERE user_id = ? AND created_at >= ?`,
    )
    .bind(minuteAgo, hourAgo, userId, dayAgo);

  const mailboxStmt = db
    .prepare(
      `SELECT
        COALESCE(SUM(CASE WHEN created_at >= ? THEN recipient_count ELSE 0 END), 0) AS last_hour,
        COALESCE(SUM(recipient_count), 0) AS last_day
       FROM mail_send_rate_events
       WHERE mailbox_id = ? AND created_at >= ?`,
    )
    .bind(hourAgo, mailboxId, dayAgo);

  return [userStmt, mailboxStmt];
}

export function parseSendRateCountRows(
  userRow: { last_minute?: number; last_hour?: number; last_day?: number } | null | undefined,
  mailboxRow: { last_hour?: number; last_day?: number } | null | undefined,
): SendRateCounts {
  return {
    userLastMinute: userRow?.last_minute ?? 0,
    userLastHour: userRow?.last_hour ?? 0,
    userLastDay: userRow?.last_day ?? 0,
    mailboxLastHour: mailboxRow?.last_hour ?? 0,
    mailboxLastDay: mailboxRow?.last_day ?? 0,
  };
}

export async function querySendRateCounts(
  db: D1Database,
  userId: string,
  mailboxId: string,
  nowMs: number = Date.now(),
): Promise<SendRateCounts> {
  const [userStmt, mailboxStmt] = buildSendRateCountStatements(db, userId, mailboxId, nowMs);
  const [userRow, mailboxRow] = await Promise.all([
    userStmt.first<{ last_minute: number; last_hour: number; last_day: number }>(),
    mailboxStmt.first<{ last_hour: number; last_day: number }>(),
  ]);
  return parseSendRateCountRows(userRow, mailboxRow);
}

/**
 * Builds an atomic conditional `INSERT INTO mail_send_rate_events` statement suitable for
 * inclusion inside a multi-statement D1 `db.batch()` transaction.
 *
 * When any configured user or mailbox rate window would be exceeded, the `CASE` expression
 * evaluates to `NULL` for the `NOT NULL` `created_at` column, causing SQLite/D1 to raise
 * `NOT NULL constraint failed: mail_send_rate_events.created_at` and roll back the entire batch.
 *
 * When `options.requirePriorChanges` is true, the `SELECT` is gated by `WHERE changes() > 0`
 * so a preceding conditional `UPDATE` that matched 0 rows skips the insert cleanly.
 */
export function buildConditionalSendRateInsertStatement(
  db: D1Database,
  params: NormalizedSendRateParams,
  options?: { requirePriorChanges?: boolean },
): D1PreparedStatement {
  const {
    eventId,
    userId,
    mailboxId,
    recipientCount: count,
    limits,
    now,
    minuteAgo,
    hourAgo,
    dayAgo,
  } = params;
  const whereClause = options?.requirePriorChanges ? "\n       WHERE changes() > 0" : "";
  return db
    .prepare(
      `INSERT INTO mail_send_rate_events (id, user_id, mailbox_id, recipient_count, created_at)
       SELECT
         ?,
         ?,
         ?,
         ?,
         CASE
           WHEN (
             (
               ? <= 0
               OR (
                 SELECT COALESCE(SUM(recipient_count), 0)
                 FROM mail_send_rate_events
                 WHERE user_id = ? AND created_at >= ?
               ) + ? <= ?
             )
             AND (
               ? <= 0
               OR (
                 SELECT COALESCE(SUM(recipient_count), 0)
                 FROM mail_send_rate_events
                 WHERE user_id = ? AND created_at >= ?
               ) + ? <= ?
             )
             AND (
               ? <= 0
               OR (
                 SELECT COALESCE(SUM(recipient_count), 0)
                 FROM mail_send_rate_events
                 WHERE user_id = ? AND created_at >= ?
               ) + ? <= ?
             )
             AND (
               ? <= 0
               OR (
                 SELECT COALESCE(SUM(recipient_count), 0)
                 FROM mail_send_rate_events
                 WHERE mailbox_id = ? AND created_at >= ?
               ) + ? <= ?
             )
             AND (
               ? <= 0
               OR (
                 SELECT COALESCE(SUM(recipient_count), 0)
                 FROM mail_send_rate_events
                 WHERE mailbox_id = ? AND created_at >= ?
               ) + ? <= ?
             )
           ) THEN ?
           ELSE NULL
         END${whereClause}`,
    )
    .bind(
      eventId,
      userId,
      mailboxId,
      count,
      limits.perMinute,
      userId,
      minuteAgo,
      count,
      limits.perMinute,
      limits.perHour,
      userId,
      hourAgo,
      count,
      limits.perHour,
      limits.perDay,
      userId,
      dayAgo,
      count,
      limits.perDay,
      limits.perHour,
      mailboxId,
      hourAgo,
      count,
      limits.perHour,
      limits.perDay,
      mailboxId,
      dayAgo,
      count,
      limits.perDay,
      now,
    );
}

/**
 * Checks whether `params` currently fits within all configured send-rate windows without
 * writing a reservation row. Throws `SendRateLimitExceededError` if any window is exceeded.
 */
export async function assertSendRateWithinLimits(
  db: D1Database,
  params: NormalizedSendRateParams,
): Promise<void> {
  const { limits, recipientCount } = params;
  if (limits.perMinute <= 0 && limits.perHour <= 0 && limits.perDay <= 0) {
    return;
  }
  const counts = await querySendRateCounts(db, params.userId, params.mailboxId, params.nowMs);
  const minuteExceeded =
    limits.perMinute > 0 && counts.userLastMinute + recipientCount > limits.perMinute;
  const hourExceeded =
    limits.perHour > 0 &&
    (counts.userLastHour + recipientCount > limits.perHour ||
      counts.mailboxLastHour + recipientCount > limits.perHour);
  const dayExceeded =
    limits.perDay > 0 &&
    (counts.userLastDay + recipientCount > limits.perDay ||
      counts.mailboxLastDay + recipientCount > limits.perDay);
  if (minuteExceeded || hourExceeded || dayExceeded) {
    throw new SendRateLimitExceededError({
      exceededWindow: resolveExceededSendRateWindow(counts, recipientCount, limits),
      counts,
      limits,
    });
  }
}
