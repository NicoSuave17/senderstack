import { ensureSchema, getD1 } from "@/db";

export const DEFAULT_SPIDER_DAILY_USER_LIMIT = 10;

export async function consumeSpiderDailyQuota(
  principalId: string,
  dailyLimit: number,
): Promise<boolean> {
  if (!principalId || dailyLimit < 1) return false;
  await ensureSchema();
  const now = Date.now();
  const usageDate = new Date(now).toISOString().slice(0, 10);
  const result = await getD1()
    .prepare(
      `
        INSERT INTO spider_usage_daily (
          principal_id,
          usage_date,
          request_count,
          credits_reserved,
          last_request_at
        )
        VALUES (?, ?, 1, 100, ?)
        ON CONFLICT(principal_id, usage_date) DO UPDATE SET
          request_count = spider_usage_daily.request_count + 1,
          credits_reserved = spider_usage_daily.credits_reserved + 100,
          last_request_at = excluded.last_request_at
        WHERE spider_usage_daily.request_count < ?
      `,
    )
    .bind(principalId, usageDate, now, dailyLimit)
    .run();
  return result.meta.changes === 1;
}
