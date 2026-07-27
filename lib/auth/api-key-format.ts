export function parseApiKeyId(token: string): string | null {
  const match = /^ssk_live_([A-Za-z0-9_-]{12})_[A-Za-z0-9_-]{43}$/.exec(
    token,
  );
  return match?.[1] ?? null;
}
