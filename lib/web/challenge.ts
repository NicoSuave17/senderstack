export type WebChallengeEvidence = {
  detected: boolean;
  provider: string | null;
  reason: string | null;
};

type ChallengeInput = {
  body: string;
  headers?: Headers;
  statusCode: number;
};

const CHALLENGE_MARKERS: Array<{
  pattern: RegExp;
  provider: string | null;
  reason: string;
}> = [
  {
    pattern: /(?:^|[."'/])captcha-delivery\.com|datadome/i,
    provider: "DataDome",
    reason: "DataDome CAPTCHA challenge",
  },
  {
    pattern: /cdn-cgi\/challenge-platform|cf-chl-|just a moment/i,
    provider: "Cloudflare",
    reason: "Cloudflare browser challenge",
  },
  {
    pattern: /akamai[-_. ](?:bot|challenge)|_abck|bm_sz/i,
    provider: "Akamai",
    reason: "Akamai browser challenge",
  },
  {
    pattern: /perimeterx|px-captcha|human challenge/i,
    provider: "HUMAN / PerimeterX",
    reason: "HUMAN browser challenge",
  },
  {
    pattern: /imperva|incapsula|incap_ses/i,
    provider: "Imperva",
    reason: "Imperva browser challenge",
  },
  {
    pattern: /hcaptcha|g-recaptcha|recaptcha/i,
    provider: null,
    reason: "CAPTCHA challenge",
  },
  {
    pattern: /verify (?:that )?you are (?:a )?human|checking your browser|enable javascript and cookies/i,
    provider: null,
    reason: "Browser verification challenge",
  },
];

export function detectWebChallenge({
  body,
  headers = new Headers(),
  statusCode,
}: ChallengeInput): WebChallengeEvidence {
  const sample = body.slice(0, 250_000);
  const headerSample = [
    headers.get("server"),
    headers.get("set-cookie"),
    headers.get("x-datadome"),
    headers.get("cf-mitigated"),
  ]
    .filter(Boolean)
    .join("\n");
  const evidence = `${sample}\n${headerSample}`;

  for (const marker of CHALLENGE_MARKERS) {
    if (!marker.pattern.test(evidence)) continue;
    return {
      detected: true,
      provider: marker.provider,
      reason: marker.reason,
    };
  }

  if ([403, 429, 503].includes(statusCode)) {
    return {
      detected: true,
      provider: null,
      reason: `HTTP ${statusCode} blocked the direct website request`,
    };
  }

  return { detected: false, provider: null, reason: null };
}
