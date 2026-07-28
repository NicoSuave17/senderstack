import type {
  Confidence,
  DetectedTechnology,
  TechnologyCategory,
  TechnologyEvidence,
} from "./types";

export type ProviderSignal = Extract<
  TechnologyEvidence["signal"],
  | "cname"
  | "cookie"
  | "embedded-resource"
  | "inline-script"
  | "js-bundle"
  | "metadata"
  | "mx"
  | "ns"
  | "script-src"
  | "txt"
>;

export type ProviderObservation = {
  query: string;
  recordType: TechnologyEvidence["recordType"];
  signal: ProviderSignal;
  value: string;
};

type ProviderMatcher =
  | { label: string; type: "contains"; value: string }
  | { label: string; type: "equals"; value: string }
  | { label: string; type: "host-suffix"; value: string }
  | { label: string; type: "path-contains"; value: string }
  | { label: string; regex: RegExp; type: "regex" };

type ProviderClause = {
  all: ProviderMatcher[];
  confidence: Confidence;
  meaning: string;
};

type ProviderDefinition = {
  category: TechnologyCategory;
  description: string;
  details?: (observation: ProviderObservation) => Record<string, string>;
  hasLogin?: boolean;
  homepage: string;
  id: string;
  name: string;
  signals: Partial<Record<ProviderSignal, ProviderClause[]>>;
};

export type ProviderDnsRule = {
  category: TechnologyCategory;
  description: string;
  hasLogin?: boolean;
  homepage: string;
  id: string;
  name: string;
  patterns: string[];
};

const contains = (value: string, label = value): ProviderMatcher => ({
  label,
  type: "contains",
  value,
});

const equals = (value: string, label = value): ProviderMatcher => ({
  label,
  type: "equals",
  value,
});

const hostSuffix = (value: string, label = value): ProviderMatcher => ({
  label,
  type: "host-suffix",
  value,
});

const pathContains = (value: string, label = value): ProviderMatcher => ({
  label,
  type: "path-contains",
  value,
});

const regex = (value: RegExp, label: string): ProviderMatcher => ({
  label,
  regex: value,
  type: "regex",
});

const directEndpoint = (
  hostname: string,
  meaning: string,
  confidence: Confidence = "confirmed",
): ProviderClause => ({
  all: [hostSuffix(hostname)],
  confidence,
  meaning,
});

const directPath = (
  path: string,
  meaning: string,
  confidence: Confidence = "confirmed",
): ProviderClause => ({
  all: [pathContains(path)],
  confidence,
  meaning,
});

const verifiedRelationship = (
  id: string,
  name: string,
  category: TechnologyCategory,
  homepage: string,
  prefixes: string[],
): ProviderDefinition => ({
  category,
  description:
    `A public domain-verification record links the domain to ${name}. ` +
    "This confirms a configured or historical service relationship, not active website use.",
  homepage,
  id,
  name,
  signals: {
    txt: prefixes.map((prefix) => ({
      all: [contains(prefix)],
      confidence: "confirmed",
      meaning:
        `${name} published this domain-verification format. ` +
        "The record confirms a service relationship but does not prove the product is currently active.",
    })),
  },
});

/**
 * The shared provider registry is intentionally signal-aware. A provider owns
 * one identity here, while DNS, HTML, JavaScript, cookie, and package-path
 * aliases remain independently testable evidence clauses.
 */
export const PROVIDER_REGISTRY: ProviderDefinition[] = [
  verifiedRelationship(
    "adobe-identity",
    "Adobe Identity",
    "Authentication",
    "https://www.adobe.com/",
    ["adobe-idp-site-verification"],
  ),
  verifiedRelationship(
    "drift",
    "Drift",
    "Helpdesk",
    "https://www.drift.com/",
    ["drift-domain-verification"],
  ),
  verifiedRelationship(
    "pendo",
    "Pendo",
    "Analytics",
    "https://www.pendo.io/",
    ["pendo-domain-verification"],
  ),
  verifiedRelationship(
    "openai",
    "OpenAI",
    "Cloud & infrastructure",
    "https://openai.com/",
    ["openai-domain-verification"],
  ),
  verifiedRelationship(
    "rippling",
    "Rippling",
    "HR & recruiting",
    "https://www.rippling.com/",
    ["rippling-domain-verification"],
  ),
  verifiedRelationship(
    "one-password",
    "1Password",
    "Security",
    "https://1password.com/",
    ["1password-site-verification"],
  ),
  verifiedRelationship(
    "knowbe4",
    "KnowBe4",
    "Security",
    "https://www.knowbe4.com/",
    ["knowbe4-site-verification"],
  ),
  verifiedRelationship(
    "anthropic",
    "Anthropic",
    "Cloud & infrastructure",
    "https://www.anthropic.com/",
    ["anthropic-domain-verification-"],
  ),
  verifiedRelationship(
    "cursor",
    "Cursor",
    "Cloud & infrastructure",
    "https://www.cursor.com/",
    ["cursor-domain-verification-"],
  ),
  verifiedRelationship(
    "statuspage",
    "Atlassian Statuspage",
    "Status page",
    "https://www.atlassian.com/software/statuspage",
    ["status-page-domain-verification", "statuspage-verification"],
  ),
  verifiedRelationship(
    "figma",
    "Figma",
    "Design",
    "https://www.figma.com/",
    ["figma-domain-verification"],
  ),
  verifiedRelationship(
    "jetbrains",
    "JetBrains",
    "Cloud & infrastructure",
    "https://www.jetbrains.com/",
    ["jetbrains-domain-verification"],
  ),
  verifiedRelationship(
    "miro",
    "Miro",
    "Collaboration",
    "https://miro.com/",
    ["miro-verification"],
  ),
  verifiedRelationship(
    "mosyle",
    "Mosyle",
    "Security",
    "https://mosyle.com/",
    ["mosyle-verification"],
  ),
  verifiedRelationship(
    "globalsign",
    "GlobalSign",
    "Certificate authority",
    "https://www.globalsign.com/",
    [
      "_globalsign-domain-verification",
      "globalsign-domain-verification",
    ],
  ),
  verifiedRelationship(
    "amazon-ses",
    "Amazon SES",
    "Email delivery",
    "https://aws.amazon.com/ses/",
    ["amazonses"],
  ),
  verifiedRelationship(
    "autodesk",
    "Autodesk",
    "Design",
    "https://www.autodesk.com/",
    ["autodesk-domain-verification"],
  ),
  verifiedRelationship(
    "bitrise",
    "Bitrise",
    "Cloud & infrastructure",
    "https://bitrise.io/",
    ["bitrise-verification"],
  ),
  verifiedRelationship(
    "linear",
    "Linear",
    "Collaboration",
    "https://linear.app/",
    ["linear-domain-verification"],
  ),
  verifiedRelationship(
    "liveramp",
    "LiveRamp",
    "CRM & marketing",
    "https://liveramp.com/",
    ["liveramp-site-verification"],
  ),
  verifiedRelationship(
    "lucidlink",
    "LucidLink",
    "File storage",
    "https://www.lucidlink.com/",
    ["lucidlink-verification"],
  ),
  verifiedRelationship(
    "mailru",
    "Mail.ru",
    "Email hosting",
    "https://mail.ru/",
    ["mailru-verification"],
  ),
  verifiedRelationship(
    "mongodb-atlas",
    "MongoDB Atlas",
    "Cloud & infrastructure",
    "https://www.mongodb.com/atlas",
    ["mongodb-site-verification", "mongodb-verification"],
  ),
  verifiedRelationship(
    "proton-mail",
    "Proton Mail",
    "Email hosting",
    "https://proton.me/mail",
    ["protonmail-verification"],
  ),
  verifiedRelationship(
    "qq-mail",
    "QQ Mail",
    "Email hosting",
    "https://mail.qq.com/",
    ["qqmail-site-verification"],
  ),
  verifiedRelationship(
    "razorpay",
    "Razorpay",
    "Payments",
    "https://razorpay.com/",
    ["rzp-site-verification"],
  ),
  verifiedRelationship(
    "teamviewer",
    "TeamViewer",
    "Collaboration",
    "https://www.teamviewer.com/",
    ["teamviewer-sso-verification"],
  ),
  verifiedRelationship(
    "twilio",
    "Twilio",
    "Communications",
    "https://www.twilio.com/",
    ["twilio-domain-verification"],
  ),
  verifiedRelationship(
    "yahoo",
    "Yahoo",
    "Email hosting",
    "https://www.yahoo.com/",
    ["yahoo-verification-key"],
  ),
  verifiedRelationship(
    "zapier",
    "Zapier",
    "CRM & marketing",
    "https://zapier.com/",
    ["zapier-domain-verification-challenge"],
  ),
  verifiedRelationship(
    "hubspot",
    "HubSpot",
    "CRM & marketing",
    "https://www.hubspot.com/",
    ["hubspot-developer-verification"],
  ),
  {
    category: "Analytics",
    description:
      "PostHog product analytics was directly referenced by public website code or infrastructure.",
    details: postHogDetails,
    homepage: "https://posthog.com/",
    id: "posthog",
    name: "PostHog",
    signals: {
      cname: [
        directEndpoint(
          "posthog.com",
          "A published CNAME points to PostHog-operated infrastructure.",
        ),
      ],
      "inline-script": [
        directEndpoint(
          "posthog.com",
          "An inline script references a PostHog collection or application endpoint.",
          "strong",
        ),
        {
          all: [
            regex(/\bposthog\s*\.\s*init\s*\(/i, "posthog.init"),
            regex(/\bcapture_pageview\b/i, "capture_pageview configuration"),
          ],
          confidence: "strong",
          meaning:
            "An inline script contains PostHog initialization and product-analytics configuration.",
        },
      ],
      "js-bundle": [
        directEndpoint(
          "posthog.com",
          "A fetched JavaScript bundle contains a direct PostHog endpoint.",
          "strong",
        ),
        {
          all: [
            contains("posthog-js", "posthog-js package"),
            regex(/\bcapture_pageview\b/i, "capture_pageview configuration"),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains the PostHog SDK package and analytics configuration.",
        },
        {
          all: [
            regex(/\bposthog\s*\.\s*init\s*\(/i, "posthog.init"),
            regex(/\b(?:autocapture|capture_pageview)\b/i, "capture configuration"),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains PostHog initialization and capture configuration.",
        },
      ],
      "script-src": [
        directEndpoint(
          "posthog.com",
          "A public script source points to PostHog-operated infrastructure.",
        ),
        directPath(
          "/posthog-js",
          "A public script URL includes the published PostHog JavaScript package name.",
        ),
      ],
    },
  },
  {
    category: "Web framework",
    description:
      "Astro was identified from structured generator metadata published by the website.",
    homepage: "https://astro.build/",
    id: "astro",
    name: "Astro",
    signals: {
      metadata: [
        {
          all: [
            regex(
              /^generator\s*:\s*astro(?:\s|$)/i,
              "meta generator=Astro",
            ),
          ],
          confidence: "confirmed",
          meaning:
            "The page's structured generator metadata explicitly names Astro.",
        },
      ],
    },
  },
  {
    category: "Cloud & infrastructure",
    description:
      "Porkbun was identified as the authoritative DNS provider from published nameserver records.",
    homepage: "https://porkbun.com/",
    id: "porkbun-dns",
    name: "Porkbun DNS",
    signals: {
      ns: [
        directEndpoint(
          "porkbun.com",
          "An authoritative nameserver is operated by Porkbun.",
        ),
      ],
    },
  },
  {
    category: "CDN",
    description:
      "Cloudflare edge infrastructure was identified from a provider-specific response cookie.",
    homepage: "https://www.cloudflare.com/",
    id: "cloudflare",
    name: "Cloudflare",
    signals: {
      cookie: [
        {
          all: [equals("__cf_bm", "__cf_bm cookie")],
          confidence: "confirmed",
          meaning:
            "The __cf_bm cookie is issued by Cloudflare Bot Management.",
        },
        {
          all: [equals("_cfuvid", "_cfuvid cookie")],
          confidence: "confirmed",
          meaning:
            "The _cfuvid cookie is issued by Cloudflare to distinguish visitors behind shared addresses.",
        },
      ],
    },
  },
  {
    category: "Ecommerce",
    description:
      "Shopify storefront or merchant infrastructure was directly identified from public DNS or cookie evidence.",
    hasLogin: true,
    homepage: "https://www.shopify.com/",
    id: "shopify",
    name: "Shopify",
    signals: {
      cname: [
        directEndpoint(
          "shopifynetwork.com",
          "A published CNAME points to Shopify storefront infrastructure.",
        ),
        directEndpoint(
          "shopifysvc.com",
          "A published CNAME points to Shopify service infrastructure.",
        ),
      ],
      cookie: [
        {
          all: [equals("_merchant_essential", "_merchant_essential cookie")],
          confidence: "confirmed",
          meaning:
            "The _merchant_essential cookie is a Shopify merchant storefront cookie.",
        },
      ],
    },
  },
  {
    category: "Hosting",
    description:
      "Vercel hosting infrastructure was identified from a published CNAME.",
    homepage: "https://vercel.com/",
    id: "vercel",
    name: "Vercel",
    signals: {
      cname: [
        directEndpoint(
          "vercel-dns.com",
          "A published CNAME points to Vercel-managed hosting infrastructure.",
        ),
      ],
    },
  },
  {
    category: "Status page",
    description:
      "Atlassian Statuspage hosting was identified from a published custom-domain CNAME.",
    homepage: "https://www.atlassian.com/software/statuspage",
    id: "statuspage",
    name: "Atlassian Statuspage",
    signals: {
      cname: [
        directEndpoint(
          "stspg-customer.com",
          "A published CNAME points to Statuspage custom-domain infrastructure.",
        ),
      ],
    },
  },
  {
    category: "Helpdesk",
    description:
      "Intercom Help Center hosting was identified from a published CNAME.",
    hasLogin: true,
    homepage: "https://www.intercom.com/",
    id: "intercom",
    name: "Intercom",
    signals: {
      cname: [
        directEndpoint(
          "intercomhelpcenter.com",
          "A published CNAME points to Intercom Help Center infrastructure.",
        ),
      ],
    },
  },
  {
    category: "CRM & marketing",
    description:
      "Salesforce Experience Cloud hosting was identified from a published CNAME.",
    hasLogin: true,
    homepage: "https://www.salesforce.com/",
    id: "salesforce",
    name: "Salesforce",
    signals: {
      cname: [
        directEndpoint(
          "siteforce.com",
          "A published CNAME points to Salesforce Experience Cloud infrastructure.",
        ),
      ],
    },
  },
  {
    category: "CRM & marketing",
    description:
      "Adobe Marketo Engage web infrastructure was identified from a published CNAME.",
    homepage: "https://business.adobe.com/products/marketo/adobe-marketo.html",
    id: "marketo",
    name: "Adobe Marketo Engage",
    signals: {
      cname: [
        directEndpoint(
          "mktoweb.com",
          "A published CNAME points to Adobe Marketo Engage web infrastructure.",
        ),
      ],
    },
  },
  {
    category: "Monitoring",
    description:
      "Rootly status-page infrastructure was identified from a published CNAME.",
    homepage: "https://rootly.com/",
    id: "rootly",
    name: "Rootly",
    signals: {
      cname: [
        directEndpoint(
          "rootly.com",
          "A published CNAME points to Rootly status-page infrastructure.",
        ),
      ],
    },
  },
  {
    category: "CRM & marketing",
    description:
      "OneTrust consent-management code or cookies were directly observed on the public website.",
    homepage: "https://www.onetrust.com/",
    id: "onetrust",
    name: "OneTrust",
    signals: {
      cookie: [
        {
          all: [equals("optanonconsent", "OptanonConsent cookie")],
          confidence: "strong",
          meaning:
            "The response contains OneTrust's consent-state cookie name.",
        },
        {
          all: [equals("optanonalertboxclosed", "OptanonAlertBoxClosed cookie")],
          confidence: "strong",
          meaning:
            "The response contains OneTrust's consent-banner cookie name.",
        },
      ],
      "embedded-resource": [
        directEndpoint(
          "cookielaw.org",
          "An embedded resource points to OneTrust's CookieLaw infrastructure.",
        ),
      ],
      "js-bundle": [
        directEndpoint(
          "cookielaw.org",
          "A fetched JavaScript bundle references OneTrust's CookieLaw infrastructure.",
          "strong",
        ),
        {
          all: [
            regex(/\bOptanonWrapper\b/i, "OptanonWrapper"),
            regex(/\bOneTrust\b/i, "OneTrust"),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains OneTrust's public consent API names.",
        },
      ],
      "script-src": [
        directEndpoint(
          "cookielaw.org",
          "A public script source points to OneTrust's CookieLaw infrastructure.",
        ),
      ],
    },
  },
  {
    category: "Web framework",
    description:
      "The Splide component library was identified from its public package path or bundle signature.",
    homepage: "https://splidejs.com/",
    id: "splide",
    name: "Splide",
    signals: {
      "embedded-resource": [
        directPath(
          "/@splidejs/splide",
          "A public resource URL contains the exact Splide package namespace.",
        ),
      ],
      "js-bundle": [
        {
          all: [
            regex(
              /@splidejs\/splide(?:-extension-[a-z-]+)?/i,
              "@splidejs/splide package",
            ),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains the exact Splide package namespace.",
        },
      ],
      "script-src": [
        directPath(
          "/@splidejs/splide",
          "A public script URL contains the exact Splide package namespace.",
        ),
      ],
    },
  },
  {
    category: "Web framework",
    description:
      "Tailwind CSS was identified from a direct runtime, stylesheet path, or compiled CSS signature.",
    homepage: "https://tailwindcss.com/",
    id: "tailwind-css",
    name: "Tailwind CSS",
    signals: {
      "embedded-resource": [
        directEndpoint(
          "cdn.tailwindcss.com",
          "A public resource points to the official Tailwind browser runtime.",
        ),
        directPath(
          "/tailwind.css",
          "A public stylesheet URL explicitly identifies a compiled Tailwind stylesheet.",
          "strong",
        ),
      ],
      "js-bundle": [
        directEndpoint(
          "cdn.tailwindcss.com",
          "A fetched JavaScript bundle references the official Tailwind browser runtime.",
          "strong",
        ),
        {
          all: [
            regex(/\btailwindcss\b/i, "tailwindcss"),
            regex(/(?:--tw-[a-z-]+|tailwind\.config)/i, "Tailwind runtime signature"),
          ],
          confidence: "strong",
          meaning:
            "A fetched bundle contains both the Tailwind package name and a framework-specific runtime signature.",
        },
      ],
      "script-src": [
        directEndpoint(
          "cdn.tailwindcss.com",
          "A public script source points to the official Tailwind browser runtime.",
        ),
      ],
    },
  },
  {
    category: "Helpdesk",
    description:
      "Crisp customer messaging was directly referenced by public website code.",
    hasLogin: true,
    homepage: "https://crisp.chat/",
    id: "crisp",
    name: "Crisp",
    signals: {
      "inline-script": [
        directEndpoint(
          "crisp.chat",
          "An inline script references Crisp-operated messaging infrastructure.",
          "strong",
        ),
      ],
      "js-bundle": [
        directEndpoint(
          "crisp.chat",
          "A fetched JavaScript bundle references Crisp-operated messaging infrastructure.",
          "strong",
        ),
        {
          all: [
            regex(/\bCRISP_WEBSITE_ID\b/i, "CRISP_WEBSITE_ID"),
            regex(/\$crisp\b/i, "$crisp"),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains Crisp's website identifier and queue API names.",
        },
      ],
      "script-src": [
        directEndpoint(
          "crisp.chat",
          "A public script source points to Crisp-operated messaging infrastructure.",
        ),
      ],
    },
  },
  {
    category: "Web framework",
    description:
      "React was identified from framework-specific symbols in a fetched public JavaScript bundle.",
    homepage: "https://react.dev/",
    id: "react",
    name: "React",
    signals: {
      "js-bundle": [
        {
          all: [
            regex(
              /Symbol\.for\(\s*["']react\.(?:element|portal|fragment|strict_mode)["']\s*\)/i,
              "React runtime symbols",
            ),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains React's framework-specific runtime symbols.",
        },
        {
          all: [
            regex(/\breact-dom(?:\/client)?\b/i, "react-dom package"),
            regex(/\bcreateRoot\b/i, "createRoot"),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains the React DOM package and root API.",
        },
        {
          all: [
            regex(/@license\s+React\b/i, "React license banner"),
            regex(/\bcreateRoot\b/i, "createRoot"),
          ],
          confidence: "strong",
          meaning:
            "A fetched JavaScript bundle contains React's license banner and root API.",
        },
      ],
      "script-src": [
        directPath(
          "/react-dom",
          "A public script URL contains the React DOM package name.",
        ),
      ],
    },
  },
];

export function detectProviderTechnologies(
  observations: ProviderObservation[],
): DetectedTechnology[] {
  const found = new Map<string, DetectedTechnology>();

  for (const observation of observations) {
    for (const provider of PROVIDER_REGISTRY) {
      const clauses = provider.signals[observation.signal] ?? [];
      for (const clause of clauses) {
        const matches = clause.all.map((matcher) =>
          matchObservation(observation.value, matcher),
        );
        if (matches.some((match) => match === null)) continue;
        const matched = matches.filter(
          (match): match is MatcherResult => match !== null,
        );
        const evidence: TechnologyEvidence = {
          confidence: clause.confidence,
          details: provider.details?.(observation),
          match: matched.map((match) => match.label).join(" + "),
          meaning: clause.meaning,
          query: observation.query,
          recordType: observation.recordType,
          signal: observation.signal,
          value: evidenceExcerpt(observation.value, matched),
        };
        const existing = found.get(provider.id);
        if (existing) {
          addEvidence(existing, evidence);
        } else {
          found.set(provider.id, {
            category: provider.category,
            description: provider.description,
            evidence: [evidence],
            hasLogin: provider.hasLogin ?? null,
            homepage: provider.homepage,
            id: provider.id,
            name: provider.name,
          });
        }
      }
    }
  }

  return [...found.values()].sort((left, right) =>
    left.name.localeCompare(right.name),
  );
}

export function providerDnsRules(
  signal: Extract<ProviderSignal, "cname" | "mx" | "ns" | "txt">,
): ProviderDnsRule[] {
  return PROVIDER_REGISTRY.flatMap((provider) => {
    const patterns = (provider.signals[signal] ?? []).flatMap((clause) => {
      if (clause.all.length !== 1) return [];
      const matcher = clause.all[0];
      if (
        matcher.type !== "contains" &&
        matcher.type !== "equals" &&
        matcher.type !== "host-suffix"
      ) {
        return [];
      }
      return [matcher.value];
    });
    if (patterns.length === 0) return [];
    return [
      {
        category: provider.category,
        description: provider.description,
        hasLogin: provider.hasLogin,
        homepage: provider.homepage,
        id: provider.id,
        name: provider.name,
        patterns: [...new Set(patterns)],
      },
    ];
  });
}

export function providerRecognizesObservation(
  observation: ProviderObservation,
): boolean {
  return detectProviderTechnologies([observation]).length > 0;
}

type MatcherResult = {
  index: number;
  label: string;
  matchedValue: string;
};

function matchObservation(
  rawValue: string,
  matcher: ProviderMatcher,
): MatcherResult | null {
  const normalized = rawValue.toLowerCase();
  if (matcher.type === "contains") {
    const index = normalized.indexOf(matcher.value.toLowerCase());
    return index < 0
      ? null
      : {
          index,
          label: matcher.label,
          matchedValue: rawValue.slice(index, index + matcher.value.length),
        };
  }
  if (matcher.type === "equals") {
    return normalized.trim() === matcher.value.toLowerCase()
      ? { index: 0, label: matcher.label, matchedValue: rawValue.trim() }
      : null;
  }
  if (matcher.type === "regex") {
    const flags = matcher.regex.flags.replace(/[gy]/g, "");
    const match = rawValue.match(new RegExp(matcher.regex.source, flags));
    return match?.index === undefined
      ? null
      : {
          index: match.index,
          label: matcher.label,
          matchedValue: match[0],
        };
  }
  if (matcher.type === "path-contains") {
    for (const url of urlsIn(rawValue)) {
      const path = `${url.pathname}${url.search}${url.hash}`;
      const index = path.toLowerCase().indexOf(matcher.value.toLowerCase());
      if (index >= 0) {
        return {
          index: rawValue.indexOf(url.toString()),
          label: matcher.label,
          matchedValue: matcher.value,
        };
      }
    }
    return null;
  }

  const expected = matcher.value.toLowerCase().replace(/\.$/, "");
  for (const hostname of hostnamesIn(rawValue)) {
    if (hostname === expected || hostname.endsWith(`.${expected}`)) {
      return {
        index: Math.max(0, normalized.indexOf(hostname)),
        label: matcher.label,
        matchedValue: hostname,
      };
    }
  }
  return null;
}

function hostnamesIn(value: string): string[] {
  const hosts = new Set<string>();
  const trimmed = value.trim().toLowerCase().replace(/\.$/, "");
  if (/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/.test(trimmed)) hosts.add(trimmed);
  for (const url of urlsIn(value)) {
    hosts.add(url.hostname.toLowerCase().replace(/\.$/, ""));
  }
  return [...hosts];
}

function urlsIn(value: string): URL[] {
  const urls: URL[] = [];
  const candidates: string[] = value.match(
    /(?:https?:)?\/\/[a-z0-9.-]+(?::\d+)?(?:\/[^"'`\s<>{}\\]*)?/gi,
  ) ?? [];
  if (/^https?:\/\//i.test(value.trim())) candidates.unshift(value.trim());
  for (const candidate of candidates) {
    try {
      urls.push(
        new URL(candidate.startsWith("//") ? `https:${candidate}` : candidate),
      );
    } catch {
      continue;
    }
  }
  return urls;
}

function evidenceExcerpt(
  value: string,
  matches: MatcherResult[],
): string {
  if (value.length <= 300) return redactPublicIdentifiers(value);
  const firstIndex = Math.min(...matches.map((match) => match.index));
  const start = Math.max(0, firstIndex - 90);
  const end = Math.min(value.length, start + 280);
  return redactPublicIdentifiers(
    `${start > 0 ? "…" : ""}${value.slice(start, end)}${
      end < value.length ? "…" : ""
    }`,
  );
}

function redactPublicIdentifiers(value: string): string {
  return value.replace(/\bphc_[A-Za-z0-9_-]{12,}\b/g, "phc_[redacted]");
}

function addEvidence(
  technology: DetectedTechnology,
  evidence: TechnologyEvidence,
): void {
  const key = [
    evidence.signal,
    evidence.query,
    evidence.match,
    evidence.value,
  ].join("\u0000");
  const duplicate = technology.evidence.some(
    (candidate) =>
      [
        candidate.signal,
        candidate.query,
        candidate.match,
        candidate.value,
      ].join("\u0000") === key,
  );
  if (!duplicate) technology.evidence.push(evidence);
}

function postHogDetails(
  observation: ProviderObservation,
): Record<string, string> {
  const details: Record<string, string> = {};
  const hosts = hostnamesIn(observation.value).filter(
    (hostname) =>
      hostname === "posthog.com" || hostname.endsWith(".posthog.com"),
  );
  if (hosts.length > 0) details["Observed endpoints"] = hosts.join(", ");
  if (/\bcapture_pageview\s*:\s*(?:true|!0|1)\b/i.test(observation.value)) {
    details["Page views"] = "Enabled";
  }
  if (/\bcapture_pageleave\s*:\s*(?:true|!0|1)\b/i.test(observation.value)) {
    details["Page leave"] = "Enabled";
  }
  if (/\bautocapture\s*:\s*(?:true|!0|1)\b/i.test(observation.value)) {
    details.Autocapture = "Enabled";
  }
  const profileMode = observation.value.match(
    /\bperson_profiles\s*:\s*["']([^"']+)["']/i,
  )?.[1];
  if (profileMode) details["Person profiles"] = profileMode;
  const persistence = observation.value.match(
    /\bpersistence\s*:\s*["']([^"']+)["']/i,
  )?.[1];
  if (persistence) details.Persistence = persistence;
  if (/\bphc_[A-Za-z0-9_-]{12,}\b/.test(observation.value)) {
    details["Public project key"] = "Present (redacted)";
  }
  if (/consent/i.test(observation.query)) {
    details["Consent context"] =
      "Initialization was found in a consent-related website bundle";
  }
  return details;
}
