import type { AccountDetectionMethod } from "./types";

export type EnumRule = {
  serviceName: string;
  serviceDomain: string;
  detectionMethod: AccountDetectionMethod;
  probeUrl: string;
  requestMethod: "GET" | "POST";
  requestBody?: string;
  headers?: Record<string, string>;
  existenceSignal: {
    type: "body-contains" | "body-regex" | "status-code";
    value: string;
    invert?: boolean;
  };
  rateLimitSignal?: {
    type: "status-code" | "body-contains";
    value: string;
  };
  timeoutMs?: number;
};

const BROWSER_HEADERS: Record<string, string> = {
  "user-agent":
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  accept: "text/html,application/json,*/*",
  "accept-language": "en-US,en;q=0.9",
};

const JSON_HEADERS: Record<string, string> = {
  ...BROWSER_HEADERS,
  "content-type": "application/json",
};

const FORM_HEADERS: Record<string, string> = {
  ...BROWSER_HEADERS,
  "content-type": "application/x-www-form-urlencoded",
};

// --- Social platforms ---

const TWITTER_RULE: EnumRule = {
  serviceName: "Twitter/X",
  serviceDomain: "twitter.com",
  detectionMethod: "password-reset",
  probeUrl: "https://twitter.com/account/password_reset?email={email}",
  requestMethod: "GET",
  headers: BROWSER_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "We found your account",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const INSTAGRAM_RULE: EnumRule = {
  serviceName: "Instagram",
  serviceDomain: "instagram.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.instagram.com/accounts/password/reset/",
  requestMethod: "POST",
  requestBody: "email_or_username={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "We sent an email",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const TIKTOK_RULE: EnumRule = {
  serviceName: "TikTok",
  serviceDomain: "tiktok.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://www.tiktok.com/api/signup/check",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "email_already_used",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const SNAPCHAT_RULE: EnumRule = {
  serviceName: "Snapchat",
  serviceDomain: "snapchat.com",
  detectionMethod: "password-reset",
  probeUrl: "https://accounts.snapchat.com/accounts/password_reset",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "reset link",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const PINTEREST_RULE: EnumRule = {
  serviceName: "Pinterest",
  serviceDomain: "pinterest.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.pinterest.com/resource/EmailExistsResource/get/",
  requestMethod: "GET",
  headers: BROWSER_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: '"exists":true',
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const REDDIT_RULE: EnumRule = {
  serviceName: "Reddit",
  serviceDomain: "reddit.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://www.reddit.com/api/check_email.json",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: '"email_taken":true',
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const TUMBLR_RULE: EnumRule = {
  serviceName: "Tumblr",
  serviceDomain: "tumblr.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://www.tumblr.com/api/v2/user/validate_email",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: '"valid":false',
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Professional platforms ---

const GITHUB_RULE: EnumRule = {
  serviceName: "GitHub",
  serviceDomain: "github.com",
  detectionMethod: "password-reset",
  probeUrl: "https://github.com/password_reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "Check your email",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const GITLAB_RULE: EnumRule = {
  serviceName: "GitLab",
  serviceDomain: "gitlab.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://gitlab.com/users/sign_up/exists",
  requestMethod: "POST",
  requestBody: "user[email]={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: '"exists":true',
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const STACKOVERFLOW_RULE: EnumRule = {
  serviceName: "Stack Overflow",
  serviceDomain: "stackoverflow.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://stackoverflow.com/users/signup-or-login/email/validate",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already registered",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Communication platforms ---

const DISCORD_RULE: EnumRule = {
  serviceName: "Discord",
  serviceDomain: "discord.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://discord.com/api/v9/auth/register",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "EMAIL_ALREADY_REGISTERED",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const TELEGRAM_RULE: EnumRule = {
  serviceName: "Telegram",
  serviceDomain: "telegram.org",
  detectionMethod: "signup-flow",
  probeUrl: "https://my.telegram.org/auth/send_password",
  requestMethod: "POST",
  requestBody: "phone={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "random_hash",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const SKYPE_RULE: EnumRule = {
  serviceName: "Skype",
  serviceDomain: "skype.com",
  detectionMethod: "login-flow",
  probeUrl: "https://login.skype.com/login",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "password",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Email providers ---

const PROTONMAIL_RULE: EnumRule = {
  serviceName: "ProtonMail",
  serviceDomain: "proton.me",
  detectionMethod: "signup-flow",
  probeUrl: "https://account.proton.me/api/core/v4/users/available",
  requestMethod: "GET",
  headers: BROWSER_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already used",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Marketplace & payments ---

const EBAY_RULE: EnumRule = {
  serviceName: "eBay",
  serviceDomain: "ebay.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://www.ebay.com/signin/srv/identity",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "account exists",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const PAYPAL_RULE: EnumRule = {
  serviceName: "PayPal",
  serviceDomain: "paypal.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.paypal.com/authflow/password-recovery",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "We've sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const VENMO_RULE: EnumRule = {
  serviceName: "Venmo",
  serviceDomain: "venmo.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://venmo.com/api/v5/users",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Developer platforms ---

const NPM_RULE: EnumRule = {
  serviceName: "npm",
  serviceDomain: "npmjs.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://www.npmjs.com/signup",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const DOCKERHUB_RULE: EnumRule = {
  serviceName: "Docker Hub",
  serviceDomain: "hub.docker.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://hub.docker.com/v2/users/",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const VERCEL_RULE: EnumRule = {
  serviceName: "Vercel",
  serviceDomain: "vercel.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://vercel.com/api/signup",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const HEROKU_RULE: EnumRule = {
  serviceName: "Heroku",
  serviceDomain: "heroku.com",
  detectionMethod: "password-reset",
  probeUrl: "https://id.heroku.com/account/password/reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Media platforms ---

const SPOTIFY_RULE: EnumRule = {
  serviceName: "Spotify",
  serviceDomain: "spotify.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.spotify.com/api/password-reset/v1/send",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const SOUNDCLOUD_RULE: EnumRule = {
  serviceName: "SoundCloud",
  serviceDomain: "soundcloud.com",
  detectionMethod: "password-reset",
  probeUrl: "https://soundcloud.com/password-reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const TWITCH_RULE: EnumRule = {
  serviceName: "Twitch",
  serviceDomain: "twitch.tv",
  detectionMethod: "signup-flow",
  probeUrl: "https://passport.twitch.tv/register",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "EMAIL_IN_USE",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const IMGUR_RULE: EnumRule = {
  serviceName: "Imgur",
  serviceDomain: "imgur.com",
  detectionMethod: "password-reset",
  probeUrl: "https://imgur.com/signin/forgotpassword",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const FLICKR_RULE: EnumRule = {
  serviceName: "Flickr",
  serviceDomain: "flickr.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.flickr.com/forgot_password.gne",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Productivity platforms ---

const NOTION_RULE: EnumRule = {
  serviceName: "Notion",
  serviceDomain: "notion.so",
  detectionMethod: "signup-flow",
  probeUrl: "https://www.notion.so/api/v3/sendTemporaryPassword",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "success",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const TRELLO_RULE: EnumRule = {
  serviceName: "Trello",
  serviceDomain: "trello.com",
  detectionMethod: "password-reset",
  probeUrl: "https://trello.com/1/passwordReset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const ASANA_RULE: EnumRule = {
  serviceName: "Asana",
  serviceDomain: "asana.com",
  detectionMethod: "password-reset",
  probeUrl: "https://asana.com/-/password_reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const FIGMA_RULE: EnumRule = {
  serviceName: "Figma",
  serviceDomain: "figma.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.figma.com/api/users/password_reset",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Gaming platforms ---

const STEAM_RULE: EnumRule = {
  serviceName: "Steam",
  serviceDomain: "steampowered.com",
  detectionMethod: "password-reset",
  probeUrl: "https://store.steampowered.com/account/lostpassword",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const EPIC_GAMES_RULE: EnumRule = {
  serviceName: "Epic Games",
  serviceDomain: "epicgames.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.epicgames.com/password-reset",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const ROBLOX_RULE: EnumRule = {
  serviceName: "Roblox",
  serviceDomain: "roblox.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.roblox.com/login/forgot-password",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

// --- Other platforms ---

const DUOLINGO_RULE: EnumRule = {
  serviceName: "Duolingo",
  serviceDomain: "duolingo.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.duolingo.com/api/1/password_reset",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const STRAVA_RULE: EnumRule = {
  serviceName: "Strava",
  serviceDomain: "strava.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.strava.com/session/forgot_password",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const GOODREADS_RULE: EnumRule = {
  serviceName: "Goodreads",
  serviceDomain: "goodreads.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.goodreads.com/apipermissions/forgot_password",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const ABOUTME_RULE: EnumRule = {
  serviceName: "About.me",
  serviceDomain: "about.me",
  detectionMethod: "signup-flow",
  probeUrl: "https://about.me/api/v1/users/exists",
  requestMethod: "GET",
  headers: BROWSER_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: '"exists":true',
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const ETSY_RULE: EnumRule = {
  serviceName: "Etsy",
  serviceDomain: "etsy.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.etsy.com/account/password-reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const DROPBOX_RULE: EnumRule = {
  serviceName: "Dropbox",
  serviceDomain: "dropbox.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.dropbox.com/forgot",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const FOURSQUARE_RULE: EnumRule = {
  serviceName: "Foursquare",
  serviceDomain: "foursquare.com",
  detectionMethod: "password-reset",
  probeUrl: "https://foursquare.com/password/reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const CHESS_COM_RULE: EnumRule = {
  serviceName: "Chess.com",
  serviceDomain: "chess.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.chess.com/password_reset",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const SUBSTACK_RULE: EnumRule = {
  serviceName: "Substack",
  serviceDomain: "substack.com",
  detectionMethod: "signup-flow",
  probeUrl: "https://substack.com/api/v1/signup",
  requestMethod: "POST",
  requestBody: JSON.stringify({ email: "{email}" }),
  headers: JSON_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "already",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const FITBIT_RULE: EnumRule = {
  serviceName: "Fitbit",
  serviceDomain: "fitbit.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.fitbit.com/forgotpassword",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

const MYFITNESSPAL_RULE: EnumRule = {
  serviceName: "MyFitnessPal",
  serviceDomain: "myfitnesspal.com",
  detectionMethod: "password-reset",
  probeUrl: "https://www.myfitnesspal.com/account/forgot_password",
  requestMethod: "POST",
  requestBody: "email={email}",
  headers: FORM_HEADERS,
  existenceSignal: {
    type: "body-contains",
    value: "sent",
  },
  rateLimitSignal: { type: "status-code", value: "429" },
};

export const ENUM_RULES: readonly EnumRule[] = [
  TWITTER_RULE,
  INSTAGRAM_RULE,
  TIKTOK_RULE,
  SNAPCHAT_RULE,
  PINTEREST_RULE,
  REDDIT_RULE,
  TUMBLR_RULE,
  GITHUB_RULE,
  GITLAB_RULE,
  STACKOVERFLOW_RULE,
  DISCORD_RULE,
  TELEGRAM_RULE,
  SKYPE_RULE,
  PROTONMAIL_RULE,
  EBAY_RULE,
  PAYPAL_RULE,
  VENMO_RULE,
  NPM_RULE,
  DOCKERHUB_RULE,
  VERCEL_RULE,
  HEROKU_RULE,
  SPOTIFY_RULE,
  SOUNDCLOUD_RULE,
  TWITCH_RULE,
  IMGUR_RULE,
  FLICKR_RULE,
  NOTION_RULE,
  TRELLO_RULE,
  ASANA_RULE,
  FIGMA_RULE,
  STEAM_RULE,
  EPIC_GAMES_RULE,
  ROBLOX_RULE,
  DUOLINGO_RULE,
  STRAVA_RULE,
  GOODREADS_RULE,
  ABOUTME_RULE,
  ETSY_RULE,
  DROPBOX_RULE,
  FOURSQUARE_RULE,
  CHESS_COM_RULE,
  SUBSTACK_RULE,
  FITBIT_RULE,
  MYFITNESSPAL_RULE,
];

export function substituteEmail(template: string, email: string): string {
  return template.replace(/\{email\}/g, encodeURIComponent(email));
}

export function matchExistenceSignal(
  body: string,
  statusCode: number,
  rule: EnumRule,
): boolean {
  const { type, value, invert } = rule.existenceSignal;
  let matched = false;

  if (type === "status-code") {
    matched = statusCode === Number(value);
  } else if (type === "body-contains") {
    matched = body.toLowerCase().includes(value.toLowerCase());
  } else if (type === "body-regex") {
    matched = new RegExp(value, "i").test(body);
  }

  return invert ? !matched : matched;
}

export function isRateLimited(
  body: string,
  statusCode: number,
  rule: EnumRule,
): boolean {
  if (!rule.rateLimitSignal) return false;
  const { type, value } = rule.rateLimitSignal;
  if (type === "status-code") {
    return statusCode === Number(value);
  }
  return body.toLowerCase().includes(value.toLowerCase());
}
