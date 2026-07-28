import type {
  Confidence,
  DetectedTechnology,
  TechnologyCategory,
  TechnologyEvidence,
} from "./types";
import { providerDnsRules } from "./provider-registry";

export type FingerprintRule = {
  category: TechnologyCategory;
  description?: string;
  hasLogin?: boolean;
  homepage?: string;
  id: string;
  name: string;
  patterns: string[];
};

export type CoOccurrenceRule = {
  category: TechnologyCategory;
  confidence: "indicative";
  inferredName: string;
  inferredTechnologyId: string;
  meaning: string;
  triggerTechnologyId: string;
};

export const CO_OCCURRENCE_RULES: CoOccurrenceRule[] = [
  {
    category: "CRM & marketing",
    confidence: "indicative",
    inferredName: "Ecommerce lifecycle marketing",
    inferredTechnologyId: "inferred-ecommerce-lifecycle-marketing",
    meaning:
      "Shopify commonly participates in a broader lifecycle-marketing stack; this is an inference, not a claim that a specific ESP is installed.",
    triggerTechnologyId: "shopify",
  },
  {
    category: "Cloud & infrastructure",
    confidence: "indicative",
    inferredName: "Serverless application infrastructure",
    inferredTechnologyId: "inferred-serverless-infrastructure",
    meaning:
      "A Next.js deployment commonly uses serverless or edge functions when paired with managed hosting.",
    triggerTechnologyId: "next-js-bundle",
  },
  {
    category: "Cloud & infrastructure",
    confidence: "indicative",
    inferredName: "Broader AWS footprint",
    inferredTechnologyId: "inferred-aws-footprint",
    meaning:
      "CloudFront is frequently combined with other AWS services; no specific unobserved service is asserted.",
    triggerTechnologyId: "aws-cloudfront",
  },
  {
    category: "Web framework",
    confidence: "indicative",
    inferredName: "PHP application stack",
    inferredTechnologyId: "inferred-php-stack",
    meaning:
      "WordPress normally runs on PHP and a relational database, but the database product is not observable from this signal.",
    triggerTechnologyId: "wordpress",
  },
  {
    category: "Web framework",
    confidence: "indicative",
    inferredName: "JavaScript build pipeline",
    inferredTechnologyId: "inferred-js-build-pipeline",
    meaning:
      "A React frontend normally uses a bundler or compiler; the specific build tool remains unknown unless separately fingerprinted.",
    triggerTechnologyId: "react",
  },
  {
    category: "Authentication",
    confidence: "indicative",
    inferredName: "Microsoft identity ecosystem",
    inferredTechnologyId: "inferred-microsoft-identity",
    meaning:
      "Microsoft 365 commonly uses Microsoft Entra ID for identity, but this scan did not directly authenticate or query the tenant.",
    triggerTechnologyId: "microsoft-365",
  },
  {
    category: "Cloud & infrastructure",
    confidence: "indicative",
    inferredName: "Google organizational ecosystem",
    inferredTechnologyId: "inferred-google-ecosystem",
    meaning:
      "Google Workspace indicates an organizational Google tenant; it does not prove Google Cloud workloads.",
    triggerTechnologyId: "google-workspace",
  },
  {
    category: "Subscriptions",
    confidence: "indicative",
    inferredName: "Online billing infrastructure",
    inferredTechnologyId: "inferred-online-billing",
    meaning:
      "Stripe indicates online payment infrastructure; subscription billing is possible but not assumed as confirmed.",
    triggerTechnologyId: "stripe",
  },
  {
    category: "CRM & marketing",
    confidence: "indicative",
    inferredName: "Marketing automation operation",
    inferredTechnologyId: "inferred-marketing-automation",
    meaning:
      "HubSpot is evidence of a managed marketing or CRM operation.",
    triggerTechnologyId: "hubspot",
  },
];

const r = (
  id: string,
  name: string,
  category: TechnologyCategory,
  patterns: string[],
  options: Pick<FingerprintRule, "description" | "hasLogin" | "homepage"> = {},
): FingerprintRule => ({ id, name, category, patterns, ...options });

export const MX_RULES: FingerprintRule[] = [
  r("microsoft-365", "Microsoft 365", "Email hosting", [
    "protection.outlook.com",
    "outlook.com",
    "live.com",
  ], { hasLogin: true, homepage: "https://www.microsoft.com/microsoft-365" }),
  r("google-workspace", "Google Workspace", "Email hosting", [
    "aspmx.l.google.com",
    "google.com",
    "googlemail.com",
    "ghs.google.com",
  ], { hasLogin: true, homepage: "https://workspace.google.com/" }),
  r("zoho-mail", "Zoho Mail", "Email hosting", [
    "zoho.com",
    "zoho.eu",
    "zoho.in",
    "zohomail.com",
    "zohomail.in",
    "zohomail.eu",
  ], { hasLogin: true, homepage: "https://www.zoho.com/mail/" }),
  r("proton-mail", "Proton Mail", "Email hosting", [
    "protonmail.com",
    "proton.me",
    "protonmail.ch",
  ], { hasLogin: true, homepage: "https://proton.me/mail" }),
  r("fastmail", "Fastmail", "Email hosting", ["messagingengine.com"], {
    hasLogin: true,
    homepage: "https://www.fastmail.com/",
  }),
  r("tencent-email", "Tencent Enterprise Email", "Email hosting", ["mail.qq.com"]),
  r("netease-email", "NetEase Enterprise Email", "Email hosting", ["163.com"]),
  r("alibaba-email", "Alibaba Enterprise Email", "Email hosting", [
    "qiye.aliyun.com",
    "mxhichina.com",
  ]),
  r("lark", "ByteDance Feishu / Lark", "Collaboration", ["feishu.cn"]),
  r("rackspace-email", "Rackspace Email", "Email hosting", ["emailsrvr.com"]),
  r("ovh-email", "OVH Email", "Email hosting", ["mx.ovh.com", "ovh.net"]),
  r("ionos-email", "IONOS Email", "Email hosting", [
    "ionos.com",
    "kundenserver.de",
    "perfora.net",
    "1and1.com",
    "1and1.fr",
  ]),
  r("strato-email", "Strato Email", "Email hosting", ["strato.de", "strato.com"]),
  r("godaddy-email", "GoDaddy Email", "Email hosting", ["secureserver.net"]),
  r("namecheap-email", "Namecheap Private Email", "Email hosting", ["privateemail.com"]),
  r("open-xchange", "Open-Xchange / HostedEmail", "Email hosting", ["hostedemail.com"]),
  r("cloudflare-email-routing", "Cloudflare Email Routing", "Email hosting", [
    "mailchannels.net",
    "mx.cloudflare.net",
  ]),
  r("proofpoint", "Proofpoint", "Email security", ["ppe-hosted.com", "proofpoint.com"]),
  r("mimecast", "Mimecast", "Email security", ["mimecast.com"]),
  r("barracuda", "Barracuda", "Email security", ["barracudanetworks.com"]),
  r("intermedia", "Intermedia Exchange", "Email hosting", ["intermedia.net"]),
  r("titan-email", "Titan Email", "Email hosting", ["titan.email"]),
  r("gandi-email", "Gandi Email", "Email hosting", ["gandi.net"]),
  r("one-email", "One.com Email", "Email hosting", ["one.com"]),
  r("aruba-email", "Aruba Email", "Email hosting", ["aruba.it"]),
  r("t-online", "T-Online", "Email hosting", ["t-online.de"]),
  r("orange-email", "Orange", "Email hosting", ["orange.fr", "wanadoo.fr"]),
  r("free-email", "Free.fr", "Email hosting", ["free.fr"]),
  r("sfr-email", "SFR", "Email hosting", ["sfr.fr"]),
  r("laposte-email", "LaPoste", "Email hosting", ["laposte.net"]),
  r("bluehost-email", "Bluehost Email", "Email hosting", ["bluehost.com"]),
  r("hostgator-email", "HostGator Email", "Email hosting", ["websitewelcome.com"]),
  r("hostmonster-email", "HostMonster Email", "Email hosting", ["hostmonster.com"]),
  r("arcor-email", "Arcor Email", "Email hosting", ["arcor.de"]),
  r("alice-email", "Alice Email", "Email hosting", ["alice.it"]),
  r("tin-email", "Tin.it Email", "Email hosting", ["tin.it"]),
  r("libero-email", "Libero Email", "Email hosting", ["libero.it"]),
  r("registeredsite-email", "Registeredsite Email", "Email hosting", ["registeredsite.com"]),
  r("cloudus-email", "Cloudus Email", "Email hosting", ["cloudus.oxcs.net"]),
  r("livemail-uk", "LiveMail UK", "Email hosting", ["livemail.co.uk"]),
  r("flexmail", "Flexmail", "Email hosting", ["flexmail.eu"]),
  r("dandomain", "DanDomain", "Email hosting", ["dandomain.dk"]),
  r("iai-email", "IAI Email", "Email hosting", ["iai-sa.com"]),
  r("ccvshop", "CCVShop", "Ecommerce", ["ccvshop.eu"]),
  r("webhosting-ireland", "WebHostingIreland", "Email hosting", ["webhostingireland.ie"]),
  r("ukraine-hosting", "Ukraine Hosting", "Email hosting", ["ukraine.com.ua"]),
  r("mirohost", "MiroHost", "Email hosting", ["mirohost.net"]),
  r("websupport", "WebSupport", "Email hosting", ["websupport.sk"]),
  r("superhosting", "SuperHosting", "Email hosting", ["superhosting.bg"]),
  r("aitec", "Aitec", "Email hosting", ["aitec.it"]),
  r("ka-server", "KA Server", "Email hosting", ["kasserver.com"]),
  r("simply-email", "Simply Email", "Email hosting", ["simply.com"]),
  r("hostby", "HostBy", "Email hosting", ["hostby.eu"]),
  r("specter-email", "Specter Email", "Email hosting", ["specter.se"]),
  r("synotio-email", "Synotio Email", "Email hosting", ["synotio.se"]),
  r("reclaimit-email", "Reclaimit Email", "Email hosting", ["reclaimit.com"]),
  r("init3-email", "Init3 Email", "Email hosting", ["init3.nl"]),
  r("lexi-email", "Lexi Email", "Email hosting", ["lexi.net"]),
  r("nsource-email", "NSource Email", "Email hosting", ["nsource.com"]),
  r("newsletter2go", "Newsletter2Go", "CRM & marketing", ["nl2go.com"]),
  r("autospf", "AutoSPF", "Email security", ["autospf.email"]),
  r("vaimo", "Vaimo", "Ecommerce", ["vaimo.net"]),
  r("surftown-email", "SurfTown Email", "Email hosting", ["surf-town.net"]),
  r("tigertech-email", "TigerTech Email", "Email hosting", ["tigertech.net"]),
  r("ispgateway-email", "ISPGateway Email", "Email hosting", ["ispgateway.de"]),
  r("sollertis-email", "Sollertis Email", "Email hosting", ["sollertis.fi"]),
  r("shopify", "Shopify", "Ecommerce", ["myshopify.com"]),
  r("bigcommerce", "BigCommerce", "Ecommerce", ["bigcommerce.com"]),
];

export const NS_RULES: FingerprintRule[] = [
  r("cloudflare", "Cloudflare", "Cloud & infrastructure", ["cloudflare.com"]),
  r("aws-route-53", "Amazon Route 53", "Cloud & infrastructure", [
    "awsdns-",
  ]),
  r("google-cloud-dns", "Google Cloud DNS", "Cloud & infrastructure", [
    "googledomains.com",
    "google.com",
  ]),
  r("azure-dns", "Azure DNS", "Cloud & infrastructure", ["azure-dns.com", "azure-dns.net", "azure-dns.org", "azure-dns.info"]),
  r("akamai-edge-dns", "Akamai Edge DNS", "Cloud & infrastructure", ["akam.net", "akamai.net"]),
  r("ns1", "IBM NS1 Connect", "Cloud & infrastructure", ["nsone.net"]),
  r("dns-made-easy", "DNS Made Easy", "Cloud & infrastructure", ["dnsmadeeasy.com"]),
  r("ultradns", "UltraDNS", "Cloud & infrastructure", ["ultradns.com", "ultradns.net"]),
  r("digitalocean", "DigitalOcean", "Cloud & infrastructure", ["digitalocean.com"]),
  r("godaddy-dns", "GoDaddy DNS", "Cloud & infrastructure", ["domaincontrol.com"]),
  r("namecheap-dns", "Namecheap DNS", "Cloud & infrastructure", ["registrar-servers.com"]),
  r("gandi-dns", "Gandi DNS", "Cloud & infrastructure", ["gandi.net"]),
  r("ovh-dns", "OVH DNS", "Cloud & infrastructure", ["ovh.net"]),
  r("hetzner-dns", "Hetzner DNS", "Cloud & infrastructure", ["hetzner.com"]),
  r("vercel-dns", "Vercel DNS", "Hosting", ["vercel-dns.com"]),
  r("netlify-dns", "Netlify DNS", "Hosting", ["netlify.com"]),
  r("dnsimple", "DNSimple", "Cloud & infrastructure", ["dnsimple.com"]),
  r("squarespace-dns", "Squarespace", "Hosting", ["squarespacedns.com"]),
  r("wix-dns", "Wix", "Hosting", ["wixdns.net"]),
  ...providerDnsRules("ns"),
];

export const CAA_RULES: FingerprintRule[] = [
  r("lets-encrypt", "Let's Encrypt", "Certificate authority", ["letsencrypt.org"]),
  r("google-trust-services", "Google Trust Services", "Certificate authority", ["pki.goog"]),
  r("digicert", "DigiCert", "Certificate authority", ["digicert.com"]),
  r("globalsign", "GlobalSign", "Certificate authority", ["globalsign.com"]),
  r("sectigo", "Sectigo", "Certificate authority", ["sectigo.com", "comodoca.com"]),
  r("amazon-trust-services", "Amazon Trust Services", "Certificate authority", [
    "amazon.com",
    "amazontrust.com",
    "awstrust.com",
    "amazonaws.com",
  ]),
  r("godaddy-ca", "GoDaddy Certificate Authority", "Certificate authority", ["godaddy.com"]),
  r("entrust", "Entrust", "Certificate authority", ["entrust.net"]),
  r("zerossl", "ZeroSSL", "Certificate authority", ["zerossl.com"]),
  r("ssl-com", "SSL.com", "Certificate authority", ["ssl.com"]),
  r("buypass", "Buypass", "Certificate authority", ["buypass.com"]),
];

export const TXT_RULES: FingerprintRule[] = [
  r("google-search-console", "Google Search Console", "Search & webmaster", ["google-site-verification="]),
  r("microsoft-365", "Microsoft 365", "Productivity suite", ["MS=ms"], { hasLogin: true }),
  r("bing-webmaster", "Bing Webmaster Tools", "Search & webmaster", ["msvalidate.01="]),
  r("yandex-webmaster", "Yandex Webmaster", "Search & webmaster", ["yandex-verification="]),
  r("baidu-webmaster", "Baidu Webmaster", "Search & webmaster", ["baidu-site-verification="]),
  r("naver-webmaster", "Naver Webmaster", "Search & webmaster", ["naver-site-verification="]),
  r("facebook-business", "Facebook Business", "Social media", ["facebook-domain-verification="]),
  r("pinterest", "Pinterest", "Social media", ["pinterest-site-verification=", "p:domain_verify="]),
  r("linkedin", "LinkedIn", "Social media", ["linkedin-site-verification="]),
  r("twitter-x", "Twitter / X", "Social media", ["twitter-site-verification="]),
  r("tiktok", "TikTok", "Social media", ["tiktok-site-verification="]),
  r("instagram", "Instagram", "Social media", ["instagram-site-verification="]),
  r("shopify", "Shopify", "Ecommerce", ["shopify-verification=", "shopify-verification-code="]),
  r("bigcommerce", "BigCommerce", "Ecommerce", ["bigcommerce-verification="]),
  r("stripe", "Stripe", "Payments", ["stripe-verification="], { hasLogin: true }),
  r("hubspot", "HubSpot", "CRM & marketing", ["hubspot-verification=", "hubspot-verification-code="], { hasLogin: true }),
  r("salesforce", "Salesforce", "CRM & marketing", ["salesforce-verification=", "salesforce-domain-verification="], { hasLogin: true }),
  r("klaviyo", "Klaviyo", "CRM & marketing", ["klaviyo-site-verification="], { hasLogin: true }),
  r("mailchimp", "Mailchimp", "CRM & marketing", ["mailchimp-verification="], { hasLogin: true }),
  r("atlassian", "Atlassian", "Collaboration", ["atlassian-domain-verification="], { hasLogin: true }),
  r("slack", "Slack", "Collaboration", ["slack-domain-verification="], { hasLogin: true }),
  r("notion", "Notion", "Collaboration", ["notion-domain-verification="], { hasLogin: true }),
  r("trello", "Trello", "Collaboration", ["trello-domain-verification="], { hasLogin: true }),
  r("asana", "Asana", "Collaboration", ["asana-verification="], { hasLogin: true }),
  r("monday", "Monday.com", "Collaboration", ["monday-verification="], { hasLogin: true }),
  r("clickup", "ClickUp", "Collaboration", ["clickup-verification="], { hasLogin: true }),
  r("airtable", "Airtable", "Collaboration", ["airtable-verification="], { hasLogin: true }),
  r("github-pages", "GitHub Pages", "Hosting", ["github-pages-verification="]),
  r("vercel", "Vercel", "Hosting", ["vercel-verification=", "now-verification="]),
  r("netlify", "Netlify", "Hosting", ["netlify-verification="]),
  r("heroku", "Heroku", "Hosting", ["heroku-verification="]),
  r("replit", "Replit", "Hosting", ["replit-verification="]),
  r("codepen", "CodePen", "Hosting", ["codepen-verification="]),
  r("hotjar", "Hotjar", "Analytics", ["hotjar-verification="]),
  r("fullstory", "FullStory", "Analytics", ["fullstory-verification="]),
  r("amplitude", "Amplitude", "Analytics", ["amplitude-verification="]),
  r("mixpanel", "Mixpanel", "Analytics", ["mixpanel-verification="]),
  r("segment", "Segment", "Analytics", ["segment-verification="]),
  r("sentry", "Sentry", "Error tracking", ["sentry-verification=", "sentry-domain-verification="]),
  r("datadog", "Datadog", "Monitoring", ["datadog-verification=", "datadog-site-verification="]),
  r("new-relic", "New Relic", "Monitoring", ["newrelic-verification="]),
  r("bugsnag", "Bugsnag", "Error tracking", ["bugsnag-verification="]),
  r("logrocket", "LogRocket", "Analytics", ["logrocket-verification="]),
  r("auth0", "Auth0", "Authentication", ["auth0-verification="], { hasLogin: true }),
  r("okta", "Okta", "Authentication", ["okta-verification="], { hasLogin: true }),
  r("onelogin", "OneLogin", "Authentication", ["onelogin-verification="], { hasLogin: true }),
  r("azure-ad", "Azure AD", "Authentication", ["azure-ad-verification="], { hasLogin: true }),
  r("clerk", "Clerk", "Authentication", ["clerk-verification="], { hasLogin: true }),
  r("workos", "WorkOS", "Authentication", ["workos-verification="], { hasLogin: true }),
  r("braintree", "Braintree", "Payments", ["braintree-verification="]),
  r("docusign", "DocuSign", "eSignature", ["docusign-verification=", "docusign="], { hasLogin: true }),
  r("adobe-sign", "Adobe Sign", "eSignature", ["adobe-sign-verification="], { hasLogin: true }),
  r("dropbox-sign", "Dropbox Sign", "eSignature", ["hellosign-verification="], { hasLogin: true }),
  r("apple-developer", "Apple Developer", "Cloud & infrastructure", ["apple-domain-verification="]),
  r("apple-pay", "Apple Pay Merchant", "Payments", ["apple-merchant-domain-verification="]),
  r("zoom", "Zoom", "Video", ["zoom_verify_"], { hasLogin: true }),
  r("webflow", "Webflow", "Hosting", ["webflow-site-verification="]),
  r("wix", "Wix", "Hosting", ["wix-verification="]),
  r("canva", "Canva", "Design", ["canva-site-verification="], { hasLogin: true }),
  r("cloudflare", "Cloudflare", "Cloud & infrastructure", ["cloudflare-verification="]),
  r("digitalocean", "DigitalOcean", "Cloud & infrastructure", ["digitalocean-verification="]),
  r("firebase", "Firebase", "Cloud & infrastructure", ["firebase-verification="]),
  r("supabase", "Supabase", "Cloud & infrastructure", ["supabase-verification="]),
  r("planetscale", "PlanetScale", "Cloud & infrastructure", ["planetscale-verification="]),
  r("mongodb-atlas", "MongoDB Atlas", "Cloud & infrastructure", ["mongodb-verification="]),
  r("greenhouse", "Greenhouse", "HR & recruiting", ["greenhouse-verification="], { hasLogin: true }),
  r("lever", "Lever", "HR & recruiting", ["lever-verification="], { hasLogin: true }),
  r("statuspage", "Statuspage", "Status page", ["statuspage-verification="]),
  r("mailgun", "Mailgun", "Email delivery", ["mailgun-verification="]),
  r("postmark", "Postmark", "Email delivery", ["postmark-verification="]),
  r("resend", "Resend", "Email delivery", ["resend-verification="]),
  r("calendly", "Calendly", "Scheduling", ["calendly-verification="], { hasLogin: true }),
  r("typeform", "Typeform", "Forms", ["typeform-verification="], { hasLogin: true }),
  r("intercom", "Intercom", "Helpdesk", ["intercom-verification=", "intercom-code="], { hasLogin: true }),
  r("zendesk", "Zendesk", "Helpdesk", ["zendesk-verification=", "zendesk-verification-code="], { hasLogin: true }),
  r("freshdesk", "Freshdesk", "Helpdesk", ["freshdesk-verification="], { hasLogin: true }),
  r("help-scout", "Help Scout", "Helpdesk", ["helpscout-verification="], { hasLogin: true }),
  r("dropbox", "Dropbox", "File storage", ["dropbox-domain-verification="], { hasLogin: true }),
  r("box", "Box", "File storage", ["box-verification="], { hasLogin: true }),
  ...providerDnsRules("txt"),
];

export const CNAME_RULES: FingerprintRule[] = [
  r("zendesk", "Zendesk", "Helpdesk", ["zendesk.com"]),
  r("shopify", "Shopify", "Ecommerce", ["shopify.com", "myshopify.com"]),
  r("bigcommerce", "BigCommerce", "Ecommerce", ["bigcommerce.com"]),
  r("heroku", "Heroku", "Hosting", ["herokuapp.com", "herokussl.com"]),
  r("netlify", "Netlify", "Hosting", ["netlify.app", "netlify.com"]),
  r("vercel", "Vercel", "Hosting", ["vercel.app"]),
  r("github-pages", "GitHub Pages", "Hosting", ["github.io"]),
  r("gitlab-pages", "GitLab Pages", "Hosting", ["gitlab.io"]),
  r("notion", "Notion", "Collaboration", ["notion.so", "notion.site"]),
  r("statuspage", "Statuspage", "Status page", ["statuspage.io"]),
  r("atlassian", "Atlassian", "Collaboration", ["atlassian.com", "atlassian.net"]),
  r("freshdesk", "Freshdesk", "Helpdesk", ["freshdesk.com"]),
  r("freshservice", "Freshservice", "Helpdesk", ["freshservice.com"]),
  r("intercom", "Intercom", "Helpdesk", ["intercom.io"]),
  r("help-scout", "Help Scout", "Helpdesk", ["helpscoutdocs.com"]),
  r("discourse", "Discourse", "Community", ["discourse.org", "discourse.group"]),
  r("thinkific", "Thinkific", "Education", ["thinkific.com"]),
  r("teachable", "Teachable", "Education", ["teachable.com"]),
  r("kajabi", "Kajabi", "Education", ["kajabi.com"]),
  r("microsoft-365", "Microsoft 365", "Email hosting", ["outlook.com"]),
  r("google-workspace", "Google Workspace", "Email hosting", [
    "ghs.google.com",
    "googlehosted.com",
  ]),
  r("cloudflare", "Cloudflare", "CDN", ["cloudflare.net", "cdn.cloudflare.net"]),
  r("fastly", "Fastly", "CDN", ["fastly.net"]),
  r("aws-cloudfront", "Amazon CloudFront", "CDN", ["cloudfront.net"]),
  r("akamai", "Akamai", "CDN", ["akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net"]),
  r("squarespace", "Squarespace", "Hosting", ["squarespace.com"]),
  r("webflow", "Webflow", "Hosting", ["webflow.io"]),
  r("cargo", "Cargo", "Hosting", ["cargo.site", "cargocollective.com"]),
  r("klaviyo", "Klaviyo", "CRM & marketing", ["klaviyo.com", "klaviyomail.com"]),
  r("mailchimp", "Mailchimp", "CRM & marketing", ["mailchimp.com"]),
  r("hubspot", "HubSpot", "CRM & marketing", ["hubspot.com", "hs-sites.com"]),
  r("salesforce", "Salesforce", "CRM & marketing", ["salesforce.com"]),
  r("typeform", "Typeform", "Forms", ["typeform.com"]),
  r("calendly", "Calendly", "Scheduling", ["calendly.com"]),
  r("loom", "Loom", "Video", ["loom.com"]),
  r("miro", "Miro", "Collaboration", ["miro.com"]),
  r("figma", "Figma", "Design", ["figma.com"]),
  r("airtable", "Airtable", "Collaboration", ["airtable.com"]),
  r("greenhouse", "Greenhouse", "HR & recruiting", ["greenhouse.io"]),
  r("lever", "Lever", "HR & recruiting", ["lever.co"]),
  r("workable", "Workable", "HR & recruiting", ["workable.com"]),
  r("bamboohr", "BambooHR", "HR & recruiting", ["bamboohr.com"]),
  r("gusto", "Gusto", "HR & recruiting", ["gusto.com"]),
  r("stripe", "Stripe", "Payments", ["stripe.com"]),
  r("recharge", "Recharge", "Subscriptions", ["rechargeapps.com"]),
  r("sendgrid", "Twilio SendGrid", "Email delivery", ["sendgrid.net"]),
  r("mailgun", "Mailgun", "Email delivery", ["mailgun.org"]),
  r("elastic-email", "Elastic Email", "Email delivery", ["elasticemail.com"]),
  r("brevo", "Brevo", "CRM & marketing", ["sendinblue.com", "brevo.com"]),
  r("postmark", "Postmark", "Email delivery", ["postmarkapp.com"]),
  r("wp-engine", "WP Engine", "Hosting", ["wpengine.com"]),
  r("fly-io", "Fly.io", "Hosting", ["fly.dev", "fly.io"]),
  r("render", "Render", "Hosting", ["render.com", "onrender.com"]),
  r("railway", "Railway", "Hosting", ["railway.app"]),
  r("bunny-cdn", "Bunny CDN", "CDN", ["bunny.net"]),
  r("keycdn", "KeyCDN", "CDN", ["keycdn.com"]),
  r("stackpath", "StackPath", "CDN", ["stackpathcdn.com"]),
  r("algolia", "Algolia", "Search", ["algolia.net", "algolia.io"]),
  r("bing-webmaster", "Bing Webmaster Tools", "Search", ["bing.com"]),
  r("google-search", "Google Search", "Search", ["search.google.com"]),
  r("elastic", "Elastic", "Search", ["elastic.co"]),
  r("meilisearch", "Meilisearch", "Search", ["meilisearch.com"]),
  r("typesense", "Typesense", "Search", ["typesense.org"]),
  r("sentry", "Sentry", "Error tracking", ["sentry.io", "sentry-next.io"]),
  r("datadog", "Datadog", "Monitoring", ["datadog.com", "datadoghq.com"]),
  r("new-relic", "New Relic", "Monitoring", ["newrelic.com"]),
  r("pingdom", "Pingdom", "Monitoring", ["pingdom.com"]),
  r("uptimerobot", "UptimeRobot", "Monitoring", ["uptimerobot.com"]),
  r("instatus", "Instatus", "Status page", ["instatus.com"]),
  r("cachet", "Cachet", "Status page", ["cachet.io"]),
  r("tumblr", "Tumblr", "Blog", ["tumblr.com"]),
  r("medium", "Medium", "Blog", ["medium.com"]),
  r("substack", "Substack", "Blog", ["substack.com"]),
  r("ghost", "Ghost", "Blog", ["ghost.io"]),
  r("wordpress", "WordPress.com", "Blog", ["wordpress.com"]),
  r("framer", "Framer", "Hosting", ["framer.com", "framer.website"]),
  r("wix", "Wix", "Hosting", ["wix.com", "wixsite.com"]),
  r("surge", "Surge", "Hosting", ["surge.sh"]),
  r("edge-hosting", "Edge Hosting", "Hosting", ["edgestatic.com"]),
  r("gitbook", "GitBook", "Documentation", ["gitbook.io"]),
  r("readme", "ReadMe", "Documentation", ["readme.io"]),
  r("docusign", "DocuSign", "eSignature", ["docusign.com"]),
  r("dropbox-sign", "Dropbox Sign", "eSignature", ["hellosign.com"]),
  r("pandadoc", "PandaDoc", "eSignature", ["pandadoc.com"]),
  r("signnow", "SignNow", "eSignature", ["signnow.com"]),
  r("dropbox", "Dropbox", "File storage", ["dropbox.com"]),
  r("box", "Box", "File storage", ["box.com"]),
  r("sharepoint", "SharePoint", "File storage", ["sharepoint.com"]),
  r("onedrive", "OneDrive", "File storage", ["onedrive.com"]),
  r("zoom", "Zoom", "Video", ["zoom.us"]),
  r("microsoft-teams", "Microsoft Teams", "Video", ["teams.microsoft.com"]),
  r("webex", "Webex", "Video", ["webex.com"]),
  r("goto-meeting", "GoTo Meeting", "Video", ["gotomeeting.com"]),
  r("bluejeans", "BlueJeans", "Video", ["bluejeans.com"]),
  r("whereby", "Whereby", "Video", ["whereby.com"]),
  r("daily", "Daily", "Video", ["daily.co"]),
  r("agora", "Agora", "Video", ["agora.io"]),
  r("twilio", "Twilio", "Communications", ["twilio.com"]),
  r("vonage", "Vonage", "Communications", ["vonage.com"]),
  r("messagebird", "MessageBird", "Communications", ["messagebird.com"]),
  r("sendbird", "Sendbird", "Communications", ["sendbird.com"]),
  r("stream", "Stream", "Communications", ["streamchat.com"]),
  r("pusher", "Pusher", "Realtime", ["pusher.com"]),
  r("ably", "Ably", "Realtime", ["ably.io"]),
  r("pubnub", "PubNub", "Realtime", ["pubnub.com"]),
  r("onesignal", "OneSignal", "Push notifications", ["onesignal.com"]),
  r("airship", "Airship", "Push notifications", ["airship.com"]),
  r("braze", "Braze", "CRM & marketing", ["braze.com"]),
  r("iterable", "Iterable", "CRM & marketing", ["iterable.com"]),
  r("customer-io", "Customer.io", "CRM & marketing", ["customer.io"]),
  r("segment", "Segment", "Analytics", ["segment.com", "segment.io"]),
  r("amplitude", "Amplitude", "Analytics", ["amplitude.com"]),
  r("mixpanel", "Mixpanel", "Analytics", ["mixpanel.com"]),
  r("hotjar", "Hotjar", "Analytics", ["hotjar.com"]),
  r("fullstory", "FullStory", "Analytics", ["fullstory.com"]),
  r("logrocket", "LogRocket", "Analytics", ["logrocket.com"]),
  r("microsoft-clarity", "Microsoft Clarity", "Analytics", ["clarity.ms"]),
  r("plausible", "Plausible", "Analytics", ["plausible.io"]),
  r("fathom", "Fathom", "Analytics", ["fathom.io"]),
  r("matomo", "Matomo", "Analytics", ["matomo.org"]),
  r("clicky", "Clicky", "Analytics", ["clicky.com"]),
  r("chartbeat", "Chartbeat", "Analytics", ["chartbeat.com"]),
  r("parse-ly", "Parse.ly", "Analytics", ["parse.ly"]),
  r("chartio", "Chartio", "Analytics", ["chartio.com"]),
  r("looker", "Looker", "Analytics", ["looker.com"]),
  r("tableau", "Tableau", "Analytics", ["tableau.com"]),
  r("mode", "Mode", "Analytics", ["modeanalytics.com"]),
  r("periscope", "Periscope Data", "Analytics", ["periscope.tv"]),
  r("metabase", "Metabase", "Analytics", ["metabase.com"]),
  r("redash", "Redash", "Analytics", ["redash.io"]),
  r("apache-superset", "Apache Superset", "Analytics", ["superset.apache.org"]),
  r("cube", "Cube", "Analytics", ["cube.dev"]),
  r("lightdash", "Lightdash", "Analytics", ["lightdash.com"]),
  r("evidence", "Evidence", "Analytics", ["evidence.dev"]),
  r("grouparoo", "Grouparoo", "Analytics", ["grouparoo.com"]),
  r("census", "Census", "Analytics", ["census.dev"]),
  r("hightouch", "Hightouch", "Analytics", ["hightouch.com"]),
  r("rudderstack", "RudderStack", "Analytics", ["rudderstack.com"]),
  r("june", "June", "Analytics", ["june.so"]),
  r("indicative", "Indicative", "Analytics", ["indicative.com"]),
  r("kissmetrics", "Kissmetrics", "Analytics", ["kissmetrics.com"]),
  r("woopra", "Woopra", "Analytics", ["woopra.com"]),
  r("heap", "Heap", "Analytics", ["heap.io"]),
  r("smartlook", "Smartlook", "Analytics", ["smartlook.com"]),
  r("vwo", "VWO", "A/B testing", ["vwo.com"]),
  r("optimizely", "Optimizely", "A/B testing", ["optimizely.com"]),
  r("ab-tasty", "AB Tasty", "A/B testing", ["abtasty.com"]),
  r("convert", "Convert", "A/B testing", ["convert.com"]),
  r("kameleoon", "Kameleoon", "A/B testing", ["kameleoon.com"]),
  r("dynamic-yield", "Dynamic Yield", "Personalization", ["dynamicyield.com"]),
  r("bloomreach", "Bloomreach", "Personalization", ["bloomreach.com"]),
  r("nosto", "Nosto", "Personalization", ["nosto.com"]),
  r("clerk-io", "Clerk.io", "Search", ["clerk.io"]),
  r("doofinder", "Doofinder", "Search", ["doofinder.com"]),
  r("fact-finder", "FACT-Finder", "Search", ["fact-finder.com"]),
  r("klevu", "Klevu", "Search", ["klevu.com"]),
  r("nextopia", "Nextopia", "Search", ["nextopia.net"]),
  r("unbxd", "Unbxd", "Search", ["unbxd.com"]),
  r("constructor-io", "Constructor.io", "Search", ["constructor.io"]),
  r("reflektion", "Reflektion", "Personalization", ["reflektion.com"]),
  r("rich-relevance", "RichRelevance", "Personalization", ["richrelevance.com"]),
  r("yotpo", "Yotpo", "Reviews", ["yotpo.com"]),
  r("okendo", "Okendo", "Reviews", ["okendo.io"]),
  r("junip", "Junip", "Reviews", ["junip.me"]),
  r("stamped", "Stamped.io", "Reviews", ["stamped.io"]),
  r("reviews-io", "Reviews.io", "Reviews", ["reviews.io"]),
  r("trustpilot", "Trustpilot", "Reviews", ["trustpilot.com"]),
  r("sitejabber", "SiteJabber", "Reviews", ["sitejabber.com"]),
  r("reseller-ratings", "ResellerRatings", "Reviews", ["resellerratings.com"]),
  r("ekomi", "eKomi", "Reviews", ["ekomi.com"]),
  r("turnto", "TurnTo", "Reviews", ["turnto.com"]),
  r("power-reviews", "PowerReviews", "Reviews", ["powerreviews.com"]),
  r("bazaarvoice", "Bazaarvoice", "Reviews", ["bazaarvoice.com"]),
  ...providerDnsRules("cname"),
];

export const DKIM_SELECTOR_PROVIDERS: Record<string, { id: string; name: string }> = {
  selector1: { id: "microsoft-365", name: "Microsoft 365" },
  selector2: { id: "microsoft-365", name: "Microsoft 365" },
  selector3: { id: "microsoft-365", name: "Microsoft 365" },
  google: { id: "google-workspace", name: "Google Workspace" },
  k1: { id: "sendgrid", name: "Twilio SendGrid" },
  k2: { id: "sendgrid", name: "Twilio SendGrid" },
  smtpapi: { id: "sendgrid", name: "Twilio SendGrid" },
  sendgrid: { id: "sendgrid", name: "Twilio SendGrid" },
  mailgun: { id: "mailgun", name: "Mailgun" },
  mandrill: { id: "mandrill", name: "Mailchimp Transactional" },
  klaviyo: { id: "klaviyo", name: "Klaviyo" },
  s1: { id: "mailchimp", name: "Mailchimp" },
  s2: { id: "mailchimp", name: "Mailchimp" },
  amazonses: { id: "amazon-ses", name: "Amazon SES" },
  ses: { id: "amazon-ses", name: "Amazon SES" },
  postmark: { id: "postmark", name: "Postmark" },
  brevo: { id: "brevo", name: "Brevo" },
  sendinblue: { id: "brevo", name: "Brevo" },
  zoho: { id: "zoho-mail", name: "Zoho Mail" },
  protonmail: { id: "proton-mail", name: "Proton Mail" },
  csmail: { id: "constant-contact", name: "Constant Contact" },
  mailchimp: { id: "mailchimp", name: "Mailchimp" },
  elasticemail: { id: "elastic-email", name: "Elastic Email" },
  mailjet: { id: "mailjet", name: "Mailjet" },
  zcsend: { id: "zoho-campaigns", name: "Zoho Campaigns" },
  azurecommunicationsservice: {
    id: "azure-communications",
    name: "Azure Communication Services",
  },
  dpe: { id: "mailchimp", name: "Mailchimp" },
};

export const IP_RULES: FingerprintRule[] = [
  r("cloudflare", "Cloudflare", "CDN", [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
  ]),
  r("fastly", "Fastly", "CDN", [
    "23.235.32.0/20",
    "43.249.72.0/22",
    "103.244.50.0/24",
    "103.245.222.0/23",
    "103.245.224.0/24",
    "104.156.80.0/20",
    "140.248.64.0/18",
    "140.248.128.0/17",
    "146.75.0.0/17",
    "151.101.0.0/16",
    "157.52.64.0/18",
    "167.82.0.0/17",
    "167.82.128.0/20",
    "167.82.160.0/20",
    "167.82.224.0/20",
    "172.111.64.0/18",
    "185.31.16.0/22",
    "199.27.72.0/21",
    "199.232.0.0/16",
  ]),
];

export function detectionsFromRules(
  values: Array<{ query: string; value: string }>,
  rules: FingerprintRule[],
  options: {
    confidence: Confidence;
    meaning: string;
    recordType: TechnologyEvidence["recordType"];
    signal: TechnologyEvidence["signal"];
    valueKind: "cidr" | "contains" | "hostname" | "prefix";
  },
): DetectedTechnology[] {
  const found = new Map<string, DetectedTechnology>();

  for (const item of values) {
    for (const rule of rules) {
      const match = rule.patterns.find((pattern) =>
        matchesValue(item.value, pattern, options.valueKind),
      );
      if (!match) continue;

      const evidence: TechnologyEvidence = {
        confidence: options.confidence,
        match,
        meaning: options.meaning,
        query: item.query,
        recordType: options.recordType,
        signal: options.signal,
        value: item.value,
      };
      const existing = found.get(rule.id);
      if (existing) {
        addEvidence(existing, evidence);
      } else {
        found.set(rule.id, technologyFromRule(rule, evidence));
      }
    }
  }

  return [...found.values()];
}

export function mergeTechnologies(
  ...groups: DetectedTechnology[][]
): DetectedTechnology[] {
  const merged = new Map<string, DetectedTechnology>();
  for (const technology of groups.flat()) {
    const existing = merged.get(technology.id);
    if (!existing) {
      merged.set(technology.id, {
        ...technology,
        evidence: [...technology.evidence],
      });
      continue;
    }
    for (const evidence of technology.evidence) addEvidence(existing, evidence);
    if (existing.hasLogin === null && technology.hasLogin !== null) {
      existing.hasLogin = technology.hasLogin;
    }
  }
  return [...merged.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export function technologyFromEvidence(
  definition: Omit<DetectedTechnology, "evidence">,
  evidence: TechnologyEvidence,
): DetectedTechnology {
  return { ...definition, evidence: [evidence] };
}

function technologyFromRule(
  rule: FingerprintRule,
  evidence: TechnologyEvidence,
): DetectedTechnology {
  return {
    category: rule.category,
    description:
      rule.description ??
      `${rule.name} was identified from a public DNS record published by the domain.`,
    evidence: [evidence],
    hasLogin: rule.hasLogin ?? null,
    homepage: rule.homepage ?? null,
    id: rule.id,
    name: rule.name,
  };
}

function addEvidence(
  technology: DetectedTechnology,
  evidence: TechnologyEvidence,
): void {
  const key = evidenceKey(evidence);
  if (!technology.evidence.some((candidate) => evidenceKey(candidate) === key)) {
    technology.evidence.push(evidence);
  }
}

function evidenceKey(evidence: TechnologyEvidence): string {
  return [
    evidence.signal,
    evidence.recordType,
    evidence.query,
    evidence.value,
    evidence.match,
  ].join("\u0000");
}

function matchesValue(
  rawValue: string,
  rawPattern: string,
  kind: "cidr" | "contains" | "hostname" | "prefix",
): boolean {
  const value = rawValue.trim().toLowerCase().replace(/\.$/, "");
  const pattern = rawPattern.trim().toLowerCase().replace(/^\*\./, "");
  if (kind === "prefix") return value.startsWith(pattern);
  if (kind === "contains") return value.includes(pattern);
  if (kind === "cidr") return ipInCidr(value, pattern);
  return value === pattern || value.endsWith(`.${pattern}`);
}

function ipInCidr(value: string, cidr: string): boolean {
  if (value.includes(":") || cidr.includes(":")) {
    return ipv6InCidr(value, cidr);
  }
  const [network, bitsText] = cidr.split("/");
  const bits = Number(bitsText);
  const ip = ipv4ToUint(value);
  const base = ipv4ToUint(network);
  if (ip === null || base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) {
    return false;
  }
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ip & mask) === (base & mask);
}

function ipv6InCidr(value: string, cidr: string): boolean {
  const [network, bitsText] = cidr.split("/");
  const bits = Number(bitsText);
  const ip = ipv6ToBigInt(value);
  const base = ipv6ToBigInt(network);
  if (
    ip === null ||
    base === null ||
    !Number.isInteger(bits) ||
    bits < 0 ||
    bits > 128
  ) {
    return false;
  }
  if (bits === 0) return true;
  const shift = BigInt(128 - bits);
  return ip >> shift === base >> shift;
}

function ipv6ToBigInt(value: string): bigint | null {
  const halves = value.toLowerCase().split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [
    ...left,
    ...Array.from({ length: missing }, () => "0"),
    ...right,
  ];
  if (groups.length !== 8) return null;
  let result = BigInt(0);
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    result = (result << BigInt(16)) | BigInt(`0x${group}`);
  }
  return result;
}

function ipv4ToUint(value: string): number | null {
  const octets = value.split(".");
  if (octets.length !== 4) return null;
  let result = 0;
  for (const octet of octets) {
    const number = Number(octet);
    if (!Number.isInteger(number) || number < 0 || number > 255) return null;
    result = ((result << 8) | number) >>> 0;
  }
  return result;
}
