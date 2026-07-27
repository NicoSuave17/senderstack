const CORE_LABELS = [
  "www", "api", "app", "admin", "portal", "dashboard", "console", "manage",
  "management", "auth", "login", "signin", "sso", "oauth", "accounts",
  "account", "id", "identity", "secure", "vpn", "remote", "gateway", "proxy",
  "edge", "origin", "cdn", "static", "assets", "media", "images", "img",
  "files", "downloads", "upload", "storage", "blob", "buckets", "s3",
  "mail", "email", "webmail", "smtp", "imap", "pop", "autodiscover",
  "autoconfig", "mx", "relay", "mta-sts", "dmarc", "newsletter", "marketing",
  "campaigns", "track", "tracking", "click", "links", "go", "send",
  "support", "help", "helpdesk", "service", "status", "uptime", "health",
  "incidents", "community", "forum", "discuss", "chat", "docs", "wiki",
  "kb", "knowledge", "developer", "developers", "dev", "development", "stage",
  "staging", "test", "testing", "qa", "uat", "preprod", "prod", "production",
  "sandbox", "preview", "beta", "alpha", "demo", "lab", "labs", "internal",
  "intranet", "corp", "corporate", "office", "old", "legacy", "new", "v1",
  "v2", "v3", "api-v1", "api-v2", "api-v3", "graphql", "rest", "soap",
  "swagger", "openapi", "webhook", "webhooks", "events", "ws", "socket",
  "git", "github", "gitlab", "bitbucket", "code", "repo", "registry",
  "docker", "containers", "k8s", "kubernetes", "cluster", "ci", "cd", "build",
  "jenkins", "runner", "deploy", "releases", "artifacts", "nexus",
  "artifactory", "packages", "npm", "maven", "grafana", "kibana", "prometheus",
  "metrics", "monitor", "monitoring", "logs", "logging", "sentry", "tracing",
  "telemetry", "observability", "analytics", "stats", "data", "db", "database",
  "mysql", "postgres", "postgresql", "redis", "mongo", "mongodb", "elastic",
  "elasticsearch", "search", "solr", "kafka", "queue", "rabbitmq", "airflow",
  "metabase", "redash", "superset", "warehouse", "bi", "reports", "reporting",
  "backup", "backups", "archive", "vault", "secrets", "config", "settings",
  "shop", "store", "checkout", "cart", "buy", "orders", "payments", "billing",
  "invoice", "subscriptions", "customers", "crm", "sales", "partners", "partner",
  "affiliates", "jobs", "careers", "hiring", "people", "hr", "blog", "news",
  "press", "rss", "feed", "podcast", "video", "events", "learn", "academy",
  "training", "mobile", "m", "ios", "android", "desktop", "download", "short",
  "links", "redirect", "link", "url", "ns1", "ns2", "ns3", "dns", "dns1",
  "dns2", "ftp", "sftp", "ssh", "rdp", "bastion", "jump", "firewall", "waf",
  "loadbalancer", "lb", "router", "network", "net", "cloud", "aws", "azure",
  "gcp", "eu", "us", "uk", "ca", "au", "de", "fr", "jp", "apac", "emea",
  "us-east", "us-west", "eu-west", "eu-central", "east", "west", "north",
  "south", "primary", "secondary", "master", "slave", "node", "node1", "node2",
] as const;

const ENVIRONMENT_ROOTS = [
  "api", "app", "admin", "auth", "portal", "dashboard", "web", "worker",
  "service", "backend", "frontend", "data", "db", "mail", "cdn", "assets",
  "docs", "support", "shop", "payments", "billing", "analytics", "monitor",
  "grafana", "kibana", "jenkins", "gitlab", "vpn", "gateway", "internal",
] as const;

const ENVIRONMENT_SUFFIXES = [
  "dev",
  "stage",
  "staging",
  "test",
  "qa",
  "uat",
  "prod",
  "old",
] as const;

function buildWordlist(): string[] {
  const labels = new Set<string>(CORE_LABELS);
  for (const root of ENVIRONMENT_ROOTS) {
    for (const suffix of ENVIRONMENT_SUFFIXES) {
      labels.add(`${root}-${suffix}`);
    }
  }
  for (const root of ["api", "app", "web", "node", "server", "mail"]) {
    for (let index = 1; index <= 12; index += 1) {
      labels.add(`${root}${index}`);
    }
  }
  return [...labels].slice(0, 500);
}

export const DNS_BRUTE_LABELS = buildWordlist();

if (DNS_BRUTE_LABELS.length < 500) {
  throw new Error("The DNS discovery wordlist must contain at least 500 labels.");
}
