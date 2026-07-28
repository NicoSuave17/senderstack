export class DomainInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DomainInputError";
  }
}

const ROOT_DOMAIN_PATTERN =
  /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

const DNS_NAME_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i;

export function isPlainEmailInput(input: string): boolean {
  const value = input.trim();
  return value.includes("@") && !value.includes("://");
}

export function normalizeDomainScanInput(input: string): string {
  if (isPlainEmailInput(input)) {
    throw new DomainInputError(
      "Email address detected. Use the email lookup instead.",
    );
  }
  return normalizeDomainInput(input);
}

export function normalizeDomainInput(input: string): string {
  let value = input.trim().toLowerCase();
  if (!value) {
    throw new DomainInputError("Enter a domain to check.");
  }

  if (value.includes("@") && !value.includes("://")) {
    value = value.slice(value.lastIndexOf("@") + 1);
  }

  try {
    const candidate = value.includes("://") ? value : `https://${value}`;
    value = new URL(candidate).hostname;
  } catch {
    throw new DomainInputError("That does not look like a valid domain.");
  }

  value = value.replace(/\.$/, "");
  if (!ROOT_DOMAIN_PATTERN.test(value)) {
    throw new DomainInputError(
      "Use a public domain such as example.com (URLs and email addresses also work).",
    );
  }

  return value;
}

export function isDnsName(value: string): boolean {
  return DNS_NAME_PATTERN.test(value.replace(/\.$/, ""));
}
