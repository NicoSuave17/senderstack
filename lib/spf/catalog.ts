export type ProviderCategory =
  | "CRM & marketing"
  | "Customer support"
  | "Email delivery"
  | "Email hosting"
  | "Email security"
  | "Ecommerce"
  | "Productivity suite"
  | "Security & training";

export type ProviderRule = {
  category: ProviderCategory;
  description: string;
  homepage: string;
  id: string;
  name: string;
  patterns: string[];
};

export type SpfEvidence = {
  mechanism: "include" | "redirect" | "record";
  sourceDomain: string;
  targetDomain: string;
};

export type DetectedProvider = Omit<ProviderRule, "patterns"> & {
  evidence: SpfEvidence[];
};

export const PROVIDER_CATALOG: ProviderRule[] = [
  {
    id: "google-workspace",
    name: "Google Workspace",
    category: "Productivity suite",
    description: "Business email delivered through Google Workspace.",
    homepage: "https://workspace.google.com/",
    patterns: ["_spf.google.com", "_netblocks.google.com", "_netblocks2.google.com", "_netblocks3.google.com"],
  },
  {
    id: "microsoft-365",
    name: "Microsoft 365",
    category: "Productivity suite",
    description: "Microsoft Exchange Online and Microsoft 365 mail delivery.",
    homepage: "https://www.microsoft.com/microsoft-365",
    patterns: ["spf.protection.outlook.com"],
  },
  {
    id: "amazon-ses",
    name: "Amazon SES",
    category: "Email delivery",
    description: "Transactional and bulk email delivery through Amazon SES.",
    homepage: "https://aws.amazon.com/ses/",
    patterns: ["amazonses.com"],
  },
  {
    id: "sendgrid",
    name: "Twilio SendGrid",
    category: "Email delivery",
    description: "Transactional and marketing email delivery through SendGrid.",
    homepage: "https://sendgrid.com/",
    patterns: ["sendgrid.net"],
  },
  {
    id: "mailgun",
    name: "Mailgun",
    category: "Email delivery",
    description: "Application email delivery through Mailgun.",
    homepage: "https://www.mailgun.com/",
    patterns: ["mailgun.org"],
  },
  {
    id: "postmark",
    name: "Postmark",
    category: "Email delivery",
    description: "Transactional email delivery through Postmark.",
    homepage: "https://postmarkapp.com/",
    patterns: ["spf.mtasv.net"],
  },
  {
    id: "sparkpost",
    name: "SparkPost",
    category: "Email delivery",
    description: "Email delivery infrastructure provided by SparkPost.",
    homepage: "https://www.sparkpost.com/",
    patterns: ["spf.sparkpostmail.com"],
  },
  {
    id: "smtp2go",
    name: "SMTP2GO",
    category: "Email delivery",
    description: "Cloud SMTP and email delivery through SMTP2GO.",
    homepage: "https://www.smtp2go.com/",
    patterns: ["spf.smtp2go.com"],
  },
  {
    id: "mailjet",
    name: "Mailjet",
    category: "Email delivery",
    description: "Transactional and marketing email delivery through Mailjet.",
    homepage: "https://www.mailjet.com/",
    patterns: ["spf.mailjet.com"],
  },
  {
    id: "brevo",
    name: "Brevo",
    category: "CRM & marketing",
    description: "Marketing and transactional email delivered through Brevo.",
    homepage: "https://www.brevo.com/",
    patterns: ["spf.sendinblue.com"],
  },
  {
    id: "mailchimp",
    name: "Mailchimp",
    category: "CRM & marketing",
    description: "Campaign email delivery through Mailchimp.",
    homepage: "https://mailchimp.com/",
    patterns: ["servers.mcsv.net"],
  },
  {
    id: "mandrill",
    name: "Mailchimp Transactional",
    category: "Email delivery",
    description: "Transactional email delivery through Mailchimp's Mandrill service.",
    homepage: "https://mailchimp.com/developer/transactional/",
    patterns: ["spf.mandrillapp.com"],
  },
  {
    id: "hubspot",
    name: "HubSpot",
    category: "CRM & marketing",
    description: "CRM, marketing, and sales email sent through HubSpot.",
    homepage: "https://www.hubspot.com/",
    patterns: ["spf.hubspotemail.net", "hubspotemail.net"],
  },
  {
    id: "salesforce",
    name: "Salesforce",
    category: "CRM & marketing",
    description: "CRM email sent through Salesforce.",
    homepage: "https://www.salesforce.com/",
    patterns: ["_spf.salesforce.com"],
  },
  {
    id: "pardot",
    name: "Salesforce Account Engagement",
    category: "CRM & marketing",
    description: "B2B marketing email sent through Salesforce Account Engagement.",
    homepage: "https://www.salesforce.com/products/marketing-cloud/account-engagement/",
    patterns: ["aspmx.pardot.com", "spf.pardot.com"],
  },
  {
    id: "campaign-monitor",
    name: "Campaign Monitor",
    category: "CRM & marketing",
    description: "Campaign email delivery through Campaign Monitor.",
    homepage: "https://www.campaignmonitor.com/",
    patterns: ["_spf.createsend.com"],
  },
  {
    id: "constant-contact",
    name: "Constant Contact",
    category: "CRM & marketing",
    description: "Campaign email delivery through Constant Contact.",
    homepage: "https://www.constantcontact.com/",
    patterns: ["spf.constantcontact.com", "ccsend.com"],
  },
  {
    id: "customer-io",
    name: "Customer.io",
    category: "CRM & marketing",
    description: "Lifecycle and product messaging through Customer.io.",
    homepage: "https://customer.io/",
    patterns: ["customeriomail.com"],
  },
  {
    id: "zendesk",
    name: "Zendesk",
    category: "Customer support",
    description: "Customer support email sent through Zendesk.",
    homepage: "https://www.zendesk.com/",
    patterns: ["_spf.zendesk.com", "mail.zendesk.com"],
  },
  {
    id: "help-scout",
    name: "Help Scout",
    category: "Customer support",
    description: "Customer support email sent through Help Scout.",
    homepage: "https://www.helpscout.com/",
    patterns: ["spf.helpscoutemail.com"],
  },
  {
    id: "knowbe4",
    name: "KnowBe4",
    category: "Security & training",
    description: "Security awareness and simulated phishing email through KnowBe4.",
    homepage: "https://www.knowbe4.com/",
    patterns: ["_spf.psm.knowbe4.com", "spf.knowbe4.com"],
  },
  {
    id: "shopify",
    name: "Shopify",
    category: "Ecommerce",
    description: "Store-related email authorized through Shopify.",
    homepage: "https://www.shopify.com/",
    patterns: ["shops.shopify.com"],
  },
  {
    id: "klaviyo",
    name: "Klaviyo",
    category: "CRM & marketing",
    description: "Marketing and lifecycle email authorized through Klaviyo.",
    homepage: "https://www.klaviyo.com/",
    patterns: ["_spf.klaviyo.com", "spf.klaviyo.com"],
  },
  {
    id: "zoho-mail",
    name: "Zoho Mail",
    category: "Email hosting",
    description: "Business email delivered through Zoho Mail.",
    homepage: "https://www.zoho.com/mail/",
    patterns: ["zoho.com", "zohomail.com", "zohomail.eu", "zohomail.in"],
  },
  {
    id: "proton-mail",
    name: "Proton Mail",
    category: "Email hosting",
    description: "Encrypted business email delivered through Proton Mail.",
    homepage: "https://proton.me/mail",
    patterns: ["_spf.protonmail.ch", "_spf.protonmail.com"],
  },
  {
    id: "fastmail",
    name: "Fastmail",
    category: "Email hosting",
    description: "Business email delivered through Fastmail.",
    homepage: "https://www.fastmail.com/",
    patterns: ["spf.messagingengine.com", "messagingengine.com"],
  },
  {
    id: "rackspace-email",
    name: "Rackspace Email",
    category: "Email hosting",
    description: "Hosted business email delivered through Rackspace.",
    homepage: "https://www.rackspace.com/applications/rackspace-email",
    patterns: ["emailsrvr.com"],
  },
  {
    id: "mimecast",
    name: "Mimecast",
    category: "Email security",
    description: "Email security and delivery controls provided by Mimecast.",
    homepage: "https://www.mimecast.com/",
    patterns: ["_netblocks.mimecast.com", "spf.mimecast.com"],
  },
  {
    id: "proofpoint",
    name: "Proofpoint",
    category: "Email security",
    description: "Email security and delivery controls provided by Proofpoint.",
    homepage: "https://www.proofpoint.com/",
    patterns: ["pphosted.com", "_spf.pphosted.com"],
  },
  {
    id: "mailerlite",
    name: "MailerLite",
    category: "CRM & marketing",
    description: "Campaign email delivery through MailerLite.",
    homepage: "https://www.mailerlite.com/",
    patterns: ["_spf.mlsend.com", "spf.mlsend.com"],
  },
  {
    id: "braze",
    name: "Braze",
    category: "CRM & marketing",
    description: "Customer engagement email delivered through Braze.",
    homepage: "https://www.braze.com/",
    patterns: ["_spf.braze.com", "spf.braze.com"],
  },
  {
    id: "freshdesk",
    name: "Freshdesk",
    category: "Customer support",
    description: "Customer support email sent through Freshdesk.",
    homepage: "https://www.freshworks.com/freshdesk/",
    patterns: ["email.freshdesk.com", "spf.freshdesk.com"],
  },
  {
    id: "intercom",
    name: "Intercom",
    category: "Customer support",
    description: "Customer messaging email sent through Intercom.",
    homepage: "https://www.intercom.com/",
    patterns: ["spf.intercom.io", "_spf.intercom.io"],
  },
  {
    id: "atlassian",
    name: "Atlassian",
    category: "Productivity suite",
    description: "Product notifications sent through Atlassian.",
    homepage: "https://www.atlassian.com/",
    patterns: ["spf.atlassian.net", "_spf.atlassian.net"],
  },
];

export function detectProviders(evidence: SpfEvidence[]): {
  providers: DetectedProvider[];
  unmatchedIncludes: string[];
} {
  const detections = new Map<string, DetectedProvider>();
  const unmatched = new Set<string>();

  for (const item of evidence) {
    const provider = PROVIDER_CATALOG.find((rule) =>
      rule.patterns.some((pattern) => hostnameMatches(item.targetDomain, pattern)),
    );

    if (!provider) {
      if (item.mechanism !== "record") unmatched.add(item.targetDomain);
      continue;
    }

    const existing = detections.get(provider.id);
    if (existing) {
      if (
        !existing.evidence.some(
          (candidate) =>
            candidate.mechanism === item.mechanism &&
            candidate.sourceDomain === item.sourceDomain &&
            candidate.targetDomain === item.targetDomain,
        )
      ) {
        existing.evidence.push(item);
      }
      continue;
    }

    detections.set(provider.id, {
      category: provider.category,
      description: provider.description,
      evidence: [item],
      homepage: provider.homepage,
      id: provider.id,
      name: provider.name,
    });
  }

  return {
    providers: [...detections.values()].sort((a, b) =>
      a.name.localeCompare(b.name),
    ),
    unmatchedIncludes: [...unmatched].sort(),
  };
}

function hostnameMatches(hostname: string, pattern: string): boolean {
  const candidate = hostname.toLowerCase().replace(/\.$/, "");
  const expected = pattern.toLowerCase();
  return candidate === expected || candidate.endsWith(`.${expected}`);
}
