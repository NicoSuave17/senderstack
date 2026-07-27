export type SpfQualifier = "+" | "-" | "~" | "?";

export type SpfMechanismKind =
  | "a"
  | "all"
  | "exists"
  | "exp"
  | "include"
  | "ip4"
  | "ip6"
  | "mx"
  | "ptr"
  | "redirect"
  | "unknown";

export type ParsedSpfTerm = {
  kind: SpfMechanismKind;
  qualifier: SpfQualifier;
  raw: string;
  value: string | null;
};

export type ParsedSpfRecord = {
  record: string;
  terms: ParsedSpfTerm[];
};

const QUALIFIERS = new Set<SpfQualifier>(["+", "-", "~", "?"]);

export function decodeDnsTxtData(data: string): string {
  const fragments: string[] = [];
  const quotedFragment = /"((?:\\.|[^"\\])*)"/g;
  let match: RegExpExecArray | null;

  while ((match = quotedFragment.exec(data)) !== null) {
    fragments.push(
      match[1]
        .replace(/\\(\d{3})/g, (_, digits: string) =>
          String.fromCharCode(Number(digits)),
        )
        .replace(/\\"/g, '"')
        .replace(/\\\\/g, "\\"),
    );
  }

  return fragments.length > 0 ? fragments.join("") : data.trim();
}

export function parseSpfRecord(record: string): ParsedSpfRecord {
  const normalized = record.trim().replace(/\s+/g, " ");
  if (!/^v=spf1(?:\s|$)/i.test(normalized)) {
    throw new Error("The TXT value is not an SPF v1 record.");
  }

  const terms = normalized
    .split(" ")
    .slice(1)
    .filter(Boolean)
    .map(parseTerm);

  return { record: normalized, terms };
}

function parseTerm(rawTerm: string): ParsedSpfTerm {
  let qualifier: SpfQualifier = "+";
  let term = rawTerm;

  if (QUALIFIERS.has(term[0] as SpfQualifier)) {
    qualifier = term[0] as SpfQualifier;
    term = term.slice(1);
  }

  const modifierIndex = term.indexOf("=");
  if (modifierIndex > 0) {
    const modifier = term.slice(0, modifierIndex).toLowerCase();
    return {
      kind:
        modifier === "redirect"
          ? "redirect"
          : modifier === "exp"
            ? "exp"
            : "unknown",
      qualifier,
      raw: rawTerm,
      value: term.slice(modifierIndex + 1) || null,
    };
  }

  const valueIndex = term.indexOf(":");
  const kindValue = (valueIndex === -1 ? term : term.slice(0, valueIndex))
    .split("/")[0]
    .toLowerCase();
  const knownKinds = new Set<SpfMechanismKind>([
    "a",
    "all",
    "exists",
    "include",
    "ip4",
    "ip6",
    "mx",
    "ptr",
  ]);

  return {
    kind: knownKinds.has(kindValue as SpfMechanismKind)
      ? (kindValue as SpfMechanismKind)
      : "unknown",
    qualifier,
    raw: rawTerm,
    value: valueIndex === -1 ? null : term.slice(valueIndex + 1) || null,
  };
}

export function mechanismDomain(term: ParsedSpfTerm): string | null {
  if (
    !term.value ||
    !["include", "redirect", "exists", "a", "mx", "ptr"].includes(term.kind)
  ) {
    return null;
  }

  const withoutCidr = term.value.split("/")[0].replace(/\.$/, "").toLowerCase();
  return withoutCidr.includes("%") ? null : withoutCidr;
}
