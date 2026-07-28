import { parse as parseJavaScript } from "acorn";
import { parse as parseYaml } from "yaml";
import type {
  ApiDiscoverySourceType,
  ApiEndpointEvidence,
  ApiEndpointSource,
  ApiPayloadField,
  Confidence,
} from "./types";

const MAX_ENDPOINTS = 250;
const MAX_FIELDS = 120;
const MAX_SOURCE_MAP_FILES = 24;
const MAX_SOURCE_MAP_SOURCE_BYTES = 500_000;
const HTTP_METHODS = new Set([
  "DELETE",
  "GET",
  "HEAD",
  "OPTIONS",
  "PATCH",
  "POST",
  "PUT",
  "TRACE",
]);
const OPENAPI_METHODS = [
  "delete",
  "get",
  "head",
  "options",
  "patch",
  "post",
  "put",
  "trace",
] as const;

type DiscoveryOptions = {
  domain: string;
  observedAt: string;
  pageUrl: string;
  sourceType: Extract<
    ApiDiscoverySourceType,
    "inline-script" | "javascript" | "source-map"
  >;
  sourceUrl: string;
};

type HtmlDiscoveryOptions = {
  domain: string;
  observedAt: string;
  pageUrl: string;
};

type OpenApiDiscoveryOptions = {
  domain: string;
  observedAt: string;
  sourceUrl: string;
};

type EndpointDraft = {
  authHints?: string[];
  confidence: Confidence;
  detail: string;
  lineNumber?: number | null;
  method: string | null;
  protocol?: ApiEndpointEvidence["protocol"];
  request?: Partial<ApiEndpointEvidence["request"]>;
  response?: Partial<ApiEndpointEvidence["response"]>;
  sourceType: ApiDiscoverySourceType;
  sourceUrl: string;
  url: string;
};

type AstBindings = {
  axiosBases: Map<string, string>;
  expressions: Map<string, unknown>;
  xhrBodies: Map<string, unknown>;
  xhrHeaders: Map<string, string[]>;
  xhrIdentifiers: Set<string>;
};

export function discoverApiSurfaceFromHtml(
  html: string,
  options: HtmlDiscoveryOptions,
): ApiEndpointEvidence[] {
  const endpoints: ApiEndpointEvidence[] = [];
  endpoints.push(...discoverForms(html, options));

  let inlineIndex = 0;
  for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attributes = match[1] ?? "";
    const body = match[2] ?? "";
    if (
      attributeValue(attributes, "src") ||
      /application\/(?:ld\+json|json)|importmap/i.test(
        attributeValue(attributes, "type") ?? "",
      ) ||
      !body.trim()
    ) {
      continue;
    }
    inlineIndex += 1;
    endpoints.push(
      ...discoverApiSurfaceFromJavaScript(body, {
        ...options,
        sourceType: "inline-script",
        sourceUrl: `${options.pageUrl}#inline-script-${inlineIndex}`,
      }),
    );
  }

  for (const literal of extractEndpointLiterals(html)) {
    const endpoint = endpointFromDraft(
      {
        confidence: "indicative",
        detail: "Endpoint-like URL published in page source",
        method: null,
        sourceType: "html-source",
        sourceUrl: options.pageUrl,
        url: literal,
      },
      options.domain,
      options.pageUrl,
      options.observedAt,
    );
    if (
      endpoint &&
      !endpoints.some(
        (candidate) => candidate.urlTemplate === endpoint.urlTemplate,
      )
    ) {
      endpoints.push(endpoint);
    }
  }

  return mergeApiSurface(endpoints).slice(0, MAX_ENDPOINTS);
}

export function discoverApiSurfaceFromJavaScript(
  source: string,
  options: DiscoveryOptions,
): ApiEndpointEvidence[] {
  const endpoints: ApiEndpointEvidence[] = [];
  const configuredBaseUrls = new Set<string>();
  const ast = parseAst(source);
  if (ast) {
    const bindings = collectBindings(ast);
    for (const baseUrl of bindings.axiosBases.values()) {
      const normalized = normalizeEndpointUrl(baseUrl, options.pageUrl);
      if (normalized) configuredBaseUrls.add(normalized.urlTemplate);
    }
    walkAst(ast, (node) => {
      const type = stringProperty(node, "type");
      if (type === "CallExpression") {
        endpoints.push(...endpointsFromCall(node, bindings, options));
      } else if (type === "NewExpression") {
        const endpoint = endpointFromNewExpression(node, bindings, options);
        if (endpoint) endpoints.push(endpoint);
      }
    });
  }

  for (const literal of extractEndpointLiterals(source)) {
    const endpoint = endpointFromDraft(
      {
        confidence: "indicative",
        detail: ast
          ? "Endpoint-like string in JavaScript"
          : "Endpoint-like string in JavaScript that could not be parsed",
        method: null,
        sourceType: options.sourceType,
        sourceUrl: options.sourceUrl,
        url: literal,
      },
      options.domain,
      options.pageUrl,
      options.observedAt,
    );
    if (
      endpoint &&
      !configuredBaseUrls.has(endpoint.urlTemplate) &&
      !endpoints.some(
        (candidate) => candidate.urlTemplate === endpoint.urlTemplate,
      )
    ) {
      endpoints.push(endpoint);
    }
  }

  return mergeApiSurface(endpoints).slice(0, MAX_ENDPOINTS);
}

export function discoverApiSurfaceFromSourceMap(
  sourceMapBody: string,
  options: {
    domain: string;
    observedAt: string;
    pageUrl: string;
    sourceMapUrl: string;
  },
): ApiEndpointEvidence[] {
  let payload: unknown;
  try {
    payload = JSON.parse(sourceMapBody);
  } catch {
    return [];
  }
  const root = objectValue(payload);
  const sources = arrayValue(root?.sources);
  const sourcesContent = arrayValue(root?.sourcesContent);
  if (!root || sourcesContent.length === 0) return [];

  const endpoints: ApiEndpointEvidence[] = [];
  let bytesInspected = 0;
  for (
    let index = 0;
    index < Math.min(sourcesContent.length, MAX_SOURCE_MAP_FILES);
    index += 1
  ) {
    const content = stringValue(sourcesContent[index]);
    if (!content || bytesInspected >= MAX_SOURCE_MAP_SOURCE_BYTES) continue;
    const remaining = MAX_SOURCE_MAP_SOURCE_BYTES - bytesInspected;
    const bounded = content.slice(0, remaining);
    bytesInspected += bounded.length;
    const sourceName = stringValue(sources[index]) ?? `source-${index + 1}`;
    endpoints.push(
      ...discoverApiSurfaceFromJavaScript(bounded, {
        domain: options.domain,
        observedAt: options.observedAt,
        pageUrl: options.pageUrl,
        sourceType: "source-map",
        sourceUrl:
          `${options.sourceMapUrl}#source=${encodeURIComponent(sourceName)}`,
      }),
    );
  }
  return mergeApiSurface(endpoints).slice(0, MAX_ENDPOINTS);
}

export function discoverApiSchemaUrls(
  value: string,
  baseUrl: string,
  domain: string,
): string[] {
  const candidates = new Set<string>();
  const patterns = [
    /["'`](https?:\/\/[^"'`\s<>]+(?:openapi|swagger|api-docs)[^"'`\s<>]*)["'`]/gi,
    /["'`]((?:\/|\.\.?\/)[^"'`\s<>]*(?:openapi|swagger|api-docs)[^"'`\s<>]*)["'`]/gi,
  ];
  for (const pattern of patterns) {
    for (const match of value.matchAll(pattern)) {
      const normalized = normalizeSchemaUrl(match[1] ?? "", baseUrl, domain);
      if (normalized) candidates.add(normalized);
      if (candidates.size >= 12) return [...candidates];
    }
  }
  return [...candidates];
}

export function discoverApiSurfaceFromOpenApi(
  documentBody: string,
  options: OpenApiDiscoveryOptions,
): ApiEndpointEvidence[] {
  const document = parseStructuredDocument(documentBody);
  const root = objectValue(document);
  const paths = objectValue(root?.paths);
  if (
    !root ||
    !paths ||
    (!stringValue(root.openapi) && !stringValue(root.swagger))
  ) {
    return [];
  }

  const baseUrl = openApiBaseUrl(root, options);
  const globalParameters = arrayValue(root.parameters);
  const globalConsumes = stringArray(root.consumes);
  const globalProduces = stringArray(root.produces);
  const globalSecurity = securityHints(root.security, root);
  const endpoints: ApiEndpointEvidence[] = [];

  for (const [path, rawPathItem] of Object.entries(paths)) {
    if (!path.startsWith("/")) continue;
    const pathItem = objectValue(rawPathItem);
    if (!pathItem) continue;
    const sharedParameters = [
      ...globalParameters,
      ...arrayValue(pathItem.parameters),
    ];

    for (const methodName of OPENAPI_METHODS) {
      const operation = objectValue(pathItem[methodName]);
      if (!operation) continue;
      const parameters = [
        ...sharedParameters,
        ...arrayValue(operation.parameters),
      ];
      const request = openApiRequestShape(
        parameters,
        operation,
        root,
        globalConsumes,
      );
      const response = openApiResponseShape(
        operation,
        root,
        globalProduces,
      );
      const authHints = unique([
        ...globalSecurity,
        ...securityHints(operation.security, root),
        ...request.headerNames
          .filter(isAuthenticationHeader)
          .map(authenticationHintForHeader),
      ]);
      const endpoint = endpointFromDraft(
        {
          authHints,
          confidence: "confirmed",
          detail: "Operation declared by a public OpenAPI or Swagger document",
          method: methodName.toUpperCase(),
          protocol: isGraphQlPath(path) ? "graphql" : "http",
          request,
          response,
          sourceType: "openapi",
          sourceUrl: options.sourceUrl,
          url: joinUrlTemplate(baseUrl, path),
        },
        options.domain,
        baseUrl,
        options.observedAt,
      );
      if (endpoint) endpoints.push(endpoint);
      if (endpoints.length >= MAX_ENDPOINTS) {
        return mergeApiSurface(endpoints).slice(0, MAX_ENDPOINTS);
      }
    }
  }

  return mergeApiSurface(endpoints).slice(0, MAX_ENDPOINTS);
}

export function mergeApiSurface(
  ...collections: ApiEndpointEvidence[][]
): ApiEndpointEvidence[] {
  const merged: ApiEndpointEvidence[] = [];
  for (const incoming of collections.flat()) {
    const existing = merged.find(
      (candidate) =>
        candidate.urlTemplate === incoming.urlTemplate &&
        candidate.protocol === incoming.protocol &&
        (candidate.method === incoming.method ||
          candidate.method === null ||
          incoming.method === null),
    );
    if (!existing) {
      merged.push(cloneEndpoint(incoming));
      continue;
    }
    existing.method ??= incoming.method;
    existing.confidence = strongerConfidence(
      existing.confidence,
      incoming.confidence,
    );
    existing.firstParty = existing.firstParty || incoming.firstParty;
    existing.firstSeenAt =
      existing.firstSeenAt < incoming.firstSeenAt
        ? existing.firstSeenAt
        : incoming.firstSeenAt;
    existing.lastSeenAt =
      existing.lastSeenAt > incoming.lastSeenAt
        ? existing.lastSeenAt
        : incoming.lastSeenAt;
    existing.authHints = unique([...existing.authHints, ...incoming.authHints]);
    existing.sources = dedupeSources([...existing.sources, ...incoming.sources]);
    existing.request = mergeMessageShape(existing.request, incoming.request);
    existing.response = {
      contentTypes: unique([
        ...existing.response.contentTypes,
        ...incoming.response.contentTypes,
      ]),
      fields: dedupeFields([
        ...existing.response.fields,
        ...incoming.response.fields,
      ]),
      statusCodes: unique([
        ...existing.response.statusCodes,
        ...incoming.response.statusCodes,
      ]),
    };
  }
  return merged.sort(
    (left, right) =>
      Number(right.firstParty) - Number(left.firstParty) ||
      left.urlTemplate.localeCompare(right.urlTemplate) ||
      (left.method ?? "").localeCompare(right.method ?? ""),
  );
}

export function apiEndpointUrls(surface: ApiEndpointEvidence[]): string[] {
  return unique(surface.map((endpoint) => endpoint.urlTemplate));
}

export function legacyApiSurface(
  urls: string[],
  domain: string,
  observedAt: string,
): ApiEndpointEvidence[] {
  return urls.flatMap((url) => {
    const endpoint = endpointFromDraft(
      {
        confidence: "indicative",
        detail: "Endpoint retained by the legacy URL-only scanner",
        method: null,
        sourceType: "html-source",
        sourceUrl: `https://${domain}/`,
        url,
      },
      domain,
      `https://${domain}/`,
      observedAt,
    );
    return endpoint ? [endpoint] : [];
  });
}

function discoverForms(
  html: string,
  options: HtmlDiscoveryOptions,
): ApiEndpointEvidence[] {
  const endpoints: ApiEndpointEvidence[] = [];
  for (const match of html.matchAll(
    /<form\b([^>]*)>([\s\S]*?)<\/form\s*>/gi,
  )) {
    const attributes = match[1] ?? "";
    const contents = match[2] ?? "";
    const action = attributeValue(attributes, "action") ?? options.pageUrl;
    const method = normalizeMethod(attributeValue(attributes, "method") ?? "GET");
    const contentType =
      attributeValue(attributes, "enctype") ??
      (method === "GET"
        ? "application/x-www-form-urlencoded"
        : "application/x-www-form-urlencoded");
    const fields = formFields(contents, method === "GET" ? "query" : "body");
    const endpoint = endpointFromDraft(
      {
        confidence: "confirmed",
        detail: "HTML form action",
        lineNumber: lineNumberAt(html, match.index ?? 0),
        method,
        request: {
          contentTypes: [contentType],
          fields,
          headerNames: [],
          queryParameters: fields
            .filter((field) => field.location === "query")
            .map((field) => field.name),
        },
        sourceType: "html-form",
        sourceUrl: options.pageUrl,
        url: action,
      },
      options.domain,
      options.pageUrl,
      options.observedAt,
    );
    if (endpoint) endpoints.push(endpoint);
  }
  return endpoints;
}

function formFields(
  contents: string,
  location: "body" | "query",
): ApiPayloadField[] {
  const fields: ApiPayloadField[] = [];
  for (const match of contents.matchAll(
    /<(input|select|textarea)\b([^>]*)>/gi,
  )) {
    const tag = (match[1] ?? "").toLowerCase();
    const attributes = match[2] ?? "";
    const name = attributeValue(attributes, "name");
    const inputType =
      tag === "input"
        ? (attributeValue(attributes, "type") ?? "text").toLowerCase()
        : tag;
    if (
      !name ||
      inputType === "button" ||
      inputType === "reset" ||
      inputType === "submit"
    ) {
      continue;
    }
    fields.push({
      location,
      name: sanitizeFieldName(name),
      required: /\brequired(?:\s|=|>|$)/i.test(attributes),
      type: htmlInputType(inputType),
    });
    if (fields.length >= MAX_FIELDS) break;
  }
  return dedupeFields(fields);
}

function endpointsFromCall(
  node: Record<string, unknown>,
  bindings: AstBindings,
  options: DiscoveryOptions,
): ApiEndpointEvidence[] {
  const callee = memberName(node.callee);
  const args = arrayValue(node.arguments);
  const lineNumber = nodeLine(node);
  const endpoints: ApiEndpointEvidence[] = [];

  if (isFetchCallee(callee)) {
    const url = resolveString(args[0], bindings);
    if (!url || looksLikeStaticAsset(url)) return [];
    const config = objectExpression(args[1], bindings);
    const method = normalizeMethod(
      resolveString(config?.method, bindings) ?? "GET",
    );
    const headers = headerDetails(config?.headers, bindings);
    const bodyFields = payloadFields(config?.body, "body", bindings);
    const endpoint = endpointFromDraft(
      {
        authHints: authHints(headers.names, config),
        confidence: "strong",
        detail: `${callee ?? "fetch"}() request`,
        lineNumber,
        method,
        request: {
          contentTypes: headers.contentTypes,
          fields: bodyFields,
          headerNames: headers.names,
        },
        sourceType: options.sourceType,
        sourceUrl: options.sourceUrl,
        url,
      },
      options.domain,
      options.pageUrl,
      options.observedAt,
    );
    if (endpoint) endpoints.push(endpoint);
  } else if (isAxiosCallee(callee, bindings)) {
    const methodFromName = callee?.split(".").at(-1)?.toUpperCase() ?? null;
    let url: string | null = null;
    let method: string | null = null;
    let dataNode: unknown;
    let config: Record<string, unknown> | null = null;
    if (callee === "axios" || callee?.endsWith(".axios")) {
      const firstConfig = objectExpression(args[0], bindings);
      if (firstConfig) {
        url = resolveString(firstConfig.url, bindings);
        method = normalizeMethod(
          resolveString(firstConfig.method, bindings) ?? "GET",
        );
        dataNode = firstConfig.data;
        config = firstConfig;
      } else {
        url = resolveString(args[0], bindings);
        method = "GET";
        config = objectExpression(args[1], bindings);
      }
    } else {
      url = resolveString(args[0], bindings);
      method = normalizeMethod(methodFromName ?? "GET");
      const bodyMethod = !["GET", "HEAD", "OPTIONS"].includes(method);
      dataNode = bodyMethod ? args[1] : undefined;
      config = objectExpression(bodyMethod ? args[2] : args[1], bindings);
      const instanceName = callee?.split(".").slice(0, -1).join(".") ?? "";
      const baseUrl = bindings.axiosBases.get(instanceName);
      if (url && baseUrl) {
        try {
          url = new URL(url, baseUrl).toString();
        } catch {
          // The endpoint normalizer below will reject an invalid combination.
        }
      }
    }
    if (url && !looksLikeStaticAsset(url)) {
      const headers = headerDetails(config?.headers, bindings);
      const endpoint = endpointFromDraft(
        {
          authHints: authHints(headers.names, config),
          confidence: "strong",
          detail: `${callee}() request`,
          lineNumber,
          method,
          request: {
            contentTypes: headers.contentTypes,
            fields: payloadFields(dataNode, "body", bindings),
            headerNames: headers.names,
          },
          sourceType: options.sourceType,
          sourceUrl: options.sourceUrl,
          url,
        },
        options.domain,
        options.pageUrl,
        options.observedAt,
      );
      if (endpoint) endpoints.push(endpoint);
    }
  } else if (callee?.endsWith(".open")) {
    const objectName = callee.slice(0, -".open".length);
    if (bindings.xhrIdentifiers.has(objectName)) {
      const method = normalizeMethod(resolveString(args[0], bindings) ?? "GET");
      const url = resolveString(args[1], bindings);
      if (url && !looksLikeStaticAsset(url)) {
        const endpoint = endpointFromDraft(
          {
            authHints: bindings.xhrHeaders
              .get(objectName)
              ?.filter(isAuthenticationHeader)
              .map(authenticationHintForHeader),
            confidence: "strong",
            detail: "XMLHttpRequest.open() request",
            lineNumber,
            method,
            request: {
              fields: payloadFields(
                bindings.xhrBodies.get(objectName),
                "body",
                bindings,
              ),
              headerNames: bindings.xhrHeaders.get(objectName) ?? [],
            },
            sourceType: options.sourceType,
            sourceUrl: options.sourceUrl,
            url,
          },
          options.domain,
          options.pageUrl,
          options.observedAt,
        );
        if (endpoint) endpoints.push(endpoint);
      }
    }
  } else if (callee === "navigator.sendBeacon") {
    const url = resolveString(args[0], bindings);
    if (url) {
      const endpoint = endpointFromDraft(
        {
          confidence: "strong",
          detail: "navigator.sendBeacon() request",
          lineNumber,
          method: "POST",
          request: {
            fields: payloadFields(args[1], "body", bindings),
          },
          sourceType: options.sourceType,
          sourceUrl: options.sourceUrl,
          url,
        },
        options.domain,
        options.pageUrl,
        options.observedAt,
      );
      if (endpoint) endpoints.push(endpoint);
    }
  } else if (
    callee === "createHttpLink" ||
    callee?.endsWith(".createHttpLink")
  ) {
    const config = objectExpression(args[0], bindings);
    const url = resolveString(config?.uri, bindings);
    if (url) {
      const endpoint = endpointFromDraft(
        {
          confidence: "strong",
          detail: "GraphQL HTTP link configuration",
          lineNumber,
          method: "POST",
          protocol: "graphql",
          sourceType: options.sourceType,
          sourceUrl: options.sourceUrl,
          url,
        },
        options.domain,
        options.pageUrl,
        options.observedAt,
      );
      if (endpoint) endpoints.push(endpoint);
    }
  }

  return endpoints;
}

function endpointFromNewExpression(
  node: Record<string, unknown>,
  bindings: AstBindings,
  options: DiscoveryOptions,
): ApiEndpointEvidence | null {
  const callee = memberName(node.callee);
  const args = arrayValue(node.arguments);
  const lineNumber = nodeLine(node);
  if (callee === "WebSocket" || callee?.endsWith(".WebSocket")) {
    const url = resolveString(args[0], bindings);
    return url
      ? endpointFromDraft(
          {
            confidence: "strong",
            detail: "WebSocket connection",
            lineNumber,
            method: null,
            protocol: "websocket",
            sourceType: options.sourceType,
            sourceUrl: options.sourceUrl,
            url,
          },
          options.domain,
          options.pageUrl,
          options.observedAt,
        )
      : null;
  }
  if (callee === "EventSource" || callee?.endsWith(".EventSource")) {
    const url = resolveString(args[0], bindings);
    return url
      ? endpointFromDraft(
          {
            confidence: "strong",
            detail: "Server-sent event stream",
            lineNumber,
            method: "GET",
            protocol: "sse",
            sourceType: options.sourceType,
            sourceUrl: options.sourceUrl,
            url,
          },
          options.domain,
          options.pageUrl,
          options.observedAt,
        )
      : null;
  }
  if (
    callee === "ApolloClient" ||
    callee?.endsWith(".ApolloClient") ||
    callee === "HttpLink" ||
    callee?.endsWith(".HttpLink")
  ) {
    const config = objectExpression(args[0], bindings);
    const url = resolveString(config?.uri, bindings);
    return url
      ? endpointFromDraft(
          {
            confidence: "strong",
            detail: `${callee} GraphQL endpoint configuration`,
            lineNumber,
            method: "POST",
            protocol: "graphql",
            sourceType: options.sourceType,
            sourceUrl: options.sourceUrl,
            url,
          },
          options.domain,
          options.pageUrl,
          options.observedAt,
        )
      : null;
  }
  return null;
}

function endpointFromDraft(
  draft: EndpointDraft,
  domain: string,
  baseUrl: string,
  observedAt: string,
): ApiEndpointEvidence | null {
  const normalized = normalizeEndpointUrl(draft.url, baseUrl);
  if (!normalized) return null;
  const queryParameters = queryParameterNames(draft.url);
  const pathParameters = pathParameterNames(normalized.pathname);
  const requestFields = dedupeFields([
    ...(draft.request?.fields ?? []),
    ...queryParameters.map(
      (name) =>
        ({
          location: "query",
          name,
          required: null,
          type: "unknown",
        }) satisfies ApiPayloadField,
    ),
    ...pathParameters.map(
      (name) =>
        ({
          location: "path",
          name,
          required: true,
          type: "string",
        }) satisfies ApiPayloadField,
    ),
  ]);
  const headerNames = unique(draft.request?.headerNames ?? []);
  const authHints = unique([
    ...(draft.authHints ?? []),
    ...headerNames
      .filter(isAuthenticationHeader)
      .map(authenticationHintForHeader),
    ...queryParameters
      .filter((name) => /(?:api[-_]?key|auth|signature|token)/i.test(name))
      .map((name) => `Query credential: ${name}`),
  ]);
  const protocol =
    draft.protocol ??
    (isGraphQlPath(normalized.pathname) ? "graphql" : "http");
  return {
    authHints,
    confidence: draft.confidence,
    firstParty: isDomainHost(normalized.host, domain),
    firstSeenAt: observedAt,
    host: normalized.host,
    lastSeenAt: observedAt,
    method: draft.method,
    protocol,
    request: {
      contentTypes: unique(draft.request?.contentTypes ?? []),
      fields: requestFields,
      headerNames,
      queryParameters: unique([
        ...queryParameters,
        ...(draft.request?.queryParameters ?? []),
      ]),
    },
    response: {
      contentTypes: unique(draft.response?.contentTypes ?? []),
      fields: dedupeFields(draft.response?.fields ?? []),
      statusCodes: unique(draft.response?.statusCodes ?? []),
    },
    sensitiveValuesRedacted: true,
    sources: [
      {
        detail: draft.detail,
        lineNumber: draft.lineNumber ?? null,
        sourceType: draft.sourceType,
        sourceUrl: draft.sourceUrl,
      },
    ],
    urlTemplate: normalized.urlTemplate,
  };
}

function normalizeEndpointUrl(
  rawValue: string,
  baseUrl: string,
): { host: string | null; pathname: string; urlTemplate: string } | null {
  let value = decodeEscapedUrl(rawValue.trim())
    .replace(/^["'`]|["'`]$/g, "")
    .replace(/\$\{[^}]+\}/g, "{value}");
  if (
    !value ||
    /^(?:blob|data|file|javascript|mailto|tel):/i.test(value) ||
    value.length > 2_000
  ) {
    return null;
  }
  if (value.startsWith("//")) value = `https:${value}`;
  const protectedValue = protectTemplateTokens(value);
  let url: URL;
  try {
    url = new URL(protectedValue.value, baseUrl);
  } catch {
    return null;
  }
  if (!["http:", "https:", "ws:", "wss:"].includes(url.protocol)) return null;
  if (url.username || url.password) return null;
  url.hash = "";
  for (const key of [...url.searchParams.keys()]) {
    url.searchParams.set(key, protectedValue.protect("{value}"));
  }
  const segments = url.pathname.split("/").map((segment) => {
    const restored = protectedValue.restore(segment);
    if (
      /^\d{3,}$/.test(restored) ||
      /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(restored) ||
      /^[A-Za-z0-9_-]{24,}$/.test(restored)
    ) {
      return protectedValue.protect("{id}");
    }
    return segment;
  });
  url.pathname = segments.join("/");
  const restoredUrl = protectedValue.restore(url.toString());
  return {
    host: url.hostname.toLowerCase() || null,
    pathname: protectedValue.restore(url.pathname),
    urlTemplate: restoredUrl,
  };
}

function protectTemplateTokens(value: string): {
  protect: (token: string) => string;
  restore: (input: string) => string;
  value: string;
} {
  const tokens: string[] = [];
  const protect = (token: string) => {
    const placeholder = `senderstacktemplate${tokens.length}value`;
    tokens.push(token);
    return placeholder;
  };
  const protectedValue = value.replace(/\{[^}]+\}/g, (token) => protect(token));
  return {
    protect,
    restore: (input: string) =>
      tokens.reduce(
        (result, token, index) =>
          result.replaceAll(`senderstacktemplate${index}value`, token),
        input,
      ),
    value: protectedValue,
  };
}

function collectBindings(ast: unknown): AstBindings {
  const bindings: AstBindings = {
    axiosBases: new Map<string, string>(),
    expressions: new Map<string, unknown>(),
    xhrBodies: new Map<string, unknown>(),
    xhrHeaders: new Map<string, string[]>(),
    xhrIdentifiers: new Set<string>(),
  };
  walkAst(ast, (node) => {
    const type = stringProperty(node, "type");
    if (type === "VariableDeclarator") {
      const identifier = identifierName(node.id);
      if (!identifier) return;
      bindings.expressions.set(identifier, node.init);
      const init = objectValue(node.init);
      if (
        stringProperty(init, "type") === "NewExpression" &&
        memberName(init?.callee) === "XMLHttpRequest"
      ) {
        bindings.xhrIdentifiers.add(identifier);
      }
    } else if (type === "AssignmentExpression") {
      const identifier = identifierName(node.left);
      if (identifier) bindings.expressions.set(identifier, node.right);
    }
  });
  walkAst(ast, (node) => {
    if (stringProperty(node, "type") === "VariableDeclarator") {
      const identifier = identifierName(node.id);
      const init = objectValue(node.init);
      if (
        identifier &&
        init &&
        stringProperty(init, "type") === "CallExpression" &&
        memberName(init.callee) === "axios.create"
      ) {
        const config = objectExpression(arrayValue(init.arguments)[0], bindings);
        const baseUrl = resolveString(config?.baseURL, bindings);
        if (baseUrl) bindings.axiosBases.set(identifier, baseUrl);
      }
      return;
    }
    if (stringProperty(node, "type") !== "CallExpression") return;
    const callee = memberName(node.callee);
    const args = arrayValue(node.arguments);
    if (callee?.endsWith(".send")) {
      const objectName = callee.slice(0, -".send".length);
      if (bindings.xhrIdentifiers.has(objectName)) {
        bindings.xhrBodies.set(objectName, args[0]);
      }
    } else if (callee?.endsWith(".setRequestHeader")) {
      const objectName = callee.slice(0, -".setRequestHeader".length);
      if (!bindings.xhrIdentifiers.has(objectName)) return;
      const headerName = resolveString(args[0], bindings);
      if (!headerName) return;
      bindings.xhrHeaders.set(
        objectName,
        unique([
          ...(bindings.xhrHeaders.get(objectName) ?? []),
          normalizeHeaderName(headerName),
        ]),
      );
    }
  });
  return bindings;
}

function parseAst(source: string): unknown | null {
  const baseOptions = {
    allowAwaitOutsideFunction: true,
    allowHashBang: true,
    allowImportExportEverywhere: true,
    allowReturnOutsideFunction: true,
    ecmaVersion: "latest" as const,
    locations: true,
  };
  try {
    return parseJavaScript(source, { ...baseOptions, sourceType: "module" });
  } catch {
    try {
      return parseJavaScript(source, { ...baseOptions, sourceType: "script" });
    } catch {
      return null;
    }
  }
}

function resolveString(
  node: unknown,
  bindings: AstBindings,
  depth = 0,
  seen = new Set<string>(),
): string | null {
  if (depth > 8) return null;
  const value = objectValue(node);
  if (!value) return typeof node === "string" ? node : null;
  const type = stringProperty(value, "type");
  if (type === "Literal") {
    const literal = value.value;
    return typeof literal === "string" || typeof literal === "number"
      ? String(literal)
      : null;
  }
  if (type === "Identifier") {
    const name = stringProperty(value, "name");
    if (!name || seen.has(name)) return null;
    const expression = bindings.expressions.get(name);
    if (expression === undefined) return null;
    return resolveString(
      expression,
      bindings,
      depth + 1,
      new Set([...seen, name]),
    );
  }
  if (type === "TemplateLiteral") {
    const quasis = arrayValue(value.quasis);
    const expressions = arrayValue(value.expressions);
    let result = "";
    for (let index = 0; index < quasis.length; index += 1) {
      const quasiValue = objectValue(objectValue(quasis[index])?.value);
      result +=
        stringValue(quasiValue?.cooked) ?? stringValue(quasiValue?.raw) ?? "";
      if (index < expressions.length) {
        result +=
          resolveString(expressions[index], bindings, depth + 1, seen) ??
          "{value}";
      }
    }
    return result;
  }
  if (
    type === "BinaryExpression" &&
    stringProperty(value, "operator") === "+"
  ) {
    const left = resolveString(value.left, bindings, depth + 1, seen);
    const right = resolveString(value.right, bindings, depth + 1, seen);
    return left !== null && right !== null ? `${left}${right}` : null;
  }
  if (
    (type === "CallExpression" || type === "NewExpression") &&
    memberName(value.callee) === "URL"
  ) {
    const args = arrayValue(value.arguments);
    const path = resolveString(args[0], bindings, depth + 1, seen);
    const base = resolveString(args[1], bindings, depth + 1, seen);
    if (!path) return null;
    try {
      return base ? new URL(path, base).toString() : path;
    } catch {
      return path;
    }
  }
  if (type === "ConditionalExpression") {
    return (
      resolveString(value.consequent, bindings, depth + 1, seen) ??
      resolveString(value.alternate, bindings, depth + 1, seen)
    );
  }
  return null;
}

function objectExpression(
  node: unknown,
  bindings: AstBindings,
): Record<string, unknown> | null {
  const value = objectExpressionNode(node, bindings);
  if (!value) return null;
  const result: Record<string, unknown> = {};
  for (const property of arrayValue(value.properties)) {
    const item = objectValue(property);
    if (!item || stringProperty(item, "type") !== "Property") continue;
    const key = propertyName(item.key);
    if (key) result[key] = item.value;
  }
  return result;
}

function objectExpressionNode(
  node: unknown,
  bindings: AstBindings,
  depth = 0,
): Record<string, unknown> | null {
  if (depth > 6) return null;
  const value = objectValue(node);
  if (!value) return null;
  const type = stringProperty(value, "type");
  if (type === "Identifier") {
    const name = stringProperty(value, "name");
    return name
      ? objectExpressionNode(
          bindings.expressions.get(name),
          bindings,
          depth + 1,
        )
      : null;
  }
  return type === "ObjectExpression" ? value : null;
}

function payloadFields(
  node: unknown,
  location: ApiPayloadField["location"],
  bindings: AstBindings,
): ApiPayloadField[] {
  const value = objectValue(node);
  if (!value) return [];
  const type = stringProperty(value, "type");
  if (type === "Identifier") {
    const name = stringProperty(value, "name");
    return name
      ? payloadFields(bindings.expressions.get(name), location, bindings)
      : [];
  }
  if (
    type === "CallExpression" &&
    memberName(value.callee) === "JSON.stringify"
  ) {
    return payloadFields(arrayValue(value.arguments)[0], location, bindings);
  }
  if (
    type === "NewExpression" &&
    ["FormData", "URLSearchParams"].includes(memberName(value.callee) ?? "")
  ) {
    return payloadFields(arrayValue(value.arguments)[0], location, bindings);
  }
  if (type === "ObjectExpression") {
    return fieldsFromObjectExpression(value, location, bindings);
  }
  if (type === "Literal") {
    const literal = stringValue(value.value);
    if (!literal || literal.length > 100_000) return [];
    try {
      return fieldsFromPlainValue(JSON.parse(literal), location);
    } catch {
      return [];
    }
  }
  return [];
}

function fieldsFromObjectExpression(
  node: Record<string, unknown>,
  location: ApiPayloadField["location"],
  bindings: AstBindings,
  prefix = "",
  depth = 0,
): ApiPayloadField[] {
  if (depth > 4) return [];
  const fields: ApiPayloadField[] = [];
  for (const property of arrayValue(node.properties)) {
    const item = objectValue(property);
    if (!item || stringProperty(item, "type") !== "Property") continue;
    const key = propertyName(item.key);
    if (!key) continue;
    const name = prefix ? `${prefix}.${sanitizeFieldName(key)}` : sanitizeFieldName(key);
    fields.push({
      location,
      name,
      required: null,
      type: astValueType(item.value, bindings),
    });
    const nested = objectExpressionNode(item.value, bindings);
    if (nested) {
      fields.push(
        ...fieldsFromObjectExpression(
          nested,
          location,
          bindings,
          name,
          depth + 1,
        ),
      );
    }
    if (fields.length >= MAX_FIELDS) break;
  }
  return dedupeFields(fields).slice(0, MAX_FIELDS);
}

function fieldsFromPlainValue(
  value: unknown,
  location: ApiPayloadField["location"],
  prefix = "",
  depth = 0,
): ApiPayloadField[] {
  if (depth > 4 || !value || typeof value !== "object") return [];
  const fields: ApiPayloadField[] = [];
  for (const [key, nested] of Object.entries(value)) {
    const name = prefix ? `${prefix}.${sanitizeFieldName(key)}` : sanitizeFieldName(key);
    fields.push({
      location,
      name,
      required: null,
      type: plainValueType(nested),
    });
    fields.push(
      ...fieldsFromPlainValue(nested, location, name, depth + 1),
    );
    if (fields.length >= MAX_FIELDS) break;
  }
  return dedupeFields(fields).slice(0, MAX_FIELDS);
}

function headerDetails(
  node: unknown,
  bindings: AstBindings,
): { contentTypes: string[]; names: string[] } {
  const headers = objectExpression(node, bindings);
  if (!headers) return { contentTypes: [], names: [] };
  const names = Object.keys(headers).map(normalizeHeaderName);
  const contentTypes: string[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() !== "content-type") continue;
    const contentType = resolveString(value, bindings);
    if (contentType) contentTypes.push(contentType.split(";", 1)[0].trim());
  }
  return { contentTypes: unique(contentTypes), names: unique(names) };
}

function authHints(
  headerNames: string[],
  config: Record<string, unknown> | null,
): string[] {
  const hints = headerNames
    .filter(isAuthenticationHeader)
    .map(authenticationHintForHeader);
  if (config?.credentials || config?.withCredentials) {
    hints.push("Browser credentials or cookies");
  }
  return unique(hints);
}

function openApiRequestShape(
  parameters: unknown[],
  operation: Record<string, unknown>,
  document: Record<string, unknown>,
  globalConsumes: string[],
): ApiEndpointEvidence["request"] {
  const fields: ApiPayloadField[] = [];
  const headerNames: string[] = [];
  const queryParameters: string[] = [];
  let contentTypes = stringArray(operation.consumes);
  if (contentTypes.length === 0) contentTypes = globalConsumes;

  for (const rawParameter of parameters) {
    const parameter = dereferenceObject(rawParameter, document);
    if (!parameter) continue;
    const location = stringValue(parameter.in);
    const name = stringValue(parameter.name);
    if (!location || !name) continue;
    if (location === "header") headerNames.push(normalizeHeaderName(name));
    if (location === "query") queryParameters.push(name);
    if (location === "body") {
      fields.push(
        ...schemaFields(parameter.schema, document, "body"),
      );
      continue;
    }
    if (location === "formData") {
      fields.push({
        location: "body",
        name,
        required: booleanValue(parameter.required),
        type: schemaType(parameter),
      });
      continue;
    }
    if (["header", "path", "query"].includes(location)) {
      fields.push({
        location: location as "header" | "path" | "query",
        name,
        required: booleanValue(parameter.required),
        type: schemaType(parameter),
      });
    }
  }

  const requestBody = dereferenceObject(operation.requestBody, document);
  const content = objectValue(requestBody?.content);
  if (content) {
    contentTypes = unique([...contentTypes, ...Object.keys(content)]);
    for (const mediaType of Object.values(content)) {
      fields.push(
        ...schemaFields(objectValue(mediaType)?.schema, document, "body"),
      );
    }
  }
  return {
    contentTypes: unique(contentTypes),
    fields: dedupeFields(fields).slice(0, MAX_FIELDS),
    headerNames: unique(headerNames),
    queryParameters: unique(queryParameters),
  };
}

function openApiResponseShape(
  operation: Record<string, unknown>,
  document: Record<string, unknown>,
  globalProduces: string[],
): ApiEndpointEvidence["response"] {
  const responses = objectValue(operation.responses);
  const fields: ApiPayloadField[] = [];
  const statusCodes: string[] = [];
  let contentTypes = stringArray(operation.produces);
  if (contentTypes.length === 0) contentTypes = globalProduces;
  for (const [status, rawResponse] of Object.entries(responses ?? {})) {
    statusCodes.push(status);
    const response = dereferenceObject(rawResponse, document);
    if (!response) continue;
    fields.push(...schemaFields(response.schema, document, "response"));
    const content = objectValue(response.content);
    if (!content) continue;
    contentTypes.push(...Object.keys(content));
    for (const mediaType of Object.values(content)) {
      fields.push(
        ...schemaFields(
          objectValue(mediaType)?.schema,
          document,
          "response",
        ),
      );
    }
  }
  return {
    contentTypes: unique(contentTypes),
    fields: dedupeFields(fields).slice(0, MAX_FIELDS),
    statusCodes: unique(statusCodes),
  };
}

function schemaFields(
  rawSchema: unknown,
  document: Record<string, unknown>,
  location: "body" | "response",
  prefix = "",
  depth = 0,
  seenRefs = new Set<string>(),
): ApiPayloadField[] {
  if (depth > 5) return [];
  const schemaRecord = objectValue(rawSchema);
  if (!schemaRecord) return [];
  const ref = stringValue(schemaRecord.$ref);
  if (ref) {
    if (seenRefs.has(ref)) return [];
    const resolved = resolveJsonPointer(document, ref);
    return schemaFields(
      resolved,
      document,
      location,
      prefix,
      depth + 1,
      new Set([...seenRefs, ref]),
    );
  }
  const combinedSchemas = [
    ...arrayValue(schemaRecord.allOf),
    ...arrayValue(schemaRecord.oneOf),
    ...arrayValue(schemaRecord.anyOf),
  ];
  const fields = combinedSchemas.flatMap((schema) =>
    schemaFields(
      schema,
      document,
      location,
      prefix,
      depth + 1,
      seenRefs,
    ),
  );
  const required = new Set(stringArray(schemaRecord.required));
  const properties = objectValue(schemaRecord.properties);
  for (const [key, propertyValue] of Object.entries(properties ?? {})) {
    const name = prefix ? `${prefix}.${sanitizeFieldName(key)}` : sanitizeFieldName(key);
    const property = objectValue(propertyValue);
    fields.push({
      location,
      name,
      required: required.has(key),
      type: schemaType(property),
    });
    fields.push(
      ...schemaFields(
        property,
        document,
        location,
        name,
        depth + 1,
        seenRefs,
      ),
    );
    if (fields.length >= MAX_FIELDS) break;
  }
  if (stringValue(schemaRecord.type) === "array") {
    fields.push(
      ...schemaFields(
        schemaRecord.items,
        document,
        location,
        prefix,
        depth + 1,
        seenRefs,
      ),
    );
  }
  return dedupeFields(fields).slice(0, MAX_FIELDS);
}

function openApiBaseUrl(
  document: Record<string, unknown>,
  options: OpenApiDiscoveryOptions,
): string {
  const server = arrayValue(document.servers)
    .map(objectValue)
    .map((item) => stringValue(item?.url))
    .find(Boolean);
  if (server) {
    try {
      const protectedServer = protectTemplateTokens(server);
      return protectedServer.restore(
        new URL(protectedServer.value, options.sourceUrl).toString(),
      );
    } catch {
      // A malformed server entry falls back to the scanned domain below.
    }
  }
  const host = stringValue(document.host);
  if (host) {
    const scheme =
      stringArray(document.schemes).find((value) => value === "https") ??
      "https";
    const basePath = stringValue(document.basePath) ?? "/";
    try {
      return new URL(basePath, `${scheme}://${host}`).toString();
    } catch {
      // Invalid Swagger host metadata falls back to the scanned domain below.
    }
  }
  return `https://${options.domain}/`;
}

function securityHints(
  rawSecurity: unknown,
  document: Record<string, unknown>,
): string[] {
  const schemes =
    objectValue(objectValue(document.components)?.securitySchemes) ??
    objectValue(document.securityDefinitions) ??
    {};
  const hints: string[] = [];
  for (const requirement of arrayValue(rawSecurity)) {
    const item = objectValue(requirement);
    if (!item) continue;
    for (const name of Object.keys(item)) {
      const scheme = objectValue(schemes[name]);
      const type = stringValue(scheme?.type);
      const location = stringValue(scheme?.in);
      const parameterName = stringValue(scheme?.name);
      hints.push(
        [name, type, location, parameterName].filter(Boolean).join(" · "),
      );
    }
  }
  return unique(hints);
}

function parseStructuredDocument(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    try {
      return parseYaml(value, { maxAliasCount: 50 });
    } catch {
      return null;
    }
  }
}

function normalizeSchemaUrl(
  value: string,
  baseUrl: string,
  domain: string,
): string | null {
  try {
    const url = new URL(decodeEscapedUrl(value), baseUrl);
    if (
      url.protocol !== "https:" ||
      (url.port && url.port !== "443") ||
      url.username ||
      url.password ||
      url.search
    ) {
      return null;
    }
    if (!isDomainHost(url.hostname, domain)) return null;
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

function extractEndpointLiterals(value: string): string[] {
  const matches = new Set<string>();
  const patterns = [
    /(?:https?|wss?):\/\/[a-z0-9.-]+(?::\d+)?\/[a-z0-9_?&=./:{}$@%+-]*/gi,
    /["'`]((?:\/|\.\.?\/)(?:api|graphql|rest|rpc|soap|webhooks?|v\d+)(?:\/|["'`])[^"'`\s<>]*)["'`]/gi,
  ];
  for (const pattern of patterns) {
    for (const match of value.matchAll(pattern)) {
      const candidate = (match[1] ?? match[0]).replace(/^["'`]|["'`]$/g, "");
      if (
        candidate &&
        !looksLikeStaticAsset(candidate) &&
        isLikelyApiLiteral(candidate)
      ) {
        matches.add(candidate);
      }
      if (matches.size >= MAX_ENDPOINTS) return [...matches];
    }
  }
  return [...matches];
}

function isLikelyApiLiteral(value: string): boolean {
  try {
    const url = new URL(value, "https://senderstack.invalid/");
    return /(?:^|\/)(?:api|graphql|rest|rpc|soap|webhooks?|v\d+)(?:\/|$)/i.test(
      url.pathname,
    );
  } catch {
    return false;
  }
}

function looksLikeStaticAsset(value: string): boolean {
  try {
    const url = new URL(value, "https://senderstack.invalid/");
    return /\.(?:avif|css|eot|gif|ico|jpe?g|map|mp3|mp4|pdf|png|svg|ttf|webm|webp|woff2?)(?:$|\?)/i.test(
      `${url.pathname}${url.search}`,
    );
  } catch {
    return false;
  }
}

function isFetchCallee(value: string | null): boolean {
  return (
    value === "fetch" ||
    value === "window.fetch" ||
    value === "globalThis.fetch" ||
    value === "$fetch"
  );
}

function isAxiosCallee(
  value: string | null,
  bindings: AstBindings,
): boolean {
  if (!value) return false;
  if (value === "axios" || value.endsWith(".axios")) return true;
  if (/^axios\.(?:delete|get|head|options|patch|post|put)$/i.test(value)) {
    return true;
  }
  const instanceName = value.split(".").slice(0, -1).join(".");
  const methodName = value.split(".").at(-1) ?? "";
  return (
    bindings.axiosBases.has(instanceName) &&
    /^(?:delete|get|head|options|patch|post|put)$/i.test(methodName)
  );
}

function normalizeMethod(value: string): string {
  const normalized = value.trim().toUpperCase();
  return HTTP_METHODS.has(normalized) ? normalized : normalized.slice(0, 24);
}

function queryParameterNames(value: string): string[] {
  const names: string[] = [];
  for (const match of value.matchAll(/[?&]([^=&#]+)(?:=[^&#]*)?/g)) {
    const name = decodeURIComponentSafely(match[1] ?? "").trim();
    if (name) names.push(sanitizeFieldName(name));
  }
  return unique(names);
}

function pathParameterNames(value: string): string[] {
  return unique(
    [...value.matchAll(/\{([^}]+)\}/g)]
      .map((match) => sanitizeFieldName(match[1] ?? ""))
      .filter(Boolean),
  );
}

function isGraphQlPath(value: string): boolean {
  return /(?:^|\/)graphql(?:\/|$|\?)/i.test(value);
}

function isDomainHost(hostname: string | null, domain: string): boolean {
  if (!hostname) return false;
  const normalized = hostname.toLowerCase().replace(/\.$/, "");
  const expected = domain.toLowerCase().replace(/\.$/, "");
  return normalized === expected || normalized.endsWith(`.${expected}`);
}

function joinUrlTemplate(baseUrl: string, path: string): string {
  const base = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  const protectedPath = protectTemplateTokens(path.replace(/^\//, ""));
  return protectedPath.restore(
    new URL(protectedPath.value, base).toString(),
  );
}

function cloneEndpoint(endpoint: ApiEndpointEvidence): ApiEndpointEvidence {
  return {
    ...endpoint,
    authHints: [...endpoint.authHints],
    request: {
      contentTypes: [...endpoint.request.contentTypes],
      fields: endpoint.request.fields.map((field) => ({ ...field })),
      headerNames: [...endpoint.request.headerNames],
      queryParameters: [...endpoint.request.queryParameters],
    },
    response: {
      contentTypes: [...endpoint.response.contentTypes],
      fields: endpoint.response.fields.map((field) => ({ ...field })),
      statusCodes: [...endpoint.response.statusCodes],
    },
    sources: endpoint.sources.map((source) => ({ ...source })),
  };
}

function mergeMessageShape(
  left: ApiEndpointEvidence["request"],
  right: ApiEndpointEvidence["request"],
): ApiEndpointEvidence["request"] {
  return {
    contentTypes: unique([...left.contentTypes, ...right.contentTypes]),
    fields: dedupeFields([...left.fields, ...right.fields]),
    headerNames: unique([...left.headerNames, ...right.headerNames]),
    queryParameters: unique([
      ...left.queryParameters,
      ...right.queryParameters,
    ]),
  };
}

function dedupeFields(fields: ApiPayloadField[]): ApiPayloadField[] {
  const seen = new Set<string>();
  return fields.filter((field) => {
    const key = `${field.location}:${field.name}:${field.type}`;
    if (!field.name || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function dedupeSources(sources: ApiEndpointSource[]): ApiEndpointSource[] {
  const seen = new Set<string>();
  return sources.filter((source) => {
    const key =
      `${source.sourceType}:${source.sourceUrl}:${source.lineNumber}:${source.detail}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function strongerConfidence(
  left: Confidence,
  right: Confidence,
): Confidence {
  const scores: Record<Confidence, number> = {
    confirmed: 3,
    indicative: 1,
    strong: 2,
  };
  return scores[left] >= scores[right] ? left : right;
}

function walkAst(
  value: unknown,
  visitor: (node: Record<string, unknown>) => void,
): void {
  if (Array.isArray(value)) {
    for (const item of value) walkAst(item, visitor);
    return;
  }
  const node = objectValue(value);
  if (!node) return;
  if (typeof node.type === "string") visitor(node);
  for (const [key, child] of Object.entries(node)) {
    if (
      key === "loc" ||
      key === "start" ||
      key === "end" ||
      key === "range" ||
      key === "raw"
    ) {
      continue;
    }
    walkAst(child, visitor);
  }
}

function memberName(value: unknown): string | null {
  const node = objectValue(value);
  if (!node) return null;
  const type = stringProperty(node, "type");
  if (type === "Identifier") return stringProperty(node, "name");
  if (type === "ThisExpression") return "this";
  if (type !== "MemberExpression") return null;
  const object = memberName(node.object);
  const property =
    propertyName(node.property) ?? resolveLiteralString(node.property);
  return object && property ? `${object}.${property}` : property;
}

function identifierName(value: unknown): string | null {
  const node = objectValue(value);
  return stringProperty(node, "type") === "Identifier"
    ? stringProperty(node, "name")
    : null;
}

function propertyName(value: unknown): string | null {
  const node = objectValue(value);
  if (!node) return null;
  return (
    (stringProperty(node, "type") === "Identifier"
      ? stringProperty(node, "name")
      : null) ?? resolveLiteralString(node)
  );
}

function resolveLiteralString(value: unknown): string | null {
  const node = objectValue(value);
  if (!node || stringProperty(node, "type") !== "Literal") return null;
  return stringValue(node.value);
}

function nodeLine(node: Record<string, unknown>): number | null {
  const loc = objectValue(node.loc);
  const start = objectValue(loc?.start);
  const line = numberValue(start?.line);
  return line === null ? null : Math.max(1, Math.floor(line));
}

function lineNumberAt(value: string, index: number): number {
  return value.slice(0, index).split("\n").length;
}

function astValueType(value: unknown, bindings: AstBindings): string {
  const node = objectValue(value);
  if (!node) return "unknown";
  const type = stringProperty(node, "type");
  if (type === "Identifier") {
    const name = stringProperty(node, "name");
    return name
      ? astValueType(bindings.expressions.get(name), bindings)
      : "unknown";
  }
  if (type === "ArrayExpression") return "array";
  if (type === "ObjectExpression") return "object";
  if (type === "TemplateLiteral") return "string";
  if (type === "Literal") return plainValueType(node.value);
  if (type === "UnaryExpression" && stringProperty(node, "operator") === "!") {
    return "boolean";
  }
  return "unknown";
}

function plainValueType(value: unknown): string {
  if (Array.isArray(value)) return "array";
  if (value === null) return "null";
  if (typeof value === "object") return "object";
  return typeof value;
}

function schemaType(value: Record<string, unknown> | null): string {
  if (!value) return "unknown";
  const type = stringValue(value.type);
  const format = stringValue(value.format);
  const ref = stringValue(value.$ref)?.split("/").at(-1);
  return (
    [type, format].filter(Boolean).join(":") ||
    (ref ? `object:${ref}` : "unknown")
  );
}

function dereferenceObject(
  value: unknown,
  document: Record<string, unknown>,
): Record<string, unknown> | null {
  const item = objectValue(value);
  const ref = stringValue(item?.$ref);
  return ref ? objectValue(resolveJsonPointer(document, ref)) : item;
}

function resolveJsonPointer(
  document: Record<string, unknown>,
  pointer: string,
): unknown {
  if (!pointer.startsWith("#/")) return null;
  let current: unknown = document;
  for (const rawPart of pointer.slice(2).split("/")) {
    const part = rawPart.replaceAll("~1", "/").replaceAll("~0", "~");
    current = objectValue(current)?.[part];
    if (current === undefined) return null;
  }
  return current;
}

function htmlInputType(value: string): string {
  if (["checkbox", "radio"].includes(value)) return "boolean";
  if (["number", "range"].includes(value)) return "number";
  if (value === "file") return "file";
  if (value === "select") return "selection";
  if (value === "textarea") return "string:multiline";
  return `string:${value}`;
}

function attributeValue(attributes: string, name: string): string | null {
  const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = attributes.match(
    new RegExp(
      `\\b${escapedName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>]+))`,
      "i",
    ),
  );
  return match?.[1] ?? match?.[2] ?? match?.[3] ?? null;
}

function normalizeHeaderName(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .split("-")
    .map((part) => part ? `${part[0].toUpperCase()}${part.slice(1)}` : part)
    .join("-");
}

function isAuthenticationHeader(value: string): boolean {
  return /^(?:Authorization|Cookie|Proxy-Authorization|X-Api-Key|X-Auth-Token)$/i.test(
    value,
  );
}

function authenticationHintForHeader(value: string): string {
  if (/cookie/i.test(value)) return "Cookie authentication";
  if (/api-key/i.test(value)) return `API key header: ${value}`;
  if (/authorization/i.test(value)) return `Authorization header: ${value}`;
  return `Credential header: ${value}`;
}

function sanitizeFieldName(value: string): string {
  return value.trim().replace(/[^\w.[\]-]/g, "_").slice(0, 160);
}

function decodeEscapedUrl(value: string): string {
  return value
    .replaceAll("\\/", "/")
    .replace(/\\u002[fF]/g, "/")
    .replace(/\\u003[aA]/g, ":")
    .replace(/&amp;/gi, "&");
}

function decodeURIComponentSafely(value: string): string {
  try {
    return decodeURIComponent(value.replaceAll("+", " "));
  } catch {
    return value;
  }
}

function objectValue(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function arrayValue(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function stringArray(value: unknown): string[] {
  return arrayValue(value)
    .map(stringValue)
    .filter((item): item is string => item !== null);
}

function stringProperty(
  value: Record<string, unknown> | null,
  property: string,
): string | null {
  return stringValue(value?.[property]);
}

function stringValue(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function numberValue(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function booleanValue(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

function unique(values: string[]): string[] {
  return [...new Set(values.filter(Boolean))];
}
