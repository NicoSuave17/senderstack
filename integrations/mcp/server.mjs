#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({
  name: "senderstack",
  version: "0.1.0",
});

const baseUrl = (process.env.SENDERSTACK_URL ?? "http://localhost:3000").replace(
  /\/+$/,
  "",
);
const apiKey = process.env.SENDERSTACK_API_KEY?.trim() ?? "";

server.registerTool(
  "scan_domain",
  {
    title: "Scan a domain",
    description:
      "Run a complete SenderStack public-intelligence scan and return the evidence-backed result. Independent stages run concurrently.",
    inputSchema: {
      domain: z
        .string()
        .min(1)
        .max(253)
        .describe("Public domain or URL to scan."),
      timeoutSeconds: z
        .number()
        .int()
        .min(30)
        .max(300)
        .default(180)
        .describe("Maximum time to wait for the complete scan."),
    },
    outputSchema: {
      domain: z.string(),
      progress: z.number(),
      result: z.unknown().nullable(),
      scanId: z.string(),
      status: z.string(),
    },
    annotations: {
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
      readOnlyHint: false,
    },
  },
  async ({ domain, timeoutSeconds }) =>
    toolResult(async () => {
      const created = await apiRequest("/api/v1/scans", {
        body: JSON.stringify({ domain }),
        method: "POST",
      });
      const initial = objectProperty(created, "data");
      const scanId = stringProperty(initial, "scanId");
      if (!scanId) throw new Error("SenderStack did not return a scan ID.");

      const deadline = Date.now() + timeoutSeconds * 1_000;
      let scan = await readScan(scanId);
      while (stringProperty(scan, "status") !== "complete") {
        if (Date.now() >= deadline) {
          throw new Error(
            `Scan ${scanId} is still running after ${timeoutSeconds} seconds. Use get_scan to resume polling.`,
          );
        }
        if (stringProperty(scan, "status") === "failed") {
          throw new Error(`SenderStack scan ${scanId} failed.`);
        }

        const readyStages = stringArrayProperty(scan, "readyStages");
        if (readyStages.length === 0) {
          await delay(200);
        } else {
          await mapConcurrent(readyStages, 4, (stage) =>
            apiRequest(
              `/api/v1/scans/${encodeURIComponent(scanId)}/stages/${encodeURIComponent(stage)}`,
              { method: "POST" },
            ),
          );
        }
        scan = await readScan(scanId);
      }
      return scanOutput(scan);
    }),
);

server.registerTool(
  "get_scan",
  {
    title: "Get a scan",
    description:
      "Read the current state, ready stages, and completed result for an account-owned SenderStack scan.",
    inputSchema: {
      scanId: z.string().uuid(),
    },
    outputSchema: {
      domain: z.string(),
      progress: z.number(),
      result: z.unknown().nullable(),
      scanId: z.string(),
      status: z.string(),
    },
    annotations: {
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
      readOnlyHint: true,
    },
  },
  async ({ scanId }) => toolResult(async () => scanOutput(await readScan(scanId))),
);

server.registerTool(
  "inventory_urls",
  {
    title: "Inventory website URLs",
    description:
      "Build or resume a robots-aware deep inventory of public pages, API endpoint evidence, and dynamic route patterns from links, standard sitemap/feed locations, JavaScript, framework files, prior crawls, and bounded public archives. API evidence is not invoked. The standard domain scan must be completed first.",
    inputSchema: {
      domain: z.string().min(1).max(253),
      maxDepth: z.number().int().min(1).max(12).default(6),
      maxPages: z.number().int().min(25).max(1000).default(500),
      timeoutSeconds: z
        .number()
        .int()
        .min(60)
        .max(900)
        .default(600)
        .describe("Maximum time to advance the resumable crawl before returning partial state."),
    },
    outputSchema: {
      coverage: z.unknown().nullable(),
      crawlId: z.string(),
      domain: z.string(),
      records: z.array(z.unknown()),
      status: z.string(),
    },
    annotations: {
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
      readOnlyHint: false,
    },
  },
  async ({ domain, maxDepth, maxPages, timeoutSeconds }) =>
    toolResult(async () => {
      const created = await apiRequest("/api/v1/url-crawls", {
        body: JSON.stringify({ domain, maxDepth, maxPages }),
        method: "POST",
      });
      let inventory = objectProperty(created, "data");
      const initialSession = objectProperty(inventory, "session");
      const crawlId = stringProperty(initialSession, "crawlId");
      if (!crawlId) throw new Error("SenderStack did not return a URL crawl ID.");
      const deadline = Date.now() + timeoutSeconds * 1_000;

      while (urlCrawlActive(inventory) && Date.now() < deadline) {
        const advanced = await apiRequest(
          `/api/v1/url-crawls/${encodeURIComponent(crawlId)}/advance`,
          { method: "POST" },
        );
        inventory = objectProperty(advanced, "data");
      }
      return urlInventoryOutput(inventory, crawlId, domain);
    }),
);

server.registerTool(
  "query_history",
  {
    title: "Query intelligence history",
    description:
      "Query SenderStack history by exactly one domain, hostname, analytics ID, or technology ID.",
    inputSchema: {
      analyticsId: z.string().max(160).optional(),
      domain: z.string().max(253).optional(),
      hostname: z.string().max(253).optional(),
      technologyId: z.string().max(160).optional(),
    },
    outputSchema: {
      data: z.record(z.string(), z.unknown()),
    },
    annotations: {
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
      readOnlyHint: true,
    },
  },
  async (input) =>
    toolResult(async () => {
      const selected = Object.entries(input).filter(
        ([, value]) => typeof value === "string" && value.length > 0,
      );
      if (selected.length !== 1) {
        throw new Error(
          "Provide exactly one of domain, hostname, analyticsId, or technologyId.",
        );
      }
      const params = new URLSearchParams([
        [selected[0][0], selected[0][1]],
      ]);
      const response = await apiRequest(`/api/v1/history?${params}`);
      const data = objectProperty(response, "data");
      return { data };
    }),
);

const transport = new StdioServerTransport();
await server.connect(transport);

async function readScan(scanId) {
  const response = await apiRequest(
    `/api/v1/scans/${encodeURIComponent(scanId)}`,
  );
  return objectProperty(response, "data");
}

async function apiRequest(path, init = {}, attemptsRemaining = 2) {
  if (!apiKey) {
    throw new Error(
      "SENDERSTACK_API_KEY is not set. Generate a key in the SenderStack developer account.",
    );
  }
  const headers = new Headers(init.headers);
  headers.set("authorization", `Bearer ${apiKey}`);
  if (init.body) headers.set("content-type", "application/json");
  const response = await fetch(`${baseUrl}${path}`, { ...init, headers });
  const payload = await readJson(response);
  if (response.status === 429 && attemptsRemaining > 0) {
    const retryAfter = Math.min(
      60,
      Math.max(1, Number(response.headers.get("retry-after") ?? "1")),
    );
    await delay(retryAfter * 1_000);
    return apiRequest(path, init, attemptsRemaining - 1);
  }
  if (!response.ok) {
    throw new Error(apiErrorMessage(payload, response.status));
  }
  return payload;
}

async function readJson(response) {
  try {
    return await response.json();
  } catch {
    throw new Error(`SenderStack returned HTTP ${response.status} without JSON.`);
  }
}

function scanOutput(scan) {
  const scanId = stringProperty(scan, "scanId");
  const domain = stringProperty(scan, "domain");
  const status = stringProperty(scan, "status");
  if (!scanId || !domain || !status) {
    throw new Error("SenderStack returned an incomplete scan response.");
  }
  return {
    domain,
    progress: numberProperty(scan, "progress") ?? 0,
    result: Reflect.get(scan, "result") ?? null,
    scanId,
    status,
  };
}

function urlCrawlActive(inventory) {
  const session = objectProperty(inventory, "session");
  return stringProperty(session, "status") === "running";
}

function urlInventoryOutput(inventory, crawlId, domain) {
  const session = objectProperty(inventory, "session");
  const records = Reflect.get(inventory, "records");
  return {
    coverage: Reflect.get(inventory, "coverage") ?? null,
    crawlId,
    domain,
    records: Array.isArray(records) ? records : [],
    status: stringProperty(session, "status") ?? "unknown",
  };
}

async function toolResult(operation) {
  try {
    const structuredContent = await operation();
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(structuredContent),
        },
      ],
      structuredContent,
    };
  } catch (error) {
    return {
      content: [
        {
          type: "text",
          text: error instanceof Error ? error.message : "SenderStack request failed.",
        },
      ],
      isError: true,
    };
  }
}

async function mapConcurrent(values, concurrency, mapper) {
  let nextIndex = 0;
  async function worker() {
    while (nextIndex < values.length) {
      const index = nextIndex;
      nextIndex += 1;
      await mapper(values[index]);
    }
  }
  await Promise.all(
    Array.from(
      { length: Math.min(Math.max(1, concurrency), values.length) },
      () => worker(),
    ),
  );
}

function objectProperty(value, key) {
  if (typeof value !== "object" || value === null) {
    throw new Error(`SenderStack response is missing ${key}.`);
  }
  const selected = Reflect.get(value, key);
  if (typeof selected !== "object" || selected === null || Array.isArray(selected)) {
    throw new Error(`SenderStack response is missing ${key}.`);
  }
  return selected;
}

function stringProperty(value, key) {
  if (typeof value !== "object" || value === null) return null;
  const selected = Reflect.get(value, key);
  return typeof selected === "string" ? selected : null;
}

function numberProperty(value, key) {
  if (typeof value !== "object" || value === null) return null;
  const selected = Reflect.get(value, key);
  return typeof selected === "number" ? selected : null;
}

function stringArrayProperty(value, key) {
  if (typeof value !== "object" || value === null) return [];
  const selected = Reflect.get(value, key);
  return Array.isArray(selected)
    ? selected.filter((item) => typeof item === "string")
    : [];
}

function apiErrorMessage(payload, status) {
  if (typeof payload === "object" && payload !== null) {
    const error = Reflect.get(payload, "error");
    if (typeof error === "string") return error;
    if (typeof error === "object" && error !== null) {
      const message = Reflect.get(error, "message");
      if (typeof message === "string") return message;
    }
  }
  return `SenderStack returned HTTP ${status}.`;
}

function delay(durationMs) {
  return new Promise((resolve) => setTimeout(resolve, durationMs));
}
