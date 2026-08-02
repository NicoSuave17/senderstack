import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

test("starts the local MCP adapter and advertises the agent tools", async () => {
  const serverPath = fileURLToPath(
    new URL("../integrations/mcp/server.mjs", import.meta.url),
  );
  const transport = new StdioClientTransport({
    args: [serverPath],
    command: process.execPath,
    env: {
      PATH: process.env.PATH ?? "",
      SENDERSTACK_API_KEY: "ssk_live_test-only",
      SENDERSTACK_URL: "http://localhost:3000",
    },
  });
  const client = new Client({
    name: "senderstack-test",
    version: "0.1.0",
  });

  try {
    await client.connect(transport);
    const tools = await client.listTools();
    assert.deepEqual(
      tools.tools.map((tool) => tool.name).sort(),
      ["get_scan", "inventory_urls", "query_history", "scan_domain"],
    );
    assert.equal(
      tools.tools.find((tool) => tool.name === "scan_domain")?.annotations
        ?.readOnlyHint,
      false,
    );
  } finally {
    await client.close();
  }
});
