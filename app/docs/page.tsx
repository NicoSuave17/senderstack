/* eslint-disable @next/next/no-html-link-for-pages */
import type { Metadata } from "next";

export const metadata: Metadata = {
  description:
    "SenderStack REST API, OpenAPI schema, domain and email lookup orchestration, authentication, and agent integration guide.",
  title: "API documentation",
};

const CURL_CREATE = `curl -X POST "$SENDERSTACK_URL/api/v1/scans" \\
  -H "Authorization: Bearer $SENDERSTACK_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"domain":"example.com"}'`;

const CURL_EMAIL = `curl -X POST "$SENDERSTACK_URL/api/v1/email-lookups" \\
  -H "Authorization: Bearer $SENDERSTACK_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"email":"security@example.com"}'`;

const TYPESCRIPT_HISTORY = `const response = await fetch(
  \`\${baseUrl}/api/v1/history?domain=example.com\`,
  { headers: { Authorization: \`Bearer \${apiKey}\` } },
);

const { data } = await response.json();`;

const CODEX_CONFIG = `[mcp_servers.senderstack]
command = "node"
args = ["/absolute/path/to/senderstack/integrations/mcp/server.mjs"]
env_vars = ["SENDERSTACK_API_KEY", "SENDERSTACK_URL"]
tool_timeout_sec = 300`;

const CLAUDE_CONFIG = `claude mcp add-json --scope user senderstack '{
  "type": "stdio",
  "command": "node",
  "args": ["/absolute/path/to/senderstack/integrations/mcp/server.mjs"],
  "env": {
    "SENDERSTACK_API_KEY": "\${SENDERSTACK_API_KEY}",
    "SENDERSTACK_URL": "\${SENDERSTACK_URL:-http://localhost:3000}"
  }
}'`;

const GHUNT_SETUP = `npm run ghunt:setup
npm run ghunt:login -- --profile default
npm run ghunt:bridge -- --profile default --host 127.0.0.1 --port 8787 --token "your-bridge-secret"`;

const GHUNT_WIRING = `Account → Google profile connector
Bridge URL: http://127.0.0.1:8787
Pairing token: your-bridge-secret`;

export default function ApiDocsPage() {
  return (
    <main className="app-shell">
      <header className="site-header">
        <a className="wordmark" href="/">
          <span className="wordmark-mark" aria-hidden="true">
            S/
          </span>
          <span>SenderStack</span>
        </a>
        <nav className="header-actions" aria-label="Documentation navigation">
          <a href="/openapi.json">OpenAPI JSON</a>
          <a href="/account">Developer account</a>
        </nav>
      </header>

      <div className="docs-shell">
          <aside className="docs-nav">
          <strong>API reference</strong>
          <a href="#quickstart">Quickstart</a>
          <a href="#ghunt-bridge">GHunt bridge</a>
          <a href="#scan-workflow">Scan workflow</a>
          <a href="#endpoints">Endpoints</a>
          <a href="#limits">Limits</a>
          <a href="#agents">Claude Code &amp; Codex</a>
        </aside>

        <article className="docs-content">
          <section className="docs-hero">
            <p className="eyebrow">
              <span className="eyebrow-dot" aria-hidden="true" />
              SenderStack API · 2026-07-27
            </p>
            <h1>Public domain and email intelligence for software and agents.</h1>
            <p>
              Start evidence-backed scans, follow their dependency-aware
              progress, run public email exposure lookups, and query historical
              DNS, subdomain, analytics, technology, and change records.
            </p>
            <div>
              <a href="/account">Generate an API key</a>
              <a href="/openapi.json">Download OpenAPI 3.1</a>
            </div>
          </section>

          <section className="docs-section" id="quickstart">
            <p className="section-kicker">Quickstart</p>
            <h2>Create your first scan</h2>
            <p>
              Send the key as a Bearer token. API key secrets are shown once
              and can be revoked independently from the developer account. The
              scan endpoint accepts a public domain or URL; it rejects email
              addresses so they cannot be silently converted into a company
              domain scan.
            </p>
            <CodeBlock value={CURL_CREATE} />
            <h3>Look up public email exposure</h3>
            <p>
              The full address is sent to the public lookup sources named in
              the result coverage, including HIBP when that stage runs.
              Gravatar receives only the MD5 hash computed locally. SenderStack
              does not send an email or authenticate to the target account.
            </p>
            <CodeBlock value={CURL_EMAIL} />
          </section>

          <section className="docs-section" id="ghunt-bridge">
            <p className="section-kicker">Optional Google profile bridge</p>
            <h2>Use GHunt with your own Google account</h2>
            <p>
              SenderStack can read Google-profile evidence through a local
              GHunt bridge. Your Google login stays on your machine. The app
              only receives the normalized profile response from the bridge
              after your browser passes it back to SenderStack.
            </p>
            <CodeBlock value={GHUNT_SETUP} />
            <p>
              If your local Python is older than GHunt&apos;s minimum,
              <code>npm run ghunt:setup</code> will use <code>uv</code> to
              download a compatible Python 3.11 environment automatically.
            </p>
            <p>
              Save the bridge details in your account settings, then SenderStack
              will use them automatically during the email-profile stage:
            </p>
            <CodeBlock value={GHUNT_WIRING} />
            <p className="docs-source-note">
              GHunt stores its own session under
              <code> .senderstack/ghunt/profiles/&lt;profile&gt; </code> and
              keeps the Google credentials outside SenderStack&apos;s database.
            </p>
          </section>

          <section className="docs-section" id="scan-workflow">
            <p className="section-kicker">Scan workflow</p>
            <h2>Fast stages without skipped dependencies</h2>
            <ol className="workflow-steps">
              <li>
                <span>01</span>
                <div>
                  <strong>Create the scan</strong>
                  <p>
                    <code>POST /api/v1/scans</code> completes the foundation
                    stage and returns a scan ID.
                  </p>
                </div>
              </li>
              <li>
                <span>02</span>
                <div>
                  <strong>Run ready stages</strong>
                  <p>
                    Call the returned <code>readyStages</code> with up to four
                    concurrent requests. SenderStack rejects stages whose
                    evidence dependencies are incomplete.
                  </p>
                </div>
              </li>
              <li>
                <span>03</span>
                <div>
                  <strong>Read the result</strong>
                  <p>
                    Poll <code>GET /api/v1/scans/{"{scanId}"}</code> until
                    status is <code>complete</code>.
                  </p>
                </div>
              </li>
            </ol>
          </section>

          <section className="docs-section" id="endpoints">
            <p className="section-kicker">Endpoints</p>
            <h2>A small, versioned surface</h2>
            <div className="endpoint-list">
              <Endpoint
                method="POST"
                path="/api/v1/scans"
                text="Create a domain scan and run its foundation stage."
              />
              <Endpoint
                method="GET"
                path="/api/v1/scans/{scanId}"
                text="Read progress, ready stages, and the completed result."
              />
              <Endpoint
                method="POST"
                path="/api/v1/scans/{scanId}/stages/{stage}"
                text="Run one dependency-ready scan stage."
              />
              <Endpoint
                method="GET"
                path="/api/v1/history"
                text="Query first-party historical intelligence and saved changes."
              />
              <Endpoint
                method="POST"
                path="/api/v1/email-lookups"
                text="Create an account-owned email exposure lookup."
              />
              <Endpoint
                method="GET"
                path="/api/v1/email-lookups/{scanId}"
                text="Read lookup progress, coverage, and the completed result."
              />
              <Endpoint
                method="POST"
                path="/api/v1/email-lookups/{scanId}/stages/{stage}"
                text="Run one dependency-ready email lookup stage."
              />
            </div>
            <CodeBlock value={TYPESCRIPT_HISTORY} />
          </section>

          <section className="docs-section" id="limits">
            <p className="section-kicker">Safety limits</p>
            <h2>Predictable and bounded</h2>
            <div className="limit-grid">
              <div>
                <strong>120</strong>
                <span>requests per minute</span>
              </div>
              <div>
                <strong>5,000</strong>
                <span>requests per day</span>
              </div>
              <div>
                <strong>50</strong>
                <span>new scans per day</span>
              </div>
              <div>
                <strong>4</strong>
                <span>recommended concurrent stages</span>
              </div>
            </div>
            <p>
              A <code>429</code> response includes <code>Retry-After</code>.
              Revoked and expired keys stop working immediately.
            </p>
          </section>

          <section className="docs-section" id="agents">
            <p className="section-kicker">Agent integrations</p>
            <h2>Claude Code and Codex</h2>
            <p>
              The OpenAPI document can generate conventional clients. The
              included local MCP adapter drives SenderStack&apos;s staged API
              and presents domain scans, email lookups, saved scan reads, and
              history queries as agent tools while keeping the API key in an
              environment variable.
            </p>
            <CodeBlock
              value={`export SENDERSTACK_API_KEY="ssk_live_…"\nexport SENDERSTACK_URL="https://your-senderstack-host"\nnode integrations/mcp/server.mjs`}
            />
            <h3>Codex</h3>
            <p>
              Add this to <code>~/.codex/config.toml</code>. The key remains in
              your shell environment instead of being copied into the config.
            </p>
            <CodeBlock value={CODEX_CONFIG} />
            <h3>Claude Code</h3>
            <p>
              Register the adapter at user scope after exporting the two
              environment variables above.
            </p>
            <CodeBlock value={CLAUDE_CONFIG} />
            <p className="docs-source-note">
              Configuration follows the official{" "}
              <a href="https://developers.openai.com/codex/mcp">
                Codex MCP
              </a>{" "}
              and{" "}
              <a href="https://code.claude.com/docs/en/mcp">
                Claude Code MCP
              </a>{" "}
              formats.
            </p>
          </section>
        </article>
      </div>
    </main>
  );
}

function Endpoint({
  method,
  path,
  text,
}: {
  method: "GET" | "POST";
  path: string;
  text: string;
}) {
  return (
    <div className="endpoint-row">
      <span>{method}</span>
      <code>{path}</code>
      <p>{text}</p>
    </div>
  );
}

function CodeBlock({ value }: { value: string }) {
  return (
    <pre className="docs-code">
      <code>{value}</code>
    </pre>
  );
}
