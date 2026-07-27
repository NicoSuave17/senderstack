import { sql } from "drizzle-orm";
import {
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

export const domains = sqliteTable(
  "domains",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    spfRecord: text("spf_record"),
    status: text("status").notNull().default("unchecked"),
    addedAt: integer("added_at").notNull(),
    lastCheckedAt: integer("last_checked_at"),
    lastSuccessAt: integer("last_success_at"),
    lastError: text("last_error"),
    lookupCount: integer("lookup_count").notNull().default(0),
    toolCount: integer("tool_count").notNull().default(0),
    warningCount: integer("warning_count").notNull().default(0),
    latestResultJson: text("latest_result_json"),
  },
  (table) => [
    uniqueIndex("domains_name_unique").on(table.name),
    index("domains_last_checked_idx").on(table.lastCheckedAt),
  ],
);

export const tools = sqliteTable("tools", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  category: text("category").notNull(),
  description: text("description").notNull(),
  homepage: text("homepage"),
});

export const domainTools = sqliteTable(
  "domain_tools",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    toolId: text("tool_id")
      .notNull()
      .references(() => tools.id, { onDelete: "cascade" }),
    evidenceJson: text("evidence_json").notNull().default("[]"),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    active: integer("active", { mode: "boolean" }).notNull().default(true),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.toolId] }),
    index("domain_tools_domain_active_idx").on(table.domainId, table.active),
  ],
);

export const checks = sqliteTable(
  "checks",
  {
    id: text("id").primaryKey(),
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    checkedAt: integer("checked_at").notNull(),
    status: text("status").notNull(),
    rootRecord: text("root_record"),
    lookupCount: integer("lookup_count").notNull().default(0),
    durationMs: integer("duration_ms").notNull().default(0),
    error: text("error"),
    resultJson: text("result_json").notNull(),
    createdAt: text("created_at").notNull().default(sql`CURRENT_TIMESTAMP`),
  },
  (table) => [index("checks_domain_checked_idx").on(table.domainId, table.checkedAt)],
);
