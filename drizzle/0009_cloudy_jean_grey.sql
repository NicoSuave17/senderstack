CREATE TABLE `domain_urls` (
	`domain_id` text NOT NULL,
	`url_hash` text NOT NULL,
	`url` text NOT NULL,
	`normalized_path` text NOT NULL,
	`state` text NOT NULL,
	`status_code` integer,
	`content_type` text,
	`title` text,
	`canonical_url` text,
	`redirect_url` text,
	`discovery_sources_json` text DEFAULT '[]' NOT NULL,
	`discovered_from` text,
	`crawl_depth` integer DEFAULT 0 NOT NULL,
	`confidence` text DEFAULT 'indicative' NOT NULL,
	`historical` integer DEFAULT false NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`last_checked_at` integer,
	`last_crawl_id` text,
	PRIMARY KEY(`domain_id`, `url_hash`),
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `domain_urls_domain_state_idx` ON `domain_urls` (`domain_id`,`state`);--> statement-breakpoint
CREATE INDEX `domain_urls_domain_path_idx` ON `domain_urls` (`domain_id`,`normalized_path`);--> statement-breakpoint
CREATE INDEX `domain_urls_last_checked_idx` ON `domain_urls` (`last_checked_at`);--> statement-breakpoint
CREATE TABLE `url_crawl_frontier` (
	`crawl_id` text NOT NULL,
	`url_hash` text NOT NULL,
	`url` text NOT NULL,
	`kind` text NOT NULL,
	`depth` integer NOT NULL,
	`priority` integer NOT NULL,
	`status` text DEFAULT 'queued' NOT NULL,
	`discovery_sources_json` text DEFAULT '[]' NOT NULL,
	`discovered_from` text,
	`created_at` integer NOT NULL,
	`processed_at` integer,
	`error` text,
	PRIMARY KEY(`crawl_id`, `url_hash`),
	FOREIGN KEY (`crawl_id`) REFERENCES `url_crawl_sessions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `url_crawl_frontier_queue_idx` ON `url_crawl_frontier` (`crawl_id`,`status`,`priority`,`depth`);--> statement-breakpoint
CREATE TABLE `url_crawl_sessions` (
	`id` text PRIMARY KEY NOT NULL,
	`domain_id` text NOT NULL,
	`domain` text NOT NULL,
	`user_id` text,
	`api_key_id` text,
	`status` text DEFAULT 'running' NOT NULL,
	`max_pages` integer NOT NULL,
	`max_depth` integer NOT NULL,
	`pages_processed` integer DEFAULT 0 NOT NULL,
	`urls_discovered` integer DEFAULT 0 NOT NULL,
	`sitemap_documents_processed` integer DEFAULT 0 NOT NULL,
	`blocked_count` integer DEFAULT 0 NOT NULL,
	`error_count` integer DEFAULT 0 NOT NULL,
	`allowed_hosts_json` text DEFAULT '[]' NOT NULL,
	`robots_rules_json` text DEFAULT '[]' NOT NULL,
	`baseline_json` text,
	`limit_reason` text,
	`error` text,
	`started_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`completed_at` integer,
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `url_crawl_sessions_domain_started_idx` ON `url_crawl_sessions` (`domain_id`,`started_at`);--> statement-breakpoint
CREATE INDEX `url_crawl_sessions_user_started_idx` ON `url_crawl_sessions` (`user_id`,`started_at`);