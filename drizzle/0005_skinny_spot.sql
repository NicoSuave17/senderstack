CREATE TABLE `api_keys` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` text NOT NULL,
	`name` text NOT NULL,
	`key_prefix` text NOT NULL,
	`secret_hash` text NOT NULL,
	`scopes_json` text DEFAULT '[]' NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer,
	`last_used_at` integer,
	`revoked_at` integer,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `api_keys_prefix_unique` ON `api_keys` (`key_prefix`);--> statement-breakpoint
CREATE INDEX `api_keys_user_created_idx` ON `api_keys` (`user_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `api_rate_windows` (
	`api_key_id` text NOT NULL,
	`window_started_at` integer NOT NULL,
	`request_count` integer DEFAULT 0 NOT NULL,
	`scan_count` integer DEFAULT 0 NOT NULL,
	PRIMARY KEY(`api_key_id`, `window_started_at`),
	FOREIGN KEY (`api_key_id`) REFERENCES `api_keys`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `api_rate_windows_started_idx` ON `api_rate_windows` (`window_started_at`);--> statement-breakpoint
CREATE TABLE `api_usage_daily` (
	`api_key_id` text NOT NULL,
	`usage_date` text NOT NULL,
	`request_count` integer DEFAULT 0 NOT NULL,
	`scan_count` integer DEFAULT 0 NOT NULL,
	`last_request_at` integer NOT NULL,
	PRIMARY KEY(`api_key_id`, `usage_date`),
	FOREIGN KEY (`api_key_id`) REFERENCES `api_keys`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `api_usage_daily_date_idx` ON `api_usage_daily` (`usage_date`);--> statement-breakpoint
CREATE TABLE `oauth_login_attempts` (
	`state_hash` text PRIMARY KEY NOT NULL,
	`code_verifier` text NOT NULL,
	`redirect_to` text DEFAULT '/account' NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `oauth_login_attempts_expires_idx` ON `oauth_login_attempts` (`expires_at`);--> statement-breakpoint
CREATE TABLE `recon_scan_stages` (
	`scan_id` text NOT NULL,
	`stage` text NOT NULL,
	`result_json` text NOT NULL,
	`duration_ms` integer DEFAULT 0 NOT NULL,
	`completed_at` integer NOT NULL,
	PRIMARY KEY(`scan_id`, `stage`),
	FOREIGN KEY (`scan_id`) REFERENCES `recon_scans`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `recon_scan_stages_scan_completed_idx` ON `recon_scan_stages` (`scan_id`,`completed_at`);--> statement-breakpoint
CREATE TABLE `user_domains` (
	`user_id` text NOT NULL,
	`domain_id` text NOT NULL,
	`first_requested_at` integer NOT NULL,
	`last_requested_at` integer NOT NULL,
	PRIMARY KEY(`user_id`, `domain_id`),
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `user_domains_domain_idx` ON `user_domains` (`domain_id`);--> statement-breakpoint
CREATE TABLE `user_sessions` (
	`token_hash` text PRIMARY KEY NOT NULL,
	`user_id` text NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`revoked_at` integer,
	`user_agent` text,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `user_sessions_user_expires_idx` ON `user_sessions` (`user_id`,`expires_at`);--> statement-breakpoint
CREATE TABLE `users` (
	`id` text PRIMARY KEY NOT NULL,
	`github_user_id` text NOT NULL,
	`github_login` text NOT NULL,
	`email` text,
	`name` text,
	`avatar_url` text,
	`status` text DEFAULT 'active' NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`last_login_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `users_github_user_id_unique` ON `users` (`github_user_id`);--> statement-breakpoint
CREATE INDEX `users_github_login_idx` ON `users` (`github_login`);--> statement-breakpoint
ALTER TABLE `recon_scans` ADD `user_id` text;--> statement-breakpoint
ALTER TABLE `recon_scans` ADD `api_key_id` text;--> statement-breakpoint
ALTER TABLE `recon_scans` ADD `requested_via` text DEFAULT 'web' NOT NULL;