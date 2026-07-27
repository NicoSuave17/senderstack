CREATE TABLE `checks` (
	`id` text PRIMARY KEY NOT NULL,
	`domain_id` text NOT NULL,
	`checked_at` integer NOT NULL,
	`status` text NOT NULL,
	`root_record` text,
	`lookup_count` integer DEFAULT 0 NOT NULL,
	`duration_ms` integer DEFAULT 0 NOT NULL,
	`error` text,
	`result_json` text NOT NULL,
	`created_at` text DEFAULT CURRENT_TIMESTAMP NOT NULL,
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `checks_domain_checked_idx` ON `checks` (`domain_id`,`checked_at`);--> statement-breakpoint
CREATE TABLE `domain_tools` (
	`domain_id` text NOT NULL,
	`tool_id` text NOT NULL,
	`evidence_json` text DEFAULT '[]' NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`active` integer DEFAULT true NOT NULL,
	PRIMARY KEY(`domain_id`, `tool_id`),
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tool_id`) REFERENCES `tools`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `domain_tools_domain_active_idx` ON `domain_tools` (`domain_id`,`active`);--> statement-breakpoint
CREATE TABLE `domains` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`spf_record` text,
	`status` text DEFAULT 'unchecked' NOT NULL,
	`added_at` integer NOT NULL,
	`last_checked_at` integer,
	`last_success_at` integer,
	`last_error` text,
	`lookup_count` integer DEFAULT 0 NOT NULL,
	`tool_count` integer DEFAULT 0 NOT NULL,
	`warning_count` integer DEFAULT 0 NOT NULL,
	`latest_result_json` text
);
--> statement-breakpoint
CREATE UNIQUE INDEX `domains_name_unique` ON `domains` (`name`);--> statement-breakpoint
CREATE INDEX `domains_last_checked_idx` ON `domains` (`last_checked_at`);--> statement-breakpoint
CREATE TABLE `tools` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`category` text NOT NULL,
	`description` text NOT NULL,
	`homepage` text
);
