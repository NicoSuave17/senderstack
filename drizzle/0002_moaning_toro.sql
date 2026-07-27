CREATE TABLE `ct_subdomains` (
	`domain_id` text NOT NULL,
	`subdomain` text NOT NULL,
	`source` text NOT NULL,
	`addresses_json` text DEFAULT '[]' NOT NULL,
	`cname` text,
	`first_seen_in_ct` text,
	`last_seen_in_ct` text,
	`sensitive` integer DEFAULT false NOT NULL,
	`last_checked_at` integer NOT NULL,
	PRIMARY KEY(`domain_id`, `subdomain`),
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `ct_subdomains_domain_source_idx` ON `ct_subdomains` (`domain_id`,`source`);--> statement-breakpoint
CREATE INDEX `ct_subdomains_subdomain_idx` ON `ct_subdomains` (`subdomain`);--> statement-breakpoint
CREATE TABLE `domain_asns` (
	`domain_id` text NOT NULL,
	`asn` text NOT NULL,
	`org_name` text NOT NULL,
	`prefix` text NOT NULL,
	`classification` text NOT NULL,
	`source_ip` text NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	PRIMARY KEY(`domain_id`, `asn`, `prefix`),
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `domain_asns_domain_idx` ON `domain_asns` (`domain_id`);--> statement-breakpoint
CREATE INDEX `domain_asns_asn_idx` ON `domain_asns` (`asn`);--> statement-breakpoint
CREATE TABLE `domain_certificates` (
	`domain_id` text NOT NULL,
	`source` text NOT NULL,
	`subject` text DEFAULT '' NOT NULL,
	`issuer` text,
	`expires_at` text,
	`grade` text,
	`sans_json` text DEFAULT '[]' NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	PRIMARY KEY(`domain_id`, `source`, `subject`),
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `domain_certificates_domain_idx` ON `domain_certificates` (`domain_id`);--> statement-breakpoint
CREATE INDEX `domain_certificates_expiry_idx` ON `domain_certificates` (`expires_at`);--> statement-breakpoint
CREATE TABLE `domain_changes` (
	`id` text PRIMARY KEY NOT NULL,
	`domain_id` text NOT NULL,
	`change_type` text NOT NULL,
	`description` text NOT NULL,
	`detected_at` integer NOT NULL,
	`previous_check_id` text,
	`current_check_id` text NOT NULL,
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `domain_changes_domain_detected_idx` ON `domain_changes` (`domain_id`,`detected_at`);--> statement-breakpoint
CREATE TABLE `domain_fingerprint_observations` (
	`domain_id` text NOT NULL,
	`fingerprint_id` text NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	PRIMARY KEY(`domain_id`, `fingerprint_id`),
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`fingerprint_id`) REFERENCES `fingerprint_observations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `domain_fingerprint_domain_idx` ON `domain_fingerprint_observations` (`domain_id`);--> statement-breakpoint
CREATE TABLE `domain_whois` (
	`domain_id` text PRIMARY KEY NOT NULL,
	`organization` text,
	`registrar` text,
	`created_at` text,
	`expires_at` text,
	`updated_at` text,
	`name_servers_json` text DEFAULT '[]' NOT NULL,
	`last_checked_at` integer NOT NULL,
	FOREIGN KEY (`domain_id`) REFERENCES `domains`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `fingerprint_observations` (
	`id` text PRIMARY KEY NOT NULL,
	`fingerprint_type` text NOT NULL,
	`value` text NOT NULL,
	`sample` text NOT NULL,
	`status` text DEFAULT 'observed' NOT NULL,
	`first_seen_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`domain_count` integer DEFAULT 1 NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `fingerprint_observations_type_value_unique` ON `fingerprint_observations` (`fingerprint_type`,`value`);--> statement-breakpoint
CREATE INDEX `fingerprint_observations_status_domains_idx` ON `fingerprint_observations` (`status`,`domain_count`);--> statement-breakpoint
ALTER TABLE `tools` ADD `severity` text;