CREATE TABLE `analytics_ids` (
	`id` text PRIMARY KEY NOT NULL,
	`analytics_id` text NOT NULL,
	`type` text NOT NULL,
	`domain` text NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `analytics_ids_id_domain_unique` ON `analytics_ids` (`analytics_id`,`domain`);--> statement-breakpoint
CREATE INDEX `analytics_ids_analytics_id_idx` ON `analytics_ids` (`analytics_id`);--> statement-breakpoint
CREATE INDEX `analytics_ids_analytics_domain_idx` ON `analytics_ids` (`analytics_id`,`domain`);--> statement-breakpoint
CREATE TABLE `passive_dns` (
	`id` text PRIMARY KEY NOT NULL,
	`hostname` text NOT NULL,
	`root_domain` text NOT NULL,
	`record_type` text NOT NULL,
	`value` text NOT NULL,
	`ttl` integer NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL,
	`source` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `passive_dns_observation_unique` ON `passive_dns` (`hostname`,`record_type`,`value`,`source`);--> statement-breakpoint
CREATE INDEX `passive_dns_hostname_idx` ON `passive_dns` (`hostname`);--> statement-breakpoint
CREATE INDEX `passive_dns_value_idx` ON `passive_dns` (`value`);--> statement-breakpoint
CREATE INDEX `passive_dns_root_domain_idx` ON `passive_dns` (`root_domain`);--> statement-breakpoint
CREATE TABLE `subdomain_index` (
	`id` text PRIMARY KEY NOT NULL,
	`subdomain` text NOT NULL,
	`root_domain` text NOT NULL,
	`source` text NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `subdomain_index_observation_unique` ON `subdomain_index` (`subdomain`,`root_domain`,`source`);--> statement-breakpoint
CREATE INDEX `subdomain_index_root_domain_idx` ON `subdomain_index` (`root_domain`);--> statement-breakpoint
CREATE INDEX `subdomain_index_subdomain_idx` ON `subdomain_index` (`subdomain`);--> statement-breakpoint
CREATE TABLE `tech_detections` (
	`id` text PRIMARY KEY NOT NULL,
	`technology_id` text NOT NULL,
	`technology_name` text NOT NULL,
	`domain` text NOT NULL,
	`evidence_json` text DEFAULT '[]' NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL,
	`active` integer DEFAULT true NOT NULL,
	`source` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `tech_detections_technology_domain_unique` ON `tech_detections` (`technology_id`,`domain`);--> statement-breakpoint
CREATE INDEX `tech_detections_technology_idx` ON `tech_detections` (`technology_id`);--> statement-breakpoint
CREATE INDEX `tech_detections_domain_idx` ON `tech_detections` (`domain`);