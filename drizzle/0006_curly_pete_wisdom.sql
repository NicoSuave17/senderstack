CREATE TABLE `email_account_enum` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`service_name` text NOT NULL,
	`service_domain` text NOT NULL,
	`account_exists` integer NOT NULL,
	`detection_method` text NOT NULL,
	`evidence_json` text NOT NULL,
	`recovery_email` text,
	`recovery_phone` text,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL,
	`ttl_expires` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `email_account_enum_unique` ON `email_account_enum` (`email`,`service_domain`);--> statement-breakpoint
CREATE INDEX `email_account_enum_email_idx` ON `email_account_enum` (`email`);--> statement-breakpoint
CREATE INDEX `email_account_enum_ttl_idx` ON `email_account_enum` (`ttl_expires`);--> statement-breakpoint
CREATE TABLE `email_breach_records` (
	`id` text PRIMARY KEY NOT NULL,
	`email_lookup_id` text NOT NULL,
	`breach_name` text NOT NULL,
	`breach_date` text,
	`data_classes_json` text DEFAULT '[]' NOT NULL,
	`source` text NOT NULL,
	`description` text,
	`verified` integer DEFAULT false NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL,
	FOREIGN KEY (`email_lookup_id`) REFERENCES `email_lookups`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `email_breach_unique` ON `email_breach_records` (`email_lookup_id`,`breach_name`,`source`);--> statement-breakpoint
CREATE INDEX `email_breach_lookup_idx` ON `email_breach_records` (`email_lookup_id`);--> statement-breakpoint
CREATE TABLE `email_google_profiles` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`gaia_id` text,
	`display_name` text,
	`profile_photo_url` text,
	`account_type` text NOT NULL,
	`workspace_domain` text,
	`services_json` text DEFAULT '[]' NOT NULL,
	`youtube_channel_url` text,
	`maps_reviews_public` integer,
	`maps_reviews_count` integer,
	`calendar_public` integer,
	`calendar_exposure_level` text,
	`last_profile_edit` text,
	`other_usernames_json` text DEFAULT '[]' NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL,
	`ttl_expires` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `email_google_profiles_email_unique` ON `email_google_profiles` (`email`);--> statement-breakpoint
CREATE INDEX `email_google_profiles_gaia_idx` ON `email_google_profiles` (`gaia_id`);--> statement-breakpoint
CREATE INDEX `email_google_profiles_ttl_idx` ON `email_google_profiles` (`ttl_expires`);--> statement-breakpoint
CREATE TABLE `email_lookup_stages` (
	`email_lookup_id` text NOT NULL,
	`stage` text NOT NULL,
	`result_json` text NOT NULL,
	`duration_ms` integer DEFAULT 0 NOT NULL,
	`completed_at` integer NOT NULL,
	PRIMARY KEY(`email_lookup_id`, `stage`),
	FOREIGN KEY (`email_lookup_id`) REFERENCES `email_lookups`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `email_lookup_stages_lookup_completed_idx` ON `email_lookup_stages` (`email_lookup_id`,`completed_at`);--> statement-breakpoint
CREATE TABLE `email_lookups` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`email_domain` text NOT NULL,
	`provider_type` text NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`result_json` text,
	`started_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	`completed_at` integer,
	`user_id` text,
	`api_key_id` text,
	`requested_via` text DEFAULT 'web' NOT NULL
);
--> statement-breakpoint
CREATE INDEX `email_lookups_email_updated_idx` ON `email_lookups` (`email`,`updated_at`);--> statement-breakpoint
CREATE INDEX `email_lookups_updated_idx` ON `email_lookups` (`updated_at`);