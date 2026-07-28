CREATE TABLE `ghunt_email_lookups` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`status` text NOT NULL,
	`result_json` text NOT NULL,
	`user_id` text,
	`checked_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `ghunt_email_lookups_email_checked_idx` ON `ghunt_email_lookups` (`email`,`checked_at`);--> statement-breakpoint
CREATE INDEX `ghunt_email_lookups_user_checked_idx` ON `ghunt_email_lookups` (`user_id`,`checked_at`);--> statement-breakpoint
CREATE TABLE `ghunt_email_profiles` (
	`email` text PRIMARY KEY NOT NULL,
	`gaia_id` text,
	`profile_json` text NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `ghunt_email_profiles_gaia_idx` ON `ghunt_email_profiles` (`gaia_id`);--> statement-breakpoint
CREATE INDEX `ghunt_email_profiles_last_seen_idx` ON `ghunt_email_profiles` (`last_seen`);
