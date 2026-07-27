CREATE TABLE `recon_scans` (
	`id` text PRIMARY KEY NOT NULL,
	`domain` text NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`stage_results_json` text DEFAULT '{}' NOT NULL,
	`result_json` text,
	`started_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `recon_scans_updated_idx` ON `recon_scans` (`updated_at`);--> statement-breakpoint
ALTER TABLE `tools` ADD `has_login` integer;