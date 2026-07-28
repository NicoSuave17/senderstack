CREATE TABLE `spider_usage_daily` (
	`principal_id` text NOT NULL,
	`usage_date` text NOT NULL,
	`request_count` integer DEFAULT 0 NOT NULL,
	`credits_reserved` integer DEFAULT 0 NOT NULL,
	`last_request_at` integer NOT NULL,
	PRIMARY KEY(`principal_id`, `usage_date`)
);
--> statement-breakpoint
CREATE INDEX `spider_usage_daily_date_idx` ON `spider_usage_daily` (`usage_date`);