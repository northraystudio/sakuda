ALTER TABLE `scans` ADD `token_refresh` text;--> statement-breakpoint
ALTER TABLE `sites` ADD `token_refresh` text;--> statement-breakpoint
ALTER TABLE `sites` ADD `refresh_token_enc` blob;