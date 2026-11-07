ALTER TABLE "scan_runs" ADD COLUMN "started_at" timestamp with time zone;
--> statement-breakpoint
ALTER TABLE "scan_runs" ADD COLUMN "commit_hash" text;
--> statement-breakpoint
ALTER TABLE "scan_runs" ALTER COLUMN "started_at" SET DEFAULT now();
--> statement-breakpoint
ALTER TABLE "sonar_scan_runs" ADD COLUMN "started_at" timestamp with time zone;
--> statement-breakpoint
ALTER TABLE "sonar_scan_runs" ADD COLUMN "commit_hash" text;
--> statement-breakpoint
ALTER TABLE "sonar_scan_runs" ALTER COLUMN "started_at" SET DEFAULT now();
