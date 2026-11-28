-- Additive: a target Magnus reports as skipped keeps its reason instead of looking gone.
ALTER TABLE "security_targets" ADD COLUMN "skippedReason" TEXT;
ALTER TABLE "security_targets" ADD COLUMN "skippedAt" TIMESTAMP(3);
