-- Who ingested each evidence and verification record: the actor that made the request, as
-- authenticated, and its kind. A source label inside the record is written by the sender and
-- cannot show this. Rows stored before this migration keep NULL: their ingesting actor was
-- not recorded, and they are judged by the earlier rules only. Adding nullable columns
-- rewrites no row, so the append-only triggers on both tables are not involved.
ALTER TABLE "Evidence" ADD COLUMN "ingestedBy" TEXT, ADD COLUMN "ingestedByKind" TEXT;
ALTER TABLE "Verification" ADD COLUMN "ingestedBy" TEXT, ADD COLUMN "ingestedByKind" TEXT;
