-- Analyst queries can include raw text and identifiers. Sharing with viewers
-- starts off for existing searches and must be enabled explicitly.
ALTER TABLE public.saved_log_searches ADD COLUMN shared_with_viewers boolean NOT NULL DEFAULT false;
