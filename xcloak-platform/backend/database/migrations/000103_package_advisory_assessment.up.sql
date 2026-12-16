ALTER TABLE public.endpoint_packages
    ADD COLUMN source_package varchar(255) NOT NULL DEFAULT '',
    ADD COLUMN source_version varchar(255) NOT NULL DEFAULT '';

ALTER TABLE public.agents ADD COLUMN package_advisory_assessment jsonb;

-- Distinguish historical Debian OSV results from scanner imports.
UPDATE public.vulnerabilities SET source = 'osv-debian'
WHERE source = 'agent' AND import_id IS NULL AND plugin_id = ''
  AND name ~ '^(DEBIAN-CVE-[0-9]{4}-[0-9]+|DSA-[0-9]+-[0-9]+|DLA-[0-9]+-[0-9]+)$';
