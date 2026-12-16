UPDATE public.vulnerabilities SET source = 'agent' WHERE source = 'osv-debian';
ALTER TABLE public.agents DROP COLUMN package_advisory_assessment;
ALTER TABLE public.endpoint_packages DROP COLUMN source_package, DROP COLUMN source_version;
