DROP INDEX public.idx_anomaly_findings_assessment;
ALTER TABLE public.anomaly_findings DROP COLUMN assessment_id;
ALTER TABLE public.agents DROP COLUMN anomaly_assessment;
