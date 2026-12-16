ALTER TABLE public.agents ADD COLUMN anomaly_assessment jsonb;
ALTER TABLE public.anomaly_findings ADD COLUMN assessment_id uuid;
CREATE INDEX idx_anomaly_findings_assessment
    ON public.anomaly_findings (agent_id, assessment_id) WHERE assessment_id IS NOT NULL;
