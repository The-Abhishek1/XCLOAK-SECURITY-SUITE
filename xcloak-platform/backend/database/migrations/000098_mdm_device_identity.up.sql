-- Keep the links and telemetry of existing endpoints. Their current agent
-- credential can bind a device identity at the next authenticated check-in.
ALTER TABLE public.mdm_devices
    ADD COLUMN device_identity text,
    ADD COLUMN recovery_version bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT mdm_device_identity_format
        CHECK (device_identity ~ '^android-v1:[0-9a-f]{64}$'),
    ADD CONSTRAINT mdm_device_tenant_record UNIQUE (tenant_id, id);

CREATE UNIQUE INDEX mdm_devices_device_identity_key
    ON public.mdm_devices (tenant_id, device_identity) WHERE device_identity IS NOT NULL;

-- Existing grants retain their value and restrictions. The cleartext is
-- available only at creation for new grants.
ALTER TABLE public.mdm_enrollment_tokens RENAME COLUMN token TO token_digest;
ALTER TABLE public.mdm_enrollment_tokens ALTER COLUMN token_digest TYPE bytea
    USING pg_catalog.sha256(pg_catalog.convert_to(token_digest, 'UTF8'));
ALTER TABLE public.mdm_enrollment_tokens
    ADD CONSTRAINT mdm_enrollment_token_digest_length CHECK (octet_length(token_digest) = 32),
    ADD COLUMN target_device_id integer,
    ADD COLUMN recovery_version bigint,
    ADD CONSTRAINT mdm_recovery_target FOREIGN KEY (tenant_id, target_device_id)
        REFERENCES public.mdm_devices (tenant_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT mdm_recovery_grant_scope CHECK (
        (target_device_id IS NULL AND recovery_version IS NULL)
        OR (
            target_device_id IS NOT NULL AND recovery_version IS NOT NULL
            AND max_uses IS NOT DISTINCT FROM 1 AND expires_at IS NOT NULL
            AND platform = 'android'
        )
    );

DROP INDEX public.mdm_enrollment_tokens_token_idx;
CREATE INDEX mdm_enrollment_recovery_target
    ON public.mdm_enrollment_tokens (tenant_id, target_device_id) WHERE target_device_id IS NOT NULL;
