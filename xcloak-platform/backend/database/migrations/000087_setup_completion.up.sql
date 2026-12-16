ALTER TABLE public.tenants ADD COLUMN initial_setup_completed_at timestamptz;

-- Existing deployments with an administrator have already completed setup,
-- even if they used an older registration path to create the account.
DO $$
BEGIN
    PERFORM set_config('app.tenant_id', '1', true);
    UPDATE public.tenants
    SET initial_setup_completed_at = now()
    WHERE id = 1 AND EXISTS (SELECT 1 FROM public.users WHERE tenant_id = 1);
END
$$;
