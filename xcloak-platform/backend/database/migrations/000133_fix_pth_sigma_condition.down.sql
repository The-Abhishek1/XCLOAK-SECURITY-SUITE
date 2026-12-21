-- Rollback migration 133 (restore prior unconstrained condition if needed)
UPDATE sigma_rules
SET selections = '{}'::jsonb,
    condition  = ''
WHERE title = 'Pass-the-Hash Attack'
  AND condition = 'tools or (logon and new_creds)';
