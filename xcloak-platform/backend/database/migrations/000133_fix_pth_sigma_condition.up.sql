-- Migration 133: Fix Pass-the-Hash Sigma rule condition so normal Windows
-- EventID 4624 logons do not false-positive without LogonType 9 (NewCredentials).
UPDATE sigma_rules
SET selections = '{"tools":["sekurlsa::pth","pth-winexe","Invoke-TheHash","pth-net","Overpass-the-Hash"],"logon":["EventID|exact:4624"],"new_creds":["LogonType|exact:9"]}'::jsonb,
    condition  = 'tools or (logon and new_creds)'
WHERE title = 'Pass-the-Hash Attack'
  AND (condition IS NULL OR condition = '');
