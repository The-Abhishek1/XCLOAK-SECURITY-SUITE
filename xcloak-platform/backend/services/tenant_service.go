package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"xcloak-platform/auth"
	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

// CreateTenantResult holds the new tenant and an optional invite link (set
// when email delivery is unavailable so the caller can share it manually).
type CreateTenantResult struct {
	Tenant     *models.Tenant
	InviteLink string // non-empty when email could not be sent
}

// CreateTenant provisions a tenant and invites its first administrator.
func CreateTenant(name, slug, adminUsername, adminEmail string) (*CreateTenantResult, error) {

	tenant, err := repositories.CreateTenant(name, slug)
	if err != nil {
		return nil, err
	}

	invite, err := InviteUser(context.Background(), adminUsername, adminEmail, "admin", tenant.ID)
	if err != nil {
		repositories.DeleteTenant(tenant.ID) // #nosec G104 -- error is intentionally ignored at this call site
		return nil, fmt.Errorf("tenant created but failed to invite first admin: %w", err)
	}
	SeedDefaultDetectionRules(context.Background(), tenant.ID)
	LogEvent("CREATE_TENANT", fmt.Sprintf("%s (%s), first admin: %s", name, slug, adminUsername), "platform_admin")
	return &CreateTenantResult{Tenant: tenant, InviteLink: invite.Link}, nil
}

// SelfServeSignup provisions a brand-new tenant and its first admin user
// without requiring SMTP. It copies the platform's seeded Sigma rules
// (tenant_id=1) into the new tenant so it starts with a full detection library.
// On success it returns a ready-to-use JWT so the caller can set the auth
// cookie immediately — no separate login step needed.
func SelfServeSignup(orgName, slug, username, email, password string) (string, error) {
	orgName = strings.TrimSpace(orgName)
	slug = strings.TrimSpace(slug)
	username = strings.TrimSpace(username)
	email = strings.TrimSpace(email)

	if orgName == "" || slug == "" || username == "" || email == "" {
		return "", errors.New("all fields are required")
	}
	// The tenant this password belongs to doesn't exist yet — validate
	// against the built-in default policy, same as the /auth/register
	// bootstrap path.
	defaultPolicy, _ := repositories.GetSecurityPolicy(0) // #nosec G104 -- error is intentionally ignored at this call site
	if err := ValidatePasswordComplexity(password, defaultPolicy); err != nil {
		return "", err
	}
	if !isValidSlug(slug) {
		return "", errors.New("slug must be lowercase letters, numbers, and hyphens only")
	}

	var exists bool
	database.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE username=$1 OR email=$2)`, username, email).Scan(&exists) // #nosec G104 -- error is intentionally ignored at this call site
	if exists {
		return "", errors.New("a user with that username or email already exists")
	}

	tenant, err := repositories.CreateTenant(orgName, slug)
	if err != nil {
		if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
			return "", errors.New("an organization with that slug already exists")
		}
		return "", err
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		repositories.DeleteTenant(tenant.ID) // #nosec G104 -- error is intentionally ignored at this call site
		return "", err
	}

	var userID int
	err = database.DB.QueryRow(`
		INSERT INTO users (username, email, password_hash, role, tenant_id, is_active)
		VALUES ($1, $2, $3, 'admin', $4, TRUE)
		RETURNING id
	`, username, email, hash, tenant.ID).Scan(&userID)
	if err != nil {
		repositories.DeleteTenant(tenant.ID) // #nosec G104 -- error is intentionally ignored at this call site
		return "", err
	}

	// Provision a 14-day trial subscription immediately so admin consoles and
	// billing endpoints always see a real subscription record from day one.
	_ = repositories.EnsureSubscription(tenant.ID) // #nosec G104 -- error is intentionally ignored at this call site

	// Seed built-in Sigma rules (cloned from tenant 1) and baseline YARA rules
	// so every new workspace has immediate Day-1 detection coverage.
	SeedDefaultDetectionRules(context.Background(), tenant.ID)

	token, err := auth.GenerateJWT(userID, username, "admin", tenant.ID, false, 0)
	if err != nil {
		return "", err
	}

	LogEvent("SELF_SERVE_SIGNUP", fmt.Sprintf("New org: %s (%s), admin: %s", orgName, slug, username), username)
	return token, nil
}

// SeedDefaultDetectionRules populates a newly provisioned tenant with the
// platform's built-in Sigma rule library (read under tenant 1 RLS, inserted
// under target tenant RLS) plus a baseline set of production YARA signatures.
func SeedDefaultDetectionRules(ctx context.Context, tenantID int) {
	type sigmaTemplate struct {
		Title, Description, Severity, MitreTactic, MitreTechnique, MitreName string
		LogsourceCat, LogsourceProd, LogsourceSvc, Status, Condition         string
		Tags, FalsePositives, References, Keywords, Selections               []byte
		Enabled                                                              bool
	}

	var templates []sigmaTemplate
	if tenantID != 1 {
		_ = database.WithTenantTx(ctx, 1, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
			rows, err := tx.QueryContext(ctx, `
				SELECT title, COALESCE(description,''), COALESCE(severity,'medium'),
				       COALESCE(mitre_tactic,''), COALESCE(mitre_technique,''), COALESCE(mitre_name,''),
				       COALESCE(logsource_cat,''), COALESCE(logsource_prod,''), COALESCE(logsource_svc,''),
				       COALESCE(status,'experimental'), COALESCE(condition,''),
				       COALESCE(tags,'[]'::jsonb), COALESCE(falsepositives,'[]'::jsonb),
				       COALESCE("references",'[]'::jsonb), COALESCE(keywords,'[]'::jsonb),
				       COALESCE(selections,'{}'::jsonb), enabled
				FROM sigma_rules
				WHERE tenant_id = 1
			`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var r sigmaTemplate
				if err := rows.Scan(
					&r.Title, &r.Description, &r.Severity,
					&r.MitreTactic, &r.MitreTechnique, &r.MitreName,
					&r.LogsourceCat, &r.LogsourceProd, &r.LogsourceSvc,
					&r.Status, &r.Condition,
					&r.Tags, &r.FalsePositives, &r.References, &r.Keywords, &r.Selections,
					&r.Enabled,
				); err == nil {
					templates = append(templates, r)
				}
			}
			return rows.Err()
		})
	}

	_ = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error { // #nosec G104 -- error is intentionally ignored at this call site
		for _, r := range templates {
			// #nosec G104 -- error is intentionally ignored at this call site
			_, _ = tx.ExecContext(ctx, `
				INSERT INTO sigma_rules
				  (title, description, severity, mitre_tactic, mitre_technique, mitre_name,
				   logsource_cat, logsource_prod, logsource_svc, status,
				   tags, falsepositives, "references", keywords, selections, condition, enabled, tenant_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
				ON CONFLICT (tenant_id, title) DO NOTHING
			`, r.Title, r.Description, r.Severity, r.MitreTactic, r.MitreTechnique, r.MitreName,
				r.LogsourceCat, r.LogsourceProd, r.LogsourceSvc, r.Status,
				r.Tags, r.FalsePositives, r.References, r.Keywords, r.Selections, r.Condition, r.Enabled, tenantID)
		}

		// Seed baseline YARA rules if tenant has none yet.
		var yaraCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM yara_rules WHERE tenant_id = $1`, tenantID).Scan(&yaraCount); err == nil && yaraCount == 0 {
			defaults := []struct{ Name, Desc, Content string }{
				{
					Name: "EICAR_Test_File",
					Desc: "Standard EICAR anti-malware test signature for safe end-to-end YARA verification",
					Content: `rule EICAR_Test_File {
  meta:
    description = "Standard EICAR anti-malware test string"
    severity = "high"
  strings:
    $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar
}`,
				},
				{
					Name: "Linux_Reverse_Shell_Patterns",
					Desc: "Detects common bash, python, perl, and netcat interactive reverse shell payloads",
					Content: `rule Linux_Reverse_Shell_Patterns {
  meta:
    description = "Common interactive reverse shell one-liners"
    severity = "critical"
  strings:
    $bash_tcp = "/dev/tcp/" nocase
    $nc_exec  = "nc -e /bin/" nocase
    $py_pty   = "pty.spawn(\"/bin/" nocase
    $mkfifo   = "mkfifo /tmp/" nocase
  condition:
    any of them
}`,
				},
				{
					Name: "Generic_Webshell_Indicators",
					Desc: "Detects classic PHP/JSP/ASP webshell execution primitives",
					Content: `rule Generic_Webshell_Indicators {
  meta:
    description = "Common PHP/JSP webshell command execution primitives"
    severity = "high"
  strings:
    $php1 = "eval(base64_decode(" nocase
    $php2 = "system($_GET[" nocase
    $php3 = "shell_exec($_POST[" nocase
    $jsp1 = "Runtime.getRuntime().exec(request.getParameter" nocase
  condition:
    any of them
}`,
				},
				{
					Name: "CryptoMiner_Stratum_Config",
					Desc: "Detects XMRig and Stratum mining pool configuration artifacts",
					Content: `rule CryptoMiner_Stratum_Config {
  meta:
    description = "Cryptocurrency miner stratum/xmrig indicators"
    severity = "medium"
  strings:
    $s1 = "stratum+tcp://" nocase
    $s2 = "stratum+ssl://" nocase
    $s3 = "xmrig" nocase
    $s4 = "randomx" nocase
  condition:
    2 of them
}`,
				},
				{
					Name: "Credential_Dumper_Strings",
					Desc: "Detects Mimikatz and Linux shadow/credential dumping script indicators",
					Content: `rule Credential_Dumper_Strings {
  meta:
    description = "Known credential harvesting tool strings"
    severity = "critical"
  strings:
    $m1 = "sekurlsa::logonpasswords" nocase
    $m2 = "lsadump::sam" nocase
    $m3 = "gentilkiwi" nocase
  condition:
    any of them
}`,
				},
			}
			for _, y := range defaults {
				// #nosec G104 -- error is intentionally ignored at this call site
				_, _ = tx.ExecContext(ctx, `
					INSERT INTO yara_rules (name, description, rule_content, enabled, tenant_id)
					VALUES ($1, $2, $3, true, $4)
				`, y.Name, y.Desc, y.Content, tenantID)
			}
		}

		// Seed baseline mobile MDM compliance policy if tenant has none yet so enrolled
		// Android/iOS devices immediately evaluate posture instead of showing "unknown".
		var mdmPolicyCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mdm_policies WHERE tenant_id = $1`, tenantID).Scan(&mdmPolicyCount); err == nil && mdmPolicyCount == 0 {
			var policyID int
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO mdm_policies (tenant_id, name, description, platforms, is_active)
				VALUES ($1, 'Mobile Security Baseline', 'Default mobile posture baseline requiring encryption, screen lock, no root/jailbreak, and developer mode off.', ARRAY['android','ios'], true)
				RETURNING id
			`, tenantID).Scan(&policyID); err == nil && policyID > 0 {
				baselineRules := []struct{ RuleType, Severity string }{
					{"encryption_required", "critical"},
					{"passcode_required", "high"},
					{"jailbreak_not_allowed", "critical"},
					{"developer_mode_off", "medium"},
				}
				for _, br := range baselineRules {
					// #nosec G104 -- error is intentionally ignored at this call site
					_, _ = tx.ExecContext(ctx, `
						INSERT INTO mdm_policy_rules (policy_id, rule_type, value, severity)
						VALUES ($1, $2, '', $3)
					`, policyID, br.RuleType, br.Severity)
				}
			}
		}
		return nil
	})
}

// isValidSlug allows lowercase ASCII letters, digits, and hyphens; no leading/trailing hyphens.
func isValidSlug(s string) bool {
	if len(s) == 0 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !unicode.IsLower(r) && !unicode.IsDigit(r) && r != '-' {
			return false
		}
	}
	return true
}

func GetTenants() ([]models.Tenant, error) {
	return repositories.GetTenants()
}

func SetTenantActive(id int, active bool) error {
	return repositories.SetTenantActive(id, active)
}

// DeleteTenant permanently removes a tenant and all its data.
// The caller is responsible for the safety checks (not tenant 1, not own tenant).
func DeleteTenant(id int) error {
	err := repositories.DeleteTenant(id)
	if err != nil {
		return err
	}
	LogEvent("DELETE_TENANT", fmt.Sprintf("tenant id=%d permanently deleted", id), "platform_admin")
	return nil
}
