package services

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
	"xcloak-platform/database"
)

// ADCredentials holds read-only LDAP/LDAPS Domain Controller bind credentials.
// Encrypted with AES-256-GCM before storage in ad_domains.credentials_enc.
type ADCredentials struct {
	LDAPURL            string `json:"ldap_url,omitempty"`
	BaseDN             string `json:"base_dn,omitempty"`
	BindDN             string `json:"bind_dn,omitempty"`
	BindPassword       string `json:"bind_password,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// ADTestResult summarizes a live read-only LDAP/LDAPS bind + RootDSE check.
type ADTestResult struct {
	Connected       bool   `json:"connected"`
	BaseDN          string `json:"base_dn,omitempty"`
	FunctionalLevel string `json:"functional_level,omitempty"`
	Message         string `json:"message"`
}

// ADSyncSummary summarizes a live LDAP sync or push-ingest batch.
type ADSyncSummary struct {
	DomainID          int      `json:"domain_id,omitempty"`
	Forests           int      `json:"forests"`
	Domains           int      `json:"domains"`
	DomainControllers int      `json:"domain_controllers"`
	Users             int      `json:"users"`
	Computers         int      `json:"computers"`
	GPOs              int      `json:"gpos"`
	Events            int      `json:"events"`
	Attacks           int      `json:"attacks"`
	Warnings          []string `json:"warnings,omitempty"`
	SyncedAt          string   `json:"synced_at"`
}

// ADIngestBatch is the shared normalized payload for POST /api/ad/ingest,
// POST /api/ad/ingest/push (X-AD-Token), and live SyncADDomain.
type ADIngestBatch struct {
	Forests []struct {
		Name            string `json:"name"`
		FunctionalLevel string `json:"functional_level"`
		DomainCount     int    `json:"domain_count"`
		DCCount         int    `json:"dc_count"`
		TrustCount      int    `json:"trust_count"`
		RiskScore       int    `json:"risk_score"`
	} `json:"forests"`
	Domains []struct {
		Name            string `json:"name"`
		NetBIOS         string `json:"netbios"`
		FunctionalLevel string `json:"functional_level"`
		DCCount         int    `json:"dc_count"`
		UserCount       int    `json:"user_count"`
		GroupCount      int    `json:"group_count"`
		ComputerCount   int    `json:"computer_count"`
		GPOCount        int    `json:"gpo_count"`
		OUCount         int    `json:"ou_count"`
		SiteCount       int    `json:"site_count"`
		TrustCount      int    `json:"trust_count"`
		RiskScore       int    `json:"risk_score"`
	} `json:"domains"`
	DomainControllers []struct {
		DomainID        int    `json:"domain_id"`
		Name            string `json:"name"`
		IP              string `json:"ip"`
		OS              string `json:"os"`
		Roles           string `json:"roles"`
		IsGlobalCatalog bool   `json:"is_global_catalog"`
		IsRODC          bool   `json:"is_rodc"`
		Site            string `json:"site"`
		RiskScore       int    `json:"risk_score"`
	} `json:"domain_controllers"`
	Users []struct {
		DomainID             int    `json:"domain_id"`
		SamAccount           string `json:"sam_account"`
		DisplayName          string `json:"display_name"`
		Email                string `json:"email"`
		Department           string `json:"department"`
		Groups               string `json:"groups"`
		IsAdmin              bool   `json:"is_admin"`
		IsServiceAccount     bool   `json:"is_service_account"`
		IsEnabled            *bool  `json:"is_enabled"`
		PasswordNeverExpires bool   `json:"password_never_expires"`
		LastLogon            string `json:"last_logon"`
		LastPasswordChange   string `json:"last_password_change"`
		RiskScore            int    `json:"risk_score"`
	} `json:"users"`
	Computers []struct {
		DomainID                   int    `json:"domain_id"`
		Name                       string `json:"name"`
		OS                         string `json:"os"`
		LastLogon                  string `json:"last_logon"`
		IsEnabled                  *bool  `json:"is_enabled"`
		IsStale                    bool   `json:"is_stale"`
		HasUnconstrainedDelegation bool   `json:"has_unconstrained_delegation"`
		RiskScore                  int    `json:"risk_score"`
	} `json:"computers"`
	Events []struct {
		EventType      string `json:"event_type"`
		Severity       string `json:"severity"`
		SourceUser     string `json:"source_user"`
		SourceComputer string `json:"source_computer"`
		SourceIP       string `json:"source_ip"`
		Target         string `json:"target"`
		AuthType       string `json:"auth_type"`
		Description    string `json:"description"`
		EventID        int    `json:"event_id"`
	} `json:"events"`
	Attacks []struct {
		AttackType     string `json:"attack_type"`
		Severity       string `json:"severity"`
		SourceUser     string `json:"source_user"`
		SourceComputer string `json:"source_computer"`
		SourceIP       string `json:"source_ip"`
		Target         string `json:"target"`
		Technique      string `json:"technique"`
		Description    string `json:"description"`
		MitreTechnique string `json:"mitre_technique"`
	} `json:"attacks"`
	GPOs []struct {
		DomainID  int    `json:"domain_id"`
		Name      string `json:"name"`
		Status    string `json:"status"`
		LinkedOUs string `json:"linked_ous"`
	} `json:"gpos"`
}

// ── AES-256-GCM Encryption & Push Token Helpers ───────────────────────────────

func adCredKey() []byte {
	secret := os.Getenv("ENCRYPTION_KEY")
	if secret == "" {
		secret = os.Getenv("JWT_SECRET")
	}
	if secret == "" {
		secret = "xcloak-ad-cred-dev-fallback-key"
	}
	h := sha256.Sum256([]byte("xcloak:ad_creds:v1:" + secret))
	return h[:]
}

func EncryptADCredentials(creds ADCredentials) (string, error) {
	plain, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(adCredKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plain, nil)
	return "XCLKAD1:" + base64.StdEncoding.EncodeToString(ct), nil
}

func DecryptADCredentials(enc string) (ADCredentials, error) {
	var out ADCredentials
	if !strings.HasPrefix(enc, "XCLKAD1:") {
		return out, fmt.Errorf("invalid encrypted AD credential format")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "XCLKAD1:"))
	if err != nil {
		return out, err
	}
	blk, err := aes.NewCipher(adCredKey())
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return out, err
	}
	if len(raw) < gcm.NonceSize() {
		return out, fmt.Errorf("corrupt encrypted AD credential")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return out, fmt.Errorf("failed to decrypt AD credentials (check ENCRYPTION_KEY)")
	}
	if err := json.Unmarshal(plain, &out); err != nil {
		return out, err
	}
	return out, nil
}

func GenerateADIngestToken() (plain, hash, prefix string, err error) {
	b := make([]byte, 24)
	if _, err = io.ReadFull(rand.Reader, b); err != nil {
		return "", "", "", err
	}
	plain = "xclk_ad_" + hex.EncodeToString(b)
	hash = HashADIngestToken(plain)
	prefix = plain[:15]
	return plain, hash, prefix, nil
}

func HashADIngestToken(plain string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(plain)))
	return hex.EncodeToString(h[:])
}

// ParseADFiletime converts Windows Active Directory 100ns FILETIME (since 1601-01-01)
// into a UTC time.Time. Returns zero time for 0 or MaxInt64 ("never").
func ParseADFiletime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" || s == "9223372036854775807" {
		return time.Time{}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}
	}
	const epochDiff = int64(11644473600) // seconds between 1601-01-01 and 1970-01-01
	unixSec := (v / 10000000) - epochDiff
	if unixSec <= 0 {
		return time.Time{}
	}
	return time.Unix(unixSec, 0).UTC()
}

// MapADFunctionalLevel maps AD numeric domainFunctionality/forestFunctionality to human-readable level.
func MapADFunctionalLevel(code string) string {
	switch strings.TrimSpace(code) {
	case "7":
		return "Windows Server 2016+"
	case "6":
		return "Windows Server 2012 R2"
	case "5":
		return "Windows Server 2012"
	case "4":
		return "Windows Server 2008 R2"
	case "3":
		return "Windows Server 2008"
	default:
		if strings.TrimSpace(code) == "" {
			return "Active Directory"
		}
		return "Level " + strings.TrimSpace(code)
	}
}

// NormalizeADAttackType maps detector/alert names onto the canonical ad_attacks enum.
func NormalizeADAttackType(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "kerberoast"):
		return "kerberoasting"
	case strings.Contains(s, "as-rep") || strings.Contains(s, "as_rep") || strings.Contains(s, "asrep"):
		return "as_rep_roasting"
	case strings.Contains(s, "golden"):
		return "golden_ticket"
	case strings.Contains(s, "silver"):
		return "silver_ticket"
	case strings.Contains(s, "pass-the-ticket") || strings.Contains(s, "pass_the_ticket") || strings.Contains(s, "ptt"):
		return "pass_the_ticket"
	case strings.Contains(s, "pass-the-hash") || strings.Contains(s, "pass_the_hash"):
		return "pass_the_hash"
	case strings.Contains(s, "dcsync"):
		return "dcsync"
	case strings.Contains(s, "dcshadow"):
		return "dcshadow"
	case strings.Contains(s, "skeleton"):
		return "skeleton_key"
	case strings.Contains(s, "ldap") || strings.Contains(s, "enumeration") || strings.Contains(s, "bloodhound") || strings.Contains(s, "sharphound"):
		return "ldap_recon"
	case strings.Contains(s, "psexec"):
		return "lateral_psexec"
	case strings.Contains(s, "spray"):
		return "password_spray"
	default:
		s = strings.ReplaceAll(strings.Split(s, "—")[0], " ", "_")
		return strings.Trim(s, "_")
	}
}

// ── Read-Only LDAP / LDAPS Connector ──────────────────────────────────────────

func dialADLDAP(creds ADCredentials) (*ldap.Conn, error) {
	rawURL := strings.TrimSpace(creds.LDAPURL)
	if rawURL == "" {
		return nil, fmt.Errorf("LDAP(S) URL is required (e.g. ldaps://dc01.corp.local:636)")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return nil, fmt.Errorf("invalid LDAP URL %q (must start with ldaps:// or ldap://)", rawURL)
	}
	if strings.TrimSpace(creds.BindDN) == "" || creds.BindPassword == "" {
		return nil, fmt.Errorf("read-only Bind DN / UPN and Bind Password are required")
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         u.Hostname(),
		InsecureSkipVerify: creds.InsecureSkipVerify, // #nosec G402 -- explicit opt-in for internal AD CS / self-signed DC certs
	}
	conn, err := ldap.DialURL(rawURL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("LDAP dial %s failed: %w", rawURL, err)
	}
	conn.SetTimeout(15 * time.Second)
	if err := conn.Bind(strings.TrimSpace(creds.BindDN), creds.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("LDAP bind failed for %s: %w", creds.BindDN, err)
	}
	return conn, nil
}

// TestADDomainConnection verifies a read-only LDAP(S) bind and reads RootDSE + BaseDN.
func TestADDomainConnection(creds ADCredentials) (ADTestResult, error) {
	conn, err := dialADLDAP(creds)
	if err != nil {
		return ADTestResult{Connected: false, Message: err.Error()}, err
	}
	defer conn.Close()

	baseDN := strings.TrimSpace(creds.BaseDN)
	funcLevel := ""
	rootReq := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=*)", []string{"defaultNamingContext", "domainFunctionality", "forestFunctionality"}, nil)
	if res, rErr := conn.Search(rootReq); rErr == nil && len(res.Entries) > 0 {
		e := res.Entries[0]
		if baseDN == "" {
			baseDN = e.GetAttributeValue("defaultNamingContext")
		}
		funcLevel = MapADFunctionalLevel(e.GetAttributeValue("domainFunctionality"))
	}
	if baseDN == "" {
		err := fmt.Errorf("Base DN could not be determined from RootDSE — please specify Base DN (e.g. DC=corp,DC=local)")
		return ADTestResult{Connected: false, Message: err.Error()}, err
	}
	// Verify read permission on Base DN
	checkReq := ldap.NewSearchRequest(baseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=*)", []string{"distinguishedName"}, nil)
	if _, err := conn.Search(checkReq); err != nil {
		return ADTestResult{Connected: false, BaseDN: baseDN, Message: "Base DN search failed: " + err.Error()}, err
	}
	return ADTestResult{
		Connected:       true,
		BaseDN:          baseDN,
		FunctionalLevel: funcLevel,
		Message:         fmt.Sprintf("Verified read-only LDAP bind to %s (%s)", baseDN, funcLevel),
	}, nil
}

func isADPrivilegedGroup(memberOf []string) bool {
	privTokens := []string{"cn=domain admins", "cn=enterprise admins", "cn=schema admins", "cn=administrators", "cn=account operators", "cn=backup operators"}
	for _, g := range memberOf {
		lg := strings.ToLower(g)
		for _, tok := range privTokens {
			if strings.Contains(lg, tok) {
				return true
			}
		}
	}
	return false
}

func fetchADLDAPBatch(creds ADCredentials, domainID int, domainName string) (ADIngestBatch, []string, error) {
	conn, err := dialADLDAP(creds)
	if err != nil {
		return ADIngestBatch{}, nil, err
	}
	defer conn.Close()

	baseDN := strings.TrimSpace(creds.BaseDN)
	funcLevel := ""
	rootReq := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=*)", []string{"defaultNamingContext", "domainFunctionality"}, nil)
	if res, rErr := conn.Search(rootReq); rErr == nil && len(res.Entries) > 0 {
		if baseDN == "" {
			baseDN = res.Entries[0].GetAttributeValue("defaultNamingContext")
		}
		funcLevel = MapADFunctionalLevel(res.Entries[0].GetAttributeValue("domainFunctionality"))
	}
	if baseDN == "" {
		return ADIngestBatch{}, nil, fmt.Errorf("Base DN is required for AD directory sync")
	}

	var batch ADIngestBatch
	var warnings []string

	// 1. Users
	userReq := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, 15, false,
		"(&(objectClass=user)(objectCategory=person))",
		[]string{"sAMAccountName", "displayName", "mail", "department", "memberOf", "userAccountControl", "servicePrincipalName", "lastLogonTimestamp", "pwdLastSet"}, nil)
	if uRes, uErr := conn.Search(userReq); uErr != nil {
		warnings = append(warnings, "users query skipped: "+uErr.Error())
	} else {
		for _, e := range uRes.Entries {
			sam := strings.TrimSpace(e.GetAttributeValue("sAMAccountName"))
			if sam == "" {
				continue
			}
			uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
			disabled := (uac & 0x0002) != 0
			enabled := !disabled
			pwdNeverExp := (uac & 0x10000) != 0
			memberOf := e.GetAttributeValues("memberOf")
			isAdmin := isADPrivilegedGroup(memberOf)
			isSvc := len(e.GetAttributeValues("servicePrincipalName")) > 0 || strings.HasPrefix(strings.ToLower(sam), "svc")
			lastLogon := ParseADFiletime(e.GetAttributeValue("lastLogonTimestamp"))
			pwdLastSet := ParseADFiletime(e.GetAttributeValue("pwdLastSet"))

			risk := 15
			if isAdmin {
				risk += 35
			}
			if isSvc {
				risk += 20
			}
			if pwdNeverExp {
				risk += 15
			}
			if !lastLogon.IsZero() && time.Since(lastLogon) > 90*24*time.Hour {
				risk += 15
			}
			if risk > 100 {
				risk = 100
			}
			llStr, plsStr := "", ""
			if !lastLogon.IsZero() {
				llStr = lastLogon.Format(time.RFC3339)
			}
			if !pwdLastSet.IsZero() {
				plsStr = pwdLastSet.Format(time.RFC3339)
			}
			batch.Users = append(batch.Users, struct {
				DomainID             int    `json:"domain_id"`
				SamAccount           string `json:"sam_account"`
				DisplayName          string `json:"display_name"`
				Email                string `json:"email"`
				Department           string `json:"department"`
				Groups               string `json:"groups"`
				IsAdmin              bool   `json:"is_admin"`
				IsServiceAccount     bool   `json:"is_service_account"`
				IsEnabled            *bool  `json:"is_enabled"`
				PasswordNeverExpires bool   `json:"password_never_expires"`
				LastLogon            string `json:"last_logon"`
				LastPasswordChange   string `json:"last_password_change"`
				RiskScore            int    `json:"risk_score"`
			}{
				DomainID: domainID, SamAccount: sam, DisplayName: defaultADStr(e.GetAttributeValue("displayName"), sam),
				Email: e.GetAttributeValue("mail"), Department: e.GetAttributeValue("department"),
				Groups: strings.Join(memberOf, "; "), IsAdmin: isAdmin, IsServiceAccount: isSvc,
				IsEnabled: &enabled, PasswordNeverExpires: pwdNeverExp,
				LastLogon: llStr, LastPasswordChange: plsStr, RiskScore: risk,
			})
		}
	}

	// 2. Computers & Domain Controllers
	compReq := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, 15, false,
		"(objectClass=computer)",
		[]string{"cn", "dNSHostName", "operatingSystem", "userAccountControl", "lastLogonTimestamp"}, nil)
	if cRes, cErr := conn.Search(compReq); cErr != nil {
		warnings = append(warnings, "computers query skipped: "+cErr.Error())
	} else {
		for _, e := range cRes.Entries {
			name := defaultADStr(e.GetAttributeValue("dNSHostName"), e.GetAttributeValue("cn"))
			if name == "" {
				continue
			}
			uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
			enabled := (uac & 0x0002) == 0
			isDC := (uac & 0x2000) != 0
			unconstrained := (uac&0x80000) != 0 && !isDC
			lastLogon := ParseADFiletime(e.GetAttributeValue("lastLogonTimestamp"))
			stale := !lastLogon.IsZero() && time.Since(lastLogon) > 180*24*time.Hour
			llStr := ""
			if !lastLogon.IsZero() {
				llStr = lastLogon.Format(time.RFC3339)
			}
			if isDC {
				batch.DomainControllers = append(batch.DomainControllers, struct {
					DomainID        int    `json:"domain_id"`
					Name            string `json:"name"`
					IP              string `json:"ip"`
					OS              string `json:"os"`
					Roles           string `json:"roles"`
					IsGlobalCatalog bool   `json:"is_global_catalog"`
					IsRODC          bool   `json:"is_rodc"`
					Site            string `json:"site"`
					RiskScore       int    `json:"risk_score"`
				}{
					DomainID: domainID, Name: name, OS: e.GetAttributeValue("operatingSystem"),
					Roles: "DC", IsGlobalCatalog: true, RiskScore: 30,
				})
				continue
			}
			risk := 15
			if unconstrained {
				risk += 65
			}
			if stale {
				risk += 20
			}
			if risk > 100 {
				risk = 100
			}
			batch.Computers = append(batch.Computers, struct {
				DomainID                   int    `json:"domain_id"`
				Name                       string `json:"name"`
				OS                         string `json:"os"`
				LastLogon                  string `json:"last_logon"`
				IsEnabled                  *bool  `json:"is_enabled"`
				IsStale                    bool   `json:"is_stale"`
				HasUnconstrainedDelegation bool   `json:"has_unconstrained_delegation"`
				RiskScore                  int    `json:"risk_score"`
			}{
				DomainID: domainID, Name: name, OS: e.GetAttributeValue("operatingSystem"),
				LastLogon: llStr, IsEnabled: &enabled, IsStale: stale,
				HasUnconstrainedDelegation: unconstrained, RiskScore: risk,
			})
		}
	}

	// 3. GPOs, Groups, OUs counts
	gpoReq := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 200, 15, false,
		"(objectClass=groupPolicyContainer)", []string{"displayName", "cn", "whenChanged"}, nil)
	if gRes, gErr := conn.Search(gpoReq); gErr == nil {
		for _, e := range gRes.Entries {
			name := defaultADStr(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn"))
			if name == "" {
				continue
			}
			batch.GPOs = append(batch.GPOs, struct {
				DomainID  int    `json:"domain_id"`
				Name      string `json:"name"`
				Status    string `json:"status"`
				LinkedOUs string `json:"linked_ous"`
			}{DomainID: domainID, Name: name, Status: "enabled", LinkedOUs: baseDN})
		}
	}

	groupCount, ouCount := 0, 0
	if grRes, err := conn.Search(ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, 10, false, "(objectClass=group)", []string{"cn"}, nil)); err == nil {
		groupCount = len(grRes.Entries)
	}
	if ouRes, err := conn.Search(ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, 10, false, "(objectClass=organizationalUnit)", []string{"ou"}, nil)); err == nil {
		ouCount = len(ouRes.Entries)
	}

	batch.Domains = append(batch.Domains, struct {
		Name            string `json:"name"`
		NetBIOS         string `json:"netbios"`
		FunctionalLevel string `json:"functional_level"`
		DCCount         int    `json:"dc_count"`
		UserCount       int    `json:"user_count"`
		GroupCount      int    `json:"group_count"`
		ComputerCount   int    `json:"computer_count"`
		GPOCount        int    `json:"gpo_count"`
		OUCount         int    `json:"ou_count"`
		SiteCount       int    `json:"site_count"`
		TrustCount      int    `json:"trust_count"`
		RiskScore       int    `json:"risk_score"`
	}{
		Name:            domainName,
		FunctionalLevel: funcLevel,
		DCCount:         len(batch.DomainControllers),
		UserCount:       len(batch.Users),
		GroupCount:      groupCount,
		ComputerCount:   len(batch.Computers),
		GPOCount:        len(batch.GPOs),
		OUCount:         ouCount,
	})

	return batch, warnings, nil
}

func defaultADStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func parseOptionalTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Now().UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t
	}
	return time.Now().UTC()
}

// ── Shared Persistence & Domain Metrics Recalculation ─────────────────────────

func PersistADBatch(ctx context.Context, tenantID, defaultDomainID int, batch ADIngestBatch) (ADSyncSummary, error) {
	summary := ADSyncSummary{
		DomainID: defaultDomainID,
		SyncedAt: time.Now().UTC().Format(time.RFC3339),
	}
	touchedDomains := map[int]bool{}
	if defaultDomainID > 0 {
		touchedDomains[defaultDomainID] = true
	}

	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		for _, f := range batch.Forests {
			if strings.TrimSpace(f.Name) == "" {
				continue
			}
			var fid int
			if err := tx.QueryRow(`SELECT id FROM ad_forests WHERE tenant_id=$1 AND LOWER(name)=LOWER($2) LIMIT 1`, tenantID, f.Name).Scan(&fid); err == nil && fid > 0 {
				_, err = tx.Exec(`UPDATE ad_forests SET functional_level=CASE WHEN $1<>'' THEN $1 ELSE functional_level END, domain_count=GREATEST(domain_count,$2), dc_count=GREATEST(dc_count,$3), trust_count=GREATEST(trust_count,$4), risk_score=GREATEST(risk_score,$5) WHERE tenant_id=$6 AND id=$7`,
					f.FunctionalLevel, f.DomainCount, f.DCCount, f.TrustCount, f.RiskScore, tenantID, fid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO ad_forests (tenant_id, name, functional_level, domain_count, dc_count, trust_count, risk_score) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
					tenantID, f.Name, f.FunctionalLevel, maxInt(f.DomainCount, 1), f.DCCount, f.TrustCount, f.RiskScore); err != nil {
					return err
				}
			}
			summary.Forests++
		}

		for _, d := range batch.Domains {
			if strings.TrimSpace(d.Name) == "" {
				continue
			}
			var did int
			if err := tx.QueryRow(`SELECT id FROM ad_domains WHERE tenant_id=$1 AND LOWER(name)=LOWER($2) LIMIT 1`, tenantID, d.Name).Scan(&did); err == nil && did > 0 {
				_, err = tx.Exec(`UPDATE ad_domains SET netbios=CASE WHEN $1<>'' THEN $1 ELSE netbios END, functional_level=CASE WHEN $2<>'' THEN $2 ELSE functional_level END, dc_count=CASE WHEN $3>0 THEN $3 ELSE dc_count END, user_count=CASE WHEN $4>0 THEN $4 ELSE user_count END, group_count=CASE WHEN $5>0 THEN $5 ELSE group_count END, computer_count=CASE WHEN $6>0 THEN $6 ELSE computer_count END, gpo_count=CASE WHEN $7>0 THEN $7 ELSE gpo_count END, ou_count=CASE WHEN $8>0 THEN $8 ELSE ou_count END, site_count=CASE WHEN $9>0 THEN $9 ELSE site_count END, trust_count=CASE WHEN $10>0 THEN $10 ELSE trust_count END, risk_score=CASE WHEN $11>0 THEN $11 ELSE risk_score END, status='connected', last_sync=NOW(), last_error='' WHERE tenant_id=$12 AND id=$13`,
					d.NetBIOS, d.FunctionalLevel, d.DCCount, d.UserCount, d.GroupCount, d.ComputerCount, d.GPOCount, d.OUCount, d.SiteCount, d.TrustCount, d.RiskScore, tenantID, did)
				if err != nil {
					return err
				}
			} else {
				if err := tx.QueryRow(`INSERT INTO ad_domains (tenant_id, name, netbios, functional_level, dc_count, user_count, group_count, computer_count, gpo_count, ou_count, site_count, trust_count, risk_score, status, last_sync)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'connected',NOW()) RETURNING id`,
					tenantID, d.Name, d.NetBIOS, d.FunctionalLevel, d.DCCount, d.UserCount, d.GroupCount, d.ComputerCount, d.GPOCount, d.OUCount, d.SiteCount, d.TrustCount, d.RiskScore).Scan(&did); err != nil {
					return err
				}
			}
			// Auto-ensure a forest row exists for the synced domain
			var fCnt int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM ad_forests WHERE tenant_id=$1`, tenantID).Scan(&fCnt)
			if fCnt == 0 {
				_, _ = tx.Exec(`INSERT INTO ad_forests (tenant_id, name, functional_level, domain_count, dc_count, trust_count, risk_score) VALUES ($1,$2,$3,1,$4,$5,$6)`,
					tenantID, d.Name, d.FunctionalLevel, d.DCCount, d.TrustCount, d.RiskScore)
				summary.Forests++
			}
			if defaultDomainID == 0 {
				defaultDomainID = did
				summary.DomainID = did
			}
			touchedDomains[did] = true
			summary.Domains++
		}

		for _, dc := range batch.DomainControllers {
			if strings.TrimSpace(dc.Name) == "" {
				continue
			}
			did := dc.DomainID
			if did <= 0 {
				did = defaultDomainID
			}
			if did > 0 {
				touchedDomains[did] = true
			}
			var dcid int
			if err := tx.QueryRow(`SELECT id FROM ad_domain_controllers WHERE tenant_id=$1 AND LOWER(name)=LOWER($2) LIMIT 1`, tenantID, dc.Name).Scan(&dcid); err == nil && dcid > 0 {
				_, err = tx.Exec(`UPDATE ad_domain_controllers SET domain_id=$1, ip=CASE WHEN $2<>'' THEN $2 ELSE ip END, os=CASE WHEN $3<>'' THEN $3 ELSE os END, roles=CASE WHEN $4<>'' THEN $4 ELSE roles END, is_global_catalog=$5, is_rodc=$6, site=CASE WHEN $7<>'' THEN $7 ELSE site END, risk_score=$8, last_seen=NOW() WHERE tenant_id=$9 AND id=$10`,
					did, dc.IP, dc.OS, dc.Roles, dc.IsGlobalCatalog, dc.IsRODC, dc.Site, dc.RiskScore, tenantID, dcid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO ad_domain_controllers (tenant_id, domain_id, name, ip, os, roles, is_global_catalog, is_rodc, site, risk_score, last_seen)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NOW())`,
					tenantID, did, dc.Name, dc.IP, dc.OS, defaultADStr(dc.Roles, "DC"), dc.IsGlobalCatalog, dc.IsRODC, dc.Site, dc.RiskScore); err != nil {
					return err
				}
			}
			summary.DomainControllers++
		}

		for _, u := range batch.Users {
			if strings.TrimSpace(u.SamAccount) == "" {
				continue
			}
			did := u.DomainID
			if did <= 0 {
				did = defaultDomainID
			}
			if did > 0 {
				touchedDomains[did] = true
			}
			enabled := true
			if u.IsEnabled != nil {
				enabled = *u.IsEnabled
			}
			lastLogon := parseOptionalTime(u.LastLogon)
			lastPwd := parseOptionalTime(u.LastPasswordChange)
			var uid int
			if err := tx.QueryRow(`SELECT id FROM ad_users WHERE tenant_id=$1 AND LOWER(sam_account)=LOWER($2) LIMIT 1`, tenantID, u.SamAccount).Scan(&uid); err == nil && uid > 0 {
				_, err = tx.Exec(`UPDATE ad_users SET domain_id=$1, display_name=$2, email=$3, department=$4, groups=$5, is_admin=$6, is_service_account=$7, is_enabled=$8, password_never_expires=$9, last_logon=$10, last_password_change=$11, risk_score=$12 WHERE tenant_id=$13 AND id=$14`,
					did, u.DisplayName, u.Email, u.Department, u.Groups, u.IsAdmin, u.IsServiceAccount, enabled, u.PasswordNeverExpires, lastLogon, lastPwd, u.RiskScore, tenantID, uid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO ad_users (tenant_id, domain_id, sam_account, display_name, email, department, groups, is_admin, is_service_account, is_enabled, password_never_expires, last_logon, last_password_change, risk_score)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
					tenantID, did, u.SamAccount, u.DisplayName, u.Email, u.Department, u.Groups, u.IsAdmin, u.IsServiceAccount, enabled, u.PasswordNeverExpires, lastLogon, lastPwd, u.RiskScore); err != nil {
					return err
				}
			}
			summary.Users++
		}

		for _, comp := range batch.Computers {
			if strings.TrimSpace(comp.Name) == "" {
				continue
			}
			did := comp.DomainID
			if did <= 0 {
				did = defaultDomainID
			}
			if did > 0 {
				touchedDomains[did] = true
			}
			enabled := true
			if comp.IsEnabled != nil {
				enabled = *comp.IsEnabled
			}
			lastLogon := parseOptionalTime(comp.LastLogon)
			var cid int
			if err := tx.QueryRow(`SELECT id FROM ad_computers WHERE tenant_id=$1 AND LOWER(name)=LOWER($2) LIMIT 1`, tenantID, comp.Name).Scan(&cid); err == nil && cid > 0 {
				_, err = tx.Exec(`UPDATE ad_computers SET domain_id=$1, os=$2, last_logon=$3, is_enabled=$4, is_stale=$5, has_unconstrained_delegation=$6, risk_score=$7 WHERE tenant_id=$8 AND id=$9`,
					did, comp.OS, lastLogon, enabled, comp.IsStale, comp.HasUnconstrainedDelegation, comp.RiskScore, tenantID, cid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO ad_computers (tenant_id, domain_id, name, os, last_logon, is_enabled, is_stale, has_unconstrained_delegation, risk_score)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					tenantID, did, comp.Name, comp.OS, lastLogon, enabled, comp.IsStale, comp.HasUnconstrainedDelegation, comp.RiskScore); err != nil {
					return err
				}
			}
			summary.Computers++
		}

		for _, ev := range batch.Events {
			if strings.TrimSpace(ev.EventType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_events (tenant_id, event_type, severity, source_user, source_computer, source_ip, target, auth_type, description, event_id, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open')`,
				tenantID, ev.EventType, defaultADStr(ev.Severity, "medium"), ev.SourceUser, ev.SourceComputer, ev.SourceIP, ev.Target, ev.AuthType, ev.Description, ev.EventID); err != nil {
				return err
			}
			summary.Events++
		}

		for _, a := range batch.Attacks {
			if strings.TrimSpace(a.AttackType) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO ad_attacks (tenant_id, attack_type, severity, source_user, source_computer, source_ip, target, technique, description, mitre_technique, status)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open')`,
				tenantID, NormalizeADAttackType(a.AttackType), defaultADStr(a.Severity, "high"), a.SourceUser, a.SourceComputer, a.SourceIP, a.Target, a.Technique, a.Description, a.MitreTechnique); err != nil {
				return err
			}
			summary.Attacks++
		}

		for _, g := range batch.GPOs {
			if strings.TrimSpace(g.Name) == "" {
				continue
			}
			did := g.DomainID
			if did <= 0 {
				did = defaultDomainID
			}
			if did > 0 {
				touchedDomains[did] = true
			}
			var gid int
			if err := tx.QueryRow(`SELECT id FROM ad_gpo WHERE tenant_id=$1 AND domain_id=$2 AND LOWER(name)=LOWER($3) LIMIT 1`, tenantID, did, g.Name).Scan(&gid); err == nil && gid > 0 {
				_, err = tx.Exec(`UPDATE ad_gpo SET status=$1, linked_ous=$2, last_modified=NOW() WHERE tenant_id=$3 AND id=$4`,
					defaultADStr(g.Status, "enabled"), g.LinkedOUs, tenantID, gid)
				if err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(`INSERT INTO ad_gpo (tenant_id, domain_id, name, status, linked_ous, last_modified)
					VALUES ($1,$2,$3,$4,$5,NOW())`,
					tenantID, did, g.Name, defaultADStr(g.Status, "enabled"), g.LinkedOUs); err != nil {
					return err
				}
			}
			summary.GPOs++
		}

		for did := range touchedDomains {
			_ = RecalculateADDomainMetrics(tx, tenantID, did)
		}
		return nil
	})
	return summary, err
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func RecalculateADDomainMetrics(tx *sql.Tx, tenantID, domainID int) error {
	var dcCnt, uCnt, cCnt, gpoCnt, unconstrCnt, highRiskUsers int
	var avgUserRisk float64
	_ = tx.QueryRow(`SELECT COUNT(*) FROM ad_domain_controllers WHERE tenant_id=$1 AND domain_id=$2`, tenantID, domainID).Scan(&dcCnt)
	_ = tx.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE risk_score>70), COALESCE(AVG(risk_score),0) FROM ad_users WHERE tenant_id=$1 AND domain_id=$2`, tenantID, domainID).Scan(&uCnt, &highRiskUsers, &avgUserRisk)
	_ = tx.QueryRow(`SELECT COUNT(*), COUNT(*) FILTER (WHERE has_unconstrained_delegation=true) FROM ad_computers WHERE tenant_id=$1 AND domain_id=$2`, tenantID, domainID).Scan(&cCnt, &unconstrCnt)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM ad_gpo WHERE tenant_id=$1 AND domain_id=$2`, tenantID, domainID).Scan(&gpoCnt)

	risk := int(avgUserRisk) + unconstrCnt*15 + highRiskUsers*5
	if risk > 100 {
		risk = 100
	}
	_, err := tx.Exec(`
		UPDATE ad_domains
		SET dc_count = CASE WHEN $1 > 0 THEN $1 ELSE dc_count END,
		    user_count = CASE WHEN $2 > 0 THEN $2 ELSE user_count END,
		    computer_count = CASE WHEN $3 > 0 THEN $3 ELSE computer_count END,
		    gpo_count = CASE WHEN $4 > 0 THEN $4 ELSE gpo_count END,
		    risk_score = CASE WHEN $5 > 0 THEN $5 ELSE risk_score END,
		    status = 'connected',
		    last_sync = NOW(),
		    last_error = ''
		WHERE tenant_id=$6 AND id=$7`,
		dcCnt, uCnt, cCnt, gpoCnt, risk, tenantID, domainID)
	return err
}

// SyncADDomain executes a live read-only LDAP/LDAPS directory sync for an API-mode domain.
func SyncADDomain(ctx context.Context, tenantID, domainID int) (ADSyncSummary, error) {
	var name, mode, credEnc string
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT name, COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'') FROM ad_domains WHERE tenant_id=$1 AND id=$2`, tenantID, domainID).Scan(&name, &mode, &credEnc)
	})
	if err != nil {
		return ADSyncSummary{}, fmt.Errorf("AD domain #%d not found", domainID)
	}
	if mode != "ldap" || credEnc == "" {
		return ADSyncSummary{}, fmt.Errorf("domain #%d is in push-ingest mode (no LDAP credentials stored)", domainID)
	}
	creds, err := DecryptADCredentials(credEnc)
	if err != nil {
		recordADDomainError(ctx, tenantID, domainID, err.Error())
		return ADSyncSummary{}, err
	}
	batch, warnings, err := fetchADLDAPBatch(creds, domainID, name)
	if err != nil {
		recordADDomainError(ctx, tenantID, domainID, err.Error())
		return ADSyncSummary{}, err
	}
	summary, err := PersistADBatch(ctx, tenantID, domainID, batch)
	if err != nil {
		recordADDomainError(ctx, tenantID, domainID, err.Error())
		return ADSyncSummary{}, err
	}
	summary.Warnings = warnings
	return summary, nil
}

func recordADDomainError(ctx context.Context, tenantID, domainID int, msg string) {
	if len(msg) > 400 {
		msg = msg[:400]
	}
	_ = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE ad_domains SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, msg, tenantID, domainID)
		return err
	})
}

