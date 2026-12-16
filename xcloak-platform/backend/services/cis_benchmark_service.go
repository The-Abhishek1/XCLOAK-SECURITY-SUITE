package services

// The assessment evaluates a limited set of endpoint controls using recorded
// inventory and local policy observations.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
)

// ── Data model ─────────────────────────────────────────────────────────────────

type CISControl struct {
	ID          string `json:"control_id"`
	Platform    string `json:"platform"`
	Profile     string `json:"profile"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Remediation string `json:"remediation"`
}

type CISFinding struct {
	CISControl
	Status    string    `json:"status"`
	Evidence  string    `json:"evidence"`
	CheckedAt time.Time `json:"checked_at"`
}

// ── Linux Level 1 control definitions ─────────────────────────────────────────

var linuxControls = []CISControl{
	// Network Services — unnecessary services should not be installed/running
	{
		ID: "CIS-L-2.2.1", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "medium",
		Title:       "Ensure X Window System is not installed",
		Description: "The X Window System provides a graphical desktop environment unnecessary on servers. It increases the attack surface.",
		Remediation: "apt purge xserver-xorg  OR  dnf remove xorg-x11-server-Xorg",
	},
	{
		ID: "CIS-L-2.2.2", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "medium",
		Title:       "Ensure the Avahi service is inactive",
		Description: "Avahi is a mDNS/DNS-SD protocol daemon used for auto-discovery. It is unnecessary on most servers and increases attack surface.",
		Remediation: "systemctl disable avahi-daemon && apt purge avahi-daemon",
	},
	{
		ID: "CIS-L-2.2.3", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "low",
		Title:       "Ensure CUPS is absent from native package inventory and inactive",
		Description: "CUPS (print server) is unnecessary on non-print-server hosts.",
		Remediation: "apt purge cups",
	},
	{
		ID: "CIS-L-2.2.5", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "medium",
		Title:       "Ensure rpcbind is not installed or is stopped",
		Description: "rpcbind is required for NFS and NIS. It should not be running on hosts that do not need these services.",
		Remediation: "systemctl disable rpcbind && systemctl stop rpcbind",
	},
	{
		ID: "CIS-L-2.2.6", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "medium",
		Title:       "Ensure NIS Server is not installed",
		Description: "NIS (ypserv) is an insecure legacy directory service. SSH and LDAP are modern replacements.",
		Remediation: "apt purge nis",
	},
	{
		ID: "CIS-L-2.3.1", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "medium",
		Title:       "Ensure NIS Client is not installed",
		Description: "The NIS client (ypbind) transmits credentials in cleartext.",
		Remediation: "apt purge nis",
	},
	{
		ID: "CIS-L-2.3.2", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "high",
		Title:       "Ensure rsh client is not installed",
		Description: "rsh transmits credentials in cleartext and is superseded by SSH.",
		Remediation: "apt purge rsh-client",
	},
	{
		ID: "CIS-L-2.3.4", Platform: "linux", Profile: "Level 1",
		Category: "Network Services", Severity: "high",
		Title:       "Ensure telnet client is not installed",
		Description: "Telnet transmits all data including credentials in cleartext.",
		Remediation: "apt purge telnet",
	},

	// Logging & Auditing
	{
		ID: "CIS-L-4.1.1", Platform: "linux", Profile: "Level 1",
		Category: "Logging & Auditing", Severity: "high",
		Title:       "Ensure the auditd service is running",
		Description: "The Linux Audit Subsystem (auditd) records security-relevant kernel events. Without it, forensic investigation after a breach is severely limited.",
		Remediation: "apt install auditd && systemctl enable auditd && systemctl start auditd",
	},
	{
		ID: "CIS-L-4.2.1", Platform: "linux", Profile: "Level 1",
		Category: "Logging & Auditing", Severity: "medium",
		Title:       "Ensure a syslog service is running",
		Description: "System logs must be collected and forwarded to a central log management system.",
		Remediation: "apt install rsyslog && systemctl enable rsyslog",
	},

	// Firewall
	{
		ID: "CIS-L-3.4.1", Platform: "linux", Profile: "Level 1",
		Category: "Network Firewall", Severity: "high",
		Title:       "Verify host firewall enforcement",
		Description: "A host-based firewall (iptables, nftables, firewalld, or ufw) should be active to restrict inbound and outbound traffic.",
		Remediation: "apt install ufw && ufw enable  OR  systemctl enable --now firewalld",
	},

	// Access Control — local users
	{
		ID: "CIS-L-5.4.1", Platform: "linux", Profile: "Level 1",
		Category: "Access Control", Severity: "critical",
		Title:       "Ensure local accounts have no empty password fields",
		Description: "Accounts with empty passwords can be accessed without credentials.",
		Remediation: "passwd -l <username> for each account with an empty password",
	},
	{
		ID: "CIS-L-5.4.2", Platform: "linux", Profile: "Level 1",
		Category: "Access Control", Severity: "medium",
		Title:       "Ensure no duplicate UIDs exist",
		Description: "Duplicate UIDs allow one account to impersonate another.",
		Remediation: "Review /etc/passwd for duplicate UID values and resolve conflicts.",
	},
	{
		ID: "CIS-L-5.4.3", Platform: "linux", Profile: "Level 1",
		Category: "Access Control", Severity: "medium",
		Title:       "Ensure system accounts do not have login shells",
		Description: "System account classification uses UID_MIN from the endpoint. Interactive shells can expose service accounts to logins.",
		Remediation: "usermod -s /usr/sbin/nologin <system_account>",
	},
	{
		ID: "CIS-L-5.4.4", Platform: "linux", Profile: "Level 1",
		Category: "Access Control", Severity: "critical",
		Title:       "Ensure root is the only UID 0 account",
		Description: "Any account with UID 0 has full root-equivalent privileges.",
		Remediation: "Remove or reassign UID for any non-root account with UID 0.",
	},

	// SSH hardening — inferred from service presence and log events
	{
		ID: "CIS-L-5.2.1", Platform: "linux", Profile: "Level 1",
		Category: "SSH", Severity: "high",
		Title:       "Review SSH service availability",
		Description: "Service inventory can show SSH activity. Review whether remote login is required on this endpoint.",
		Remediation: "Review the organization’s remote access policy before enabling SSH.",
	},
	{
		ID: "CIS-L-5.2.2", Platform: "linux", Profile: "Level 1",
		Category: "SSH", Severity: "critical",
		Title:       "Ensure no insecure remote access services are running (telnet/rsh/ftp)",
		Description: "Telnet, rsh, and FTP daemon activity warrants review of the configured remote access protocols.",
		Remediation: "Review and remove unnecessary remote services in a maintenance window.",
	},
}

// ── Windows Level 1 control definitions ───────────────────────────────────────

var windowsControls = []CISControl{
	// Account Policies (registry: HKLM\SYSTEM\CurrentControlSet\Control\Lsa and SAM policy)
	{
		ID: "CIS-W-1.1.1", Platform: "windows", Profile: "Level 1",
		Category: "Account Policies", Severity: "high",
		Title:       "Ensure 'Password must meet complexity requirements' is enabled",
		Description: "Complex passwords resist brute-force and dictionary attacks.",
		Remediation: "Group Policy: Computer Config → Windows Settings → Security Settings → Account Policies → Password Policy → Password must meet complexity requirements: Enabled",
	},
	{
		ID: "CIS-W-1.1.4", Platform: "windows", Profile: "Level 1",
		Category: "Account Policies", Severity: "high",
		Title:       "Ensure 'Minimum password length' is set to 14 or more characters",
		Description: "Short passwords are vulnerable to brute-force attacks.",
		Remediation: "Group Policy: Account Policies → Password Policy → Minimum password length: 14",
	},
	{
		ID: "CIS-W-1.2.1", Platform: "windows", Profile: "Level 1",
		Category: "Account Policies", Severity: "medium",
		Title:       "Ensure 'Account lockout threshold' is set to 5 or fewer invalid attempts",
		Description: "Locking accounts after repeated failures prevents online brute-force attacks.",
		Remediation: "Group Policy: Account Policies → Account Lockout Policy → Account lockout threshold: 5",
	},

	// Security Options — UAC
	{
		ID: "CIS-W-2.3.11.6", Platform: "windows", Profile: "Level 1",
		Category: "User Account Control", Severity: "critical",
		Title:       "Ensure 'User Account Control: Run all administrators in Admin Approval Mode' is Enabled",
		Description: "UAC prevents malware from silently escalating privileges.",
		Remediation: "Registry: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA = 1",
	},

	// Logon / Display
	{
		ID: "CIS-W-2.3.7.4", Platform: "windows", Profile: "Level 1",
		Category: "Logon", Severity: "low",
		Title:       "Ensure 'Interactive logon: Do not display last user name' is Enabled",
		Description: "Prevents displaying the last logged-on username, reducing information disclosure.",
		Remediation: "Registry: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\DontDisplayLastUserName = 1",
	},

	// Windows Firewall
	{
		ID: "CIS-W-9.1.1", Platform: "windows", Profile: "Level 1",
		Category: "Windows Firewall", Severity: "high",
		Title:       "Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On'",
		Description: "Windows Firewall provides host-based traffic filtering.",
		Remediation: "Set Firewall state to On in the effective Domain profile policy.",
	},
	{
		ID: "CIS-W-9.2.1", Platform: "windows", Profile: "Level 1",
		Category: "Windows Firewall", Severity: "high",
		Title:       "Ensure 'Windows Firewall: Private: Firewall state' is set to 'On'",
		Description: "Windows Firewall private profile must be enabled.",
		Remediation: "Set Firewall state to On in the effective Private profile policy.",
	},
	{
		ID: "CIS-W-9.3.1", Platform: "windows", Profile: "Level 1",
		Category: "Windows Firewall", Severity: "high",
		Title:       "Ensure 'Windows Firewall: Public: Firewall state' is set to 'On'",
		Description: "Windows Firewall public profile must be enabled.",
		Remediation: "Set Firewall state to On in the effective Public profile policy.",
	},

	// Guest account
	{
		ID: "CIS-W-2.3.1.2", Platform: "windows", Profile: "Level 1",
		Category: "Account Management", Severity: "medium",
		Title:       "Ensure 'Guest account status' is set to 'Disabled'",
		Description: "The Guest account allows unauthenticated access.",
		Remediation: "net user guest /active:no",
	},

	// Remote Desktop
	{
		ID: "CIS-W-18.9.65.2", Platform: "windows", Profile: "Level 1",
		Category: "Remote Access", Severity: "high",
		Title:       "Ensure 'Require use of specific security layer for RDP' is Enabled",
		Description: "The observed RDP listener should use the TLS security layer.",
		Remediation: "Registry: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\\SecurityLayer = 2",
	},
	{
		ID: "CIS-W-18.9.65.3", Platform: "windows", Profile: "Level 1",
		Category: "Remote Access", Severity: "critical",
		Title:       "Ensure 'Require NLA for RDP connections' is Enabled",
		Description: "Network Level Authentication prevents unauthenticated RDP connections.",
		Remediation: "Registry: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\\UserAuthentication = 1",
	},
}

var ErrCISUnsupported = errors.New("control assessment is available for Linux and Windows endpoints")

func RunCISBenchmark(ctx context.Context, agentID, tenantID int) (CISAssessment, error) {
	var result CISAssessment
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		snapshot, err := loadCISSnapshot(ctx, tx, agentID, tenantID)
		if err != nil {
			return err
		}
		switch snapshot.platform {
		case "linux":
			result.Findings = checkLinuxControls(snapshot)
		case "windows":
			result.Findings = checkWindowsControls(snapshot.windowsPolicy)
		default:
			return ErrCISUnsupported
		}
		result.AgentID, result.Platform = agentID, snapshot.platform
		result.CheckedAt = &snapshot.checkedAt
		result.Inputs = snapshot.inputs
		result.ReviewState = "assessed"
		for i := range result.Findings {
			result.Findings[i].CheckedAt = snapshot.checkedAt
		}
		result.CISCounts = countCISFindings(result.Findings)
		return writeCISAssessment(ctx, tx, tenantID, agentID, result)
	})
	return result, err
}

type controlVerdict struct {
	status, evidence string
}

func observedControl(passed bool, evidence string) controlVerdict {
	if passed {
		return controlVerdict{"pass", evidence}
	}
	return controlVerdict{"fail", evidence}
}

func unavailableControl(evidence string) controlVerdict {
	return controlVerdict{"unknown", evidence}
}

func absentPackage(snapshot cisSnapshot, packages ...string) controlVerdict {
	if found := firstMatch(snapshot.packages, packages...); found != "" {
		return observedControl(false, "Installed package observed: "+found+".")
	}
	if snapshot.packageComplete {
		return observedControl(true, "No matching package in the current native package survey.")
	}
	return unavailableControl("A current, complete native package survey is required to establish absence.")
}

func inactiveService(snapshot cisSnapshot, services ...string) controlVerdict {
	if found := firstMatch(snapshot.services, services...); found != "" {
		return observedControl(false, "Running service observed: "+found+".")
	}
	if found := firstMatch(snapshot.indeterminateServices, services...); found != "" {
		return unavailableControl("The state of " + found + " could not establish whether the service is running.")
	}
	if snapshot.servicesCurrent {
		return observedControl(true, "No matching running service in the current service snapshot.")
	}
	return unavailableControl("A current service snapshot is required to verify runtime state.")
}

func packageAndServiceAbsence(snapshot cisSnapshot, packages, services []string) controlVerdict {
	pkg := absentPackage(snapshot, packages...)
	svc := inactiveService(snapshot, services...)
	if pkg.status == "fail" {
		return pkg
	}
	if svc.status == "fail" || svc.status == "unknown" {
		return svc
	}
	if pkg.status == "unknown" {
		return pkg
	}
	return observedControl(true, "No matching package or running service in the current snapshots.")
}

func loggingService(snapshot cisSnapshot, packages, services []string) controlVerdict {
	svc := inactiveService(snapshot, services...)
	if svc.status == "fail" {
		return observedControl(true, svc.evidence)
	}
	if svc.status == "unknown" {
		return svc
	}
	if found := firstMatch(snapshot.packages, packages...); found != "" {
		return controlVerdict{"warn", "Installed package observed with no matching running service: " + found + "."}
	}
	return observedControl(false, svc.evidence)
}

func checkLinuxControls(snapshot cisSnapshot) []CISFinding {
	findings := make([]CISFinding, 0, len(linuxControls))
	for _, ctrl := range linuxControls {
		var check controlVerdict
		switch ctrl.ID {
		case "CIS-L-2.2.1":
			check = absentPackage(snapshot, "xserver-xorg", "xorg-x11-server-xorg", "xserver-xorg-core", "xorg-x11-server")
		case "CIS-L-2.2.2":
			check = inactiveService(snapshot, "avahi-daemon", "avahi")
		case "CIS-L-2.2.3":
			check = packageAndServiceAbsence(snapshot, []string{"cups"}, []string{"cups", "cupsd"})
		case "CIS-L-2.2.5":
			check = inactiveService(snapshot, "rpcbind", "portmap")
		case "CIS-L-2.2.6":
			check = packageAndServiceAbsence(snapshot, []string{"nis", "ypserv"}, []string{"ypserv"})
		case "CIS-L-2.3.1":
			check = packageAndServiceAbsence(snapshot, []string{"nis", "ypbind"}, []string{"ypbind"})
		case "CIS-L-2.3.2":
			check = absentPackage(snapshot, "rsh-client", "rsh", "rsh-redone-client")
		case "CIS-L-2.3.4":
			check = absentPackage(snapshot, "telnet", "telnet-client", "inetutils-telnet")
		case "CIS-L-4.1.1":
			check = loggingService(snapshot, []string{"auditd", "audit"}, []string{"auditd", "audit"})
		case "CIS-L-4.2.1":
			check = loggingService(snapshot, []string{"rsyslog", "syslog-ng"}, []string{"rsyslog", "syslog", "syslog-ng"})
		case "CIS-L-3.4.1":
			check = unavailableControl("Firewall policy must be verified from the endpoint’s filtering rules.")
			if found := firstMatch(snapshot.services, "firewalld", "ufw", "nftables", "iptables"); found != "" {
				check = controlVerdict{"warn", "Firewall service observed: " + found + ". Verify the endpoint’s filtering rules."}
			}
		case "CIS-L-5.4.1":
			check = unavailableControl("Local password-field evidence is unavailable to the agent.")
			if policy := snapshot.linuxPolicy; policy != nil && policy.EmptyPasswords != nil {
				check = observedControl(!*policy.EmptyPasswords, "The local account password-field probe reported whether an empty field exists.")
				if *policy.EmptyPasswords {
					check.evidence = "The endpoint reported at least one empty local password field."
				} else {
					check.evidence = "The endpoint reported no empty fields among its local account records."
				}
			}
		case "CIS-L-5.4.2", "CIS-L-5.4.3", "CIS-L-5.4.4":
			check = localAccountVerdict(snapshot, ctrl.ID)
		case "CIS-L-5.2.1":
			check = inactiveService(snapshot, "ssh", "sshd", "openssh-server")
			switch check.status {
			case "fail":
				check = observedControl(true, check.evidence)
			case "pass":
				check = controlVerdict{"warn", "No running SSH service observed. Review the host’s remote-access policy."}
			}
		case "CIS-L-5.2.2":
			check = inactiveService(snapshot, "telnetd", "in.telnetd", "telnet", "rshd", "in.rshd", "rsh", "vsftpd", "ftpd", "wu-ftpd", "in.ftpd", "proftpd")
		}
		findings = append(findings, withCISVerdict(ctrl, check))
	}
	return findings
}

func localAccountVerdict(snapshot cisSnapshot, id string) controlVerdict {
	if !snapshot.usersCurrent {
		return unavailableControl("A current local account inventory is required.")
	}
	incomplete := false
	uidCounts := make(map[int]int)
	for _, u := range snapshot.users {
		if u.username == "" || u.uid < 0 {
			incomplete = true
			continue
		}
		uidCounts[u.uid]++
	}
	switch id {
	case "CIS-L-5.4.2":
		for _, count := range uidCounts {
			if count > 1 {
				return observedControl(false, "Multiple local account records share a UID.")
			}
		}
		if incomplete {
			return unavailableControl("One or more local accounts did not include a valid UID.")
		}
		return observedControl(true, "No duplicate UID was observed in the local account snapshot.")
	case "CIS-L-5.4.3":
		policy := snapshot.linuxPolicy
		if policy == nil || policy.RegularUIDMin == nil || *policy.RegularUIDMin <= 0 {
			return unavailableControl("The endpoint did not report UID_MIN from its local account policy.")
		}
		for _, u := range snapshot.users {
			if u.uid <= 0 || u.uid >= *policy.RegularUIDMin {
				continue
			}
			switch u.shell {
			case "/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false":
				continue
			case "":
				incomplete = true
			default:
				return observedControl(false, "At least one local system account uses a shell outside the allowed non-interactive list.")
			}
		}
		if incomplete {
			return unavailableControl("One or more local account UIDs or shells were unavailable.")
		}
		return observedControl(true, "Observed local system accounts use an allowed non-interactive shell.")
	default: // CIS-L-5.4.4
		rootPresent := false
		for _, u := range snapshot.users {
			if u.uid != 0 {
				continue
			}
			if u.username == "root" {
				rootPresent = true
			} else if u.username != "" {
				return observedControl(false, "A local account other than root has UID 0.")
			}
		}
		if incomplete || !rootPresent {
			return unavailableControl("The local account snapshot could not establish that root is the only UID 0 account.")
		}
		return observedControl(true, "The root account is the only local account observed with UID 0.")
	}
}

func checkWindowsControls(policy *models.WindowsPolicyEvidence) []CISFinding {
	findings := make([]CISFinding, 0, len(windowsControls))
	for _, ctrl := range windowsControls {
		check := unavailableControl("A current observation of this Windows policy setting is required.")
		if policy == nil {
			findings = append(findings, withCISVerdict(ctrl, check))
			continue
		}
		var value *bool
		switch ctrl.ID {
		case "CIS-W-1.1.1":
			value = policy.PasswordComplexity
		case "CIS-W-1.1.4":
			if v := policy.MinimumPassword; v != nil && *v >= 0 && *v <= 65535 {
				check = observedControl(*v >= 14, fmt.Sprintf("Merged Windows security policy minimum password length: %d.", *v))
			}
		case "CIS-W-1.2.1":
			if v := policy.LockoutThreshold; v != nil && *v >= 0 && *v <= 65535 {
				check = observedControl(*v >= 1 && *v <= 5, fmt.Sprintf("Merged Windows security policy lockout threshold: %d.", *v))
			}
		case "CIS-W-2.3.11.6":
			value = policy.AdminApprovalMode
		case "CIS-W-2.3.7.4":
			value = policy.HideLastUser
		case "CIS-W-9.1.1":
			value = policy.FirewallDomain
		case "CIS-W-9.2.1":
			value = policy.FirewallPrivate
		case "CIS-W-9.3.1":
			value = policy.FirewallPublic
		case "CIS-W-2.3.1.2":
			value = policy.GuestDisabled
		case "CIS-W-18.9.65.2":
			if v := policy.RDPSecurityLayer; v != nil && *v >= 0 && *v <= 2 {
				check = observedControl(*v == 2, fmt.Sprintf("The observed RDP listener security layer is %d. TLS corresponds to 2.", *v))
			}
		case "CIS-W-18.9.65.3":
			value = policy.RDPNLARequired
		}
		if value != nil {
			check = observedControl(*value, "The endpoint reported that this setting does not meet the assessment requirement.")
			if *value {
				check.evidence = "The endpoint reported that this setting meets the assessment requirement."
			}
		}
		findings = append(findings, withCISVerdict(ctrl, check))
	}
	return findings
}

func withCISVerdict(ctrl CISControl, check controlVerdict) CISFinding {
	if check.status == "" {
		check = unavailableControl("Evidence for this control is unavailable.")
	}
	return CISFinding{CISControl: ctrl, Status: check.status, Evidence: check.evidence}
}

func firstMatch(set map[string]bool, candidates ...string) string {
	for _, candidate := range candidates {
		if set[strings.ToLower(candidate)] {
			return candidate
		}
	}
	return ""
}

const cisInterval = 6 * time.Hour

// StartCISScheduler refreshes the same assessment used by the operator action.
func StartCISScheduler() {
	go func() {
		time.Sleep(3 * time.Minute)
		for {
			if err := runCISForAllAgents(context.Background()); err != nil {
				slog.Warn("scheduled endpoint control assessment failed", "error", err)
			}
			time.Sleep(cisInterval)
		}
	}()
}

func runCISForAllAgents(ctx context.Context) error {
	tenants, err := database.AllActiveTenantIDs()
	if err != nil {
		return err
	}
	for _, tenantID := range tenants {
		var agents []int
		err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `SELECT id FROM agents
				WHERE tenant_id=$1 AND platform_category IN ('linux','windows')
				  AND last_seen > (now() AT TIME ZONE 'UTC') - interval '8 minutes' ORDER BY id`, tenantID)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id int
				if err := rows.Scan(&id); err != nil {
					return err
				}
				agents = append(agents, id)
			}
			return rows.Err()
		})
		if err != nil {
			return err
		}
		for _, agentID := range agents {
			runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, err := RunCISBenchmark(runCtx, agentID, tenantID)
			cancel()
			if err != nil {
				slog.Warn("endpoint control assessment failed", "agent_id", agentID, "error", err)
			}
		}
	}
	return nil
}
