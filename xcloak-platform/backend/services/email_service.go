package services

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"text/template"
	"time"

	"xcloak-platform/database"
	"xcloak-platform/models"
	"xcloak-platform/repositories"
	"xcloak-platform/secrets"
)

// SMTPConfig holds connection details loaded from env.
type SMTPConfig struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
	TLS      bool
}

func loadSMTPConfig() *SMTPConfig {
	host := os.Getenv("SMTP_HOST")
	if host == "" {
		return nil
	}
	port := os.Getenv("SMTP_PORT")
	if port == "" {
		port = "587"
	}
	return &SMTPConfig{
		Host:     host,
		Port:     port,
		Username: secrets.Resolve("SMTP_USER", "xcloak/backend", "smtp_user"),
		Password: secrets.Resolve("SMTP_PASS", "xcloak/backend", "smtp_password"),
		From:     os.Getenv("SMTP_FROM"),
		TLS:      os.Getenv("SMTP_TLS") == "true",
	}
}

// LoadSMTPConfigForTenant resolves the relay for an active tenant.
func LoadSMTPConfigForTenant(tenantID int) *SMTPConfig {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg, err := resolveTenantSMTP(ctx, tenantID)
	if err != nil {
		slog.Warn("could not load tenant email settings", "tenant_id", tenantID, "error", err)
		return nil
	}
	return cfg
}

func resolveTenantSMTP(ctx context.Context, tid int) (*SMTPConfig, error) {
	if tid <= 0 {
		return loadSMTPConfig(), nil
	}
	row, err := repositories.GetTenantSMTPConfig(ctx, tid)
	if err != nil {
		return nil, err
	}
	if row.Host == "" {
		return loadSMTPConfig(), nil
	}
	return &SMTPConfig{Host: row.Host, Port: row.Port, Username: row.Username, Password: row.Password, From: row.FromAddr, TLS: row.TLS}, nil
}

// ReportSMTPStatus describes configuration without connecting to a relay.
func ReportSMTPStatus(ctx context.Context, tenantID int) string {
	configured, err := repositories.HasTenantSMTPRelay(ctx, tenantID)
	if err != nil {
		return "unavailable"
	}
	if configured || os.Getenv("SMTP_HOST") != "" {
		return "configured"
	}
	return "not_configured"
}

func appURL() string {
	// Check both APP_URL and the legacy APP_BASE_URL env var.
	for _, key := range []string{"APP_URL", "APP_BASE_URL"} {
		if u := os.Getenv(key); u != "" {
			return strings.TrimRight(u, "/")
		}
	}
	return "http://localhost:3000"
}

// SendInviteEmail delivers an account invitation with a password-set link.
func SendInviteEmail(cfg *SMTPConfig, recipient, username, role, token string) error {
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — set SMTP_HOST in .env")
	}
	base := appURL()
	ts := time.Now().UTC().Format("02 Jan 2006 at 15:04 UTC")
	subject := "[Xcloak] You've been invited"

	d := emailData{
		Subject:   subject,
		TypeLabel: "Account Invitation",
		Title:     "You've been added to Xcloak Security Suite",
		SevColor:  "#ffffff",
		SevBg:     "#388bfd",
		SevLabel:  "INVITE",
		Rows: []emailRow{
			{"Username", username},
			{"Role", strings.ToTitle(role)},
			{"Expires", "24 hours from now"},
		},
		Body:      "Use the button below to set your password and access the platform. This link expires in 24 hours.",
		CTALink:   base + "/reset-password?token=" + token,
		CTAText:   "Set Your Password",
		AppURL:    base,
		Timestamp: ts,
	}
	return sendMultipart(cfg, []string{recipient}, subject, renderText(d), renderHTML(d))
}

// SendLicenseKeyEmail delivers a signed self-hosted xlk_v1.* license key to a
// paying customer immediately after checkout.
func SendLicenseKeyEmail(recipient, customerName, tier, keyID, token string, expiresAt time.Time) error {
	cfg := loadSMTPConfig()
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — set SMTP_HOST to auto-email license keys")
	}
	base := appURL()
	ts := time.Now().UTC().Format("02 Jan 2006 at 15:04 UTC")
	subject := fmt.Sprintf("[Xcloak] Your %s Self-Hosted License Key", strings.ToUpper(tier))
	d := emailData{
		Subject:   subject,
		TypeLabel: "Self-Hosted Commercial License",
		Title:     "Your Xcloak Security Suite license is ready",
		SevColor:  "#ffffff",
		SevBg:     "#16a34a",
		SevLabel:  strings.ToUpper(tier),
		Rows: []emailRow{
			{"Customer", customerName},
			{"Key ID", keyID},
			{"Tier", strings.ToUpper(tier)},
			{"Valid Until", expiresAt.UTC().Format("2006-01-02")},
		},
		Body: "Paste the signed license key below during initial setup (/setup) or in Settings -> Licensing (works 100% offline):\n\n" +
			token + "\n\nKeep this key in your password manager. For support, email support@xcloak.tech.",
		CTALink:   "https://docs.xcloak.tech/installation.html",
		CTAText:   "Self-Hosted Setup Guide",
		AppURL:    base,
		Timestamp: ts,
	}
	return sendMultipart(cfg, []string{recipient}, subject, renderText(d), renderHTML(d))
}

// SendTrialExpiringEmail notifies a SaaS tenant admin before their free trial ends.
func SendTrialExpiringEmail(recipient, orgName string, daysLeft int) error {
	cfg := loadSMTPConfig()
	if cfg == nil {
		return nil
	}
	base := appURL()
	ts := time.Now().UTC().Format("02 Jan 2006 at 15:04 UTC")
	subject := fmt.Sprintf("[Xcloak] Your %s trial ends in %d day(s)", orgName, daysLeft)
	d := emailData{
		Subject:   subject,
		TypeLabel: "Subscription Reminder",
		Title:     fmt.Sprintf("Your trial expires in %d day(s)", daysLeft),
		SevColor:  "#ffffff",
		SevBg:     "#d97706",
		SevLabel:  "TRIAL",
		Rows: []emailRow{
			{"Workspace", orgName},
			{"Days Remaining", fmt.Sprintf("%d", daysLeft)},
		},
		Body:      "Upgrade your workspace in Settings -> Billing & Plan to keep continuous monitoring, alerts, and endpoint enrollment active without interruption.",
		CTALink:   base + "/settings?tab=billing",
		CTAText:   "Upgrade Plan",
		AppURL:    base,
		Timestamp: ts,
	}
	return sendMultipart(cfg, []string{recipient}, subject, renderText(d), renderHTML(d))
}

// SendPasswordResetEmail delivers a password reset link.
func SendPasswordResetEmail(cfg *SMTPConfig, recipient, username, token string) error {
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — set SMTP_HOST in .env")
	}
	base := appURL()
	ts := time.Now().UTC().Format("02 Jan 2006 at 15:04 UTC")
	subject := "[Xcloak] Password Reset Request"

	d := emailData{
		Subject:   subject,
		TypeLabel: "Password Reset",
		Title:     "Reset your Xcloak password",
		SevColor:  "#ffffff",
		SevBg:     "#6e40c9",
		SevLabel:  "RESET",
		Rows: []emailRow{
			{"Account", username},
			{"Requested", ts},
			{"Expires", "1 hour from now"},
		},
		Body:      "If you did not request this reset, you can safely ignore this email — your password will not change.",
		CTALink:   base + "/reset-password?token=" + token,
		CTAText:   "Reset Password",
		AppURL:    base,
		Timestamp: ts,
	}
	return sendMultipart(cfg, []string{recipient}, subject, renderText(d), renderHTML(d))
}

// messageID generates a unique RFC 5322 Message-ID.
func messageID(host string) string {
	b := make([]byte, 12)
	rand.Read(b)
	return fmt.Sprintf("<%s.%s@%s>", time.Now().Format("20060102150405"), hex.EncodeToString(b), host)
}

// severityStyle returns the hex color and label for a given severity level.
func severityStyle(sev string) (color, bg, label string) {
	switch strings.ToLower(sev) {
	case "critical":
		return "#ffffff", "#d73a49", "CRITICAL"
	case "high":
		return "#ffffff", "#e36209", "HIGH"
	case "medium":
		return "#1a1a1a", "#dbab09", "MEDIUM"
	default:
		return "#1a1a1a", "#28a745", "LOW"
	}
}

// ─── HTML template ────────────────────────────────────────────────────────────

var alertHTMLTmpl = template.Must(template.New("alert").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Subject}}</title>
</head>
<body style="margin:0;padding:0;background:#0d1117;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0d1117;padding:32px 16px;">
  <tr><td align="center">
    <table width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;">

      <!-- Header -->
      <tr>
        <td style="background:#161b22;border-radius:8px 8px 0 0;padding:24px 32px;border-bottom:1px solid #30363d;">
          <table width="100%" cellpadding="0" cellspacing="0">
            <tr>
              <td>
                <span style="font-size:18px;font-weight:700;color:#e6edf3;letter-spacing:-0.3px;">Xcloak</span>
                <span style="font-size:12px;color:#7d8590;margin-left:8px;">Security Suite</span>
              </td>
              <td align="right">
                <span style="display:inline-block;padding:4px 12px;border-radius:20px;font-size:11px;font-weight:700;letter-spacing:0.5px;color:{{.SevColor}};background:{{.SevBg}};">
                  {{.SevLabel}}
                </span>
              </td>
            </tr>
          </table>
        </td>
      </tr>

      <!-- Body -->
      <tr>
        <td style="background:#161b22;padding:28px 32px;">

          <p style="margin:0 0 6px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.8px;color:#7d8590;">
            {{.TypeLabel}}
          </p>
          <h1 style="margin:0 0 24px;font-size:20px;font-weight:700;color:#e6edf3;line-height:1.3;">
            {{.Title}}
          </h1>

          <!-- Detail table -->
          <table width="100%" cellpadding="0" cellspacing="0"
            style="background:#0d1117;border:1px solid #30363d;border-radius:6px;margin-bottom:24px;">
            {{range .Rows}}
            <tr style="border-bottom:1px solid #21262d;">
              <td style="padding:10px 16px;font-size:12px;font-weight:600;color:#7d8590;white-space:nowrap;width:120px;">
                {{.Label}}
              </td>
              <td style="padding:10px 16px;font-size:13px;color:#e6edf3;word-break:break-word;">
                {{.Value}}
              </td>
            </tr>
            {{end}}
          </table>

          {{if .Body}}
          <div style="background:#0d1117;border:1px solid #30363d;border-left:3px solid #388bfd;
                      border-radius:0 6px 6px 0;padding:12px 16px;margin-bottom:24px;">
            <p style="margin:0 0 4px;font-size:11px;font-weight:600;color:#7d8590;text-transform:uppercase;letter-spacing:0.5px;">
              Details
            </p>
            <p style="margin:0;font-size:13px;color:#c9d1d9;line-height:1.6;white-space:pre-wrap;word-break:break-word;">{{.Body}}</p>
          </div>
          {{end}}

          <!-- CTA -->
          <table cellpadding="0" cellspacing="0">
            <tr>
              <td style="border-radius:6px;background:#238636;">
                <a href="{{.CTALink}}" target="_blank"
                   style="display:inline-block;padding:10px 20px;font-size:13px;font-weight:600;
                          color:#ffffff;text-decoration:none;border-radius:6px;">
                  {{.CTAText}} &rarr;
                </a>
              </td>
            </tr>
          </table>

        </td>
      </tr>

      <!-- Footer -->
      <tr>
        <td style="background:#0d1117;border-radius:0 0 8px 8px;padding:16px 32px;border-top:1px solid #21262d;">
          <p style="margin:0;font-size:11px;color:#484f58;line-height:1.6;">
            Generated by <strong style="color:#7d8590;">Xcloak Security Suite</strong> &middot;
            {{.Timestamp}} &middot;
            <a href="{{.AppURL}}/settings" style="color:#388bfd;text-decoration:none;">Manage alerts</a>
          </p>
        </td>
      </tr>

    </table>
  </td></tr>
</table>
</body>
</html>`))

type emailRow struct {
	Label string
	Value string
}

type emailData struct {
	Subject   string
	TypeLabel string
	Title     string
	SevColor  string
	SevBg     string
	SevLabel  string
	Rows      []emailRow
	Body      string
	CTALink   string
	CTAText   string
	AppURL    string
	Timestamp string
}

func renderHTML(d emailData) string {
	var buf bytes.Buffer
	if err := alertHTMLTmpl.Execute(&buf, d); err != nil {
		return "<p>" + d.Title + "</p>"
	}
	return buf.String()
}

// renderText produces a clean plain-text fallback for the same email data.
func renderText(d emailData) string {
	var b strings.Builder
	b.WriteString(strings.ToUpper(d.TypeLabel) + "\n")
	b.WriteString(strings.Repeat("─", 50) + "\n")
	b.WriteString(d.Title + "\n\n")
	for _, r := range d.Rows {
		b.WriteString(fmt.Sprintf("%-18s %s\n", r.Label+":", r.Value))
	}
	if d.Body != "" {
		b.WriteString("\nDetails:\n")
		b.WriteString(d.Body + "\n")
	}
	b.WriteString("\n" + d.CTAText + ": " + d.CTALink + "\n\n")
	b.WriteString("─────────────────────────────────────────────────\n")
	b.WriteString("Xcloak Security Suite · " + d.Timestamp + "\n")
	b.WriteString("Manage email alerts: " + d.AppURL + "/settings\n")
	return b.String()
}

// ─── Public send functions ────────────────────────────────────────────────────

// SendAlertEmail delivers a critical/high alert notification email.
func SendAlertEmail(alert models.Alert, recipients []string) error {
	cfg := LoadSMTPConfigForTenant(alert.TenantID)
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — set SMTP_HOST in .env or configure per-tenant SMTP")
	}
	if len(recipients) == 0 {
		return nil
	}

	sevColor, sevBg, sevLabel := severityStyle(alert.Severity)
	base := appURL()
	ts := alert.CreatedAt.UTC().Format("02 Jan 2006 at 15:04 UTC")

	rows := []emailRow{
		{"Rule", alert.RuleName},
		{"Agent", fmt.Sprintf("#%d", alert.AgentID)},
		{"Detected", ts},
	}
	if alert.MitreTechnique != "" {
		rows = append(rows, emailRow{"MITRE", fmt.Sprintf("%s — %s (%s)", alert.MitreTactic, alert.MitreName, alert.MitreTechnique)})
	}

	subject := fmt.Sprintf("[Xcloak Alert] %s: %s", sevLabel, alert.RuleName)

	d := emailData{
		Subject:   subject,
		TypeLabel: "Security Alert",
		Title:     alert.RuleName,
		SevColor:  sevColor,
		SevBg:     sevBg,
		SevLabel:  sevLabel,
		Rows:      rows,
		Body:      alert.LogMessage,
		CTALink:   base + "/alerts",
		CTAText:   "Investigate in Xcloak",
		AppURL:    base,
		Timestamp: ts,
	}

	return sendMultipart(cfg, recipients, subject, renderText(d), renderHTML(d))
}

// SendCriticalIncidentEmail delivers an incident escalation email.
func SendCriticalIncidentEmail(incident models.Incident, recipients []string) error {
	cfg := LoadSMTPConfigForTenant(incident.TenantID)
	if cfg == nil {
		return nil
	}
	if len(recipients) == 0 {
		return nil
	}

	sevColor, sevBg, sevLabel := severityStyle(incident.Severity)
	base := appURL()
	ts := incident.CreatedAt.UTC().Format("02 Jan 2006 at 15:04 UTC")

	rows := []emailRow{
		{"Severity", strings.ToUpper(incident.Severity)},
		{"Status", strings.ToTitle(incident.Status)},
		{"Agent", fmt.Sprintf("#%d", incident.AgentID)},
		{"Opened", ts},
	}

	subject := fmt.Sprintf("[Xcloak Incident] %s: %s", sevLabel, incident.Title)

	d := emailData{
		Subject:   subject,
		TypeLabel: "Critical Incident",
		Title:     incident.Title,
		SevColor:  sevColor,
		SevBg:     sevBg,
		SevLabel:  sevLabel,
		Rows:      rows,
		Body:      incident.Description,
		CTALink:   base + "/incidents",
		CTAText:   "View Incident in Xcloak",
		AppURL:    base,
		Timestamp: ts,
	}

	return sendMultipart(cfg, recipients, subject, renderText(d), renderHTML(d))
}

// SendTestEmail sends a one-off test message to verify SMTP configuration.
// Pass tenantID > 0 to test that tenant's own SMTP config; 0 uses system config.
func SendTestEmail(recipient string, tenantID int) error {
	cfg := LoadSMTPConfigForTenant(tenantID)
	if cfg == nil {
		return fmt.Errorf("SMTP not configured — set SMTP_HOST in .env or configure per-tenant SMTP in Settings")
	}

	base := appURL()
	ts := time.Now().UTC().Format("02 Jan 2006 at 15:04 UTC")
	subject := "[Xcloak] SMTP Configuration Test"

	d := emailData{
		Subject:   subject,
		TypeLabel: "Configuration Test",
		Title:     "SMTP configuration is working",
		SevColor:  "#ffffff",
		SevBg:     "#238636",
		SevLabel:  "OK",
		Rows: []emailRow{
			{"SMTP Host", cfg.Host + ":" + cfg.Port},
			{"From", cfg.From},
			{"Sent", ts},
		},
		Body:      "Your Xcloak SMTP integration is configured correctly. Alert and incident emails will be delivered to this address.",
		CTALink:   base + "/settings",
		CTAText:   "Go to Settings",
		AppURL:    base,
		Timestamp: ts,
	}

	return sendMultipart(cfg, []string{recipient}, subject, renderText(d), renderHTML(d))
}

// ─── Low-level SMTP ───────────────────────────────────────────────────────────

// formatFromHeader formats a From header value without double-wrapping when
// the admin already supplied a display name ("Xcloak <alerts@example.com>").
func formatFromHeader(from string) string {
	trimmed := strings.TrimSpace(from)
	if strings.Contains(trimmed, "<") && strings.Contains(trimmed, ">") {
		return trimmed
	}
	return "Xcloak Security <" + trimmed + ">"
}

// sendMultipart composes and sends a multipart/alternative email (text + HTML).
func sendMultipart(cfg *SMTPConfig, to []string, subject, textBody, htmlBody string) error {
	from := cfg.From
	if from == "" {
		from = cfg.Username
	}

	boundary := "xcloak_" + fmt.Sprintf("%d", time.Now().UnixNano())
	msgID := messageID(cfg.Host)

	var msg strings.Builder
	msg.WriteString("From: " + formatFromHeader(from) + "\r\n")
	msg.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	msg.WriteString("Subject: " + subject + "\r\n")
	msg.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	msg.WriteString("Message-ID: " + msgID + "\r\n")
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n")
	msg.WriteString("X-Mailer: Xcloak Security Suite\r\n")
	msg.WriteString("X-Priority: 1\r\n")
	msg.WriteString("\r\n")

	// Plain text part
	msg.WriteString("--" + boundary + "\r\n")
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	msg.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(toQP(textBody))
	msg.WriteString("\r\n")

	// HTML part (preferred — mail clients pick this when supported)
	msg.WriteString("--" + boundary + "\r\n")
	msg.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	msg.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(toQP(htmlBody))
	msg.WriteString("\r\n")

	msg.WriteString("--" + boundary + "--\r\n")

	return transmit(cfg, from, to, []byte(msg.String()))
}

// toQP applies minimal quoted-printable encoding (lines >76 chars, non-ASCII).
// A full QP encoder would use mime/quotedprintable; this lightweight version
// handles the common cases without adding an external dependency.
func toQP(s string) string {
	var b strings.Builder
	lineLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c > 126 || (c < 32 && c != '\t' && c != '\n' && c != '\r') {
			enc := fmt.Sprintf("=%02X", c)
			if lineLen+3 > 75 {
				b.WriteString("=\r\n")
				lineLen = 0
			}
			b.WriteString(enc)
			lineLen += 3
		} else if c == '=' {
			if lineLen+3 > 75 {
				b.WriteString("=\r\n")
				lineLen = 0
			}
			b.WriteString("=3D")
			lineLen += 3
		} else if c == '\n' {
			b.WriteString("\r\n")
			lineLen = 0
		} else if c == '\r' {
			// skip bare CR
		} else {
			if lineLen >= 75 {
				b.WriteString("=\r\n")
				lineLen = 0
			}
			b.WriteByte(c)
			lineLen++
		}
	}
	return b.String()
}

// envelopeAddr extracts the bare email address from a From string that may
// include a display name ("XCloak <noreply@x.com>" → "noreply@x.com").
// The SMTP MAIL FROM command only accepts bare addresses.
func envelopeAddr(from string) string {
	if i := strings.Index(from, "<"); i >= 0 {
		if j := strings.Index(from[i:], ">"); j >= 0 {
			return strings.TrimSpace(from[i+1 : i+j])
		}
	}
	return strings.TrimSpace(from)
}

var errSMTPAcceptanceUnknown = errors.New("SMTP acceptance could not be confirmed")

// transmit uses implicit TLS on port 465 when enabled. Other ports use
// STARTTLS when required by configuration or advertised by the relay.
func transmit(cfg *SMTPConfig, from string, to []string, msg []byte) error {
	addr := net.JoinHostPort(cfg.Host, cfg.Port)
	tlsCfg := &tls.Config{ServerName: cfg.Host}
	deadline := time.Now().Add(25 * time.Second)
	dialer := &net.Dialer{Timeout: 10 * time.Second, Deadline: deadline}
	implicitTLS := cfg.TLS && cfg.Port == "465"
	var conn net.Conn
	var err error
	// Keep IPv4 behavior for installations that rely on it.
	if implicitTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp4", addr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp4", addr)
	}
	if err != nil {
		return fmt.Errorf("SMTP dial: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("SMTP deadline: %w", err)
	}
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("SMTP client: %w", err)
	}
	defer client.Close()
	if !implicitTLS {
		supported, _ := client.Extension("STARTTLS")
		if cfg.TLS || supported {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("SMTP STARTTLS: %w", err)
			}
		}
	}
	if cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)); err != nil {
			return fmt.Errorf("SMTP auth: %w", err)
		}
	}
	if err := client.Mail(envelopeAddr(from)); err != nil {
		return err
	}
	for _, recipient := range to {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	err = w.Close()
	if err != nil {
		var reply *textproto.Error
		if !errors.As(err, &reply) {
			return fmt.Errorf("%w: %w", errSMTPAcceptanceUnknown, err)
		}
	}
	return err
}

// GetEmailRecipients returns enabled rules for the authenticated alert's tenant and agent.
func GetEmailRecipients(severity string, tenantID, agentID int) []string {
	if tenantID <= 0 || agentID <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var recipients []string
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT DISTINCT recipient FROM email_alert_rules
			WHERE tenant_id=$1 AND enabled AND (severity=$2 OR severity='any')
			AND EXISTS (SELECT 1 FROM agents WHERE tenant_id=$1 AND id=$3)
			ORDER BY recipient`, tenantID, strings.ToLower(severity), agentID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var recipient string
			if err := rows.Scan(&recipient); err != nil {
				return err
			}
			recipients = append(recipients, recipient)
		}
		return rows.Err()
	})
	if err != nil {
		slog.Warn("could not read alert email recipients", "tenant_id", tenantID, "error", err)
		return nil
	}
	return recipients
}
