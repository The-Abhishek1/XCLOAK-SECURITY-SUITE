package services

import (
	"bufio"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xcloak-platform/database"
)

// EmailCredentials holds optional read-only mailbox API credentials for M365, Google Workspace, or IMAP-over-TLS.
// Encrypted with AES-256-GCM before storage in email_connectors.credentials_enc.
type EmailCredentials struct {
	// Microsoft 365 (Graph API)
	M365TenantID     string `json:"m365_tenant_id,omitempty"`
	M365ClientID     string `json:"m365_client_id,omitempty"`
	M365ClientSecret string `json:"m365_client_secret,omitempty"`
	M365Mailbox      string `json:"m365_mailbox,omitempty"`

	// Google Workspace (Gmail API via domain-wide delegation Service Account)
	GoogleMailbox            string `json:"google_mailbox,omitempty"`
	GoogleServiceAccountJSON string `json:"google_service_account_json,omitempty"`

	// Generic IMAP-over-TLS (Postfix/Dovecot, Zoho, Fastmail, Exchange IMAP, etc.)
	IMAPHost     string `json:"imap_host,omitempty"`
	IMAPPort     int    `json:"imap_port,omitempty"`
	IMAPUsername string `json:"imap_username,omitempty"`
	IMAPPassword string `json:"imap_password,omitempty"`
	IMAPFolder   string `json:"imap_folder,omitempty"`
}

// EmailTestResult summarizes a live read-only mailbox verification check.
type EmailTestResult struct {
	Connected bool   `json:"connected"`
	Provider  string `json:"provider"`
	Mailbox   string `json:"mailbox,omitempty"`
	Message   string `json:"message"`
}

// EmailSyncSummary summarizes a live mailbox sync or push-ingest batch.
type EmailSyncSummary struct {
	ConnectorID      int      `json:"connector_id,omitempty"`
	Provider         string   `json:"provider,omitempty"`
	MessagesIngested int      `json:"messages_ingested"`
	ThreatsDetected  int      `json:"threats_detected"`
	Attachments      int      `json:"attachments"`
	URLs             int      `json:"urls"`
	Reported         int      `json:"reported"`
	CampaignsUpdated int      `json:"campaigns_updated"`
	UserRiskUpdated  int      `json:"user_risk_updated"`
	Warnings         []string `json:"warnings,omitempty"`
	SyncedAt         string   `json:"synced_at"`
}

// EmailIngestMessage is the normalized message shape shared across API syncs and push ingest.
type EmailIngestMessage struct {
	MessageID       string `json:"message_id"`
	Sender          string `json:"sender"`
	Recipient       string `json:"recipient"`
	Subject         string `json:"subject"`
	Status          string `json:"status"`
	ThreatType      string `json:"threat_type"`
	ThreatScore     int    `json:"threat_score"`
	Direction       string `json:"direction"`
	SizeBytes       int    `json:"size_bytes"`
	SPFResult       string `json:"spf_result"`
	DKIMResult      string `json:"dkim_result"`
	DMARCResult     string `json:"dmarc_result"`
	DMARCPolicy     string `json:"dmarc_policy"`
	HasAttachment   bool   `json:"has_attachment"`
	AttachmentCount int    `json:"attachment_count"`
	URLCount        int    `json:"url_count"`
	BodyPreview     string `json:"body_preview,omitempty"`
}

type EmailIngestAttachment struct {
	MessageID     string `json:"message_id"`
	Filename      string `json:"filename"`
	FileType      string `json:"file_type"`
	FileSize      int    `json:"file_size"`
	SHA256        string `json:"sha256"`
	MD5           string `json:"md5"`
	Verdict       string `json:"verdict"`
	HasMacros     bool   `json:"has_macros"`
	HasEmbedded   bool   `json:"has_embedded"`
	SandboxResult string `json:"sandbox_result"`
}

type EmailIngestURL struct {
	MessageID         string `json:"message_id"`
	URL               string `json:"url"`
	Domain            string `json:"domain"`
	Reputation        string `json:"reputation"`
	RedirectCount     int    `json:"redirect_count"`
	IsShortened       bool   `json:"is_shortened"`
	IsNewlyRegistered bool   `json:"is_newly_registered"`
	HasLoginForm      bool   `json:"has_login_form"`
	IsTyposquatting   bool   `json:"is_typosquatting"`
	Verdict           string `json:"verdict"`
	ClickCount        int    `json:"click_count"`
}

type EmailIngestReported struct {
	ReporterEmail  string `json:"reporter_email"`
	MessageID      string `json:"message_id"`
	Subject        string `json:"subject"`
	OriginalSender string `json:"original_sender"`
	AutoVerdict    string `json:"auto_verdict"`
}

type EmailIngestBatch struct {
	Messages    []EmailIngestMessage    `json:"messages"`
	Attachments []EmailIngestAttachment `json:"attachments"`
	URLs        []EmailIngestURL        `json:"urls"`
	Reported    []EmailIngestReported   `json:"reported"`
}

// ── Encryption & Push Token Helpers ───────────────────────────────────────────

const emailCredPrefix = "XCLKEML1:"

func emailCredKey() ([]byte, error) {
	secret := strings.TrimSpace(os.Getenv("ENCRYPTION_KEY"))
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("BACKUP_ENCRYPTION_KEY"))
	}
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("JWT_SECRET"))
	}
	if secret == "" {
		return nil, fmt.Errorf("email credential encryption key is not configured (set ENCRYPTION_KEY or JWT_SECRET)")
	}
	sum := sha256.Sum256([]byte("xcloak-email-creds-v1:" + secret))
	return sum[:], nil
}

func EncryptEmailCredentials(creds EmailCredentials) (string, error) {
	raw, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	key, err := emailCredKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, raw, []byte(emailCredPrefix))
	return emailCredPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func DecryptEmailCredentials(enc string) (EmailCredentials, error) {
	var creds EmailCredentials
	if strings.TrimSpace(enc) == "" {
		return creds, fmt.Errorf("no encrypted credentials stored for this connector")
	}
	if !strings.HasPrefix(enc, emailCredPrefix) {
		return creds, fmt.Errorf("invalid email credential envelope")
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, emailCredPrefix))
	if err != nil {
		return creds, fmt.Errorf("corrupt email credential encoding: %w", err)
	}
	key, err := emailCredKey()
	if err != nil {
		return creds, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return creds, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return creds, err
	}
	if len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return creds, fmt.Errorf("corrupt email credential payload")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(emailCredPrefix))
	if err != nil {
		return creds, fmt.Errorf("failed to decrypt email credentials: %w", err)
	}
	if err := json.Unmarshal(plain, &creds); err != nil {
		return creds, fmt.Errorf("invalid decrypted email credentials json: %w", err)
	}
	return creds, nil
}

func GenerateEmailIngestToken() (plaintext, hash, prefix string, err error) {
	buf := make([]byte, 24)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", err
	}
	plaintext = "xclk_eml_" + hex.EncodeToString(buf)
	hash = HashEmailIngestToken(plaintext)
	prefix = plaintext[:17]
	return plaintext, hash, prefix, nil
}

func HashEmailIngestToken(token string) string {
	return sha256Hex([]byte(strings.TrimSpace(token)))
}

// ── Header Parsing, URL Extraction & Real Threat Scoring ──────────────────────

var authSPFRe = regexp.MustCompile(`(?i)\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)`)
var authDKIMRe = regexp.MustCompile(`(?i)\bdkim=(pass|fail|neutral|none|temperror|permerror)`)
var authDMARCRe = regexp.MustCompile(`(?i)\bdmarc=(pass|fail|bestguesspass|none)`)
var authDMARCPolicyRe = regexp.MustCompile(`(?i)\bp=(reject|quarantine|none)\b`)
var extractURLRe = regexp.MustCompile(`https?://[^\s<>"'\)\]]+`)

func parseAuthResultsHeader(hdr string) (spf, dkim, dmarc, policy string) {
	spf, dkim, dmarc, policy = "none", "none", "none", "none"
	if m := authSPFRe.FindStringSubmatch(hdr); len(m) == 2 {
		v := strings.ToLower(m[1])
		if v == "pass" {
			spf = "pass"
		} else if strings.Contains(v, "fail") {
			spf = "fail"
		}
	}
	if m := authDKIMRe.FindStringSubmatch(hdr); len(m) == 2 {
		v := strings.ToLower(m[1])
		if v == "pass" {
			dkim = "pass"
		} else if v == "fail" {
			dkim = "fail"
		}
	}
	if m := authDMARCRe.FindStringSubmatch(hdr); len(m) == 2 {
		v := strings.ToLower(m[1])
		if strings.Contains(v, "pass") {
			dmarc = "pass"
		} else if v == "fail" {
			dmarc = "fail"
		}
	}
	if m := authDMARCPolicyRe.FindStringSubmatch(hdr); len(m) == 2 {
		policy = strings.ToLower(m[1])
	}
	return spf, dkim, dmarc, policy
}

func extractEmailAddress(raw string) string {
	raw = strings.TrimSpace(raw)
	if start := strings.Index(raw, "<"); start != -1 {
		if end := strings.Index(raw[start:], ">"); end != -1 {
			return strings.TrimSpace(raw[start+1 : start+end])
		}
	}
	return raw
}

func scoreEmailThreat(m *EmailIngestMessage, attachments []EmailIngestAttachment, urls []EmailIngestURL) {
	if m.ThreatType != "" && m.ThreatType != "clean" && m.ThreatScore > 0 {
		return
	}
	text := strings.ToLower(m.Subject + " " + m.BodyPreview)
	score := 0
	tType := "clean"

	for _, a := range attachments {
		ext := strings.ToLower(a.FileType)
		if !strings.HasPrefix(ext, ".") && ext != "" {
			ext = "." + ext
		}
		for _, bad := range dangerousExtensions {
			if ext == bad || strings.HasSuffix(strings.ToLower(a.Filename), bad) {
				score += 55
				tType = "malware"
				break
			}
		}
		if a.HasMacros || a.Verdict == "malicious" {
			score += 45
			tType = "malware"
		}
	}
	for _, trig := range becTriggers {
		if strings.Contains(text, trig) {
			score += 50
			if tType == "clean" {
				tType = "bec"
			}
			break
		}
	}
	for _, trig := range credentialPhishingTriggers {
		if strings.Contains(text, trig) {
			score += 45
			if tType == "clean" {
				tType = "phishing"
			}
			break
		}
	}
	for _, u := range urls {
		if u.IsShortened || u.Verdict == "malicious" || u.IsTyposquatting {
			score += 35
			if tType == "clean" {
				tType = "phishing"
			}
			break
		}
	}
	if m.DMARCResult == "fail" {
		score += 25
	}
	if m.SPFResult == "fail" {
		score += 15
	}
	if score > 100 {
		score = 100
	}
	if tType == "clean" && score >= 40 {
		tType = "phishing"
	}
	if m.ThreatType == "" {
		m.ThreatType = tType
	}
	if m.ThreatScore == 0 {
		m.ThreatScore = score
	}
}

func extractURLsFromText(msgID, text string) []EmailIngestURL {
	matches := extractURLRe.FindAllString(text, 10)
	seen := map[string]bool{}
	var out []EmailIngestURL
	for _, raw := range matches {
		raw = strings.TrimRight(raw, ".,;:")
		if seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		dom := strings.ToLower(u.Hostname())
		shortened := false
		for _, s := range urlShorteners {
			if dom == s || strings.HasSuffix(dom, "."+s) {
				shortened = true
				break
			}
		}
		verdict, rep := "clean", "neutral"
		if shortened {
			verdict, rep = "suspicious", "suspicious"
		}
		out = append(out, EmailIngestURL{
			MessageID:   msgID,
			URL:         raw,
			Domain:      dom,
			Reputation:  rep,
			IsShortened: shortened,
			Verdict:     verdict,
		})
	}
	return out
}

// ── Microsoft 365 (Graph API) Connector ───────────────────────────────────────

type m365Endpoints struct {
	Login string
	Graph string
}

func m365GetToken(ctx context.Context, client *http.Client, creds EmailCredentials, loginBase string) (string, error) {
	tid := strings.TrimSpace(creds.M365TenantID)
	cid := strings.TrimSpace(creds.M365ClientID)
	sec := strings.TrimSpace(creds.M365ClientSecret)
	if tid == "" || cid == "" || sec == "" {
		return "", fmt.Errorf("M365 tenant_id, client_id, and client_secret are required")
	}
	if !validGUIDRe.MatchString(tid) {
		return "", fmt.Errorf("invalid M365 tenant_id format")
	}
	if loginBase == "" {
		loginBase = "https://login.microsoftonline.com"
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cid},
		"client_secret": {sec},
		"scope":         {"https://graph.microsoft.com/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/%s/oauth2/v2.0/token", strings.TrimRight(loginBase, "/"), tid), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("M365 OAuth2 token request failed: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return "", fmt.Errorf("M365 Graph authentication failed (HTTP %d): %s %s", resp.StatusCode, out.Error, out.ErrorDesc)
	}
	return out.AccessToken, nil
}

func testM365Connection(ctx context.Context, client *http.Client, creds EmailCredentials, mailbox string, ep m365Endpoints) (EmailTestResult, error) {
	if mailbox == "" {
		mailbox = strings.TrimSpace(creds.M365Mailbox)
	}
	if mailbox == "" {
		err := fmt.Errorf("target M365 mailbox email address is required")
		return EmailTestResult{Connected: false, Provider: "m365", Message: err.Error()}, err
	}
	tok, err := m365GetToken(ctx, client, creds, ep.Login)
	if err != nil {
		return EmailTestResult{Connected: false, Provider: "m365", Mailbox: mailbox, Message: err.Error()}, err
	}
	graph := ep.Graph
	if graph == "" {
		graph = "https://graph.microsoft.com"
	}
	data, st, err := azureGET(ctx, client, tok, fmt.Sprintf("%s/v1.0/users/%s?$select=id,displayName,mail,userPrincipalName", strings.TrimRight(graph, "/"), url.PathEscape(mailbox)))
	if err != nil {
		return EmailTestResult{Connected: false, Provider: "m365", Mailbox: mailbox, Message: err.Error()}, err
	}
	if st != http.StatusOK {
		msg := fmt.Sprintf("M365 Graph mailbox check failed (HTTP %d) — ensure Mail.Read & User.Read.All application permissions are granted", st)
		return EmailTestResult{Connected: false, Provider: "m365", Mailbox: mailbox, Message: msg}, fmt.Errorf("%s", msg)
	}
	var usr struct {
		DisplayName string `json:"displayName"`
		Mail        string `json:"mail"`
	}
	_ = json.Unmarshal(data, &usr)
	return EmailTestResult{
		Connected: true,
		Provider:  "m365",
		Mailbox:   mailbox,
		Message:   fmt.Sprintf("Verified M365 mailbox %s (%s)", mailbox, usr.DisplayName),
	}, nil
}

func fetchM365Batch(ctx context.Context, client *http.Client, creds EmailCredentials, mailbox string, ep m365Endpoints) (EmailIngestBatch, []string, error) {
	if mailbox == "" {
		mailbox = strings.TrimSpace(creds.M365Mailbox)
	}
	tok, err := m365GetToken(ctx, client, creds, ep.Login)
	if err != nil {
		return EmailIngestBatch{}, nil, err
	}
	graph := ep.Graph
	if graph == "" {
		graph = "https://graph.microsoft.com"
	}
	graph = strings.TrimRight(graph, "/")

	listURL := fmt.Sprintf("%s/v1.0/users/%s/messages?$top=30&$select=id,internetMessageId,subject,from,toRecipients,hasAttachments,bodyPreview,internetMessageHeaders", graph, url.PathEscape(mailbox))
	data, st, err := azureGET(ctx, client, tok, listURL)
	if err != nil {
		return EmailIngestBatch{}, nil, err
	}
	if st != http.StatusOK {
		return EmailIngestBatch{}, nil, fmt.Errorf("M365 Graph list messages failed (HTTP %d)", st)
	}

	var resp struct {
		Value []struct {
			ID                string `json:"id"`
			InternetMessageID string `json:"internetMessageId"`
			Subject           string `json:"subject"`
			BodyPreview       string `json:"bodyPreview"`
			HasAttachments    bool   `json:"hasAttachments"`
			From              struct {
				EmailAddress struct {
					Address string `json:"address"`
				} `json:"emailAddress"`
			} `json:"from"`
			ToRecipients []struct {
				EmailAddress struct {
					Address string `json:"address"`
				} `json:"emailAddress"`
			} `json:"toRecipients"`
			Headers []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"internetMessageHeaders"`
		} `json:"value"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return EmailIngestBatch{}, nil, fmt.Errorf("failed to parse M365 messages: %w", err)
	}

	var batch EmailIngestBatch
	var warnings []string
	for _, m := range resp.Value {
		msgID := m.InternetMessageID
		if msgID == "" {
			msgID = m.ID
		}
		rcpt := mailbox
		if len(m.ToRecipients) > 0 && m.ToRecipients[0].EmailAddress.Address != "" {
			rcpt = m.ToRecipients[0].EmailAddress.Address
		}
		spf, dkim, dmarc, pol := "none", "none", "none", "none"
		for _, h := range m.Headers {
			if strings.EqualFold(h.Name, "Authentication-Results") {
				spf, dkim, dmarc, pol = parseAuthResultsHeader(h.Value)
				break
			}
		}
		urls := extractURLsFromText(msgID, m.Subject+" "+m.BodyPreview)
		var msgAtts []EmailIngestAttachment
		if m.HasAttachments && m.ID != "" {
			aData, aSt, aErr := azureGET(ctx, client, tok, fmt.Sprintf("%s/v1.0/users/%s/messages/%s/attachments?$select=name,size,contentType", graph, url.PathEscape(mailbox), url.PathEscape(m.ID)))
			if aErr == nil && aSt == http.StatusOK {
				var aResp struct {
					Value []struct {
						Name string `json:"name"`
						Size int    `json:"size"`
					} `json:"value"`
				}
				if json.Unmarshal(aData, &aResp) == nil {
					for _, a := range aResp.Value {
						ext := ""
						if dot := strings.LastIndex(a.Name, "."); dot != -1 {
							ext = strings.ToLower(a.Name[dot+1:])
						}
						verdict := "clean"
						hasMacros := ext == "docm" || ext == "xlsm" || ext == "pptm"
						for _, bad := range dangerousExtensions {
							if "."+ext == bad {
								verdict = "malicious"
								break
							}
						}
						if hasMacros && verdict == "clean" {
							verdict = "suspicious"
						}
						att := EmailIngestAttachment{
							MessageID: msgID, Filename: a.Name, FileType: ext, FileSize: a.Size,
							Verdict: verdict, HasMacros: hasMacros,
						}
						msgAtts = append(msgAtts, att)
						batch.Attachments = append(batch.Attachments, att)
					}
				}
			} else if aSt != 0 {
				warnings = append(warnings, fmt.Sprintf("M365 attachment list skipped (HTTP %d)", aSt))
			}
		}
		msg := EmailIngestMessage{
			MessageID: msgID, Sender: m.From.EmailAddress.Address, Recipient: rcpt,
			Subject: m.Subject, Direction: "inbound", SizeBytes: len(m.BodyPreview),
			SPFResult: spf, DKIMResult: dkim, DMARCResult: dmarc, DMARCPolicy: pol,
			HasAttachment: m.HasAttachments || len(msgAtts) > 0, AttachmentCount: len(msgAtts),
			URLCount: len(urls), BodyPreview: m.BodyPreview,
		}
		scoreEmailThreat(&msg, msgAtts, urls)
		batch.Messages = append(batch.Messages, msg)
		batch.URLs = append(batch.URLs, urls...)
	}
	return batch, warnings, nil
}

// ── Google Workspace / Gmail API Connector ────────────────────────────────────

type gmailEndpoints struct {
	Token string
	Gmail string
}

func gmailGetToken(ctx context.Context, client *http.Client, saJSON, subEmail, tokenBase string) (string, error) {
	var sa gcpSAKey
	if err := json.Unmarshal([]byte(saJSON), &sa); err != nil {
		return "", fmt.Errorf("invalid Google service account JSON: %w", err)
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return "", fmt.Errorf("Google service account JSON must contain client_email and private_key")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return "", fmt.Errorf("invalid PEM private_key in Google service account JSON")
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		rsaKey, ok = k.(*rsa.PrivateKey)
		if !ok {
			return "", fmt.Errorf("private_key is not RSA")
		}
	} else if k, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
		rsaKey = k
	} else {
		return "", fmt.Errorf("failed to parse Google RSA private key")
	}

	tokURL := tokenBase
	if tokURL == "" {
		tokURL = "https://oauth2.googleapis.com/token"
	}
	now := time.Now().Unix()
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claimsMap := map[string]any{
		"iss":   sa.ClientEmail,
		"scope": "https://www.googleapis.com/auth/gmail.readonly",
		"aud":   "https://oauth2.googleapis.com/token",
		"iat":   now,
		"exp":   now + 3600,
	}
	if subEmail != "" {
		claimsMap["sub"] = subEmail
	}
	claims, _ := json.Marshal(claimsMap)
	signingInput := hdrB64 + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign Gmail JWT: %w", err)
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Google OAuth2 token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return "", fmt.Errorf("Google Workspace auth failed (HTTP %d): %s %s", resp.StatusCode, out.Error, out.ErrorDesc)
	}
	return out.AccessToken, nil
}

func testGmailConnection(ctx context.Context, client *http.Client, creds EmailCredentials, mailbox string, ep gmailEndpoints) (EmailTestResult, error) {
	if mailbox == "" {
		mailbox = strings.TrimSpace(creds.GoogleMailbox)
	}
	if mailbox == "" {
		err := fmt.Errorf("target Google Workspace mailbox email is required")
		return EmailTestResult{Connected: false, Provider: "google_workspace", Message: err.Error()}, err
	}
	tok, err := gmailGetToken(ctx, client, creds.GoogleServiceAccountJSON, mailbox, ep.Token)
	if err != nil {
		return EmailTestResult{Connected: false, Provider: "google_workspace", Mailbox: mailbox, Message: err.Error()}, err
	}
	base := ep.Gmail
	if base == "" {
		base = "https://gmail.googleapis.com"
	}
	data, st, err := azureGET(ctx, client, tok, fmt.Sprintf("%s/gmail/v1/users/%s/profile", strings.TrimRight(base, "/"), url.PathEscape(mailbox)))
	if err != nil {
		return EmailTestResult{Connected: false, Provider: "google_workspace", Mailbox: mailbox, Message: err.Error()}, err
	}
	if st != http.StatusOK {
		msg := fmt.Sprintf("Gmail API profile check failed (HTTP %d) — verify domain-wide delegation for gmail.readonly", st)
		return EmailTestResult{Connected: false, Provider: "google_workspace", Mailbox: mailbox, Message: msg}, fmt.Errorf("%s", msg)
	}
	var prof struct {
		EmailAddress  string `json:"emailAddress"`
		MessagesTotal int    `json:"messagesTotal"`
	}
	_ = json.Unmarshal(data, &prof)
	return EmailTestResult{
		Connected: true,
		Provider:  "google_workspace",
		Mailbox:   prof.EmailAddress,
		Message:   fmt.Sprintf("Verified Gmail mailbox %s (%d total messages)", prof.EmailAddress, prof.MessagesTotal),
	}, nil
}

func fetchGmailBatch(ctx context.Context, client *http.Client, creds EmailCredentials, mailbox string, ep gmailEndpoints) (EmailIngestBatch, []string, error) {
	if mailbox == "" {
		mailbox = strings.TrimSpace(creds.GoogleMailbox)
	}
	tok, err := gmailGetToken(ctx, client, creds.GoogleServiceAccountJSON, mailbox, ep.Token)
	if err != nil {
		return EmailIngestBatch{}, nil, err
	}
	base := ep.Gmail
	if base == "" {
		base = "https://gmail.googleapis.com"
	}
	base = strings.TrimRight(base, "/")

	listData, st, err := azureGET(ctx, client, tok, fmt.Sprintf("%s/gmail/v1/users/%s/messages?maxResults=25", base, url.PathEscape(mailbox)))
	if err != nil {
		return EmailIngestBatch{}, nil, err
	}
	if st != http.StatusOK {
		return EmailIngestBatch{}, nil, fmt.Errorf("Gmail list messages failed (HTTP %d)", st)
	}
	var listResp struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(listData, &listResp)

	var batch EmailIngestBatch
	for _, item := range listResp.Messages {
		mData, mSt, mErr := azureGET(ctx, client, tok, fmt.Sprintf("%s/gmail/v1/users/%s/messages/%s?format=metadata&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Subject&metadataHeaders=Message-ID&metadataHeaders=Authentication-Results", base, url.PathEscape(mailbox), url.PathEscape(item.ID)))
		if mErr != nil || mSt != http.StatusOK {
			continue
		}
		var detail struct {
			ID           string `json:"id"`
			Snippet      string `json:"snippet"`
			SizeEstimate int    `json:"sizeEstimate"`
			Payload      struct {
				Headers []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
				Parts []struct {
					Filename string `json:"filename"`
					Body     struct {
						Size int `json:"size"`
					} `json:"body"`
				} `json:"parts"`
			} `json:"payload"`
		}
		if json.Unmarshal(mData, &detail) != nil {
			continue
		}
		var sender, rcpt, subj, msgID, authHdr string
		for _, h := range detail.Payload.Headers {
			switch strings.ToLower(h.Name) {
			case "from":
				sender = extractEmailAddress(h.Value)
			case "to":
				rcpt = extractEmailAddress(h.Value)
			case "subject":
				subj = h.Value
			case "message-id":
				msgID = strings.TrimSpace(h.Value)
			case "authentication-results":
				authHdr = h.Value
			}
		}
		if msgID == "" {
			msgID = detail.ID
		}
		if rcpt == "" {
			rcpt = mailbox
		}
		spf, dkim, dmarc, pol := parseAuthResultsHeader(authHdr)
		urls := extractURLsFromText(msgID, subj+" "+detail.Snippet)
		var msgAtts []EmailIngestAttachment
		for _, p := range detail.Payload.Parts {
			if p.Filename == "" {
				continue
			}
			ext := ""
			if dot := strings.LastIndex(p.Filename, "."); dot != -1 {
				ext = strings.ToLower(p.Filename[dot+1:])
			}
			verdict := "clean"
			hasMacros := ext == "docm" || ext == "xlsm" || ext == "pptm"
			for _, bad := range dangerousExtensions {
				if "."+ext == bad {
					verdict = "malicious"
					break
				}
			}
			att := EmailIngestAttachment{
				MessageID: msgID, Filename: p.Filename, FileType: ext, FileSize: p.Body.Size,
				Verdict: verdict, HasMacros: hasMacros,
			}
			msgAtts = append(msgAtts, att)
			batch.Attachments = append(batch.Attachments, att)
		}
		msg := EmailIngestMessage{
			MessageID: msgID, Sender: sender, Recipient: rcpt, Subject: subj,
			Direction: "inbound", SizeBytes: detail.SizeEstimate,
			SPFResult: spf, DKIMResult: dkim, DMARCResult: dmarc, DMARCPolicy: pol,
			HasAttachment: len(msgAtts) > 0, AttachmentCount: len(msgAtts),
			URLCount: len(urls), BodyPreview: detail.Snippet,
		}
		scoreEmailThreat(&msg, msgAtts, urls)
		batch.Messages = append(batch.Messages, msg)
		batch.URLs = append(batch.URLs, urls...)
	}
	return batch, nil, nil
}

// ── Generic IMAP-over-TLS Connector (RFC 3501, stdlib crypto/tls) ─────────────

func imapQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func imapConnectAndLogin(creds EmailCredentials, tlsCfg *tls.Config) (net.Conn, *bufio.Reader, error) {
	host := strings.TrimSpace(creds.IMAPHost)
	port := creds.IMAPPort
	if port <= 0 {
		port = 993
	}
	if host == "" || port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("valid IMAP host and port (default 993) are required")
	}
	if strings.TrimSpace(creds.IMAPUsername) == "" || creds.IMAPPassword == "" {
		return nil, nil, fmt.Errorf("IMAP username and password are required")
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	dialer := &net.Dialer{Timeout: 12 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), tlsCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("IMAP TLS connection to %s:%d failed: %w", host, port, err)
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	rd := bufio.NewReader(conn)
	// Read greeting
	if _, err := rd.ReadString('\n'); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("IMAP server greeting failed: %w", err)
	}
	// LOGIN
	fmt.Fprintf(conn, "A001 LOGIN %s %s\r\n", imapQuote(creds.IMAPUsername), imapQuote(creds.IMAPPassword))
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, nil, fmt.Errorf("IMAP LOGIN read error: %w", err)
		}
		if strings.HasPrefix(line, "A001 OK") {
			return conn, rd, nil
		}
		if strings.HasPrefix(line, "A001 NO") || strings.HasPrefix(line, "A001 BAD") {
			conn.Close()
			return nil, nil, fmt.Errorf("IMAP authentication failed: %s", strings.TrimSpace(line))
		}
	}
}

func testIMAPConnection(creds EmailCredentials, tlsCfg *tls.Config) (EmailTestResult, error) {
	conn, rd, err := imapConnectAndLogin(creds, tlsCfg)
	if err != nil {
		return EmailTestResult{Connected: false, Provider: "imap", Mailbox: creds.IMAPUsername, Message: err.Error()}, err
	}
	defer conn.Close()
	folder := strings.TrimSpace(creds.IMAPFolder)
	if folder == "" {
		folder = "INBOX"
	}
	fmt.Fprintf(conn, "A002 EXAMINE %s\r\n", imapQuote(folder))
	exists := 0
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return EmailTestResult{Connected: false, Provider: "imap", Mailbox: creds.IMAPUsername, Message: err.Error()}, err
		}
		if strings.HasPrefix(line, "* ") && strings.Contains(line, " EXISTS") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				exists, _ = strconv.Atoi(parts[1])
			}
		}
		if strings.HasPrefix(line, "A002 OK") {
			break
		}
		if strings.HasPrefix(line, "A002 NO") || strings.HasPrefix(line, "A002 BAD") {
			msg := "IMAP EXAMINE failed: " + strings.TrimSpace(line)
			return EmailTestResult{Connected: false, Provider: "imap", Mailbox: creds.IMAPUsername, Message: msg}, fmt.Errorf("%s", msg)
		}
	}
	fmt.Fprintf(conn, "A003 LOGOUT\r\n")
	return EmailTestResult{
		Connected: true,
		Provider:  "imap",
		Mailbox:   creds.IMAPUsername,
		Message:   fmt.Sprintf("Verified IMAP TLS %s (%s: %d messages)", creds.IMAPHost, folder, exists),
	}, nil
}

func fetchIMAPBatch(creds EmailCredentials, tlsCfg *tls.Config) (EmailIngestBatch, []string, error) {
	conn, rd, err := imapConnectAndLogin(creds, tlsCfg)
	if err != nil {
		return EmailIngestBatch{}, nil, err
	}
	defer conn.Close()
	folder := strings.TrimSpace(creds.IMAPFolder)
	if folder == "" {
		folder = "INBOX"
	}
	fmt.Fprintf(conn, "A002 EXAMINE %s\r\n", imapQuote(folder))
	exists := 0
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return EmailIngestBatch{}, nil, err
		}
		if strings.HasPrefix(line, "* ") && strings.Contains(line, " EXISTS") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				exists, _ = strconv.Atoi(parts[1])
			}
		}
		if strings.HasPrefix(line, "A002 OK") {
			break
		}
		if strings.HasPrefix(line, "A002 NO") || strings.HasPrefix(line, "A002 BAD") {
			return EmailIngestBatch{}, nil, fmt.Errorf("IMAP EXAMINE failed: %s", strings.TrimSpace(line))
		}
	}
	var batch EmailIngestBatch
	if exists == 0 {
		fmt.Fprintf(conn, "A004 LOGOUT\r\n")
		return batch, nil, nil
	}
	start := exists - 24
	if start < 1 {
		start = 1
	}
	fmt.Fprintf(conn, "A003 FETCH %d:%d (BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT MESSAGE-ID AUTHENTICATION-RESULTS)])\r\n", start, exists)
	var curHeaders strings.Builder
	flushMsg := func() {
		raw := curHeaders.String()
		curHeaders.Reset()
		if strings.TrimSpace(raw) == "" {
			return
		}
		var sender, rcpt, subj, msgID, authHdr string
		for _, ln := range strings.Split(raw, "\n") {
			ln = strings.TrimRight(ln, "\r")
			colon := strings.Index(ln, ":")
			if colon <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(ln[:colon]))
			v := strings.TrimSpace(ln[colon+1:])
			switch k {
			case "from":
				sender = extractEmailAddress(v)
			case "to":
				rcpt = extractEmailAddress(v)
			case "subject":
				subj = v
			case "message-id":
				msgID = v
			case "authentication-results":
				authHdr = v
			}
		}
		if sender == "" {
			return
		}
		if rcpt == "" {
			rcpt = creds.IMAPUsername
		}
		if msgID == "" {
			msgID = fmt.Sprintf("<imap-%d@%s>", time.Now().UnixNano(), creds.IMAPHost)
		}
		spf, dkim, dmarc, pol := parseAuthResultsHeader(authHdr)
		urls := extractURLsFromText(msgID, subj)
		msg := EmailIngestMessage{
			MessageID: msgID, Sender: sender, Recipient: rcpt, Subject: subj,
			Direction: "inbound", SPFResult: spf, DKIMResult: dkim, DMARCResult: dmarc, DMARCPolicy: pol,
			URLCount: len(urls),
		}
		scoreEmailThreat(&msg, nil, urls)
		batch.Messages = append(batch.Messages, msg)
		batch.URLs = append(batch.URLs, urls...)
	}

	inFetch := false
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			break
		}
		if strings.HasPrefix(line, "A003 OK") || strings.HasPrefix(line, "A003 NO") || strings.HasPrefix(line, "A003 BAD") {
			flushMsg()
			break
		}
		if strings.HasPrefix(line, "* ") && strings.Contains(line, " FETCH ") {
			flushMsg()
			inFetch = true
			continue
		}
		if inFetch {
			if strings.TrimSpace(line) == ")" {
				flushMsg()
				inFetch = false
				continue
			}
			curHeaders.WriteString(line)
		}
	}
	fmt.Fprintf(conn, "A004 LOGOUT\r\n")
	return batch, nil, nil
}

// ── Public Entrypoints: Test, Sync & Shared Persistence Engine ────────────────

func TestEmailConnectorConnection(ctx context.Context, provider, mailbox string, creds EmailCredentials) (EmailTestResult, error) {
	client := cloudHTTPClient()
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "m365":
		return testM365Connection(ctx, client, creds, mailbox, m365Endpoints{})
	case "google_workspace":
		return testGmailConnection(ctx, client, creds, mailbox, gmailEndpoints{})
	case "imap":
		return testIMAPConnection(creds, nil)
	default:
		err := fmt.Errorf("direct API connection is supported for m365, google_workspace, and imap (use push-ingest mode for %s)", provider)
		return EmailTestResult{Connected: false, Provider: provider, Message: err.Error()}, err
	}
}

// PersistEmailBatch stores messages, attachments (safely linking string RFC-5322 message_id -> DB id),
// URLs, and reported emails inside a tenant transaction, evaluates enabled email_policies,
// auto-clusters email_campaigns, auto-updates email_user_risk, and updates connector stats.
func PersistEmailBatch(ctx context.Context, tenantID, connectorID int, batch EmailIngestBatch) (EmailSyncSummary, error) {
	summary := EmailSyncSummary{
		ConnectorID: connectorID,
		SyncedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		// Load enabled email_policies ordered by priority
		type pol struct {
			Action   string
			Criteria string
		}
		var pols []pol
		if pRows, pErr := tx.Query(`SELECT action, COALESCE(criteria,'') FROM email_policies WHERE tenant_id=$1 AND enabled=TRUE ORDER BY priority ASC`, tenantID); pErr == nil {
			defer pRows.Close()
			for pRows.Next() {
				var p pol
				if pRows.Scan(&p.Action, &p.Criteria) == nil {
					pols = append(pols, p)
				}
			}
		}

		// Map RFC-5322 string message_id -> inserted DB integer id
		msgRefToID := map[string]int{}
		threatsCount := 0

		for _, m := range batch.Messages {
			if strings.TrimSpace(m.Sender) == "" {
				continue
			}
			msgID := strings.TrimSpace(m.MessageID)
			if msgID == "" {
				msgID = fmt.Sprintf("<%d@ingested.xcloak>", time.Now().UnixNano())
			}
			// Dedup identical message_id within tenant on repeated mailbox syncs
			var existingID int
			if err := tx.QueryRow(`SELECT id FROM email_messages WHERE tenant_id=$1 AND message_id=$2 LIMIT 1`, tenantID, msgID).Scan(&existingID); err == nil && existingID > 0 {
				msgRefToID[msgID] = existingID
				continue
			}

			scoreEmailThreat(&m, nil, nil)
			status := strings.TrimSpace(m.Status)
			if status == "" {
				status = "delivered"
			}
			hay := strings.ToLower(m.Sender + " " + m.Subject + " " + m.ThreatType)
			for _, p := range pols {
				if p.Criteria != "" && strings.Contains(hay, strings.ToLower(p.Criteria)) {
					if p.Action == "block" {
						status = "blocked"
					} else if p.Action == "quarantine" {
						status = "quarantined"
					}
					break
				}
			}
			threatType := strings.TrimSpace(m.ThreatType)
			if threatType == "" {
				threatType = "clean"
			}
			direction := strings.TrimSpace(m.Direction)
			if direction == "" {
				direction = "inbound"
			}
			spf := defaultEmailStr(m.SPFResult, "none")
			dkim := defaultEmailStr(m.DKIMResult, "none")
			dmarc := defaultEmailStr(m.DMARCResult, "none")
			dpol := defaultEmailStr(m.DMARCPolicy, "none")

			var insertedID int
			if err := tx.QueryRow(`INSERT INTO email_messages
				(tenant_id, message_id, sender, recipient, subject, timestamp, status, has_attachment, attachment_count, url_count, threat_score, delivery_status, threat_type, direction, size_bytes, spf_result, dkim_result, dmarc_result, dmarc_policy)
				VALUES ($1,$2,$3,$4,$5,NOW(),$6,$7,$8,$9,$10,$6,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
				tenantID, msgID, m.Sender, m.Recipient, m.Subject, status, m.HasAttachment, m.AttachmentCount, m.URLCount, m.ThreatScore,
				threatType, direction, m.SizeBytes, spf, dkim, dmarc, dpol).Scan(&insertedID); err != nil {
				return err
			}
			msgRefToID[msgID] = insertedID
			summary.MessagesIngested++

			if threatType != "" && threatType != "clean" {
				threatsCount++
				// Auto-cluster into email_campaigns by sender domain + threat_type
				dom := ""
				if parts := strings.Split(m.Sender, "@"); len(parts) == 2 {
					dom = strings.ToLower(strings.TrimSpace(parts[1]))
				}
				if dom != "" {
					var campID int
					err := tx.QueryRow(`SELECT id FROM email_campaigns WHERE tenant_id=$1 AND common_domain=$2 AND campaign_type=$3 AND status='active' LIMIT 1`,
						tenantID, dom, threatType).Scan(&campID)
					if err == nil && campID > 0 {
						_, _ = tx.Exec(`UPDATE email_campaigns SET email_count=email_count+1, victim_count=victim_count+1, last_seen=NOW() WHERE id=$1 AND tenant_id=$2`, campID, tenantID)
					} else {
						campName := fmt.Sprintf("%s campaign from %s", strings.ToUpper(threatType), dom)
						_, _ = tx.Exec(`INSERT INTO email_campaigns (tenant_id, name, campaign_type, email_count, victim_count, first_seen, last_seen, status, common_subject, common_sender, common_domain)
							VALUES ($1,$2,$3,1,1,NOW(),NOW(),'active',$4,$5,$6)`,
							tenantID, campName, threatType, m.Subject, m.Sender, dom)
					}
					summary.CampaignsUpdated++
				}

				// Auto-update email_user_risk for targeted recipient
				rcpt := strings.ToLower(strings.TrimSpace(m.Recipient))
				if rcpt != "" {
					riskDelta := 20
					if threatType == "bec" || threatType == "malware" {
						riskDelta = 30
					}
					var uid, failures, curRisk int
					err := tx.QueryRow(`SELECT id, phishing_failures, risk_score FROM email_user_risk WHERE tenant_id=$1 AND LOWER(email)=$2 LIMIT 1`, tenantID, rcpt).Scan(&uid, &failures, &curRisk)
					if err == nil && uid > 0 {
						newFailures := failures + 1
						newRisk := curRisk + riskDelta
						if newRisk > 100 {
							newRisk = 100
						}
						_, _ = tx.Exec(`UPDATE email_user_risk SET phishing_failures=$1, is_repeated_victim=$2, risk_score=$3 WHERE id=$4 AND tenant_id=$5`,
							newFailures, newFailures >= 2, newRisk, uid, tenantID)
					} else {
						disp := rcpt
						if at := strings.Index(rcpt, "@"); at > 0 {
							disp = rcpt[:at]
						}
						_, _ = tx.Exec(`INSERT INTO email_user_risk (tenant_id, email, display_name, department, click_count, phishing_failures, is_repeated_victim, training_status, risk_score)
							VALUES ($1,$2,$3,'General',0,1,FALSE,'pending',$4)`,
							tenantID, rcpt, disp, riskDelta)
					}
					summary.UserRiskUpdated++
				}
			}
		}

		resolveMsgIntID := func(ref string) int {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				return 0
			}
			if id, ok := msgRefToID[ref]; ok {
				return id
			}
			if n, err := strconv.Atoi(ref); err == nil {
				return n
			}
			var dbID int
			if err := tx.QueryRow(`SELECT id FROM email_messages WHERE tenant_id=$1 AND message_id=$2 LIMIT 1`, tenantID, ref).Scan(&dbID); err == nil {
				return dbID
			}
			return 0
		}

		for _, a := range batch.Attachments {
			if strings.TrimSpace(a.Filename) == "" {
				continue
			}
			intMsgID := resolveMsgIntID(a.MessageID)
			if _, err := tx.Exec(`INSERT INTO email_attachments (tenant_id, message_id, message_ref, filename, file_type, file_size, sha256, md5, verdict, has_macros, has_embedded, sandbox_result)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
				tenantID, intMsgID, a.MessageID, a.Filename, a.FileType, a.FileSize, a.SHA256, a.MD5, defaultEmailStr(a.Verdict, "clean"), a.HasMacros, a.HasEmbedded, a.SandboxResult); err != nil {
				return err
			}
			summary.Attachments++
		}

		for _, u := range batch.URLs {
			if strings.TrimSpace(u.URL) == "" {
				continue
			}
			intMsgID := resolveMsgIntID(u.MessageID)
			dom := strings.TrimSpace(u.Domain)
			if dom == "" {
				if parsed, err := url.Parse(u.URL); err == nil {
					dom = strings.ToLower(parsed.Hostname())
				}
			}
			if _, err := tx.Exec(`INSERT INTO email_urls (tenant_id, message_id, message_ref, url, domain, reputation, redirect_count, is_shortened, is_newly_registered, has_login_form, is_typosquatting, verdict, click_count)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
				tenantID, intMsgID, u.MessageID, u.URL, dom, defaultEmailStr(u.Reputation, "unknown"), u.RedirectCount, u.IsShortened, u.IsNewlyRegistered, u.HasLoginForm, u.IsTyposquatting, defaultEmailStr(u.Verdict, "clean"), u.ClickCount); err != nil {
				return err
			}
			summary.URLs++
		}

		for _, r := range batch.Reported {
			if strings.TrimSpace(r.ReporterEmail) == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO email_reported (tenant_id, reporter_email, message_id, subject, original_sender, reported_at, triage_status, auto_verdict)
				VALUES ($1,$2,$3,$4,$5,NOW(),'pending',$6)`,
				tenantID, r.ReporterEmail, r.MessageID, r.Subject, r.OriginalSender, defaultEmailStr(r.AutoVerdict, "suspicious")); err != nil {
				return err
			}
			summary.Reported++
		}

		summary.ThreatsDetected = threatsCount
		if connectorID > 0 {
			_, _ = tx.Exec(`
				UPDATE email_connectors
				SET messages_synced = messages_synced + $1,
				    threats_found   = threats_found + $2,
				    last_sync       = NOW(),
				    status          = 'connected',
				    last_error      = ''
				WHERE tenant_id=$3 AND id=$4`,
				summary.MessagesIngested, threatsCount, tenantID, connectorID)
		}
		return nil
	})
	return summary, err
}

func defaultEmailStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// SyncEmailConnector executes a live read-only sync for an API-mode email connector.
func SyncEmailConnector(ctx context.Context, tenantID, connectorID int) (EmailSyncSummary, error) {
	var provider, mailbox, mode, credEnc string
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT provider, COALESCE(mailbox_or_domain,''), COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'')
			FROM email_connectors WHERE tenant_id=$1 AND id=$2`,
			tenantID, connectorID).Scan(&provider, &mailbox, &mode, &credEnc)
	})
	if err != nil {
		return EmailSyncSummary{}, fmt.Errorf("email connector #%d not found", connectorID)
	}
	if mode != "api" || credEnc == "" {
		return EmailSyncSummary{}, fmt.Errorf("connector #%d is in push-ingest mode (no mailbox API credentials stored)", connectorID)
	}
	creds, err := DecryptEmailCredentials(credEnc)
	if err != nil {
		recordEmailConnectorError(ctx, tenantID, connectorID, err.Error())
		return EmailSyncSummary{}, err
	}

	client := cloudHTTPClient()
	var batch EmailIngestBatch
	var warnings []string
	switch strings.ToLower(provider) {
	case "m365":
		batch, warnings, err = fetchM365Batch(ctx, client, creds, mailbox, m365Endpoints{})
	case "google_workspace":
		batch, warnings, err = fetchGmailBatch(ctx, client, creds, mailbox, gmailEndpoints{})
	case "imap":
		batch, warnings, err = fetchIMAPBatch(creds, nil)
	default:
		err = fmt.Errorf("direct sync not supported for provider %q", provider)
	}
	if err != nil {
		recordEmailConnectorError(ctx, tenantID, connectorID, err.Error())
		return EmailSyncSummary{}, err
	}

	summary, err := PersistEmailBatch(ctx, tenantID, connectorID, batch)
	if err != nil {
		recordEmailConnectorError(ctx, tenantID, connectorID, err.Error())
		return EmailSyncSummary{}, err
	}
	summary.Provider = provider
	summary.Warnings = warnings
	return summary, nil
}

func recordEmailConnectorError(ctx context.Context, tenantID, connectorID int, msg string) {
	if len(msg) > 400 {
		msg = msg[:400]
	}
	_ = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE email_connectors SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, msg, tenantID, connectorID)
		return err
	})
}
