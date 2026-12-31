package services

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"xcloak-platform/database"
)

// CloudCredentials holds optional read-only API credentials for AWS, Azure, or GCP.
// Serialized as JSON and encrypted with AES-256-GCM before storage in cloud_accounts.credentials_enc.
type CloudCredentials struct {
	// AWS
	AWSAccessKeyID     string `json:"aws_access_key_id,omitempty"`
	AWSSecretAccessKey string `json:"aws_secret_access_key,omitempty"`
	AWSSessionToken    string `json:"aws_session_token,omitempty"`
	AWSRoleARN         string `json:"aws_role_arn,omitempty"`
	AWSExternalID      string `json:"aws_external_id,omitempty"`

	// Azure
	AzureTenantID       string `json:"azure_tenant_id,omitempty"`
	AzureClientID       string `json:"azure_client_id,omitempty"`
	AzureClientSecret   string `json:"azure_client_secret,omitempty"`
	AzureSubscriptionID string `json:"azure_subscription_id,omitempty"`

	// GCP
	GCPProjectID          string `json:"gcp_project_id,omitempty"`
	GCPServiceAccountJSON string `json:"gcp_service_account_json,omitempty"`
}

// CloudTestResult summarizes a live read-only cloud API verification check.
type CloudTestResult struct {
	Connected       bool   `json:"connected"`
	Provider        string `json:"provider"`
	VerifiedAccount string `json:"verified_account,omitempty"`
	Identity        string `json:"identity,omitempty"`
	Message         string `json:"message"`
}

// CloudScanSummary summarizes a real cloud API discovery + CSPM/CIEM scan.
type CloudScanSummary struct {
	AccountID          int      `json:"account_id"`
	Provider           string   `json:"provider"`
	AssetsDiscovered   int      `json:"assets_discovered"`
	FindingsCreated    int      `json:"findings_created"`
	IdentitiesScanned  int      `json:"identities_scanned"`
	DriftDetected      int      `json:"drift_detected"`
	Warnings           []string `json:"warnings,omitempty"`
	ScannedAt          string   `json:"scanned_at"`
}

type discoveredAsset struct {
	Name            string
	ResourceType    string
	Provider        string
	Region          string
	Owner           string
	Tags            string
	RiskScore       int
	InternetExposed bool
	Status          string
}

type discoveredFinding struct {
	Category     string
	Title        string
	Description  string
	Severity     string
	Provider     string
	Region       string
	ResourceType string
	ResourceID   string
	Remediation  string
	Framework    string
	ControlID    string
}

type discoveredIdentity struct {
	Name             string
	IdentityType     string
	Provider         string
	AccountID        string
	Permissions      string
	LastUsed         *time.Time
	IsDormant        bool
	MFAEnabled       bool
	AccessKeyAgeDays int
	RiskLevel        string
}

// ── Credential Encryption & Push Token Helpers ────────────────────────────────

const cloudCredPrefix = "XCLKCLD1:"

func cloudCredKey() ([]byte, error) {
	secret := strings.TrimSpace(os.Getenv("ENCRYPTION_KEY"))
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("BACKUP_ENCRYPTION_KEY"))
	}
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("JWT_SECRET"))
	}
	if secret == "" {
		return nil, fmt.Errorf("cloud credential encryption key is not configured (set ENCRYPTION_KEY or JWT_SECRET)")
	}
	sum := sha256.Sum256([]byte("xcloak-cloud-creds-v1:" + secret))
	return sum[:], nil
}

func EncryptCloudCredentials(creds CloudCredentials) (string, error) {
	raw, err := json.Marshal(creds)
	if err != nil {
		return "", err
	}
	key, err := cloudCredKey()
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
	sealed := gcm.Seal(nonce, nonce, raw, []byte(cloudCredPrefix))
	return cloudCredPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func DecryptCloudCredentials(enc string) (CloudCredentials, error) {
	var creds CloudCredentials
	if strings.TrimSpace(enc) == "" {
		return creds, fmt.Errorf("no encrypted credentials stored for this account")
	}
	if !strings.HasPrefix(enc, cloudCredPrefix) {
		return creds, fmt.Errorf("invalid cloud credential envelope")
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, cloudCredPrefix))
	if err != nil {
		return creds, fmt.Errorf("corrupt cloud credential encoding: %w", err)
	}
	key, err := cloudCredKey()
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
		return creds, fmt.Errorf("corrupt cloud credential payload")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(cloudCredPrefix))
	if err != nil {
		return creds, fmt.Errorf("failed to decrypt cloud credentials: %w", err)
	}
	if err := json.Unmarshal(plain, &creds); err != nil {
		return creds, fmt.Errorf("invalid decrypted credentials json: %w", err)
	}
	return creds, nil
}

func GenerateCloudIngestToken() (plaintext, hash, prefix string, err error) {
	buf := make([]byte, 24)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", err
	}
	plaintext = "xclk_cld_" + hex.EncodeToString(buf)
	hash = HashCloudIngestToken(plaintext)
	prefix = plaintext[:17]
	return plaintext, hash, prefix, nil
}

func HashCloudIngestToken(token string) string {
	return sha256Hex([]byte(strings.TrimSpace(token)))
}

var validRegionRe = regexp.MustCompile(`^[a-z0-9-]+$`)
var validGUIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func cloudHTTPClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

// ── AWS SigV4 + Read-Only Discovery ───────────────────────────────────────────

func awsSignRequest(req *http.Request, body []byte, service, region, accessKey, secretKey, sessionToken string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadHash := sha256Hex(body)

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", req.URL.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	if sessionToken != "" {
		canonicalHeaders += fmt.Sprintf("x-amz-security-token:%s\n", sessionToken)
		signedHeaders += ";x-amz-security-token"
	}

	// Canonical query string sorted by key
	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	qParts := make([]string, 0, len(keys))
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			qParts = append(qParts, awsQueryEscape(k)+"="+awsQueryEscape(v))
		}
	}
	canonicalQuery := strings.Join(qParts, "&")

	canonicalRequest := strings.Join([]string{
		req.Method,
		awsEncodePath(req.URL.Path),
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func awsQueryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func awsDoQuery(ctx context.Context, client *http.Client, endpoint, service, region string, params url.Values, ak, sk, tok string) ([]byte, int, error) {
	u := endpoint
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	body := []byte(params.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	awsSignRequest(req, body, service, region, ak, sk, tok, time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return data, resp.StatusCode, nil
}

func awsDoS3(ctx context.Context, client *http.Client, rawURL, region, ak, sk, tok string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	awsSignRequest(req, nil, "s3", region, ak, sk, tok, time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return data, resp.StatusCode, nil
}

func awsResolveCredentials(ctx context.Context, client *http.Client, creds CloudCredentials, stsBase string) (ak, sk, tok string, err error) {
	ak = strings.TrimSpace(creds.AWSAccessKeyID)
	sk = strings.TrimSpace(creds.AWSSecretAccessKey)
	tok = strings.TrimSpace(creds.AWSSessionToken)
	if ak == "" || sk == "" {
		return "", "", "", fmt.Errorf("AWS access_key_id and secret_access_key are required")
	}
	if strings.TrimSpace(creds.AWSRoleARN) == "" {
		return ak, sk, tok, nil
	}
	params := url.Values{
		"Action":          {"AssumeRole"},
		"Version":         {"2011-06-15"},
		"RoleArn":         {strings.TrimSpace(creds.AWSRoleARN)},
		"RoleSessionName": {"xcloak-cspm-readonly"},
		"DurationSeconds": {"900"},
	}
	if strings.TrimSpace(creds.AWSExternalID) != "" {
		params.Set("ExternalId", strings.TrimSpace(creds.AWSExternalID))
	}
	data, status, err := awsDoQuery(ctx, client, stsBase, "sts", "us-east-1", params, ak, sk, tok)
	if err != nil {
		return "", "", "", fmt.Errorf("AWS AssumeRole request failed: %w", err)
	}
	if status != http.StatusOK {
		return "", "", "", fmt.Errorf("AWS AssumeRole failed (HTTP %d): %s", status, extractXMLError(data))
	}
	var out struct {
		Result struct {
			Creds struct {
				AccessKeyId     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(data, &out); err != nil || out.Result.Creds.AccessKeyId == "" {
		return "", "", "", fmt.Errorf("failed to parse AWS AssumeRole credentials")
	}
	return out.Result.Creds.AccessKeyId, out.Result.Creds.SecretAccessKey, out.Result.Creds.SessionToken, nil
}

func extractXMLError(data []byte) string {
	var e struct {
		Error struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if xml.Unmarshal(data, &e) == nil {
		if e.Error.Message != "" {
			return e.Error.Code + ": " + e.Error.Message
		}
		if e.Message != "" {
			return e.Code + ": " + e.Message
		}
	}
	s := strings.TrimSpace(string(data))
	if len(s) > 180 {
		s = s[:180]
	}
	return s
}

func testAWSConnection(ctx context.Context, client *http.Client, creds CloudCredentials, stsBase string) (CloudTestResult, error) {
	if stsBase == "" {
		stsBase = "https://sts.amazonaws.com"
	}
	ak, sk, tok, err := awsResolveCredentials(ctx, client, creds, stsBase)
	if err != nil {
		return CloudTestResult{Connected: false, Provider: "aws", Message: err.Error()}, err
	}
	data, status, err := awsDoQuery(ctx, client, stsBase, "sts", "us-east-1", url.Values{
		"Action":  {"GetCallerIdentity"},
		"Version": {"2011-06-15"},
	}, ak, sk, tok)
	if err != nil {
		return CloudTestResult{Connected: false, Provider: "aws", Message: err.Error()}, err
	}
	if status != http.StatusOK {
		msg := fmt.Sprintf("AWS STS GetCallerIdentity failed (HTTP %d): %s", status, extractXMLError(data))
		return CloudTestResult{Connected: false, Provider: "aws", Message: msg}, fmt.Errorf("%s", msg)
	}
	var out struct {
		Result struct {
			Account string `xml:"Account"`
			Arn     string `xml:"Arn"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := xml.Unmarshal(data, &out); err != nil {
		return CloudTestResult{Connected: false, Provider: "aws", Message: "invalid STS XML response"}, err
	}
	return CloudTestResult{
		Connected:       true,
		Provider:        "aws",
		VerifiedAccount: out.Result.Account,
		Identity:        out.Result.Arn,
		Message:         fmt.Sprintf("Verified AWS account %s as %s", out.Result.Account, out.Result.Arn),
	}, nil
}

type awsEndpoints struct {
	STS string
	S3  string
	EC2 string
	RDS string
	IAM string
}

func scanAWS(ctx context.Context, client *http.Client, creds CloudCredentials, region, accountIDStr string, ep awsEndpoints) ([]discoveredAsset, []discoveredFinding, []discoveredIdentity, []string, error) {
	if region == "" || !validRegionRe.MatchString(region) {
		region = "us-east-1"
	}
	if ep.STS == "" {
		ep.STS = "https://sts.amazonaws.com"
	}
	if ep.S3 == "" {
		ep.S3 = "https://s3.amazonaws.com"
	}
	if ep.EC2 == "" {
		ep.EC2 = fmt.Sprintf("https://ec2.%s.amazonaws.com", region)
	}
	if ep.RDS == "" {
		ep.RDS = fmt.Sprintf("https://rds.%s.amazonaws.com", region)
	}
	if ep.IAM == "" {
		ep.IAM = "https://iam.amazonaws.com"
	}

	ak, sk, tok, err := awsResolveCredentials(ctx, client, creds, ep.STS)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// Verify identity first so bad credentials fail immediately
	if res, err := testAWSConnection(ctx, client, creds, ep.STS); err != nil {
		return nil, nil, nil, nil, err
	} else if accountIDStr == "" {
		accountIDStr = res.VerifiedAccount
	}

	var assets []discoveredAsset
	var findings []discoveredFinding
	var identities []discoveredIdentity
	var warnings []string

	// 1. S3 Buckets + Public Access Block + Encryption
	if data, st, err := awsDoS3(ctx, client, ep.S3+"/", "us-east-1", ak, sk, tok); err == nil && st == http.StatusOK {
		var list struct {
			Buckets []struct {
				Name string `xml:"Name"`
			} `xml:"Buckets>Bucket"`
		}
		if xml.Unmarshal(data, &list) == nil {
			for i, b := range list.Buckets {
				if i >= 100 || b.Name == "" {
					break
				}
				exposed := false
				risk := 20
				// Check PublicAccessBlock (path-style against S3 endpoint)
				pabURL := fmt.Sprintf("%s/%s?publicAccessBlock", strings.TrimRight(ep.S3, "/"), url.PathEscape(b.Name))
				pabData, pabSt, pabErr := awsDoS3(ctx, client, pabURL, "us-east-1", ak, sk, tok)
				if pabErr == nil {
					if pabSt == http.StatusNotFound {
						exposed = true
						risk = 85
					} else if pabSt == http.StatusOK {
						var pab struct {
							BlockPublicAcls       bool `xml:"BlockPublicAcls"`
							BlockPublicPolicy     bool `xml:"BlockPublicPolicy"`
							IgnorePublicAcls      bool `xml:"IgnorePublicAcls"`
							RestrictPublicBuckets bool `xml:"RestrictPublicBuckets"`
						}
						if xml.Unmarshal(pabData, &pab) == nil && (!pab.BlockPublicAcls || !pab.BlockPublicPolicy || !pab.RestrictPublicBuckets) {
							exposed = true
							risk = 85
						}
					}
				}
				if exposed {
					findings = append(findings, discoveredFinding{
						Category: "public_storage", Title: fmt.Sprintf("S3 Bucket %s lacks full Public Access Block", b.Name),
						Description: "One or more S3 Block Public Access settings are disabled or not configured.",
						Severity: "critical", Provider: "aws", Region: region, ResourceType: "s3", ResourceID: b.Name,
						Remediation: "Enable all four S3 Block Public Access settings on this bucket.", Framework: "CIS", ControlID: "2.1.5",
					})
				}
				// Check Bucket Encryption
				encURL := fmt.Sprintf("%s/%s?encryption", strings.TrimRight(ep.S3, "/"), url.PathEscape(b.Name))
				_, encSt, encErr := awsDoS3(ctx, client, encURL, "us-east-1", ak, sk, tok)
				if encErr == nil && encSt == http.StatusNotFound {
					if risk < 60 {
						risk = 60
					}
					findings = append(findings, discoveredFinding{
						Category: "encryption", Title: fmt.Sprintf("S3 Bucket %s default encryption not configured", b.Name),
						Description: "Server-side encryption configuration was not found for this S3 bucket.",
						Severity: "high", Provider: "aws", Region: region, ResourceType: "s3", ResourceID: b.Name,
						Remediation: "Enable SSE-S3 or SSE-KMS default encryption on the bucket.", Framework: "CIS", ControlID: "2.1.1",
					})
				}
				assets = append(assets, discoveredAsset{
					Name: b.Name, ResourceType: "s3", Provider: "aws", Region: region,
					RiskScore: risk, InternetExposed: exposed, Status: "active",
				})
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("S3 ListBuckets skipped (HTTP %d)", st))
	}

	// 2. EC2 Instances
	if data, st, err := awsDoQuery(ctx, client, ep.EC2, "ec2", region, url.Values{"Action": {"DescribeInstances"}, "Version": {"2016-11-15"}}, ak, sk, tok); err == nil && st == http.StatusOK {
		var ec2Resp struct {
			Items []struct {
				Instances []struct {
					InstanceId string `xml:"instanceId"`
					State      struct {
						Name string `xml:"name"`
					} `xml:"instanceState"`
					PublicIP string `xml:"ipAddress"`
					Tags     []struct {
						Key   string `xml:"key"`
						Value string `xml:"value"`
					} `xml:"tagSet>item"`
				} `xml:"instancesSet>item"`
			} `xml:"reservationSet>item"`
		}
		if xml.Unmarshal(data, &ec2Resp) == nil {
			for _, res := range ec2Resp.Items {
				for _, inst := range res.Instances {
					name := inst.InstanceId
					owner := ""
					for _, t := range inst.Tags {
						if strings.EqualFold(t.Key, "Name") && t.Value != "" {
							name = t.Value + " (" + inst.InstanceId + ")"
						}
						if strings.EqualFold(t.Key, "Owner") {
							owner = t.Value
						}
					}
					exposed := inst.PublicIP != ""
					risk := 25
					if exposed {
						risk = 60
					}
					assets = append(assets, discoveredAsset{
						Name: name, ResourceType: "ec2", Provider: "aws", Region: region,
						Owner: owner, RiskScore: risk, InternetExposed: exposed, Status: inst.State.Name,
					})
				}
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("EC2 DescribeInstances skipped (HTTP %d)", st))
	}

	// 3. EC2 Security Groups (CIS 5.2 / 5.3)
	if data, st, err := awsDoQuery(ctx, client, ep.EC2, "ec2", region, url.Values{"Action": {"DescribeSecurityGroups"}, "Version": {"2016-11-15"}}, ak, sk, tok); err == nil && st == http.StatusOK {
		var sgResp struct {
			Groups []struct {
				GroupId   string `xml:"groupId"`
				GroupName string `xml:"groupName"`
				Perms     []struct {
					Proto    string `xml:"ipProtocol"`
					FromPort int    `xml:"fromPort"`
					ToPort   int    `xml:"toPort"`
					Ranges   []struct {
						CIDR string `xml:"cidrIp"`
					} `xml:"ipRanges>item"`
					Ranges6 []struct {
						CIDR string `xml:"cidrIpv6"`
					} `xml:"ipv6Ranges>item"`
				} `xml:"ipPermissions>item"`
			} `xml:"securityGroupInfo>item"`
		}
		if xml.Unmarshal(data, &sgResp) == nil {
			for _, sg := range sgResp.Groups {
				for _, perm := range sg.Perms {
					openWorld := false
					for _, r := range perm.Ranges {
						if r.CIDR == "0.0.0.0/0" {
							openWorld = true
						}
					}
					for _, r := range perm.Ranges6 {
						if r.CIDR == "::/0" {
							openWorld = true
						}
					}
					if !openWorld {
						continue
					}
					if perm.Proto == "-1" || (perm.FromPort <= 22 && perm.ToPort >= 22) || (perm.FromPort <= 3389 && perm.ToPort >= 3389) {
						portDesc := fmt.Sprintf("ports %d-%d", perm.FromPort, perm.ToPort)
						ctrl := "5.2"
						if perm.Proto == "-1" {
							portDesc = "all traffic"
						} else if perm.FromPort <= 3389 && perm.ToPort >= 3389 {
							ctrl = "5.3"
						}
						findings = append(findings, discoveredFinding{
							Category: "open_security_group",
							Title:    fmt.Sprintf("Security Group %s (%s) exposes %s to 0.0.0.0/0", sg.GroupName, sg.GroupId, portDesc),
							Description: "Unrestricted internet ingress on administrative or wildcard ports increases compromise risk.",
							Severity: "critical", Provider: "aws", Region: region, ResourceType: "vpc", ResourceID: sg.GroupId,
							Remediation: "Restrict ingress CIDR ranges to trusted corporate IPs or VPN subnets.", Framework: "CIS", ControlID: ctrl,
						})
						break
					}
				}
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("EC2 DescribeSecurityGroups skipped (HTTP %d)", st))
	}

	// 4. RDS Instances
	if data, st, err := awsDoQuery(ctx, client, ep.RDS, "rds", region, url.Values{"Action": {"DescribeDBInstances"}, "Version": {"2014-10-31"}}, ak, sk, tok); err == nil && st == http.StatusOK {
		var rdsResp struct {
			DBs []struct {
				ID                 string `xml:"DBInstanceIdentifier"`
				Status             string `xml:"DBInstanceStatus"`
				PubliclyAccessible bool   `xml:"PubliclyAccessible"`
				StorageEncrypted   bool   `xml:"StorageEncrypted"`
			} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
		}
		if xml.Unmarshal(data, &rdsResp) == nil {
			for _, db := range rdsResp.DBs {
				risk := 20
				if db.PubliclyAccessible {
					risk = 90
					findings = append(findings, discoveredFinding{
						Category: "public_database", Title: fmt.Sprintf("RDS Instance %s is publicly accessible", db.ID),
						Description: "PubliclyAccessible is enabled on this RDS instance.",
						Severity: "critical", Provider: "aws", Region: region, ResourceType: "rds", ResourceID: db.ID,
						Remediation: "Disable PubliclyAccessible and place the DB in private subnets.", Framework: "CIS", ControlID: "2.3.2",
					})
				}
				if !db.StorageEncrypted {
					if risk < 65 {
						risk = 65
					}
					findings = append(findings, discoveredFinding{
						Category: "encryption", Title: fmt.Sprintf("RDS Instance %s storage is not encrypted", db.ID),
						Description: "StorageEncrypted is false on this RDS instance.",
						Severity: "high", Provider: "aws", Region: region, ResourceType: "rds", ResourceID: db.ID,
						Remediation: "Migrate to an encrypted snapshot/instance using KMS.", Framework: "CIS", ControlID: "2.3.1",
					})
				}
				assets = append(assets, discoveredAsset{
					Name: db.ID, ResourceType: "rds", Provider: "aws", Region: region,
					RiskScore: risk, InternetExposed: db.PubliclyAccessible, Status: db.Status,
				})
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("RDS DescribeDBInstances skipped (HTTP %d)", st))
	}

	// 5. IAM Users & Roles (CIEM)
	if data, st, err := awsDoQuery(ctx, client, ep.IAM, "iam", "us-east-1", url.Values{"Action": {"ListUsers"}, "Version": {"2010-05-08"}}, ak, sk, tok); err == nil && st == http.StatusOK {
		var uResp struct {
			Users []struct {
				UserName         string `xml:"UserName"`
				PasswordLastUsed string `xml:"PasswordLastUsed"`
			} `xml:"ListUsersResult>Users>member"`
		}
		if xml.Unmarshal(data, &uResp) == nil {
			for i, u := range uResp.Users {
				if i >= 50 {
					break
				}
				mfa := false
				if mData, mSt, mErr := awsDoQuery(ctx, client, ep.IAM, "iam", "us-east-1", url.Values{"Action": {"ListMFADevices"}, "Version": {"2010-05-08"}, "UserName": {u.UserName}}, ak, sk, tok); mErr == nil && mSt == http.StatusOK {
					var mResp struct {
						Devices []struct{ Serial string `xml:"SerialNumber"` } `xml:"ListMFADevicesResult>MFADevices>member"`
					}
					if xml.Unmarshal(mData, &mResp) == nil && len(mResp.Devices) > 0 {
						mfa = true
					}
				}
				keyAge := 0
				if kData, kSt, kErr := awsDoQuery(ctx, client, ep.IAM, "iam", "us-east-1", url.Values{"Action": {"ListAccessKeys"}, "Version": {"2010-05-08"}, "UserName": {u.UserName}}, ak, sk, tok); kErr == nil && kSt == http.StatusOK {
					var kResp struct {
						Keys []struct {
							Status     string `xml:"Status"`
							CreateDate string `xml:"CreateDate"`
						} `xml:"ListAccessKeysResult>AccessKeyMetadata>member"`
					}
					if xml.Unmarshal(kData, &kResp) == nil {
						for _, k := range kResp.Keys {
							if k.Status == "Active" {
								if ct, err := time.Parse(time.RFC3339, k.CreateDate); err == nil {
									age := int(time.Since(ct).Hours() / 24)
									if age > keyAge {
										keyAge = age
									}
								}
							}
						}
					}
				}
				var policies []string
				if pData, pSt, pErr := awsDoQuery(ctx, client, ep.IAM, "iam", "us-east-1", url.Values{"Action": {"ListAttachedUserPolicies"}, "Version": {"2010-05-08"}, "UserName": {u.UserName}}, ak, sk, tok); pErr == nil && pSt == http.StatusOK {
					var pResp struct {
						Policies []struct{ Name string `xml:"PolicyName"` } `xml:"ListAttachedUserPoliciesResult>AttachedPolicies>member"`
					}
					if xml.Unmarshal(pData, &pResp) == nil {
						for _, p := range pResp.Policies {
							policies = append(policies, p.Name)
						}
					}
				}
				var lastUsed *time.Time
				dormant := false
				if u.PasswordLastUsed != "" {
					if t, err := time.Parse(time.RFC3339, u.PasswordLastUsed); err == nil {
						lastUsed = &t
						if time.Since(t) > 90*24*time.Hour {
							dormant = true
						}
					}
				}
				perms := strings.Join(policies, ", ")
				riskLvl := "low"
				if strings.Contains(perms, "AdministratorAccess") {
					riskLvl = "critical"
				} else if !mfa || keyAge > 90 {
					riskLvl = "high"
				} else if dormant {
					riskLvl = "medium"
				}
				identities = append(identities, discoveredIdentity{
					Name: u.UserName, IdentityType: "iam_user", Provider: "aws", AccountID: accountIDStr,
					Permissions: perms, LastUsed: lastUsed, IsDormant: dormant, MFAEnabled: mfa,
					AccessKeyAgeDays: keyAge, RiskLevel: riskLvl,
				})
				if !mfa {
					findings = append(findings, discoveredFinding{
						Category: "iam", Title: fmt.Sprintf("IAM user %s does not have MFA enabled", u.UserName),
						Description: "IAM user has no registered MFA device.",
						Severity: "high", Provider: "aws", Region: "global", ResourceType: "iam_user", ResourceID: u.UserName,
						Remediation: "Enforce hardware or virtual MFA for all IAM users.", Framework: "CIS", ControlID: "1.10",
					})
				}
				if keyAge > 90 {
					findings = append(findings, discoveredFinding{
						Category: "iam", Title: fmt.Sprintf("IAM user %s has active access key older than 90 days (%dd)", u.UserName, keyAge),
						Description: "Unrotated long-lived access keys increase credential compromise exposure.",
						Severity: "medium", Provider: "aws", Region: "global", ResourceType: "iam_user", ResourceID: u.UserName,
						Remediation: "Rotate IAM access keys every 90 days or migrate to short-lived IAM roles.", Framework: "CIS", ControlID: "1.14",
					})
				}
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("IAM ListUsers skipped (HTTP %d)", st))
	}

	return assets, findings, identities, warnings, nil
}

// ── Azure ARM REST Connector ──────────────────────────────────────────────────

type azureEndpoints struct {
	Login string
	ARM   string
}

func azureGetToken(ctx context.Context, client *http.Client, creds CloudCredentials, loginBase string) (string, error) {
	tid := strings.TrimSpace(creds.AzureTenantID)
	cid := strings.TrimSpace(creds.AzureClientID)
	sec := strings.TrimSpace(creds.AzureClientSecret)
	if tid == "" || cid == "" || sec == "" {
		return "", fmt.Errorf("Azure tenant_id, client_id, and client_secret are required")
	}
	if !validGUIDRe.MatchString(tid) {
		return "", fmt.Errorf("invalid Azure tenant_id format")
	}
	if loginBase == "" {
		loginBase = "https://login.microsoftonline.com"
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {cid},
		"client_secret": {sec},
		"scope":         {"https://management.azure.com/.default"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/%s/oauth2/v2.0/token", strings.TrimRight(loginBase, "/"), tid), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("Azure OAuth2 token request failed: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		AccessToken string `json:"access_token"`
		ErrorDesc   string `json:"error_description"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		return "", fmt.Errorf("Azure authentication failed (HTTP %d): %s %s", resp.StatusCode, out.Error, out.ErrorDesc)
	}
	return out.AccessToken, nil
}

func azureGET(ctx context.Context, client *http.Client, token, rawURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return data, resp.StatusCode, nil
}

func testAzureConnection(ctx context.Context, client *http.Client, creds CloudCredentials, subID string, ep azureEndpoints) (CloudTestResult, error) {
	if subID == "" {
		subID = strings.TrimSpace(creds.AzureSubscriptionID)
	}
	if subID == "" || !validGUIDRe.MatchString(subID) {
		err := fmt.Errorf("valid Azure subscription_id is required")
		return CloudTestResult{Connected: false, Provider: "azure", Message: err.Error()}, err
	}
	token, err := azureGetToken(ctx, client, creds, ep.Login)
	if err != nil {
		return CloudTestResult{Connected: false, Provider: "azure", Message: err.Error()}, err
	}
	arm := ep.ARM
	if arm == "" {
		arm = "https://management.azure.com"
	}
	data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/subscriptions/%s?api-version=2022-12-01", strings.TrimRight(arm, "/"), subID))
	if err != nil {
		return CloudTestResult{Connected: false, Provider: "azure", Message: err.Error()}, err
	}
	if st != http.StatusOK {
		msg := fmt.Sprintf("Azure subscription verification failed (HTTP %d)", st)
		return CloudTestResult{Connected: false, Provider: "azure", Message: msg}, fmt.Errorf("%s", msg)
	}
	var sub struct {
		DisplayName string `json:"displayName"`
		State       string `json:"state"`
	}
	_ = json.Unmarshal(data, &sub)
	return CloudTestResult{
		Connected:       true,
		Provider:        "azure",
		VerifiedAccount: subID,
		Identity:        creds.AzureClientID,
		Message:         fmt.Sprintf("Verified Azure subscription %s (%s, state: %s)", sub.DisplayName, subID, sub.State),
	}, nil
}

func scanAzure(ctx context.Context, client *http.Client, creds CloudCredentials, subID string, ep azureEndpoints) ([]discoveredAsset, []discoveredFinding, []discoveredIdentity, []string, error) {
	if subID == "" {
		subID = strings.TrimSpace(creds.AzureSubscriptionID)
	}
	if _, err := testAzureConnection(ctx, client, creds, subID, ep); err != nil {
		return nil, nil, nil, nil, err
	}
	token, err := azureGetToken(ctx, client, creds, ep.Login)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	arm := ep.ARM
	if arm == "" {
		arm = "https://management.azure.com"
	}
	arm = strings.TrimRight(arm, "/")

	var assets []discoveredAsset
	var findings []discoveredFinding
	var identities []discoveredIdentity
	var warnings []string

	// 1. Storage Accounts
	if data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01", arm, subID)); err == nil && st == http.StatusOK {
		var resp struct {
			Value []struct {
				Name       string `json:"name"`
				Location   string `json:"location"`
				Properties struct {
					AllowBlobPublicAccess    *bool  `json:"allowBlobPublicAccess"`
					SupportsHttpsTrafficOnly *bool  `json:"supportsHttpsTrafficOnly"`
					MinimumTlsVersion        string `json:"minimumTlsVersion"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(data, &resp) == nil {
			for _, sa := range resp.Value {
				exposed := sa.Properties.AllowBlobPublicAccess == nil || *sa.Properties.AllowBlobPublicAccess
				risk := 20
				if exposed {
					risk = 85
					findings = append(findings, discoveredFinding{
						Category: "public_storage", Title: fmt.Sprintf("Azure Storage Account %s allows public blob access", sa.Name),
						Description: "allowBlobPublicAccess is enabled on this Azure Storage Account.",
						Severity: "critical", Provider: "azure", Region: sa.Location, ResourceType: "storage_account", ResourceID: sa.Name,
						Remediation: "Set allowBlobPublicAccess=false on the storage account.", Framework: "CIS", ControlID: "3.7",
					})
				}
				if sa.Properties.SupportsHttpsTrafficOnly != nil && !*sa.Properties.SupportsHttpsTrafficOnly {
					if risk < 65 {
						risk = 65
					}
					findings = append(findings, discoveredFinding{
						Category: "encryption", Title: fmt.Sprintf("Azure Storage Account %s allows non-HTTPS traffic", sa.Name),
						Description: "Secure transfer required (HTTPS-only) is disabled.",
						Severity: "high", Provider: "azure", Region: sa.Location, ResourceType: "storage_account", ResourceID: sa.Name,
						Remediation: "Enable 'Secure transfer required' on the storage account.", Framework: "CIS", ControlID: "3.1",
					})
				}
				assets = append(assets, discoveredAsset{
					Name: sa.Name, ResourceType: "storage_account", Provider: "azure", Region: sa.Location,
					RiskScore: risk, InternetExposed: exposed, Status: "active",
				})
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("Azure Storage Accounts skipped (HTTP %d)", st))
	}

	// 2. Virtual Machines
	if data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Compute/virtualMachines?api-version=2023-07-01", arm, subID)); err == nil && st == http.StatusOK {
		var resp struct {
			Value []struct {
				Name     string `json:"name"`
				Location string `json:"location"`
			} `json:"value"`
		}
		if json.Unmarshal(data, &resp) == nil {
			for _, vm := range resp.Value {
				assets = append(assets, discoveredAsset{
					Name: vm.Name, ResourceType: "vm", Provider: "azure", Region: vm.Location,
					RiskScore: 30, InternetExposed: false, Status: "active",
				})
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("Azure VMs skipped (HTTP %d)", st))
	}

	// 3. Network Security Groups
	if data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-05-01", arm, subID)); err == nil && st == http.StatusOK {
		var resp struct {
			Value []struct {
				Name       string `json:"name"`
				Location   string `json:"location"`
				Properties struct {
					SecurityRules []struct {
						Name       string `json:"name"`
						Properties struct {
							Direction             string `json:"direction"`
							Access                string `json:"access"`
							SourceAddressPrefix   string `json:"sourceAddressPrefix"`
							DestinationPortRange  string `json:"destinationPortRange"`
						} `json:"properties"`
					} `json:"securityRules"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(data, &resp) == nil {
			for _, nsg := range resp.Value {
				for _, r := range nsg.Properties.SecurityRules {
					if !strings.EqualFold(r.Properties.Direction, "Inbound") || !strings.EqualFold(r.Properties.Access, "Allow") {
						continue
					}
					src := r.Properties.SourceAddressPrefix
					if src != "*" && src != "Internet" && src != "0.0.0.0/0" {
						continue
					}
					dp := r.Properties.DestinationPortRange
					if dp == "*" || dp == "22" || dp == "3389" {
						findings = append(findings, discoveredFinding{
							Category: "open_security_group", Title: fmt.Sprintf("Azure NSG %s rule %s exposes port %s to %s", nsg.Name, r.Name, dp, src),
							Description: "Inbound NSG rule permits unrestricted internet access on management or wildcard ports.",
							Severity: "critical", Provider: "azure", Region: nsg.Location, ResourceType: "vpc", ResourceID: nsg.Name,
							Remediation: "Restrict NSG inbound rules to specific source IPs or use Azure Bastion.", Framework: "CIS", ControlID: "6.1",
						})
					}
				}
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("Azure NSGs skipped (HTTP %d)", st))
	}

	// 4. Role Assignments (CIEM)
	if data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", arm, subID)); err == nil && st == http.StatusOK {
		var resp struct {
			Value []struct {
				Properties struct {
					PrincipalId      string `json:"principalId"`
					PrincipalType    string `json:"principalType"`
					RoleDefinitionId string `json:"roleDefinitionId"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(data, &resp) == nil {
			for i, ra := range resp.Value {
				if i >= 50 {
					break
				}
				roleName := "CustomRole"
				risk := "low"
				// Built-in Azure Owner / Contributor / User Access Administrator GUID suffixes
				rid := strings.ToLower(ra.Properties.RoleDefinitionId)
				switch {
				case strings.HasSuffix(rid, "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"):
					roleName, risk = "Owner", "critical"
				case strings.HasSuffix(rid, "b24988ac-6180-42a0-ab88-20f7382dd24c"):
					roleName, risk = "Contributor", "high"
				case strings.HasSuffix(rid, "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"):
					roleName, risk = "User Access Administrator", "critical"
				case strings.HasSuffix(rid, "acdd72a7-3385-48ef-bd42-f606fba81ae7"):
					roleName, risk = "Reader", "low"
				}
				itype := "service_principal"
				if strings.EqualFold(ra.Properties.PrincipalType, "User") {
					itype = "iam_user"
				}
				identities = append(identities, discoveredIdentity{
					Name: ra.Properties.PrincipalId, IdentityType: itype, Provider: "azure", AccountID: subID,
					Permissions: roleName, MFAEnabled: true, RiskLevel: risk,
				})
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("Azure Role Assignments skipped (HTTP %d)", st))
	}

	return assets, findings, identities, warnings, nil
}

// ── GCP REST Connector (RS256 Service Account JWT) ────────────────────────────

type gcpEndpoints struct {
	Token   string
	CRM     string
	Storage string
	Compute string
}

type gcpSAKey struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	ProjectID   string `json:"project_id"`
	TokenURI    string `json:"token_uri"`
}

func gcpGetToken(ctx context.Context, client *http.Client, saJSON, tokenBase string) (string, gcpSAKey, error) {
	var sa gcpSAKey
	if err := json.Unmarshal([]byte(saJSON), &sa); err != nil {
		return "", sa, fmt.Errorf("invalid GCP service account JSON: %w", err)
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return "", sa, fmt.Errorf("GCP service account JSON must contain client_email and private_key")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return "", sa, fmt.Errorf("invalid PEM private_key in GCP service account JSON")
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		rsaKey, ok = k.(*rsa.PrivateKey)
		if !ok {
			return "", sa, fmt.Errorf("GCP service account private_key is not RSA")
		}
	} else if k, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
		rsaKey = k
	} else {
		return "", sa, fmt.Errorf("failed to parse GCP RSA private key")
	}

	tokURL := tokenBase
	if tokURL == "" {
		tokURL = "https://oauth2.googleapis.com/token"
	}
	now := time.Now().Unix()
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"iss":   sa.ClientEmail,
		"scope": "https://www.googleapis.com/auth/cloud-platform.read-only",
		"aud":   "https://oauth2.googleapis.com/token",
		"iat":   now,
		"exp":   now + 3600,
	})
	clmB64 := base64.RawURLEncoding.EncodeToString(claims)
	signingInput := hdrB64 + "." + clmB64
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", sa, fmt.Errorf("failed to sign GCP JWT: %w", err)
	}
	jwtStr := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {jwtStr},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", sa, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return "", sa, fmt.Errorf("GCP OAuth2 token exchange failed: %w", err)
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
		return "", sa, fmt.Errorf("GCP authentication failed (HTTP %d): %s %s", resp.StatusCode, out.Error, out.ErrorDesc)
	}
	return out.AccessToken, sa, nil
}

func testGCPConnection(ctx context.Context, client *http.Client, creds CloudCredentials, projectID string, ep gcpEndpoints) (CloudTestResult, error) {
	token, sa, err := gcpGetToken(ctx, client, creds.GCPServiceAccountJSON, ep.Token)
	if err != nil {
		return CloudTestResult{Connected: false, Provider: "gcp", Message: err.Error()}, err
	}
	if projectID == "" {
		projectID = strings.TrimSpace(creds.GCPProjectID)
	}
	if projectID == "" {
		projectID = sa.ProjectID
	}
	if projectID == "" || !validGUIDRe.MatchString(projectID) {
		err := fmt.Errorf("valid GCP project_id is required")
		return CloudTestResult{Connected: false, Provider: "gcp", Message: err.Error()}, err
	}
	crm := ep.CRM
	if crm == "" {
		crm = "https://cloudresourcemanager.googleapis.com"
	}
	data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/v1/projects/%s", strings.TrimRight(crm, "/"), projectID))
	if err != nil {
		return CloudTestResult{Connected: false, Provider: "gcp", Message: err.Error()}, err
	}
	if st != http.StatusOK {
		msg := fmt.Sprintf("GCP project verification failed (HTTP %d)", st)
		return CloudTestResult{Connected: false, Provider: "gcp", Message: msg}, fmt.Errorf("%s", msg)
	}
	var proj struct {
		Name           string `json:"name"`
		LifecycleState string `json:"lifecycleState"`
	}
	_ = json.Unmarshal(data, &proj)
	return CloudTestResult{
		Connected:       true,
		Provider:        "gcp",
		VerifiedAccount: projectID,
		Identity:        sa.ClientEmail,
		Message:         fmt.Sprintf("Verified GCP project %s (%s, state: %s)", proj.Name, projectID, proj.LifecycleState),
	}, nil
}

func scanGCP(ctx context.Context, client *http.Client, creds CloudCredentials, projectID string, ep gcpEndpoints) ([]discoveredAsset, []discoveredFinding, []discoveredIdentity, []string, error) {
	res, err := testGCPConnection(ctx, client, creds, projectID, ep)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	projectID = res.VerifiedAccount
	token, _, err := gcpGetToken(ctx, client, creds.GCPServiceAccountJSON, ep.Token)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	storageBase := ep.Storage
	if storageBase == "" {
		storageBase = "https://storage.googleapis.com"
	}
	computeBase := ep.Compute
	if computeBase == "" {
		computeBase = "https://compute.googleapis.com"
	}
	crmBase := ep.CRM
	if crmBase == "" {
		crmBase = "https://cloudresourcemanager.googleapis.com"
	}

	var assets []discoveredAsset
	var findings []discoveredFinding
	var identities []discoveredIdentity
	var warnings []string

	// 1. GCS Buckets
	if data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/storage/v1/b?project=%s", strings.TrimRight(storageBase, "/"), url.QueryEscape(projectID))); err == nil && st == http.StatusOK {
		var resp struct {
			Items []struct {
				Name      string `json:"name"`
				Location  string `json:"location"`
				IAMConfig struct {
					UniformBucketLevelAccess struct {
						Enabled bool `json:"enabled"`
					} `json:"uniformBucketLevelAccess"`
				} `json:"iamConfiguration"`
			} `json:"items"`
		}
		if json.Unmarshal(data, &resp) == nil {
			for i, b := range resp.Items {
				if i >= 100 {
					break
				}
				exposed := false
				risk := 20
				if iamData, iamSt, iamErr := azureGET(ctx, client, token, fmt.Sprintf("%s/storage/v1/b/%s/iam", strings.TrimRight(storageBase, "/"), url.PathEscape(b.Name))); iamErr == nil && iamSt == http.StatusOK {
					var pol struct {
						Bindings []struct {
							Members []string `json:"members"`
						} `json:"bindings"`
					}
					if json.Unmarshal(iamData, &pol) == nil {
						for _, bind := range pol.Bindings {
							for _, m := range bind.Members {
								if m == "allUsers" || m == "allAuthenticatedUsers" {
									exposed = true
								}
							}
						}
					}
				}
				if exposed {
					risk = 90
					findings = append(findings, discoveredFinding{
						Category: "public_storage", Title: fmt.Sprintf("GCS Bucket %s is publicly accessible", b.Name),
						Description: "Bucket IAM policy grants access to allUsers or allAuthenticatedUsers.",
						Severity: "critical", Provider: "gcp", Region: strings.ToLower(b.Location), ResourceType: "s3", ResourceID: b.Name,
						Remediation: "Remove allUsers/allAuthenticatedUsers and enforce Public Access Prevention.", Framework: "CIS", ControlID: "5.1",
					})
				}
				if !b.IAMConfig.UniformBucketLevelAccess.Enabled {
					if risk < 50 {
						risk = 50
					}
					findings = append(findings, discoveredFinding{
						Category: "misconfiguration", Title: fmt.Sprintf("GCS Bucket %s lacks Uniform Bucket-Level Access", b.Name),
						Description: "Legacy object ACLs remain enabled instead of uniform IAM policy enforcement.",
						Severity: "medium", Provider: "gcp", Region: strings.ToLower(b.Location), ResourceType: "s3", ResourceID: b.Name,
						Remediation: "Enable Uniform Bucket-Level Access on the GCS bucket.", Framework: "CIS", ControlID: "5.2",
					})
				}
				assets = append(assets, discoveredAsset{
					Name: b.Name, ResourceType: "s3", Provider: "gcp", Region: strings.ToLower(b.Location),
					RiskScore: risk, InternetExposed: exposed, Status: "active",
				})
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("GCP Storage Buckets skipped (HTTP %d)", st))
	}

	// 2. VPC Firewalls
	if data, st, err := azureGET(ctx, client, token, fmt.Sprintf("%s/compute/v1/projects/%s/global/firewalls", strings.TrimRight(computeBase, "/"), projectID)); err == nil && st == http.StatusOK {
		var resp struct {
			Items []struct {
				Name         string   `json:"name"`
				Direction    string   `json:"direction"`
				Disabled     bool     `json:"disabled"`
				SourceRanges []string `json:"sourceRanges"`
				Allowed      []struct {
					IPProtocol string   `json:"IPProtocol"`
					Ports      []string `json:"ports"`
				} `json:"allowed"`
			} `json:"items"`
		}
		if json.Unmarshal(data, &resp) == nil {
			for _, fw := range resp.Items {
				if fw.Disabled || fw.Direction != "INGRESS" {
					continue
				}
				openWorld := false
				for _, sr := range fw.SourceRanges {
					if sr == "0.0.0.0/0" || sr == "::/0" {
						openWorld = true
					}
				}
				if !openWorld {
					continue
				}
				for _, a := range fw.Allowed {
					if a.IPProtocol == "all" || len(a.Ports) == 0 {
						findings = append(findings, discoveredFinding{
							Category: "open_security_group", Title: fmt.Sprintf("GCP Firewall %s allows unrestricted ingress from 0.0.0.0/0", fw.Name),
							Description: "Ingress firewall rule permits traffic from the public internet.",
							Severity: "critical", Provider: "gcp", Region: "global", ResourceType: "vpc", ResourceID: fw.Name,
							Remediation: "Restrict sourceRanges to trusted CIDRs or Identity-Aware Proxy (35.235.240.0/20).", Framework: "CIS", ControlID: "3.6",
						})
						break
					}
					for _, p := range a.Ports {
						if p == "22" || p == "3389" {
							findings = append(findings, discoveredFinding{
								Category: "open_security_group", Title: fmt.Sprintf("GCP Firewall %s exposes port %s to 0.0.0.0/0", fw.Name, p),
								Description: "Administrative port is exposed to the public internet.",
								Severity: "critical", Provider: "gcp", Region: "global", ResourceType: "vpc", ResourceID: fw.Name,
								Remediation: "Restrict SSH/RDP ingress to IAP or corporate bastion IPs.", Framework: "CIS", ControlID: "3.6",
							})
							break
						}
					}
				}
			}
		}
	} else if st != 0 {
		warnings = append(warnings, fmt.Sprintf("GCP Firewalls skipped (HTTP %d)", st))
	}

	// 3. Project IAM Policy (CIEM)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/v1/projects/%s:getIamPolicy", strings.TrimRight(crmBase, "/"), projectID), strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if resp, err := client.Do(req); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var pol struct {
				Bindings []struct {
					Role    string   `json:"role"`
					Members []string `json:"members"`
				} `json:"bindings"`
			}
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			if json.Unmarshal(data, &pol) == nil {
				memberRoles := map[string][]string{}
				for _, b := range pol.Bindings {
					for _, m := range b.Members {
						memberRoles[m] = append(memberRoles[m], b.Role)
					}
				}
				for member, roles := range memberRoles {
					itype := "iam_user"
					if strings.HasPrefix(member, "serviceAccount:") {
						itype = "service_account"
					}
					perms := strings.Join(roles, ", ")
					risk := "low"
					if strings.Contains(perms, "roles/owner") || strings.Contains(perms, "roles/iam.securityAdmin") {
						risk = "critical"
					} else if strings.Contains(perms, "roles/editor") {
						risk = "high"
					}
					identities = append(identities, discoveredIdentity{
						Name: member, IdentityType: itype, Provider: "gcp", AccountID: projectID,
						Permissions: perms, MFAEnabled: true, RiskLevel: risk,
					})
				}
			}
		} else {
			warnings = append(warnings, fmt.Sprintf("GCP IAM Policy skipped (HTTP %d)", resp.StatusCode))
		}
	}

	return assets, findings, identities, warnings, nil
}

// ── Public Entrypoints: Test, Sync & Metrics Recalculation ────────────────────

func TestCloudAccountConnection(ctx context.Context, provider, accountID string, creds CloudCredentials) (CloudTestResult, error) {
	client := cloudHTTPClient()
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "aws":
		return testAWSConnection(ctx, client, creds, "")
	case "azure":
		return testAzureConnection(ctx, client, creds, accountID, azureEndpoints{})
	case "gcp":
		return testGCPConnection(ctx, client, creds, accountID, gcpEndpoints{})
	default:
		err := fmt.Errorf("direct API connection is supported for aws, azure, and gcp (use push-ingest mode for %s)", provider)
		return CloudTestResult{Connected: false, Provider: provider, Message: err.Error()}, err
	}
}

// RecalculateCloudAccountMetrics updates asset_count, finding_count, risk_score,
// last_scan, and status='connected' on a cloud_accounts row inside an active tenant tx.
func RecalculateCloudAccountMetrics(tx *sql.Tx, tenantID, accountID int) error {
	if accountID <= 0 {
		return nil
	}
	var provider, extID string
	if err := tx.QueryRow(`SELECT provider, COALESCE(account_id,'') FROM cloud_accounts WHERE tenant_id=$1 AND id=$2`, tenantID, accountID).Scan(&provider, &extID); err != nil {
		return nil
	}
	var assetCount, findingCount int
	var avgAssetRisk float64
	_ = tx.QueryRow(`SELECT COUNT(*), COALESCE(AVG(risk_score),0) FROM cloud_assets WHERE tenant_id=$1 AND account_id=$2`, tenantID, accountID).Scan(&assetCount, &avgAssetRisk)
	_ = tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND provider=$2 AND status='open'`, tenantID, provider).Scan(&findingCount)

	riskScore := int(avgAssetRisk)
	if riskScore == 0 && findingCount > 0 {
		riskScore = findingCount * 15
		if riskScore > 95 {
			riskScore = 95
		}
	}
	_, err := tx.Exec(`
		UPDATE cloud_accounts
		SET asset_count=$1, finding_count=$2, risk_score=$3, last_scan=NOW(), status='connected', last_error=''
		WHERE tenant_id=$4 AND id=$5`,
		assetCount, findingCount, riskScore, tenantID, accountID)
	return err
}

// SyncCloudAccount executes a live read-only scan for an API-mode cloud account,
// persists discovered assets, findings, identities, and drift events, and updates account metrics.
func SyncCloudAccount(ctx context.Context, tenantID, accountID int) (CloudScanSummary, error) {
	var provider, extAccountID, region, connMode, credEnc string
	err := database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		return tx.QueryRow(`
			SELECT provider, COALESCE(account_id,''), COALESCE(region,'us-east-1'),
			       COALESCE(connection_mode,'push'), COALESCE(credentials_enc,'')
			FROM cloud_accounts WHERE tenant_id=$1 AND id=$2`,
			tenantID, accountID).Scan(&provider, &extAccountID, &region, &connMode, &credEnc)
	})
	if err != nil {
		return CloudScanSummary{}, fmt.Errorf("cloud account #%d not found", accountID)
	}
	if connMode != "api" || credEnc == "" {
		return CloudScanSummary{}, fmt.Errorf("account #%d is configured for push-ingest mode (no API credentials stored)", accountID)
	}
	creds, err := DecryptCloudCredentials(credEnc)
	if err != nil {
		recordAccountSyncError(ctx, tenantID, accountID, err.Error())
		return CloudScanSummary{}, err
	}

	client := cloudHTTPClient()
	var assets []discoveredAsset
	var findings []discoveredFinding
	var identities []discoveredIdentity
	var warnings []string

	switch strings.ToLower(provider) {
	case "aws":
		assets, findings, identities, warnings, err = scanAWS(ctx, client, creds, region, extAccountID, awsEndpoints{})
	case "azure":
		assets, findings, identities, warnings, err = scanAzure(ctx, client, creds, extAccountID, azureEndpoints{})
	case "gcp":
		assets, findings, identities, warnings, err = scanGCP(ctx, client, creds, extAccountID, gcpEndpoints{})
	default:
		err = fmt.Errorf("direct API scan is not supported for provider %q", provider)
	}
	if err != nil {
		recordAccountSyncError(ctx, tenantID, accountID, err.Error())
		return CloudScanSummary{}, err
	}

	driftCount := 0
	findingsCreated := 0
	err = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		// Capture previous exposure map for real drift detection
		prevExposure := map[string]bool{}
		if rows, qerr := tx.Query(`SELECT name, internet_exposed FROM cloud_assets WHERE tenant_id=$1 AND account_id=$2`, tenantID, accountID); qerr == nil {
			for rows.Next() {
				var nm string
				var exp bool
				if rows.Scan(&nm, &exp) == nil {
					prevExposure[nm] = exp
				}
			}
			rows.Close()
		}

		// Replace account's discovered assets cleanly
		_, _ = tx.Exec(`DELETE FROM cloud_assets WHERE tenant_id=$1 AND account_id=$2`, tenantID, accountID)
		for _, a := range assets {
			if prev, existed := prevExposure[a.Name]; existed && prev != a.InternetExposed {
				prevStr, newStr := "private", "public"
				if prev {
					prevStr, newStr = "public", "private"
				}
				_, _ = tx.Exec(`
					INSERT INTO cloud_drift_events (tenant_id, resource_id, resource_type, change_type, previous_state, new_state, changed_by, provider, region, severity, acknowledged)
					VALUES ($1,$2,$3,'exposure_changed',$4,$5,'cloud-sync',$6,$7,'high',FALSE)`,
					tenantID, a.Name, a.ResourceType, prevStr, newStr, a.Provider, a.Region)
				driftCount++
			}
			_, err := tx.Exec(`
				INSERT INTO cloud_assets (tenant_id, account_id, name, resource_type, provider, region, owner, tags, risk_score, internet_exposed, status, last_activity)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NOW())`,
				tenantID, accountID, a.Name, a.ResourceType, a.Provider, a.Region, a.Owner, a.Tags, a.RiskScore, a.InternetExposed, a.Status)
			if err != nil {
				return err
			}
		}

		// Insert findings (avoid duplicating already-open identical title + resource_id)
		for _, f := range findings {
			var exists int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM cloud_findings WHERE tenant_id=$1 AND resource_id=$2 AND title=$3 AND status='open'`,
				tenantID, f.ResourceID, f.Title).Scan(&exists)
			if exists > 0 {
				continue
			}
			_, err := tx.Exec(`
				INSERT INTO cloud_findings (tenant_id, category, title, description, severity, provider, region, resource_type, resource_id, remediation, status, framework, control_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'open',$11,$12)`,
				tenantID, f.Category, f.Title, f.Description, f.Severity, f.Provider, f.Region, f.ResourceType, f.ResourceID, f.Remediation, f.Framework, f.ControlID)
			if err != nil {
				return err
			}
			findingsCreated++
		}

		// Refresh discovered identities for this account
		if len(identities) > 0 {
			_, _ = tx.Exec(`DELETE FROM cloud_identities WHERE tenant_id=$1 AND provider=$2 AND account_id=$3`, tenantID, provider, extAccountID)
			for _, id := range identities {
				_, err := tx.Exec(`
					INSERT INTO cloud_identities (tenant_id, name, identity_type, provider, account_id, permissions, last_used, is_dormant, mfa_enabled, access_key_age_days, risk_level)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
					tenantID, id.Name, id.IdentityType, id.Provider, extAccountID, id.Permissions, id.LastUsed, id.IsDormant, id.MFAEnabled, id.AccessKeyAgeDays, id.RiskLevel)
				if err != nil {
					return err
				}
			}
		}

		return RecalculateCloudAccountMetrics(tx, tenantID, accountID)
	})
	if err != nil {
		recordAccountSyncError(ctx, tenantID, accountID, err.Error())
		return CloudScanSummary{}, err
	}

	return CloudScanSummary{
		AccountID:         accountID,
		Provider:          provider,
		AssetsDiscovered:  len(assets),
		FindingsCreated:   findingsCreated,
		IdentitiesScanned: len(identities),
		DriftDetected:     driftCount,
		Warnings:          warnings,
		ScannedAt:         time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func recordAccountSyncError(ctx context.Context, tenantID, accountID int, msg string) {
	if len(msg) > 400 {
		msg = msg[:400]
	}
	_ = database.WithTenantTx(ctx, tenantID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE cloud_accounts SET status='error', last_error=$1 WHERE tenant_id=$2 AND id=$3`, msg, tenantID, accountID)
		return err
	})
}
