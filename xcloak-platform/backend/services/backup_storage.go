package services

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// BackupCloudConfig holds offsite object-storage settings for self-hosted backups.
type BackupCloudConfig struct {
	Provider  string // "local" | "s3" | "gcs" | "azure"
	Bucket    string
	Region    string
	Endpoint  string // optional custom S3 endpoint (e.g. Cloudflare R2, MinIO) or https://storage.googleapis.com for GCS
	Prefix    string
	AccessKey string
	SecretKey string
	SASURL    string // Azure Blob Container SAS URL
}

// EncryptBackupBytes encrypts backup bytes using AES-256-GCM with a key derived from
// BACKUP_ENCRYPTION_KEY (falling back to JWT_SECRET). Output format: "XCLKBKP1" || 12B nonce || ciphertext.
func EncryptBackupBytes(plain []byte) ([]byte, error) {
	secret := strings.TrimSpace(os.Getenv("BACKUP_ENCRYPTION_KEY"))
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("JWT_SECRET"))
	}
	if secret == "" {
		return nil, fmt.Errorf("backup encryption key is not configured (set BACKUP_ENCRYPTION_KEY or JWT_SECRET)")
	}
	key := sha256.Sum256([]byte("xcloak-backup-v1:" + secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	magic := []byte("XCLKBKP1")
	out := make([]byte, 0, len(magic)+len(nonce)+len(plain)+gcm.Overhead())
	out = append(out, magic...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plain, magic)
	return out, nil
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func awsEncodePath(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = strings.ReplaceAll(url.PathEscape(s), "+", "%20")
	}
	res := strings.Join(segs, "/")
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func buildS3Target(cfg BackupCloudConfig, objectKey string) (rawURL, host, canonicalURI, region string, err error) {
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" {
		return "", "", "", "", fmt.Errorf("bucket name is required")
	}
	region = strings.TrimSpace(cfg.Region)
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")

	if cfg.Provider == "gcs" {
		if endpoint == "" {
			endpoint = "https://storage.googleapis.com"
		}
		if region == "" {
			region = "auto"
		}
	}
	if region == "" {
		region = "us-east-1"
	}

	cleanKey := strings.TrimLeft(objectKey, "/")
	if endpoint != "" {
		if !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
			endpoint = "https://" + endpoint
		}
		u, parseErr := url.Parse(endpoint)
		if parseErr != nil || u.Host == "" {
			return "", "", "", "", fmt.Errorf("invalid custom endpoint URL")
		}
		host = u.Host
		p := "/" + bucket
		if cleanKey != "" {
			p += "/" + cleanKey
		}
		canonicalURI = awsEncodePath(p)
		rawURL = u.Scheme + "://" + u.Host + canonicalURI
		return rawURL, host, canonicalURI, region, nil
	}

	host = fmt.Sprintf("%s.s3.%s.amazonaws.com", bucket, region)
	if cleanKey != "" {
		canonicalURI = awsEncodePath("/" + cleanKey)
	} else {
		canonicalURI = "/"
	}
	rawURL = "https://" + host + canonicalURI
	return rawURL, host, canonicalURI, region, nil
}

func signedS3Request(ctx context.Context, method string, cfg BackupCloudConfig, objectKey string, payload []byte) (*http.Request, error) {
	if strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, fmt.Errorf("access key and secret key are required")
	}
	rawURL, host, canonicalURI, region, err := buildS3Target(cfg, objectKey)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	headers := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(strings.TrimSpace(headers[k]))
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		"",
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+cfg.SecretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.AccessKey, credentialScope, signedHeaders, signature)

	var bodyReader io.Reader
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.ContentLength = int64(len(payload))
	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("Authorization", authHeader)
	if method == http.MethodPut {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return req, nil
}

func joinObjectKey(prefix, filename string) string {
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	if p == "" {
		return filename
	}
	return path.Join(p, filename)
}

// UploadBackupToCloud uploads backup bytes to AWS S3 / S3-compatible / GCS / Azure Blob.
// Returns the remote URI (e.g. s3://bucket/prefix/file.dump).
func UploadBackupToCloud(ctx context.Context, cfg BackupCloudConfig, filename string, data []byte) (string, error) {
	objectKey := joinObjectKey(cfg.Prefix, filename)
	client := &http.Client{Timeout: 3 * time.Minute}

	switch cfg.Provider {
	case "s3", "gcs":
		req, err := signedS3Request(ctx, http.MethodPut, cfg, objectKey, data)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("cloud upload failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512)) // #nosec G104 -- error is intentionally ignored at this call site
			return "", fmt.Errorf("cloud upload rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		scheme := "s3"
		if cfg.Provider == "gcs" {
			scheme = "gs"
		}
		return fmt.Sprintf("%s://%s/%s", scheme, strings.TrimSpace(cfg.Bucket), objectKey), nil

	case "azure":
		raw := strings.TrimSpace(cfg.SASURL)
		if raw == "" {
			return "", fmt.Errorf("Azure Blob container SAS URL is required")
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return "", fmt.Errorf("invalid Azure Blob SAS URL (must be https://...)")
		}
		u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(objectKey, "/")
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
		if err != nil {
			return "", err
		}
		req.ContentLength = int64(len(data))
		req.Header.Set("x-ms-blob-type", "BlockBlob")
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("Azure Blob upload failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512)) // #nosec G104 -- error is intentionally ignored at this call site
			return "", fmt.Errorf("Azure Blob upload rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return fmt.Sprintf("azure://%s%s", u.Host, u.Path), nil

	default:
		return "", fmt.Errorf("unsupported cloud storage provider: %s", cfg.Provider)
	}
}

// TestBackupCloudConnection verifies credentials and bucket/container reachability without writing objects.
func TestBackupCloudConnection(ctx context.Context, cfg BackupCloudConfig) error {
	client := &http.Client{Timeout: 12 * time.Second}
	switch cfg.Provider {
	case "local", "":
		return nil
	case "s3", "gcs":
		req, err := signedS3Request(ctx, http.MethodHead, cfg, "", nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("connection failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		return fmt.Errorf("bucket check failed (HTTP %d) — verify bucket name, region, endpoint, and credentials", resp.StatusCode)
	case "azure":
		raw := strings.TrimSpace(cfg.SASURL)
		if raw == "" {
			return fmt.Errorf("Azure Blob container SAS URL is required")
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("invalid Azure Blob SAS URL (must be https://...)")
		}
		q := u.Query()
		q.Set("restype", "container")
		q.Set("comp", "metadata")
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("Azure connection failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		return fmt.Errorf("Azure container check failed (HTTP %d) — verify container SAS URL and permissions (Write/Read)", resp.StatusCode)
	default:
		return fmt.Errorf("unsupported storage provider: %s", cfg.Provider)
	}
}
