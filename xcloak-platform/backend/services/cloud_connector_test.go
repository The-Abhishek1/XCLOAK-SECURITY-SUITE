package services

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEncryptDecryptCloudCredentials(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "unit-test-cloud-cred-key-32bytes!")
	in := CloudCredentials{
		AWSAccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		AWSSecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		AWSRoleARN:         "arn:aws:iam::123456789012:role/XCloakReadOnly",
	}
	enc, err := EncryptCloudCredentials(in)
	if err != nil {
		t.Fatalf("EncryptCloudCredentials: %v", err)
	}
	if strings.Contains(enc, in.AWSSecretAccessKey) {
		t.Fatalf("encrypted envelope leaked plaintext secret")
	}
	out, err := DecryptCloudCredentials(enc)
	if err != nil {
		t.Fatalf("DecryptCloudCredentials: %v", err)
	}
	if out.AWSAccessKeyID != in.AWSAccessKeyID || out.AWSSecretAccessKey != in.AWSSecretAccessKey || out.AWSRoleARN != in.AWSRoleARN {
		t.Fatalf("round-trip mismatch: got %+v want %+v", out, in)
	}
}

func TestGenerateCloudIngestToken(t *testing.T) {
	plain, hash, prefix, err := GenerateCloudIngestToken()
	if err != nil {
		t.Fatalf("GenerateCloudIngestToken: %v", err)
	}
	if !strings.HasPrefix(plain, "xclk_cld_") || len(hash) != 64 || !strings.HasPrefix(plain, prefix) {
		t.Fatalf("unexpected token format: plain=%q hash=%q prefix=%q", plain, hash, prefix)
	}
	if HashCloudIngestToken(plain) != hash {
		t.Fatalf("HashCloudIngestToken mismatch")
	}
}

func TestScanAWSWithMockEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == http.MethodGet {
			switch {
			case r.URL.Path == "/":
				w.Write([]byte(`<ListAllMyBucketsResult><Buckets><Bucket><Name>public-demo-bkt</Name></Bucket></Buckets></ListAllMyBucketsResult>`))
			case r.URL.RawQuery == "publicAccessBlock":
				w.WriteHeader(http.StatusNotFound)
			case r.URL.RawQuery == "encryption":
				w.WriteHeader(http.StatusNotFound)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		_ = r.ParseForm()
		switch r.Form.Get("Action") {
		case "GetCallerIdentity":
			w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/scanner</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		case "DescribeInstances":
			w.Write([]byte(`<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0abc123</instanceId><instanceState><name>running</name></instanceState><ipAddress>54.1.2.3</ipAddress><tagSet><item><key>Name</key><value>web-01</value></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`))
		case "DescribeSecurityGroups":
			w.Write([]byte(`<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-123</groupId><groupName>open-ssh</groupName><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>`))
		case "DescribeDBInstances":
			w.Write([]byte(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>prod-db</DBInstanceIdentifier><DBInstanceStatus>available</DBInstanceStatus><PubliclyAccessible>true</PubliclyAccessible><StorageEncrypted>false</StorageEncrypted></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`))
		case "ListUsers":
			w.Write([]byte(`<ListUsersResponse><ListUsersResult><Users><member><UserName>admin-bob</UserName><PasswordLastUsed>2024-01-01T00:00:00Z</PasswordLastUsed></member></Users></ListUsersResult></ListUsersResponse>`))
		case "ListMFADevices":
			w.Write([]byte(`<ListMFADevicesResponse><ListMFADevicesResult><MFADevices/></ListMFADevicesResult></ListMFADevicesResponse>`))
		case "ListAccessKeys":
			w.Write([]byte(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member><Status>Active</Status><CreateDate>2024-01-01T00:00:00Z</CreateDate></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`))
		case "ListAttachedUserPolicies":
			w.Write([]byte(`<ListAttachedUserPoliciesResponse><ListAttachedUserPoliciesResult><AttachedPolicies><member><PolicyName>AdministratorAccess</PolicyName></member></AttachedPolicies></ListAttachedUserPoliciesResult></ListAttachedUserPoliciesResponse>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	ep := awsEndpoints{STS: srv.URL, S3: srv.URL, EC2: srv.URL, RDS: srv.URL, IAM: srv.URL}
	creds := CloudCredentials{AWSAccessKeyID: "AKIA1234567890", AWSSecretAccessKey: "secret-key-test"}
	assets, findings, identities, _, err := scanAWS(context.Background(), srv.Client(), creds, "us-east-1", "", ep)
	if err != nil {
		t.Fatalf("scanAWS: %v", err)
	}
	if len(assets) != 3 {
		t.Fatalf("expected 3 AWS assets (s3, ec2, rds), got %d", len(assets))
	}
	if len(findings) < 6 {
		t.Fatalf("expected >=6 CIS findings (s3 pab, s3 enc, open sg, rds pub, rds enc, iam mfa, iam key age), got %d", len(findings))
	}
	if len(identities) != 1 || identities[0].RiskLevel != "critical" || identities[0].MFAEnabled {
		t.Fatalf("unexpected IAM identity: %+v", identities)
	}
}

func TestScanAzureWithMockEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/oauth2/v2.0/token"):
			w.Write([]byte(`{"access_token":"az-tok-123"}`))
		case strings.HasSuffix(r.URL.Path, "/subscriptions/sub-1"):
			w.Write([]byte(`{"displayName":"Prod Sub","state":"Enabled"}`))
		case strings.Contains(r.URL.Path, "Microsoft.Storage/storageAccounts"):
			w.Write([]byte(`{"value":[{"name":"azpubstore","location":"eastus","properties":{"allowBlobPublicAccess":true,"supportsHttpsTrafficOnly":false}}]}`))
		case strings.Contains(r.URL.Path, "Microsoft.Compute/virtualMachines"):
			w.Write([]byte(`{"value":[{"name":"az-vm-1","location":"eastus"}]}`))
		case strings.Contains(r.URL.Path, "Microsoft.Network/networkSecurityGroups"):
			w.Write([]byte(`{"value":[{"name":"nsg-1","location":"eastus","properties":{"securityRules":[{"name":"allow-ssh","properties":{"direction":"Inbound","access":"Allow","sourceAddressPrefix":"*","destinationPortRange":"22"}}]}}]}`))
		case strings.Contains(r.URL.Path, "Microsoft.Authorization/roleAssignments"):
			w.Write([]byte(`{"value":[{"properties":{"principalId":"sp-admin","principalType":"ServicePrincipal","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ep := azureEndpoints{Login: srv.URL, ARM: srv.URL}
	creds := CloudCredentials{AzureTenantID: "ten-1", AzureClientID: "cli-1", AzureClientSecret: "sec-1", AzureSubscriptionID: "sub-1"}
	assets, findings, identities, _, err := scanAzure(context.Background(), srv.Client(), creds, "sub-1", ep)
	if err != nil {
		t.Fatalf("scanAzure: %v", err)
	}
	if len(assets) != 2 || len(findings) != 3 || len(identities) != 1 || identities[0].Permissions != "Owner" {
		t.Fatalf("unexpected Azure scan: assets=%d findings=%d identities=%+v", len(assets), len(findings), identities)
	}
}

func TestScanGCPWithMockEndpoints(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	saJSON, _ := json.Marshal(map[string]string{
		"client_email": "xcloak@demo-proj.iam.gserviceaccount.com",
		"private_key":  string(pemBytes),
		"project_id":   "demo-proj",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Write([]byte(`{"access_token":"gcp-tok-123"}`))
		case r.URL.Path == "/v1/projects/demo-proj":
			w.Write([]byte(`{"name":"Demo Project","lifecycleState":"ACTIVE"}`))
		case r.URL.Path == "/storage/v1/b":
			w.Write([]byte(`{"items":[{"name":"gcp-open-bkt","location":"US","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":false}}}]}`))
		case r.URL.Path == "/storage/v1/b/gcp-open-bkt/iam":
			w.Write([]byte(`{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`))
		case strings.HasSuffix(r.URL.Path, "/global/firewalls"):
			w.Write([]byte(`{"items":[{"name":"allow-rdp","direction":"INGRESS","disabled":false,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["3389"]}]}]}`))
		case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
			w.Write([]byte(`{"bindings":[{"role":"roles/owner","members":["serviceAccount:deploy@demo-proj.iam.gserviceaccount.com"]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ep := gcpEndpoints{Token: srv.URL + "/token", CRM: srv.URL, Storage: srv.URL, Compute: srv.URL}
	creds := CloudCredentials{GCPProjectID: "demo-proj", GCPServiceAccountJSON: string(saJSON)}
	assets, findings, identities, _, err := scanGCP(context.Background(), srv.Client(), creds, "demo-proj", ep)
	if err != nil {
		t.Fatalf("scanGCP: %v", err)
	}
	if len(assets) != 1 || len(findings) != 3 || len(identities) != 1 || identities[0].RiskLevel != "critical" {
		t.Fatalf("unexpected GCP scan: assets=%d findings=%d identities=%+v", len(assets), len(findings), identities)
	}
}
