package services

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEncryptDecryptEmailCredentials(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "unit-test-email-cred-key-32bytes!")
	in := EmailCredentials{
		M365TenantID:     "ten-123",
		M365ClientID:     "cli-456",
		M365ClientSecret: "super-secret-m365-val",
		M365Mailbox:      "soc@company.com",
	}
	enc, err := EncryptEmailCredentials(in)
	if err != nil {
		t.Fatalf("EncryptEmailCredentials: %v", err)
	}
	if strings.Contains(enc, in.M365ClientSecret) {
		t.Fatalf("encrypted blob leaked plaintext secret")
	}
	out, err := DecryptEmailCredentials(enc)
	if err != nil {
		t.Fatalf("DecryptEmailCredentials: %v", err)
	}
	if out.M365ClientSecret != in.M365ClientSecret || out.M365Mailbox != in.M365Mailbox {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
}

func TestParseAuthResultsHeader(t *testing.T) {
	spf, dkim, dmarc, pol := parseAuthResultsHeader("mx.google.com; dkim=pass header.i=@partner.com; spf=fail smtp.mailfrom=spoof@evil.xyz; dmarc=fail (p=REJECT sp=NONE)")
	if spf != "fail" || dkim != "pass" || dmarc != "fail" || pol != "reject" {
		t.Fatalf("unexpected parse: spf=%s dkim=%s dmarc=%s pol=%s", spf, dkim, dmarc, pol)
	}
}

func TestFetchM365Batch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/oauth2/v2.0/token"):
			w.Write([]byte(`{"access_token":"m365-tok-1"}`))
		case strings.HasSuffix(r.URL.Path, "/users/soc@company.com/messages"):
			w.Write([]byte(`{"value":[{"id":"m1","internetMessageId":"<m1@evil.xyz>","subject":"Urgent Wire Transfer","bodyPreview":"Verify at https://bit.ly/fake","hasAttachments":true,"from":{"emailAddress":{"address":"ceo@evil.xyz"}},"toRecipients":[{"emailAddress":{"address":"cfo@company.com"}}],"internetMessageHeaders":[{"name":"Authentication-Results","value":"spf=fail; dkim=fail; dmarc=fail (p=none)"}]}]}`))
		case strings.HasSuffix(r.URL.Path, "/messages/m1/attachments"):
			w.Write([]byte(`{"value":[{"name":"invoice.docm","size":42000}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds := EmailCredentials{M365TenantID: "ten-1", M365ClientID: "cli-1", M365ClientSecret: "sec-1", M365Mailbox: "soc@company.com"}
	batch, _, err := fetchM365Batch(context.Background(), srv.Client(), creds, "soc@company.com", m365Endpoints{Login: srv.URL, Graph: srv.URL})
	if err != nil {
		t.Fatalf("fetchM365Batch: %v", err)
	}
	if len(batch.Messages) != 1 || len(batch.Attachments) != 1 || len(batch.URLs) != 1 {
		t.Fatalf("unexpected M365 batch counts: msgs=%d atts=%d urls=%d", len(batch.Messages), len(batch.Attachments), len(batch.URLs))
	}
	if batch.Messages[0].ThreatType == "clean" || batch.Messages[0].SPFResult != "fail" || !batch.Attachments[0].HasMacros {
		t.Fatalf("expected threat scoring + auth parse + macro flag: msg=%+v att=%+v", batch.Messages[0], batch.Attachments[0])
	}
}

func TestFetchGmailBatch(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	saJSON, _ := json.Marshal(map[string]string{"client_email": "xcloak@g.iam.gserviceaccount.com", "private_key": string(pemBytes)})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			w.Write([]byte(`{"access_token":"gm-tok-1"}`))
		case strings.HasSuffix(r.URL.Path, "/messages"):
			w.Write([]byte(`{"messages":[{"id":"gm1"}]}`))
		case strings.HasSuffix(r.URL.Path, "/messages/gm1"):
			w.Write([]byte(`{"id":"gm1","snippet":"Click here to verify your account","sizeEstimate":5120,"payload":{"headers":[{"name":"From","value":"Sec <sec@phish.test>"},{"name":"To","value":"alice@company.com"},{"name":"Subject","value":"Verify your account now"},{"name":"Message-ID","value":"<gm1@phish.test>"},{"name":"Authentication-Results","value":"spf=pass; dkim=pass; dmarc=pass (p=reject)"}],"parts":[{"filename":"payload.exe","body":{"size":12345}}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds := EmailCredentials{GoogleMailbox: "alice@company.com", GoogleServiceAccountJSON: string(saJSON)}
	batch, _, err := fetchGmailBatch(context.Background(), srv.Client(), creds, "alice@company.com", gmailEndpoints{Token: srv.URL + "/token", Gmail: srv.URL})
	if err != nil {
		t.Fatalf("fetchGmailBatch: %v", err)
	}
	if len(batch.Messages) != 1 || batch.Messages[0].ThreatType != "malware" || batch.Messages[0].DMARCResult != "pass" || len(batch.Attachments) != 1 {
		t.Fatalf("unexpected Gmail batch: %+v", batch)
	}
}

func TestFetchIMAPBatchOverTLS(t *testing.T) {
	// Self-signed ephemeral TLS cert for local mock IMAP server
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: priv}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "* OK Mock IMAP4rev1 ready\r\n")
		rd := bufio.NewReader(conn)
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			tag, cmd := fields[0], strings.ToUpper(fields[1])
			switch cmd {
			case "LOGIN":
				fmt.Fprintf(conn, "%s OK LOGIN completed\r\n", tag)
			case "EXAMINE":
				fmt.Fprint(conn, "* 1 EXISTS\r\n")
				fmt.Fprintf(conn, "%s OK [READ-ONLY] EXAMINE completed\r\n", tag)
			case "FETCH":
				fmt.Fprint(conn, "* 1 FETCH (BODY[HEADER.FIELDS (FROM TO SUBJECT MESSAGE-ID AUTHENTICATION-RESULTS)] {120}\r\n")
				fmt.Fprint(conn, "From: Boss <ceo@evil.xyz>\r\n")
				fmt.Fprint(conn, "To: cfo@company.com\r\n")
				fmt.Fprint(conn, "Subject: Urgent Wire Transfer\r\n")
				fmt.Fprint(conn, "Message-ID: <imap-1@evil.xyz>\r\n")
				fmt.Fprint(conn, "Authentication-Results: spf=fail; dkim=fail; dmarc=fail (p=none)\r\n")
				fmt.Fprint(conn, ")\r\n")
				fmt.Fprintf(conn, "%s OK FETCH completed\r\n", tag)
			case "LOGOUT":
				fmt.Fprintf(conn, "* BYE\r\n%s OK LOGOUT\r\n", tag)
				return
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	creds := EmailCredentials{IMAPHost: host, IMAPPort: port, IMAPUsername: "cfo@company.com", IMAPPassword: "app-password"}
	batch, _, err := fetchIMAPBatch(creds, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("fetchIMAPBatch: %v", err)
	}
	if len(batch.Messages) != 1 || batch.Messages[0].ThreatType != "bec" || batch.Messages[0].Sender != "ceo@evil.xyz" {
		t.Fatalf("unexpected IMAP batch: %+v", batch)
	}
}
