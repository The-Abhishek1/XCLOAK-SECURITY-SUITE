package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"xcloak-platform/database"
	"xcloak-platform/repositories"
	"xcloak-platform/services"
)

func activeBillingProvider() string {
	if os.Getenv("STRIPE_SECRET_KEY") != "" {
		return "stripe"
	}
	if os.Getenv("PADDLE_WEBHOOK_SECRET") != "" || os.Getenv("PADDLE_CHECKOUT_URL_STARTER") != "" {
		return "paddle"
	}
	return "manual"
}

// GetMySubscriptionHandler — GET /api/billing/subscription
func GetMySubscriptionHandler(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	usage := services.GetTenantUsage(tenantID)
	mode := "self_hosted"
	if services.SaasModeEnabled() {
		mode = "saas"
	}
	provider := activeBillingProvider()
	licenseSnap := services.GetActiveLicenseSnapshot()

	sub, err := services.GetSubscription(tenantID)
	if err != nil {
		defaultSub := gin.H{
			"plan_name":         "trial",
			"plan_display_name": "Free Trial",
			"status":            "trial",
			"max_agents":        10,
			"max_users":         3,
			"features":          gin.H{},
		}
		if mode == "self_hosted" && !licenseSnap.Enforcement {
			defaultSub = gin.H{
				"plan_name":         "community",
				"plan_display_name": "Community (GNU AGPL-3.0)",
				"status":            "active",
				"max_agents":        -1,
				"max_users":         -1,
				"features":          gin.H{},
			}
		}
		c.JSON(200, gin.H{
			"mode":             mode,
			"billing_provider": provider,
			"checkout_enabled": provider != "manual",
			"portal_enabled":   provider != "manual" && (provider == "stripe" || os.Getenv("PADDLE_PORTAL_URL") != ""),
			"license":          licenseSnap,
			"subscription":     defaultSub,
			"usage":            usage,
		})
		return
	}
	c.JSON(200, gin.H{
		"mode":             mode,
		"billing_provider": provider,
		"checkout_enabled": provider != "manual",
		"portal_enabled":   (provider == "stripe" && sub.StripeCustomerID != nil && *sub.StripeCustomerID != "") || os.Getenv("PADDLE_PORTAL_URL") != "",
		"license":          licenseSnap,
		"subscription":     sub,
		"usage":            usage,
	})
}

// GetPlansHandler — GET /api/billing/plans
func GetPlansHandler(c *gin.Context) {
	plans, err := services.GetAllPlans()
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, plans)
}

// RequestUpgradeHandler — POST /api/billing/request-upgrade
func RequestUpgradeHandler(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	u := usernameFromContext(c)

	var body struct {
		Plan    string `json:"plan"`
		Message string `json:"message"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Plan == "" {
		c.JSON(400, gin.H{"error": "plan is required"})
		return
	}

	services.LogEvent("BILLING_UPGRADE_REQUEST",
		fmt.Sprintf("tenant_id=%d requested_plan=%s msg=%s", tenantID, body.Plan, body.Message),
		u,
	)

	c.JSON(200, gin.H{"message": "Upgrade request received. Our team will contact you within 24 hours."})
}

// CreateCheckoutSessionHandler — POST /api/billing/checkout
// Supports Stripe Checkout (via REST API, zero SDK bloat) and Paddle hosted
// checkout links, for both Cloud SaaS subscriptions and Self-Hosted license purchases.
func CreateCheckoutSessionHandler(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	var body struct {
		Plan         string `json:"plan"`
		PurchaseType string `json:"purchase_type"` // "saas" or "self_hosted"
		SuccessURL   string `json:"success_url"`
		CancelURL    string `json:"cancel_url"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Plan) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "plan is required"})
		return
	}
	plan := strings.ToLower(strings.TrimSpace(body.Plan))
	switch plan {
	case "starter", "growth", "pro":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "self-serve checkout supports starter, growth, or pro plans; contact sales for enterprise"})
		return
	}

	purchaseType := strings.ToLower(strings.TrimSpace(body.PurchaseType))
	if purchaseType == "" {
		if services.SaasModeEnabled() {
			purchaseType = "saas"
		} else {
			purchaseType = "self_hosted"
		}
	}

	appURL := strings.TrimRight(os.Getenv("APP_URL"), "/")
	if appURL == "" {
		appURL = strings.TrimRight(os.Getenv("FRONTEND_URL"), "/")
	}
	if appURL == "" {
		appURL = "http://localhost:3000"
	}
	successURL := strings.TrimSpace(body.SuccessURL)
	if successURL == "" {
		successURL = appURL + "/settings?tab=billing&checkout=success"
	} else if !isSameOriginRedirect(successURL, appURL) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "success_url must match the configured application origin"})
		return
	}
	cancelURL := strings.TrimSpace(body.CancelURL)
	if cancelURL == "" {
		cancelURL = appURL + "/settings?tab=billing&checkout=cancelled"
	} else if !isSameOriginRedirect(cancelURL, appURL) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cancel_url must match the configured application origin"})
		return
	}

	// 1. Stripe Checkout Session via Stripe HTTP API.
	if stripeKey := os.Getenv("STRIPE_SECRET_KEY"); stripeKey != "" {
		priceEnv := "STRIPE_PRICE_ID_" + strings.ToUpper(plan)
		priceID := os.Getenv(priceEnv)
		if priceID == "" {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": priceEnv + " is not configured"})
			return
		}
		form := url.Values{}
		form.Set("mode", "subscription")
		form.Set("success_url", successURL)
		form.Set("cancel_url", cancelURL)
		form.Set("line_items[0][price]", priceID)
		form.Set("line_items[0][quantity]", "1")
		form.Set("client_reference_id", strconv.Itoa(tenantID))
		form.Set("metadata[tenant_id]", strconv.Itoa(tenantID))
		form.Set("metadata[plan]", plan)
		form.Set("metadata[purchase_type]", purchaseType)
		form.Set("subscription_data[metadata][tenant_id]", strconv.Itoa(tenantID))
		form.Set("subscription_data[metadata][plan]", plan)
		form.Set("subscription_data[metadata][purchase_type]", purchaseType)

		req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, // #nosec G104 -- error is intentionally ignored at this call site
			"https://api.stripe.com/v1/checkout/sessions", strings.NewReader(form.Encode()))
		req.SetBasicAuth(stripeKey, "")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": "could not reach Stripe API"})
			return
		}
		defer resp.Body.Close()
		var stripeResp struct {
			ID    string `json:"id"`
			URL   string `json:"url"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&stripeResp) // #nosec G104 -- error is intentionally ignored at this call site
		if resp.StatusCode >= 300 || stripeResp.URL == "" {
			msg := "Stripe checkout failed"
			if stripeResp.Error != nil && stripeResp.Error.Message != "" {
				msg = stripeResp.Error.Message
			}
			c.JSON(http.StatusBadGateway, gin.H{"error": msg})
			return
		}
		c.JSON(http.StatusOK, gin.H{"provider": "stripe", "session_id": stripeResp.ID, "checkout_url": stripeResp.URL})
		return
	}

	// 2. Paddle hosted checkout link.
	if paddleURL := os.Getenv("PADDLE_CHECKOUT_URL_" + strings.ToUpper(plan)); paddleURL != "" {
		sep := "?"
		if strings.Contains(paddleURL, "?") {
			sep = "&"
		}
		fullURL := fmt.Sprintf("%s%stenant_id=%d&plan=%s&purchase_type=%s",
			paddleURL, sep, tenantID, url.QueryEscape(plan), url.QueryEscape(purchaseType))
		c.JSON(http.StatusOK, gin.H{"provider": "paddle", "checkout_url": fullURL})
		return
	}

	c.JSON(http.StatusNotImplemented, gin.H{
		"provider": "manual",
		"error":    "Automated checkout is not configured yet. Configure STRIPE_SECRET_KEY or PADDLE_CHECKOUT_URL_* env vars, or submit an upgrade request.",
	})
}

// CreateBillingPortalHandler — POST /api/billing/portal
func CreateBillingPortalHandler(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	appURL := strings.TrimRight(os.Getenv("APP_URL"), "/")
	if appURL == "" {
		appURL = "http://localhost:3000"
	}
	returnURL := appURL + "/settings?tab=billing"

	if stripeKey := os.Getenv("STRIPE_SECRET_KEY"); stripeKey != "" {
		sub, err := services.GetSubscription(tenantID)
		if err != nil || sub.StripeCustomerID == nil || *sub.StripeCustomerID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "no active Stripe billing profile for this tenant"})
			return
		}
		form := url.Values{}
		form.Set("customer", *sub.StripeCustomerID)
		form.Set("return_url", returnURL)

		req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, // #nosec G104 -- error is intentionally ignored at this call site
			"https://api.stripe.com/v1/billing_portal/sessions", strings.NewReader(form.Encode()))
		req.SetBasicAuth(stripeKey, "")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": "could not reach Stripe API"})
			return
		}
		defer resp.Body.Close()
		var portalResp struct {
			URL string `json:"url"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&portalResp) // #nosec G104 -- error is intentionally ignored at this call site
		if resp.StatusCode >= 300 || portalResp.URL == "" {
			c.JSON(http.StatusBadGateway, gin.H{"error": "Stripe billing portal session failed"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"provider": "stripe", "portal_url": portalResp.URL})
		return
	}

	if paddlePortal := os.Getenv("PADDLE_PORTAL_URL"); paddlePortal != "" {
		c.JSON(http.StatusOK, gin.H{"provider": "paddle", "portal_url": paddlePortal})
		return
	}

	c.JSON(http.StatusNotImplemented, gin.H{"error": "billing portal is not configured"})
}

// GetBillingInvoicesHandler — GET /api/billing/invoices
// Fetches recent invoices from Stripe when a Stripe customer ID is attached,
// or returns an empty invoice list for manual / Paddle setups.
func GetBillingInvoicesHandler(c *gin.Context) {
	tenantID := tenantIDFromContext(c)
	provider := activeBillingProvider()
	if stripeKey := os.Getenv("STRIPE_SECRET_KEY"); stripeKey != "" {
		sub, err := services.GetSubscription(tenantID)
		if err == nil && sub.StripeCustomerID != nil && *sub.StripeCustomerID != "" {
			endpoint := "https://api.stripe.com/v1/invoices?limit=24&customer=" + url.QueryEscape(*sub.StripeCustomerID)
			req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodGet, endpoint, nil) // #nosec G104 -- error is intentionally ignored at this call site
			req.SetBasicAuth(stripeKey, "")
			resp, reqErr := (&http.Client{Timeout: 15 * time.Second}).Do(req)
			if reqErr == nil {
				defer resp.Body.Close()
				var payload struct {
					Data []struct {
						ID               string `json:"id"`
						Number           string `json:"number"`
						Status           string `json:"status"`
						AmountPaid       int64  `json:"amount_paid"`
						Currency         string `json:"currency"`
						Created          int64  `json:"created"`
						HostedInvoiceURL string `json:"hosted_invoice_url"`
						InvoicePDF       string `json:"invoice_pdf"`
					} `json:"data"`
				}
				if resp.StatusCode < 300 && json.NewDecoder(resp.Body).Decode(&payload) == nil {
					out := make([]gin.H, 0, len(payload.Data))
					for _, inv := range payload.Data {
						out = append(out, gin.H{
							"id":          inv.ID,
							"number":      inv.Number,
							"status":      inv.Status,
							"amount_usd":  float64(inv.AmountPaid) / 100.0,
							"currency":    strings.ToUpper(inv.Currency),
							"created_at":  time.Unix(inv.Created, 0).UTC(),
							"hosted_url":  inv.HostedInvoiceURL,
							"invoice_pdf": inv.InvoicePDF,
						})
					}
					c.JSON(http.StatusOK, gin.H{"provider": "stripe", "invoices": out})
					return
				}
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"provider": provider, "invoices": []gin.H{}})
}

// verifyStripeSignature validates the Stripe-Signature header (t=...,v1=...)
// with constant-time HMAC-SHA256 and a 5-minute replay window.
func verifyStripeSignature(payload []byte, header, secret string) bool {
	if secret == "" || header == "" {
		return false
	}
	var timestamp string
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			timestamp = kv[1]
		case "v1":
			sigs = append(sigs, kv[1])
		}
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || len(sigs) == 0 {
		return false
	}
	diff := time.Now().Unix() - ts
	if diff < -300 || diff > 300 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	for _, sig := range sigs {
		if hmac.Equal([]byte(sig), []byte(expected)) {
			return true
		}
	}
	return false
}

// StripeWebhookHandler — POST /api/billing/webhooks/stripe
// Handles both Cloud SaaS subscription lifecycle updates and automated
// self-hosted xlk_v1.* license key generation on the license authority.
func StripeWebhookHandler(c *gin.Context) {
	secret := os.Getenv("STRIPE_WEBHOOK_SECRET")
	if secret == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "STRIPE_WEBHOOK_SECRET not configured"})
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unable to read payload"})
		return
	}
	if !verifyStripeSignature(rawBody, c.GetHeader("Stripe-Signature"), secret) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid stripe signature"})
		return
	}

	var event struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object struct {
				ID                string `json:"id"`
				Customer          string `json:"customer"`
				Subscription      string `json:"subscription"`
				Status            string `json:"status"`
				ClientReferenceID string `json:"client_reference_id"`
				CustomerDetails   struct {
					Email string `json:"email"`
					Name  string `json:"name"`
				} `json:"customer_details"`
				Metadata map[string]string `json:"metadata"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &event); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "malformed json"})
		return
	}
	if !repositories.ClaimWebhookEvent("stripe_" + event.ID) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "duplicate": true})
		return
	}

	obj := event.Data.Object
	plan := strings.ToLower(strings.TrimSpace(obj.Metadata["plan"]))
	purchaseType := strings.ToLower(strings.TrimSpace(obj.Metadata["purchase_type"]))
	tenantID, _ := strconv.Atoi(obj.Metadata["tenant_id"]) // #nosec G104 -- error is intentionally ignored at this call site
	if tenantID == 0 && obj.ClientReferenceID != "" {
		tenantID, _ = strconv.Atoi(obj.ClientReferenceID) // #nosec G104 -- error is intentionally ignored at this call site
	}
	subID := obj.Subscription
	if subID == "" && strings.HasPrefix(event.Type, "customer.subscription.") {
		subID = obj.ID
	}
	if tenantID == 0 {
		tenantID = repositories.GetTenantIDByExternalSub(subID, obj.Customer)
	}

	switch event.Type {
	case "checkout.session.completed":
		if purchaseType == "self_hosted" {
			issueSelfHostedLicenseFromPurchase(obj.CustomerDetails.Name, obj.CustomerDetails.Email, plan, "stripe:"+subID)
		} else if tenantID > 0 {
			_ = repositories.UpdateSubscriptionBilling(tenantID, plan, "active", obj.Customer, subID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	case "customer.subscription.updated":
		if tenantID > 0 {
			mappedStatus := "active"
			switch obj.Status {
			case "canceled", "unpaid":
				mappedStatus = "cancelled"
			case "past_due", "paused":
				mappedStatus = "suspended"
			case "trialing":
				mappedStatus = "trial"
			}
			_ = repositories.UpdateSubscriptionBilling(tenantID, plan, mappedStatus, obj.Customer, subID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	case "customer.subscription.deleted":
		if purchaseType == "self_hosted" || subID != "" {
			revokeSelfHostedLicenseFromWebhook("stripe:"+subID, "Stripe subscription cancelled")
		}
		if tenantID > 0 {
			_ = repositories.UpdateSubscriptionBilling(tenantID, "", "cancelled", obj.Customer, subID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	case "charge.refunded":
		if subID != "" {
			revokeSelfHostedLicenseFromWebhook("stripe:"+subID, "Stripe payment refunded")
		}
	case "invoice.payment_failed":
		if tenantID > 0 {
			_ = repositories.UpdateSubscriptionBilling(tenantID, "", "suspended", obj.Customer, subID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// PaddleWebhookHandler — POST /api/billing/webhooks/paddle
// Verifies Paddle-Signature (ts=...;h1=...) HMAC-SHA256 and processes SaaS
// subscriptions or self-hosted license issuance.
func PaddleWebhookHandler(c *gin.Context) {
	secret := os.Getenv("PADDLE_WEBHOOK_SECRET")
	if secret == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "PADDLE_WEBHOOK_SECRET not configured"})
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unable to read payload"})
		return
	}
	if !verifyPaddleSignature(rawBody, c.GetHeader("Paddle-Signature"), secret) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid paddle signature"})
		return
	}

	var event struct {
		EventID   string `json:"event_id"`
		EventType string `json:"event_type"`
		Data      struct {
			ID         string            `json:"id"`
			CustomerID string            `json:"customer_id"`
			Status     string            `json:"status"`
			CustomData map[string]string `json:"custom_data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &event); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "malformed json"})
		return
	}
	if !repositories.ClaimWebhookEvent("paddle_" + event.EventID) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "duplicate": true})
		return
	}

	d := event.Data
	plan := strings.ToLower(strings.TrimSpace(d.CustomData["plan"]))
	purchaseType := strings.ToLower(strings.TrimSpace(d.CustomData["purchase_type"]))
	tenantID, _ := strconv.Atoi(d.CustomData["tenant_id"]) // #nosec G104 -- error is intentionally ignored at this call site
	if tenantID == 0 {
		tenantID = repositories.GetTenantIDByExternalSub(d.ID, d.CustomerID)
	}

	switch event.EventType {
	case "transaction.completed", "subscription.activated":
		if purchaseType == "self_hosted" {
			issueSelfHostedLicenseFromPurchase(d.CustomData["customer_name"], d.CustomData["customer_email"], plan, "paddle:"+d.ID)
		} else if tenantID > 0 {
			_ = repositories.UpdateSubscriptionBilling(tenantID, plan, "active", d.CustomerID, d.ID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	case "subscription.canceled":
		revokeSelfHostedLicenseFromWebhook("paddle:"+d.ID, "Paddle subscription cancelled")
		if tenantID > 0 {
			_ = repositories.UpdateSubscriptionBilling(tenantID, "", "cancelled", d.CustomerID, d.ID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	case "subscription.past_due", "subscription.paused":
		if tenantID > 0 {
			_ = repositories.UpdateSubscriptionBilling(tenantID, "", "suspended", d.CustomerID, d.ID) // #nosec G104 -- error is intentionally ignored at this call site
		}
	}

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func isSameOriginRedirect(candidate, allowedBase string) bool {
	u, err := url.Parse(candidate)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	base, err := url.Parse(allowedBase)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return false
	}
	return strings.EqualFold(u.Scheme, base.Scheme) && strings.EqualFold(u.Host, base.Host)
}

func verifyPaddleSignature(payload []byte, header, secret string) bool {
	if secret == "" || header == "" {
		return false
	}
	var ts, h1 string
	for _, part := range strings.Split(header, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		if kv[0] == "ts" {
			ts = kv[1]
		} else if kv[0] == "h1" {
			h1 = kv[1]
		}
	}
	if ts == "" || h1 == "" {
		return false
	}
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	if diff := time.Now().Unix() - tsInt; diff < -300 || diff > 300 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + ":"))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(h1), []byte(expected))
}

func issueSelfHostedLicenseFromPurchase(customerName, customerEmail, tier, ref string) {
	if tier == "" {
		tier = "pro"
	}
	if customerName == "" {
		customerName = customerEmail
	}
	if customerName == "" {
		customerName = "Self-Hosted Customer"
	}
	agentLimit, userLimit, _ := services.TierDefaults(tier)
	expiresAt := time.Now().UTC().AddDate(1, 0, 0)
	rec, err := services.GenerateLicenseKey(
		customerName, customerEmail, tier,
		agentLimit, userLimit, expiresAt,
		"Automated purchase ref: "+ref, "billing-webhook",
	)
	if err != nil {
		slog.Error("failed to auto-generate self-hosted license key", "ref", ref, "err", err)
		return
	}
	services.LogEvent("SELF_HOSTED_LICENSE_ISSUED",
		fmt.Sprintf("key_id=%s tier=%s email=%s ref=%s", rec.KeyID, tier, customerEmail, ref),
		"billing-webhook")
	if customerEmail != "" && rec.Token != "" {
		if err := services.SendLicenseKeyEmail(customerEmail, customerName, tier, rec.KeyID, rec.Token, expiresAt); err != nil {
			slog.Warn("self-hosted license key issued but email delivery failed", "key_id", rec.KeyID, "email", customerEmail, "err", err)
		} else {
			slog.Info("self-hosted license key issued and emailed", "key_id", rec.KeyID, "email", customerEmail, "tier", tier)
		}
	}
}

func revokeSelfHostedLicenseFromWebhook(ref, reason string) {
	if ref == "" || database.DB == nil {
		return
	}
	var keyID string
	if err := database.DB.QueryRow(
		`SELECT key_id FROM license_keys WHERE notes LIKE $1 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`,
		"%"+ref+"%",
	).Scan(&keyID); err == nil && keyID != "" {
		if err := services.RevokeLicenseKey(keyID, reason); err == nil {
			services.LogEvent("SELF_HOSTED_LICENSE_REVOKED", fmt.Sprintf("key_id=%s ref=%s reason=%s", keyID, ref, reason), "billing-webhook")
		}
	}
}
