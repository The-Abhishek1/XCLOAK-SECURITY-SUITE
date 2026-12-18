package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"xcloak-platform/services"
)

func main() {
	customer := flag.String("customer", "", "Customer organization name (required)")
	email := flag.String("email", "", "Customer contact email (for onboarding template)")
	tier := flag.String("tier", "growth", "License tier: starter, growth, pro, enterprise")
	days := flag.Int("days", 365, "Validity duration in days (e.g., 30 for monthly, 365 for yearly)")
	agents := flag.Int("agents", 0, "Override endpoint limit (0 = tier default, -1 = unlimited)")
	users := flag.Int("users", 0, "Override user limit (0 = tier default, -1 = unlimited)")
	rawOnly := flag.Bool("raw", false, "Print only the xlk_v1.* key to stdout")
	verify := flag.String("verify", "", "Verify an existing xlk_v1.* license key instead of minting")
	flag.Parse()

	if *verify != "" {
		claim, err := services.ValidateLicenseToken(strings.TrimSpace(*verify))
		if err != nil {
			fmt.Fprintf(os.Stderr, "INVALID LICENSE KEY: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("VALID LICENSE KEY\n")
		fmt.Printf("  Key ID:    %s\n", claim.KeyID)
		fmt.Printf("  Customer:  %s\n", claim.CustomerName)
		fmt.Printf("  Tier:      %s\n", claim.Tier)
		fmt.Printf("  Agents:    %d\n", claim.AgentLimit)
		fmt.Printf("  Users:     %d\n", claim.UserLimit)
		fmt.Printf("  Issued:    %s\n", claim.IssuedAt.Format(time.RFC3339))
		fmt.Printf("  Expires:   %s\n", claim.ExpiresAt.Format(time.RFC3339))
		return
	}

	if strings.TrimSpace(*customer) == "" {
		fmt.Fprintln(os.Stderr, "error: --customer is required")
		flag.Usage()
		os.Exit(2)
	}
	t := strings.ToLower(strings.TrimSpace(*tier))
	switch t {
	case "starter", "growth", "pro", "enterprise":
	default:
		fmt.Fprintf(os.Stderr, "error: invalid --tier %q (must be starter, growth, pro, or enterprise)\n", t)
		os.Exit(2)
	}
	if *days <= 0 {
		fmt.Fprintln(os.Stderr, "error: --days must be positive")
		os.Exit(2)
	}

	expiresAt := time.Now().UTC().Add(time.Duration(*days) * 24 * time.Hour)
	token, claim, err := services.MintOfflineLicenseKey(*customer, t, *agents, *users, expiresAt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if *rawOnly {
		fmt.Println(token)
		return
	}

	fmt.Println("================================================================================")
	fmt.Printf("XCLOAK COMMERCIAL LICENSE KEY GENERATED & SELF-VERIFIED\n")
	fmt.Println("================================================================================")
	fmt.Printf("Key ID:      %s\n", claim.KeyID)
	fmt.Printf("Customer:    %s\n", claim.CustomerName)
	fmt.Printf("Tier:        %s (%d endpoints, %d users)\n", strings.ToUpper(claim.Tier), claim.AgentLimit, claim.UserLimit)
	fmt.Printf("Valid Until: %s (%d days)\n", claim.ExpiresAt.Format("2006-01-02"), *days)
	fmt.Println()
	fmt.Println("LICENSE KEY:")
	fmt.Println(token)
	fmt.Println()
	fmt.Println("---------------- READY-TO-SEND CUSTOMER EMAIL ----------------")
	if *email != "" {
		fmt.Printf("To: %s\n", *email)
	}
	fmt.Printf("Subject: Your XCloak Security Suite %s License Key (%s)\n\n", strings.Title(claim.Tier), claim.KeyID)
	fmt.Printf("Hi %s team,\n\n", claim.CustomerName)
	fmt.Printf("Thank you for purchasing XCloak Security Suite (%s self-hosted commercial license).\n\n", strings.Title(claim.Tier))
	fmt.Printf("License Key (%s):\n%s\n\n", claim.KeyID, token)
	fmt.Printf("License Details:\n- Tier: %s\n- Endpoints: %d\n- Users: %d\n- Valid through: %s\n\n",
		strings.Title(claim.Tier), claim.AgentLimit, claim.UserLimit, claim.ExpiresAt.Format("2006-01-02"))
	fmt.Println("How to activate (works 100% offline, zero phone-home):")
	fmt.Println("1. Open your self-hosted XCloak dashboard -> Billing & License (Settings -> System -> Licensing).")
	fmt.Println("2. Paste the license key above and click Activate License.")
	fmt.Println("   (Or set XCLOAK_LICENSE_KEY in your .env file and restart the backend container.)")
	fmt.Println("\nNeed help deploying? Reply to this email or check https://docs.xcloak.tech/security-suite/installation/")
	fmt.Println("\nBest regards,\nXCloak Team (sales@xcloak.tech)")
	fmt.Println("--------------------------------------------------------------")
}
