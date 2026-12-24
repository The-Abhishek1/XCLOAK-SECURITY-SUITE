package routes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"xcloak-platform/auth"
	"xcloak-platform/middleware"
	"xcloak-platform/services"
)

// TestRoutes_RBACAudit_MutatingEnterpriseRoutes verifies via AST inspection of
// SetupRoutes that every mutating route under the enterprise control-plane
// namespaces (/api/sr/*, /api/fwe/*, /api/aq/*, /api/sup/*, /api/pb/*,
// /api/aia/*, /api/dfir/collections, /api/nba/response-action, etc.) carries
// explicit RBAC middleware and that viewer accounts are blocked at runtime.
func TestRoutes_RBACAudit_MutatingEnterpriseRoutes(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "routes.go", nil, 0)
	if err != nil {
		t.Fatalf("parse routes.go: %v", err)
	}

	type routeReg struct {
		method      string
		path        string
		middlewares []string
	}
	var regs []routeReg

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		method := sel.Sel.Name
		switch method {
		case "POST", "PUT", "PATCH", "DELETE":
		default:
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return true
		}
		path := strings.Trim(lit.Value, `"`)
		var mws []string
		for _, arg := range call.Args[1:] {
			var sb strings.Builder
			if c, ok := arg.(*ast.CallExpr); ok {
				if s, ok := c.Fun.(*ast.SelectorExpr); ok {
					sb.WriteString(s.Sel.Name)
					if len(c.Args) > 0 {
						if a, ok := c.Args[0].(*ast.BasicLit); ok {
							sb.WriteString("(" + strings.Trim(a.Value, `"`) + ")")
						}
					}
					mws = append(mws, sb.String())
				}
			}
		}
		regs = append(regs, routeReg{method: method, path: path, middlewares: mws})
		return true
	})

	if len(regs) == 0 {
		t.Fatal("parsed zero mutating routes from routes.go")
	}

	hasRBAC := func(mws []string) bool {
		for _, m := range mws {
			if strings.HasPrefix(m, "RequirePermission") ||
				strings.HasPrefix(m, "RequireRole") ||
				strings.HasPrefix(m, "RequireWriteAccess") ||
				strings.HasPrefix(m, "RequirePlatformAdmin") {
				return true
			}
		}
		return false
	}

	hasMiddleware := func(mws []string, want string) bool {
		for _, m := range mws {
			if m == want {
				return true
			}
		}
		return false
	}

	// Required exact RBAC assertions for critical & high-risk routes.
	mustHave := map[string]string{
		"POST /api/sr/scripts":                       "RequirePermission(run_scripts)",
		"POST /api/sr/execute":                       "RequirePermission(run_scripts)",
		"POST /api/sr/schedules":                     "RequirePermission(run_scripts)",
		"PATCH /api/sr/scripts/:id":                  "RequirePermission(run_scripts)",
		"DELETE /api/sr/scripts/:id":                 "RequirePermission(run_scripts)",
		"POST /api/sr/approvals/:id/decide":          "RequirePermission(approve_soar_actions)",
		"POST /api/dfir/collections":                 "RequirePermission(manage_agents)",
		"POST /api/fwe/policies":                     "RequirePermission(manage_firewall)",
		"PATCH /api/fwe/policies/:id":                "RequirePermission(manage_firewall)",
		"DELETE /api/fwe/policies/:id":               "RequirePermission(manage_firewall)",
		"POST /api/fwe/zones":                        "RequirePermission(manage_firewall)",
		"POST /api/fwe/nat":                          "RequirePermission(manage_firewall)",
		"DELETE /api/fwe/nat/:id":                    "RequirePermission(manage_firewall)",
		"POST /api/fwe/block":                        "RequirePermission(sync_firewall)",
		"POST /api/fwe/approvals/:id/decide":         "RequirePermission(approve_soar_actions)",
		"POST /api/aq/queue/:id/decision":            "RequirePermission(approve_soar_actions)",
		"POST /api/aq/queue/:id/emergency":           "RequireRole(admin)",
		"POST /api/sup/rules":                        "RequirePermission(manage_suppression)",
		"POST /api/sup/rules/:id/approve":            "RequirePermission(manage_suppression)",
		"POST /api/pb/approvals/:aid/decision":       "RequirePermission(approve_soar_actions)",
		"POST /api/pb/schedules":                     "RequirePermission(manage_playbooks)",
		"POST /api/aia/actions":                      "RequirePermission(run_ai_analysis)",
		"PATCH /api/aia/actions/:id/approve":         "RequirePermission(approve_soar_actions)",
		"POST /api/nba/response-action":              "RequirePermission(manage_agents)",
		"POST /api/hunt/response":                    "RequirePermission(manage_agents)",
		"POST /api/yara/matches/:id/respond":         "RequirePermission(manage_agents)",
		"POST /api/agents/:id/process-snapshot":      "RequirePermission(manage_agents)",
		"POST /api/dfir/investigations/:id/collect":  "RequirePermission(manage_agents)",
		"POST /api/dfir/investigations/:id/response": "RequirePermission(manage_agents)",
		"POST /api/qe/items/:id/evidence":            "RequirePermission(manage_quarantine)",
	}

	found := map[string][]string{}
	for _, r := range regs {
		key := r.method + " " + r.path
		found[key] = r.middlewares

		// Every mutating route under these enterprise namespaces must have RBAC
		// (except read-only /api/sup/preview).
		for _, prefix := range []string{"/api/sr/", "/api/fwe/", "/api/aq/", "/api/sup/", "/api/pb/", "/api/aia/"} {
			if strings.HasPrefix(r.path, prefix) && r.path != "/api/sup/preview" {
				if !hasRBAC(r.middlewares) {
					t.Errorf("route %s is missing RBAC middleware (has %v)", key, r.middlewares)
				}
			}
		}
	}

	for key, wantMW := range mustHave {
		mws, ok := found[key]
		if !ok {
			t.Errorf("expected route %s not found in routes.go", key)
			continue
		}
		if !hasMiddleware(mws, wantMW) {
			t.Errorf("route %s missing middleware %s (has %v)", key, wantMW, mws)
		}
	}
}

// TestViewerRejectedOnMutatingEnterpriseMiddleware verifies at runtime that
// a viewer role is rejected with 403 across all RBAC guards used by
// /api/sr/*, /api/fwe/*, /api/aq/*, /api/sup/*, /api/pb/*, /api/aia/*.
func TestViewerRejectedOnMutatingEnterpriseMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)

	guards := []struct {
		name string
		mw   gin.HandlerFunc
	}{
		{"run_scripts", middleware.RequirePermission("run_scripts")},
		{"approve_soar_actions", middleware.RequirePermission("approve_soar_actions")},
		{"manage_firewall", middleware.RequirePermission("manage_firewall")},
		{"sync_firewall", middleware.RequirePermission("sync_firewall")},
		{"manage_suppression", middleware.RequirePermission("manage_suppression")},
		{"manage_playbooks", middleware.RequirePermission("manage_playbooks")},
		{"manage_agents", middleware.RequirePermission("manage_agents")},
		{"run_ai_analysis", middleware.RequirePermission("run_ai_analysis")},
		{"require_write_access", middleware.RequireWriteAccess()},
		{"require_admin_role", middleware.RequireRole("admin")},
	}

	for _, g := range guards {
		t.Run("viewer_blocked_by_"+g.name, func(t *testing.T) {
			r := gin.New()
			r.POST("/test", func(c *gin.Context) {
				c.Set("role", "viewer")
				c.Set("tenant_id", 1)
				c.Next()
			}, g.mw, func(c *gin.Context) {
				c.Status(http.StatusOK)
			})

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/test", nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("viewer on %s: got %d, want 403", g.name, w.Code)
			}
		})
	}
}

// TestDemoSessionBlockedOnFirewallRules verifies DemoReadOnly runs BEFORE
// /api/firewall/rules and rejects mutating requests from demo JWTs.
func TestDemoSessionBlockedOnFirewallRules(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("x", 32))
	t.Setenv("DEMO_MODE", "true")
	services.InitRedis()
	gin.SetMode(gin.TestMode)

	r := gin.New()
	SetupRoutes(r)

	demoTok, err := auth.GenerateDemoJWT()
	if err != nil {
		t.Fatalf("GenerateDemoJWT: %v", err)
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/firewall/rules", strings.NewReader(`{"name":"evil"}`))
	req.Header.Set("Authorization", "Bearer "+demoTok)
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("demo POST /api/firewall/rules: got %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
}

// TestDemoStartRouteNotRegisteredByDefault verifies /api/demo/start is NOT
// registered unless DEMO_MODE=true or DEMO_ONLY=true is set.
func TestDemoStartRouteNotRegisteredByDefault(t *testing.T) {
	origDemo := os.Getenv("DEMO_MODE")
	origOnly := os.Getenv("DEMO_ONLY")
	t.Cleanup(func() {
		os.Setenv("DEMO_MODE", origDemo)
		os.Setenv("DEMO_ONLY", origOnly)
	})
	os.Unsetenv("DEMO_MODE")
	os.Unsetenv("DEMO_ONLY")

	gin.SetMode(gin.TestMode)
	r := gin.New()
	SetupRoutes(r)

	for _, rt := range r.Routes() {
		if rt.Path == "/api/demo/start" {
			t.Fatal("/api/demo/start must not be registered when DEMO_MODE/DEMO_ONLY are unset")
		}
	}
}
