// Command embedded demonstrates zero-dependency in-process RBAC + ABAC (CEL) + plugins/gin.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/gin-gonic/gin"

	"github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/abac"
	ginplugin "github.com/apus-run/authzly/plugins/gin"
)

func main() {
	const orderResource, approveAction = "order", "approve"
	engine, err := core.NewEngine()
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}
	engine.SetDecisionMode(core.DecisionModeHybridDenyOverrides)

	if err = engine.RBAC().AddPolicy("default", "role:finance_mgr", orderResource, "read"); err != nil {
		log.Fatalf("add rbac policy: %v", err)
	}
	if err = engine.RBAC().AddPolicy("default", "role:finance_mgr", orderResource, approveAction); err != nil {
		log.Fatalf("add rbac policy: %v", err)
	}
	if err = engine.RBAC().AddRoleForUser("default", "user:alice", "role:finance_mgr"); err != nil {
		log.Fatalf("assign role: %v", err)
	}
	if err = engine.ABAC().AddPolicy(abac.Policy{
		ID:         "pol-amount-limit",
		Tenant:     "default",
		Resource:   orderResource,
		Action:     approveAction,
		Effect:     abac.EffectDeny,
		Priority:   100,
		Expression: `!("finance_mgr" in subject.roles) || resource.amount > 10000`,
	}); err != nil {
		log.Fatalf("add abac policy: %v", err)
	}

	ctx := context.Background()
	dec1, err := engine.Check(ctx, core.Request{
		Subject:       "user:alice",
		Resource:      orderResource,
		Action:        approveAction,
		ResourceAttrs: map[string]any{"amount": 5000},
	})
	if err != nil {
		log.Fatalf("check 1: %v", err)
	}
	fmt.Printf("Embedded Check (amount=5000): allowed=%v reason=%s\n", dec1.Allowed, dec1.Reason)

	dec2, err := engine.Check(ctx, core.Request{
		Subject:       "user:alice",
		Resource:      orderResource,
		Action:        approveAction,
		ResourceAttrs: map[string]any{"amount": 25000},
	})
	if err != nil {
		log.Fatalf("check 2: %v", err)
	}
	fmt.Printf("Embedded Check (amount=25000): allowed=%v reason=%s\n", dec2.Allowed, dec2.Reason)

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.GET("/orders", ginplugin.Middleware(engine, orderResource, "read"), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/orders", http.NoBody)
	req.Header.Set("X-Subject-ID", "user:alice")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	fmt.Printf("Gin Middleware GET /orders: status=%d\n", rec.Code)
}
