package compiler

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xdearboy/free-domains/pkg/models"
	"github.com/xdearboy/free-domains/pkg/validator"
)

func TestSOASerialAdvancesWithinSameDay(t *testing.T) {
	first := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	second := first.Add(time.Second)
	if first.YearDay() != second.YearDay() {
		t.Fatal("test timestamps must be on the same day")
	}
	if got, want := soaSerial(second), soaSerial(first)+1; got != want {
		t.Fatalf("SOA serial did not advance: got %d, want %d", got, want)
	}

	// RFC 1982 arithmetic allows the 32-bit serial to wrap at the boundary.
	beforeWrap := time.Unix(int64(^uint32(0)), 0)
	afterWrap := beforeWrap.Add(time.Second)
	if soaSerial(afterWrap) != 0 {
		t.Fatalf("expected uint32 wrap to 0, got %d", soaSerial(afterWrap))
	}
}

func TestCompilerGeneration(t *testing.T) {
	v, err := validator.NewValidator(
		filepath.Join("..", "..", "config", "blacklist.json"),
		filepath.Join("..", "..", "config", "reserved.json"),
	)
	if err != nil {
		t.Fatalf("failed to init validator: %v", err)
	}

	comp := NewCompiler(v)

	configs := []*models.DomainConfig{
		{
			Subdomain: "alice",
			Zone:      "be-a.dev",
			Owner:     models.Owner{Username: "alice"},
			Records: models.RecordSet{
				CNAME:         "alice.github.io",
				AcmeChallenge: "token-123456",
			},
			TTL: 300,
		},
		{
			Subdomain: "demo",
			Zone:      "be-a.dev",
			Owner:     models.Owner{Username: "demo"},
			Records: models.RecordSet{
				A:    []string{"185.12.34.56"},
				AAAA: []string{"2a00:1450:4001:828::200e"},
				TXT:  []string{"v=spf1 ..."},
			},
			TTL: 600,
		},
		{
			Subdomain: "sub",
			Zone:      "be-a.dev",
			Owner:     models.Owner{Username: "subuser"},
			Records: models.RecordSet{
				NS: []string{"ns1.he.net", "ns2.he.net"},
			},
			TTL: 86400,
		},
	}

	zoneText, err := comp.GenerateZone("be-a.dev", configs)
	if err != nil {
		t.Fatalf("failed to generate zone: %v", err)
	}

	// Verify zone text
	if !strings.Contains(zoneText, "SOA") {
		t.Errorf("zone text missing SOA record")
	}
	if !strings.Contains(zoneText, "ns1.be-a.dev.") {
		t.Errorf("zone text missing primary NS record")
	}
	if !strings.Contains(zoneText, "alice.be-a.dev.	300	IN	CNAME	alice.github.io.") {
		t.Errorf("zone text missing alice CNAME record with trailing dot, got:\n%s", zoneText)
	}
	if !strings.Contains(zoneText, "_acme-challenge.alice.be-a.dev.	60	IN	TXT	\"token-123456\"") {
		t.Errorf("zone text missing _acme-challenge TXT record, got:\n%s", zoneText)
	}
	if !strings.Contains(zoneText, "_acme-challenge.be-a.dev.	300	IN	CNAME	_acme-challenge.be-a-dev.d3vo.ru.") {
		t.Errorf("zone text missing delegated apex ACME challenge, got:\n%s", zoneText)
	}

	otherZone, err := comp.GenerateZone("example.dev", nil)
	if err != nil {
		t.Fatalf("failed to generate unrelated zone: %v", err)
	}
	if strings.Contains(otherZone, "_acme-challenge.be-a.dev.") {
		t.Errorf("be-a.dev ACME delegation leaked into unrelated zone:\n%s", otherZone)
	}

	// Verify using miekg/dns parser
	if err := comp.VerifyZone("be-a.dev", zoneText); err != nil {
		t.Fatalf("zone verification failed: %v", err)
	}
}

func TestCompileDirectory(t *testing.T) {
	v, err := validator.NewValidator(
		filepath.Join("..", "..", "config", "blacklist.json"),
		filepath.Join("..", "..", "config", "reserved.json"),
	)
	if err != nil {
		t.Fatalf("failed to init validator: %v", err)
	}

	comp := NewCompiler(v)
	tmpOut := t.TempDir()

	results, err := comp.CompileDirectory(filepath.Join("..", "..", "domains"), tmpOut)
	if err != nil {
		t.Fatalf("failed to compile directory: %v", err)
	}

	if len(results) == 0 {
		t.Errorf("expected at least 1 zone compiled, got 0")
	}

	if count, ok := results["be-a.dev"]; !ok || count < 2 {
		t.Errorf("expected be-a.dev to have at least 2 domains, got %d", count)
	}
}
