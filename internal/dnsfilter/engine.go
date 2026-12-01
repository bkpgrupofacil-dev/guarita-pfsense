package dnsfilter

// STUB: implementação provisória que mantém o pacote compilando enquanto o
// motor de verdade é escrito. Tudo aqui deve ser substituído. Ver
// docs/FASE2-DESIGN.md, seção "Semântica de decisão".

import (
	"context"
	"net/netip"
	"sync"

	"github.com/grupofacil/guarita/internal/config"
)

type engine struct {
	mu     sync.RWMutex
	cfg    config.DNSConfig
	groups []config.Group
	lookup Lookup
	logf   func(string, ...any)
}

func newEngine(cfg config.DNSConfig, groups []config.Group, lookup Lookup, logf func(string, ...any)) (*engine, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &engine{cfg: cfg, groups: groups, lookup: lookup, logf: logf}, nil
}

func (e *engine) reload(cfg config.DNSConfig, groups []config.Group) error {
	e.mu.Lock()
	e.cfg = cfg
	e.groups = groups
	e.mu.Unlock()
	return nil
}

func (e *engine) decide(client netip.Addr, qname string, qtype uint16) Decision {
	return Decision{Action: ActionPass, Reason: "stub"}
}

func (e *engine) status() Status {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return Status{AppsFile: e.cfg.AppsFile}
}

func (e *engine) updateLists(ctx context.Context, force bool) error { return nil }

func (e *engine) apps() []App { return nil }

func (e *engine) close() {}
