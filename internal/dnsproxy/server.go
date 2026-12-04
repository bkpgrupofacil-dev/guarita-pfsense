package dnsproxy

// STUB: implementação provisória que mantém o pacote compilando enquanto o
// servidor de verdade é escrito. Tudo aqui deve ser substituído. Ver
// docs/FASE2-DESIGN.md, seção "Protocolo DNS".

import (
	"context"
	"fmt"
	"time"
)

type server struct {
	cfg  Config
	d    Decider
	logf func(string, ...any)
}

func newServer(cfg Config, d Decider, logf func(string, ...any)) (*server, error) {
	if d == nil {
		return nil, fmt.Errorf("dnsproxy: Decider nulo")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &server{cfg: cfg, d: d, logf: logf}, nil
}

func (s *server) start() error { return fmt.Errorf("dnsproxy: ainda não implementado") }

func (s *server) stop(ctx context.Context) error { return nil }

func (s *server) stats() Stats { return Stats{StartedAt: time.Time{}, Listen: s.cfg.Listen} }

func (s *server) recent(n int) []Event { return nil }
