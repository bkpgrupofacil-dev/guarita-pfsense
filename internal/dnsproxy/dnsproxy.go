// Package dnsproxy é o servidor DNS que fica entre as estações e o Unbound.
// Para cada consulta ele pergunta ao Decider o que fazer e então encaminha,
// bloqueia ou reescreve a resposta.
//
// Este arquivo é o CONTRATO do pacote (tipos e assinaturas). A implementação
// está nos demais arquivos. Ver docs/FASE2-DESIGN.md.
package dnsproxy

import (
	"context"
	"net/netip"
	"time"

	"github.com/grupofacil/guarita/internal/dnsfilter"
)

// Decider é implementado por *dnsfilter.Engine.
type Decider interface {
	Decide(client netip.Addr, qname string, qtype uint16) dnsfilter.Decision
}

// Config do servidor. Derivada de config.DNSConfig pelo cmd/guaritad.
type Config struct {
	Listen     []string      // ex.: 127.0.0.1:5300, [::1]:5300 (UDP e TCP em cada um)
	Upstream   string        // ex.: 127.0.0.1:53
	Timeout    time.Duration // espera máxima pelo upstream
	BlockMode  string        // "nxdomain" | "zero" | "ip"
	BlockIP    netip.Addr    // usado em BlockMode == "ip"
	LogFile    string        // "" desliga o log em arquivo
	LogAllowed bool          // registra também as consultas permitidas
}

// Event é um registro de decisão, guardado num anel para a GUI e escrito no
// LogFile.
type Event struct {
	Time   time.Time `json:"time"`
	Client string    `json:"client"`
	User   string    `json:"user,omitempty"`
	Group  string    `json:"group,omitempty"`
	QName  string    `json:"qname"`
	QType  string    `json:"qtype"`
	Action string    `json:"action"` // "pass" | "block" | "rewrite"
	Reason string    `json:"reason"`
	Target string    `json:"target,omitempty"`
}

// Stats são os contadores desde o início.
type Stats struct {
	StartedAt      time.Time `json:"started_at"`
	Listen         []string  `json:"listen"`
	Queries        uint64    `json:"queries"`
	Passed         uint64    `json:"passed"`
	Blocked        uint64    `json:"blocked"`
	Rewritten      uint64    `json:"rewritten"`
	UpstreamErrors uint64    `json:"upstream_errors"`
	Malformed      uint64    `json:"malformed"`
}

// Server é o proxy. Criar com New, subir com Start, parar com Stop.
type Server struct {
	impl *server // definido em server.go
}

// New valida a configuração e prepara o servidor, sem escutar ainda.
func New(cfg Config, d Decider, logf func(string, ...any)) (*Server, error) {
	impl, err := newServer(cfg, d, logf)
	if err != nil {
		return nil, err
	}
	return &Server{impl: impl}, nil
}

// Start abre UDP e TCP em cada endereço de Listen. Se qualquer um falhar,
// fecha os que abriu e devolve o erro: ou o filtro sobe inteiro ou não sobe.
func (s *Server) Start() error { return s.impl.start() }

// Stop encerra os servidores, esperando as consultas em curso até ctx expirar.
func (s *Server) Stop(ctx context.Context) error { return s.impl.stop(ctx) }

// Stats devolve os contadores.
func (s *Server) Stats() Stats { return s.impl.stats() }

// Recent devolve os últimos n eventos (mais recente primeiro).
func (s *Server) Recent(n int) []Event { return s.impl.recent(n) }
