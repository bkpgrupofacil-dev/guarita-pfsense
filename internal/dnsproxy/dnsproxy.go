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

	// LogRetentionDays apaga os arquivos de log rotacionados (.1 a .3) mais
	// velhos que isto, em dias. O log tem usuário + domínios consultados, por
	// isso não pode ficar para sempre. 0 = padrão (30). [acrescentado pelo
	// agente B; registrado no final do desenho]
	LogRetentionDays int

	// Anchor é o anchor do pf que recebe as regras rdr quando o proxy está
	// pronto (escutando E com o upstream respondendo à sondagem) e é esvaziado
	// quando ele não está. nil = não gerencia anchor (testes, ou rdr_rules
	// vazio). [acrescentado pelo agente B; registrado no final do desenho]
	Anchor *Anchor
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

	// Dropped conta as consultas recusadas (REFUSED) por haver mais de 4096
	// em voo: o proxy prefere recusar a acumular memória sem limite.
	Dropped uint64 `json:"dropped"`
	// Refused conta as consultas com RD=0 vindas de fora do loopback, recusadas
	// para o proxy não virar porta de cache snooping do Unbound para a LAN.
	Refused uint64 `json:"refused"`
	// LastUpstreamErrorAt é o instante do último erro de upstream (SERVFAIL
	// devolvido ao cliente). Zero = nunca.
	LastUpstreamErrorAt time.Time `json:"last_upstream_error_at"`
	// Ready diz se o upstream respondeu à última sondagem: só então as regras
	// rdr ficam no anchor.
	Ready bool `json:"ready"`
	// Anchored diz se a última operação no anchor foi um Load com sucesso (as
	// regras rdr estão carregadas). [acrescentado pelo agente B]
	Anchored bool `json:"anchored"`
	// Error é o motivo de o filtro não estar ativo: upstream sem resposta ou
	// falha do pfctl no anchor. Vazio quando tudo está bem. [agente B]
	Error string `json:"error,omitempty"`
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

// Reconcile confere o anchor do pf com o estado do proxy: se o proxy está
// pronto e as regras não estão carregadas, carrega; se não está pronto e
// estão, esvazia. O daemon chama a cada 30 s e quando /tmp/rules.debug muda.
// Sem Anchor configurado não faz nada. [acrescentado pelo agente B;
// registrado no final do desenho]
func (s *Server) Reconcile() { s.impl.reconcile() }
