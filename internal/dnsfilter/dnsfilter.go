// Package dnsfilter decide o que cada consulta DNS recebe, conforme o grupo do
// usuário que está no IP de origem: resposta normal, bloqueio ou reescrita.
//
// Este arquivo é o CONTRATO do pacote (tipos e assinaturas). A implementação
// está nos demais arquivos. Quem usa o pacote (dnsproxy, cmd/guaritad) só
// depende do que está aqui. Ver docs/FASE2-DESIGN.md.
package dnsfilter

import (
	"context"
	"net/netip"
	"time"

	"github.com/grupofacil/guarita/internal/config"
)

// Action é o que fazer com a consulta.
type Action int

const (
	// ActionPass encaminha ao upstream e devolve a resposta como veio.
	ActionPass Action = iota
	// ActionBlock devolve a resposta de bloqueio configurada (NXDOMAIN, 0.0.0.0 ou IP).
	ActionBlock
	// ActionRewrite resolve Target no lugar do nome pedido e devolve a cadeia
	// CNAME nome -> Target + registros. Usado pelo modo restrito do YouTube e
	// pelo SafeSearch.
	ActionRewrite
)

func (a Action) String() string {
	switch a {
	case ActionPass:
		return "pass"
	case ActionBlock:
		return "block"
	case ActionRewrite:
		return "rewrite"
	}
	return "?"
}

// Decision é o resultado de Decide.
type Decision struct {
	Action Action

	// Target é o nome a resolver no lugar do pedido, quando Action == ActionRewrite.
	Target string

	// Reason explica a decisão, para o log e para a tela de teste. Valores:
	//   "loopback"            consulta do próprio firewall: sempre pass
	//   "no-session"          IP sem usuário e sem política _unknown: pass
	//   "no-policy"           grupo do usuário sem política: pass
	//   "allow:<domínio>"     casou numa exceção (AllowDomains)
	//   "youtube:<modo>"      reescrita do modo restrito do YouTube
	//   "safesearch:<motor>"  reescrita do SafeSearch (google, bing, duckduckgo)
	//   "app:<id>"            bloqueado por aplicação do apps.json
	//   "list:<nome>"         bloqueado por lista
	//   "domain:<domínio>"    bloqueado por domínio avulso (BlockDomains)
	//   "default"             nenhuma regra casou: pass
	Reason string

	// Policy é o grupo da política aplicada ("_unknown" para IPs sem sessão,
	// "" quando nenhuma política se aplicou).
	Policy string

	// User e Group identificam a sessão do IP, se houver (informativo).
	User  string
	Group string
}

// Lookup devolve o usuário e os grupos (Table) do IP, pela ordem de
// prioridade do grupo (menor número primeiro). found=false se não há sessão.
type Lookup func(ip netip.Addr) (user string, groups []string, found bool)

// ListStatus descreve uma lista carregada.
type ListStatus struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"` // "app" | "url" | "domains"
	Domains    int       `json:"domains"`
	Source     string    `json:"source"` // URL, caminho do arquivo ou "inline"
	UpdatedAt  time.Time `json:"updated_at"`
	NextUpdate time.Time `json:"next_update,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
}

// PolicyStatus descreve uma política carregada.
type PolicyStatus struct {
	Group        string   `json:"group"`
	Name         string   `json:"name"`
	Apps         []string `json:"apps"`
	Lists        []string `json:"lists"`
	BlockDomains int      `json:"block_domains"`
	AllowDomains int      `json:"allow_domains"`
	YouTubeMode  string   `json:"youtube_mode"`
	SafeSearch   bool     `json:"safesearch"`
}

// Status é o resumo exposto na API local.
type Status struct {
	Policies []PolicyStatus `json:"policies"`
	Lists    []ListStatus   `json:"lists"`
	AppsFile string         `json:"apps_file"`
	// AppsError é preenchido se o apps.json não pôde ser lido.
	AppsError string `json:"apps_error,omitempty"`
}

// App é uma aplicação do catálogo apps.json.
type App struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// Engine aplica as políticas. É seguro para uso concorrente: Decide roda a
// cada consulta, Reload e UpdateLists rodam raramente e trocam o estado de
// forma atômica.
type Engine struct {
	impl *engine // definido em engine.go
}

// New carrega apps.json, as listas e as políticas. Listas por URL ainda não
// baixadas ficam vazias até o primeiro UpdateLists; um erro nelas não impede
// a criação do Engine (fica em ListStatus.LastError). Erros de configuração
// (política para grupo inexistente etc.) são devolvidos.
func New(cfg config.DNSConfig, groups []config.Group, lookup Lookup, logf func(string, ...any)) (*Engine, error) {
	impl, err := newEngine(cfg, groups, lookup, logf)
	if err != nil {
		return nil, err
	}
	return &Engine{impl: impl}, nil
}

// Reload troca políticas, listas e grupos sem interromper o Decide.
func (e *Engine) Reload(cfg config.DNSConfig, groups []config.Group) error {
	return e.impl.reload(cfg, groups)
}

// Decide é chamado a cada consulta. qname pode vir com ou sem ponto final e em
// qualquer caixa; qtype é o tipo DNS (dns.TypeA etc.). Nunca entra em pânico:
// qualquer erro interno vira ActionPass, para o DNS da rede não cair por culpa
// do filtro.
func (e *Engine) Decide(client netip.Addr, qname string, qtype uint16) Decision {
	return e.impl.decide(client, qname, qtype)
}

// Status devolve o estado atual para a API local.
func (e *Engine) Status() Status {
	return e.impl.status()
}

// UpdateLists baixa as listas por URL vencidas (todas, se force) e as aplica.
// Devolve o primeiro erro, mas tenta todas.
func (e *Engine) UpdateLists(ctx context.Context, force bool) error {
	return e.impl.updateLists(ctx, force)
}

// Apps devolve o catálogo carregado (para a API local e a GUI).
func (e *Engine) Apps() []App {
	return e.impl.apps()
}

// Close libera recursos.
func (e *Engine) Close() {
	e.impl.close()
}
