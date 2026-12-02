// Package config carrega a configuração do guaritad a partir de um arquivo JSON
// gravado pela interface do pfSense (guarita.inc). O daemon nunca edita este
// arquivo; ele apenas o lê e recarrega quando recebe SIGHUP.
package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
)

// DefaultPath é o caminho padrão do arquivo de configuração no pfSense.
const DefaultPath = "/usr/local/pkg/guarita/guarita.json"

// Config é a configuração completa do daemon.
type Config struct {
	// ListenAgent é o endereço TCP onde a API dos agentes do AD escuta
	// (ex.: "0.0.0.0:8923"). O pfSense deve ter uma regra de firewall
	// permitindo apenas os IPs dos controladores de domínio.
	ListenAgent string `json:"listen_agent"`

	// ListenLocal é o socket unix da API local usada pela GUI em PHP.
	ListenLocal string `json:"listen_local"`

	// AgentSecret é o segredo compartilhado (HMAC-SHA256) entre o daemon e os
	// agentes dos DCs. Toda requisição de agente é assinada com ele.
	AgentSecret string `json:"agent_secret"`

	// SessionTTL é por quanto tempo uma associação usuário<->IP vale sem um novo
	// evento de logon. Expirada, o IP sai das tabelas de grupo.
	SessionTTL Duration `json:"session_ttl"`

	// GroupRefresh é o intervalo para reconsultar os grupos de um usuário no AD.
	GroupRefresh Duration `json:"group_refresh"`

	// StatePath é onde o daemon persiste as sessões ativas (sobrevive a reboot).
	StatePath string `json:"state_path"`

	// TableDir é o diretório dos arquivos de tabela pf (um por grupo).
	TableDir string `json:"table_dir"`

	// RulesFile é o arquivo que o pfSense reescreve a cada recarga de filtro
	// (normalmente /tmp/rules.debug). O daemon observa a data de modificação
	// dele para saber que precisa repor o conteúdo das tabelas: um alias com
	// lista vazia faz o pfSense agendar "pfctl -T flush" após cada recarga.
	// Vazio desliga a observação.
	RulesFile string `json:"rules_file"`

	// ReapplyInterval é o intervalo da reaplicação periódica das tabelas, como
	// rede de segurança para qualquer coisa que as esvazie sem passar pelo
	// arquivo de regras. Zero desliga.
	ReapplyInterval Duration `json:"reapply_interval"`

	// DefaultGroup é o nome lógico do grupo aplicado a IPs sem usuário
	// identificado (ex.: "nao_autenticado"). Pode ficar vazio.
	DefaultGroup string `json:"default_group"`

	// LDAP é a configuração de consulta de grupos no Active Directory.
	LDAP LDAP `json:"ldap"`

	// Groups é a lista de grupos lógicos e o mapeamento para grupos do AD.
	Groups []Group `json:"groups"`

	// LogFacility é a facility de syslog (ex.: "local4") para os logs por usuário.
	// O que faz os registros caírem em /var/log/guarita.log no pfSense é a TAG
	// do processo ("guaritad"), que o pfSense usa como filtro de programa; a
	// facility só precisa não colidir com outro destino.
	LogFacility string `json:"log_facility"`

	// Debug habilita log detalhado.
	Debug bool `json:"debug"`

	// DNS é o filtro DNS por grupo (fase 2). Ver docs/FASE2-DESIGN.md.
	DNS DNSConfig `json:"dns"`
}

// DNSConfig configura o proxy DNS que decide, por grupo do usuário, o que cada
// consulta recebe: resposta normal (encaminhada ao Unbound), bloqueio ou
// reescrita (modo restrito do YouTube, SafeSearch).
//
// O proxy escuta só em endereços de loopback; o tráfego chega a ele por uma
// regra rdr que o pacote injeta no ruleset do pf. Assim ele nunca fica exposto
// a outra interface, e desligar o filtro é só tirar a regra.
type DNSConfig struct {
	// Enabled liga o proxy. Desligado, nada do resto é usado.
	Enabled bool `json:"enabled"`

	// Listen são os endereços de escuta. Padrão: 127.0.0.1:5300 e [::1]:5300.
	Listen []string `json:"listen"`

	// Upstream é o resolvedor para onde as consultas permitidas vão.
	// Padrão 127.0.0.1:53, o Unbound do próprio pfSense.
	Upstream string `json:"upstream"`

	// UpstreamTimeout é o tempo máximo de espera pelo upstream. Padrão 3s.
	UpstreamTimeout Duration `json:"upstream_timeout"`

	// BlockMode é a resposta dada a um nome bloqueado:
	//   "nxdomain" (padrão) — NXDOMAIN;
	//   "zero"              — A 0.0.0.0 / AAAA ::;
	//   "ip"                — A BlockIP (AAAA vazio).
	BlockMode string `json:"block_mode"`

	// BlockIP é o endereço devolvido em block_mode=ip.
	BlockIP string `json:"block_ip"`

	// LogFile recebe uma linha por bloqueio/reescrita (e por consulta
	// permitida, se LogAllowed). Padrão /var/log/guarita-dns.log; vazio desliga.
	LogFile string `json:"log_file"`

	// LogAllowed registra também as consultas permitidas. Gera muito volume.
	LogAllowed bool `json:"log_allowed"`

	// ListsDir guarda as listas baixadas por URL. Padrão /var/db/guarita/lists.
	ListsDir string `json:"lists_dir"`

	// AppsFile é o catálogo de aplicações embutido (apps.json).
	// Padrão /usr/local/share/pfSense-pkg-Guarita/lists/apps.json.
	AppsFile string `json:"apps_file"`

	// LogRetentionDays apaga arquivos de log rotacionados mais velhos que isto.
	// Padrão 30. O log tem usuário + domínios consultados: é dado pessoal.
	LogRetentionDays int `json:"log_retention_days"`

	// Anchor é o anchor do pf onde o daemon carrega as regras rdr, só depois
	// de estar escutando e com o upstream respondendo. O pacote emite
	// `rdr-anchor "guarita/*"` no ruleset; o daemon preenche e esvazia este
	// anchor com pfctl. Padrão "guarita/dns".
	Anchor string `json:"anchor"`

	// RdrRules são as linhas de regra rdr/no-rdr que o daemon carrega no
	// Anchor, já prontas (geradas pelo PHP, que conhece interfaces e
	// exceções). Devem referenciar só endereços literais e "(self)": macros
	// `$alias` do ruleset principal não existem dentro do anchor.
	RdrRules []string `json:"rdr_rules"`

	// BypassSources são redes/IPs cujas consultas sempre passam sem filtro
	// (controladores de domínio, servidores). Redundante com o `no rdr` por
	// origem; fica como segunda barreira.
	BypassSources []string `json:"bypass_sources"`

	// UnknownScope são as redes em que a política "_unknown" vale. IPs sem
	// sessão fora delas passam sem filtro (reason "unknown:out-of-scope").
	// Vazio = a política "_unknown" não se aplica a ninguém.
	UnknownScope []string `json:"unknown_scope"`

	// ProtectedZones nunca são bloqueadas nem reescritas, para nenhuma
	// política: zona do AD, domínio do firewall, Domain Overrides do Unbound,
	// in-addr.arpa, ip6.arpa, local, localhost, home.arpa.
	ProtectedZones []string `json:"protected_zones"`

	// HTTPProxy é o proxy de saída do pfSense (System > Advanced > Misc), se
	// houver, usado só para baixar listas. Formato URL (http://user:pw@host:port).
	HTTPProxy string `json:"http_proxy"`

	// Policies são as políticas, uma por grupo (ou "_unknown").
	Policies []DNSPolicy `json:"policies"`

	// Lists são as listas de domínios definidas pelo administrador.
	Lists []DNSList `json:"lists"`

	// Problems são os defeitos encontrados na seção dns ao carregar: entradas
	// inválidas são DESCARTADAS e descritas aqui, nunca derrubam o daemon. A
	// fase 1 (identidade e tabelas) não pode morrer por erro no filtro DNS.
	Problems []string `json:"-"`
}

// DNSPolicy é o que vale para os IPs de um grupo. Group pode ser o Table de um
// grupo configurado ou "_unknown", que se aplica a IPs sem sessão (sem usuário
// identificado). Um IP com sessão em grupo sem política é tratado como
// permitido (encaminhado sem filtro).
type DNSPolicy struct {
	Group        string   `json:"group"`
	Name         string   `json:"name"`
	Apps         []string `json:"apps"`          // ids do apps.json a bloquear
	Lists        []string `json:"lists"`         // nomes de DNSList a bloquear
	BlockDomains []string `json:"block_domains"` // domínios avulsos a bloquear
	AllowDomains []string `json:"allow_domains"` // exceções: nunca bloqueados
	YouTubeMode  string   `json:"youtube_mode"`  // "off" | "moderate" | "strict"
	SafeSearch   bool     `json:"safesearch"`    // Google, Bing e DuckDuckGo
}

// DNSList é uma lista de domínios: baixada de uma URL ou escrita à mão.
type DNSList struct {
	Name        string   `json:"name"`         // ^[a-zA-Z0-9_]{1,32}$
	Type        string   `json:"type"`         // "url" | "domains"
	URL         string   `json:"url"`          // type=url
	Format      string   `json:"format"`       // "auto" (padrão) | "hosts" | "domains" | "adblock"
	UpdateHours int      `json:"update_hours"` // type=url; padrão 24
	Domains     []string `json:"domains"`      // type=domains

	// AllowInsecure permite URL http:// (sem TLS) para esta lista. Padrão
	// false: quem controla a lista controla o que o grupo não resolve.
	AllowInsecure bool `json:"allow_insecure"`
}

// DNSPolicyUnknown é o valor de DNSPolicy.Group para IPs sem sessão.
const DNSPolicyUnknown = "_unknown"

// LDAP descreve como consultar os grupos de um usuário no AD.
type LDAP struct {
	Host      string   `json:"host"`       // ex.: dc01.empresa.local
	Port      int      `json:"port"`       // 389 ou 636
	TLSMode   string   `json:"tls_mode"`   // "none", "starttls", "ssl"
	CACert    string   `json:"ca_cert"`    // PEM da CA, opcional
	BindDN    string   `json:"bind_dn"`    // ex.: CONEXTI\\svc_guarita ou DN completo
	BindPw    string   `json:"bind_pw"`    //
	BaseDN    string   `json:"base_dn"`    // ex.: DC=empresa,DC=local
	UserAttr  string   `json:"user_attr"`  // normalmente sAMAccountName
	GroupAttr string   `json:"group_attr"` // normalmente memberOf
	Nested    bool     `json:"nested"`     // seguir grupos aninhados (LDAP_MATCHING_RULE_IN_CHAIN)
	Timeout   Duration `json:"timeout"`
}

// Group é um grupo lógico do Guarita. Cada grupo vira uma tabela pf chamada
// "guarita_<Table>". As regras de firewall do pfSense referenciam essa tabela
// por um alias de mesmo nome.
type Group struct {
	// Name é o nome amigável exibido na GUI.
	Name string `json:"name"`

	// Table é o identificador curto usado no nome da tabela pf e do alias.
	// Precisa casar com ^[a-zA-Z0-9_]{1,24}$.
	Table string `json:"table"`

	// ADGroups são os nomes (CN) dos grupos do AD que colocam o usuário neste
	// grupo lógico. A comparação é case-insensitive.
	ADGroups []string `json:"ad_groups"`

	// Priority: quando um usuário cai em vários grupos, o de menor número vence
	// (é o único em que o IP entra). 0 = maior prioridade.
	Priority int `json:"priority"`
}

// Duration é um time.Duration que aceita JSON tanto numérico (segundos) quanto
// string ("4h", "10m").
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == `""` {
		return nil
	}
	if s[0] == '"' {
		dur, err := time.ParseDuration(strings.Trim(s, `"`))
		if err != nil {
			return err
		}
		*d = Duration(dur)
		return nil
	}
	// número = segundos
	var secs float64
	if err := json.Unmarshal(b, &secs); err != nil {
		return err
	}
	*d = Duration(time.Duration(secs * float64(time.Second)))
	return nil
}

// Load lê e valida a configuração.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("json inválido em %s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.ListenAgent == "" {
		c.ListenAgent = "0.0.0.0:8923"
	}
	if c.ListenLocal == "" {
		c.ListenLocal = "/var/run/guarita.sock"
	}
	if c.SessionTTL == 0 {
		c.SessionTTL = Duration(4 * time.Hour)
	}
	if c.GroupRefresh == 0 {
		c.GroupRefresh = Duration(30 * time.Minute)
	}
	if c.StatePath == "" {
		c.StatePath = "/var/db/guarita/sessions.json"
	}
	if c.TableDir == "" {
		c.TableDir = "/var/db/guarita/tables"
	}
	if c.RulesFile == "" {
		c.RulesFile = "/tmp/rules.debug"
	}
	if c.ReapplyInterval == 0 {
		c.ReapplyInterval = Duration(60 * time.Second)
	}
	if c.LogFacility == "" {
		// local4 nao e roteada para nenhum outro log pelo pfSense; local5 vai
		// para o nginx.log e local3 para o vpn.log.
		c.LogFacility = "local4"
	}
	if c.LDAP.UserAttr == "" {
		c.LDAP.UserAttr = "sAMAccountName"
	}
	if c.LDAP.GroupAttr == "" {
		c.LDAP.GroupAttr = "memberOf"
	}
	if c.LDAP.Timeout == 0 {
		c.LDAP.Timeout = Duration(10 * time.Second)
	}
	if c.LDAP.Port == 0 {
		switch c.LDAP.TLSMode {
		case "ssl":
			c.LDAP.Port = 636
		default:
			c.LDAP.Port = 389
		}
	}
	c.DNS.applyDefaults()
}

func (d *DNSConfig) applyDefaults() {
	if len(d.Listen) == 0 {
		// Só IPv4. Um rdr para ::1 vindo de interface não-loopback é descartado
		// pelo kernel do FreeBSD na checagem de escopo (in6_setscope), então o
		// redirecionamento IPv6 não existe nesta fase. Ver docs/FASE2-DESIGN.md.
		d.Listen = []string{"127.0.0.1:5300"}
	}
	if d.Upstream == "" {
		d.Upstream = "127.0.0.1:53"
	}
	if d.UpstreamTimeout == 0 {
		d.UpstreamTimeout = Duration(3 * time.Second)
	}
	if d.BlockMode == "" {
		d.BlockMode = "nxdomain"
	}
	if d.LogFile == "" {
		d.LogFile = "/var/log/guarita-dns.log"
	}
	if d.ListsDir == "" {
		d.ListsDir = "/var/db/guarita/lists"
	}
	if d.AppsFile == "" {
		d.AppsFile = "/usr/local/share/pfSense-pkg-Guarita/lists/apps.json"
	}
	if d.LogRetentionDays <= 0 {
		d.LogRetentionDays = 30
	}
	if d.Anchor == "" {
		d.Anchor = "guarita/dns"
	}
	for i := range d.Policies {
		if d.Policies[i].YouTubeMode == "" {
			d.Policies[i].YouTubeMode = "off"
		}
	}
	for i := range d.Lists {
		if d.Lists[i].Format == "" {
			d.Lists[i].Format = "auto"
		}
		if d.Lists[i].Type == "" {
			if d.Lists[i].URL != "" {
				d.Lists[i].Type = "url"
			} else {
				d.Lists[i].Type = "domains"
			}
		}
		if d.Lists[i].UpdateHours <= 0 {
			d.Lists[i].UpdateHours = 24
		}
	}
}

// Sanitize confere a seção dns e devolve os problemas encontrados. Entradas
// inválidas são DESCARTADAS (política, lista, regra rdr), não derrubam a
// carga: um erro de configuração do filtro DNS nunca pode impedir o daemon de
// subir, porque sem ele as tabelas da fase 1 ficam vazias e as regras de
// firewall por usuário param de casar. Se o essencial (listen/upstream) estiver
// inválido, o filtro é desligado (Enabled=false) e o motivo vai para Problems.
func (d *DNSConfig) Sanitize(groups []Group) []string {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	switch d.BlockMode {
	case "nxdomain", "zero", "ip":
	default:
		add("dns.block_mode %q inválido; usando nxdomain", d.BlockMode)
		d.BlockMode = "nxdomain"
	}
	if d.BlockMode == "ip" {
		ip, err := netip.ParseAddr(d.BlockIP)
		if err != nil || !ip.Is4() || ip.Is4In6() {
			add("dns.block_ip %q precisa ser um IPv4; usando nxdomain", d.BlockIP)
			d.BlockMode = "nxdomain"
		}
	}
	if d.Enabled {
		if _, err := netip.ParseAddrPort(d.Upstream); err != nil {
			add("dns.upstream %q inválido (use ip:porta): filtro DNS desligado", d.Upstream)
			d.Enabled = false
		}
		for _, l := range d.Listen {
			if _, err := netip.ParseAddrPort(l); err != nil {
				add("dns.listen %q inválido (use ip:porta): filtro DNS desligado", l)
				d.Enabled = false
			}
		}
	}

	// Listas: nome válido e único; URL com esquema aceito.
	seenList := map[string]bool{}
	var lists []DNSList
	for i, l := range d.Lists {
		switch {
		case !validListName(l.Name):
			add("dns.lists[%d]: nome %q inválido (a-z, A-Z, 0-9, _, até 32); lista descartada", i, l.Name)
			continue
		case seenList[strings.ToLower(l.Name)]:
			add("dns.lists[%d]: nome %q duplicado; lista descartada", i, l.Name)
			continue
		}
		switch l.Type {
		case "url":
			if strings.HasPrefix(l.URL, "https://") {
			} else if strings.HasPrefix(l.URL, "http://") && l.AllowInsecure {
			} else {
				add("dns.lists[%d] (%s): url %q precisa ser https:// (ou http:// com allow_insecure); lista descartada", i, l.Name, l.URL)
				continue
			}
		case "domains":
		default:
			add("dns.lists[%d] (%s): type %q inválido; lista descartada", i, l.Name, l.Type)
			continue
		}
		switch l.Format {
		case "auto", "hosts", "domains", "adblock":
		default:
			add("dns.lists[%d] (%s): format %q inválido; usando auto", i, l.Name, l.Format)
			l.Format = "auto"
		}
		seenList[strings.ToLower(l.Name)] = true
		lists = append(lists, l)
	}
	d.Lists = lists

	// Políticas: grupo existente (ou _unknown), uma por grupo, listas existentes.
	known := map[string]bool{DNSPolicyUnknown: true}
	for _, g := range groups {
		known[g.Table] = true
	}
	seenPolicy := map[string]bool{}
	var policies []DNSPolicy
	for i, p := range d.Policies {
		if !known[p.Group] {
			add("dns.policies[%d]: grupo %q não existe; política descartada", i, p.Group)
			continue
		}
		if seenPolicy[p.Group] {
			add("dns.policies[%d]: já existe política para o grupo %q; esta foi descartada", i, p.Group)
			continue
		}
		switch p.YouTubeMode {
		case "off", "moderate", "strict":
		default:
			add("dns.policies[%d] (%s): youtube_mode %q inválido; usando off", i, p.Group, p.YouTubeMode)
			p.YouTubeMode = "off"
		}
		var okLists []string
		for _, name := range p.Lists {
			if !seenList[strings.ToLower(name)] {
				add("dns.policies[%d] (%s): lista %q não existe; ignorada nesta política", i, p.Group, name)
				continue
			}
			okLists = append(okLists, name)
		}
		p.Lists = okLists
		seenPolicy[p.Group] = true
		policies = append(policies, p)
	}
	d.Policies = policies

	// Redes de bypass e de escopo: só CIDRs/IPs válidos.
	d.BypassSources = keepValidPrefixes(d.BypassSources, "dns.bypass_sources", add)
	d.UnknownScope = keepValidPrefixes(d.UnknownScope, "dns.unknown_scope", add)

	// Regras rdr: uma por linha, sem macros do ruleset principal.
	var rules []string
	for i, r := range d.RdrRules {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if strings.ContainsAny(r, "\n\r") {
			add("dns.rdr_rules[%d]: regra com quebra de linha descartada", i)
			continue
		}
		if strings.Contains(r, "$") {
			add("dns.rdr_rules[%d]: macro $ não existe dentro do anchor; regra descartada: %s", i, r)
			continue
		}
		rules = append(rules, r)
	}
	d.RdrRules = rules

	return problems
}

// keepValidPrefixes filtra uma lista de IPs/CIDRs, descartando os inválidos.
func keepValidPrefixes(in []string, field string, add func(string, ...any)) []string {
	var out []string
	for i, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, netip.PrefixFrom(ip, ip.BitLen()).String())
				continue
			}
		} else if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked().String())
			continue
		}
		add("%s[%d]: %q não é IP nem rede; descartado", field, i, s)
	}
	return out
}

func validListName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func (c *Config) validate() error {
	if len(c.AgentSecret) < 16 {
		return fmt.Errorf("agent_secret ausente ou curto demais (mínimo 16 caracteres)")
	}
	seen := map[string]bool{}
	for i, g := range c.Groups {
		if !validTableName(g.Table) {
			return fmt.Errorf("grupo %d: table %q inválido (use a-z, A-Z, 0-9, _, até 24 caracteres)", i, g.Table)
		}
		if seen[strings.ToLower(g.Table)] {
			return fmt.Errorf("grupo %d: table %q duplicado", i, g.Table)
		}
		seen[strings.ToLower(g.Table)] = true
	}
	// A seção dns não pode derrubar a carga: problemas viram avisos.
	c.DNS.Problems = c.DNS.Sanitize(c.Groups)
	return nil
}

func validTableName(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

// PfTableName devolve o nome da tabela pf de um grupo lógico.
func PfTableName(table string) string { return "guarita_" + table }
