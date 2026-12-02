package config

import (
	"strings"
	"testing"
)

// A seção dns nunca pode derrubar a carga: um erro no filtro DNS impediria o
// daemon de subir no boot e, sem ele, as tabelas da fase 1 ficam vazias e as
// regras de firewall por usuário param de casar.
func TestDNSNeverBreaksLoad(t *testing.T) {
	p := write(t, `{"agent_secret":"segredo-bem-longo-aqui",
	  "groups":[{"name":"R","table":"restrito"}],
	  "dns":{"enabled":true,"upstream":"nao-e-ip-porta",
	    "policies":[{"group":"inexistente"},{"group":"restrito"},{"group":"restrito"}],
	    "lists":[{"name":"ok","type":"url","url":"http://x/y"},{"name":"com espaco","type":"domains"}],
	    "rdr_rules":["rdr pass on em1 inet proto { tcp udp } from any to (self) port 53 -> 127.0.0.1 port 5300",
	                 "no rdr on em1 from $dcs to any port 53"]}}`)
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load não pode falhar por causa da seção dns: %v", err)
	}
	d := c.DNS
	if d.Enabled {
		t.Error("upstream inválido deveria desligar o filtro")
	}
	if len(d.Policies) != 1 || d.Policies[0].Group != "restrito" {
		t.Errorf("deveria sobrar só a primeira política de 'restrito': %+v", d.Policies)
	}
	if len(d.Lists) != 0 {
		t.Errorf("lista http sem allow_insecure e nome inválido deveriam ser descartadas: %+v", d.Lists)
	}
	if len(d.RdrRules) != 1 || strings.Contains(d.RdrRules[0], "$") {
		t.Errorf("regra com macro $ deveria ser descartada: %v", d.RdrRules)
	}
	if len(d.Problems) < 5 {
		t.Errorf("esperava pelo menos 5 problemas descritos, veio %d: %v", len(d.Problems), d.Problems)
	}
	for _, want := range []string{"upstream", "inexistente", "já existe", "https://", "nome", "macro"} {
		found := false
		for _, pr := range d.Problems {
			if strings.Contains(pr, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("nenhum problema menciona %q: %v", want, d.Problems)
		}
	}
}

func TestDNSDefaultsAndBlockIP(t *testing.T) {
	p := write(t, `{"agent_secret":"segredo-bem-longo-aqui",
	  "dns":{"enabled":true,"block_mode":"ip","block_ip":"2001:db8::1"}}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	d := c.DNS
	if d.BlockMode != "nxdomain" {
		t.Errorf("block_ip IPv6 deveria cair para nxdomain, ficou %q", d.BlockMode)
	}
	if len(d.Listen) != 1 || d.Listen[0] != "127.0.0.1:5300" {
		t.Errorf("listen padrão deve ser só IPv4 (rdr para ::1 é descartado pelo kernel): %v", d.Listen)
	}
	if d.Anchor != "guarita/dns" || d.LogRetentionDays != 30 || d.Upstream != "127.0.0.1:53" {
		t.Errorf("defaults errados: anchor=%q retencao=%d upstream=%q", d.Anchor, d.LogRetentionDays, d.Upstream)
	}
	if !d.Enabled {
		t.Error("com listen/upstream válidos o filtro deve continuar habilitado")
	}
}

func TestDNSPrefixesAndInsecureList(t *testing.T) {
	p := write(t, `{"agent_secret":"segredo-bem-longo-aqui",
	  "dns":{"bypass_sources":["10.0.0.5","10.0.1.0/24","lixo"],
	    "unknown_scope":["192.168.1.0/24"],
	    "lists":[{"name":"ins","type":"url","url":"http://x/y","allow_insecure":true}]}}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	d := c.DNS
	if len(d.BypassSources) != 2 || d.BypassSources[0] != "10.0.0.5/32" || d.BypassSources[1] != "10.0.1.0/24" {
		t.Errorf("bypass_sources normalizado errado: %v", d.BypassSources)
	}
	if len(d.Lists) != 1 {
		t.Errorf("http com allow_insecure deveria ser aceito: %+v (%v)", d.Lists, d.Problems)
	}
	if len(d.Problems) != 1 || !strings.Contains(d.Problems[0], "lixo") {
		t.Errorf("esperava um problema sobre 'lixo': %v", d.Problems)
	}
}
