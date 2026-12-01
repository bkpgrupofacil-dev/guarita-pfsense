# Fase 2 — Filtro DNS por grupo: desenho

Este documento é o contrato da fase 2. Quem implementa cada parte trabalha a
partir dele; quem revisa confere contra ele. Os tipos e assinaturas Go citados
aqui já existem como stubs compiláveis em `internal/dnsfilter/dnsfilter.go`,
`internal/dnsproxy/dnsproxy.go` e `internal/config/config.go` (`DNSConfig`).

---

## 1. Objetivo

Fazer o pfSense responder consultas DNS **de forma diferente conforme o grupo
do usuário** que está no IP de origem. É isto que permite bloquear YouTube para
o grupo "restrito" e liberar para a "diretoria" — o que o pfBlockerNG não faz,
porque o filtro de DNS dele responde igual para todo mundo.

Entra na fase 2:

- proxy DNS dentro do `guaritad`, na frente do Unbound;
- políticas por grupo: aplicações (YouTube, Netflix, WhatsApp...), listas por
  URL (categorias como adulto/apostas), domínios avulsos, exceções;
- modo restrito do YouTube e SafeSearch (Google, Bing, DuckDuckGo) por grupo,
  em vez de só bloquear;
- fechar as rotas de fuga **por grupo**: QUIC (UDP 443), DNS externo (porta 53
  para fora do firewall), DNS-over-TLS (853) e os provedores de DNS-over-HTTPS
  conhecidos (por lista de domínios);
- redirecionar o DNS das estações para o filtro sem configurar nada nelas;
- telas: Filtro DNS, Políticas, Listas, Bloqueios (com testador);
- log de bloqueios por usuário e contadores.

Não entra (fases seguintes): filtro por SNI no HTTPS, relatórios com retenção,
página de bloqueio HTTPS, 2FA na VPN, captive portal.

---

## 2. Arquitetura

```
estação (10.10.20.50, joao, grupo restrito)
   │  consulta DNS para 10.10.20.5:53 (o pfSense)
   ▼
pf: regra rdr injetada pelo pacote (tipo "nat")
   │  rdr pass on em1 ... to (em1) port 53 -> 127.0.0.1 port 5300
   ▼
guaritad :5300 (internal/dnsproxy)
   │  Decide(10.10.20.50, "www.youtube.com", A)
   │     └─ sessões (fase 1): 10.10.20.50 → joao → [restrito]
   │     └─ política de "restrito": bloquear app youtube
   ├─ BLOCK  → responde NXDOMAIN (ou 0.0.0.0 / IP) e registra
   ├─ REWRITE→ resolve restrict.youtube.com no Unbound e devolve CNAME + A
   └─ PASS   → encaminha ao Unbound 127.0.0.1:53 e devolve como veio
```

Decisões, e por que:

| Alternativa | Por que não |
|---|---|
| Mover o Unbound para outra porta e pôr o proxy na 53 | O próprio firewall resolve nomes em 127.0.0.1:53 (`/etc/resolv.conf`); passaria a depender do proxy. Desligar o filtro exigiria mexer no Unbound e reiniciá-lo. |
| `views` do Unbound (`access-control-view`) | O mapeamento IP→view é só de configuração: cada logon exigiria reescrever `unbound.conf` e recarregar, perdendo o cache. |
| Módulo Python do Unbound | Conflita com o pfBlockerNG em modo Python, que o usuário pode estar usando; acopla o filtro ao interior do Unbound. |
| **Proxy em loopback + `rdr` injetado pelo pacote** (escolhido) | É o que o pacote Squid do pfSense faz para proxy transparente (`rdr pass on $if ... -> 127.0.0.1 port 3128`), então o mecanismo é comprovado. O Unbound fica intocado. O proxy nunca fica exposto fora do loopback. Desligar o filtro é só tirar a regra. |

Falha segura: se o `guaritad` cair, a regra `rdr` continua no ruleset até a
próxima recarga de filtro e o DNS das estações **para**. Por isso:

- o hook só emite o `rdr` se o filtro estiver habilitado **e** o processo
  estiver rodando (`is_process_running('guaritad')`), de modo que a próxima
  recarga de filtro sem o serviço remove o redirecionamento e as estações
  voltam a falar direto com o Unbound (sem filtro, mas com DNS);
- o script rc do serviço chama `/etc/rc.filter_configure` depois de subir e
  depois de parar, para o `rdr` acompanhar o estado do serviço;
- a documentação orienta a instalar o pacote **Service Watchdog** do pfSense
  para reiniciar o `guaritad` se ele morrer.

---

## 3. Configuração do daemon (`guarita.json`, seção `dns`)

Gerada por `guarita_write_config()` em `guarita.inc`. Tipos em
`internal/config/config.go`: `DNSConfig`, `DNSPolicy`, `DNSList`.

```json
"dns": {
  "enabled": true,
  "listen": ["127.0.0.1:5300", "[::1]:5300"],
  "upstream": "127.0.0.1:53",
  "upstream_timeout": "3s",
  "block_mode": "nxdomain",
  "block_ip": "",
  "log_file": "/var/log/guarita-dns.log",
  "log_allowed": false,
  "lists_dir": "/var/db/guarita/lists",
  "apps_file": "/usr/local/share/pfSense-pkg-Guarita/lists/apps.json",
  "policies": [
    {
      "group": "restrito",
      "name": "Restrito",
      "apps": ["youtube", "netflix", "doh_providers"],
      "lists": ["adulto"],
      "block_domains": ["jogo.exemplo.com"],
      "allow_domains": ["treinamento.youtube.com"],
      "youtube_mode": "off",
      "safesearch": true
    },
    { "group": "_unknown", "name": "Nao identificados", "apps": ["doh_providers"], "youtube_mode": "strict", "safesearch": true }
  ],
  "lists": [
    { "name": "adulto", "type": "url", "url": "https://.../adult/domains", "format": "auto", "update_hours": 24 },
    { "name": "internos", "type": "domains", "domains": ["intranet.exemplo.local"] }
  ]
}
```

Regras:

- `policies[].group` é o `table` de um grupo configurado ou `"_unknown"`
  (constante `config.DNSPolicyUnknown`), que vale para IPs **sem sessão**. Um
  IP **com** sessão cujo grupo não tem política é **permitido** (pass).
- Uma política por grupo. Validação em `DNSConfig.validate()` (já escrita).
- `block_mode`: `nxdomain` (padrão), `zero`, `ip`.
- Opções de firewall por grupo (QUIC, DNS externo, DoT) **não** vão para o
  JSON: ficam no `config.xml` e viram regras pf pelo hook (seção 8).

---

## 4. Catálogo de aplicações (`apps.json`)

Arquivo `pkg/pfsense/files/usr/local/share/pfSense-pkg-Guarita/lists/apps.json`,
instalado em `/usr/local/share/pfSense-pkg-Guarita/lists/apps.json`. Lido pelo
daemon (`dnsfilter`) e pelo PHP (para preencher o seletor de aplicações).

```json
{
  "version": 1,
  "apps": [
    { "id": "youtube", "name": "YouTube",
      "domains": ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
                  "youtube-nocookie.com", "youtubei.googleapis.com", "youtubekids.com"] },
    { "id": "doh_providers", "name": "Provedores de DNS-over-HTTPS",
      "domains": ["dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "..."] }
  ]
}
```

Regras para o conteúdo (é escrito por nós, não copiado de ninguém):

- `id` casa com `^[a-z0-9_]{1,32}$`; `name` é o rótulo exibido.
- Só domínios **exclusivos** da aplicação. `googleapis.com` inteiro **não**
  entra no YouTube (derrubaria Gmail e Drive); `youtubei.googleapis.com` sim.
  `googlevideo.com` entra: é o CDN de vídeo do YouTube.
- Cada domínio vale para si e para todos os subdomínios.
- Aplicações da primeira versão: youtube, netflix, whatsapp, facebook,
  instagram, tiktok, twitter_x, telegram, discord, twitch, spotify, snapchat,
  pinterest, reddit, kwai, primevideo, disneyplus, globoplay, steam, roblox,
  doh_providers (DNS-over-HTTPS: dns.google, cloudflare-dns.com,
  one.one.one.one, dns.quad9.net, doh.opendns.com, dns.adguard.com,
  dns.nextdns.io, mozilla.cloudflare-dns.com, chrome.cloudflare-dns.com,
  doh.dns.sb, dns.alidns.com, doh.pub, dns.cleanbrowsing.org, doh.familyshield.opendns.com).
- O catálogo é um ponto de partida; o administrador complementa com
  `block_domains` e listas.

---

## 5. Listas (`DNSList`)

- `type: "domains"`: domínios escritos na GUI, vão inline no JSON.
- `type: "url"`: o **daemon** baixa (`net/http`, timeout 60 s, limite 50 MB,
  `User-Agent: guaritad/<versão>`), normaliza e grava em
  `lists_dir/<name>.txt` (um domínio por linha) e `lists_dir/<name>.meta.json`
  (`url`, `fetched_at`, `count`, `etag`, `last_error`). Atualiza no início, se
  vencida, e a cada `update_hours`; um laço checa a cada 10 min. Em falha,
  mantém a versão anterior e registra `LastError`. Gravação atômica
  (`.tmp` + rename).
- Formatos, detectados por linha quando `format: "auto"`:
  - hosts: `0.0.0.0 dominio` ou `127.0.0.1 dominio` (ignorar `localhost`,
    `localhost.localdomain`, `broadcasthost`, `ip6-*`);
  - adblock: `||dominio^` (ignorar regras com `/`, `*`, `$`, `@@`);
  - domínios: `dominio` puro, opcionalmente com `*.` na frente (descartar o
    `*.`).
  - Comentários `#`, `!`, `;`; espaços e `\r` ignorados; tudo em minúsculas;
    ponto final removido; entradas inválidas (espaço, `_` em TLD, vazias)
    descartadas e contadas no log.
- Fontes sugeridas na documentação (livres): listas da Universidade de
  Toulouse (UT1, CC BY-SA, por categoria), OISD, hagezi, StevenBlack. O pacote
  **não** traz nenhuma pré-carregada.

---

## 6. Semântica de decisão (`dnsfilter.Engine.Decide`)

Entrada: IP do cliente, `qname`, `qtype`. Saída: `Decision`.

1. Normalizar `qname`: minúsculas, sem ponto final. Nome vazio ou inválido →
   `pass`, `Reason "default"`.
2. Cliente em loopback (`127.0.0.0/8`, `::1`) → `pass`, `"loopback"`.
3. `lookup(ip)`:
   - sem sessão → política `_unknown`, se existir; senão `pass`, `"no-session"`;
   - com sessão → percorrer `groups` na ordem recebida (já por prioridade) e
     usar a **primeira** com política; nenhuma → `pass`, `"no-policy"`.
4. Com a política escolhida, na ordem:
   1. `allow_domains` casa (sufixo) → `pass`, `"allow:<domínio da regra>"`.
      **Exceção vence tudo.**
   2. `youtube_mode != off` e `qname` é um dos nomes do YouTube abaixo e
      `qtype ∈ {A, AAAA}` → `rewrite`, `Target` = `restrict.youtube.com`
      (strict) ou `restrictmoderate.youtube.com` (moderate), `"youtube:<modo>"`.
      Nomes: `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`,
      `youtube.googleapis.com`, `www.youtube-nocookie.com`.
   3. `safesearch` e `qtype ∈ {A, AAAA}`:
      - `www.google.<tld>` (rótulo 0 = `www`, rótulo 1 = `google`, no máximo 4
        rótulos) → `forcesafesearch.google.com`, `"safesearch:google"`;
      - `www.bing.com` → `strict.bing.com`, `"safesearch:bing"`;
      - `duckduckgo.com`, `www.duckduckgo.com` → `safe.duckduckgo.com`,
        `"safesearch:duckduckgo"`.
   4. Bloqueios, por sufixo, nesta ordem de verificação: `block_domains`
      (`"domain:<regra>"`), `apps` (`"app:<id>"`), `lists` (`"list:<nome>"`).
      Primeiro que casar bloqueia.
   5. Nada casou → `pass`, `"default"`.
5. `Decision.User`, `.Group` (primeiro grupo da sessão) e `.Policy`
   preenchidos quando houver.

Casamento por sufixo: a regra `youtube.com` casa `youtube.com` e qualquer
`*.youtube.com`; não casa `notyoutube.com`. Implementar com um conjunto de
domínios normalizados e checar o nome e cada pai (k rótulos → até k consultas);
um conjunto por lista/aplicação, pré-compilado no `Reload`.

`Decide` **nunca** entra em pânico nem bloqueia por erro interno:
`recover()` → `pass`, e o erro vai para o log com limitação de taxa (no máximo
uma linha por minuto por tipo).

---

## 7. Protocolo DNS (`dnsproxy`)

Biblioteca: `github.com/miekg/dns` (já em `go.mod`).

- Escuta UDP e TCP em cada endereço de `Listen`. Se qualquer `Listen` falhar,
  fechar os já abertos e devolver erro: o filtro sobe inteiro ou não sobe.
- Por consulta:
  - pacote que não parseia, `QDCOUNT != 1`, ou `qclass != IN` → encaminhar
    **como veio** (sem decidir), contar `Malformed` só para o que não parseia.
  - IP do cliente = `RemoteAddr` (com `rdr`, o pf preserva o IP de origem).
  - `Decide(ip, qname, qtype)`.
  - **pass**: `dns.Client.Exchange` no upstream, UDP para cliente UDP e TCP
    para cliente TCP, timeout `Timeout`. Resposta devolvida com o **ID do
    cliente** (o miekg usa o mesmo ID da pergunta; conferir). Timeout/erro →
    `SERVFAIL`, contar `UpstreamErrors`.
  - **block**: montar resposta com `RD` copiado, `RA=1`, `AA=0`:
    - `nxdomain`: `RCODE=NXDOMAIN`, seção Authority com um SOA sintético
      (`guarita.invalid.` TTL 60, minimum 60) para cache negativo;
    - `zero`: `A 0.0.0.0` / `AAAA ::` TTL 60; outros tipos → `NOERROR` vazio;
    - `ip`: `A BlockIP` TTL 60; `AAAA` e outros → `NOERROR` vazio.
  - **rewrite**: consultar upstream por `Target` com o mesmo `qtype`; resposta
    = `CNAME qname -> Target` (TTL 300) + registros devolvidos; `RCODE` do
    upstream. Erro no upstream → `SERVFAIL`.
  - EDNS: se o cliente mandou `OPT`, encaminhá-lo e respeitar o tamanho que
    ele anunciou; sem `OPT`, respostas UDP acima de 512 bytes são truncadas com
    `TC=1` (`msg.Truncate(size)`), e o cliente repete por TCP.
  - Não cachear nada: o cache é do Unbound.
- Cada decisão vira um `Event` no anel (últimos 1000) e, para `block`/`rewrite`
  (e `pass` se `LogAllowed`), uma linha no `LogFile`:
  `2026-12-01T10:00:00-03:00 block client=10.10.20.50 user=joao group=restrito q=www.youtube.com type=A reason=app:youtube`
  Rotação própria: ao passar de 10 MB, renomear para `.1` (manter `.1`..`.3`).
- Limites: até 4096 consultas em voo; acima disso, responder `REFUSED`
  (contar em `UpstreamErrors`? não: contador próprio `Dropped` pode ser
  adicionado a `Stats` se necessário). Tamanho máximo de mensagem TCP 65535.
- `Stats()` e `Recent(n)` são seguros para uso concorrente.

---

## 8. Regras pf (hook `guarita_filter_rules($type)` em `guarita.inc`)

Declarado no `guarita.xml`:
`<filter_rules_needed>guarita_filter_rules</filter_rules_needed>`.

O pfSense chama a função com `$type` ∈ `nat`, `pfearly`, `filter` e valida o
texto devolvido com `pfctl -nf` (as tabelas/aliases já definidos são
pré-carregados no teste, então `<guarita_x>` pode ser referenciado). Se a
validação falhar, o pfSense **descarta as regras do pacote e registra erro** —
então toda regra emitida precisa ser sintaticamente perfeita.

Posição de cada tipo (verificado no fonte do 2.7.2 e do 2.9):

| `$type` | Onde entra | Usamos para |
|---|---|---|
| `nat` | seção de NAT | o `rdr` |
| `pfearly` | **primeiras** regras de filtro, antes das do usuário | bloqueios por grupo (QUIC, DNS externo, DoT) |
| `filter` | **depois** das regras do usuário | nada: a "LAN to any" do usuário casaria antes |

Interfaces: campo `interfaces` (lista de nomes amigáveis, ex. `lan,opt1`) →
`convert_friendly_interface_to_real_interface_name()` → `em1`. Emitir `inet`
só se `get_interface_ip($friendly)` não for vazio e `inet6` só se
`get_interface_ipv6($friendly)` não for vazio (um `(em1)` sem endereço da
família faz o `pfctl -nf` falhar).

### `nat` (só se `enable` do filtro DNS **e** `is_process_running('guaritad')`)

Modo padrão — redireciona só o que é dirigido ao firewall:

```
rdr pass on em1 inet  proto { tcp udp } from any to (em1) port 53 -> 127.0.0.1 port 5300
rdr pass on em1 inet6 proto { tcp udp } from any to (em1) port 53 -> ::1 port 5300
```

Modo `redirect_all` — captura também quem usa DNS externo (8.8.8.8 etc.):

```
no rdr on em1 inet proto { tcp udp } from any to { 10.10.20.10, $alias_dcs } port 53
rdr pass on em1 inet proto { tcp udp } from any to any port 53 -> 127.0.0.1 port 5300
```

As exceções (`redirect_exempt`, IPs ou aliases, um por linha) viram o `no rdr`.
A documentação avisa: numa rede com AD, estações que usam o **controlador de
domínio** como DNS seriam redirecionadas para o Unbound, que precisa ter
*Domain Override* do domínio do AD — ou os DCs entram nas exceções.

### `pfearly` (por grupo, conforme as opções da política)

```
block in quick on em1 inet proto udp from <guarita_restrito> to any port 443          # block_quic
block in quick on em1 inet proto { tcp udp } from <guarita_restrito> to ! (em1) port 53  # force_dns
block in quick on em1 inet proto tcp from <guarita_restrito> to any port 853          # block_dot
```

Com `log` depois de `block` quando a opção `log_blocks` da política estiver
ligada. Repetir para `inet6` quando a interface tiver IPv6. `force_dns` é
redundante com `redirect_all`; emitir mesmo assim (barato e inofensivo).
Política `_unknown` não gera regras pf (não há tabela de "sem sessão").

### Reinstalação

`install_package_xml()` grava `filter_rule_function` no `config.xml` só na
instalação. Como o `install.sh` reinstala com `pkg add -f`, a atualização de
0.1.x para 0.2.0 passa por ele. Documentar.

---

## 9. API local (`internal/apilocal`)

Acrescentar à interface `Backend`:

```go
DNSStatus() (DNSStatusInfo, bool)                 // false = filtro desligado
DNSRecent(n int) []dnsproxy.Event
DNSTest(ip netip.Addr, name string, qtype uint16) dnsfilter.Decision
DNSUpdateLists() error
```

Endpoints:

| Caminho | Resposta |
|---|---|
| `GET /dns/status` | `{"enabled":bool,"running":bool,"error":"...","stats":Stats,"filter":dnsfilter.Status,"apps":[App]}` |
| `GET /dns/recent?n=100` | `[Event]`, mais recente primeiro, n ≤ 1000 |
| `GET /dns/test?ip=10.0.0.5&name=www.youtube.com&type=A` | `Decision` em JSON (campos em minúsculas: `action`,`target`,`reason`,`policy`,`user`,`group`) |
| `POST /dns/update-lists` | `{"ok":true}` ou `{"error":"..."}`; síncrono, timeout 120 s |

`DNSStatusInfo`: `Enabled bool; Running bool; Error string; Stats dnsproxy.Stats;
Filter dnsfilter.Status; Apps []dnsfilter.App`.

---

## 10. Integração no `cmd/guaritad/main.go`

- Na partida, se `cfg.DNS.Enabled`: criar `dnsfilter.Engine` com `lookup`
  baseado em `sessions.Lookup` (grupos da sessão **ordenados pela prioridade
  configurada** em `cfg.Groups`, menor número primeiro); criar
  `dnsproxy.Server`; `Start()`. Falha no `Start` **não** derruba o daemon: a
  fase 1 continua; registrar erro, `DNSStatus().Error` o expõe, e tentar de
  novo a cada 30 s.
- Laço `UpdateLists(ctx, false)` a cada 10 min, e uma vez logo após subir.
- `SIGHUP`: `engine.Reload(cfg.DNS, cfg.Groups)`; se `Listen`/`Upstream`
  mudaram, reiniciar o servidor (Stop + New + Start); se `Enabled` passou a
  false, parar e descartar; se passou a true, criar e subir.
- Sinal já tratado na fase 1 continua igual.

---

## 11. Interface do pfSense (PHP/XML)

Abas, em todas as páginas (XML `<tabs>` e `display_top_tabs`):
Configuracoes, Grupos, **Filtro DNS**, **Politicas**, **Listas**, Sessoes,
Status, Agentes, **Bloqueios**. Os textos de `<tabs>`, `<menu>` e `<service>`
são **ASCII** (ver `build/check-config-ascii.py`); rótulos e ajudas dos campos
podem ter acentos.

### `guaritadns.xml` → `installedpackages/guaritadns/config/0` (pkg_edit)

| campo | tipo | notas |
|---|---|---|
| `enable` | checkbox | liga o filtro |
| `interfaces` | interfaces_selection, multiple | onde injetar o `rdr` e os bloqueios; padrão `lan` |
| `redirect_all` | checkbox | redireciona todo DNS da rede, não só o dirigido ao firewall |
| `redirect_exempt` | textarea | destinos que escapam do redirecionamento: IPs ou aliases, um por linha |
| `listen_port` | input | padrão 5300 |
| `upstream` | input | padrão `127.0.0.1:53` |
| `block_mode` | select | nxdomain / zero / ip |
| `block_ip` | input | só para `ip` |
| `log_allowed` | checkbox | |
| `watchdog_note` | info | texto explicando o Service Watchdog |

Validação (`guarita_validate_dns`): porta válida e ≠ 53; `upstream` `ip:porta`;
`block_ip` válido quando `block_mode=ip`; cada linha de `redirect_exempt` é IP,
rede ou alias existente (`is_alias`).

### `guaritapolicies.xml` → `installedpackages/guaritapolicies/config[]` (pkg.php lista + pkg_edit)

| campo | tipo | notas |
|---|---|---|
| `group` | select_source | grupos configurados + `_unknown` ("IPs sem usuario identificado") |
| `name` | input | rótulo |
| `apps` | select_source multiple | de `guarita_apps_list()` (lê apps.json) |
| `lists` | select_source multiple | de `guarita_dns_lists_list()` |
| `block_domains` | textarea | um por linha |
| `allow_domains` | textarea | um por linha |
| `youtube_mode` | select | off / moderate / strict |
| `safesearch` | checkbox | |
| `block_quic` | checkbox | regra pf |
| `force_dns` | checkbox | regra pf |
| `block_dot` | checkbox | regra pf |
| `log_blocks` | checkbox | `log` nas regras pf |
| `descr` | input | |

Validação (`guarita_validate_policy`): um grupo por política; domínios válidos
(`is_hostname` ou regex `^([a-z0-9_-]+\.)+[a-z0-9-]+$`, sem `*`/`http://`);
grupo existe.

### `guaritalists.xml` → `installedpackages/guaritalists/config[]`

| campo | tipo | notas |
|---|---|---|
| `name` | input | `^[a-zA-Z0-9_]{1,32}$`, único |
| `type` | select | url / domains |
| `url` | input | https:// ou http:// |
| `format` | select | auto / hosts / domains / adblock |
| `update_hours` | input | padrão 24 |
| `domains` | textarea | para `domains` |
| `descr` | input | |

### `guarita_dnslog.php` (aba Bloqueios)

- Painel de status: filtro ligado/rodando/erro, contadores, listas (nome,
  domínios, atualizada em, erro) e botão **Atualizar listas agora**.
- Tabela dos últimos eventos (`/dns/recent?n=200`) com filtro por texto.
- Testador: campos IP + nome → `/dns/test` → mostra ação, motivo, política.
- Link para o log em disco e explicação de como desligar o filtro.

### `guarita.inc`

- `guarita_write_config()` monta a seção `dns` a partir dos três XMLs.
- `guarita_filter_rules($type)` (seção 8).
- `guarita_resync_config()` passa a chamar `filter_configure()` **sempre que**
  Filtro DNS, Políticas ou Listas forem salvos (as regras mudam).
- `guarita_write_rcfile()`: `start` e `stop` terminam chamando
  `/etc/rc.filter_configure` (em background).
- Funções de origem para `select_source`: `guarita_apps_list()`,
  `guarita_dns_lists_list()`, `guarita_groups_list_for_policy()`.
- Validações novas (acima).
- Textos gravados no `config.xml` por código PHP passam por
  `guarita_config_safe_text()`.

### `guarita.priv.inc`

Acrescentar `page-services-guarita-dnslog` (`guarita_dnslog.php*`) e incluir
os novos XMLs em `page-services-guarita`.

---

## 12. Build, empacotamento e versão

- `VERSION` → `0.2.0`; `main.Version` default `0.2.0-dev`.
- `build/build.sh`: copia `pkg/pfsense/files/usr/local/share/pfSense-pkg-Guarita/lists/apps.json`
  (já coberto pelo `find` no diretório `files`); roda `check-config-ascii.py`
  também para `guaritadns.xml`, `guaritapolicies.xml`, `guaritalists.xml`;
  valida `apps.json` com `python3 -I -c 'import json...'`.
- `build/install.sh`: cria `/var/db/guarita/lists`; nada mais.
- `go.mod`: `github.com/miekg/dns` passa a direto após `go mod tidy`.

---

## 13. Testes exigidos

Go (`go test ./...`):

- `dnsfilter`: casamento por sufixo (exato, subdomínio, não-prefixo
  `notyoutube.com`, caixa, ponto final, IDN em punycode); ordem da decisão
  (exceção vence bloqueio; YouTube e SafeSearch só em A/AAAA; `_unknown`;
  grupo sem política → pass; loopback → pass); escolha da política pelo
  primeiro grupo com política; parsers dos três formatos de lista com
  comentários e lixo; recarregar sem perder decisões em curso (teste com
  `-race`); `recover` no Decide.
- `dnsproxy` com upstream falso (`dns.Server` do miekg no teste): pass copia a
  resposta e preserva o ID; block nos três modos (NXDOMAIN com SOA; zero;
  ip com AAAA vazio); rewrite devolve CNAME + registros do alvo; TCP; truncagem
  sem EDNS; timeout do upstream → SERVFAIL; pacote malformado não derruba o
  servidor; `Recent` e `Stats` contam certo; `Start` falha inteiro se um
  endereço estiver ocupado.
- `config`: defaults e validação da seção `dns` (já há testes de config; acrescentar).

Integração (`build/integration-test.sh`):

- subir um upstream DNS falso em Python (responde `A 192.0.2.1` para qualquer
  nome) em 127.0.0.1:15353; configurar `dns.enabled` com esse upstream e uma
  política para o grupo `padrao` bloqueando `app: youtube` e `youtube_mode`
  para outro grupo; consultar via UDP (cliente DNS mínimo em Python) de
  127.0.0.1 → pass (loopback); via `/dns/test?ip=10.10.20.50&name=www.youtube.com`
  → block `app:youtube`; `/dns/test` para IP sem sessão → `no-session`;
  `/dns/status` com contadores; SIGHUP com política alterada muda a decisão.

Dentro do pfSense (`build/verify-on-pfsense.sh`, novo bloco, com restauração):

- habilitar o filtro na interface `lan` e uma política para o grupo `teste`
  bloqueando `youtube`; após `guarita_resync_config()`:
  - `grep rdr /tmp/rules.debug` mostra o redirecionamento para `127.0.0.1 port 5300`;
  - `drill -p 5300 @127.0.0.1 www.youtube.com` (ou `host -p 5300`) responde
    (loopback → pass; basta não dar timeout);
  - `/dns/test?ip=192.168.99.50&name=www.youtube.com` → `block`;
  - `/dns/test?ip=192.168.99.50&name=www.google.com` → `pass`;
  - política com `youtube_mode=strict` → `/dns/test` devolve `rewrite` e
    `target=restrict.youtube.com`;
  - `block_quic` ligado → `grep "guarita_teste.*port 443" /tmp/rules.debug`;
  - `/var/log/guarita-dns.log` existe.
- Tudo restaurado no fim, como o script já faz.

---

## 14. Documentação

- `README.md`: fase 2 entregue (tabela de fases), seção "Filtro DNS por grupo",
  aviso sobre `redirect_all` e DNS do AD, Service Watchdog, como desligar.
- `docs/REGRAS.md`: reescrever a seção do YouTube — agora é política de DNS;
  manter o fechamento das rotas de fuga, que passa a ser opção da política.
- `docs/DNS.md` (novo): arquitetura, decisão, formatos de lista, modos de
  bloqueio, falhas (serviço parado, upstream fora), como diagnosticar
  (`drill`, log, `/dns/test`), limites (DoH só por lista; SNI é fase 3).
- `docs/TESTE-LOCAL.md`: fase F (DNS) com os passos e o resultado esperado,
  incluindo o teste cruzado por usuário no YouTube.

---

## 15. Fatos verificados no fonte (não precisa reverificar)

| Fato | Onde |
|---|---|
| `discover_pkg_rules($type)` valida o texto do pacote com `pfctl -nf` num arquivo que já traz as tabelas/aliases (2.7.2: `$aliases . $tmprules`; 2.9: idem via `PFCONFIG_ALL_ALIAS_RULES`) | `272_etc_inc_filter.inc` ~4874; `etc_inc_filter.inc` ~6149 |
| `pfearly` entra no início de `filter_rules_generate()`; `filter` entra por último (`pfc_pkglate`); `nat` na seção de NAT | `272_etc_inc_filter.inc` 494/3737/2882; `etc_inc_util.inc` ordem das categorias |
| O Squid emite `rdr pass on $if inet proto tcp from any to !($if) port 80 -> 127.0.0.1 port 3128` e passa na validação | `squid.inc` ~2364 |
| `/etc/rc.filter_configure` existe em 2.7.2 e 2.9 e chama `filter_configure()` | pfsense/src/etc/rc.filter_configure |
| `get_interface_ip($friendly)` e `get_interface_ipv6($friendly)` existem nas duas versões com o primeiro parâmetro igual | `interfaces.inc` |
| `convert_friendly_interface_to_real_interface_name()` existe nas duas versões | `interfaces.inc` |
| O Unbound do pfSense tem `access-control: 127.0.0.1/32 allow_snoop` e `::1 allow_snoop`: aceita o proxy como cliente | `272_unbound.inc` 906 |
| `is_process_running()` existe nas duas versões | `util.inc` |
| `miekg/dns v1.1.62`: `Client.Exchange` devolve `ErrId` se o ID da resposta difere do da pergunta (então encaminhe a mensagem do cliente com o ID dela); existem `Msg.Truncate(size)`, `SetReply`, `SetRcode`, `IsEdns0`, `SetEdns0`, `Copy`; `Server` tem `ReadTimeout` e `MaxTCPQueries`; `ResponseWriter.RemoteAddr()` | módulo em `$(go env GOMODCACHE)` |

## 16. Divisão do trabalho

| Agente | Escreve | Não toca |
|---|---|---|
| **A — motor** | `internal/dnsfilter/*` (substitui `engine.go`), testes | config.go (já pronto), dnsproxy, main |
| **B — proxy e integração** | `internal/dnsproxy/*` (substitui `server.go`), testes; `cmd/guaritad/main.go`; `internal/apilocal/apilocal.go` (endpoints) | dnsfilter, PHP |
| **C — pfSense** | `guarita.inc`, `guaritadns.xml`, `guaritapolicies.xml`, `guaritalists.xml`, `guarita_dnslog.php`, abas nos XMLs/PHP existentes, `guarita.priv.inc` | Go, docs |
| **D — dados, testes, docs** | `apps.json`, `build/build.sh`, `build/integration-test.sh`, `build/verify-on-pfsense.sh`, `build/ps_mimic.py` (sem mudança), `README.md`, `docs/REGRAS.md`, `docs/DNS.md`, `docs/TESTE-LOCAL.md`, `VERSION` | Go, PHP |

Os quatro trabalham em paralelo sobre os stubs; nenhum muda os tipos ou as
assinaturas públicas de `dnsfilter.go`, `dnsproxy.go` e `config.go` sem
registrar aqui. A integração final (`go build`, `go test`, integração, build do
tarball) é feita depois, sobre o conjunto.
