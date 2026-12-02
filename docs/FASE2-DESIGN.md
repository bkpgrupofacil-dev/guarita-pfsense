# Fase 2 — Filtro DNS por grupo: desenho (v2)

Este documento é o contrato da fase 2. Quem implementa cada parte trabalha a
partir dele; quem revisa confere contra ele. Os tipos e assinaturas Go citados
já existem como stubs compiláveis em `internal/dnsfilter/dnsfilter.go`,
`internal/dnsproxy/dnsproxy.go` e `internal/config/config.go` (`DNSConfig`).

A v1 passou por três revisores adversariais independentes (55 achados, cada um
submetido a dois refutadores). As mudanças da v2 estão marcadas com **[v2]** e
a seção 17 lista o que foi descartado e por quê.

---

## 1. Objetivo

Fazer o pfSense responder consultas DNS **de forma diferente conforme o grupo
do usuário** que está no IP de origem. É isto que permite bloquear YouTube para
o grupo "restrito" e liberar para a "diretoria" — o que o pfBlockerNG não faz,
porque o filtro de DNS dele responde igual para todo mundo.

Entra na fase 2:

- proxy DNS dentro do `guaritad`, na frente do Unbound;
- políticas por grupo: aplicações (catálogo próprio), listas por URL
  (categorias como adulto/apostas), domínios avulsos, exceções;
- modo restrito do YouTube e SafeSearch (Google, Bing, DuckDuckGo) por grupo;
- fechar as rotas de fuga **por grupo**: QUIC (UDP 443), DNS externo (porta 53
  para fora do firewall), DNS-over-TLS/QUIC (853 TCP e UDP), provedores de
  DNS-over-HTTPS conhecidos (por nome) e o canário do Firefox;
- redirecionar o DNS das estações para o filtro sem configurar nada nelas;
- telas: Filtro DNS, Políticas, Listas, Bloqueios (com testador);
- log de bloqueios por usuário e contadores.

Não entra (fases seguintes, e dito claramente na documentação): filtro por
SNI no HTTPS, DoH por **IP** do provedor, IPv6 (ver §2.3), relatórios com
retenção, página de bloqueio HTTPS, 2FA na VPN, captive portal.

### 1.1 Topologia exigida **[v2]**

O filtro só vê o que **chega ao pfSense**. Numa rede com AD onde as estações
usam o controlador de domínio como DNS e o DC encaminha ao pfSense, o proxy
veria todas as consultas vindo do IP do DC — a decisão "por usuário" viraria a
decisão do DC, para a empresa inteira. Por isso a topologia suportada é:

- estações com **DNS = pfSense** (DHCP opção 6), como o usuário já tem;
- Unbound com **Domain Override** da zona do AD (`empresa.local`) e de
  `_msdcs.empresa.local` apontando para os DCs, e das zonas reversas;
- DCs e servidores nas **exceções de origem** do redirecionamento (§8), para
  que as consultas de saída deles (forwarders) não caiam na política de
  ninguém e a resposta não vá para o cache do DC.

O README e `docs/DNS.md` dizem isso antes de qualquer instrução de ligar o
filtro. A tela Filtro DNS repete em uma frase.

---

## 2. Arquitetura

```
estação (10.10.20.50, joao, grupo restrito)
   │  consulta DNS para 10.10.20.5:53 (o pfSense)
   ▼
pf, seção NAT:  rdr-anchor "guarita/*"        ← linha fixa, emitida pelo pacote (hook "nat")
   │  anchor guarita/dns, preenchido PELO DAEMON só quando ele está pronto:
   │     no rdr  on em1 inet proto { tcp udp } from { DCs } to any port 53
   │     rdr pass on em1 inet proto { tcp udp } from any to (self) port 53 -> 127.0.0.1 port 5300
   ▼
guaritad :5300 (internal/dnsproxy)
   │  Decide(10.10.20.50, "www.youtube.com", A)
   │     └─ sessões (fase 1): 10.10.20.50 → joao → grupo vencedor "restrito"
   │     └─ política de "restrito": bloquear app youtube
   ├─ BLOCK  → NXDOMAIN (ou 0.0.0.0 / IP) e registra
   ├─ REWRITE→ resolve restrict.youtube.com no Unbound e devolve CNAME + registros
   └─ PASS   → encaminha ao Unbound 127.0.0.1:53 e devolve como veio
```

### 2.1 Alternativas rejeitadas

| Alternativa | Por que não |
|---|---|
| Mover o Unbound para outra porta e pôr o proxy na 53 | O firewall resolve em 127.0.0.1:53 (`/etc/resolv.conf`); passaria a depender do proxy. |
| `views` do Unbound | Mapeamento IP→view é só de configuração: cada logon exigiria reescrever `unbound.conf` e recarregar, perdendo o cache. |
| Módulo Python do Unbound | Conflita com o pfBlockerNG em modo Python; acopla ao interior do Unbound. |
| `rdr` emitido direto pelo hook, condicionado a `is_process_running` **(v1)** | `is_process_running` é `pgrep`: verdadeiro desde o fork, antes do `bind`. Se o proxy não sobe (porta ocupada, Unbound fora), o `rdr` manda todo o DNS da LAN para uma porta morta até a próxima recarga de filtro. Cada start/stop exigiria recarregar o filtro inteiro. |
| **`rdr-anchor` fixo + regras carregadas pelo daemon** (escolhido, **[v2]**) | O pfSense faz o mesmo com `rdr-anchor "tftp-proxy/*"` e `rdr-anchor "miniupnpd"`. O redirecionamento passa a existir **exatamente enquanto o proxy está pronto**, sem recarregar o filtro. Desligar o filtro é esvaziar o anchor. |

### 2.2 Falha segura **[v2]**

| Situação | O que acontece |
|---|---|
| Proxy não consegue escutar, ou upstream não responde na sondagem | Anchor fica vazio: estações falam direto com o Unbound, **sem filtro mas com DNS**. `DNSStatus().Error` e a aba Bloqueios mostram o motivo. |
| Upstream para de responder (3 sondagens seguidas, 15 s cada) | Daemon esvazia o anchor (fail-open) e registra; ao voltar, recarrega. |
| Daemon para normalmente (SIGTERM, stop) | Esvazia o anchor **antes** de fechar o socket. |
| Daemon morre sem aviso (SIGKILL, pânico, OOM) | Um cron do pacote (a cada minuto) confere com `sockstat` se há `guaritad` escutando na porta; se não, esvazia o anchor. Janela máxima: 60 s. A documentação recomenda o pacote **Service Watchdog** para também reiniciar o serviço. |
| Filtro desligado na GUI | PHP: (1) grava o JSON com `enabled=false`, (2) SIGHUP — o daemon esvazia o anchor e só então para o proxy, (3) `filter_configure()` remove a linha `rdr-anchor`. Nenhuma janela com porta morta. |
| Recarga de filtro do pfSense | A linha `rdr-anchor` é reposta pelo hook; as regras **dentro** do anchor não são tocadas pelo `pfctl -f` do ruleset principal. O daemon reconcilia o conteúdo do anchor a cada 30 s e quando `/tmp/rules.debug` muda. |

### 2.3 IPv6 **[v2]**

Não há redirecionamento IPv6 nesta fase. Um `rdr` para `::1` vindo de
interface não-loopback é **descartado pelo kernel do FreeBSD** (checagem de
escopo `in6_setscope` depois do pf), e a identificação de sessão é pelo
endereço que a estação usou com o DC — na prática IPv4; em dual-stack o IPv6
de origem da consulta não casaria com a sessão. `Listen` padrão é só
`127.0.0.1:5300`.

Sem redirecionamento, uma estação dual-stack poderia **contornar o filtro**
consultando o IPv6 do firewall, onde o Unbound responde sem filtro. Por isso a
opção `block_dns_v6` (padrão **ligada** quando o filtro está habilitado) emite
em `pfearly`, por interface selecionada:

```
block in quick on em1 inet6 proto { tcp udp } from any to (self) port 53
```

A estação cai para o servidor DNS IPv4 (o que ela já tem por DHCP). A ajuda do
campo explica o efeito e a documentação orienta a **não anunciar o IPv6 do
firewall como DNS** (DHCPv6/RDNSS) nas redes filtradas.

---

## 3. Configuração do daemon (`guarita.json`, seção `dns`)

Gerada por `guarita_write_config()`. Tipos em `internal/config/config.go`:
`DNSConfig`, `DNSPolicy`, `DNSList`. **A seção `dns` nunca derruba a carga**
**[v2]**: `DNSConfig.Sanitize()` descarta entradas inválidas e as descreve em
`DNSConfig.Problems`; se `listen`/`upstream` forem inválidos, `Enabled` vira
`false`. Motivo: um erro no filtro DNS não pode impedir o daemon de subir no
boot, porque sem ele as tabelas da fase 1 ficam vazias e as regras de firewall
por usuário param de casar.

```json
"dns": {
  "enabled": true,
  "listen": ["127.0.0.1:5300"],
  "upstream": "127.0.0.1:53",
  "upstream_timeout": "3s",
  "block_mode": "nxdomain",
  "block_ip": "",
  "log_file": "/var/log/guarita-dns.log",
  "log_allowed": false,
  "log_retention_days": 30,
  "lists_dir": "/var/db/guarita/lists",
  "apps_file": "/usr/local/share/pfSense-pkg-Guarita/lists/apps.json",
  "anchor": "guarita/dns",
  "rdr_rules": [
    "no rdr on em1 inet proto { tcp udp } from { 10.10.20.10, 10.10.20.11 } to any port 53",
    "rdr pass on em1 inet proto { tcp udp } from any to (self) port 53 -> 127.0.0.1 port 5300"
  ],
  "bypass_sources": ["10.10.20.10/32", "10.10.20.11/32"],
  "unknown_scope": ["10.10.20.0/24"],
  "protected_zones": ["empresa.local", "home.arpa", "localhost", "local", "in-addr.arpa", "ip6.arpa"],
  "http_proxy": "",
  "policies": [
    { "group": "restrito", "name": "Restrito",
      "apps": ["youtube", "netflix", "doh_providers"], "lists": ["adulto"],
      "block_domains": ["jogo.exemplo.com"], "allow_domains": ["treinamento.exemplo.com"],
      "youtube_mode": "off", "safesearch": true },
    { "group": "_unknown", "name": "Nao identificados",
      "apps": ["doh_providers"], "youtube_mode": "strict", "safesearch": true }
  ],
  "lists": [
    { "name": "adulto", "type": "url", "url": "https://.../adult/domains", "format": "auto", "update_hours": 24 },
    { "name": "internos", "type": "domains", "domains": ["intranet.exemplo.local"] }
  ]
}
```

Regras:

- `policies[].group` é o `table` de um grupo configurado ou `"_unknown"`
  (`config.DNSPolicyUnknown`), que vale para IPs **sem sessão** e **dentro de
  `unknown_scope`**. Um IP com sessão cujo grupo não tem política é
  **permitido** (`no-policy`).
- Uma política por grupo.
- `block_mode`: `nxdomain` (padrão), `zero`, `ip` (só IPv4).
- `rdr_rules` são linhas prontas (geradas pelo PHP, §8). Dentro do anchor **não
  existem as macros `$alias` do ruleset principal**: só endereços literais,
  listas `{ }` e `(self)`. `Sanitize` descarta linha com `$`.
- Opções de firewall por grupo (QUIC, DNS externo, DoT) **não** vão para o
  JSON: ficam no `config.xml` e viram regras `pfearly` pelo hook (§8).

---

## 4. Catálogo de aplicações (`apps.json`) **[v2 revisado]**

Arquivo `pkg/pfsense/files/usr/local/share/pfSense-pkg-Guarita/lists/apps.json`,
instalado em `/usr/local/share/pfSense-pkg-Guarita/lists/apps.json`. Lido pelo
daemon e pelo PHP (seletor de aplicações).

```json
{
  "version": 2,
  "apps": [
    { "id": "youtube", "name": "YouTube",
      "domains": ["youtube.com", "youtu.be", "ytimg.com", "youtube-nocookie.com",
                  "youtubei.googleapis.com", "youtube.googleapis.com", "youtubekids.com"],
      "shared": false,
      "note": "Para bloquear tambem o video em si, inclua google_video (afeta Drive, Fotos e Meet)." },
    { "id": "google_video", "name": "Google Video CDN (googlevideo.com)",
      "domains": ["googlevideo.com"], "shared": true,
      "note": "CDN compartilhado: YouTube, Google Drive (videos), Google Fotos e gravacoes do Meet." }
  ]
}
```

Regras:

- `id` casa com `^[a-z0-9_]{1,32}$`; `name` é o rótulo; `shared` marca
  domínio/CDN usado por mais de um serviço; `note` é mostrado na GUI ao lado do
  item (ASCII, sem acentos: vai para o HTML por `htmlspecialchars`, mas o
  arquivo é lido também por PHP de versões antigas — manter simples).
- Só domínios **exclusivos** dentro de um app `shared: false`. O que é
  compartilhado vira entrada própria com `shared: true` para o administrador
  escolher de propósito: `google_video` (googlevideo.com), `meta_cdn`
  (fbcdn.net, cdninstagram.com, fbsbx.com).
- `googleapis.com` inteiro **não** entra em lugar nenhum.
- Apps que o DNS **não** bloqueia de verdade recebem `note` dizendo isso:
  Telegram (clientes trazem IPs fixos dos datacenters), Globoplay (vídeo em
  domínios compartilhados com g1/GE: só `globoplay.globo.com` entra).
- `twitter_x` inclui `t.co` com nota de que quebra links encurtados em e-mails.
- `facebook` inclui `facebook.com`, `fb.com`, `messenger.com` com nota sobre
  "Entrar com Facebook" em sites de terceiros.
- Lista inicial: youtube, google_video, netflix, whatsapp, facebook, instagram,
  meta_cdn, tiktok, twitter_x, telegram, discord, twitch, spotify, snapchat,
  pinterest, reddit, kwai, primevideo, disneyplus, globoplay, steam, roblox,
  doh_providers.
- `doh_providers`: dns.google, cloudflare-dns.com, one.one.one.one,
  dns.quad9.net, doh.opendns.com, dns.adguard.com, dns.adguard-dns.com,
  dns.nextdns.io, mozilla.cloudflare-dns.com, chrome.cloudflare-dns.com,
  doh.dns.sb, dns.alidns.com, doh.pub, dns.cleanbrowsing.org,
  doh.familyshield.opendns.com, dns.controld.com, doh.mullvad.net. Quando
  este app está numa política, o motor também responde **NXDOMAIN** a
  `use-application-dns.net` (canário do Firefox: ele desliga o DoH sozinho),
  com reason `doh:canary`, independentemente de `block_mode`. A nota explica
  que DoH **por IP** (Windows 11, Chrome com IP) não é coberto e que Android
  "DNS privado" em modo estrito perde o DNS inteiro ao receber NXDOMAIN.
- O catálogo é um ponto de partida; o administrador complementa com
  `block_domains` e listas.

---

## 5. Listas (`DNSList`) **[v2 endurecido]**

- `type: "domains"`: domínios escritos na GUI, inline no JSON.
- `type: "url"`: o **daemon** baixa. `https://` obrigatório; `http://` só com
  `allow_insecure` (checkbox com aviso na GUI). `http.Client` com
  `CheckRedirect` que **recusa** mudança de esquema https→http e mais de 3
  saltos; timeout 60 s; limite 50 MB; `User-Agent: guaritad/<versão>`; usa
  `dns.http_proxy` se preenchido (PHP copia de `system/proxyurl` e
  `system/proxyport`, com usuário/senha se houver). Grava
  `lists_dir/<name>.txt` (um domínio por linha, já normalizado) e
  `lists_dir/<name>.meta.json` (`url`, `fetched_at`, `count`, `discarded`,
  `etag`, `last_error`). Atualiza no início, se vencida, e a cada
  `update_hours`; um laço checa a cada 10 min. Em falha mantém a versão
  anterior e registra `LastError`. Gravação atômica.
- Formatos, detectados por linha quando `format: "auto"`:
  - hosts: `0.0.0.0 dominio` ou `127.0.0.1 dominio`;
  - adblock: `||dominio^` (ignorar regras com `/`, `*`, `$`, `@@`);
  - domínios: `dominio` puro, opcionalmente com `*.` na frente (descartar o `*.`).
  - Comentários `#`, `!`, `;`; espaços e `\r` ignorados; minúsculas; ponto
    final removido; IDN em UTF-8 convertido para punycode (`idna.Lookup.ToASCII`,
    pacote `golang.org/x/net/idna`, já dependência indireta do miekg).
- **Descartadas, e contadas em `discarded`**: entradas com **menos de 2
  rótulos** (`local`, `com`, `localhost`, `broadcasthost`, `ip6-localhost`…
  — uma lista `hosts` padrão traz `127.0.0.1 local`, que por sufixo bloquearia
  `*.local`, o domínio do AD inteiro); entradas que casam com uma zona
  protegida (§6.1); entradas que não são nome válido (`dns.IsDomainName`).
- Fontes sugeridas na documentação (livres): listas da Universidade de
  Toulouse (UT1, CC BY-SA, por categoria), OISD, hagezi, StevenBlack. O pacote
  **não** traz nenhuma pré-carregada.

---

## 6. Semântica de decisão (`dnsfilter.Engine.Decide`) **[v2 reordenado]**

Entrada: IP do cliente, `qname`, `qtype`. Saída: `Decision`.

1. Normalizar `qname`: minúsculas, sem ponto final, **desescapado** rótulo a
   rótulo (o miekg entrega `Question[0].Name` em formato de apresentação, com
   `\.` e `\DDD`). Nome vazio ou `!dns.IsDomainName` → `pass`, `"default"`.
2. Cliente em loopback (`127.0.0.0/8`, `::1`) → `pass`, `"loopback"`.
3. Cliente em `bypass_sources` → `pass`, `"bypass"`.
4. `qname` casa (sufixo) com uma zona protegida (§6.1) → `pass`,
   `"allow:protected"`. **Nenhuma política pode bloquear ou reescrever estas
   zonas.**
5. `lookup(ip)`:
   - sem sessão: se o IP está em `unknown_scope` e existe política `_unknown`
     → usá-la; se está fora do escopo → `pass`, `"unknown:out-of-scope"`; se
     não há política `_unknown` → `pass`, `"no-session"`;
   - com sessão: usar **só o grupo vencedor** (o mesmo que está na tabela pf;
     `groups[0]`). Sem política para ele → `pass`, `"no-policy"`. Usuário
     identificado sem grupo nenhum: a fase 1 já aplica `default_group` quando
     configurado; sem ele, `groups` vem vazio → `"no-policy"`. A documentação
     recomenda configurar `default_group` com um grupo restritivo.
6. Com a política escolhida, nesta ordem:
   1. **Reescritas** (não são bloqueios; a exceção do passo 6.2 não as desliga):
      - `youtube_mode != off` e `qname` ∈ {`www.youtube.com`, `m.youtube.com`,
        `youtubei.googleapis.com`, `youtube.googleapis.com`,
        `www.youtube-nocookie.com`} → `rewrite`, `Target` =
        `restrict.youtube.com` (strict) ou `restrictmoderate.youtube.com`
        (moderate), `"youtube:<modo>"`;
      - `safesearch`: `www.google.<tld>` (rótulo 0 `www`, rótulo 1 `google`,
        no máximo 4 rótulos) → `forcesafesearch.google.com`,
        `"safesearch:google"`; `www.bing.com` → `strict.bing.com`,
        `"safesearch:bing"`; `duckduckgo.com` e `www.duckduckgo.com` →
        `safe.duckduckgo.com`, `"safesearch:duckduckgo"`;
      - app `doh_providers` presente e `qname == use-application-dns.net` →
        `block` com NXDOMAIN forçado, `"doh:canary"`.
      Reescrita vale para **todo `qtype`** (A, AAAA, HTTPS/65, CNAME, TXT…):
      responder só A/AAAA deixaria o cliente obter a cadeia CNAME real por uma
      consulta HTTPS e contornar o modo restrito.
   2. `allow_domains` casa (sufixo) → `pass`, `"allow:<regra>"`. A exceção
      anula **bloqueios**, não reescritas.
   3. Bloqueios, por sufixo, nesta ordem de verificação: `block_domains`
      (`"domain:<regra>"`), `apps` (`"app:<id>"`), `lists` (`"list:<nome>"`).
   4. Nada casou → `pass`, `"default"`.
7. `Decision.User`, `.Group` e `.Policy` preenchidos quando houver.

Combinação contraditória — `youtube_mode != off` **e** app `youtube` (ou
`block_domains` cobrindo os nomes reescritos) na mesma política: a reescrita
venceria para `www.youtube.com` e o bloqueio para `ytimg.com`/`google_video`,
deixando a página abrir sem vídeo. **A GUI recusa salvar** essa combinação
(`guarita_validate_policy`); o motor, se a receber mesmo assim, registra aviso
em `Status` e aplica a ordem acima.

Casamento por sufixo: a regra `youtube.com` casa `youtube.com` e qualquer
`*.youtube.com`; não casa `notyoutube.com` nem `youtube.com.evil.com` (o
sufixo é por rótulos). Implementar com um conjunto de domínios normalizados e
checar o nome e cada pai (k rótulos → até k consultas); um conjunto por
lista/aplicação, pré-compilado no `Reload`.

`Decide` **nunca** entra em pânico nem bloqueia por erro interno: `recover()`
→ `pass`, e o erro vai para o log com limitação de taxa (uma linha por minuto
por tipo).

### 6.1 Zonas protegidas **[v2]**

`dns.protected_zones` é montado pelo PHP: `system/domain` (ex. `home.arpa`),
a zona do AD derivada do `base_dn` do servidor LDAP (`DC=empresa,DC=local` →
`empresa.local`), os Domain Overrides do Unbound (`unbound/domainoverrides`),
os Host Overrides, mais os fixos `localhost`, `local`, `home.arpa`,
`in-addr.arpa`, `ip6.arpa`. O motor acrescenta os fixos mesmo que o PHP não
mande. Reason `allow:protected`.

---

## 7. Protocolo DNS (`dnsproxy`) **[v2 corrigido]**

Biblioteca: `github.com/miekg/dns` v1.1.62.

- `dns.Server` para UDP e TCP em cada `Listen`, com `UDPSize: 4096`,
  `ReusePort: true`, `ReadTimeout` 2 s, `MaxTCPQueries: 128`,
  `MsgInvalidFunc` que conta `Malformed` (pacote que não parseia **nunca chega
  ao handler**; `QDCOUNT != 1` recebe FORMERR da própria biblioteca). Se
  qualquer `Listen` falhar, fechar os já abertos e devolver erro.
- Limites: semáforo de **256 conexões TCP** de entrada; **4096 consultas em
  voo** no total — acima disso, `REFUSED` e contador `Dropped`.
- Por consulta:
  - `client` = `RemoteAddr` normalizado (`Unmap()`, sem zona).
  - `opcode != QUERY` (UPDATE, NOTIFY) ou `qclass != IN` → encaminhar **como
    veio**, sem `Decide`.
  - `RD == 0` de cliente fora do loopback → `REFUSED` (o Unbound dá
    `allow_snoop` a 127.0.0.1; sem isto o proxy viraria porta de cache
    snooping para a LAN).
  - `Decide(client, qname, qtype)`.
  - **pass**: `dns.Client.ExchangeContext` no upstream com a **mensagem do
    cliente** (mesmo ID; o miekg devolve `ErrId` se o upstream responder com
    outro). Cliente UDP → UDP; cliente TCP → **UDP com OPT 4096 do proxy** e,
    se vier `TC`, repete por TCP (evita uma conexão TCP ao Unbound por
    consulta; o pfSense limita `incoming-num-tcp` a 10). Erro de conexão
    (`connection refused`/`unreachable`, típico de Unbound reiniciando) →
    **uma** retentativa após 250 ms; depois `SERVFAIL`, `UpstreamErrors++` e
    `Stats.LastUpstreamErrorAt`.
  - **block**: `SetReply(req)`, `RA=1`, `AA=0`, `AD=0`; se o pedido trouxe
    OPT, `SetEdns0(4096, req.IsEdns0().Do())` **sem copiar opções**; depois:
    - `nxdomain`: `RCODE=NXDOMAIN`; Authority com um SOA cujo **owner é o
      domínio da regra que casou** (sempre pai do qname — RFC 2308 exige SOA
      da zona), `mname guarita.invalid.`, `rname hostmaster.guarita.invalid.`,
      TTL 60, minimum 60;
    - `zero`: `A 0.0.0.0` / `AAAA ::` TTL 60; outros tipos → `NOERROR` vazio
      com o mesmo SOA (NODATA);
    - `ip`: `A BlockIP` TTL 60; `AAAA` e outros → `NOERROR` vazio com SOA;
    - canário DoH: sempre NXDOMAIN.
  - **rewrite**: consultar upstream por (`Target`, `qtype`); resposta =
    `CNAME qname -> Target` (TTL 300) **+ seções Answer e Authority do
    upstream**; `RCODE` do upstream; erro → `SERVFAIL`. Para `qtype CNAME`,
    só o CNAME.
  - Resposta preserva a `Question` do pedido tal como veio (caixa 0x20
    incluída: `SetReply` já copia). `Truncate(tamanho)`: tamanho anunciado no
    OPT do cliente (mínimo 512), 512 sem OPT, 65535 em TCP.
  - Não cachear nada: o cache é do Unbound.
- Cada decisão vira um `Event` no anel (últimos 1000) — **`pass` só entra no
  anel se `LogAllowed`** — e, para `block`/`rewrite` (e `pass` se
  `LogAllowed`), uma linha no `LogFile`:
  `2026-12-01T10:00:00-03:00 block client=10.10.20.50 user=joao group=restrito q=www.youtube.com type=A reason=app:youtube`
  O `qname` é gravado na forma **escapada** do miekg (nunca desescapado), e
  qualquer `\n`/`\r` é removido por construção. Arquivo criado com **0600**;
  rotação ao passar de 10 MB (`.1`..`.3`) e **remoção dos rotacionados mais
  velhos que `LogRetentionDays`**. Se `/var` for RAM disk (pfSense permite),
  o tamanho total fica em 10 MB.
- Readiness **[v2]**: depois de `Start()`, o proxy sonda o upstream
  (`localhost. A`; sucesso = qualquer resposta DNS válida, independentemente
  do RCODE). Só então chama `anchor.Load()`. Repete a sondagem a cada 15 s;
  3 falhas seguidas → `anchor.Flush()` + `Error`; recuperação → `Load()`.
- `Stats` ganha `Dropped`, `Refused`, `LastUpstreamErrorAt`, `Ready bool`.

### 7.1 Anchor do pf (`internal/dnsproxy/anchor.go`) **[v2]**

```go
type Anchor struct{...}
func NewAnchor(pfctl, name string, rules []string, logf func(string, ...any)) *Anchor
func (a *Anchor) Validate() error  // pfctl -a <name> -n -f <arquivo>
func (a *Anchor) Load() error      // grava /var/db/guarita/dns-rdr.conf e pfctl -a <name> -f <arquivo>
func (a *Anchor) Flush() error     // pfctl -a <name> -F nat
func (a *Anchor) Loaded() (bool, error) // pfctl -a <name> -sn tem alguma linha?
```

Reconciliação: a cada 30 s e quando `/tmp/rules.debug` muda (o daemon já
observa esse arquivo na fase 1), se o proxy está pronto e `Loaded()` é false →
`Load()`; se não está pronto e `Loaded()` é true → `Flush()`. Em `Stop`, no
SIGTERM e em `defer` no `main`: `Flush()`. Se `rdr_rules` está vazio, nada é
carregado.

---

## 8. Regras pf (hook `guarita_filter_rules($type)` em `guarita.inc`) **[v2]**

Declarado no `guarita.xml`:
`<filter_rules_needed>guarita_filter_rules</filter_rules_needed>`.

O pfSense chama a função com `$type` ∈ `nat`, `pfearly`, `filter` e valida o
texto devolvido com `pfctl -nf` num arquivo que já traz as tabelas/aliases. Se
a validação falhar, o pfSense **descarta todas as regras daquele tipo** e só
registra em `/var/log/system.log` e `/tmp/rules.packages.Guarita` — por isso
(a) toda regra tem de ser sintaticamente perfeita, (b) a GUI roda o mesmo
teste ao salvar (§11) e (c) a aba Bloqueios mostra esse arquivo quando existir.

| `$type` | Onde entra | Usamos para |
|---|---|---|
| `nat` | seção de NAT, **depois** dos port forwards do usuário | `rdr-anchor "guarita/*"` |
| `pfearly` | **primeiras** regras de filtro, antes das do usuário | bloqueios por grupo (QUIC, DNS externo, DoT/DoQ) |
| `filter` | **depois** das regras do usuário | nada |

A função inteira roda dentro de `try { } catch (\Throwable $e) { log_error(); return ''; }`.

### `nat`

Se o filtro está habilitado (independentemente do estado do processo):

```
rdr-anchor "guarita/*"
```

Só isso. As regras de verdade vão para o JSON em `dns.rdr_rules` e o daemon
as carrega no anchor `guarita/dns` quando estiver pronto.

### `dns.rdr_rules` (gerado pelo PHP, uma linha por elemento)

Para cada interface selecionada (`convert_friendly_interface_to_real_interface_name`
→ `em1`; pular interface sem nome real ou sem IPv4 — `get_interface_ip()`
vazio — e registrar aviso):

```
no rdr on em1 inet proto { tcp udp } from { <exceções de origem> } to any port 53
no rdr on em1 inet proto { tcp udp } from any to { <exceções de destino> } port 53
rdr pass on em1 inet proto { tcp udp } from any to (self) port 53 -> 127.0.0.1 port 5300
```

- `(self)` em vez de `(em1)`: captura DNS dirigido a **qualquer** endereço do
  firewall (WAN, VIP, outra interface), que o Unbound responderia sem filtro.
  O pfSense usa `(self)` nas próprias regras.
- Modo `redirect_all`: o último `to (self)` vira `to any`.
- Exceções: `redirect_exempt_src` (origens: DCs, servidores, impressoras;
  **pré-preenchido** pelo PHP com o host do servidor LDAP configurado) e
  `redirect_exempt_dst` (destinos). Aliases são **expandidos para endereços
  literais** pelo PHP (`filter_expand_alias_array`), porque dentro do anchor
  não há macros; só aliases de tipo host/network/urltable; mais de 200
  endereços → aviso e truncagem. Linha `no rdr` omitida se a lista estiver
  vazia. Nunca usar negação de lista (`! { a, b }`): o pf expande numa regra
  por elemento e o resultado não é o esperado.
- Só `inet` (§2.3).

### `pfearly` (por política de grupo, conforme as opções)

Só para políticas cujo grupo está em `guarita_groups()` **e** cujo alias
`guarita_<grupo>` existe em `aliases/alias`; `_unknown` não gera regras.
Forma exata, **`log` entre `in` e `quick`** (gramática do pf:
`action dir logquick ...`; o pfSense escreve `block in log quick`):

```
pass  in       quick on em1 inet proto { tcp udp } from <guarita_restrito> to { (self), <exceções de origem e destino> } port 53   # antes do force_dns
block in [log] quick on em1 inet proto udp from <guarita_restrito> to any port 443                 # block_quic
block in [log] quick on em1 inet proto { tcp udp } from <guarita_restrito> to any port 53          # force_dns
block in [log] quick on em1 inet proto { tcp udp } from <guarita_restrito> to any port 853         # block_dot (DoT e DoQ)
```

`force_dns` sem o `pass` anterior cortaria o DNS da estação para um DC em outra
VLAN; com o `pass` explícito para as exceções não há negação. Se não houver
exceções, o `pass` fica só com `(self)`.

E, por interface selecionada (não por grupo), quando `block_dns_v6` está ligado (§2.3):

```
block in quick on em1 inet6 proto { tcp udp } from any to (self) port 53
```

### Validação ao salvar (`guarita_validate_dns`, `guarita_validate_policy`) **[v2]**

- Interfaces: recusar as que têm gateway (`interface_has_gateway($friendly)`)
  — com `rdr pass` o firewall viraria resolvedor aberto na WAN; recusar
  interface sem nome real ou sem IPv4 (em vez de omitir em silêncio);
  `redirect_all` só em interfaces internas.
- Porta de escuta válida e ≠ 53; `upstream` `ip:porta`; `block_ip` IPv4.
- Upstream em `127.0.0.1`/`::1`: exigir `unbound/enable` **ou**
  `dnsmasq/enable`; se Unbound com `active_interface` específico, exigir que
  contenha `all` ou `lo0` (senão ele não escuta em localhost e todo `pass`
  vira SERVFAIL); derivar a porta padrão de `unbound/port` (ou `dnsmasq/port`);
  avisar se `disable_auto_added_access_control` estiver ligado.
- Port forwards do usuário nas interfaces selecionadas com destino porta 53
  (`nat/rule`, inclusive aliases de porta): **avisar** listando-os — eles
  vencem o `rdr-anchor` (regras `nat` de pacote entram depois) e desviam o
  tráfego do filtro.
- Exceções: cada linha é IP, rede ou alias de tipo host/network/urltable
  (`alias_get_type`); aliases de porta/URL-ports recusados.
- Política: um grupo por política; domínios válidos (`is_hostname` ou
  `^([a-z0-9_-]+\.)+[a-z0-9-]+$`, convertidos para punycode); recusar
  `youtube_mode != off` junto com app `youtube`/`google_video` ou
  `block_domains` cobrindo os nomes reescritos; avisar quando `allow_domains`
  cobre nomes reescritos.
- Recusar excluir um grupo ou uma lista referenciados por política (mensagem
  diz quais).
- **Auto-teste**: montar o texto dos três tipos com as opções salvas, prefixar
  `table <guarita_x> persist` para cada tabela referenciada e rodar
  `/sbin/pfctl -nf <arquivo>`; erro aparece no formulário e o salvamento é
  recusado. O mesmo para `dns.rdr_rules` com `pfctl -a guarita/dns -n -f`.
- Antes de gravar o JSON: escrever em `.tmp`, rodar
  `/usr/local/sbin/guaritad -test -config <tmp>`; se falhar, manter o JSON
  anterior e mostrar o erro. Se passar, renomear e SIGHUP.

### Reinstalação e boot

`install_package_xml()` grava `filter_rule_function` no `config.xml` só na
instalação (`pkg add -f` do `install.sh` passa por ele). Como garantia,
`guarita_resync_config()` confere `installedpackages/package/<id>/filter_rule_function`
e grava `guarita_filter_rules` se faltar.

**Migração 0.1.x → 0.2.0 [v2]:** `guarita_install()` **não** cria
`installedpackages/guaritadns/config/0`; sem ela, `enable` é vazio, o hook
devolve `''`, o JSON sai com `dns.enabled=false` e nada muda no firewall até o
administrador abrir a aba Filtro DNS. O `verify-on-pfsense.sh` tem um cenário
para isso (§13).

### Cron de vigilância **[v2]**

`guarita_resync_config()` instala, com `install_cron_job()`, a cada minuto:
`/usr/local/pkg/guarita/dns-watch.sh`, escrito pelo PHP:

```sh
#!/bin/sh
# Esvazia o anchor do Guarita se nao ha guaritad escutando na porta do filtro.
PORT=<listen_port>
if /sbin/pfctl -a guarita/dns -sn 2>/dev/null | grep -q rdr; then
    if ! /usr/bin/sockstat -4 -l -P udp -p "$PORT" 2>/dev/null | grep -q guaritad; then
        /sbin/pfctl -a guarita/dns -F nat
        /usr/bin/logger -t guarita-dns-watch "guaritad nao escuta na porta $PORT; anchor esvaziado"
    fi
fi
```

Removido (cron e arquivo) quando o filtro é desligado e na desinstalação.

---

## 9. API local (`internal/apilocal`) **[v2]**

Acrescentar à interface `Backend`:

```go
DNSStatus() DNSStatusInfo
DNSRecent(n int) []dnsproxy.Event
DNSTest(ip netip.Addr, name string, qtype uint16) dnsfilter.Decision
DNSUpdateLists() error
```

```go
type DNSStatusInfo struct {
	Enabled   bool              `json:"enabled"`
	Running   bool              `json:"running"`   // proxy escutando
	Ready     bool              `json:"ready"`     // upstream respondeu à sondagem
	Anchored  bool              `json:"anchored"`  // regras carregadas no anchor
	Error     string            `json:"error,omitempty"`
	Problems  []string          `json:"problems"`  // config.DNSConfig.Problems
	Stats     dnsproxy.Stats    `json:"stats"`
	Filter    dnsfilter.Status  `json:"filter"`
	Apps      []dnsfilter.App   `json:"apps"`
	RdrRules  []string          `json:"rdr_rules"`
}
```

| Caminho | Resposta |
|---|---|
| `GET /dns/status` | `DNSStatusInfo` |
| `GET /dns/recent?n=100` | `[Event]`, mais recente primeiro, n ≤ 1000 |
| `GET /dns/test?ip=10.0.0.5&name=www.youtube.com&type=A` | `Decision` em JSON (`action`,`target`,`reason`,`policy`,`user`,`group`) |
| `POST /dns/update-lists` | `{"ok":true}` ou `{"error":"..."}`; síncrono, timeout 120 s |

`guarita_api($path, $timeout = 5, $method = 'GET')` passa a aceitar o método.

---

## 10. Integração no `cmd/guaritad/main.go`

- Na partida, se `cfg.DNS.Enabled`: `dnsfilter.New` com `lookup` baseado em
  `sessions.Lookup` devolvendo `groups = [grupo vencedor]` (a sessão já guarda
  só ele); `dnsproxy.New` com `Anchor` configurado; `Start()`. Falha no `Start`
  **não** derruba o daemon: a fase 1 continua; `DNSStatus().Error` expõe;
  tentar de novo a cada 30 s.
- Laço `UpdateLists(ctx, false)` a cada 10 min, e uma vez logo após subir.
- `SIGHUP`: `engine.Reload(cfg.DNS, cfg.Groups)`; se `Listen`/`Upstream`
  mudaram, `Stop` (que esvazia o anchor) + `New` + `Start`; se `Enabled`
  passou a false: `Flush()` do anchor, espera 1 s, `Stop`; se passou a true,
  criar e subir. Se `RdrRules` mudou, `Flush()` + `Load()`.
- `-test` passa a imprimir também `DNS.Problems` (um por linha, prefixo
  `aviso:`) e devolve 0 se o essencial estiver válido.
- Sinais já tratados na fase 1 continuam iguais; o `defer` do `main` chama
  `Flush()` do anchor.

---

## 11. Interface do pfSense (PHP/XML)

Abas, em todas as páginas (XML `<tabs>` e `display_top_tabs`):
Configuracoes, Grupos, **Filtro DNS**, **Politicas**, **Listas**, Sessoes,
Status, Agentes, **Bloqueios**. Textos de `<tabs>`, `<menu>` e `<service>`
em **ASCII** (`build/check-config-ascii.py`); rótulos e ajudas podem ter
acentos.

**Toda string vinda da API ou do usuário** passa por
`htmlspecialchars($s, ENT_QUOTES | ENT_HTML5, 'UTF-8')` ao virar HTML e por
`json_encode($s, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)`
ao entrar em JavaScript — inclusive `qname`, `user`, `reason`, `target` e o
texto do filtro **[v2]**. Um nome DNS pode conter `<`, `>`, `"`: sem isto, uma
estação da LAN injetaria script na sessão do administrador do firewall.

### `guaritadns.xml` → `installedpackages/guaritadns/config/0`

| campo | tipo | notas |
|---|---|---|
| `enable` | checkbox | **vazio por padrão**; a ajuda repete a topologia exigida (§1.1) |
| `interfaces` | interfaces_selection, multiple | sem padrão; validação recusa WAN/gateway |
| `redirect_all` | checkbox | redireciona todo DNS da rede, não só o dirigido ao firewall |
| `redirect_exempt_src` | textarea | origens que escapam (DCs, servidores); pré-preenchido com o host LDAP |
| `redirect_exempt_dst` | textarea | destinos que escapam |
| `unknown_scope` | textarea | redes em que `_unknown` vale; padrão: redes das interfaces selecionadas |
| `listen_port` | input | padrão 5300 |
| `upstream` | input | padrão derivado de `unbound/port` (ou dnsmasq) |
| `block_mode` | select | nxdomain / zero / ip |
| `block_ip` | input | só IPv4 |
| `log_allowed` | checkbox | com aviso: registra o histórico de navegação de cada pessoa |
| `log_retention_days` | input | padrão 30 |
| `block_dns_v6` | checkbox | padrão ligado; bloqueia DNS IPv6 dirigido ao firewall nas interfaces filtradas (§2.3) |
| `watchdog_note` | info | Service Watchdog e o cron de vigilância |

### `guaritapolicies.xml` → `installedpackages/guaritapolicies/config[]`

| campo | tipo | notas |
|---|---|---|
| `group` | select_source | grupos configurados + `_unknown` ("IPs sem usuario identificado") |
| `name` | input | |
| `apps` | select_source multiple | de `guarita_apps_list()`; itens `shared` mostram a nota |
| `lists` | select_source multiple | de `guarita_dns_lists_list()` |
| `block_domains` | textarea | |
| `allow_domains` | textarea | |
| `youtube_mode` | select | off / moderate / strict |
| `safesearch` | checkbox | |
| `block_quic` | checkbox | regra pf |
| `force_dns` | checkbox | regra pf |
| `block_dot` | checkbox | regra pf (TCP e UDP 853) |
| `log_blocks` | checkbox | `log` nas regras pf |
| `descr` | input | |

A lista de políticas (pkg.php) mostra também os grupos **sem** política, com
"nenhuma (permitido)", para o administrador perceber o que não está filtrado.

### `guaritalists.xml` → `installedpackages/guaritalists/config[]`

| campo | tipo | notas |
|---|---|---|
| `name` | input | `^[a-zA-Z0-9_]{1,32}$`, único |
| `type` | select | url / domains |
| `url` | input | https:// |
| `allow_insecure` | checkbox | permite http://, com aviso |
| `format` | select | auto / hosts / domains / adblock |
| `update_hours` | input | padrão 24 |
| `domains` | textarea | |
| `descr` | input | |

### `guarita_dnslog.php` (aba Bloqueios)

- Painel: habilitado / escutando / pronto / anchor carregado / erro;
  `Problems`; contadores (inclusive `Dropped`, `Refused`, último erro de
  upstream); **por interface selecionada**, se o `rdr` está no anchor e
  consultas recebidas de fora do loopback; alerta se habilitado há mais de 10
  min com zero consultas de fora do loopback; conteúdo de
  `/tmp/rules.packages.Guarita` se existir; listas (nome, domínios,
  descartados, atualizada em, erro) e botão **Atualizar listas agora**.
- Tabela dos últimos eventos (`/dns/recent?n=200`) com filtro por texto.
- Testador: IP + nome (+ tipo) → `/dns/test` → ação, motivo, política.
- Link para o log em disco; explicação de como desligar o filtro e do que
  continua aberto (DoH por IP, VPN, IPv6, SNI).

### `guarita.inc`

- `guarita_write_config()` monta a seção `dns` (inclusive `rdr_rules`,
  `bypass_sources` = exceções de origem, `unknown_scope`, `protected_zones`,
  `http_proxy`), passando textos por `guarita_config_safe_text()` onde forem
  para o `config.xml`.
- `guarita_filter_rules($type)` (§8), com `try/catch`.
- `guarita_resync_config()`: `filter_configure()` sempre que Filtro DNS,
  Políticas ou Listas forem salvos; instala/remove o cron de vigilância;
  garante `filter_rule_function`; ordem ao desligar: JSON → SIGHUP →
  `filter_configure()`.
- `guarita_write_rcfile()`: **não** chama mais `rc.filter_configure`
  (o anchor dispensa).
- Fontes para `select_source`: `guarita_apps_list()`,
  `guarita_dns_lists_list()`, `guarita_groups_list_for_policy()`.
- `guarita_api($path, $timeout = 5, $method = 'GET')`.
- Validações de §8.

### `guarita.priv.inc`

Acrescentar `page-services-guarita-dnslog` (`guarita_dnslog.php*`) e incluir
os novos XMLs em `page-services-guarita`.

---

## 12. Build, empacotamento e versão

- `VERSION` → `0.2.0`; `main.Version` default `0.2.0-dev`.
- `build/build.sh`: `apps.json` entra pelo `find` em `files/`; roda
  `check-config-ascii.py` também nos três XMLs novos; valida `apps.json`
  (`python3 -I`: JSON válido, ids únicos, domínios com ≥ 2 rótulos, notas
  ASCII).
- `build/install.sh`: cria `/var/db/guarita/lists`.
- `go.mod`: `github.com/miekg/dns` e `golang.org/x/net` diretos após `go mod tidy`.

---

## 13. Testes exigidos **[v2 ampliado]**

Go (`go test ./...`, com `-race` no CI local):

- `config`: `Sanitize` descarta política de grupo inexistente, lista
  duplicada, URL http sem `allow_insecure`, `rdr_rules` com `$`; desliga
  `Enabled` com `upstream` inválido; `block_ip` IPv6 → nxdomain; `Problems`
  descreve cada caso; `Load` **nunca** falha por causa da seção dns.
- `dnsfilter`: sufixo (exato, subdomínio, `notyoutube.com`, `youtube.com.evil.com`,
  caixa, ponto final, nome escapado `\.`, punycode); ordem (protegida vence
  tudo; reescrita vale para todo qtype; exceção anula bloqueio mas não
  reescrita; `_unknown` só dentro de `unknown_scope`; `bypass`; grupo sem
  política → pass; loopback); canário DoH; parsers dos três formatos com a
  **lista real do StevenBlack** no teste (fixture pequena com o cabeçalho
  `127.0.0.1 local`) → `local` descartado; entradas de 1 rótulo e zonas
  protegidas descartadas e contadas; `Reload` sob `-race` com `Decide`
  concorrente; `recover` no `Decide`; `CheckRedirect` recusa https→http.
- `dnsproxy` com upstream falso (`dns.Server` do miekg): pass preserva ID e
  caixa da pergunta; TCP do cliente → UDP no upstream e TCP só com TC; block
  nos três modos (NXDOMAIN com SOA cujo owner é a regra; NODATA com SOA em
  zero/ip; AAAA vazio em ip); OPT e DO ecoados, AD=0; rewrite para A, AAAA,
  HTTPS(65) e CNAME; `RD=0` de não-loopback → REFUSED; `opcode UPDATE`
  encaminhado sem decidir; truncagem sem EDNS; retentativa única em
  `connection refused`; timeout → SERVFAIL; `Dropped` acima de 4096 em voo;
  `Start` falha inteiro se um endereço estiver ocupado; `Anchor` com `pfctl`
  falso: `Load` só após sondagem OK, `Flush` em `Stop`/falha de sondagem,
  reconciliação quando `Loaded()` diverge.
- Log: arquivo 0600; rotação; remoção por `LogRetentionDays`; `qname`
  escapado; nenhuma linha quebrada por nome com `\n`.

Integração (`build/integration-test.sh`):

- upstream DNS falso em Python (`A 192.0.2.1` para qualquer nome) em
  `127.0.0.1:15353`; `pfctl` falso que registra `-a guarita/dns -f/-F/-sn`;
  `dns.enabled` com uma política para `padrao` bloqueando `youtube`, outra
  `_unknown` com `youtube_mode=strict` e `unknown_scope` = `10.10.20.0/24`;
  consulta UDP real de loopback → pass; `/dns/test` para IP com sessão →
  `block app:youtube`; IP sem sessão dentro do escopo → `rewrite`
  `restrict.youtube.com`; fora do escopo → `unknown:out-of-scope`;
  `/dns/status` com `ready=true` e `anchored=true` e o `pfctl` falso tendo
  recebido `-f`; derrubar o upstream falso → em ≤ 45 s `anchored=false` e
  `-F nat` no log do `pfctl` falso; subir de novo → `anchored=true`; SIGHUP
  com `enabled=false` → `-F nat` **antes** de o socket fechar; SIGHUP com
  política órfã → daemon continua, `problems` lista o descarte.

Dentro do pfSense (`build/verify-on-pfsense.sh`, novo bloco, com restauração):

- **auto-teste do hook**: `php -r` chamando `guarita_filter_rules()` para
  `nat`/`pfearly`/`filter` com **todas** as opções ligadas (`log_blocks`,
  `force_dns`, `block_quic`, `block_dot`, exceções com alias e IP,
  `redirect_all`) e `pfctl -nf` sobre `table <...> persist` + regras →
  exit 0; `/tmp/rules.packages.Guarita` **não** existe após `filter_configure()`;
- `grep 'rdr-anchor "guarita/\*"' /tmp/rules.debug`;
- `pfctl -a guarita/dns -sn` mostra o `rdr pass ... -> 127.0.0.1 port 5300`;
- `drill -p 5300 @127.0.0.1 www.youtube.com` responde (loopback → pass);
- `/dns/test?ip=192.168.99.50&name=www.youtube.com` → `block`;
  `name=www.google.com` → `pass`; política strict → `rewrite`;
  `name=dc01.<zona do AD>` → `allow:protected`;
- `block_quic` → `grep "block in log quick on .* from <guarita_teste> to any port 443" /tmp/rules.debug`;
- **porta ocupada**: subir um `nc -ul 5300` antes de reiniciar o daemon →
  `anchored=false`, anchor vazio, DNS das estações segue direto no Unbound;
- **SIGKILL**: `kill -9` no daemon → rodar `dns-watch.sh` → anchor vazio;
- **upgrade 0.1.1**: `config.xml` de fase 1 (sem `guaritadns`) + `pkg add -f`
  → nenhuma linha `guarita` em `/tmp/rules.debug` além das tabelas da fase 1,
  `dns.enabled=false` no JSON, daemon rodando, tabelas repostas;
- `/var/log/guarita-dns.log` existe com modo 0600.
- Tudo restaurado no fim.

---

## 14. Documentação

- `README.md`: fase 2 entregue (tabela de fases); seção "Filtro DNS por
  grupo" com a **topologia exigida** (§1.1) antes das instruções; o que
  **continua aberto** (DoH por IP, VPN, IPv6, SNI); Service Watchdog; como
  desligar; a regressão de origem no Unbound/pfBlockerNG (todas as consultas
  chegam ao Unbound como 127.0.0.1: ACLs por sub-rede e relatórios por IP do
  pfBlockerNG deixam de distinguir clientes nas interfaces filtradas).
- `docs/REGRAS.md`: reescrever a seção do YouTube — agora é política de DNS;
  as rotas de fuga passam a ser opções da política.
- `docs/DNS.md` (novo): arquitetura, anchor e falhas, decisão passo a passo,
  zonas protegidas, formatos de lista e fontes, modos de bloqueio (efeito de
  `zero` em Linux/macOS: 0.0.0.0 conecta no próprio host), DNSSEC
  (resolvedores intermediários validadores precisam estar nas exceções de
  origem), LGPD (finalidade, retenção, quem lê o log, `log_allowed`),
  diagnóstico (`drill`, `pfctl -a guarita/dns -sn`, `/dns/test`, log),
  limites.
- `docs/TESTE-LOCAL.md`: fase F (DNS): topologia, política, teste cruzado por
  usuário no YouTube, QUIC, `redirect_all` com DC, matar o daemon e observar
  o cron, Unbound preso a interfaces.

---

## 15. Fatos verificados no fonte (não precisa reverificar)

| Fato | Onde |
|---|---|
| `discover_pkg_rules($type)` valida o texto do pacote com `pfctl -nf` num arquivo que já traz as tabelas/aliases; falha = `log_error` + `/tmp/rules.packages.<pkg>` + descarte do tipo inteiro | `272_etc_inc_filter.inc` ~4874; `etc_inc_filter.inc` ~6149 |
| `pfearly` entra no início de `filter_rules_generate()`; `filter` por último (`pfc_pkglate`); `nat` depois dos port forwards do usuário | `272_etc_inc_filter.inc` 494/2882/3737; `etc_inc_util.inc` ordem das categorias |
| O pfSense emite `rdr-anchor "tftp-proxy/*"`, `rdr-anchor "miniupnpd"`, `nat-anchor "natearly/*"`, `anchor "openvpn/*"`: daemons gerenciam as próprias regras em anchors | `272_etc_inc_filter.inc` 2200-2205, 2595, 2886, 3740 |
| Gramática do pf: `pfrule: action dir logquick ...` → `block in log quick`; `RDRANCHOR string interface af proto fromto` | FreeBSD `sbin/pfctl/parse.y` 2347, 1100 |
| O pfSense usa `(self)` nas próprias regras (`to (self)`, `from (self)`) | `272_etc_inc_filter.inc` |
| O Squid emite `rdr pass on $if inet proto tcp from any to !($if) port 80 -> 127.0.0.1 port 3128` e passa na validação | `squid.inc` ~2364 |
| `rdr pass` passa o pacote traduzido **sem** avaliar as regras de filtro | pf.conf(5), TRANSLATION |
| `is_process_running()` = `pgrep -anx`: verdadeiro desde o fork | `272_etc_inc_util.inc` 65-72 |
| `install_cron_job()` existe em 2.7.2 e 2.9 | `services.inc` |
| Unbound do pfSense: `access-control: 127.0.0.1/32 allow_snoop` e `::1 allow_snoop` só se `disable_auto_added_access_control` desligado; com `active_interface` específico, só escuta nos IPs escolhidos (`lo0` precisa estar marcado) | `272_unbound.inc` 258-287, 906 |
| `get_interface_ip`, `get_interface_ipv6`, `convert_friendly_interface_to_real_interface_name`, `/etc/rc.filter_configure` existem nas duas versões | `interfaces.inc`, `src/etc` |
| `miekg/dns v1.1.62`: `Client.Exchange` devolve `ErrId` se o ID difere; `Msg.Truncate`, `SetReply`, `SetRcode`, `IsEdns0`, `SetEdns0`, `Copy`; `Server.UDPSize` default 512 (ajustar), `ReadTimeout`, `MaxTCPQueries`, `MsgInvalidFunc`; pacote que não parseia não chega ao handler; `QDCOUNT≠1` → FORMERR pela biblioteca | módulo em `$(go env GOMODCACHE)` |
| FreeBSD descarta pacote cujo destino, após o pf, é `::1` em interface não-loopback (`in6_setscope` em `ip6_input.c` depois de `pfil_mbuf_in`) | `sys/netinet6/ip6_input.c`, `scope6.c` |

---

## 16. Divisão do trabalho

| Agente | Escreve | Não toca |
|---|---|---|
| **A — motor** | `internal/dnsfilter/*` (substitui `engine.go`), testes | `config.go` (pronto), dnsproxy, main, PHP |
| **B — proxy, anchor e integração** | `internal/dnsproxy/*` (substitui `server.go`, cria `anchor.go`), testes; `cmd/guaritad/main.go`; `internal/apilocal/apilocal.go`; testes de `config` para `Sanitize` | dnsfilter, PHP |
| **C — pfSense** | `guarita.inc`, `guaritadns.xml`, `guaritapolicies.xml`, `guaritalists.xml`, `guarita_dnslog.php`, abas nos XMLs/PHP existentes, `guarita.priv.inc`, `dns-watch.sh` (gerado pelo PHP) | Go, docs |
| **D — dados, testes, docs** | `apps.json`, `build/build.sh`, `build/integration-test.sh` (+ upstream falso e `pfctl` falso em Python), `build/verify-on-pfsense.sh`, `README.md`, `docs/REGRAS.md`, `docs/DNS.md`, `docs/TESTE-LOCAL.md`, `VERSION` | Go, PHP |

Os quatro trabalham em paralelo sobre os stubs; nenhum muda os tipos ou as
assinaturas públicas de `dnsfilter.go`, `dnsproxy.go` e `config.go` sem
registrar aqui (B pode **acrescentar** campos a `Stats` e tipos novos em
`anchor.go`). A integração final (`go build`, `go test -race`, integração,
build do tarball) é feita depois, sobre o conjunto.

---

## 17. Achados da revisão descartados ou adiados, e por quê

| Achado | Decisão |
|---|---|
| Restringir o `rdr` a `from <tabela dos IPs com política>` para preservar a origem no Unbound/pfBlockerNG para quem não é filtrado | Adiado: exige tabela-união mantida pelo daemon e tratamento de `_unknown` sem negação de lista. Documentada a regressão (§14). |
| Correlacionar sessão IPv4↔IPv6 pela MAC/nome da estação | Adiado para quando houver redirecionamento IPv6 (§2.3). |
| DoH por IP do provedor via tabela pf | Adiado: lista de IPs precisa de fonte mantida; documentado como aberto. |
| Enviar o log de bloqueios pelo syslog do pfSense em vez de arquivo próprio | Descartado: volume por consulta; arquivo próprio com 0600, rotação e retenção atende. |
| Emitir `rdr` sem `pass` para as regras de LAN do administrador valerem para o DNS | Descartado nesta fase: exigiria `pass` em `pfearly` para `127.0.0.1:5300`; documentado o efeito do `rdr pass`. |
