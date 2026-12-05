# ssh-monitor-agent

Agente C++17 que coleta eventos de autenticação do sshd (journald ou `/var/log/auth.log`/`secure`),
persiste numa fila SQLite local e envia em lotes por HTTPS para a API central. Implementa a
especificação `Especificacao_Agente_SSH_CPP.docx` v1.0 (MVP).

## Build

```sh
sudo apt install -y cmake g++ pkg-config libsystemd-dev libcurl4-openssl-dev libsqlite3-dev nlohmann-json3-dev libgtest-dev
cmake -S . -B build && cmake --build build -j
ctest --test-dir build --output-on-failure          # testes unitários
tests/integration/run.sh build/ssh-monitor-agent     # ponta a ponta contra API mock (HTTPS)
cd build && cpack                                    # gera ssh-monitor-agent_<versão>_amd64.deb
```

## Instalação no cliente

```sh
curl -fLO https://github.com/marciohickstein/threat-watch/releases/latest/download/ssh-monitor-agent_amd64.deb
sudo apt install ./ssh-monitor-agent_amd64.deb   # cria usuário ssh-monitor; NÃO inicia o serviço
sudo ssh-monitor-agent register --url https://monitor.exemplo.com   # token lido do stdin, sem eco
sudo systemctl enable --now ssh-monitor-agent
sudo ssh-monitor-agent status
journalctl -u ssh-monitor-agent -f
```

Comandos: `run`, `register`, `status`, `validate-config`, `version`. Todos aceitam `--config PATH`
(padrão `/etc/ssh-monitor/agent.json`, ver `config/agent.json.example`).

| Caminho | Conteúdo |
|---|---|
| `/usr/bin/ssh-monitor-agent` | binário |
| `/etc/ssh-monitor/agent.json` | configuração (root:ssh-monitor 0640, conffile) |
| `/var/lib/ssh-monitor/credential.json` | URL da API, agentId e credencial (ssh-monitor 0600) |
| `/var/lib/ssh-monitor/events.db` | fila + checkpoints (SQLite WAL) |

**Fonte arquivo** (`"source": "file"`): o serviço não roda como root nem no grupo `adm`. Conceda leitura mínima
e persistente na rotação: `setfacl -m u:ssh-monitor:r /var/log/auth.log` e, em `/etc/logrotate.d/rsyslog`,
`postrotate ... setfacl -m u:ssh-monitor:r /var/log/auth.log`. O grupo `systemd-journal` (fonte journal)
dá leitura ampla ao journal: avalie esse risco.

**Nginx (80/443)**: liste os access logs em `"nginxAccessLogs": ["/var/log/nginx/access.log"]` (formato padrão
`combined`; outros formatos são ignorados). Cada requisição vira um evento `service: "http"`, `eventType: "http_request"`
com `httpStatus` e `path` (com query string, até 2048 bytes). Leitura, herdada pelos arquivos que o logrotate recria:
`setfacl -m u:ssh-monitor:rx /var/log/nginx && setfacl -m u:ssh-monitor:r /var/log/nginx/*.log &&
setfacl -d -m u:ssh-monitor:r /var/log/nginx` (o `-d` só vale para arquivos novos; o `*.log` cobre os atuais).
**Não inclua o log do vhost do próprio threat-watch** (`threatwatch.access.log`): cada envio do agente geraria uma
linha nova, que viraria evento, num ciclo sem fim. Atenção ao volume: num site movimentado a fila local (`maxQueueBytes`)
enche mais rápido e, quando enche, a coleta SSH também pausa.

## Atualização automática

O pacote instala o `ssh-monitor-agent-update.timer` (diário, com atraso aleatório de até 2 h). Ele roda
`/usr/lib/ssh-monitor/update.sh`, que compara o `VERSION` da última GitHub Release com a versão instalada e, se a
da release for maior, baixa e instala o `.deb` (`apt-get install`, mantendo o `agent.json` local). O `postinst`
reinicia o agente; fila, checkpoint e credencial são preservados. Nunca faz downgrade.

- Forçar agora: `sudo systemctl start ssh-monitor-agent-update && journalctl -u ssh-monitor-agent-update -n 20`
- Desligar numa máquina: `sudo systemctl disable --now ssh-monitor-agent-update.timer`
- Publicar uma versão: subir `VERSION` em `CMakeLists.txt`, fazer merge na `main`, depois
  `git tag v<versão> && git push origin v<versão>`. A CI confere que a tag bate com o pacote e cria a Release.
- Máquinas em versões anteriores à 0.3.0 não têm o timer: instale a 0.3.0 uma vez à mão.

Sem assinatura GPG: a confiança vem do HTTPS do GitHub e de só o dono do repositório poder publicar releases.

Remoção: `apt remove` para o serviço e mantém fila/identidade; `apt purge` apaga `/var/lib/ssh-monitor` e
`/etc/ssh-monitor`. Revogue a credencial na API antes do purge.

## Contrato com a API

- `POST /api/v1/agents/register`, `Authorization: Bearer <token de instalação>`, body `{hostname, os, version}`,
  resposta `{agentId, credential}`.
- `POST /api/v1/events/batch`, `Bearer <credential>`, body `{"events":[...]}`, resposta
  `{"acceptedIds":[...], "rejectedIds":[{"eventId","reason"}]}`. Só IDs aceitos saem da fila; rejeitados vão para a
  tabela `rejected` (isolados, visíveis no `status`). Entrega pelo menos uma vez: **a API deve deduplicar por
  (agente, eventId)**.
- `POST /api/v1/agents/heartbeat` a cada 60 s: versão, uptime, fila, último envio/evento, erros, lacunas
  (`gaps`), `unknownDropped` e estado do coletor.
- 408/429/5xx/rede → backoff exponencial com jitter (até 5 min). 401/403 → para de enviar e loga erro
  (re-registrar). Outros 4xx no lote → divide o lote até isolar o evento culpado.

## Comportamento

- **Parser** (`src/parsers/ssh_parser.cpp`): `authentication_failed`, `invalid_user`, `authentication_accepted`,
  `connection_closed`, `unknown`. Ancora no último ` port ` porque o nome de usuário é controlado pelo atacante.
  Valida IPv4/IPv6 com `inet_pton`. Mensagens acima de 16 KiB são truncadas e marcadas com `"truncated": true`.
  Linhas PAM são ignoradas porque duplicam as do sshd. Eventos `unknown` não levam texto bruto. Linhas típicas de scanner trazem `sourceIp`/`sourcePort` e um
  `reason` de lista fechada: `kex_negotiation_failed`, `invalid_banner`, `auth_timeout`, `no_identification`, `protocol_mismatch`.
  Os demais `unknown` saem sem dados, no máximo 60 por minuto;
  o excedente é contado em `unknownDropped`.
- **Checkpoint**: o evento e a posição (cursor do journal ou `dev:inode:offset`) são gravados na mesma transação.
  Sem checkpoint, a leitura começa no fim; `"backfill": true` lê desde o início.
- **Rotação de arquivo**: o arquivo antigo é drenado até o EOF antes de trocar de arquivo, inclusive `<arquivo>.1`
  quando a rotação ocorreu com o agente parado. Truncamento ou cursor perdido incrementam `gaps` e geram um log.
- **Limite da fila** (100 MB ou 7 dias): a coleta pausa e nada é descartado. Durante a pausa vale a retenção da
  própria origem (journald/logrotate). Se a escrita falhar, por exemplo com o disco cheio, o mesmo lote é
  regravado até ter sucesso.
- **Confiança na origem**: no journal, o nome do programa (`SYSLOG_IDENTIFIER`) pode ser forjado por qualquer
  usuário (`logger -t sshd`). Por isso ele só é aceito junto com um campo que o próprio journald preenche: a
  unidade `ssh.service`/`sshd.service` (linhas antes do login) ou o executável `_EXE` do sshd (linhas depois do
  login, quando o `sshd-session` já está em `session-N.scope`). O agente lê também os journals por usuário, porque
  a desconexão é gravada pelo processo do sshd que roda como o usuário. Na fonte arquivo não dá para distinguir
  uma linha de `logger -t sshd` de uma linha real do sshd; prefira journal.
- Duas threads, cada uma com sua conexão SQLite. Nenhuma transação fica aberta durante HTTP.
  SIGTERM/SIGINT encerram de forma limpa.

## Fora do MVP / pendente

Ainda falta:
- Assinatura do pacote (GPG), RPM, ARM64, rotação automática de credencial e SBOM.
- Homologação na matriz de distribuições (AC01, AC06, AC07): não declarar compatibilidade antes dela.
- Decisões pendentes da especificação: domínio da API, política de retenção/LGPD e limites finais de recursos.
