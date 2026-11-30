# Extensões implementadas

Este guia descreve como cada desafio de `04-CHALLENGES.md` foi resolvido: o que
foi construído, onde está no código, como testar e qual conceito ele ensina.
O enunciado continua em `04-CHALLENGES.md`; este arquivo é a resolução.

## Como rodar e testar

Pré-requisitos: Go 1.25+ e [`just`](https://github.com/casey/just). Opcionais:
`golangci-lint` (lint) e `actionlint` (validação de workflows).

```bash
# Build e execução
just build                       # gera bin/portia
./bin/portia --help
./bin/portia scan testdata/      # escaneia um diretório
./bin/portia git .               # escaneia o histórico git
./bin/portia scan-all            # precisa de .portia/repos.toml (veja abaixo)
./bin/portia config rules        # lista regras (custom marcadas)

# Testes
go test -race -count=1 ./...     # suíte completa
just ci                          # lint + testes (o mesmo que o CI roda)

# Validação do workflow de GitHub Actions
go install github.com/rhysd/actionlint/cmd/actionlint@latest
sudo apt install shellcheck      # opcional: analisa os blocos run:
actionlint
```

Um scan do próprio repositório deve sair com código 0, porque
`.portia/config.toml` já ignora exemplos falsos:

```bash
./bin/portia scan -q --exit-code .; echo $?   # esperado: 0
```

`scan-all` precisa de uma lista de repositórios. Crie `.portia/repos.toml`:

```toml
[[repos]]
path = "/home/voce/projetos/app"

[[repos]]
url = "https://github.com/OWNER/REPO"
branch = "main"
depth = 50
```

Cada entrada usa `path` (diretório local) ou `url` (clonado temporariamente).
O nome da entrada vem do último componente do caminho ou da URL. Se dois
repositórios tiverem o mesmo nome, o relatório usa `app-1` e `app-2`.

**Atenção:** o `.portia.toml` (ou `.portia/config.toml`) é procurado no diretório
de execução, não em cada repositório. Com `scan-all`, a mesma allowlist vale
para todas as entradas.

## Desafio 1: Hook de pre-commit

**Arquivos:** `scripts/install-hook.sh`, `.pre-commit-hooks.yaml`,
`internal/cli/root.go` (flags `--exit-code` e `--quiet`), `internal/cli/git.go`.

- O script instala um hook que roda `portia git --staged --exit-code --quiet`.
  Ele usa `git rev-parse --git-path hooks/pre-commit`, então funciona também em
  worktrees.
- `--exit-code` faz o processo sair com 1 quando há achados. Sem a flag, o
  código é sempre 0.
- `--quiet` suprime banner e spinner. Eles são escritos no stdout, então, sem
  essa correção, corrompiam a saída `-f json` e `-f sarif` (há teste de
  regressão: `TestJSONOutputIsPureJSON`).
- `.pre-commit-hooks.yaml` expõe o hook `portia` para o framework `pre-commit`.

**Testar:**

```bash
bash scripts/install-hook.sh     # dentro de um repositório git
git commit --allow-empty -m test # sem segredos: passa
```

Para o framework `pre-commit` (ainda não testado de ponta a ponta no projeto):

```bash
pip install pre-commit
pre-commit try-repo /home/renan/Documentos/Secrets portia --files <arquivo>
```

**Conceito:** git hooks são scripts executáveis cujo código de saída decide se a
ação continua. Um código diferente de zero aborta o commit.

## Desafio 2: Regras customizadas em YAML

**Arquivos:** `internal/rules/custom.go`, `internal/rules/custom_test.go`,
`internal/cli/custom_rules_test.go`.

- Regras ficam em `.portia/rules.yml`. Campos desconhecidos são erro
  (`KnownFields(true)`), para que um erro de digitação não seja ignorado.
- Um ID que já existe nas regras embutidas é erro, e nada é registrado
  parcialmente.
- Arquivo ausente não é erro: o projeto simplesmente não tem regras extras.

**Testar:** `go test ./internal/rules/ -run Custom`, e
`./bin/portia config rules`. Se houver um `.portia/rules.yml`, as regras dele aparecem marcadas como `(custom)`. Este repositório não tem esse arquivo, então nenhuma aparece.

**Conceito:** validação estrita de configuração. Um YAML tolerante demais
esconde erros de digitação que viram regras que nunca disparam.

## Desafio 3: Cache incremental

**Arquivos:** `internal/cache/scan.go`, `internal/source/directory.go`,
`internal/cli/scan.go`.

- Guarda, por arquivo, o hash SHA-256 do conteúdo. Arquivos inalterados são
  pulados.
- Só arquivos **sem achados** entram no cache. Guardar achados gravaria
  segredos em disco.
- A chave inclui a versão do binário e um fingerprint das regras ativas. Mudar
  qualquer um invalida o cache.
- Escrita por arquivo temporário e `rename`, com permissão 0600.
- O fingerprint inclui as regras e a allowlist. Trocar qualquer um deles
  invalida o cache. Antes da correção, trocar a allowlist não invalidava, e
  achados continuavam escondidos (`internal/rules/registry.go`, `Fingerprint`).
- Desligável com `--no-cache`. O diretório `.portia-cache/` é ignorado pelo
  próprio scanner.

**Testar:** `go test ./internal/cache/ ./internal/source/ -run Cache`. Rode
`./bin/portia scan testdata/` duas vezes e compare o tempo com `--no-cache`.

**Conceito:** cache de conteúdo com chave de invalidação. Armazenar o mínimo
necessário (só o que não é sensível) é parte do projeto.

## Desafio 4: Atribuição com git blame

**Arquivos:** `internal/blame/blame.go`, `internal/blame/blame_test.go`,
`internal/reporter/*.go`.

- `--blame` associa cada achado ao último commit que alterou aquela linha, com
  autor e data.
- Um achado só recebe atribuição se o texto da linha no HEAD for idêntico ao
  texto lido pelo scanner. Se o working tree estiver diferente, a linha não é
  atribuída (evita atribuir ao commit errado).
- Arquivos fora de git, não rastreados ou em repositórios sem commits são
  ignorados silenciosamente.

**Testar:** `go test ./internal/blame/`. Os testes criam repositórios reais com
go-git.

**Conceito:** a linha de referência é o HEAD; alinhar por número de linha sem
conferir o texto gera atribuições erradas quando o arquivo muda.

## Desafio 5: Múltiplos repositórios (`scan-all`)

**Arquivos:** `internal/cli/scanall.go`, `internal/config/repos.go`,
`internal/cli/scanall_test.go`.

- Lê `.portia/repos.toml`, com entradas `[[repos]]` por `path` ou `url`.
- Escaneia em paralelo, com `--parallel` (padrão 4), usando `errgroup`.
- Uma falha em um repositório não cancela os outros. O erro é impresso, e o
  comando sai com código diferente de zero depois do relatório combinado.
- Entradas de caminho usam cache e `--blame`, como `scan`. Entradas `url` são
  clonadas em diretório temporário e apagadas ao final.
- Nomes repetidos recebem sufixo (`app-1`, `app-2`).

**Testar:** `go test ./internal/cli/ -run ScanAll`.

**Conceito:** concorrência limitada com `errgroup.SetLimit`. Cada goroutine
guarda o próprio resultado, sem compartilhar estado.

## Desafio 6: GitHub Action

**Arquivos:** `action.yml`, `.github/workflows/secrets-scan.yml`.

- Action composta: instala Go, compila o Portia, escaneia com `--exit-code
  --quiet` e envia SARIF para o Code Scanning com `upload-sarif`.
- O upload roda com `if: always()`, então um scan que falha ainda envia o
  relatório.
- Os caminhos com exemplos falsos ficam em `.portia/config.toml`, versionado.
  Assim a Action funciona sem `exclude` na linha do workflow.

**Testar:**

```bash
actionlint                       # valida os workflows
```

A lógica do passo de scan foi simulada localmente com `RUNNER_TEMP` e
`GITHUB_OUTPUT` falsos. Não há teste no GitHub real.

**Conceito:** composite actions reúnem passos reutilizáveis; permissões mínimas
no `permissions:` do job; `always()` controla quando um passo roda após uma
falha.

## Desafio 7: Sugestões de rotação (`--remediate`)

**Arquivos:** `internal/remediation/remediation.go`,
`internal/reporter/terminal.go`, `json.go`, `sarif.go`.

- `--remediate` mostra, por tipo de segredo, as etapas de rotação, o link da
  documentação do provedor e o comando de CLI quando existe.
- Os links foram verificados na documentação oficial. Um teste garante que cada
  regra mapeada existe nas regras embutidas.

**Testar:** `./bin/portia scan testdata/ --remediate`, e
`go test ./internal/remediation/ ./internal/reporter/`.

**Conceito:** o achado é só o começo; o que importa é revogar a credencial. Por
isso a orientação aparece junto do alerta.

## Desafio 8: Aho-Corasick para keywords

**Arquivos:** `internal/rules/ahocorasick.go`,
`internal/rules/ahocorasick_test.go`, `internal/rules/registry.go`.

- Antes, cada regra era testada contra todo o conteúdo. Agora um autômato
  Aho-Corasick encontra, em uma passada, quais keywords aparecem.
- O autômato é construído de forma preguiçosa, uma vez, e reconstruído quando
  regras mudam (`Register`, `Replace`).
- Um teste de equivalência compara o resultado com uma implementação linear
  sobre 300 conteúdos aleatórios. Um teste de concorrência cobre o acesso
  simultâneo.

**Testar:**

```bash
go test ./internal/rules/ -run 'Aho|Keyword' -race
go test ./internal/rules/ -bench 'MatchKeywords' -run '^$'
```

**Conceito:** algoritmo de múltiplos padrões. Ele troca tempo de construção por
uma busca que não depende do número de keywords.

## Correções feitas durante os desafios

Estas não estavam no enunciado, mas surgiram ao implementá-los:

- Banner e spinner escreviam no stdout e corrompiam JSON/SARIF.
- `[allowlist]` do `.portia.toml` nunca era aplicado.
- SARIF sem achados saía com `results: null`, que o GitHub rejeita.
- Alta entropia ignorava a allowlist, porque não tem regra nomeada.
- Constantes de alfabeto (`ABC...xyz`) eram tratadas como segredos. Agora
  `IsAlphabetLike` as ignora (`internal/rules/entropy.go`).
- O driver do SARIF tinha a versão fixa `1.0.0`. Agora vem do binário.
- Cache não invalidava ao mudar a allowlist: um scan com a allowlist deixava
  os arquivos marcados como limpos, e achados continuavam escondidos depois que
  ela era removida. Corrigido em `Registry.Fingerprint`, com teste de regressão.
