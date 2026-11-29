/*
©AngelaMos | 2026
remediation.go

Rotation guidance for leaked secrets, keyed by rule ID

Each supported rule maps to the steps a team should take after the secret is
exposed: rotate it at the provider, update the consumers, check for misuse,
and document. Rules without a specific entry get generic guidance. The text
is static; nothing is fetched at runtime.

Key exports:
  Remediation - steps, a documentation link and an optional CLI check
  For - returns the guidance for a rule ID

Connects to:
  reporter/terminal.go, reporter/json.go, reporter/sarif.go - print the guidance
    when --remediate is set
*/

package remediation

// Remediation is the guidance shown under a finding.
type Remediation struct {
	Steps      []string
	DocURL     string
	CLICommand string
}

// generic applies when a rule has no provider-specific entry.
var generic = Remediation{
	Steps: []string{
		"Revogue ou rotacione o segredo no provedor que o emitiu",
		"Atualize todos os serviços que usavam o valor antigo",
		"Verifique os logs de acesso do provedor por uso indevido",
		"Remova o valor do código e carregue-o de variáveis de ambiente ou de um cofre",
		"Se o valor já foi commitado, considere-o comprometido mesmo após remover o arquivo: " +
			"o histórico git ainda o contém",
	},
}

var byRule = map[string]Remediation{
	"aws-access-key-id": {
		Steps: []string{
			"Acesse o Console AWS: IAM → Usuários → Credenciais de segurança",
			"Crie uma nova chave de acesso",
			"Atualize todos os serviços que usam a chave antiga",
			"Desative a chave antiga (não a delete ainda)",
			"Após 24-48 horas sem problemas, delete a chave antiga",
			"Verifique a nova chave com o comando abaixo",
		},
		DocURL:     "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
		CLICommand: "aws sts get-caller-identity",
	},
	"aws-secret-access-key": {
		Steps: []string{
			"Acesse o Console AWS: IAM → Usuários → Credenciais de segurança",
			"Crie um novo par de chaves e desative o antigo",
			"Atualize os serviços que usam o par antigo",
			"Delete o par antigo após a validação",
		},
		DocURL:     "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
		CLICommand: "aws sts get-caller-identity",
	},
	"github-pat-classic": {
		Steps: []string{
			"Acesse GitHub: Settings → Developer settings → Personal access tokens",
			"Revogue o token vazado",
			"Crie um token novo com o menor escopo necessário",
			"Atualize os workflows e ferramentas que o usavam (secrets do repositório)",
			"Revise o log de auditoria da conta por ações feitas com o token",
		},
		DocURL:     "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
		CLICommand: "gh auth status",
	},
	"stripe-live-secret": {
		Steps: []string{
			"Acesse o dashboard Stripe: Developers → API keys",
			"Gire a chave secreta (roll key) para gerar uma nova e revogar a antiga",
			"Atualize os serviços com a nova chave",
			"Confirme que a chave antiga foi desativada no dashboard",
		},
		DocURL: "https://stripe.com/docs/keys",
	},
	"gcp-api-key": {
		Steps: []string{
			"Acesse Google Cloud Console: APIs & Services → Credentials",
			"Crie uma nova chave de API com restrições de API e de aplicação",
			"Atualize os serviços e exclua a chave antiga",
			"Revise o uso da chave antiga no painel de faturamento",
		},
		DocURL: "https://docs.cloud.google.com/docs/authentication/api-keys",
	},
	"slack-bot-token": {
		Steps: []string{
			"Acesse api.slack.com/apps e abra o app dono do token",
			"Revogue o token em OAuth & Permissions e reinstale o app",
			"Atualize o serviço com o novo token",
		},
		DocURL: "https://api.slack.com/authentication/token-types",
	},
}

// For returns the guidance for ruleID. Rules without a specific entry get
// the generic guidance, so every finding has something to show.
func For(ruleID string) Remediation {
	if r, ok := byRule[ruleID]; ok {
		return r
	}
	return generic
}
