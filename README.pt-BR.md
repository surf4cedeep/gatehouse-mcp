<p align="center">
  <img src="docs/img/logo.svg" alt="Gatehouse" width="120" height="120">
</p>

<h1 align="center">Gatehouse</h1>

<p align="center"><strong>Suas IAs web trabalhando no seu PC.</strong><br><em>O olho que guarda a chave.</em></p>

<p align="center">
  <a href="README.md">English</a> / Português (BR)
</p>

<p align="center">
  <a href="PROVA.md">Prova</a> · <a href="https://github.com/surf4cedeep/gatehouse-mcp/issues">Issues</a> · <a href="SECURITY.md">Segurança</a> · <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/release-v1.0.0-5E6BFF" alt="release">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="license">
  <a href="https://github.com/surf4cedeep/gatehouse-mcp/actions/workflows/ci.yml"><img src="https://github.com/surf4cedeep/gatehouse-mcp/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
</p>

O Gatehouse é um gateway local que deixa as IAs que você já usa no navegador (Claude, ChatGPT, Gemini e outras) trabalharem nos seus arquivos — com você no comando: cada IA tem permissões próprias, ações destrutivas pausam esperando a sua decisão, e as alterações de arquivos feitas pelo Gatehouse podem ser desfeitas.

Um único arquivo, um único endereço HTTPS, nenhum custo fixo. O núcleo é gratuito e completo.
Eu construí o Gatehouse porque uso Claude, ChatGPT e Gemini no navegador todo dia e cansei de ficar colando código entre eles e meu editor. Eu queria eles trabalhando nos meus arquivos de verdade — mas nas minhas regras: cada IA vê só o que eu permito, qualquer ação destrutiva espera meu clique, e eu posso desfazer o que elas alteram. Uso no meu próprio PC todo dia; os números abaixo foram medidos nele, inclusive os em que o Gatehouse perde.

— Bruno, Surface Group


![Início do Gatehouse](docs/img/inicio_frame.png)

![Fluxo de aprovação: a IA pede, você decide, o desfazer restaura o arquivo](docs/img/aprovacao.gif)

*O contador do Início compara com reenviar arquivos inteiros toda vez; contra um servidor MCP competente a mediana medida das sessões é −27,3%. As duas bases estão no [PROVA.md](PROVA.md).*

*A pausa de aprovação, gravada num PC de verdade: o ChatGPT pede para apagar um arquivo e o Gatehouse espera a decisão antes de qualquer coisa rodar.*

## Índice

- [O que ele faz](#o-que-ele-faz)
- [Números medidos](#números-medidos)
- [Instalar e primeiro uso](#instalar-e-primeiro-uso)
- [Integrações](#integrações)
- [Como funciona](#como-funciona)
- [Quando algo dá errado](#quando-algo-dá-errado)
- [Privacidade](#privacidade)
- [Estado](#estado)

## O que ele faz
- **Um endereço para todas as IAs.** Claude, ChatGPT e Gemini conectam no mesmo endereço HTTPS e enxergam as ferramentas que você liberou para cada uma — arquivos, memória e os servidores MCP que você agregar.
- **Permissões por IA.** Ler, editar, terminal e controle são interruptores separados por IA, com pasta aprovada, limite de chamadas e modo de aprovação (sempre, só o sensível, ou nenhuma — registro sempre ligado, cópias de desfazer ligadas por padrão).
- **Aprovar, negar, desfazer.** Antes de alterar um arquivo, o Gatehouse guarda uma cópia. Negar preserva o arquivo intacto; desfazer restaura com um clique. A cópia é um interruptor por IA, ligado por padrão. Desligue numa IA que mexe com arquivos grandes e você poupa o disco, com um custo: o que aquela IA alterar não pode ser desfeito, e o cartão de aprovação, a página dela e o histórico avisam. O desfazer cobre exatamente os arquivos alterados pelas ferramentas de arquivo do Gatehouse (criar, editar, renomear, apagar). Não cobre comandos do terminal, MCPs agregados nem nada fora do seu PC (mensagens enviadas, uploads, mudanças remotas).
- **A mesma IA continua a mesma.** Reconectar mantém permissões, pasta, limites e histórico, e encerra o acesso anterior. Nome igual vindo de outro endereço espera a sua escolha.
- **Agrega seus MCPs.** Servidores MCP locais e remotos entram num registro só, com ligar/desligar por ferramenta, leitura ou escrita, e marca de sensível. A IA web conecta uma vez e alcança tudo.
- **Skills sob demanda.** Guias e roteiros em `.gatehouse/skills/` carregam em camadas: a IA vê o catálogo enxuto e puxa só a seção que precisa.
- **Economia medida.** Ler por mapa, receber só o que mudou, e catálogo enxuto. No painel, a economia aparece em tokens (estimativa declarada); em Configurações, os bytes medidos e o método.

![Memória e MCPs agregados](docs/img/mcps_frame.png)

![Economia por fluxo](docs/img/economia_fluxos.png)

![Economia por sessão](docs/img/economia_sessoes.png)

## Números medidos
Benchmark reproduzível no repositório: `python -m gatehouse.benchmark`. Ele sobe o Gatehouse e um servidor MCP de referência simples, que sempre devolve o arquivo inteiro, e mede os dois do mesmo jeito: requisição + resposta, mesma regra de gzip, duas bases (sem compressão, que é o que o modelo lê, e gzip, que é o que trafega) e latência chamada a chamada. Método completo, todos os fluxos e os pisos em [PROVA.md](PROVA.md).

| Fluxo | Redução sem compressão | Redução com gzip |
|---|---:|---:|
| Achar e ler uma função num arquivo de 100 KB | **96,3%** | **71,3%** |
| Reler 25 KB sem mudança (releitura condicional ligada; vem desligada) | **97,0%** | **69,9%** |
| Achar um símbolo no projeto | **99,5%** | **93,7%** |
| Sessão composta (achar, reler, buscar, editar) | **86,3%** | **68,2%** |
| MCP agregado, consultar e reconsultar | **44,5%** | −4,2% |
| Catálogo de ferramentas (1 listagem) | **48,6%** | **52,3%** |
| Reler 25 KB sem mudança (padrão) | −0,6% | −6,9% |
| Listar pasta de 40 arquivos (1ª vez) | −83,2% | −34,6% |
| Ler e editar um arquivo de 5 KB | −0,7% | −6,9% |
| Criar arquivo de 500 B | −13,9% | −13,9% |

**Sessões inteiras, contra um servidor competente.** A tabela acima compara com um servidor simples. `python -m gatehouse.session_benchmark` roda sessões de trabalho completas também contra um servidor MCP com leitura por faixa, grep e busca de símbolo. Mediana da redução de tokens por sessão, com catálogo e instruções na conta (negativo = o Gatehouse gasta mais):

| Sessão | Contra o simples | Contra o competente |
|---|---:|---:|
| Logs, JSON e CI volumosos | **97,7%** | **91,2%** |
| Longa no mesmo módulo (15–25 turnos) | **91,4%** | −27,7% |
| Renomear em 8–11 arquivos | **79,6%** | −43,8% |
| Debug entre 4–6 arquivos | **55,5%** | −32,2% |
| Pior caso: MCP agregado, arquivos < 5 KB | −13,6% | −9,2% |
| Todas as sessões | **79,6%** | −27,3% |

Contra um servidor competente, o Gatehouse só economiza tokens em saídas volumosas; no resto, o que ele acrescenta é permissão, aprovação, desfazer e um endereço único para todas as IAs, e isso custa tokens. São sessões de roteiro. As reais também rodaram: 45 tarefas (análise de logs, debug e edições longas de vários turnos) no ChatGPT, Gemini e Claude web em 2026-12-18, cada uma conferida contra um gabarito. 44 de 45 fecharam corretas, contando as repetições; cada tentativa falha — incluindo um modelo que editou arquivos sem ser pedido — e os defeitos que as sessões expuseram estão nomeados no [PROVA.md](PROVA.md). Uma sessão de benchmark em cinquenta também teve uma edição que não entrou, causa não confirmada e sem reprodução em 472 sessões seguintes; ela está nomeada lá também. As falhas — incluindo um modelo que editou arquivos sem ser pedido — e os defeitos que as sessões expuseram estão nomeados no [PROVA.md](PROVA.md).

Onde o Gatehouse perde, também está medido: cada conversa paga cerca de 1.200 tokens de catálogo e instruções e cada resposta, cerca de 48 de metadados (22–51 conforme a ferramenta); por isso criar arquivo, editar arquivo pequeno e listar pasta pequena ainda custam mais que no servidor direto. Respostas cortadas por tamanho não contam como economia.

![Economia medida e Inspetor de Fio](docs/img/economia_frame.png)

## Instalar e primeiro uso
1. **Baixe** o `Gatehouse.exe` da [versão mais recente](https://github.com/surf4cedeep/gatehouse-mcp/releases/latest). É um arquivo só: sem instalador, sem permissão de administrador. Se quiser ter certeza de que é o arquivo original, confira o SHA-256 das notas da versão.
2. **Abra.** Se o SmartScreen do Windows avisar, escolha *Mais informações → Executar assim mesmo* (o app ainda não é assinado pela Microsoft). Na primeira abertura o Gatehouse cria sua casa em `%USERPROFILE%\.gatehouse` e abre uma configuração em 3 passos:
   - **Boas-vindas** → *Começar*.
   - **Rede** → *Entrar na minha rede* abre o login da sua rede privada (Tailscale) dentro do app e fecha sozinho ao terminar; a tela passa a mostrar o seu endereço HTTPS. *Usar só neste PC* pula esta etapa (só IAs locais).
   - **Verificação** → um autoteste lista cada conferência; a que falhar mostra o próprio botão de correção. Depois, *Ir para o Início*.
3. **Conecte a primeira IA.** Clique em **Adicionar IA**, copie o endereço HTTPS e cole na sua IA como servidor MCP remoto (conector personalizado) — Claude, ChatGPT ou Gemini. Quando a IA entrar, o Gatehouse mostra *Nova IA web quer se conectar*: aprove e essa IA aparece na lateral com as próprias permissões.
4. **Escolha a pasta aprovada** em *Configurações → Preferências → Pasta aprovada* e o que essa IA pode fazer (ler, editar, terminal) na página dela. Ações destrutivas pausam esperando a sua decisão no Início.

Fechar a janela encerra todos os processos do Gatehouse. Nada inicia com o Windows.

## Integrações
Guias de configuração para cada integração:

<table>
  <tr>
    <td align="center" width="25%"><img src="docs/img/icons/claude.svg" width="34" height="34"><br><a href="docs/guias/claude.md"><strong>Claude</strong></a><br>OAuth · MCP</td>
    <td align="center" width="25%"><img src="docs/img/icons/openai.svg" width="34" height="34"><br><a href="docs/guias/chatgpt.md"><strong>ChatGPT</strong></a><br>OAuth · MCP</td>
    <td align="center" width="25%"><img src="docs/img/icons/gemini.svg" width="34" height="34"><br><a href="docs/guias/gemini.md"><strong>Gemini</strong></a><br>OAuth · MCP</td>
    <td align="center" width="25%"><img src="docs/img/icons/openviking.svg" width="34" height="34"><br><a href="docs/guias/openviking.md"><strong>OpenViking</strong></a><br>MCP agregado · memória</td>
  </tr>
  <tr>
    <td align="center"><img src="docs/img/icons/mcp.svg" width="34" height="34"><br><a href="docs/guias/mcp-generico.md"><strong>Qualquer MCP</strong></a><br>stdio · HTTP</td>
    <td align="center"><strong>Programas locais</strong><br>Chave manual · MCP</td>
    <td align="center"><strong>Skills</strong><br>Carregamento progressivo</td>
    <td align="center"><strong>Sua memória</strong><br>Agregada, governada</td>
  </tr>
</table>

As IAs web conectam uma vez, no endereço único do Gatehouse. A memória (OpenViking) e qualquer outro servidor MCP viajam na mesma conexão, sob as mesmas permissões, aprovações e economia.

## Como funciona
- **Um arquivo só.** `Gatehouse.exe` (Windows) com núcleo e rede embutidos. Abriu, ele cria a casa em `.gatehouse`, sobe o nó próprio com HTTPS e mostra o endereço único para conectar suas IAs.
- **Nada liga sozinho.** Sem o app aberto, nenhum processo do Gatehouse existe: sem serviço, sem tarefa agendada, sem entrada de inicialização. Fechar encerra tudo — ou, se você ligar a opção, minimiza para a bandeja e o *Sair* da bandeja encerra tudo.
- **Modos de aprovação explícitos.** Ações destrutivas pausam esperando sua decisão por padrão. O modo "Nenhuma" por IA é uma escolha deliberada sua e também pula essas pausas (as cópias de desfazer e a auditoria continuam; a elevação continua pausando); ele nunca é o padrão de uma IA nova. Edições fluem com cópias de desfazer; apagar e sobrescrever pausam.
- **Sem modelo embutido.** Aprovações e resumos são determinísticos. Busca semântica, quando você quiser, vem da sua memória externa — nunca de um modelo escondido.
- **Atualização assinada e backup restaurável.** Os manifestos de atualização são assinados (Ed25519) e verificados por hash, com reversão automática se uma nova versão não passar no autoteste; a v1.0.0 sai sem manifesto de atualização — a atualização dentro do app liga na primeira versão construída em CI. backup versionado com segredos cifrados por senha (ChaCha20-Poly1305).

![Rede e rota](docs/img/rede_frame.png)

### O paradigma: Ponte Viva + Envelope de Eficiência
Tudo o que atravessa o Gatehouse passa pelo mesmo envelope — arquivos, memória, MCPs agregados e skills:

1. **Conexão que fica.** Sessões persistentes com retomada transparente: nada de reabrir túnel a cada chamada.
2. **Referência em vez de repetição.** Cada leitura tem revisão e identificador: a IA consulta o trecho que precisa, sem reler o todo.
3. **Eventos, não espera.** Trabalhos longos e aprovações avisam quando terminam, sem a IA ficar perguntando.
4. **Orçamento e freio.** Cada sessão tem orçamento de bytes e um disjuntor contra loops — a economia é infraestrutura invisível, sempre ligada.

E a superfície que a IA enxerga é acolhedora por desenho: descrições simples e legítimas, recusas que indicam exatamente qual interruptor você pode ligar, e nenhum vocabulário de contorno.

![Skills sob demanda](docs/img/skills_frame.png)

## Quando algo dá errado

- **O SmartScreen do Windows avisa na primeira abertura.** O app ainda não é assinado pela Microsoft. Escolha *Mais informações → Executar assim mesmo* e, se quiser ter certeza de que o arquivo é o original, confira o SHA-256 das notas da versão.
- **A IA diz que uma ferramenta sumiu depois de você mudar permissões.** Os clientes web fixam a lista de ferramentas por conversa. Comece uma conversa nova naquela IA — sem desconectar e reconectar o conector. O Gatehouse também mostra a correção exata na página da IA.
- **A primeira conexão pede configuração na Tailscale.** IAs web precisam de certificados HTTPS e do Funnel liberado na sua conta Tailscale, um ajuste único de conta. A etapa de verificação do Gatehouse nomeia o que falta e linka a página exata da Tailscale.
- **A IA não consegue usar o terminal.** O terminal começa desligado para IAs novas. Ligue o interruptor *Terminal* na página da IA no Gatehouse; no ChatGPT, ative também o `run_terminal` na lista de ferramentas do próprio conector.
- **Uma chamada parece travada.** Provavelmente está esperando a sua decisão: ações destrutivas pausam no Início, e o ícone da barra de tarefas pisca enquanto houver pendência. Aprove ou negue ali e a IA continua.
- **As ferramentas de memória recusam gravar.** No preset Web padrão a memória lê e grava, e esquecer continua pausando para a sua aprovação. Se uma gravação for recusada, confira o modo de memória na página da IA.

## Privacidade

O Gatehouse roda no seu PC e não envia telemetria. Seus arquivos, chaves e o registro de auditoria ficam em `.gatehouse`, na sua máquina; o único tráfego é a conexão MCP entre as suas IAs e o seu PC. As IAs web chegam por Tailscale Funnel: um endereço HTTPS público que serve apenas as rotas MCP e de login, sempre atrás do seu login no Gatehouse e das permissões por IA; o painel, seus arquivos e todo o resto nunca ficam expostos. Detalhes e modelo de ameaças: [SECURITY.md](SECURITY.md).

## Estado
Versão 1.0.0 em preparação de lançamento. O núcleo é gratuito e completo sob Apache-2.0; o Premium (suporte e conveniência) chega depois, sem travar nada essencial — é suporte, não código fechado.

![Configurações](docs/img/configuracoes_frame.png)


## Política de assinatura de código (planejada)

Somente artefatos construídos pelo GitHub Actions a partir de uma versão com tag deste repositório público são enviados para assinatura; binários construídos localmente nunca são assinados. A assinatura será feita pelo SignPath, com certificado emitido para a SignPath Foundation, depois que o mantenedor aprova cada versão, assim que a aplicação for aprovada. Até lá as versões saem sem assinatura e o SHA-256 nas notas da versão é a conferência de integridade.

Assinatura de código gratuita fornecida por [SignPath.io](https://about.signpath.io), certificado por [SignPath Foundation](https://signpath.org).

---

*Gatehouse.*
