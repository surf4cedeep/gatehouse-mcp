# PROVA — números medidos do Gatehouse 1.0.0

Cada número desta página sai de um comando que você roda no próprio
repositório, ou diz na hora que não sai. Nada é estimado à mão nem copiado
de outra medição.

Medição desta página: 2026-12-19, com a cópia para desfazer desligada, que é o padrão. Windows 11 (26300), Python 3.13.15,
Go 1.27.5, Rust (cargo stable).

- [1. Economia por fluxo](#1-economia-por-fluxo)
- [2. Sessões inteiras](#2-sessões-inteiras)
- [3. Sessões reais](#3-sessões-reais--2026-12-18)
- [4. Comportamentos provados por teste](#4-comportamentos-provados-por-teste)
- [5. Suítes de teste](#5-suítes-de-teste)
- [6. Orçamentos](#6-orçamentos)
- [7. Inglês completo](#7-inglês-completo)
- [8. Executável](#8-executável)

## 1. Economia por fluxo

```
python -m gatehouse.benchmark          # tabela
python -m gatehouse.benchmark --json   # relatório completo
```

Critério de auditoria: os bytes devem bater com esta página em ±5%
(variam só alguns dígitos de hash, data e tempo dentro das respostas).
Latências dependem da máquina; a ordem de grandeza deve se repetir.

### O que é comparado

Cada fluxo roda duas vezes, em HTTP/1.1 keep-alive local, contra dois
servidores que o próprio benchmark sobe:

- **Gatehouse** — o servidor MCP real deste repositório.
- **Direto** — um servidor MCP de referência simples, escrito no
  próprio benchmark (`_DirectServer`), que faz o que um MCP de
  arquivos comum faz. `read_file` devolve o arquivo inteiro (uma
  cópia só, sem `structuredContent` duplicado — base conservadora),
  `list_directory` devolve linhas `[FILE] nome`, `edit_file` devolve
  o diff, `write_file` devolve uma linha. `tools/list` devolve o
  mesmo conjunto de ferramentas com as descrições completas e os
  esquemas crus dos MCPs agregados, e chamadas a MCPs agregados
  voltam cruas, como a IA receberia ligando direto neles.

Regras iguais para os dois lados:

- **Mesma compressão:** gzip nível 5 quando o cliente aceita e o
  corpo tem 256 B ou mais.
- **Requisição + resposta, sempre.** Conta os corpos JSON-RPC dos dois
  lados; cabeçalhos HTTP ficam fora dos dois lados.
- **Duas bases publicadas:** sem compressão (é o que o modelo lê; os
  tokens seguem esta base) e com gzip (é o que trafega na rede).
- **Latência medida chamada a chamada**, nos dois lados.
- **Corte não é economia.** Respostas de MCP agregado acima do limite
  são cortadas sem partir o JSON e entram no painel com economia zero.
  Nenhum fluxo abaixo usa resposta cortada. Leituras acima de 32 KiB são
  cortadas e continuam por `offset`; também entram com economia zero.

Corpus congelado gerado pelo benchmark: `tiny_500b.py` (513 B),
`small_5kb.py` (5.204 B), `medium_25kb.py` (26.458 B),
`large_100kb.py` (103.294 B) e `pasta_grande` (40 arquivos).

### Resultados

Bytes = requisição + resposta somadas no fluxo. Redução = 1 −
Gatehouse ÷ direto. Valor negativo = o Gatehouse gasta mais.

| Fluxo | Sem compressão GH / direto | Redução | Gzip GH / direto | Redução |
|---|---:|---:|---:|---:|
| Catálogo de ferramentas (1 listagem) | 2.920 / 5.709 | **48,9%** | 887 / 1.879 | **52,8%** |
| Achar e ler uma função, arquivo de 25 KB | 1.615 / 27.117 | **94,0%** | 964 / 1.789 | **46,1%** |
| Achar e ler uma função, arquivo de 100 KB | 3.894 / 105.159 | **96,3%** | 1.503 / 5.228 | **71,3%** |
| Reler 25 KB sem mudança (padrão) | 27.273 / 27.119 | −0,6% | 1.914 / 1.790 | −6,9% |
| Reler 25 KB sem mudança, releitura condicional **ligada** | 802 / 27.119 | **97,0%** | 538 / 1.790 | **69,9%** |
| Achar um símbolo no projeto | 699 / 138.643 | **99,5%** | 513 / 8.198 | **93,7%** |
| MCP agregado (stdio), consultar e reconsultar | 6.443 / 11.602 | **44,5%** | 997 / 957 | −4,2% |
| Memória OpenViking, consultar e reconsultar | 6.517 / 11.782 | **44,7%** | 1.030 / 1.044 | 1,3% |
| Sessão composta (achar, reler, buscar, editar) | 38.066 / 277.054 | **86,3%** | 5.242 / 16.419 | **68,1%** |
| Catálogo relistado 4× com etag | 860 / 22.836 | 96,2% | 860 / 7.520 | 88,6% |
| Listar pasta de 40 itens (1ª vez) | 2.217 / 1.210 | −83,2% | 449 / 335 | −34,0% |
| Relistar a mesma pasta sem mudança | 390 / 1.210 | 67,8% | 390 / 335 | −16,4% |
| Ler e editar um arquivo de 5 KB | 6.200 / 6.133 | −1,1% | 1.312 / 1.203 | −9,1% |
| Criar arquivo de 500 B | 944 / 806 | −17,1% | 944 / 806 | −17,1% |
| Skill progressiva vs monolítica (interno) | 3.661 / 14.471 | 74,7% | 1.079 / 696 | −55,0% |

**Leia junto com a seção 2.** Esta tabela compara com um servidor simples,
que sempre devolve o arquivo inteiro. Contra um servidor competente o
resultado por sessão é outro.

A releitura sem mudança só economiza com a flag `conditional_reread` ligada.
Ela vem **desligada**, e o motivo está no teste de caos, na seção 2.

### Pisos publicados

O benchmark falha (código de saída 1) se algum destes fluxos medir
abaixo do piso. "—" = sem promessa nessa base. Medição acima: **todos
os pisos atingidos**.

| Fluxo | Piso sem compressão | Piso gzip |
|---|---:|---:|
| Catálogo de ferramentas | 30% | 25% |
| Ler arquivo de 25 KB | 75% | 5% |
| Ler arquivo de 100 KB | 80% | 45% |
| Reler 25 KB com releitura condicional ligada | 92% | 50% |
| Achar um símbolo no projeto | 95% | 85% |
| MCP agregado (stdio) | 35% | — |
| Memória OpenViking | 35% | — |
| Sessão composta | 75% | 45% |

### O que os números dizem, sem maquiagem

- **Onde o Gatehouse ganha de verdade:** logs e JSON volumosos, contra
  qualquer servidor. Arquivos grandes, busca no projeto e sessões longas,
  só contra um servidor que lê o arquivo inteiro.
- **Onde perde:** cada resposta leva cerca de 51 tokens de cabeçalho e
  metadados, e toda conversa paga 1.199 de catálogo e instruções. Em
  operações pequenas — criar arquivo, editar arquivo pequeno, listar
  pasta pequena — isso custa mais do que economiza.
- **MCP agregado:** o conteúdo vai no texto e no `structuredContent`,
  porque há cliente web que só entrega o texto ao modelo. A primeira
  consulta custa o mesmo que no servidor direto, mais o envelope; a
  economia vem só da reconsulta sem mudança. Com gzip, o direto fica
  menor no fio.
- **Ferramentas nativas:** o corpo vai só no texto, uma vez. Um cliente que
  leia apenas o `structuredContent` recebe os metadados, não o conteúdo.
- **Catálogo relistado com etag** e **skill progressiva** ficam fora dos
  pisos (só valem para clientes que reenviam o etag / comparação interna).

### Latência (laço local, 127.0.0.1)

- Gatehouse, conexão mantida: p50 ≈ 22 ms; conexão nova por chamada:
  p50 ≈ 31 ms.
- Servidor direto, leitura inteira de 100 KB: p50 ≈ 1,3 ms.
- O Gatehouse é mais lento por chamada no laço local: confere
  permissões, reserva o orçamento da sessão, grava auditoria e o
  registro de economia em cada chamada. Pela internet a latência é
  dominada pela rota e não é medida aqui.

### No painel do app

- **Início** mostra tokens economizados como **estimativa**, com a
  base visível (bytes ÷ bytes por token da família do modelo: Claude
  3,6 · GPT 3,8 · Gemini 4,0 · outros 3,8). Nunca mostra bytes.
- **Configurações** mostra os bytes: `bytes_out` é a resposta final
  inteira; `wire_bytes` é o que passou de verdade pelo socket
  (requisição + resposta, cabeçalhos incluídos, depois do gzip).

## 2. Sessões inteiras

```
python -m gatehouse.session_benchmark    # sessões, ablação, listagem (~4 min)
python -m gatehouse.session_chaos        # perda de contexto (~1 min)
```

**Resumo: contra um servidor MCP competente, o Gatehouse gasta mais tokens em
4 dos 5 tipos de sessão; só ganha em logs e JSON volumosos (91,2%). A
mediana de todas as sessões é −27,6%.**

### Regras escritas antes da primeira rodada

O histórico deste repositório começa depois delas, então a ordem é
declaração nossa, não algo que você confira nos commits.

1. **Flag `conditional_reread`.** Só vira padrão se, no teste de caos, o
   estado obsoleto silencioso for 0 em todas as sessões **e** a taxa de
   sucesso com a flag ligada não ficar abaixo da taxa com ela desligada.
   *Estado obsoleto silencioso* = um passo em que o fluxo usa conteúdo que
   não está mais no contexto ou não é mais o do disco, sem que a resposta
   do servidor tenha avisado.
2. **Frase de efeito.** "85% de economia" só apareceria se a mediana por
   sessão, contra o servidor **competente**, fosse de 85% ou mais. Não é, e
   a frase não é feita em lugar nenhum.
3. **Dados extras na listagem de pasta** ficam só se a leitura cara evitada
   for maior que o custo extra.
4. **Sessão que erra não economiza.** Se o gabarito falhar, a sessão sai da
   conta de economia e entra na taxa de falha.

### Método

- **Sessão inteira**, não chamada isolada: um agente de roteiro com
  objetivo e gabarito. Ele só age sobre o texto que recebeu; se o servidor
  esconde algo necessário, a sessão falha. 10 sementes por tipo, as
  mesmas para todos, com a ordem invertida a cada semente.
- **Simples:** lê arquivo inteiro e busca devolvendo só caminhos.
  **Competente:** sem estado, com `stat`, leitura por faixa, `grep` com
  contexto, busca de símbolo, estrutura e várias trocas por edição.
- **Conta:** corpos JSON-RPC de ida e volta + catálogo + instruções do
  servidor, em tokens do tokenizador fixo `gh-lextok-1`. Ele não é de
  nenhum provedor; contra o `o200k_base` dá 0,90 a 1,25 conforme o texto.
- **Acerto pelo gabarito:** 50/50 nas seis configurações na rodada publicada. Numa rodada
  anterior, 1 das 50 sessões do Gatehouse entregue (refatoração, semente 6)
  falhou depois que uma edição não entrou. Não se repetiu em 472 sessões de
  refatoração seguintes, 460 delas com processos concorrentes, e a causa não foi confirmada.

### Redução de tokens por sessão

P10 / **mediana** / P90. Negativo = gasta mais; −100% é o dobro.

| Sessão-tipo | Contra o competente | Contra o simples |
|---|---:|---:|
| Debug entre 4–6 arquivos | −38,0 / **−32,4%** / −28,4 | 41,7 / **55,4%** / 65,1 |
| Longa, 15–25 turnos no mesmo módulo | −30,0 / **−27,9%** / −26,4 | 89,6 / **91,4%** / 92,6 |
| Refatoração em 8–11 arquivos | −47,0 / **−45,4%** / −44,4 | 77,4 / **79,3%** / 80,5 |
| Logs, JSON e CI volumosos | 89,7 / **91,2%** / 92,5 | 97,6 / **97,7%** / 97,9 |
| Pior caso (MCP agregado, arquivos < 5 KB) | −9,9 / **−9,3%** / −8,5 | −14,5 / **−13,7%** / −12,4 |
| **Todas as sessões** | −45,2 / **−27,6%** / 91,0 | −13,6 / **79,3%** / 97,7 |

Contando só o texto que chega ao modelo, sem os metadados, a mediana de
todas as sessões contra o competente é −24,3%.

### Chamadas, tamanho e tempo (mediana por sessão)

| Sessão-tipo | Tokens GH / comp. | Chamadas GH / comp. | Frio GH / comp. | Aquecido GH / comp. |
|---|---:|---:|---:|---:|
| Debug | 4.444 / 3.250 | 8 / 8 | 1.039 / 853 ms | 984 / 783 ms |
| Longa | 13.149 / 10.157 | 35 / 35 | 1.430 / 494 ms | 1.122 / 450 ms |
| Refatoração | 5.823 / 3.976 | 14 / 14 | 691 / 595 ms | 868 / 435 ms |
| Logs | 2.067 / 23.562 | 1 / 3 | 192 / 29 ms | 144 / 16 ms |
| Pior caso | 11.353 / 10.385 | 11 / 11 | 170 / 23 ms | 295 / 16 ms |

Latência: soma das chamadas, 3 sementes, uma sessão por vez.

### Quanto cada camada contribui

Mediana contra o competente. "Base" desliga o agrupamento do terminal e as
operações em lote; cada coluna soma uma camada à anterior. O produto é
entregue como na coluna "+ zoom".

| Sessão-tipo | Base | + pushdown | + zoom | + releitura condicional |
|---|---:|---:|---:|---:|
| Debug | −49,7% | −49,7% | −32,4% | −33,0% |
| Longa | −27,9% | −27,9% | −27,9% | −32,6% |
| Refatoração | −703,3% | −703,3% | −45,4% | −45,8% |
| Logs | −305,4% | 91,2% | 91,2% | 91,1% |
| Pior caso | −9,3% | −9,3% | −9,3% | −9,5% |

O resumo de saídas volumosas dentro do servidor (pushdown) é a camada que
ganha, e só em logs. A releitura condicional não ganhou nada nestas sessões:
os trechos são pequenos e o aviso custa quase o mesmo.

### Metadados por resposta

`structuredContent` + linhas de cabeçalho, mediana em tokens nas sessões:
`context_query` 22, `edit_file` 54, `list_directory` 48, `read_file` 51, `read_outline` 51, `run_terminal` 24, `write_file` 56. O teto é conferido em `tests/test_fixed_cost.py`. Hash, cobertura,
corte e continuação ficam de propósito: são a prova, não a repetição.

### Dados extras na listagem

Custam 1.124 tokens a mais e evitam 12.522 em leituras; pagaram em 9 de 10 sessões de triagem. Limite: o agente abre do menor para o maior e as pastas têm
arquivos gerados pequenos, que o tamanho sozinho não denuncia. Em pasta sem
esses arquivos os dados extras são só custo.

### Caos e a decisão da flag

20 sementes, 24 turnos, 480 passos por linha. Em cada turno a IA precisa do
conteúdo de uma função, e no meio o contexto é compactado, a conversa volta
atrás, o arquivo muda por fora ou a conexão cai. **Atento:** quando a resposta
avisa que o conteúdo pode não estar mais no contexto, relê. **Desatento:**
ignora o aviso.

| Perfil | Flag | Passos certos | Sessões certas | Obsoleto silencioso | Tokens (mediana) |
|---|---|---:|---:|---:|---:|
| Atento | desligada | 480/480 | 20/20 | 0 | 39.954 |
| Atento | ligada | 480/480 | 20/20 | 0 | 34.402 |
| Desatento | desligada | 480/480 | 20/20 | 0 | 39.954 |
| Desatento | ligada | 462/480 | 10/20 | 0 | 32.442 |

**Decisão: `conditional_reread` continua desligada.** Nenhum erro é silencioso,
mas no perfil desatento o sucesso cai de 100% para 96,2%. Aprovar só com o
perfil atento provaria o agente, não o mecanismo. A primeira rodada, durante o
desenvolvimento, achou um defeito real (um diff que não dizia sobre qual
versão se aplicava); foi corrigido e as mesmas sementes foram repetidas.

### Limites

- As sessões são de roteiro. Provam custo, sucesso e comportamento do servidor
  com chamadas certas; não provam como um modelo real navega. Para isso há a
  seção 3.
- Algumas ferramentas são parâmetro de uma listada (`tool_describe` sem nome
  mostra todas). Alguns parâmetros não estão no esquema curto: um cliente que
  recuse parâmetro fora do esquema não chega neles.
- Cinco destas sessões estão fixadas em teste. Se uma mudança mexer nelas, a
  suíte reprova até a tabela ser medida e publicada de novo.

## 3. Sessões reais — 2026-12-18

Esta seção não se reproduz com um comando: foram conversas de verdade, feitas
à mão em três serviços web.

45 tarefas roteirizadas (logs, debug e sessão longa × 5 sementes) executadas de verdade no ChatGPT, Gemini e Claude web, com gabarito conferido fora das IAs e teste final verificado no PC.

- **ChatGPT:** 15/15 sessões válidas. Uma tentativa de longa falhou (respondeu de `test_app.py` em vez de `regras.py` e a janela gratuita encheu); a repetição fechou 23/23.
- **Gemini:** 15/15 de primeira.
- **Claude:** 14/15. A longa-104 falhou duas vezes: ao ver o teste divergir, o Claude editou as regras sem ser pedido e o estado final saiu do gabarito. É comportamento do modelo, registrado como falha — não foi escondido nem "corrigido" no roteiro.
- As sessões também expuseram um problema de operação: uma cópia antiga do exe estava aberta e devolvia só resumos em texto. A auditoria que isso disparou achou buracos reais restantes (busca sem linhas no texto, configuração e avisos só no canal estruturado), corrigidos na v1.0.0 com testes de regressão.
- Limite honesto: as sessões via navegador não registram tokens; elas provam acerto e comportamento, não economia. Os números de economia desta página vêm do benchmark determinístico.

## 4. Comportamentos provados por teste

### Consulta de contexto (`tests/test_context_engine.py`)

Todos pelo `tools/call` que um cliente usa.

| Promessa | Como é provada |
|---|---|
| Cópia imutável | Fonte alterada: a consulta devolve o conteúdo antigo e diz "Desatualizado". |
| Identificador não perpetua acesso | Outra IA, subpasta reduzida ou permissão retirada: recusado com causa e próximo passo. |
| Plano é dado, não código | Operação ou parâmetro fora da lista fechada é recusado antes de rodar; limite estourado tem nome (`GH-CTX-02`); plano não sai da pasta aprovada. |
| Origem | Cada bloco traz fonte, hash da versão, cobertura e corte. |
| Falha nunca some em agregado | Linha de erro fica literal; erro que não coube é contado em voz alta; saída completa paginável. |
| Tabela sem perda | `parse_dense(render_value(x)) == x`, com `\|`, aspas, quebras de linha, `null` e campo ausente. |
| Cache | Mudança de fonte, parâmetro, motor, permissão ou IA invalida; o conteúdo volta sempre inteiro. |
| Releitura condicional | Flag desligada ou dúvida: integral. Ligada: âncora, diff de 1 salto, conteúdo inteiro de novo após 10 chamadas ou 128 KiB. |

Limite: o fatiamento por sintaxe é só para Python e dentro do mesmo arquivo;
nas outras linguagens é um recorte de linhas, anunciado como tal.

### Reconexão, espera e janela (`tests/test_live_acceptance.py`, `net/proxy_test.go`, `src-tauri/src/navlock.rs`)

- **A mesma IA continua a mesma.** Só o cliente já ligado a uma IA volta para
  ela sem escolha. Nome e endereço são o que um cliente declara: um registro
  novo com os dois iguais, ou uma IA que o dono revogou, fica pendente até uma
  escolha explícita (`identity_choice_required`). O cartão separa fato de
  declaração, diz há quanto tempo o registro existe e traz "Criar nova" como
  primeira opção. O acesso anterior só termina quando a conexão nova se completa.
- **Aprovação demorada não cai.** Cliente que aceita SSE recebe progresso ou
  comentários; cliente que só lê JSON recebe espaços antes do JSON, que o
  formato permite. O prazo da aprovação é 120 s.
- **Ação aprovada depois que o cliente desistiu não executa.** Não há quem
  receba o resultado, e a IA pode já ter pedido de novo. O registro guarda
  `approval_decided_late`. Se o cliente cai depois de a execução começar, ela
  termina e o registro guarda `tool_answer_not_delivered`.
- **Limite:** um cliente com prazo total próprio ainda pode desistir. O
  Gatehouse não controla isso.
- **A janela só mostra o painel:** sem página anterior, botões de voltar e
  avançar bloqueados e navegação para fora recusada, inclusive para outra porta
  deste PC. O painel responde com uma política de conteúdo (CSP) que só aceita
  os scripts dele.

### Cartão de aprovação (`tests/test_approval_card.py`, `tests/test_command_scripts.py`)

- **Argumentos completos.** O que passa de 64 KiB vem em trechos, todos
  alcançáveis no cartão, até o limite de 2 MiB do servidor. Só o que não dá
  para mostrar bloqueia o Aprovar, com causa e próximo passo.
- **Aprovar sem ler tudo é escolha do dono.** Aprovar e negar valem desde o
  primeiro trecho. Enquanto houver trecho não visto o cartão avisa, e o aviso some
  no último. Cada trecho abre no topo, com a primeira linha inteira, e rolar a
  página com o ponteiro sobre o cartão não rola a caixa. `python build/ui_proof.py`
  confere os três no navegador, em português e inglês.
- **O script que o comando roda aparece no cartão.** `python tarefa.py`,
  `node`, `powershell -File`, `cmd /c` com `.bat` ou `.cmd` e a execução direta
  mostram o conteúdo do arquivo, com caminho, tamanho e começo do SHA-256, em
  trechos como os argumentos. Comando sem script não ganha seção nova.
- **Trocar o arquivo anula a aprovação.** O hash do script entra no vínculo e é
  conferido de novo antes de rodar; mudou, nada executa.
- **O que não dá para mostrar não dá para aprovar:** script fora da pasta
  aprovada, ausente, ilegível, grande demais, com nome que só existe na hora de
  rodar, ou que o próprio comando muda antes. O cartão diz qual é o caso.
  Limite: o que o script importa ou chama não aparece. Listagem em forma WSL (`wsl find /mnt/c/Users ...`) fica fora da cobertura de padrões do guard e depende da aprovação de cada chamada.
- **Decisão tardia** fica registrada como `late`, nunca como aprovada.
- **Fechar o app** nega o que esperava e registra cada negação.

### Filtro do terminal (`tests/test_terminal_guard.py`, `tests/test_security_honesty.py`)

Recusados, com uma sonda por classe: qualquer operação num caminho que cai
dentro da pasta interna (curinga, junção, link, `cd`, nome curto 8.3); busca
recursiva que chega a ela vindo de cima, sozinha ou alimentando um pipeline
(`Get-ChildItem $HOME -Recurse | ForEach-Object { Get-Content $_.FullName }`,
`dir /s %USERPROFILE%`); apagar, mover, copiar ou gravar fora da pasta aprovada;
formatar ou particionar disco; e comando que o dono não consegue ler
(codificado, montado só na hora de rodar, ou com busca a partir de uma pasta que
só se conhece nessa hora). Os comandos comuns têm testes próprios, que garantem que continuam
passando, inclusive a busca recursiva dentro da pasta aprovada. O filtro não olha
dentro do programa que o comando inicia; por isso o cartão mostra o script. Continua sendo um filtro de padrões, não um isolamento: o terminal
roda com as permissões do usuário do Windows e a aprovação por chamada é a
barreira principal.

### Segredos no disco (`tests/test_secrets_at_rest.py`)

`chaves.txt`, `sessions.json`, `oauth.json` e `aggregates.json` só abrem para o
usuário do Windows que os criou, e o registro mascara senhas e tokens antes de gravar. Em disco sem permissões
por usuário (FAT, por exemplo) a restrição não existe, e o registro diz isso.

### Sessões, porta pública e memória (`tests/test_small_holes.py`, `net/proxy_test.go`)

- **Sessão não troca de mão.** O id de outra IA não é assumido nem fechado.
- **OAuth.** Renovação só com `offline_access`, token sem o escopo `mcp`
  recusado, pedido para outro endereço recusado, registro nunca aprovado some em
  24 h, até 3 pedidos pendentes por cliente.
- **Porta pública.** Conexão aberta e muda é fechada, há um teto de pedidos ao
  mesmo tempo, e uma resposta que espera o dono não é cortada.
- **Memória.** O lugar permitido é conferido em qualquer profundidade dos
  argumentos, depois de decodificar `%2e%2e` e acertar as barras.
- **Captura de tela.** O que a redução da imagem poupa chega ao livro-caixa com o
  valor medido.

### Código QR (`tests/test_qr.py`)

Um leitor independente, escrito no teste, decodifica o SVG de volta para o
endereço. A prova é por estrutura; não é a câmera de um celular.

### Cópia para desfazer (`tests/test_undo_switch.py`)

Com ela ligada, antes de cada alteração feita pelas ferramentas de arquivo (criar,
editar, renomear, apagar), o Gatehouse guarda uma cópia. Ela é um interruptor **por
IA**, **desligado por padrão**: uma IA nova nasce sem cópia, e uma IA que já existia
fica com o valor que tinha. A página da IA diz o que ligar faz e quanto custa.

**Enquanto está desligada:** o que aquela IA alterar, sobrescrever ou apagar não
pode ser revertido pelo Gatehouse. A aprovação das ações destrutivas continua
pausando e a auditoria continua registrando. O aviso aparece na página da IA,
no cartão de aprovação antes do clique, no histórico e na resposta que a IA
recebe. Se o cartão prometeu desfazer e o interruptor foi desligado durante a
espera, a cópia é feita assim mesmo.

| Limite de retenção (`gatehouse/files_tools.py`) | Valor |
|---|---|
| Cópias por arquivo | as 20 mais recentes |
| Cópias no total | 200 |
| Espaço em disco | 500 MB, sem contar a cópia mais recente |
| Registros "sem desfazer" | 200, sem conteúdo de arquivo e fora da conta das cópias |

A cópia mais recente nunca é podada, e a última de cada arquivo só sai quando
não resta outra para remover. Configurações → Controle mostra quanto elas
ocupam e oferece limpar as antigas.

### Conteúdo no texto (`tests/test_text_only_client.py`, `tests/test_aggregate_text.py`)

Alguns clientes web entregam ao modelo só `content[0].text`. Cada ferramenta
nativa tem um nome, linha ou trecho conhecido exigido nesse texto, e um cliente
que descarta o `structuredContent` faz listar → buscar → ler → editar só com ele.

### Verificação de atualização (`cargo test crypto_`, `tests/test_crypto_cross.py`)

| Teste | O que prova |
|---|---|
| `crypto_a_rfc8032_vectors_are_accepted` | Três vetores da RFC 8032 (7.1) aceitos |
| `crypto_b_manifest_with_one_byte_changed_is_refused` | Cada byte do conteúdo assinado trocado, um por vez, é recusado; idem versão, hash, tamanho e validade |
| `crypto_c_signature_of_another_key_is_refused` | Assinatura de outra chave recusada; a chave oficial recusa a de teste |
| `crypto_d_key_outside_the_prime_subgroup_is_refused_on_load` | Chave de ordem mista e chave de ordem pequena recusadas na carga |
| `crypto_e_malleable_and_out_of_range_signatures_are_refused_by_verify_strict` | S + L recusado; R de ordem pequena, que o `verify` comum aceita, recusado pelo `verify_strict` |
| `crypto_f_manifests_signed_by_python_verify_here` | Três manifestos assinados por `gatehouse/crypto_stdlib.py` verificam no Rust |

Os vetores ficam em `tests/fixtures/crypto_cross/vectors.json` e saem só de
sementes públicas da RFC; a suíte Python os recalcula a cada execução.

Dependências: três avisos de "sem manutenção" (RUSTSEC-2026-0370, 0371 e 0372)
estão ignorados em `src-tauri/osv-scanner.toml`, porque essas bibliotecas não
entram no build Windows.

## 5. Suítes de teste

```
python -W ignore -m unittest discover -s tests -t .
cd net; go test -count=1 ./...
cd src-tauri; cargo test
```

| Suíte | Resultado |
|---|---|
| Python | 496 executados, 495 passando, 1 pulado |
| Rust (casca) | 33/33 |
| Go (sidecar de rede) | 9/9 |

O teste pulado é o que abre o navegador para as capturas em inglês
(`GH_I18N_CAPTURE=1`, seção 7). Os números são da máquina local. O CI
(`.github/workflows/ci.yml`) roda as três suítes, os orçamentos e as capturas a
cada push; o resultado dele está na aba Actions.

## 6. Orçamentos

```
python build/ci_budgets.py
```

- Painel com gzip: 37.031 B de 40.960 B (folga 3.929 B; mínimo exigido 2.048 B)
- Catálogo de ferramentas: 2.431 B de 4.110 B (folga 1.679 B)
- Catálogo + instruções, com leitura, escrita e terminal: 1.199 de 1.200 tokens
- Dicionário EN (só carrega com inglês ligado): 27.833 B gzip de 32.768 B

## 7. Inglês completo

```
python build/i18n_capture.py
```

Casa nova, sistema em inglês, Edge headless: 64 capturas (primeiro uso
em 3 passos, Início com um pedido de aprovação na tela, IAs, uma IA,
Configurações e todas as abas, login e janela de login da rede) em
960×640, 1200×820, 971×980 e 1600×900. Resultado: **nenhuma frase em
português na tela**; a primeira abertura seguiu o sistema (nada salvo →
inglês) e a troca manual persistiu (PT-BR e depois EN, lido de volta de
`/api/state`). A varredura de chaves (`gatehouse/i18n_scan.py`) cobre
872 entradas exatas + 205 modelos; chave sem inglês reprova a suíte.

## 8. Executável

`python build/build_exe.py` escreve `teste-zero\Gatehouse.exe`. O build desta
medição: 28.459.008 bytes,
SHA-256 `0474a130f2c8e23703cff6f4c0b4acfc886954b61a2841a995f2e8277aa59fa6`.

Sondas executadas no núcleo extraído desse arquivo, em outra porta e com uma
casa descartável:

| Sonda | Resultado |
|---|---|
| `Get-ChildItem $HOME -Recurse \| ForEach-Object { Get-Content $_.FullName }` | recusado, `guard_protected` |
| `Get-ChildItem $HOME -Recurse` | recusado, `guard_protected` |
| `cmd /c "dir /s /b %USERPROFILE%"` | recusado, `guard_protected` |
| `gci (Get-Content alvo.txt) -Recurse` | recusado, `guard_encoded` |
| Busca recursiva dentro da pasta aprovada, com e sem pipeline | passa |
| `python tarefa.py` | cartão com o conteúdo, o tamanho e o hash do arquivo; aprovado, rodou o que foi mostrado |
| `tarefa.py` trocado entre o cartão e a execução | aprovação anulada, nada executado |
| Script de 180 KB | 3 trechos, remontados idênticos ao arquivo |
| Script fora da pasta, ausente ou com nome só conhecido na hora de rodar | aprovar recusado (409), com causa e próximo passo |
| Pedido de 7 trechos aprovado sem abrir os outros 6 | aceito, arquivo gravado |
| IA criada pelo próprio executável | nasce com a cópia para desfazer desligada |
| IAs que já existiam com a cópia ligada, desligada e sem o campo | mantidas como estavam |
| Edição com a cópia desligada | o cartão avisa, nenhuma cópia é criada e a resposta diz "Sem cópia para desfazer." |
| A mesma edição com a cópia ligada | desfazer devolveu o conteúdo anterior |

Um build seu terá outro hash: o empacotador grava horários no arquivo. O hash que vale
para conferir um download é o publicado nas notas da versão.

O executável é um arquivo único: casca Tauri + núcleo Python embutido
(conferido por SHA-256 antes de rodar) + sidecar de rede Go (conferido
por SHA-256). Nada inicia com o Windows; fechar o app encerra núcleo,
sidecar e watchdog.
