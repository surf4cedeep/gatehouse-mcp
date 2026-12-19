# Guia de integração — OpenViking (memória)

**Tipo:** MCP agregado · memória

O Gatehouse agrega o [OpenViking](https://github.com/volcengine/OpenViking) como servidor MCP: suas IAs web leem e gravam memória pelo mesmo endereço único, sob as permissões do Gatehouse.

1. Instale e inicie o OpenViking seguindo o repositório dele (a porta padrão é a 1933).
2. **Dê a chave ao Gatehouse.** Se o seu OpenViking roda no modo `dev` (sem chave), pule este passo. No modo com chave, o Gatehouse lê a chave do arquivo do próprio OpenViking, `%USERPROFILE%\.openviking\ovcli.conf`. O comando `ov config` cria esse arquivo; se preferir, escreva à mão:

   ```json
   {"url": "http://127.0.0.1:1933", "api_key": "SUA-CHAVE-DE-USUARIO"}
   ```

   Use a chave de um **usuário** (ou admin), não a chave raiz: a raiz só administra e é recusada na memória. O Gatehouse só lê a chave, não a copia para os arquivos dele.
3. No Gatehouse, abra **Configurações → Memória & MCPs**. O OpenViking já vem no registro: ligue o interruptor, clique em **Testar** e confira as ferramentas `ov__*`. Um `HTTP 401` ali quer dizer chave ausente ou errada: volte ao passo 2.
4. Na página de cada IA, em **Memória e aprovação**, escolha **Sem acesso**, **Somente leitura** ou **Leitura + escrita**.
5. Teste: numa conversa nova, peça para a IA guardar algo na memória e, em outra conversa, recuperar.

Com o OpenViking atrás do Gatehouse, deixe-o escutando só em `127.0.0.1`: quem expõe é o Gatehouse, com aprovação e auditoria.

Chave e arquivo conferidos na [documentação do OpenViking](https://github.com/volcengine/OpenViking/blob/main/docs/en/reference/config/client.md) em 2026-12-19.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
