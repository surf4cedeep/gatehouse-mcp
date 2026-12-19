# Guia de integração — ChatGPT

**Tipo:** OAuth · MCP

**Planos:** a ajuda da OpenAI cita Business e Enterprise/Edu para servidores MCP personalizados e não diz nada sobre contas pessoais. Conte com um plano pago (Plus ou acima) e com a chance de a opção não aparecer na sua conta. Funciona só no ChatGPT web.

1. Abra o Gatehouse. O endereço sobe junto com o app; não há botão de ligar. Clique em **Adicionar IA** e copie o endereço HTTPS, que termina em `/mcp`. Se aparecer *Rede não conectada*, clique em **Conectar minha rede** e entre na sua conta Tailscale.
2. No ChatGPT web, abra **Plugins** (<https://chatgpt.com/plugins>), clique no **+** e em **Add custom MCP server**.
3. Dê o nome Gatehouse, cole o endereço em **Server URL**, escolha **OAuth** na autenticação, marque **I understand and want to continue** e clique em **Create as a plugin**.
4. **Aprove no Gatehouse.** O app mostra *Nova IA web* com o nome e o endereço de quem pediu. Confira e clique em **Aprovar**.
5. **Ligue o Gatehouse em cada conversa.** Comece uma conversa nova, digite `@` e escolha Gatehouse. Sem este passo o ChatGPT responde sem usar as ferramentas. Repita o `@` nas mensagens seguintes que precisarem dele.
6. No Gatehouse, em **IAs**, escolha o que o ChatGPT pode fazer. Na página do plugin no ChatGPT, confira as ferramentas ligadas (por exemplo `run_terminal`) e clique em **Refresh** quando mudar permissões.
7. Teste: "@Gatehouse liste os arquivos da minha pasta aprovada."

**Não achou "Add custom MCP server"?** Algumas contas ainda têm o caminho anterior, pelo modo desenvolvedor: em **Settings**, procure **Developer mode** (em *Security and login* ou em *Apps & Connectors → Advanced*), ligue e crie o app com o mesmo endereço. Nessas contas, ligue o Gatehouse por conversa em **+ → Developer mode → Gatehouse**.

O ChatGPT também pede a própria confirmação para ações de escrita. Ela é separada da aprovação do Gatehouse.

Caminhos conferidos na documentação da OpenAI ([adicionar um servidor MCP](https://developers.openai.com/api/docs/guides/developer-mode), [planos](https://help.openai.com/en/articles/12584461-developer-mode-apps-and-full-mcp-connectors-in-chatgpt-beta)) em 2026-12-19. O caminho pelo modo desenvolvedor já não aparece nela.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
