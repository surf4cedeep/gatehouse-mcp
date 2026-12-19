# Guia de integração — Claude (claude.ai / Claude Desktop)

**Tipo:** OAuth · MCP

**Planos:** todos têm conector personalizado; no Free o limite é um. Em planos Team e Enterprise, quem adiciona é o dono da organização.

1. Abra o Gatehouse. O endereço sobe junto com o app; não há botão de ligar. Clique em **Adicionar IA** e copie o endereço HTTPS, que termina em `/mcp`. Se aparecer *Rede não conectada*, clique em **Conectar minha rede** e entre na sua conta Tailscale.
2. No Claude, abra **Customize → Connectors** (Personalizar → Conectores; link direto: <https://claude.ai/customize/connectors>). Clique em **+ Add** e em **Add custom connector**.
3. Cole o endereço do Gatehouse, clique em **Continue**, deixe o login em **OAuth** e clique em **Add**. Se o Claude mostrar **Connect**, clique nele.
4. **Aprove no Gatehouse.** O app mostra *Nova IA web* com o nome e o endereço de quem pediu. Confira e clique em **Aprovar**.
5. No Gatehouse, em **IAs**, abra a página do Claude e escolha o que ele pode fazer (ler, editar, terminal) e o modo de aprovação.
6. Numa conversa nova, confira em **+ → Connectors** que o Gatehouse está ligado e peça: "Use o Gatehouse para listar os arquivos da minha pasta aprovada."

Se uma ferramenta recém-ligada não aparecer, comece uma conversa nova: o Claude fixa a lista de ferramentas por conversa. Não precisa desconectar o conector.

Caminhos conferidos na [ajuda do Claude](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) em 2026-12-19.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
