# Guia de integração — Gemini

**Tipo:** OAuth · MCP

**Antes de começar, confira se a sua conta tem apps personalizados.** A ajuda do Google pede: conta pessoal (não de trabalho ou escola), 18 anos ou mais, estar nos Estados Unidos, Gemini em inglês e o Histórico (History) ligado. A liberação varia: a opção pode não aparecer em contas gratuitas ou fora dos EUA. Se não aparecer, não é defeito do Gatehouse, e não há ajuste nele que resolva.

1. Abra o Gatehouse. O endereço sobe junto com o app; não há botão de ligar. Clique em **Adicionar IA** e copie o endereço HTTPS, que termina em `/mcp`. Se aparecer *Rede não conectada*, clique em **Conectar minha rede** e entre na sua conta Tailscale.
2. No Gemini web (<https://gemini.google.com>), abra **Settings → Connected Apps** e vá até **Custom apps**. Se *Connected Apps* não estiver no menu, entre primeiro em **Personal Intelligence**. Em algumas contas o mesmo lugar aparece como **Customize → Connectors → + Custom**.
3. Cole o endereço do Gatehouse e clique em **Next**. Não preencha credenciais em *Show more*: o Gatehouse registra o Gemini sozinho.
4. **Aprove no Gatehouse.** O app mostra *Nova IA web* com o nome e o endereço de quem pediu. Confira e clique em **Aprovar**.
5. No Gatehouse, em **IAs**, escolha o que o Gemini pode fazer.
6. **Chame pelo `@`.** Numa conversa nova, digite `@`, escolha Gatehouse e peça: "liste os arquivos da minha pasta aprovada".

Conecta-se só pelo Gemini web; depois de conectado, o app também funciona no Gemini do celular. O Gemini pede a própria confirmação para ações de escrita, separada da aprovação do Gatehouse.

Caminhos e requisitos conferidos na [ajuda do Gemini](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop) em 2026-12-19.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
