# Guia de integração — Qualquer servidor MCP

**Tipo:** stdio · HTTP

1. Em **Configurações → Memória & MCPs**, clique em **+ Registrar MCP**. Preencha o prefixo (vira o começo do nome das ferramentas, como `docs__`) e o nome.
2. **Servidor neste PC por comando:** escolha **Stdio local** e informe o comando. Ele roda sem shell, só sobe quando é chamado e tem os privilégios do seu usuário do Windows: registre só o que você confia.
3. **Servidor por endereço:** escolha **HTTP / Tailnet** e informe a URL. O Gatehouse bloqueia redes privadas e endereços de metadados; a faixa da Tailscale é um interruptor à parte.
4. Clique em **Salvar e testar**.
5. Abra **Ferramentas** no servidor e ajuste cada uma: ligar ou desligar, **Leitura** ou **Escrita**, **Sensível** (pausa para você aprovar). A IA web vê só o que você liberou.

O que cada ferramenta faz é o próprio servidor que declara. Ferramenta sem declaração é tratada como destrutiva e pausa; se o servidor mentir, o Gatehouse não tem como saber. Na dúvida, marque como sensível.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
