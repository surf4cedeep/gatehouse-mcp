# Guia de integração — Qualquer servidor MCP

**Tipo:** stdio · HTTP

1. Em Configurações → Memória & MCPs, clique em Adicionar servidor.
2. Local (stdio): informe o comando do servidor. Ele roda sob Job Object, sem shell, e só sobe quando é chamado — e o Gatehouse avisa que o processo roda com os privilégios do seu usuário Windows.
3. Remoto (HTTP): informe o endereço. O Gatehouse protege contra SSRF (DNS fixado, redes privadas e metadados bloqueados; faixa Tailscale opcional).
4. Ajuste por ferramenta: ligar/desligar, leitura ou escrita, marca de sensível. A IA web vê só o que você liberou.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
