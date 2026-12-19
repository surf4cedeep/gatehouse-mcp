# Guia de integração — OpenViking (memória)

**Tipo:** MCP agregado · memória

O Gatehouse agrega o [OpenViking](https://github.com/volcengine/OpenViking) como servidor MCP: suas IAs web leem e gravam memória pelo mesmo endereço único, sob as permissões e a economia do Gatehouse.

1. Instale e inicie o OpenViking seguindo o repositório dele (ele escuta na porta 1933 por padrão). Com ele rodando, abra Configurações → Memória & MCPs no Gatehouse.
2. O OpenViking já vem no registro: ligue o interruptor e confira as ferramentas `ov__*`.
3. Por IA, escolha quais ferramentas de memória cada uma enxerga (leitura/escrita, sensível).
4. Teste: numa conversa nova, peça para a IA lembrar de algo e depois recuperar.

Com o OpenViking atrás do Gatehouse, ele pode voltar a escutar só em localhost: quem expõe é o Gatehouse, com aprovação e auditoria.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
