# Guia de integração — Programas locais

**Tipo:** chave manual · MCP

Para um programa deste PC que fala MCP por HTTP: um agente de terminal, um editor, um script seu. Não precisa de rede nem de conta Tailscale.

1. Abra o Gatehouse, clique em **Adicionar IA** e na aba **Programa com chave**.
2. Dê um nome (letras minúsculas, números e hífen), escolha o ponto de partida das permissões e clique em **Criar em 1 clique**. Copie a chave que aparece.
3. No programa, cadastre um servidor MCP do tipo HTTP com:
   - endereço: `http://127.0.0.1:1934/mcp`
   - cabeçalho: `Authorization: Bearer SUA-CHAVE`

   Muitos programas aceitam um arquivo assim (o nome dos campos varia; confira a documentação do seu):

   ```json
   {"mcpServers": {"gatehouse": {"type": "http", "url": "http://127.0.0.1:1934/mcp", "headers": {"Authorization": "Bearer SUA-CHAVE"}}}}
   ```

4. No Gatehouse, em **IAs**, abra a página desse programa e ajuste o que ele pode fazer e quando pausar.
5. Teste pedindo ao programa para listar os arquivos da pasta aprovada.

**Não conectou?** Com o Gatehouse fechado o endereço não existe: abra o app. Resposta `401` quer dizer chave errada ou revogada.

A chave vale como uma senha. Ela também fica em `%USERPROFILE%\.gatehouse\chaves.txt`, que só o seu usuário do Windows abre. Para cortar o acesso, use **Revogar acesso** na página do programa.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
