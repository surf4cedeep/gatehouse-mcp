# Guia de integração — Skills

**Tipo:** carregamento progressivo

Uma skill é um roteiro seu que a IA consulta quando precisa: como revisar código, como nomear arquivos, o passo a passo de uma tarefa. A IA vê só o nome e a descrição; o texto vem quando ela pede. Skill não dá permissão nenhuma.

1. Abra **Configurações → Skills** e clique em **+ Nova skill**.
2. Preencha o nome (minúsculas, números e hífen), uma descrição de uma linha que diga **quando** usar, e o texto. Separe partes longas com títulos `##`: a IA consegue pedir só uma delas. Clique em **Criar**.
3. Ela já nasce ligada. Na página de cada IA, em **Skills desta IA**, desligue para quem não deve ver.
4. Teste numa conversa nova: "Use a skill revisao-api do Gatehouse para revisar esta pasta."

**Com arquivos.** O botão **Abrir pasta** leva a `%USERPROFILE%\.gatehouse\skills`. Cada skill é uma pasta:

```text
revisao-api/
  SKILL.md          começa com --- name: … description: … ---
  refs/regras.md    textos que a IA abre só se precisar
  scripts/conta.py  só roda com o Terminal ligado, sob as regras de aprovação
```

Skill copiada para a pasta entra desligada: confira o conteúdo e ligue o interruptor. Se um arquivo de uma skill ligada mudar, ela para até você clicar em **Reaprovar**. Uma skill com erro mostra ali mesmo a causa e o que fazer.

---

[← Todas as integrações](../../README.pt-BR.md#integrações)
