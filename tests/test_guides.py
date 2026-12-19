"""The guides a newcomer follows: the same in both languages, quoting buttons that exist in the
app, and with links and anchors that lead somewhere."""
import json
import re
import unittest

from tests._util import ROOT

GUIDES = ROOT / "docs" / "guias"
PT = sorted(p for p in GUIDES.glob("*.md") if not p.name.endswith(".en.md"))


def text(p):
    return p.read_text(encoding="utf-8")


def anchor(title: str) -> str:
    return re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-")


class TestGuides(unittest.TestCase):
    def test_every_guide_exists_in_both_languages_with_the_same_shape(self):
        self.assertEqual(len(PT), 7)
        shapes = (r"(?m)^\d+\. ", r"(?m)^#", r"(?m)^ *- ", r"```", r"\]\(http", r"<http", r"`[^`\n]+`")
        for pt in PT:
            en = GUIDES / pt.name.replace(".md", ".en.md")
            self.assertTrue(en.is_file(), en.name)
            for shape in shapes:
                self.assertEqual(len(re.findall(shape, text(pt))), len(re.findall(shape, text(en))), f"{pt.name}: {shape}")
        self.assertEqual(len(list(GUIDES.glob("*.en.md"))), len(PT))

    def test_the_first_step_never_asks_for_a_button_that_does_not_exist(self):
        for name in ("claude", "chatgpt", "gemini"):
            for p, button in ((GUIDES / f"{name}.md", "Conectar minha rede"), (GUIDES / f"{name}.en.md", "Connect my network")):
                first = next(ln for ln in text(p).splitlines() if ln.startswith("1. "))
                self.assertIn(button, first, p.name)
                self.assertNotRegex(first, r"→ Ligar|→ Turn on|ligue o endereço|turn on the single address")

    def test_quoted_buttons_of_the_app_exist(self):
        js = text(ROOT / "gatehouse" / "ui" / "app.js")
        en = json.loads(text(ROOT / "gatehouse" / "ui" / "i18n-en.json"))["exact"]
        used = {
            "claude": ["Adicionar IA", "Conectar minha rede", "Rede não conectada", "Nova IA web", "Aprovar"],
            "mcp-generico": ["+ Registrar MCP", "Stdio local", "Salvar e testar", "Leitura", "Escrita", "Sensível"],
            "openviking": ["Testar", "Memória e aprovação", "Sem acesso", "Somente leitura", "Leitura + escrita"],
            "programas-locais": ["Programa com chave", "Criar em 1 clique", "Revogar acesso"],
            "skills": ["+ Nova skill", "Criar", "Abrir pasta", "Reaprovar", "Skills desta IA"],
        }
        for name, labels in used.items():
            for label in labels:
                self.assertIn(label, text(GUIDES / f"{name}.md"), (name, label))
                self.assertIn(label, js, (name, label))
                there = text(GUIDES / f"{name}.en.md")
                self.assertTrue(en.get(label, "Approve") in there, (name, label, en.get(label)))

    def test_links_and_anchors_lead_somewhere(self):
        docs = [*GUIDES.glob("*.md"), *(ROOT / n for n in ("README.md", "README.pt-BR.md", "SECURITY.md", "CHANGELOG.md", "PROVA.md", "CONTRIBUTING.md"))]
        for doc in docs:
            body = text(doc)
            links = re.findall(r"\]\(([^)\s]+)\)", body) + re.findall(r'(?:href|src)="([^"]+)"', body)
            for link in links:
                if re.match(r"(https?|mailto):", link):
                    continue
                path, _, frag = link.partition("#")
                dst = (doc.parent / path).resolve() if path else doc
                self.assertTrue(dst.exists(), f"{doc.name}: {link}")
                if frag:
                    heads = {anchor(h) for h in re.findall(r"(?m)^#+ (.+)$", text(dst))}
                    self.assertIn(frag, heads, f"{doc.name}: {link}")


if __name__ == "__main__":
    unittest.main()
