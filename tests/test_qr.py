"""The panel's QR code is a real one: a reader written here from the standard, sharing
nothing with the encoder, gets the text back from the SVG."""
import re
import unittest

from gatehouse import qr

# ISO/IEC 18004, level M: version -> (correction codewords per block, data size of each block)
BLOCKS_M = {1: (10, [16]), 2: (16, [28]), 3: (26, [44]), 4: (18, [32] * 2), 5: (24, [43] * 2),
            6: (16, [27] * 4), 7: (18, [31] * 4), 8: (22, [38] * 2 + [39] * 2),
            9: (22, [36] * 3 + [37] * 2), 10: (26, [43] * 4 + [44])}
ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38],
         8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
FORMAT_M = ("101010000010010", "101000100100101", "101111001111100", "101101101001011",
            "100010111111001", "100000011001110", "100111110010111", "100101010100000")
FINDER = ("1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111")


def gf_mul(a, b):
    out = 0
    while b:
        out ^= a if b & 1 else 0
        a = a << 1 ^ (0x11D if a & 0x80 else 0)
        b >>= 1
    return out


def syndromes(block, count):
    """All zero when the block is a valid Reed-Solomon codeword."""
    out, root = [], 1
    for _ in range(count):
        acc = 0
        for v in block:
            acc = gf_mul(acc, root) ^ v
        out.append(acc)
        root = gf_mul(root, 2)
    return out


def modules(svg):
    side = int(re.search(r'viewBox="0 0 (\d+) ', svg).group(1))
    grid = [[0] * side for _ in range(side)]
    for c, r in re.findall(r"M(\d+) (\d+)h1v1h-1z", svg):
        grid[int(r)][int(c)] = 1
    assert not any(any(row) for row in grid[:4] + grid[-4:]), "margem clara de 4 módulos"
    assert not any(any(row[:4] + row[-4:]) for row in grid)
    return [row[4:-4] for row in grid[4:-4]]


def read(svg):
    """(text, version, mask) of a level M symbol, checking every structure on the way."""
    m = modules(svg)
    n = len(m)
    version = (n - 17) // 4
    assert n == version * 4 + 17
    for r, c in ((0, 0), (0, n - 7), (n - 7, 0)):
        assert tuple("".join(map(str, row[c:c + 7])) for row in m[r:r + 7]) == FINDER
    assert not any(m[7][:8] + m[7][n - 8:] + m[n - 8][:8]), "separadores claros"
    assert all(m[6][i] == m[i][6] == (i + 1) % 2 for i in range(8, n - 8)), "linhas de sincronismo"
    assert m[n - 8][8] == 1, "módulo sempre escuro"

    used = [[r < 9 and c < 9 or r < 9 and c >= n - 8 or r >= n - 8 and c < 9 or r == 6 or c == 6
             for c in range(n)] for r in range(n)]
    for r in ALIGN[version]:
        for c in ALIGN[version]:
            if (r, c) in ((6, 6), (6, n - 7), (n - 7, 6)):
                continue
            assert [m[r + d][c + e] for d in range(-2, 3) for e in range(-2, 3)] == \
                [1] * 6 + [0] * 3 + [1, 1, 0, 1, 0, 1, 1] + [0] * 3 + [1] * 6, "alinhamento"
            for d in range(-2, 3):
                for e in range(-2, 3):
                    used[r + d][c + e] = True
    if version >= 7:
        for i in range(18):
            used[i // 3][n - 11 + i % 3] = used[n - 11 + i % 3][i // 3] = True
            assert m[i // 3][n - 11 + i % 3] == m[n - 11 + i % 3][i // 3]

    one = [m[8][c] for c in (0, 1, 2, 3, 4, 5, 7, 8)] + [m[r][8] for r in (7, 5, 4, 3, 2, 1, 0)]
    two = [m[r][8] for r in range(n - 1, n - 8, -1)] + [m[8][c] for c in range(n - 8, n)]
    assert one == two, "as duas cópias do formato"
    mask = FORMAT_M.index("".join(map(str, one)))
    flip = (lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3,
            lambda r, c: (r // 2 + c // 3) % 2, lambda r, c: (r * c) % 2 + (r * c) % 3,
            lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2, lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2)[mask]

    bits, col, up = [], n - 1, True
    while col > 0:
        if col == 6:
            col -= 1
        for r in (range(n - 1, -1, -1) if up else range(n)):
            for c in (col, col - 1):
                if not used[r][c]:
                    bits.append(m[r][c] ^ (flip(r, c) == 0))
        col, up = col - 2, not up

    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - 7, 8)]
    ec, sizes = BLOCKS_M[version]
    assert len(words) == sum(sizes) + ec * len(sizes), "capacidade da versão"
    blocks, it = [[] for _ in sizes], iter(words)
    for i in range(max(sizes)):
        for b, size in zip(blocks, sizes):
            if i < size:
                b.append(next(it))
    for _ in range(ec):
        for b in blocks:
            b.append(next(it))
    assert all(not any(syndromes(b, ec)) for b in blocks), "correção de erros válida em todo bloco"
    stream = "".join(f"{v:08b}" for b, size in zip(blocks, sizes) for v in b[:size])
    assert stream[:4] == "0100", "modo byte"
    width = 8 if version < 10 else 16
    count = int(stream[4:4 + width], 2)
    body = stream[4 + width:4 + width + 8 * count]
    return bytes(int(body[i:i + 8], 2) for i in range(0, len(body), 8)).decode("utf-8"), version, mask


class TestQR(unittest.TestCase):
    def test_panel_address_reads_back_from_the_svg(self):
        for url in ("https://gatehouse.ts.net:8443/", "http://127.0.0.1:1934/", "https://pc-demo.tail-demo.ts.net:8443/login",
                    "a", "", "ação e memória ✓"):
            self.assertEqual(read(qr.svg(url))[0], url)

    def test_every_version_up_to_ten_and_its_limits_read_back(self):
        seen = set()
        for size in (14, 15, 26, 27, 42, 43, 62, 63, 84, 85, 106, 107, 122, 123, 152, 153, 180, 181, 213):
            text = ("https://exemplo.ts.net/?q=" + "aZ9-" * 60)[:size]
            got, version, _ = read(qr.svg(text))
            self.assertEqual(got, text, size)
            seen.add(version)
        self.assertEqual(seen, set(range(1, 11)))

    def test_published_vectors(self):
        # Reed-Solomon of the well-known "HELLO WORLD" symbol, version 1-M
        self.assertEqual(qr.ec_codewords([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], 10),
                         [196, 35, 39, 119, 235, 215, 231, 226, 93, 23])
        # Format and version information tables of the standard
        self.assertEqual(tuple(f"{qr.format_bits(k):015b}" for k in range(8)), FORMAT_M)
        self.assertEqual([f"{qr.version_bits(v):018b}" for v in (7, 8)], ["000111110010010100", "001000010110111100"])
        # Data capacity (codewords) of level M in the standard
        self.assertEqual([qr.data_codewords(v) for v in range(1, 21)],
                         [16, 28, 44, 64, 86, 108, 124, 154, 182, 216, 254, 290, 334, 365, 415, 453, 507, 563, 627, 669])

    def test_symbol_survives_damage_within_the_correction_level(self):
        """The reader above refuses a damaged block, so the checks are not decorative."""
        svg = qr.svg("https://gatehouse.ts.net:8443/")
        cells = re.findall(r"M\d+ \d+h1v1h-1z", svg)
        with self.assertRaises(AssertionError):
            read(svg.replace(cells[len(cells) // 2], "", 1))

    def test_text_that_does_not_fit_is_refused(self):
        self.assertEqual(len(qr.matrix("x" * 666)), 97)
        with self.assertRaises(qr.QRTooLong):
            qr.matrix("x" * 667)


if __name__ == "__main__":
    unittest.main()
