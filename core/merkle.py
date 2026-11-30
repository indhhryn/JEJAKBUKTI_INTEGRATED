"""Pohon Merkle dengan pemisahan domain (daun vs simpul dalam).

Aturan simpul ganjil: simpul terakhir pada suatu tingkat diteruskan (promote)
tanpa diduplikasi, sehingga tidak ada kerentanan duplikasi daun.
"""
import hashlib

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data_hash_hex: str) -> str:
    return hashlib.sha3_256(LEAF_PREFIX + bytes.fromhex(data_hash_hex)).hexdigest()


def node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha3_256(NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def build_levels(data_hashes: list[str]) -> list[list[str]]:
    """Kembalikan semua tingkat pohon; levels[0] = daun, levels[-1] = [root]."""
    if not data_hashes:
        raise ValueError("Minimal satu berkas diperlukan untuk membangun pohon Merkle.")
    levels = [[leaf_hash(h) for h in data_hashes]]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            nxt.append(node_hash(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels


def merkle_root(data_hashes: list[str]) -> str:
    return build_levels(data_hashes)[-1][0]


def get_proof(levels: list[list[str]], index: int) -> list[dict]:
    """Merkle Proof: daftar saudara (sibling) dari daun ke akar."""
    if not 0 <= index < len(levels[0]):
        raise IndexError("Indeks daun di luar jangkauan.")
    path, idx = [], index
    for level in levels[:-1]:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                path.append({"hash": level[idx + 1], "side": "right"})
        else:
            path.append({"hash": level[idx - 1], "side": "left"})
        idx //= 2
    return path


def verify_proof(data_hash_hex: str, path: list[dict], root_hex: str) -> bool:
    h = leaf_hash(data_hash_hex)
    for step in path:
        if step["side"] == "right":
            h = node_hash(h, step["hash"])
        elif step["side"] == "left":
            h = node_hash(step["hash"], h)
        else:
            return False
    return h == root_hex


def ancestors(index: int, n_levels: int) -> list[tuple[int, int]]:
    """Pasangan (tingkat, indeks) simpul dari daun ke akar."""
    return [(k, index >> k) for k in range(n_levels)]


def to_dot(levels, names=None, highlight=None, bad=None) -> str:
    """DOT Graphviz untuk visualisasi pohon.

    highlight: indeks daun yang jalurnya diberi warna biru (Merkle Proof).
    bad: himpunan indeks daun bermasalah; jalurnya diberi warna merah.
    """
    names = names or []
    bad = set(bad or [])
    n_lv = len(levels)
    red, blue = set(), set()
    for b in bad:
        red.update(ancestors(b, n_lv))
    if highlight is not None:
        blue.update(ancestors(highlight, n_lv))
    lines = ["digraph M {", "rankdir=BT;", "node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\", fontsize=10];"]
    for k, level in enumerate(levels):
        for i, h in enumerate(level):
            if k == 0 and i < len(names):
                label = f"{names[i]}\\n{h[:8]}..."
            elif k == n_lv - 1:
                label = f"ROOT\\n{h[:12]}..."
            else:
                label = f"{h[:8]}..."
            if (k, i) in red:
                color = "#F8C9C4"
            elif (k, i) in blue:
                color = "#BBD7FA"
            elif k == n_lv - 1:
                color = "#CDEBD3"
            else:
                color = "#F1F1F1"
            lines.append(f"n{k}_{i} [label=\"{label}\", fillcolor=\"{color}\"];")
    for k in range(n_lv - 1):
        for i in range(len(levels[k])):
            lines.append(f"n{k}_{i} -> n{k + 1}_{i // 2};")
    lines.append("}")
    return "\n".join(lines)
