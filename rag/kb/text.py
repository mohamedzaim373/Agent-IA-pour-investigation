"""Outils de texte : tokenisation adaptée à la sécurité, estimation des jetons, découpage.

La tokenisation BM25 garde intacts les éléments que la recherche doit retrouver exactement :
identifiants ATT&CK (T1059.001), numéros de règle (5710), CVE, noms d'exécutables
(powershell.exe), options de ligne de commande (-enc), chemins, empreintes et adresses IP.
"""

from __future__ import annotations

import re

_TOKEN_RE = re.compile(
    r"""
    CVE-\d{4}-\d{4,7}                        # CVE
  | T\d{4}(?:\.\d{3})?                       # technique ATT&CK
  | \d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?      # IPv4 (CIDR)
  | [a-f0-9]{32,128}                         # empreintes
  | [\w$%-]+(?:\.[\w$%-]+)+                   # fichiers, domaines, clés (powershell.exe, net.webclient)
  | -{1,2}[a-z][\w-]*                         # options (-enc, --password)
  | [a-z_][\w]*                               # mots
  | \d+                                       # nombres (ID de règle, event ID, ports)
    """,
    re.IGNORECASE | re.VERBOSE,
)

STOPWORDS = frozenset(
    """a an and are as at be been but by can could did do does for from had has have how if in into is it its
    may might more most no not of on or our such than that the their them then there these they this those to
    under was were what when where which while who will with would you your la le les de des du un une et ou en
    est pour par sur dans au aux ce ces qui que""".split()
)


def tokenize(text: str, keep_stopwords: bool = False) -> list[str]:
    tokens: list[str] = []
    for m in _TOKEN_RE.finditer(text or ""):
        tok = m.group(0).lower().strip(".")
        if not tok or (not keep_stopwords and tok in STOPWORDS):
            continue
        tokens.append(tok)
        # « powershell.exe » est aussi trouvé par « powershell » ; « t1059.001 » par « t1059 »
        if "." in tok and not tok[0].isdigit():
            head = tok.split(".")[0]
            if len(head) > 2 and head not in STOPWORDS:
                tokens.append(head)
        elif tok.startswith("-") and len(tok) > 2:
            tokens.append(tok.lstrip("-"))
    return tokens


_WORD_RE = re.compile(r"\S+")


def estimate_tokens(text: str) -> int:
    """Estimation du nombre de jetons d'un modèle (≈ 1,33 jeton par mot en anglais technique)."""
    return int(len(_WORD_RE.findall(text or "")) * 1.33) + 1


def split_paragraphs(text: str) -> list[str]:
    return [p.strip() for p in re.split(r"\n\s*\n", text or "") if p.strip()]


def chunk_by_tokens(paragraphs: list[str], min_tokens: int = 500, max_tokens: int = 800) -> list[str]:
    """Regroupe des paragraphes consécutifs en fragments de min_tokens à max_tokens (structure conservée :
    un paragraphe n'est coupé que s'il dépasse à lui seul max_tokens, et alors aux fins de phrase)."""
    units: list[str] = []
    for p in paragraphs:
        if estimate_tokens(p) <= max_tokens:
            units.append(p)
            continue
        sentences = re.split(r"(?<=[.;:])\s+(?=[A-Z•\-])", p)
        buf = ""
        for s in sentences:
            if buf and estimate_tokens(buf + " " + s) > max_tokens:
                units.append(buf.strip())
                buf = s
            else:
                buf = f"{buf} {s}" if buf else s
        if buf.strip():
            units.append(buf.strip())

    chunks: list[str] = []
    buf: list[str] = []
    size = 0
    for u in units:
        n = estimate_tokens(u)
        if buf and size + n > max_tokens and size >= min_tokens // 2:
            chunks.append("\n\n".join(buf))
            buf, size = [], 0
        buf.append(u)
        size += n
        if size >= min_tokens:
            chunks.append("\n\n".join(buf))
            buf, size = [], 0
    if buf:
        tail = "\n\n".join(buf)
        if chunks and estimate_tokens(tail) < min_tokens // 3 and estimate_tokens(chunks[-1]) + estimate_tokens(tail) <= max_tokens * 1.25:
            chunks[-1] = chunks[-1] + "\n\n" + tail
        else:
            chunks.append(tail)
    return chunks


def truncate_words(text: str, max_words: int) -> str:
    words = (text or "").split()
    return text if len(words) <= max_words else " ".join(words[:max_words]) + " …"


def one_line(text: str | None, max_len: int = 400) -> str:
    t = re.sub(r"\s+", " ", text or "").strip()
    return t if len(t) <= max_len else t[: max_len - 1] + "…"
