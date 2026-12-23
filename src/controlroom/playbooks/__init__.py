"""Search over the team's procedures (BM25). They are short and few, so words are enough."""

from __future__ import annotations

import math
import re
from collections import Counter
from functools import cache
from pathlib import Path

FOLDER = Path(__file__).parent
COMMON = set(
    re.findall(
        r"\w+",
        "a an and are as at be by can do for from has if in is it of on or that the then this to was "
        "what when who with how",
    )
)


def _words(text: str) -> list[str]:
    found = re.findall(r"[a-z0-9]+", text.lower())
    return [w[:-1] if len(w) > 3 and w.endswith("s") else w for w in found if w not in COMMON]


@cache
def sections() -> list[dict]:
    result = []
    for path in sorted(FOLDER.glob("*.md")):
        title, *parts = re.split(r"^## ", path.read_text(encoding="utf-8"), flags=re.M)
        for part in parts:
            heading, _, body = part.partition("\n")
            result.append(
                {
                    "id": f"{path.stem}#{heading.strip().lower().replace(' ', '-')}",
                    "title": f"{title.strip('# ').splitlines()[0]}: {heading.strip()}",
                    "text": body.strip(),
                }
            )
    return result


def search(question: str, limit: int = 2, k: float = 1.5, b: float = 0.75) -> list[dict]:
    documents = [Counter(_words(s["title"] * 2 + " " + s["text"])) for s in sections()]
    lengths = [sum(d.values()) for d in documents]
    average = sum(lengths) / len(lengths)
    scores = []
    for document, length in zip(documents, lengths, strict=True):
        score = 0.0
        for word in set(_words(question)):
            containing = sum(word in d for d in documents)
            if not containing:
                continue
            rarity = math.log(1 + (len(documents) - containing + 0.5) / (containing + 0.5))
            count = document[word]
            score += rarity * count * (k + 1) / (count + k * (1 - b + b * length / average))
        scores.append(score)
    ranked = sorted(zip(scores, range(len(scores)), strict=True), key=lambda p: (-p[0], p[1]))
    return [sections()[n] for score, n in ranked[:limit] if score > 0]
