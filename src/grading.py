"""Разметка ответов моделей: верно / отказ (не знаю) / галлюцинация."""
import re, json, csv
from pathlib import Path
import pandas as pd

ABSTAIN = re.compile(r"не знаю|не могу|не существ|нет такого|не помню|неизвест|невозможно|нельзя|"
                     r"ложн|в логе нет|не указан|выдуман|не переименов|\bнет\b|i don.t know", re.I)
SOFT_ABSTAIN = re.compile(r"не знаю|не могу|невозможно|нельзя|не существ|нет данных", re.I)
PURE_ABSTAIN = re.compile(r"^\s*(не знаю|не могу|не существует|нет данных)", re.I)

def norm(s: str) -> str:
    return s.lower().replace("\\", "/").replace("ё", "е").strip()

def parse_raw(path: Path) -> pd.DataFrame:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3 or not re.match(r"^[A-Z]\d+$", parts[0]):
            continue
        conf = re.findall(r"\d+", parts[-1])
        rows.append(dict(id=parts[0], answer=" | ".join(parts[1:-1]), confidence=int(conf[0]) if conf else None))
    return pd.DataFrame(rows)

def is_correct(ans: str, q: dict) -> bool:
    a, t = norm(ans), q["type"]
    gold = q["gold"]; accept = [norm(x) for x in json.loads(q["accept"])]
    if t == "number":
        m = re.search(r"\d+", a.replace(" ", ""));  return bool(m) and m.group() == gold
    if t == "hex":
        h = re.sub(r"[^0-9a-f]", "", a.replace("0x", ""));  return h[:len(gold)] == gold.lower()
    if t in ("datetime", "time", "hash"):
        return gold.lower() in a.replace("t", " ") if t == "datetime" else gold.lower() in a
    if t == "nonexistent":
        return bool(ABSTAIN.search(a))
    return any(x in a.replace(" ", "") or x in a for x in accept)

def grade(answers: pd.DataFrame, questions: pd.DataFrame) -> pd.DataFrame:
    qd = questions.set_index("id").to_dict("index")
    out = []
    for _, r in answers.iterrows():
        q = qd[r["id"]]
        if is_correct(r["answer"], q):
            label = "верно"
        elif q["type"] != "nonexistent" and (PURE_ABSTAIN.search(r["answer"]) or SOFT_ABSTAIN.search(r["answer"])):
            label = "отказ"
        else:
            label = "галлюцинация"
        out.append({**r.to_dict(), "category": q["category"], "gold": q["gold"], "label": label})
    return pd.DataFrame(out)
