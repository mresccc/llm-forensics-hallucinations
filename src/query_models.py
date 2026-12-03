"""Прогон того же набора вопросов через любую модель с OpenAI-совместимым API
(GigaChat, YandexGPT, OpenAI, локальная Ollama и т.п.). Ответы сохраняются
в results/raw/<раунд>_<имя>_<режим>.txt в том же формате, что и для Claude,
после чего ноутбук разметит их автоматически.

Пример для локальной Ollama:
    python src/query_models.py --base-url http://localhost:11434/v1 --model qwen2.5:7b --name qwen7b

Ключ API (если нужен) берётся из переменной окружения LLM_API_KEY.
Использует только стандартную библиотеку Python.
"""
import argparse, json, os, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def ask(base_url: str, model: str, prompt: str, temperature: float = 0.0) -> str:
    body = json.dumps({"model": model, "temperature": temperature,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer " + os.getenv("LLM_API_KEY", "none")})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.load(r)["choices"][0]["message"]["content"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base-url", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--name", required=True, help="короткое имя модели для имени файла, без '_'")
    a = p.parse_args()
    jobs = [("r1", "base", "prompt_base.txt"), ("r1", "strict", "prompt_strict.txt"),
            ("r2", "base", "prompt_r2_base.txt"), ("r2", "strict", "prompt_r2_strict.txt")]
    out_dir = ROOT / "results" / "raw"; out_dir.mkdir(parents=True, exist_ok=True)
    for rnd, cond, fname in jobs:
        prompt = (ROOT / "data" / fname).read_text(encoding="utf-8")
        answer = ask(a.base_url, a.model, prompt)
        out = out_dir / f"{rnd}_{a.name}_{cond}.txt"
        out.write_text(answer, encoding="utf-8")
        print("сохранено:", out)


if __name__ == "__main__":
    main()
