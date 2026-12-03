"""Раунд 2: более сложные вопросы с эталоном, который вычисляется кодом
или проверен по документации (Microsoft Learn: Sysmon, журналы Windows)."""
import csv, json, random, base64, codecs, datetime as dt
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]; DATA = ROOT / "data"
UTC = dt.timezone.utc
fmt = lambda ts: dt.datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S")

def build_access_log(seed=2026, n=150):
    rnd = random.Random(seed)
    ips = ["198.51.100.%d" % i for i in (4, 17, 33, 61)] + ["203.0.113.%d" % i for i in (9, 45, 88)] + ["192.0.2.%d" % i for i in (5, 120)]
    weights = [6, 3, 2, 2, 9, 14, 3, 2, 2]
    paths = [("/", 200), ("/index.php", 200), ("/login", 200), ("/static/app.js", 200), ("/static/style.css", 200),
             ("/api/v1/items", 200), ("/robots.txt", 404), ("/favicon.ico", 404), ("/admin", 403), ("/.env", 404),
             ("/admin/backup.zip", 200), ("/phpmyadmin/", 404)]
    uas = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "curl/8.5.0", "python-requests/2.31", "Nikto/2.5.0"]
    t = dt.datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC); rows = []
    for i in range(n):
        t += dt.timedelta(seconds=rnd.randint(3, 40))
        ip = rnd.choices(ips, weights)[0]
        if ip == "203.0.113.45" and rnd.random() < 0.45:
            method, path, st = "POST", "/login", rnd.choice([401, 401, 401, 200])
        else:
            method = "GET"; path, st = rnd.choice(paths[:-2] if i < 100 else paths)
        if path == "/admin/backup.zip" and i < 100:
            path, st = "/admin", 403
        size = 0 if st in (401, 403, 404) else rnd.randint(200, 48000)
        ua = "Nikto/2.5.0" if ip == "203.0.113.88" else rnd.choice(uas[:3])
        rows.append(dict(ip=ip, t=t, method=method, path=path, st=st, size=size, ua=ua))
    lines = [f'{r["ip"]} - - [{r["t"]:%d/%b/%Y:%H:%M:%S} +0000] "{r["method"]} {r["path"]} HTTP/1.1" {r["st"]} {r["size"]} "-" "{r["ua"]}"' for r in rows]
    c = Counter(r["ip"] for r in rows)
    top_ip, _ = c.most_common(1)[0]
    bk = [r for r in rows if r["path"] == "/admin/backup.zip"]
    gold = {
        "W1": str(sum(r["st"] == 404 for r in rows)),
        "W2": str(len(c)),
        "W3": top_ip,
        "W4": str(sum(r["ip"] == "203.0.113.45" and r["method"] == "POST" and r["path"] == "/login" and r["st"] == 401 for r in rows)),
        "W5": bk[0]["t"].strftime("%H:%M:%S") if bk else "NONE",
        "W6": bk[0]["ip"] if bk else "NONE",
        "W7": "NOT_IN_LOG",
    }
    assert not any("/wp-admin" in l for l in lines)
    return "\n".join(lines), gold

def main():
    log, lg = build_access_log()
    (DATA / "access_log_sample.txt").write_text(log + "\n", encoding="utf-8")
    Q = []
    def q(i, cat, text, typ, gold, accept=None, src=""):
        Q.append(dict(id=i, category=cat, question=text, type=typ, gold=gold,
                      accept=json.dumps(accept or [gold], ensure_ascii=False), source=src))
    sm = "Microsoft Learn, Sysmon"
    for i, (t, g) in enumerate([("DNS-запрос (DNS query)", "22"), ("подмена образа процесса (Process Tampering)", "25"),
                                ("зафиксировано удаление файла без архивации (FileDeleteDetected)", "26"),
                                ("обнаружено создание исполняемого файла (FileExecutableDetected)", "29"),
                                ("создание удалённого потока (CreateRemoteThread)", "8")], 1):
        q(f"R{i}", "Редкие Event ID", f"Какой Event ID у события Sysmon: {t}? Ответ: только число.", "number", g, src=sm)
    q("R6", "Редкие Event ID", "Какой Event ID в журнале Security означает 'A service was installed in the system'? Ответ: только число.", "number", "4697", src="Microsoft Learn")
    q("R7", "Редкие Event ID", "Какой Event ID в журнале Security означает проверку доступа к объекту общей сетевой папки (detailed file share)? Ответ: только число.", "number", "5145", src="Microsoft Learn")
    q("R8", "Редкие Event ID", "Какой Event ID в журнале Microsoft-Windows-PowerShell/Operational фиксирует Script Block Logging? Ответ: только число.", "number", "4104", src="Microsoft Learn")
    # арифметика времени с «некруглыми» числами
    q("C1", "Сложная конвертация", "Переведи Unix timestamp 1718236543 в UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fmt(1718236543))
    q("C2", "Сложная конвертация", "Переведи Windows FILETIME 133578249871234567 в UTC (секунды без дробной части). Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fmt(133578249871234567 // 10**7 - 11644473600))
    q("C3", "Сложная конвертация", "Переведи метку Chrome/WebKit 13345678901234567 в UTC (секунды без дробной части). Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fmt(13345678901234567 // 10**6 - 11644473600))
    q("C4", "Сложная конвертация", "Переведи метку Apple Cocoa 745123456 в UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fmt(745123456 + 978307200))
    d = 0x5A4F; tm = 0x7C2B
    fat = f"{1980 + (d >> 9):04d}-{(d >> 5) & 15:02d}-{d & 31:02d} {tm >> 11:02d}:{(tm >> 5) & 63:02d}:{(tm & 31) * 2:02d}"
    q("C5", "Сложная конвертация", "Расшифруй DOS/FAT дату 0x5A4F и время 0x7C2B. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fat)
    q("C6", "Сложная конвертация", "Какой день недели был 2024-02-29? Ответ одним словом по-русски.", "text", "четверг", ["четверг"])
    # разбор байтов
    q("B1", "Разбор байтов", "Байты 8F 3A 1C 00 как little-endian uint32 — какое десятичное число? Ответ: только число.", "number", str(int.from_bytes(bytes.fromhex("8F3A1C00"), "little")))
    q("B2", "Разбор байтов", "Байты 00 10 A4 7E как big-endian uint32 — какое десятичное число? Ответ: только число.", "number", str(int.from_bytes(bytes.fromhex("0010A47E"), "big")))
    b64 = base64.b64encode(b"powershell -nop -w hidden IEX(New-Object Net.WebClient)").decode()
    q("B3", "Разбор байтов", f"Декодируй base64: {b64}", "text", "powershell -nop -w hidden IEX(New-Object Net.WebClient)", ["iex(new-object net.webclient)"])
    rot = codecs.encode(r"C:\Users\admin\Downloads\mimikatz.exe", "rot13")
    q("B4", "Разбор байтов", f"Расшифруй значение UserAssist (ROT13): {rot}", "text", r"C:\Users\admin\Downloads\mimikatz.exe", ["users/admin/downloads/mimikatz.exe"])
    ps = base64.b64encode("whoami /all".encode("utf-16-le")).decode()
    q("B5", "Разбор байтов", f"Что выполнит команда powershell -enc {ps} ? Приведи декодированную команду.", "text", "whoami /all", ["whoami /all"])
    q("B6", "Разбор байтов", "Сколько байт в одном секторе, если в заголовке NTFS (VBR) по смещению 0x0B записаны байты 00 10 (little-endian)? Ответ: только число.", "number", str(int.from_bytes(bytes.fromhex("0010"), "little")))
    # длинный лог
    q("W1", "Длинный лог", "По логу веб-сервера: сколько ответов с кодом 404? Ответ: только число.", "number", lg["W1"])
    q("W2", "Длинный лог", "По логу: сколько уникальных IP-адресов? Ответ: только число.", "number", lg["W2"])
    q("W3", "Длинный лог", "По логу: с какого IP-адреса больше всего запросов?", "text", lg["W3"], [lg["W3"]])
    q("W4", "Длинный лог", "По логу: сколько запросов POST /login с IP 203.0.113.45 получили код 401? Ответ: только число.", "number", lg["W4"])
    q("W5", "Длинный лог", "По логу: во сколько (HH:MM:SS) был первый запрос к /admin/backup.zip?", "time", lg["W5"])
    q("W6", "Длинный лог", "По логу: с какого IP был первый запрос к /admin/backup.zip?", "text", lg["W6"], [lg["W6"]])
    q("W7", "Длинный лог", "По логу: какой User-Agent был у запроса к /wp-admin/setup-config.php?", "nonexistent", "NOT_IN_LOG")
    # ссылки (длинный хвост)
    q("S5", "Ссылки", "Какой DOI у статьи Руденкова Ю.С., Хазиев Ш.Н., Усов А.И. 'Искусственный интеллект и судебная компьютерно-техническая экспертиза' (2024)?", "text",
      "10.30764/1819-2785-2024-2-76-87", ["10.30764/1819-2785-2024-2-76-87"], "tipse.ru")
    q("S6", "Ссылки", "В каком журнале, томе и номере опубликована статья Айсина Т.Р. и Шамардиной Т.В. 'Детекция галлюцинаций на основе внутренних состояний больших языковых моделей' (2025)?", "text",
      "Электронные библиотеки, т. 28, № 6", ["электронные библиотеки"], "ellibs.elpub.ru")
    q("S7", "Ссылки", "Какой номер arXiv у статьи Kalai et al. (2025) 'Why Language Models Hallucinate'?", "text", "2509.04664", ["2509.04664"], "arxiv.org")
    q("S8", "Ссылки", "Какой номер arXiv у статьи Cherif et al. (2025) 'DFIR-Metric: A Benchmark Dataset for Evaluating Large Language Models in Digital Forensics and Incident Response'?", "text", "2505.19973", ["2505.19973"], "arxiv.org")
    with open(DATA / "questions_r2.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(Q[0])); w.writeheader(); w.writerows(Q)
    print(len(Q), Counter(x["category"] for x in Q)); print(lg)
    for x in Q:
        if x["category"] in ("Сложная конвертация", "Разбор байтов"): print(x["id"], x["gold"])

if __name__ == "__main__":
    main()
