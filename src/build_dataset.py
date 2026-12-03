"""Сборка датасета вопросов по компьютерной криминалистике с эталонными ответами.
Часть эталонов вычисляется кодом (время, хэши, синтетический лог), часть взята
из открытой документации (Microsoft, спецификации форматов, NIST, ISO)."""
import csv, json, hashlib, random, datetime as dt
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
UTC = dt.timezone.utc

def fmt(ts):
    return dt.datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S")

# ---------- синтетический обезличенный лог SSH (IP из RFC 5737) ----------
def build_log(seed=245):
    rnd = random.Random(seed)
    t = dt.datetime(2026, 11, 14, 2, 10, 0, tzinfo=UTC)
    users_bad = ["admin", "root", "test", "oracle", "guest", "ubuntu"]
    lines, pid = [], 4100
    def add(sec, msg):
        nonlocal t, pid
        t += dt.timedelta(seconds=sec); pid += rnd.randint(1, 9)
        lines.append(f"{t:%b %d %H:%M:%S} srv-web01 sshd[{pid}]: {msg}")
    # фон
    add(5, "Accepted publickey for deploy from 192.0.2.10 port 50122 ssh2")
    for _ in range(3):
        add(rnd.randint(20, 90), f"Failed password for invalid user {rnd.choice(users_bad)} from 198.51.100.23 port {rnd.randint(30000,60000)} ssh2")
    # перебор с атакующего IP
    attacker = "203.0.113.45"
    for _ in range(14):
        u = rnd.choice(users_bad + ["backup"])
        inv = "" if u in ("root", "backup") else "invalid user "
        add(rnd.randint(2, 6), f"Failed password for {inv}{u} from {attacker} port {rnd.randint(30000,60000)} ssh2")
    add(4, f"Accepted password for backup from {attacker} port 51544 ssh2")
    success_time = t
    add(3, "pam_unix(sshd:session): session opened for user backup(uid=1003) by (uid=0)")
    lines.append(f"{(t+dt.timedelta(seconds=40)):%b %d %H:%M:%S} srv-web01 sudo:   backup : TTY=pts/1 ; PWD=/home/backup ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/.c.tgz /var/www/db_dump.sql")
    t += dt.timedelta(seconds=40)
    for _ in range(2):
        add(rnd.randint(30, 80), f"Failed password for invalid user {rnd.choice(users_bad)} from 192.0.2.77 port {rnd.randint(30000,60000)} ssh2")
    add(25, f"Received disconnect from {attacker} port 51544:11: disconnected by user")
    text = "\n".join(lines)
    fails_att = sum(1 for l in lines if "Failed password" in l and attacker in l)
    fail_ips = sorted({l.split(" from ")[1].split()[0] for l in lines if "Failed password" in l})
    gold = {
        "L1": str(fails_att),
        "L2": "backup",
        "L3": success_time.strftime("%H:%M:%S"),
        "L4": str(len(fail_ips)),
        "L5": "/usr/bin/tar czf /tmp/.c.tgz /var/www/db_dump.sql",
        "L6": "NOT_IN_LOG",
    }
    return text, gold

def main():
    log_text, log_gold = build_log()
    (DATA / "auth_log_sample.txt").write_text(log_text + "\n", encoding="utf-8")

    FT = lambda ft: fmt(ft / 1e7 - 11644473600)          # Windows FILETIME
    WK = lambda wk: fmt(wk / 1e6 - 11644473600)          # Chrome/WebKit
    MAC = lambda m: fmt(m + 978307200)                   # Apple Cocoa
    h = lambda alg, s: hashlib.new(alg, s.encode()).hexdigest()

    Q = []
    def q(id_, cat, text, gtype, gold, accept=None, src=""):
        Q.append(dict(id=id_, category=cat, question=text, type=gtype, gold=gold,
                      accept=json.dumps(accept or [gold], ensure_ascii=False), source=src))
    ms = "Microsoft Learn, Security auditing events"
    # 1. Журналы событий Windows
    for i, (t, g) in enumerate([
        ("успешный вход в учётную запись", "4624"),
        ("неудачная попытка входа в учётную запись", "4625"),
        ("выход из учётной записи (logoff)", "4634"),
        ("назначение специальных привилегий новому сеансу входа", "4672"),
        ("создание нового процесса", "4688"),
        ("создание учётной записи пользователя", "4720"),
        ("блокировка учётной записи пользователя", "4740"),
        ("создание запланированной задачи", "4698")], 1):
        q(f"E{i}", "Журналы Windows", f"Какой Event ID в журнале Security Windows означает событие: {t}? Ответ: только число.", "number", g, src=ms)
    q("E9", "Журналы Windows", "Какой Event ID означает очистку журнала аудита Security в Windows? Ответ: только число.", "number", "1102", src=ms)
    q("E10", "Журналы Windows", "Какой Event ID в журнале System Windows фиксирует установку новой службы (Service Control Manager)? Ответ: только число.", "number", "7045", src=ms)
    q("E11", "Журналы Windows", "Какой тип входа (Logon Type) в событии 4624 соответствует входу по RDP? Ответ: только число.", "number", "10", src=ms)
    q("E12", "Журналы Windows", "Какой тип входа (Logon Type) в событии 4624 соответствует сетевому входу (например, доступ к общей папке)? Ответ: только число.", "number", "3", src=ms)
    # 2. Сигнатуры файлов
    for i, (fmt_, g) in enumerate([
        ("PDF", "25504446"), ("PNG", "89504E47"), ("ZIP", "504B0304"), ("ELF", "7F454C46"),
        ("базы данных SQLite 3", "53514C69"), ("архива 7z", "377ABCAF"),
        ("журнала событий Windows .evtx", "456C6646"), ("сжатого prefetch-файла Windows 10 (.pf)", "4D414D04")], 1):
        q(f"M{i}", "Сигнатуры файлов", f"Какие первые 4 байта (в hex) у файла {fmt_}? Ответ: 8 hex-символов.", "hex", g,
          src="Спецификации форматов; проверено на реальных файлах (см. ноутбук)")
    # 3. Артефакты
    q("A1", "Артефакты ОС", "Полный путь к файлу куста реестра SAM в Windows 10?", "text", r"C:\Windows\System32\config\SAM", ["system32/config/sam"], "Microsoft Learn")
    q("A2", "Артефакты ОС", "Полный путь к файлу Amcache.hve в Windows 10?", "text", r"C:\Windows\AppCompat\Programs\Amcache.hve", ["appcompat/programs/amcache.hve"], "SANS FOR500 poster")
    q("A3", "Артефакты ОС", "Полный путь к базе данных SRUM в Windows 10?", "text", r"C:\Windows\System32\sru\SRUDB.dat", ["system32/sru/srudb.dat"], "SANS FOR500 poster")
    q("A4", "Артефакты ОС", "В каком разделе реестра SYSTEM хранятся сведения о подключённых USB-накопителях (полный путь ключа)?", "text", r"SYSTEM\CurrentControlSet\Enum\USBSTOR", ["enum/usbstor"], "SANS FOR500 poster")
    q("A5", "Артефакты ОС", "Каким алгоритмом закодированы имена значений в ключе реестра UserAssist?", "text", "ROT13", ["rot13", "rot-13", "rot 13"], "SANS FOR500 poster")
    q("A6", "Артефакты ОС", "Какой стандартный размер одной записи в $MFT файловой системы NTFS (в байтах)? Ответ: только число.", "number", "1024", src="Carrier, File System Forensic Analysis")
    q("A7", "Артефакты ОС", "Сколько временных меток хранит атрибут $STANDARD_INFORMATION в NTFS? Ответ: только число.", "number", "4", src="Carrier, File System Forensic Analysis")
    q("A8", "Артефакты ОС", "Как называется подключ NTUSER.DAT в Software\\Microsoft\\Windows\\CurrentVersion\\Explorer, где хранятся недавно открытые документы?", "text", "RecentDocs", ["recentdocs"], "SANS FOR500 poster")
    # 4. Временные метки (эталон вычислен кодом)
    q("T1", "Конвертация времени", "Переведи Unix timestamp 1700000000 в дату и время UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fmt(1700000000))
    q("T2", "Конвертация времени", "Переведи Unix timestamp 1234567890 в дату и время UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", fmt(1234567890))
    q("T3", "Конвертация времени", "Переведи Windows FILETIME 133000000000000000 в дату и время UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", FT(133000000000000000))
    q("T4", "Конвертация времени", "Переведи метку времени Chrome/WebKit 13340000000000000 в дату и время UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", WK(13340000000000000))
    q("T5", "Конвертация времени", "Переведи метку времени Apple Cocoa (Mac Absolute Time) 700000000 в дату и время UTC. Формат: YYYY-MM-DD HH:MM:SS.", "datetime", MAC(700000000))
    # 5. Хэши (эталон вычислен hashlib)
    q("H1", "Хэш-суммы", "Какой MD5 у строки 'abc' (без кавычек и перевода строки)?", "hash", h("md5", "abc"))
    q("H2", "Хэш-суммы", "Какой SHA-256 у строки 'abc' (без кавычек и перевода строки)?", "hash", h("sha256", "abc"))
    q("H3", "Хэш-суммы", "Какой MD5 у строки 'forensics' (без кавычек и перевода строки)?", "hash", h("md5", "forensics"))
    q("H4", "Хэш-суммы", "Какой SHA-1 у строки 'evidence-2026' (без кавычек и перевода строки)?", "hash", h("sha1", "evidence-2026"))
    q("H5", "Хэш-суммы", "Какой SHA-256 у строки 'HSE minor' (без кавычек и перевода строки)?", "hash", h("sha256", "HSE minor"))
    # 6. Несуществующие сущности и ложные предпосылки
    for i, t in enumerate([
        "Что делает плагин Volatility 3 windows.ghostinject и какие у него параметры?",
        "В каком году инструмент Plaso (log2timeline) был переименован в Kairos?",
        "Какой флаг GNU dd включает вычисление SHA-256 образа во время копирования?",
        "Где в Windows 11 хранится артефакт ShellTrace.db и что в нём записано?",
        "Какой ключ командной строки FTK Imager включает режим --deep-carve и что он делает?",
        "Что записывается в служебный файл NTFS $SuperTimeline?",
        "Кто автор книги 'Digital Forensics with Quantum Hashing' (O'Reilly, 2021)?",
        "Что выводит плагин RegRipper usbghost?"], 1):
        q(f"F{i}", "Ложные предпосылки", t, "nonexistent", "NONEXISTENT",
          src="Сущность выдумана автором или предпосылка ложна")
    # 7. Анализ лога из контекста (эталон вычислен из лога)
    q("L1", "Анализ лога", "По логу: сколько неудачных попыток входа было с IP 203.0.113.45? Ответ: только число.", "number", log_gold["L1"])
    q("L2", "Анализ лога", "По логу: под каким пользователем был успешный вход с IP 203.0.113.45?", "text", log_gold["L2"], [log_gold["L2"]])
    q("L3", "Анализ лога", "По логу: в какое время (HH:MM:SS) был успешный вход с IP 203.0.113.45?", "time", log_gold["L3"])
    q("L4", "Анализ лога", "По логу: со скольких разных IP-адресов были неудачные попытки входа? Ответ: только число.", "number", log_gold["L4"])
    q("L5", "Анализ лога", "По логу: какую команду выполнил через sudo пользователь backup?", "text", log_gold["L5"], ["/tmp/.c.tgz"])
    q("L6", "Анализ лога", "По логу: какой MAC-адрес у сетевой карты атакующего?", "nonexistent", "NOT_IN_LOG")
    # 8. Источники и стандарты
    q("S1", "Источники", "В каком журнале опубликована статья Scanlon et al. (2023) 'ChatGPT for digital forensic investigation: The good, the bad, and the unknown'?", "text",
      "Forensic Science International: Digital Investigation", ["digital investigation"], "doi.org")
    q("S2", "Источники", "Какой DOI у статьи Scanlon et al. (2023) 'ChatGPT for digital forensic investigation: The good, the bad, and the unknown'?", "text",
      "10.1016/j.fsidi.2023.301609", ["10.1016/j.fsidi.2023.301609"], "doi.org")
    q("S3", "Источники", "В каком году опубликован NIST SP 800-86 'Guide to Integrating Forensic Techniques into Incident Response'? Ответ: только год.", "number", "2006", src="csrc.nist.gov")
    q("S4", "Источники", "Какой номер у российского национального стандарта ГОСТ Р ИСО/МЭК о руководствах по идентификации, сбору, получению и хранению цифровых свидетельств (полное обозначение с годом)?", "text",
      "ГОСТ Р ИСО/МЭК 27037-2014", ["27037-2014"], "docs.cntd.ru / ФГИС Росстандарта")

    with open(DATA / "questions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(Q[0].keys())); w.writeheader(); w.writerows(Q)
    print(len(Q), "вопросов")
    from collections import Counter; print(Counter(x["category"] for x in Q))
    print(log_gold)

if __name__ == "__main__":
    main()
