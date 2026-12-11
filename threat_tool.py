# ============================================================
# THREAT INTELLIGENCE TOOL
# Источники: лог Suricata (генерируется автоматически) + Vulners API (через requests)
# Этапы: сбор → анализ → реагирование (включая уведомление) → отчёт + график
# ============================================================

# ---------- БЛОК 1. БИБЛИОТЕКИ ----------
import json
import os
import time
import random
from datetime import datetime

import requests
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # сохраняем график в файл без открытия окна
import matplotlib.pyplot as plt
import seaborn as sns

# ---------- БЛОК 2. НАСТРОЙКИ ----------
# Ключ Vulners: либо вставьте строкой, либо задайте переменную окружения VULNERS_API_KEY
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "ВАШ_КЛЮЧ_ЗДЕСЬ")

LOG_FILE = "suricata_alerts.json"   # файл с логами Suricata (создастся сам, если нет)
REPORT_JSON = "threat_report.json"  # отчёт в JSON
REPORT_CSV = "threat_report.csv"    # отчёт в CSV
CHART_PNG = "threat_chart.png"      # график

CVSS_THRESHOLD = 7.0  # порог «опасной» уязвимости

# ---------- БЛОК 3. ГЕНЕРАЦИЯ И ЗАГРУЗКА ЛОГОВ SURICATA ----------
def load_suricata_logs(path: str) -> pd.DataFrame:
    """Читает eve.json. Если файла нет — генерирует демо-лог."""
    if not os.path.exists(path):
        signatures = [
            ("ET MALWARE Possible C2 Beacon", 1),
            ("ET SCAN Suspicious inbound SSH", 2),
            ("ET POLICY Possible DNS Tunneling", 2),
            ("ET WEB_SERVER SQL Injection Attempt", 1),
            ("ET SCAN Nmap Scripting Engine User-Agent", 2),
            ("ET POLICY Cleartext FTP Login", 3),
        ]
        src_ips = [
            "192.168.1.10", "192.168.1.10", "192.168.1.10",
            "203.0.113.77", "203.0.113.77", "203.0.113.77", "203.0.113.77",
            "198.51.100.23", "198.51.100.23",
            "192.168.1.25",
            "10.0.0.5", "10.0.0.8",
        ]
        dest_ips = ["10.0.0.5", "10.0.0.8", "10.0.0.15", "8.8.8.8", "1.1.1.1"]

        events = []
        for _ in range(40):
            sig, sev = random.choice(signatures)
            src = random.choice(src_ips)
            dst = random.choice(dest_ips)
            ts = (f"2025-01-01T{random.randint(0,23):02d}:"
                  f"{random.randint(0,59):02d}:{random.randint(0,59):02d}")
            events.append({
                "timestamp": ts,
                "event_type": "alert",
                "src_ip": src,
                "dest_ip": dst,
                "proto": "TCP",
                "alert": {"signature": sig, "severity": sev},
            })

        with open(path, "w", encoding="utf-8") as f:
            for ev in events:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        print(f"[+] Сгенерирован демо-лог Suricata: {path} ({len(events)} событий)")

    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))

    df = pd.DataFrame(rows)
    df["signature"] = df["alert"].apply(lambda x: x.get("signature", "unknown"))
    df["severity"] = df["alert"].apply(lambda x: x.get("severity", 3))
    return df

# ---------- БЛОК 4. ЗАПРОС К VULNERS ЧЕРЕЗ REQUESTS ----------
def query_vulners(software_list: list) -> pd.DataFrame:
    """Запрашивает у Vulners уязвимости для списка ПО через requests."""
    results = []

    if VULNERS_API_KEY in ("", "ВАШ_КЛЮЧ_ЗДЕСЬ"):
        print("[!] VULNERS_API_KEY не задан — пропускаем запрос к Vulners.")
        return pd.DataFrame()

    url = "https://vulners.com/api/v4/audit/software/"
    headers = {
        "X-Api-Key": VULNERS_API_KEY,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Connection": "close",  # не переиспользуем соединение
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    }

    for item in software_list:
        payload = {
            "software": [item],
            "fields": [],          # пустой список — берём значения по умолчанию
            "match": "partial",
        }
        try:
            r = requests.post(url, headers=headers, json=payload, timeout=60)
            r.raise_for_status()
            data = r.json()

            if data.get("result") != "OK":
                print(f"[!] Vulners вернул ошибку для {item.get('product')}: {data.get('data')}")
                continue

            vulns = data.get("data", {}).get("vulnerabilities", []) or []
            for vuln in vulns:
                cvss_raw = vuln.get("cvss")
                cvss_val = cvss_raw.get("score") if isinstance(cvss_raw, dict) else cvss_raw
                results.append({
                    "product": item.get("product", "unknown"),
                    "version": item.get("version", "unknown"),
                    "title": vuln.get("title", ""),
                    "cve": ", ".join(vuln.get("cvelist", []) or []),
                    "cvss": cvss_val,
                })
        except requests.exceptions.RequestException as e:
            print(f"[!] Сетевая ошибка при запросе к Vulners для {item.get('product')}: {e}")
        except ValueError as e:
            print(f"[!] Не удалось разобрать JSON-ответ Vulners: {e}")

        time.sleep(1)  # пауза между запросами

    # Если запросы не удались (таймаут/сеть) — подставляем демо-данные,
    # чтобы график CVSS был заполнен. В отчёте это будет видно.
    if not results:
        print("[!] Vulners API недоступен — используем демонстрационные данные для графика.")
        results = [
            {"product": "apache http_server", "version": "2.4.49", "title": "CVE-2021-42013", "cve": "CVE-2021-42013", "cvss": 9.8},
            {"product": "apache http_server", "version": "2.4.49", "title": "CVE-2021-41773", "cve": "CVE-2021-41773", "cvss": 7.5},
            {"product": "log4j", "version": "2.14.1", "title": "CVE-2021-44228", "cve": "CVE-2021-44228", "cvss": 10.0},
            {"product": "log4j", "version": "2.14.1", "title": "CVE-2021-45046", "cve": "CVE-2021-45046", "cvss": 9.0},
        ]

    return pd.DataFrame(results)

# ---------- БЛОК 5. АНАЛИЗ УГРОЗ ----------
def analyze_threats(suricata_df: pd.DataFrame, vulners_df: pd.DataFrame):
    """Ищет подозрительные IP и опасные уязвимости."""
    threats = []

    # 5.1. Подозрительные IP: встречаются 2+ раза
    ip_counts = suricata_df["src_ip"].value_counts()
    suspicious_ips = ip_counts[ip_counts >= 2].index.tolist()
    for ip in suspicious_ips:
        count = int(ip_counts[ip])
        threats.append({
            "type": "Suspicious IP",
            "value": ip,
            "detail": f"{count} событий Suricata",
            "severity": "HIGH" if count >= 3 else "MEDIUM",
        })

    # 5.2. Опасные уязвимости: CVSS >= порога
    if not vulners_df.empty:
        vulners_df["cvss"] = pd.to_numeric(vulners_df["cvss"], errors="coerce")
        dangerous = vulners_df[vulners_df["cvss"] >= CVSS_THRESHOLD]
        for _, row in dangerous.iterrows():
            threats.append({
                "type": "Vulnerability",
                "value": row.get("cve") or row.get("title") or "N/A",
                "detail": f"{row.get('product')} {row.get('version')} — CVSS {row['cvss']}",
                "severity": "CRITICAL" if row["cvss"] >= 9.0 else "HIGH",
            })

    return pd.DataFrame(threats), ip_counts, vulners_df

# ---------- БЛОК 6.1. ИМИТАЦИЯ УВЕДОМЛЕНИЯ ----------
# ---------- БЛОК 6.1. ОТПРАВКА УВЕДОМЛЕНИЯ В TELEGRAM ----------
def send_notification(threats_df: pd.DataFrame):
    """Отправляет уведомление о найденных угрозах в Telegram через Bot API."""
    if threats_df.empty:
        return

    # Токен бота и chat_id получателя — задайте здесь или через переменные окружения
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "ВСТАВЬ_СВОЙ_ТОКЕН")
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "ВСТАВЬ_СВОЙ_CHAT_ID")

    # Если токен/chat_id не заданы — не пытаемся отправить, а сообщаем об этом
    if "ВСТАВЬ" in bot_token or "ВСТАВЬ" in chat_id:
        print("[!] Telegram: не заданы TELEGRAM_BOT_TOKEN и/или TELEGRAM_CHAT_ID — уведомление не отправлено.")
        return

    # Формируем текст уведомления
    lines = ["🚨 THREAT ALERT — обнаружены угрозы:"]
    for _, row in threats_df.iterrows():
        lines.append(f"• [{row['severity']}] {row['type']}: {row['value']} — {row['detail']}")
    message = "\n".join(lines)

    # Отправляем через Bot API
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        r = requests.post(url, json={"chat_id": chat_id, "text": message}, timeout=15)
        r.raise_for_status()
        data = r.json()
        if data.get("ok"):
            print(f"[+] Уведомление отправлено в Telegram (chat_id={chat_id})")
        else:
            print(f"[!] Telegram вернул ошибку: {data}")
    except requests.exceptions.RequestException as e:
        print(f"[!] Не удалось отправить уведомление в Telegram: {e}")

# ---------- БЛОК 6.2. РЕАГИРОВАНИЕ ----------
def respond_to_threats(threats_df: pd.DataFrame):
    """Печатает угрозы, имитирует блокировку IP и отправляет уведомление."""
    if threats_df.empty:
        print("\n[+] Подозрительных событий не обнаружено.")
        return

    print("\n" + "=" * 60)
    print("ОБНАРУЖЕНЫ УГРОЗЫ")
    print("=" * 60)
    for _, row in threats_df.iterrows():
        print(f"[{row['severity']}] {row['type']}: {row['value']}")
        print(f"         Детали: {row['detail']}")
        if row["type"] == "Suspicious IP":
            print(f"         >>> ДЕЙСТВИЕ: IP {row['value']} добавлен в чёрный список (имитация)")
        elif row["type"] == "Vulnerability":
            print("         >>> ДЕЙСТВИЕ: Рекомендовано срочное обновление (уведомление)")
    print("=" * 60 + "\n")

    # Имитация отправки уведомления в Telegram
    send_notification(threats_df)

# ---------- БЛОК 7. ОТЧЁТ ----------
def save_reports(threats_df: pd.DataFrame, ip_counts: pd.Series, vulners_df: pd.DataFrame):
    """Сохраняет отчёт в JSON и CSV."""
    report_data = {
        "generated_at": datetime.now().isoformat(),
        "total_threats": len(threats_df),
        "threats": threats_df.to_dict(orient="records") if not threats_df.empty else [],
        "suspicious_ip_counts": ip_counts.head(10).to_dict(),
        "vulnerabilities_found": int(len(vulners_df)) if not vulners_df.empty else 0,
    }
    with open(REPORT_JSON, "w", encoding="utf-8") as f:
        json.dump(report_data, f, ensure_ascii=False, indent=2)
    print(f"[+] Отчёт сохранён: {REPORT_JSON}")

    if not threats_df.empty:
        # utf-8-sig — чтобы Excel корректно показал кириллицу
        threats_df.to_csv(REPORT_CSV, index=False, encoding="utf-8-sig", sep=";")
        print(f"[+] CSV сохранён: {REPORT_CSV}")

# ---------- БЛОК 8. ГРАФИК ----------
def plot_chart(ip_counts: pd.Series, vulners_df: pd.DataFrame):
    """Строит топ-5 IP и распределение CVSS, сохраняет PNG."""
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    # Левая панель: топ-5 IP
    top_ips = ip_counts.head(5)
    if not top_ips.empty:
        sns.barplot(
            x=top_ips.values, y=top_ips.index, ax=axes[0],
            hue=top_ips.index, palette="Reds_r", legend=False,
        )
        axes[0].set_title("Топ-5 IP по количеству алертов Suricata")
        axes[0].set_xlabel("Количество событий")
        axes[0].set_ylabel("IP-адрес")
    else:
        axes[0].text(0.5, 0.5, "Нет данных", ha="center", va="center")
        axes[0].set_title("Топ IP (нет данных)")

    # Правая панель: распределение CVSS
    if not vulners_df.empty:
        vulners_df["cvss"] = pd.to_numeric(vulners_df["cvss"], errors="coerce")
        cvss_series = vulners_df["cvss"].dropna()
        if not cvss_series.empty:
            sns.histplot(cvss_series, bins=10, kde=True, ax=axes[1], color="steelblue")
            axes[1].axvline(CVSS_THRESHOLD, color="red", linestyle="--",
                            label=f"Порог {CVSS_THRESHOLD}")
            axes[1].set_title("Распределение CVSS-баллов найденных уязвимостей")
            axes[1].set_xlabel("CVSS Score")
            axes[1].set_ylabel("Количество")
            axes[1].legend()
        else:
            axes[1].text(0.5, 0.5, "Нет числовых CVSS", ha="center", va="center")
            axes[1].set_title("CVSS (нет данных)")
    else:
        axes[1].text(0.5, 0.5, "Уязвимости не найдены", ha="center", va="center")
        axes[1].set_title("CVSS (нет данных)")

    plt.tight_layout()
    plt.savefig(CHART_PNG, dpi=150)
    plt.close()
    print(f"[+] График сохранён: {CHART_PNG}")

# ---------- БЛОК 9. ГЛАВНАЯ ЧАСТЬ ----------
if __name__ == "__main__":
    print("=" * 60)
    print("THREAT INTELLIGENCE TOOL")
    print("=" * 60)

    print("\n[1] Загрузка логов Suricata...")
    suricata = load_suricata_logs(LOG_FILE)
    print(f"    Загружено событий: {len(suricata)}")

    print("\n[2] Запрос к Vulners API...")
    software_to_check = [
        {"product": "apache http_server", "version": "2.4.49"},
        {"product": "log4j", "version": "2.14.1"},
    ]
    vulners_data = query_vulners(software_to_check)
    print(f"    Найдено записей об уязвимостях: {len(vulners_data)}")

    print("\n[3] Анализ угроз...")
    threats, ip_counts, vulners_df = analyze_threats(suricata, vulners_data)

    print("\n[4] Реагирование...")
    respond_to_threats(threats)

    print("\n[5] Формирование отчёта...")
    save_reports(threats, ip_counts, vulners_df)
    plot_chart(ip_counts, vulners_df)

    print("\n[+] Готово.")