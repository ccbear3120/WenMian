#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GitHub Actions 汇率更新任务：抓取银联 CNY/BYN 与 NBRB USD/BYN 汇率，
生成 rate/rates.json 供静态页面读取（同源，无 CORS 问题）。
USD/BYN 依次尝试 the money 转载的 NBRB 官方汇率和 NBRB 官方接口；
全部失败时写入 error，由工作流的校验步骤报错，不静默沿用旧汇率。
仅使用 Python 标准库，无需安装任何依赖。
"""
import datetime
import json
import re
import time
import urllib.request
from pathlib import Path

MSK_TZ = datetime.timezone(datetime.timedelta(hours=3))
UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Mobile/15E148 Safari/604.1"
)
DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
RATE_URL = "https://m.unionpayintl.com/jfimg/{date}.json"
THEMONEY_URL = "https://themoney.by/en/dollar-exchange-rate/"
NBRB_API_URLS = (
    "https://api.nbrb.by/exrates/rates/USD?parammode=2",
    "https://api.nbrb.by/exrates/rates?periodicity=0",
)
OPEN_ER_URL = "https://open.er-api.com/v6/latest/USD"
FAWAZ_USD_URL = "https://cdn.jsdelivr.net/npm/@fawazahmed0/currency-api@latest/v1/currencies/usd.json"
OUT = Path(__file__).resolve().parent.parent.parent / "rate" / "rates.json"
HIST_OUT = Path(__file__).resolve().parent.parent.parent / "rate" / "unionpay-history.json"


def http_get(url, ua, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def fetch_unionpay():
    """明斯克时间当天，周末/节假日回退到最近有数据的工作日（最多 10 天）。"""
    today = datetime.datetime.now(MSK_TZ).date()
    errors = []
    for back in range(10):
        day = today - datetime.timedelta(days=back)
        compact = day.strftime("%Y%m%d")
        try:
            payload = json.loads(http_get(RATE_URL.format(date=compact), UA))
            for item in payload.get("exchangeRateJson", []):
                if item.get("transCur") == "BYN" and item.get("baseCur") == "CNY":
                    rate = float(item.get("rateData"))
                    return {
                        "rate": round(rate, 3),
                        "rawRate": round(rate, 4),
                        "inverse": round(1 / rate, 3),
                        "dataDate": compact,
                        "expression": f"1 BYN = {round(rate,3)} CNY",
                    }
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{compact}: {exc}")
    return {"error": "暂时无法获取银联汇率", "detail": errors[-3:]}


def parse_nbrb_json(text):
    payload = json.loads(text)
    if isinstance(payload, list):
        payload = next((item for item in payload if item.get("Cur_Abbreviation") == "USD"), None)
    if not payload or "Cur_OfficialRate" not in payload:
        raise ValueError("响应中缺少 USD 官方汇率")
    scale = float(payload.get("Cur_Scale", 1)) or 1
    return float(payload["Cur_OfficialRate"]) / scale, str(payload.get("Date", ""))[:10]


def parse_nbrb_home(text):
    table = re.search(r"Курсы валют.*?<table>(.*?)</table>", text, re.S)
    if not table:
        raise ValueError("主页中未找到汇率表")
    head = re.search(r"<tr>(.*?)</tr>", table.group(1), re.S)
    row = re.search(r"<td>USD\s+\d+\s+Доллар США</td>(.*?)</tr>", table.group(1), re.S)
    if not head or not row:
        raise ValueError("主页中未找到 USD 行")
    dates = re.findall(r"(\d{2})\.(\d{2})\.(\d{2})", head.group(1))
    rates = re.findall(r"nominal[^>]*>\s*([\d.,]+)", row.group(1))
    if not dates or not rates:
        raise ValueError("主页中未解析出 USD 汇率")
    idx = 0
    today = datetime.datetime.now(MSK_TZ).strftime("%d.%m.%y")
    for i, (dd, mm, yy) in enumerate(dates):
        if f"{dd}.{mm}.{yy}" == today and i < len(rates):
            idx = i
            break
    dd, mm, yy = dates[idx]
    return float(rates[idx].replace(",", ".")), f"20{yy}-{mm}-{dd}"


def parse_themoney(text):
    """从 themoney.by 页面抓其转载的 NBRB 官方汇率（先剥离 React/Next.js HTML 注释）。"""
    cleaned = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    match = re.search(
        r"National Bank of the Republic of Belarus rate.{0,500}?"
        r"BYN\s*([\d.,]+)\s*\((\d{2})/(\d{2})/(\d{4})\)",
        cleaned,
        re.S,
    )
    if not match:
        raise ValueError("页面中未找到 NBRB 官方汇率")
    rate = float(match.group(1).replace(",", "."))
    return rate, f"{match.group(4)}-{match.group(2)}-{match.group(3)}"


def parse_open_er_api(text):
    payload = json.loads(text)
    rate = payload.get("rates", {}).get("BYN")
    if not rate:
        raise ValueError("open.er-api 响应缺少 BYN 汇率")
    ts = payload.get("time_last_update_unix")
    quote_date = (
        datetime.datetime.fromtimestamp(int(ts), tz=MSK_TZ).strftime("%Y-%m-%d")
        if ts
        else datetime.datetime.now(MSK_TZ).strftime("%Y-%m-%d")
    )
    return float(rate), quote_date


def parse_fawaz_usd(text):
    payload = json.loads(text)
    rate = payload.get("usd", {}).get("byn")
    if not rate:
        raise ValueError("currency-api 响应缺少 BYN 汇率")
    quote_date = str(payload.get("date", ""))[:10] or datetime.datetime.now(MSK_TZ).strftime("%Y-%m-%d")
    return float(rate), quote_date


USD_SOURCES = (
    (NBRB_API_URLS[0], parse_nbrb_json),
    (THEMONEY_URL, parse_themoney),
    (NBRB_API_URLS[1], parse_nbrb_json),
    (OPEN_ER_URL, parse_open_er_api),
    (FAWAZ_USD_URL, parse_fawaz_usd),
)


def fetch_usd_byn():
    """抓 1 USD = ? BYN，优先用可在 Actions 访问的 NBRB 汇率转载页。"""
    errors = []
    for url, parse in USD_SOURCES:
        for attempt in range(2):
            try:
                rate, quote_date = parse(http_get(url, DESKTOP_UA, timeout=15))
                return {
                    "rate": round(rate, 4),
                    "inverse": round(1 / rate, 4),
                    "quoteDate": quote_date,
                    "source": url,
                    "expression": f"1 USD = {round(rate,4)} BYN",
                }
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{url}: {exc}")
                time.sleep(2 * (attempt + 1))
    return {"error": f"无法获取 USD/BYN 汇率: {errors[-1]}"}


def update_unionpay_history(unionpay):
    """按日期去重，仅当该数据日期尚不在 rate/unionpay-history.json 中时才追加。"""
    if not unionpay or unionpay.get("error") or not unionpay.get("rate"):
        return
    compact = str(unionpay.get("dataDate", ""))
    if len(compact) != 8 or not compact.isdigit():
        return
    iso_date = f"{compact[:4]}-{compact[4:6]}-{compact[6:8]}"
    history = {}
    if HIST_OUT.exists():
        try:
            history = json.loads(HIST_OUT.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            history = {}
    if iso_date in history:
        return
    val = round(float(unionpay.get("rawRate") or unionpay["rate"]), 4)
    history[iso_date] = val
    ordered = dict(sorted(history.items()))
    HIST_OUT.write_text(json.dumps(ordered, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")


def main():
    unionpay = fetch_unionpay()
    update_unionpay_history(unionpay)
    public_up = {k: v for k, v in unionpay.items() if k != "rawRate"}
    data = {
        "updatedAt": datetime.datetime.now(MSK_TZ).isoformat(timespec="seconds"),
        "unionpay": public_up,
        "myfin": fetch_usd_byn(),
    }
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("rates.json 已更新:", json.dumps(data, ensure_ascii=False))


if __name__ == "__main__":
    main()
