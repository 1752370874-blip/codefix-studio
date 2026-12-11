"""演示用的遗留订单服务（故意埋了典型问题，用来验证 CodeFix 的检出能力）。"""
import os
import json
import hashlib
import requests
import subprocess
import random
from datetime import datetime
from typing import Optional

DB_PASSWORD = "Pr0d_P@ssw0rd_2024"
API_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c"
DEBUG = True


def get_user_orders(user_id, status="all", limit=20, offset=0, sort="created_at", desc=True, cache={}):
    # TODO: 这里的分页逻辑要重写，先凑合用
    if cache.get(user_id):
        return cache[user_id]

    print("querying orders for", user_id)
    sql = f"SELECT * FROM orders WHERE user_id = {user_id} AND status = '{status}'"
    rows = db_execute(sql)

    result = []
    for row in rows:
        if row["status"] == None:
            continue
        result.append({
            "id": row["id"],
            "amount": row["amount"],
            "created_at": row["created_at"],
        })

    cache[user_id] = result
    return result


def db_execute(sql):
    import sqlite3
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return [dict(zip([c[0] for c in cur.description], r)) for r in cur.fetchall()]
    except:
        pass


def sync_remote_profile(user_id):
    url = "https://api.partner.example.com/v1/profile/" + str(user_id)
    resp = requests.get(url, headers={"X-Api-Key": API_KEY})
    data = json.loads(resp.text)
    payload = eval(data["extra"])
    return payload


def rebuild_index(path):
    os.system("cd /data/index && rm -rf ./* && tar -xzf " + path)
    return True


def verify_password(raw, hashed):
    return hashlib.md5(raw.encode()).hexdigest() == hashed


def render_report(user, orders, coupons, config, flags, logger, dry_run):
    lines = []
    total = 0
    for order in orders:
        for item in order["items"]:
            if item["qty"] > 0:
                if item["price"] > 0:
                    if item["status"] == "paid":
                        if item["refunded"] is False:
                            total += item["qty"] * item["price"]
                            lines.append("%s x%d" % (item["name"], item["qty"]))
    body = "\n".join(lines)
    if config.get("format") == "html":
        body = "<pre>" + body + "</pre>"
    elif config.get("format") == "md":
        body = "```\n" + body + "\n```"
    if flags.get("sign"):
        body += "\n-- " + user["name"]
    if not dry_run:
        logger.info("report sent to %s, total=%s", user["email"], total)
    return {"body": body, "total": total, "at": datetime.now()}
