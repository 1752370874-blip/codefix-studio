"""旧版同步脚本，正在迁往 app.py（保留重复逻辑用于演示重复代码检测）。"""
import json
import requests

API_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c"


def pull_profile(user_id):
    url = "https://api.partner.example.com/v1/profile/" + str(user_id)
    resp = requests.get(url, headers={"X-Api-Key": API_KEY})
    data = json.loads(resp.text)
    payload = eval(data["extra"])
    return payload


def export_orders(rows, path):
    f = open(path, "w")
    for row in rows:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return len(rows)
