# -*- coding: utf-8 -*-
r"""账号在线状态自检：逐个请求每个账号的遇怪URL，告诉你它到底是什么状态。

版本：v1.0    构建日期：2026-12-13
配套主程序：简易挂机 v2.5

用法（在脚本目录里开 cmd）：
    py\python.exe 检查账号状态.py           # 绿色版
    python 检查账号状态.py                  # 装了 Python 的机器

判断结果：
  ✅ 战斗中/可挂机   -> 正常
  ❌ 掉线(要重新登录) -> URL 已经不能用了，必须在浏览器里重新登录这个角色
  ⚠ 需要账号绑定     -> 游戏要求绑定微信或手机号，没绑定进不了游戏
  ⚠ 防刷页           -> 服务器限流，等一会儿再试
"""
import io
import json
import os
import sys

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except Exception as e:
    print("缺少 requests 库:", e)
    sys.exit(1)

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(HERE, "配置", "简易挂机配置.json")
if not os.path.exists(CFG):
    CFG = os.path.join(HERE, "简易挂机配置.json")
if not os.path.exists(CFG):
    print("找不到 配置\\简易挂机配置.json，请把本文件放在脚本同一个目录里")
    sys.exit(1)


def text_of(html):
    import re
    s = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", html or "", flags=re.I | re.S)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def classify(html):
    t = text_of(html)
    if ("攻击" in t) or ("你战胜了" in t) or ("点选" in t and "怪物" in t):
        if "<a" in html.lower() and "攻击" in t:
            return "OK", "正常（页面里有『攻击』，能挂机）"
    if "账号安全绑定" in t or "绑定方式" in t or "前往微信绑定" in t:
        return "BIND", "需要账号绑定：游戏要求绑定微信或填手机验证码，没绑定进不了游戏"
    if "正在进入游戏" in t or "自动跳转" in t:
        return "OFFLINE", "掉线（登录态失效）：URL 只返回『正在进入游戏/未自动跳转』"
    if "重新登陆" in t or "重新登录" in t:
        return "OFFLINE", "掉线（服务器要求重新登录）"
    if "未登录" in t or "请先登录" in t:
        return "OFFLINE", "未登录：服务器不认这条 URL 了"
    if "防刷" in t or "过于频繁" in t or "验证码" in t:
        return "THROTTLE", "防刷页：服务器限流中，等几分钟再试"
    if "花场" in t or "请选择路口" in t:
        return "OK", "在花场（没有正在打的怪，但位置正常）"
    return "UNKNOWN", "认不出的页面，长度 %d，开头：%s" % (len(html), t[:60])


def main():
    j = json.load(io.open(CFG, encoding="utf-8"))
    roles = j.get("roles") or {}
    order = [n for n in (j.get("order") or []) if n in roles] or list(roles)
    if not order:
        print("配置里没有任何账号")
        return
    sess = requests.Session()
    sess.headers["User-Agent"] = "Mozilla/5.0"
    bad = 0
    for name in order:
        url = (roles[name].get("url") or "").strip()
        print("\n【%s】" % name)
        if not url:
            print("   没有填遇怪URL")
            bad += 1
            continue
        try:
            r = sess.get(url, timeout=20, verify=False)
            tag, msg = classify(r.text)
        except Exception as e:
            print("   请求失败:", e)
            bad += 1
            continue
        mark = {"OK": "[正常]", "OFFLINE": "[掉线]", "BIND": "[要绑定]",
                "THROTTLE": "[限流]", "UNKNOWN": "[未知]"}[tag]
        print("   %s %s" % (mark, msg))
        if tag != "OK":
            bad += 1
    print("\n合计 %d 个账号，其中 %d 个不正常" % (len(order), bad))
    if bad:
        print("\n处理办法：浏览器打开 http://zh.mxsjol.xin:8092/game/login_2.php")
        print("用该角色的账号密码登录 → 若弹出『账号安全绑定』，选微信绑定或填手机验证码")
        print("→ 能进到游戏页面后，再回脚本重新『开始』。")


if __name__ == "__main__":
    main()
