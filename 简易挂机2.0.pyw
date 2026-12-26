# -*- coding: utf-8 -*-
"""
简易挂机 v2.1 · 挂机 + 副本 二合一（纯HTTP · 多账号 · 左右分栏）
============================================================
(版本号唯一出处见下方 APP_VER 常量, 文件名不变以便服务器部署路径稳定)
挂机闭环（已实测验证）：

    进遇怪URL → 找「攻击」就点 → 怪死了「攻击」消失 → 直接再进遇怪URL

不点「返回游戏」，不做状态机，不做防刷退避。
「找不到攻击按钮」= 这只怪已经打死了 = 该重进URL —— 是信号，不是错误。

副本（从「副本挂机.pyw」合并进来，和挂机共用同一个线程/会话/日志）：
    平时挂机 → 到了打本时间(默认00:00，也就是过了0点新的一天) → 先把手上这只怪打完
    → 返回游戏 → 识别当前城市 → 不在副本城市就传送 → 依次打勾选的副本
    → 打完回挂机点 → 自动组队(优先4/5满员吃20%攻击加成) → 继续挂机 → 第二天0点再来一遍
    启动时如果今天还没打过，会先去打本再挂机。

界面：左侧选账号，右侧看该号统计（击杀 / 掉落明细 / 副本进度）。
多账号：每号独立线程 + 独立会话，互不影响；多账号并行打本不会触发防刷页。
"""

import os
import re
import sys
import json
import gc
import time
import base64
import hashlib
import hmac
import html as html_mod
import threading
import collections
import queue
import tempfile
import random
import functools
from datetime import datetime

# 版本号(唯一出处): 窗口标题/顶栏/弹窗都引用它, 每次改版只改这里一个数字
#
# 【版本规则 — 以后每次改代码/文件都必须照做】
#   1. 功能/逻辑改动  -> APP_VER 的次版本 +0.1 (2.5 -> 2.6)
#      只是注释/文案  -> APP_BUILD 日期更新即可, APP_VER 不动
#   2. CHANGELOG 最上面加一条【vX.Y】YYYY-MM-DD, 写清楚改了什么、为什么
#   3. 改动的代码块注释里标上 [vX.Y], 便于日后按版本回溯
#   4. 改动前先备份: 简易挂机2.0.pyw.bak_YYYYMMDD
APP_VER = "2.15"
APP_BUILD = "2026-12-26"        # 本次改动的日期(同一天多次改动只改这一处)

# 版本规则: 功能/逻辑改动次版本+0.1, 同一版本内的小调整只改 APP_BUILD 日期和 CHANGELOG,
# 不升大版本号(后续依次 2.10 / 2.11 ...)。
# 更新日志(唯一出处): 点界面左上角品牌区「v2.12 · 挂机+副本」弹出。每次改版在最上面加一条。
CHANGELOG = """\
【v2.15】2026-12-26
· 限流观测日志改为固定文件名 `日志/限流观测.log`，每天覆盖重写，不再按天备份
  （参考账号运行日志的写法，避免长期累积到几个 GB）。实现：obs_worker() 按当天日期
  对比 OBS_DAY，跨天或程序重启后的第一次刷盘用 "w" 覆盖，其余用 "a" 追加；
  当天多次重启也会直接覆盖当天旧数据。原有 `限流观测_YYYYMMDD.log` 不再生成，
  历史文件不自动删除，需要清理可手动删。版本号 2.14→2.15。

【v2.14】2026-12-26
· 防刷页退避从「固定 3/6/12/24/60 秒指数退避」改为「探测式短冷却」（本轮只改这一处，
  其余挂机逻辑、REQ_MIN_GAP、请求链、v2.13 观测埋点全部原样保留，便于前后日志直接对比）。
  【依据】v2.13 观测日志(21:26-21:36)：59 次风暴里 57 次是 n=1、dur=3.8~4.0 秒，
  6/12/24/60 秒退避从未用上；3 号段命中后 1 秒内仍有 12.7 个请求也没引发二次触底，
  单号睡醒后 4 秒内 8.8 个请求同样正常 → 服务器命中后约 1~2 秒即恢复，3.9 秒里大半是白等。
  实测每只怪仅 2 个请求(req/kill=2.03/2.06)，已无可省请求；HIT≈BREAK 说明闸门退避正常触发，
  故本轮不动速率、不动错峰、不动请求链。
  【改法】throttle_backoff(): 1.2s 起步, 连续命中才 1.2→2.0→3.0→4.0s 封顶；
  用递增兜底防止冷却太短造成二次触底。throttle_hits 的清零策略(击杀即清零)本轮保守不动 ——
  95% 风暴是 n=1, 改它几乎无收益却有风险, 留到二阶段按实测再定。
  【验证】跑单号 5 分钟 + 3 号 5 分钟, 对比 kill/s、STORM 次数与 dur、n=2 占比、
  零请求秒占比；净击杀数/10 分钟是唯一硬指标。版本号 2.13→2.14。

【v2.13】2026-12-26
· 新增「限流只读观测」埋点（只记录，不改任何请求速率 / 退避 / 打怪逻辑）。
  【用途】采 10 分钟真实数据，反推服务器防刷页的限流配额（桶容量 B / 回补速率 R），
  确认配额是按 IP 还是按账号，并验证「短冷却 + 省掉每轮重进失效令牌」两项优化的参数。
  【采集点】全局唯一请求出口 gated_request() 记每个请求的发出时刻与防刷页命中；
  note_throttle() 记真正造成打断的次数；end_throttle_storm() 记风暴规模/持续秒数；
  report_kill() 记击杀，用于算「每只怪几个请求」。
  【产出】日志/限流观测.log（[v2.15] 改为固定文件名、每天覆盖重写）：每秒一行 SEC
  （req/hit/kill/storm/gap/按线程分布），另有 HIT / BREAK / STORM 带毫秒的事件行。
  后台线程每秒刷盘，锁内只做计数，异常全部吞掉，不影响挂机。
  只在跑界面的子进程启动（看门狗父进程不写观测文件）。
  【注意】本版行为与 v2.12 完全一致，账号日志过滤规则未动，防刷行仍只在界面运行日志卡可见。
  版本号 2.12→2.13。

【v2.12】2026-12-20
· 运行参数栏（「自动组队」后面）新增「暂停挂机时间」「恢复挂机时间」两个输入框（HH:mm）。
  【用途】勾了「挂机打怪」时，到暂停点停止挂机刷怪——这个窗口留给你上手机操作账号；
  到恢复点自动接着挂机，不用回电脑手动暂停。取消勾「挂机打怪」时这两个框自动隐藏。
  【校验】失焦校验，不合法就清空并弹出提示：
  - 恢复必须大于暂停（否则清空恢复框）；
  - [暂停, 恢复+30分钟] 与 [打本时间, 打本时间+2小时] 有交集即非法 —— 打本时间起2小时
    预留给打本（正常打本约1小时，2小时冗余充足，暂停可以正好设在打本+2小时的整点），
    恢复时间加30分钟缓冲是为了避免恢复时刚好贴着打本开始；
  - 悬浮「暂停挂机时间」有提示：暂停时间需要在打本时间2小时之后；
  - 跨天兜底：打本时间≥22:00 时（加2小时超出当天），副本按0点整点重置，次日 00:00-02:00
    也视为打本时段，即保护窗=打本时间至次日02:00 —— 恢复需在打本前半小时及以前，
    或暂停在次日02:00之后（极端配置，正常打本时间不会设这么晚）。
  【实现】时段只在挂机打怪分支生效（打本/押镖/委任调度不受影响），运行中的账号改了
  立即生效；配置按账号存在 简易挂机配置.json（pause_at/resume_at），老配置自动补空。
  版本号 2.11→2.12。
· 同日微调：恢复挂机时间悬浮提示改为「恢复挂机时间需大于暂停挂机时间，且不能在打本时间前30分钟」；
  确认只有暂停/恢复两个时间都设置了才生效，只设一方不生效（运行时 pause_window_now
  遇到任一为空就直接返回 False，失焦校验也会拒掉「暂停为空只填恢复」）。

【v2.11】2026-12-20
· 设置菜单（运行参数下面）新增「清空今日副本已打记录」，参考「简易低级副本1.0」。
  【用途】自检：手动清掉当前账号今天的已打记录，重启后（或运行中到打本时间）
  会把勾选副本重新跑一遍；真实已打的会在过程中重新标记，避免漏打。
  【实现】同时清 副本已打记录.json + 副本调度.json 的 last_run/tries，
  否则 dungeon_due() 会按「今天已重试满3次」挡住，重跑不起来；运行中的账号同步清内存标志。
  操作前弹确认框，清完写一条账号日志留痕。版本号 2.10→2.11。
· 同日微调：副本已打记录.json 改用 2 空格缩进写盘（和「简易低级副本1.0」一致），
  不再一整行挤在一起，方便直接打开查看。

【v2.10】2026-12-20
· 右上角「设置」新增「飞书通知…」「AI配置…」两个弹窗，不再手改 json。
  【飞书通知】webhook / 加签secret / 总开关 / 副本完成 / 严重异常 / 错误日志行，
  并补上 2.0 独有的准点汇报、每日晨报开关与时间（保存时合并写回，不丢原有字段）。
  【AI配置】启用开关 / APIKey / 接口地址(base) / 模型名 / 超时 / 调用间隔。
  【实现】参照「简易低级副本1.0」的弹窗写法；两个配置仍是每次使用时实时读取，
  保存后运行中的账号下一轮就生效，无需重启。版本号 2.9→2.10。
· 同日微调：菜单项文字写全为「飞书通知配置」「AI配置」（不再带…），菜单加宽并左对齐，
  避免长文字折行看着像被截断；两个弹窗入口也设为 checkable（触发后立即取消勾选），
  让文字起点与「运行参数/页面采集/夜/日」这些开关项对齐。

【v2.9】2026-12-19
· 新增「副本战斗用万能药」(参考简易低级副本1.0的实现思路, 只搬这一个功能)。
  【背景】万能药和神圣药水都解负面状态, 但对象不同: 神圣药水解「怪的」debuff(致残/替身/坚甲...),
  万能药解「你状态」里玩家自己的 诅咒/虚弱/制裁。
  【使用条件】副本战斗页「你状态:(...)」出现 诅咒5~10 / 虚弱5~10 / 制裁5~10 才点一次『万能药』,
  其他状态(沮丧/缓慢/一二层的诅咒虚弱)一律忽略; 同一状态每出现一次点一次, 怪没死下一轮重判。
  【范围】只在打副本时生效(do_battle 按 dg_phase/in_dungeon 闸门, 海底 ud_do_battle 本来就只在
  副本里跑); 挂机时无论人物出现什么状态都不用万能药 —— 挂机怪(如毒蜂)伤害小, 别浪费药。
  【补给】进本前补给新增第⑤步: 万能药补到「把万能药补到」(新副本参数, 默认300, 在
  「进本前神圣药水补到」下面); 背包读数量把万能药一并统计, 没摆上药品栏按0算照样去买;
  万能药在物品栏哪个格子无所谓, 按页面链接现找现点。
· 同日微调: 万能药补给按城市区别对待 —— 泉州商店只有体力宝/神圣药水、不卖万能药,
  扬州/玛雅潘才卖。
  【行为】进本前补给不再在泉州(传送前/海底出航前)尝试买万能药 —— 省掉白跑商店和「没有出售」
  日志; 迷失森林这类圣乔治系副本消耗不了多少, 先用背包存货, 用完也带着debuff继续打(怪很弱)。
  只有传送到扬州/玛雅潘这类有卖的城市, 才在进本前把万能药补到配置数量。
  【实现】ensure_supplies 加 want_wanyao 开关 + 城市白名单 WANYAO_SHOP_CITIES; 副本战斗用
  万能药的规则不变(你状态 诅咒5~10/虚弱5~10/制裁5~10 才点, 挂机永远不用)。
【v2.8】2026-12-18
· 修复「打副本时间设了没用」——设成20:00，凌晨一启动却把当天副本全打了一遍。
  【现象】12-18 00:05 全部启动后四个号立刻进副本开打，日志：「启动检查: 今天还有8个副本没打完…
  直接进入打副本流程」，而界面「打副本时间」明明是 20:00。
  【原因】已打记录按天过滤, 跨天后今天(12-18)的记录几乎为空 → dg_unfinished() 判「今天8个都没打完」
  → 启动检查直接置 want_dungeon_now=True; 而 dungeon_due() 里这个标志排在时间判断之前,
  于是 20:00 的时间闸门被整个绕过。改设置时「刚勾上打副本马上安排一轮」、挂机受伤治完补打
  也都走同一条绕过路径。
  【修复】把打本时间闸门提到 dungeon_due() 最前面: 没到 dungeon_at 一律先挂机, want_dungeon_now、
  今日重试都不能再绕过。唯一例外: 人此刻物理上就在副本里(启动检查/非战斗页探到) → 设
  force_dungeon 放行, 免得把人扔在副本里卡死; 进打本流程即清除。
  【范围】dungeon_due 加硬闸门 + 新增 force_dungeon 标志(3处置位/清除) + 版本号 2.7→2.8。

【v2.7】2026-12-17
· 修复海底探险副本偶发「碎片没刷够就退出」——冬天号 2026-12-17 幻金矿石碎片x0 仍领奖退本。
  【现象】冬天通关时储备 幻金矿石碎片x0/圣柱修复碎片x30，幻金不足30就结束了副本。
          同日沧海桑田、秋天两个号都能刷满30/30，属偶发。
  【原因】通关进度到100%时，代码有兜底「领奖前补齐下次修圣柱储备」，但带了一个
          not self.ud_tili_dry 门控；体力宝是在打本前从背包补进池子的，副本内无法再补货，
          打到后半程血量低、背包体力宝见底时 ud_drink_tilibao() 失败会把 ud_tili_dry 置True。
          冬天这次22:25起连续「背包无体力宝, 跳过补充」，到22:26:53通关时该标志仍为True，
          于是兜底补刷被整个跳过，幻金x0直接领奖。体力充足的号不触发该标志，所以正常。
          注意：刷碎片的试炼怪很弱、碎片掉落与体力宝无关，用体力宝状态来门控补刷本就不合理。
  【修复】领奖前兜底补刷的条件由 `if short and not ud_tili_dry and not stop_flag`
          改为 `if short and not stop_flag`，通关后只要碎片不足就无条件补刷到30。
          (阶段1清怪途中的顺路刷仍保留 ud_tili_dry 门控，不影响清怪流程。)
  【范围】仅此一行核心条件改动；版本号 2.6→2.7。

【v2.6】2026-12-16
· 修复「添加账号后遇怪URL被悄悄换成失败URL」——这是三个号挂机效率减半的真正根因。
  【现象】用户粘贴一条能反复打怪的遇怪URL去添加账号，添加后 json 配置里存的却是另一条
          URL；挂机时每次都回「野怪不存在或已消失」，日志疯狂刷屏，击杀数约为正常号一半。
  【原因】添加账号时 on_urls_discovered() 会用 UrlDiscover 实机导航到花场，抓
          「你看到…请选择路口」区间里第一只怪的链接(cmd=Ts_... 形式)，再写进配置。
          v2.5 的优先级是 farm = farm or url —— 自动抓到的优先，覆盖用户手填的那条。
          游戏改版「每只怪独立」后，这种自动抓到的链接只绑定当时那一只怪，打死一次就
          永久失效。于是好URL被换成一次性死链，每轮挂机必然「怪已消失」。
          (沧海桑田号正常，只是因为它的URL恰好没被覆盖成死链，属侥幸。)
  【修复】优先级反转为 farm = url or farm —— 用户粘贴的URL优先保留，自动发现的仅在
          用户没填时兜底。手填的可反复使用URL不再被静默覆盖，配置里存的就是能打的入口。
  【操作】老账号需在界面重新「识别并添加」一次，让修复后的逻辑把好URL写回配置。
  【范围】仅此一行核心逻辑改动，未改动挂机主循环/恢复链等其他代码；版本号 2.5→2.6。

【v2.5】2026-12-13
· 修复挂机死循环：点怪「毒蜂」进战斗后, 主循环下一轮又重进遇怪URL —— 但改版后
  遇怪URL 只绑上一只已死怪, 每次都回「野怪不存在」→ 点返回游戏 → 回花场 → 点怪 →
  又被丢弃……战斗永远没真正打(日志实锤: 点怪/怪已消失每秒交替, 6小时1击杀)。
  现在点怪拿到的战斗页存入 pending, 主循环下一轮直接用它开打(30秒内有效, 被副本/
  押镖插队拖太久就作废重找怪)。
· 适配游戏改版「每只怪独立」：以前遇怪URL 可以反复点同一只怪，现在每只怪独立，
  打完那一只后原 URL 只会回「【战斗提醒】野怪不存在或已消失！」。
  主循环现在会自动点『返回游戏』回花场、再点怪物名字进入下一只战斗
  (改版前这段会一路当「非战斗页」空转，就是「一直卡在找不到怪」的原因)。
· 花场页(有「你看到…请选择路口」但没有『攻击』)同样自动点怪开打 ——
  所以遇怪URL 可以直接填「花场页」那条，每只怪少两次请求，更不容易被判防刷。
· 新增 MONSTER_SKIP_WORDS：花场区间里的路口/导航(养牛场/花场/城内地图/返回…)不会被当成怪点。
· 新增 GameBot._resume_by_clicking_monster()：上面两条恢复路径的实现。
· 新增 APP_BUILD 常量 + 版本规则注释。

【v2.4】2026-10-10
· 新增页面采集(直达研究)：设置菜单勾选「页面采集(直达研究)」后，各号请求到的每个游戏页面
  自动存档到「数据\页面采集\」(按参数去重)，供分析游戏直达URL的参数规律
【v2.3】2026-10-10
· 修复：日志「掉落」筛选漏掉副本掉落 —— 副本掉落是地上捡的，日志只有「拾取掉落/拾取汇总」没有「掉落:」，
  现已把拾取行纳入掉落页签(挂机击杀行口径不变)

【v2.2】2026-10-09
· 目录分类：成品文件夹分「配置/数据/日志」三个子目录，根目录只留主脚本和使用说明
· 启动自动迁移：老版本平铺在根目录的旧文件首启自动归位(服务器更新直接换脚本即可，数据不丢)

【v2.1】2026-10-09
· 军团委任重做：一次进战场，循环内自愈一切异常(特殊地图提示页/怪被抢/没怪/排行页/打不动的怪→撤退)，打满310分才三步退出领奖
· 委任中断如实上报，不再冒充"完成"；主循环检测到被困自动三步退出自愈
· 运行日志卡新增筛选：全部 / 掉落 / 异常(口径与晨报统计一致)
· 版本号机制：新增 APP_VER / CHANGELOG 常量(唯一出处)，界面自动引用
· 五个号真机验证：一遍过、零重新进入、全员领奖

【v2.0】2026-09 下旬
· 挂机 + 副本 二合一(原「副本挂机.pyw」并入)，纯HTTP多账号并行
· 每日晨报推飞书；军团委任/押镖记录；副本按天调度
"""

import requests
try:
    # 全部请求都关证书校验(站点是 http, 但 requests 仍会因 verify=False 刷警告),关掉免刷屏
    import urllib3
    from urllib3.exceptions import InsecureRequestWarning
    urllib3.disable_warnings(InsecureRequestWarning)
except Exception:
    pass

try:
    from PyQt5.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
        QLabel, QPushButton, QLineEdit, QSpinBox, QMessageBox,
        QFrame, QScrollArea, QLayout, QSizePolicy, QTextEdit, QPlainTextEdit,
        QCheckBox, QDialog, QDialogButtonBox, QFormLayout, QTimeEdit, QToolTip,
        QProgressBar, QGraphicsDropShadowEffect, QMenu, QButtonGroup)
    from PyQt5.QtCore import Qt, QThread, QSize, QRect, QPoint, QTime, QTimer, QEventLoop, pyqtSignal
    from PyQt5.QtGui import (QImage, QPainter, QPolygon, QColor, QPen,
                             QPixmap, QIcon, QTextOption)
    HAS_GUI = True
except Exception:
    HAS_GUI = False


# ============================================================
# 界面整体缩放
# ============================================================
# 原来那套 px 是按 1080p 排的, 27 寸 2K 这类屏上会显得字小、控件挤。
# 这里用 Qt 官方的整体缩放(QT_SCALE_FACTOR): 字/内边距/控件/布局间距一起等比放大,
# 比例不走样 —— 比逐个改 px 稳, 也不会把「1px 贯穿细线」改粗。
# 必须在 QApplication 创建前设好(见 main()); 想再大/再小, 设环境变量 JYGJ_UI_SCALE。
UI_SCALE = 1.0


def detect_ui_scale():
    """默认 1.0 —— 窗口 1600×900 就是 1:1, 不再按屏幕分辨率自动放大了
    (用户要的是「固定 1600×900 标准字号」, 自动放大会让字和窗口都跑偏)。
    想整体放大/缩小还是可以设环境变量 JYGJ_UI_SCALE(如 1.2), 上限 2.0。"""
    env = (os.environ.get("JYGJ_UI_SCALE") or "").strip()
    if env:
        try:
            return max(1.0, min(2.0, float(env)))
        except Exception:
            pass
    return 1.0


# ============================================================
# 常量
# ============================================================
BASE_PATH = "http://zh.mxsjol.xin:8092/game/g.g"
HOST = "http://zh.mxsjol.xin:8092"

HEADERS = {
    'User-Agent': ('Mozilla/5.0 (SymbianOS/9.4; Series60/5.0 Nokia5800XpressMusic/51.2.007; '
                   'Profile/MIDP-2.1 Configuration/CLDC-1.1) AppleWebKit/413 '
                   '(KHTML, like Gecko) Safari/413'),
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
}

# ---- 「战斗机」防刷页的真相(2026-09-25 对着真机实测) ----
#   单路顺序请求 16.6 请求/秒 → 0 限流;
#   三路并发     12.6 请求/秒 → 57% 限流。
# 结论: 服务器盯的是「同一 IP 的瞬时并发/突发」, 不是平均频率 —— 平均更慢反而被打。
#   本机三个号各有各的 session, 请求会同时飞出去, 正好踩这个点, 于是日志里就是
#   一串 8~13 秒的空白(防刷页风暴), 而本地单号跑永远复现不出来。
# 对策: 所有账号共用一个出网闸门 —— 同一时刻只放一个请求出去, 且两次请求至少隔
#   REQ_MIN_GAP 秒。
# REQ_MIN_GAP 取值的实测依据(本地三路并发, 每档 25~60 轮/路):
#   真正决定会不会被打的是「同一 IP 每秒总共发多少请求」, 实测 15 请求/秒以下干净、
#   15.6 请求/秒以上开始被打。本地网络延迟约 53ms, 所以「实际间隔 ≈ REQ_MIN_GAP + 53ms」。
#     0ms → 18.8 请求/秒 → 29~39% 被打
#     5ms → 17.2 请求/秒 → 29% 被打
#     8ms → 16.7 请求/秒 → 17% 被打
#    10ms → 15.2 请求/秒 → 0% / 3% / 2%(不稳定, 贴着临界点就是赌运气)
#    15ms → 14.0 请求/秒 → 0%(180 次复核全干净)  ← 实测最快稳定值
#    20ms → 13.0 请求/秒 → 0%(当前设定, 离临界点还有约 15% 余量)
#    25ms → 13.0 请求/秒 → 0%      40ms → 9.8 请求/秒 → 0%
#   服务器延迟比本地高, 同样的 REQ_MIN_GAP 在服务器上速率更低、更安全。
#   再想提速也别低于 15ms —— 被打一次的代价(8~13 秒停顿)远大于那点速度。
REQ_GATE = threading.Lock()
REQ_LAST = [0.0]
REQ_MIN_GAP = 0.02          # 当前生效的最小间隔(会被自适应调整)
REQ_GAP_MIN = 0.010         # 下限 10ms(再快也不低于此值)
REQ_GAP_MAX = 0.040         # 上限 40ms(被打时最慢退避到这)
REQ_CLEAN_STREAK = [0]      # 连续干净请求计数, 用于逐步提速


# ============================================================
# [v2.13] 限流只读观测 —— 只记录, 不改任何请求速率/退避/打怪逻辑
#   目的: 采 10 分钟真实数据, 拟合服务器限流配额(桶容量 B / 回补速率 R),
#   并判定配额是按 IP 还是按账号。写盘全在后台线程, 锁内只做计数, 异常一律吞掉。
#   产出: 日志/限流观测.log ([v2.15] 固定文件名, 每天覆盖重写, 不按天备份)
#     SEC 行(每秒一条): req=请求数 hit=防刷页命中 kill=击杀 storm=风暴次数
#                        gap=当前最小间隔 by=[按线程分布]
#     事件行(带毫秒):   HIT(请求层命中) / BREAK(真的打断) / STORM(风暴汇总)
#   HIT 与 BREAK 分开记, 是为了验证「r.text 编码不一致导致 req_backoff 没触发」的猜想:
#   若 BREAK 明显多于 HIT, 说明闸门没认出防刷页。
# ============================================================
OBS_LOCK = threading.RLock()
OBS_REQ_TS = collections.deque(maxlen=4000)   # 最近请求的「发出时刻」
OBS_LINES = collections.deque()               # 待写盘文本行
OBS_CUR = {"sec": 0, "req": 0, "by": {}, "hit": 0, "kill": 0, "storm": 0}
OBS_STARTED = [False]
OBS_DAY = [""]           # [v2.15] 当前已写入的日期, 跨天/重启时覆盖重写 限流观测.log


def _obs_thr():
    try:
        return threading.current_thread().name
    except Exception:
        return "?"


def _obs_roll(s):
    """锁内调用: 把上一秒汇总成 SEC 行, 然后开新一秒。空秒也要写, 才能看清退避空窗。"""
    try:
        o = OBS_CUR
        if o["sec"]:
            by = " ".join("%s:%d" % kv for kv in sorted(o["by"].items()))
            OBS_LINES.append("%s SEC req=%d hit=%d kill=%d storm=%d gap=%.3f by=[%s]" % (
                time.strftime("%H:%M:%S", time.localtime(o["sec"])),
                o["req"], o["hit"], o["kill"], o["storm"], REQ_MIN_GAP, by))
        o["sec"] = s
        o["req"] = 0
        o["hit"] = 0
        o["kill"] = 0
        o["storm"] = 0
        o["by"] = {}
    except Exception:
        pass


def _obs_event(text):
    """打一条带毫秒的事件行(可从已持锁处调用, RLock 可重入)。"""
    try:
        t = time.time()
        with OBS_LOCK:
            if OBS_CUR["sec"] != int(t):
                _obs_roll(int(t))
            OBS_LINES.append("%s.%03d %s" % (
                time.strftime("%H:%M:%S", time.localtime(t)),
                int((t % 1) * 1000), text))
    except Exception:
        pass


def obs_req():
    """[v2.13] 请求真正发出前记一个时刻 + 本秒计数。"""
    try:
        t = time.time()
        th = _obs_thr()
        with OBS_LOCK:
            OBS_REQ_TS.append(t)
            if OBS_CUR["sec"] != int(t):
                _obs_roll(int(t))
            OBS_CUR["req"] += 1
            OBS_CUR["by"][th] = OBS_CUR["by"].get(th, 0) + 1
    except Exception:
        pass


def obs_hit(src):
    """[v2.13] 请求层命中防刷页: 记命中前 1 秒 / 3 秒的请求数(用于拟合配额)。"""
    try:
        t = time.time()
        th = _obs_thr()
        with OBS_LOCK:
            n1 = sum(1 for x in OBS_REQ_TS if t - x <= 1.0)
            n3 = sum(1 for x in OBS_REQ_TS if t - x <= 3.0)
            if OBS_CUR["sec"] != int(t):
                _obs_roll(int(t))
            OBS_CUR["hit"] += 1
            _obs_event("HIT thr=%s src=%s last1s=%d last3s=%d gap=%.3f" % (
                th, src, n1, n3, REQ_MIN_GAP))
    except Exception:
        pass


def obs_break(n):
    """[v2.13] 防刷页真的造成了一次攻击打断。"""
    _obs_event("BREAK thr=%s n=%d" % (_obs_thr(), n))


def obs_kill():
    """[v2.13] 打死一只怪, 用于算「每只怪几个请求」。"""
    try:
        with OBS_LOCK:
            t = time.time()
            if OBS_CUR["sec"] != int(t):
                _obs_roll(int(t))
            OBS_CUR["kill"] += 1
    except Exception:
        pass


def obs_storm(n, dur):
    """[v2.13] 一次限流风暴结束: 记规模与持续秒数(即退避空窗)。"""
    try:
        with OBS_LOCK:
            OBS_CUR["storm"] += 1
            _obs_event("STORM thr=%s n=%d dur=%.1f" % (_obs_thr(), n, dur))
    except Exception:
        pass


def obs_worker():
    """[v2.13] 后台每秒刷盘一次; 补足没有请求的空秒。
    [v2.15] 固定写 日志/限流观测.log, 每天覆盖重写(跨天或重启后第一次刷盘用 "w"),
    不按天备份, 参考账号运行日志的写法, 避免长期累积到几个 GB。"""
    path = os.path.join(log_dir(), "限流观测.log")
    while True:
        time.sleep(1.0)
        try:
            with OBS_LOCK:
                s = int(time.time())
                if OBS_CUR["sec"] and OBS_CUR["sec"] < s:
                    _obs_roll(s)
                lines = list(OBS_LINES)
                OBS_LINES.clear()
            if lines:
                today = time.strftime("%Y%m%d", time.localtime(s))
                mode = "w" if OBS_DAY[0] != today else "a"
                with open(path, mode, encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                OBS_DAY[0] = today
        except Exception:
            pass


def obs_start():
    """[v2.13] 只在真正跑界面的子进程里启动一次(看门狗父进程不写观测文件)。"""
    with OBS_LOCK:
        if OBS_STARTED[0]:
            return
        OBS_STARTED[0] = True
    try:
        threading.Thread(target=obs_worker, daemon=True, name="限流观测").start()
        _obs_event("OBS_START ver=%s pid=%d" % (APP_VER, os.getpid()))
    except Exception:
        pass


def req_backoff():
    """命中防刷页(限流) → 最小间隔 ×1.5, 封顶 40ms, 并清零干净计数。"""
    global REQ_MIN_GAP
    REQ_MIN_GAP = min(REQ_GAP_MAX, REQ_MIN_GAP * 1.5)
    REQ_CLEAN_STREAK[0] = 0


def req_recover():
    """每 50 次干净请求 → 最小间隔 -2ms, 封底 10ms。"""
    global REQ_MIN_GAP
    REQ_CLEAN_STREAK[0] += 1
    if REQ_CLEAN_STREAK[0] >= 50:
        REQ_MIN_GAP = max(REQ_GAP_MIN, REQ_MIN_GAP - 0.002)
        REQ_CLEAN_STREAK[0] = 0


def gated_request(sess, method, url, timeout=15, **kw):
    """按全局闸门发一次请求: 锁内预留时间槽, 锁外睡满间隔再发。

    锁内只算出本请求的最早可发时刻(wait)并把 REQ_LAST 前移一个时间槽占位, 出锁后再睡满
    wait 发请求 —— 各请求的「发出时刻」仍被 REQ_MIN_GAP 严格隔开, 防封语义完全不变;
    但慢请求(超时最长25秒)不再持锁睡觉, 其他账号不用跟着在锁上排队干等。
    (REQ_LAST 现在表示「下一个时间槽」而不是「上次完成时刻」, 所以不再在 finally 里覆盖它:
     慢请求完成时刻可能早于别人已占的槽, 覆盖会把间隔压穿。)
    发完顺带看正文是不是防刷页, 命中就退避、干净就慢慢提速(自适应限流)。
    """
    with REQ_GATE:
        now = time.time()
        wait = REQ_MIN_GAP - (now - REQ_LAST[0])
        # 占位: 本请求占掉一个时间槽, 下一个进锁的请求最早只能在槽后 REQ_MIN_GAP 发出
        REQ_LAST[0] = max(now, REQ_LAST[0]) + REQ_MIN_GAP
    if wait > 0:
        time.sleep(wait)
    obs_req()                     # [v2.13] 只读观测: 记请求发出时刻(不改速率)
    r = sess.request(method, url, timeout=timeout, verify=False, **kw)
    try:
        if is_throttled(getattr(r, "text", "") or ""):
            obs_hit("gated")      # [v2.13] 只读观测: 记命中前 1s/3s 的请求数
            req_backoff()
        else:
            req_recover()
    except Exception as e:
        # 防刷页检测失败: 不应发生, 补节流日志便于排查
        _throttle_log("gated_request_throttle",
                      "gated_request 防刷页检测异常: %s" % e,
                      every=300)
    return r


def gated_get(sess, url, timeout=15):
    return gated_request(sess, "GET", url, timeout)


def new_session():
    """统一创建做过 HTTP 调优的 Session(连接池 keep-alive 复用)。

    gzip 不用额外设 —— requests 默认就会带 Accept-Encoding: gzip, deflate 并自动解压。
    max_retries=0 是刻意的: 脚本自己有「网络异常重取 6 次」的逻辑, adapter 再重试会双重叠加。
    """
    s = requests.Session()
    s.headers.update(HEADERS)
    try:
        from requests.adapters import HTTPAdapter
        ad = HTTPAdapter(pool_connections=4, pool_maxsize=4, max_retries=0)
        s.mount("http://", ad)
        s.mount("https://", ad)
    except Exception as e:
        # HTTPAdapter 挂载失败: 连接池不复用, 不致命但影响性能, 补节流日志
        _throttle_log("new_session_adapter",
                      "new_session 连接池挂载失败(HTTPAdapter): %s" % e,
                      every=300)
    return s


ANCHOR_RE = re.compile(
    r'<a\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))[^>]*>(.*?)</a>',
    re.I | re.S)

KILL_MARK = "你战胜了"          # 结算页标志

# 掉落解析排除词：这些是页面按钮/导航，绝不是物品
DROP_EXCLUDE = {
    "继续", "状态", "物品", "返回游戏", "返回", "小M报时", "帮助", "撤离",
    "下一页", "上一页", "查看", "背包", "装备", "聊天", "排行", "军团",
    "交易", "好友", "宠物", "队伍", "攻击", "撤退", "药品", "关闭", "确定",
    "取消", "使用", "丢弃", "出售", "整理", "全部", "战斗结果", "你战胜了",
}

# 副本外操作（导航/商店/修装）强制 500ms 间隔：
# 点太快服务器会返回一个提示页（只有「返回 | 返回游戏」两个链接），路线就断了。
OUT_GAP = 0.5

# 卖装路线：从结算页点「返回游戏」之后，按顺序点这些链接
SELL_HEAD = (
    "城内地图",
    "铁匠铺",
    "铁匠",
    "装备出售",
    "一键卖出白装",      # 这一步真的会卖装备
    "返回游戏",
)
# 从城内地图走回挂机点（花场）这一段；卖装中断时也用它把角色走回去
FARM_TAIL = (
    "城内地图",
    "东城门",
    "东：养牛场",
    "东：养牛场",
    "南：养牛场",
    "南：花场",
)
SELL_ROUTE = SELL_HEAD + FARM_TAIL

# [v2.5] 2026-12-13: 花场页「你看到 … 请选择路口」区间里, 这些是路口/导航, 不是要打的怪。
# 点怪进战斗时按这个名单排除(与 UrlDiscover._grab_monster 的排除词保持一致)。
MONSTER_SKIP_WORDS = ("养牛场", "花场", "返回", "物品", "状态", "帮助",
                      "查看", "耳语", "城内地图", "登录", "传送", "离开")

# 修装URL一打开就自动修好，页面实测文字是「一键修理成功,共消耗648铜贝。」；
# 装备没损耗时是「暂无可修理的装备！」（这页只有「返回」，而且是 javascript 链接）。
REPAIR_OK_MARKS = ("一键修理成功", "装备修理成功", "修理成功")
REPAIR_NONE_MARKS = ("暂无可修理的装备", "暂无可修理")

# 这类 href 不是网址，点了只会落到 404，必须当成"没这个链接"
DEAD_HREF = ("javascript:", "mailto:", "#")

# 角色被打死的提示页里会出现的词(只用于统计/汇报, 不参与任何路线判断)
# 「阵亡」是副本内被打死时游戏真正给的词(2026-10-13 实锤: 祖拉尔废墟里页面正文是
# 「你已经阵亡！ 返回游戏」)。旧表里只有「受伤/重伤/被打死」, 一个都不命中,
# 死亡页被当成普通非战斗页 → 副本被判失败、连累后面整条打本链。必须补上。
DEATH_MARKS = ("好心人", "重伤", "受伤", "被打死", "阵亡")

# 「您已经受伤，请先治疗」这页既没有攻击按钮、也没有导航入口, 不处理就会一路空转到
# 「回挂机点走不动」(实测天荒号在副本里被怪打死, 卡了整夜)。命中就走 recover_injured()。
# 注意: 「阵亡」故意只放进 DEATH_MARKS, 不放这里 —— 这张表是「见到就判 True」, 没有
# 「必须无攻击按钮」的守卫; 世界聊天里出现「阵亡」二字就可能把正在打的怪误判成受伤页。
# 放进 DEATH_MARKS 后仍会被 is_injured() 收下(见那里的加严判定: 无攻击按钮且非结算页),
# 死亡页本来就两条都满足, 效果一样但不会误伤战斗页。
INJURED_MARKS = ("已经受伤", "请先治疗")


# ---------------- 崩溃兜底: 任何未捕获异常都写进同目录 crash.log, 便于定位闪退 ----------------
def _crash_record(type_=None, value=None, tb=None):
    # 注意: 钩子拿到的是 (type, value, tb) 三个参数, 不是"正在抛"的异常,
    # 所以必须用 print_exception 显式打印 —— 用 print_exc() 只会写出 "NoneType: None", 等于白记。
    try:
        import traceback
        pv = log_dir()          # 崩溃日志归日志目录(目录不存在会自动建)
        with open(os.path.join(pv, "crash.log"), "a", encoding="utf-8") as f:
            f.write("\n=== " + time.strftime("%Y-%m-%d %H:%M:%S") + " ===\n")
            if type_ is None:
                traceback.print_exc(file=f)
            else:
                traceback.print_exception(type_, value, tb, file=f)
    except Exception:
        pass
    # 崩溃属于「严重异常」: 除了写 crash.log, 也推一条飞书, 免得人不在电脑前不知道脚本已经挂了
    # 改用异步发送, 避免崩溃时同步网络请求阻塞最长8秒
    try:
        if feishu_opt("on_alert", True):
            feishu_send_async("脚本崩溃", "未捕获异常: %s: %s\n详见同目录 crash.log" % (
                getattr(type_, "__name__", type_), value))
    except Exception:
        pass


def _hook_main(type_, value, tb):
    _crash_record(type_, value, tb)
    try:
        import traceback
        traceback.print_exception(type_, value, tb)
    except Exception:
        pass


def _hook_thread(args):
    _crash_record(args.exc_type, args.exc_value, args.exc_traceback)


sys.excepthook = _hook_main
try:
    threading.excepthook = _hook_thread
except Exception:
    pass


def base_dir():
    return os.path.dirname(os.path.abspath(__file__))


def _sub_dir(name):
    """取脚本目录下的子目录(不存在则自动创建) —— 目录分类用: 配置/数据/日志。"""
    p = os.path.join(base_dir(), name)
    try:
        os.makedirs(p, exist_ok=True)
    except Exception:
        p = base_dir()          # 建不了目录(只读盘等)就退回脚本目录, 保证还能跑
    return p


def cfg_dir():
    """配置类文件目录: 简易挂机配置/AI配置/飞书通知/副本配置。"""
    return _sub_dir("配置")


def data_dir():
    """运行数据目录: 副本调度/已打记录/委任/押镖/收益/页面指纹/异常事件/海底地图。"""
    return _sub_dir("数据")


def log_dir():
    """日志类目录: 运行日志/每日晨报/异常快照。"""
    return _sub_dir("日志")


def migrate_flat_files():
    """目录分类的一次性迁移(v2.2): 老版本把配置/数据/日志全平铺在脚本根目录,
    新版分 配置/数据/日志 三个子目录存放。启动时把根目录的旧文件搬进对应子目录。

    设计要点(服务器更新场景):
    · 只搬「子目录里没有同名文件」的 —— 服务器整包覆盖后本地旧子目录已存在,
      不会拿本地旧数据盖掉服务器新数据; 服务器留在根目录的原版数据也原样保留。
    · 幂等: 每次启动都跑一遍也无害(没有可搬的就什么都不做)。"""
    flat = (
        (cfg_dir(),  ("简易挂机配置.json", "AI配置.json", "飞书通知.json", "副本配置.json")),
        (data_dir(), ("副本已打记录.json", "副本调度.json", "委任记录.json", "押镖记录.json",
                      "收益统计.json", "页面指纹.json", "异常事件.jsonl", "海底副本地图.json")),
        (log_dir(),  ("晨报统计.json", "简易挂机日志.log", "副本调试页.html", "crash.log")),
    )
    moved = 0
    for dst_dir, names in flat:
        for n in names:
            src = os.path.join(base_dir(), n)
            dst = os.path.join(dst_dir, n)
            if os.path.exists(src) and not os.path.exists(dst):
                try:
                    os.replace(src, dst)        # 同盘改名, 原子且快
                    moved += 1
                except Exception:
                    pass
    # 目录级迁移: 老的「异常快照\」和根目录的「每日晨报_*.txt」也归到 日志\
    try:
        old_snap = os.path.join(base_dir(), "异常快照")
        new_snap = os.path.join(log_dir(), "异常快照")
        if os.path.isdir(old_snap) and not os.path.isdir(new_snap):
            os.replace(old_snap, new_snap)
            moved += 1
    except Exception:
        pass
    try:
        import glob as _glob
        for f in _glob.glob(os.path.join(base_dir(), "每日晨报_*.txt")):
            dst = os.path.join(log_dir(), os.path.basename(f))
            if not os.path.exists(dst):
                os.replace(f, dst)
                moved += 1
    except Exception:
        pass
    return moved


def cfg_path():
    return os.path.join(cfg_dir(), "简易挂机配置.json")


# ---------------- 通用 JSON 文件读写(原子替换; 各记录文件共用, 省得每处重抄一遍) ----------------
def _json_read(path):
    """读一个 JSON 文件; 文件缺失/损坏/不是字典 → 返回 {}。"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


_JSON_WRITE_FAILS = 0   # 写盘失败累计(进程内计数, 多线程下偶尔丢一两次计数可接受), 给准点汇报用


def _json_write(path, d, indent=None, clean=False):
    """原子写 JSON(先写 .tmp 再 os.replace), 写一半被杀也不会把记录弄坏。
    indent 保留各文件原有的缩进; clean=True 时顺手丢掉非 dict 的条目。"""
    global _JSON_WRITE_FAILS
    if clean:
        d = {k: v for k, v in d.items() if isinstance(v, dict)}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=indent)
        os.replace(tmp, path)
    except Exception as e:
        # 写盘失败不能再静默: 记一行到 crash.log(与崩溃记录同一个文件, 都归日志目录) + 内存计数,
        # 准点汇报的异常汇总里会显示「今日写盘失败 N 次」
        try:
            with open(os.path.join(log_dir(), "crash.log"), "a", encoding="utf-8") as f:
                f.write("%s 写盘失败: %s: %s\n" % (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"), path, e))
        except Exception:
            pass
        _JSON_WRITE_FAILS += 1


# ============================================================
# 飞书通知（和「通用挂机 / 牛头山」共用同一个 飞书通知.json）
# ============================================================
# 配置文件：{"webhook": "...", "secret": "...", "enabled": true}
_feishu_lock = threading.Lock()
_feishu_last = 0.0
FEISHU_MIN_GAP = 3.0        # 两条通知最小间隔(秒)，防多号同时触发时把机器人刷爆

# 日志里出现这些字样 → 判定为「异常」, 顺手把该行日志原文推飞书(开关: on_error)。
# 「受伤」会连带命中治疗/补货那几条流程日志; 嫌吵可去掉它, 死亡事件仍由「被打死/重伤」覆盖。
ERROR_LOG_MARKS = ("异常", "错误", "失败", "!!", "超时", "掉线", "崩溃", "受伤", "被打死", "重伤")

# 普通挂机阶段关键轨迹关键词: 命中则写盘, 便于排障时看到角色在做什么。
# 只在普通挂机阶段生效(副本/委任/押镖阶段已全写), 避免高频战斗行刷屏。
KEY_TRACE_MARKS = ("回挂机", "治疗", "体力宝", "修装", "补给",
                    "启动", "停止", "暂停", "恢复", "传送", "航行", "遇怪")

# 点击轨迹行: 形如「[攻击] 攻击 x 1」「[返回] 返回游戏」「[点击] 物品」。
# 2026-10-15: 这类行实测占日志 40.5%([攻击]+[返回] 两类就占 37.6%), 每次点击都记,
# 排查价值极低(打了几下看汇总行「攻击 x 12」就够), 所以不写盘。
# 注意: 只匹配「方括号开头(≤8字) + 空格」的形式, 不会误伤
#      「本周期第1842只 毒蜂 掉落: xxx」这类挂机击杀行。
_CLICK_TRACE_RE = re.compile(r"^\[[^\]]{1,8}\]\s")

# 例外: 虽是「[xx] yy」形式, 但内容是**决策依据/歧义消解**, 必须保留 ——
# 例如「[副本列表] 页面上有5处『北城门』, 按『圣乔治』就近挑」,
# 这条能解释「为什么点了那个城门」, 是排查走错副本的关键线索。
_TRACE_KEEP_MARKS = ("处『", "就近", "按『", "第", "已试尽", "跳过", "换")

# 页面采集开关(v2.4): 勾上后每个号 fetch 到的每个游戏页面都存档到「数据\页面采集\」,
# 供研究游戏直达URL的参数规律。全局开关, 界面「设置」菜单里勾选, 存配置字段 capture。
CAPTURE_ON = False
CAPTURE_MAX_FILES = 2000    # 页面采集上限: 超过此数时按mtime从旧到新删到1800个

# 日志文件每一行: [2026-10-08 07:12:33][黑土] 正文
# 每日晨报要把「过去24小时」的日志切出来做统计, 靠这条正则拆出 时间/账号/正文 三件套。
_LOG_LINE_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\[([^\]]+)\]\s?(.*)$")


def feishu_cfg():
    try:
        with open(os.path.join(cfg_dir(), "飞书通知.json"), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def feishu_ready():
    cfg = feishu_cfg()
    return bool((cfg.get("webhook") or "").strip()) and cfg.get("enabled", True)


def feishu_opt(key, default=True):
    """通知分类开关(都写在 飞书通知.json 里, 不写就是开):
       hourly    准点汇报       hourly_min 每小时第几分钟报(默认0=整点)
       on_dungeon 每轮副本打完通知
       on_alert   严重异常即时通知(崩溃/全部停止/掉线重试)
       on_error   日志里出现错误关键词的行 → 原文推飞书(默认开)
       daily      每日晨报(默认早上8点发一次; 含AI总结, AI不可用则退回纯统计)
       daily_at   晨报发送时间 "HH:MM"(默认 08:00)
       daily_advice 晨报里是否让AI写建议(默认开; 设 false = 只出事实摘录, 用来验证AI靠不靠谱)"""
    v = feishu_cfg().get(key, default)
    return default if v is None else v


def feishu_send_async(title, msg, on_result=None):
    """发飞书是网络请求(最长8秒), 别卡住界面线程 —— 丢后台线程发, 发不出去也不影响挂机。
       on_result(可选): 发完回调 f(ok), 仅准点汇报用它做失败重试; 其它通知不传, 行为不变。"""
    def _run():
        ok = False
        try:
            ok = feishu_send(title, msg)
        except Exception:
            ok = False
        if on_result:
            try:
                on_result(ok)
            except Exception:
                pass
    try:
        threading.Thread(target=_run, daemon=True).start()
    except Exception:
        pass


def feishu_send(title, msg):
    """发飞书自定义机器人通知；任何失败静默，绝不影响挂机本身。"""
    global _feishu_last
    try:
        cfg = feishu_cfg()
        webhook = (cfg.get("webhook") or "").strip()
        if not webhook or not cfg.get("enabled", True):
            return False
        now = time.time()
        with _feishu_lock:
            if now - _feishu_last < FEISHU_MIN_GAP:
                return False
            _feishu_last = now
        params = {}
        secret = (cfg.get("secret") or "").strip()
        if secret:
            ts = str(int(now))
            sign = base64.b64encode(hmac.new(
                ("%s\n%s" % (ts, secret)).encode("utf-8"),
                digestmod=hashlib.sha256).digest()).decode("utf-8")
            params = {"timestamp": ts, "sign": sign}
        text = "【%s】 %s\n%s" % (title, time.strftime("%Y-%m-%d %H:%M:%S"), msg)
        resp = requests.post(webhook, params=params,
                             json={"msg_type": "text", "content": {"text": text}}, timeout=8)
        # 2026-12-21: 真正判断"飞书是否收到", 让准点/晨报/副本的重试能识别业务层失败。
        # 以前只要请求没抛异常就 return True —— 飞书限流/签名错误会回 HTTP 200 但
        # body 里 StatusCode≠0, 被误判成成功, 重试永远不会触发(13/14点漏报的可能根因)。
        if getattr(resp, "status_code", 200) != 200:
            return False
        try:
            j = resp.json()
            if isinstance(j, dict) and int(j.get("StatusCode", 0) or 0) != 0:
                return False
        except Exception:
            pass   # 解析不了 body 时保守按成功, 避免误判导致重复发骚扰用户
        return True
    except Exception:
        return False


def log_path(name=None):
    """日志文件路径: 传账号名返回该号独立日志文件，不传返回默认单文件路径(兼容旧代码)。
    每号独立文件放在 日志目录/账号名.log，旧的 简易挂机日志.log 保留在磁盘上不删不写。"""
    if name:
        return os.path.join(log_dir(), "%s.log" % _safe_name(name))
    # 默认路径(兼容旧代码调用点)
    return os.path.join(log_dir(), "简易挂机日志.log")


# ---------- 晨报每日计数(方案B, 2026-10-09) ----------
# 简易挂机日志.log 只保留最近 1500 行(十几分钟), 晨报想统计"过去24小时"根本不够看。
# 改为: 日志经过 on_bot_log 时顺手往内存计数器累加(lines/bad/drops/dg_runs),
# fh_tick 每20秒落盘到这个 json。晨报直接读它(昨天+今天合并), 不再依赖被裁剪的日志。
REPORT_FILE = "晨报统计.json"
REPORT_KEEP_DAYS = 7          # 计数只留最近 7 天, 和晨报留档的保留策略一致


def report_path():
    return os.path.join(log_dir(), REPORT_FILE)


def rep_empty():
    """一天的计数空表: per=各账号计数, kinds=异常类别TOP, 其余是三类样本行。
    dg_drops: 今日各账号副本掉落 {账号: {物品: 数量}}。
    2026-10-15 用户澄清: 晨报**不播报掉落**, 副本掉落只在「打完副本」的飞书里推送
    (所有角色汇总)。这里仍保留字段 —— 用途是「重启不丢当天已累计的掉落」,
    飞书汇总要靠它, 不然每次重启今日掉落都从 0 开始算。"""
    return {"per": {}, "kinds": {}, "bad_s": [], "dg_s": [], "drop_s": [], "dg_drops": {}}


def rep_load(day):
    """从 晨报统计.json 恢复指定日期的计数(重启不丢当天已累计的数据); 没有就给空表。"""
    try:
        with open(report_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        d = (data or {}).get(day)
        if isinstance(d, dict):
            base = rep_empty()
            base.update(d)
            return base
    except Exception:
        pass
    return rep_empty()


def rep_flush(day, data):
    """把当天计数整文件重写进 晨报统计.json(就几 KB), 顺手只留最近 REPORT_KEEP_DAYS 天。"""
    try:
        try:
            with open(report_path(), "r", encoding="utf-8") as f:
                all_data = json.load(f)
            if not isinstance(all_data, dict):
                all_data = {}
        except Exception:
            all_data = {}
        all_data[day] = data
        keys = sorted(all_data.keys())
        for k in keys[:-REPORT_KEEP_DAYS]:
            all_data.pop(k, None)
        tmp = report_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(all_data, f, ensure_ascii=False)
        os.replace(tmp, report_path())
    except Exception:
        pass


LOG_MAX_LINES = 3000      # 日志超过这么多行就自动清理

ULOG_KEEP = 300           # 界面右侧日志: 每个号最多留最近多少行(切号能回看, 又不会无限攒)
ULOG_REFRESH_MS = 250     # 界面日志刷新节流: 这期间的多条日志合并成一次重排, 免得刷界面吃满 CPU

INCOME_FILE = "收益统计.json"   # 收益归档文件(和脚本同目录)
INCOME_KEEP_DAYS = 30           # 收益统计只保留最近这么多天, 更早的日期自动删掉


def log_line_count(path=None):
    try:
        with open(path or log_path(), "r", encoding="utf-8", errors="ignore") as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


# ---------- 全局节流日志(给不在 GameBot 上下文里的模块级函数用) ----------
_GLOBAL_THROTTLE = {}   # {标识: 上次打日志的时间戳}
_GLOBAL_THROTTLE_LOCK = threading.Lock()

def _throttle_log(key, text, every=300):
    """模块级节流日志: 同一 key 在 every 秒内只输出一次, 不刷屏。
    用于 new_session/snap_record/ud_load_map 等全局函数内的关键异常,
    这些函数不在 GameBot 实例上下文里, 没法复用 self.log_throttled。"""
    now = time.time()
    with _GLOBAL_THROTTLE_LOCK:
        if now - _GLOBAL_THROTTLE.get(key, 0) < every:
            return
        _GLOBAL_THROTTLE[key] = now
    # 写入 crash.log, 与未捕获异常同文件, 方便排查
    try:
        with open(os.path.join(log_dir(), "crash.log"), "a", encoding="utf-8") as f:
            f.write("%s [节流] %s: %s\n" % (
                time.strftime("%Y-%m-%d %H:%M:%S"), key, text))
    except Exception:
        pass


# ---------- 收益统计(跨天归档; 右上角「收益」弹窗读它) ----------
def income_path():
    return os.path.join(data_dir(), INCOME_FILE)


def load_income():
    """读收益统计.json; 文件缺失/损坏就当空表。
    结构: {日期: {账号: {"kills":int, "drops":{物品:数量}}}}"""
    return _json_read(income_path())


def save_income(d):
    """原子写收益统计.json(先写 tmp 再 os.replace, 写一半断电也不会把旧数据写坏)。"""
    _json_write(income_path(), d, indent=1)


def record_income(day, stats, order):
    """把【day 这一天】各号的击杀/掉落并进收益统计, 顺带删掉超过 INCOME_KEEP_DAYS 天的旧日期。
    day 传的是「还没清零的旧日期」(见 daily_reset_tick): 跨天时先把昨天归档, 再清零。
    空的号(没击杀也没掉落)直接跳过, 不占文件篇幅。"""
    if not day:
        return
    d = load_income()
    cell = d.setdefault(day, {})
    for n in (order or []):
        st = (stats or {}).get(n) or {}
        kills = int(st.get("kills", 0) or 0)
        drops = st.get("drops") or {}
        if not kills and not drops:
            continue
        cur = cell.setdefault(n, {"kills": 0, "drops": {}})
        cur["kills"] = int(cur.get("kills", 0) or 0) + kills
        dd = cur.setdefault("drops", {})
        for it, q in drops.items():
            dd[it] = int(dd.get(it, 0) or 0) + int(q or 0)
    for old in sorted(d.keys())[:-INCOME_KEEP_DAYS]:
        d.pop(old, None)
    save_income(d)


# ============================================================
# AI 兜底（智谱 GLM-4-Flash, OpenAI 兼容接口）
# ============================================================
# 配置文件：AI配置.json
#   {"on": true, "key": "你的APIKey", "base": "https://open.bigmodel.cn/api/paas/v4",
#    "model": "glm-4-flash", "timeout": 8, "gap": 8}
# 只在「规则全部失手」时才调用(脱困失败/找不到入口), 让 AI 从当前页【真实存在】的链接里
# 挑一个该点的。任何异常、超时、或返回了当前页不存在的链接, 一律静默放弃(返回 None),
# 脚本照旧走原来的逻辑 —— 也就是说不配 Key / 关掉开关时, 这个模块完全惰性、零影响。
AI_DEFAULT = {
    "on": False,
    "key": "",
    "base": "https://open.bigmodel.cn/api/paas/v4",
    "model": "glm-4-flash",
    "timeout": 8,
    "gap": 8,               # 两次 AI 调用之间的最小间隔(秒), 防止卡死时疯狂刷接口
}
_ai_lock = threading.Lock()
_ai_last_call = 0.0
# AI 只允许在「像导航/出口」的链接里挑 —— 弱模型(glm-4-flash)容易乱点无关链接
# (首页/论坛/商店)把页面带偏; 限定候选范围能把风险压到最低, 一条候选都没有就不叫 AI。
AI_NAV_WORDS = ("返回", "地图", "码头", "城内", "传送", "出航", "航行", "航海",
                "主城", "城", "门", "副本", "进入", "入口", "前往", "游戏", "刷新", "确定", "确认")


def ai_cfg():
    """读 AI配置.json(和『飞书通知.json』一个套路); 没有/读坏就返回默认(关闭)。"""
    cfg = dict(AI_DEFAULT)
    try:
        with open(os.path.join(cfg_dir(), "AI配置.json"), "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            for k in AI_DEFAULT:
                if d.get(k) is not None:
                    cfg[k] = d[k]
    except Exception:
        pass
    return cfg


def ai_decide(page, goal, links, timeout=None):
    """让 AI 从 links=[(文字, href), ...] 里挑一个最有助于达成 goal 的点。
    返回 (文字, href) 或 None。任何失败都返回 None(绝不抛异常, 绝不拖垮脚本)。"""
    cfg = ai_cfg()
    key = (cfg.get("key") or "").strip()
    if not cfg.get("on") or not key or not links:
        return None
    global _ai_last_call
    with _ai_lock:
        now = time.time()
        if now - _ai_last_call < float(cfg.get("gap") or 8):
            return None
        _ai_last_call = now
    # 先只保留「像导航/出口」的链接(候选过滤), 一条都没有就干脆不叫 AI
    cands = [(t, h) for t, h in links[:60] if any(w in (t or "") for w in AI_NAV_WORDS)]
    cand = []
    for t, _h in cands:
        t = (t or "").strip()
        if t and t not in cand:
            cand.append(t)
    if not cand:
        return None
    ask = ("你在帮一个网页游戏脚本脱困。\n"
           "当前页面文字片段：%s\n"
           "当前页面可点的链接：%s\n"
           "目标：%s\n"
           "要求：只能从上面的链接里原样挑一个最有助于达成目标的，直接输出该链接文字本身，"
           "不要解释、不要加任何标点。如果上面没有任何一条明显有助于达成目标的链接，"
           "必须只输出两个字：无（不要勉强挑一个）"
           % (page_text(page)[:300], " / ".join(cand), goal))
    try:
        r = requests.post(
            (cfg.get("base") or AI_DEFAULT["base"]).rstrip("/") + "/chat/completions",
            timeout=float(timeout or cfg.get("timeout") or 8),
            headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
            json={"model": cfg.get("model") or "glm-4-flash", "temperature": 0,
                  "messages": [{"role": "user", "content": ask}]})
        data = r.json() or {}
        txt = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "") or ""
    except Exception:
        return None
    pick = (txt.strip().splitlines()[0].strip() if txt.strip() else "").strip("“”\"'。.：: ")
    if not pick or pick in ("无", "没有", "none", "None", "N/A"):
        return None
    # 安全闸：AI 选的文字必须是【当前页真实存在】的链接, 否则一律忽略(不让它凭空造链接)
    npick = norm_key(pick)
    for t, h in cands:
        nt = norm_key(t)
        if nt == npick or (npick and npick in nt):
            return (t, h)
    return None


def ai_ask(prompt, timeout=None):
    """通用 AI 问答: 给一段素材, 要一段文字回来(晨报/建议用)。
    和 ai_decide 共用 AI配置.json; 任何失败返回 "" —— 绝不抛异常、绝不拖垮脚本。"""
    cfg = ai_cfg()
    key = (cfg.get("key") or "").strip()
    if not cfg.get("on") or not key:
        return ""
    try:
        r = requests.post(
            (cfg.get("base") or AI_DEFAULT["base"]).rstrip("/") + "/chat/completions",
            timeout=float(timeout or 30),
            headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
            json={"model": cfg.get("model") or "glm-4-flash", "temperature": 0,
                  "messages": [{"role": "user", "content": prompt}]})
        data = r.json() or {}
        return (((data.get("choices") or [{}])[0].get("message") or {})
                .get("content", "") or "").strip()
    except Exception:
        return ""


# 晨报提示词。防忽悠从提示词就开始了: 只准依据给定统计、每个数字都要能在数据里找到、
# 拿不准的强制降到 C 猜想区、没发现就写「无」—— 不让它为了凑数硬编。
DAILY_PROMPT = (
    "你是网页游戏脚本的策略分析师。下面是脚本过去 24 小时的真实运行统计"
    "（由脚本自己统计得出，不是编的）。\n"
    "① 只依据下面的数据回答，严禁编造数据里没有的信息；你提到的每个数字都必须能在数据里找到。\n"
    "② 建议必须有素材里的明确数字支撑——素材里没有的数据（例如你看不出某号真实跑了几次副本）一律不推断。\n"
    "③ 如果「勾选副本数」和「实际跑本次数」素材里同时给了，优先用「实际」那个；没给就别提副本数量。\n\n"
    "【统计】\n%s\n\n"
    "请严格按三部分输出，用简体中文，不要客套话：\n"
    "A. 观察到的问题/异常 —— 每条必须带上依据（如「X号掉线 N 次」「X副本进 N 次 0 掉落」）\n"
    "B. 可改进建议 —— 必须有素材里的硬数字支撑，素材里没有的数据一律不提；尽量具体（某副本该不该继续打、某参数调到多少、某环节是否有更省时的做法）\n"
    "C. 待验证的猜想 —— 拿不准的写这里，并注明需要什么数据才能确认\n"
    "任何一部分没有发现就写「无」；不要为了凑数硬编。"
)


def verify_claims(summary, material, max_mark=8):
    """防 AI 忽悠: 把 AI 结论里的数字拿回素材里对一遍 —— 对不上的行缀一个「⚠」提醒核对。
    这不是判真伪的法官(会漏也会误报), 而是给每句结论贴个"我核过了/我没核到"的标签,
    让人一眼看出哪句需要自己翻日志确认。纯字符串处理, 不联网、不抛异常。

    2026-10-08 加硬核对: AI 敢说「无掉落/无副本/0次」这类一位数 0 表述时,
    直接拿素材末尾的「24h 硬数字汇总」戳穿 —— 如果汇总里对应数字>0, 当场标 ⚠。"""
    if not summary or not material:
        return summary
    # —— 先从素材里抽硬数字汇总行里的真实数字 ——
    real_drops, real_dg = None, None
    m = re.search(r"24h 硬数字汇总:.*?(\d+)\s*条有物品掉落.*?(\d+)\s*次实际进入副本",
                  material, re.S)
    if m:
        real_drops = int(m.group(1))
        real_dg = int(m.group(2))
    out, marked = [], 0
    for line in summary.splitlines():
        if marked >= max_mark:
            out.append(line)
            continue
        s = line.strip()
        # —— 硬核对: AI 说「无掉落」但素材说有掉落 ——
        if ("掉落" in s) and ("无" in s or "0" in s):
            if real_drops is not None and real_drops > 0:
                marked += 1
                out.append(line + "   ⚠ 素材里有 %d 条掉落" % real_drops)
                continue
        # —— 硬核对: AI 说「无副本」但素材说有跑本 ——
        if ("副本" in s) and ("无" in s or "0" in s):
            if real_dg is not None and real_dg > 0:
                marked += 1
                out.append(line + "   ⚠ 素材里有 %d 次实际跑本" % real_dg)
                continue
        # —— 常规核对: 带两位以上数字的行做词边界匹配 ——
        nums = [n for n in re.findall(r"\d+", s) if len(n) >= 2]
        if not nums:
            out.append(line)
            continue
        miss = [n for n in nums
                if not re.search(r"(?<!\d)" + re.escape(n) + r"(?!\d)", material)]
        if miss:
            marked += 1
            out.append(line + "   ⚠ 未核到依据(%s)" % "、".join(miss[:3]))
        else:
            out.append(line)
    return "\n".join(out)


# ============================================================
# 页面解析
# ============================================================
# 页顶那条世界频道播报: <div id='top'>…</div>，每次刷新内容都不同
# (『XX在暗夜堡垒拾取了觉醒石』『YY在毁灭神殿拾取了毁灭之神印记』之类)。
# 它对脚本没有任何用处, 却会干扰正文解析 —— 播报里会出现含怪名的句子(『毁灭之神印记』
# 『魑魅魍魉碎片』), 旧版拿怪名去整页乱找会先命中播报, 把 BOSS 阶段传送到错误的刷怪点,
# 打不到 BOSS 又反复重定位重试 → 卡死。所以所有页面在解码时统一把这段丢掉, 只留对脚本
# 有利的内容。上限 4 万字符只是保险, 防止极端情况下正则吞掉整页。
_BROADCAST_RE = re.compile(r"<div\s+id=['\"]top['\"][^>]*>.{0,40000}?</div>", re.I | re.S)


def strip_broadcast(s):
    return _BROADCAST_RE.sub(" ", s or "")


def strip_tags(s):
    # 先把 <style>/<script> 整块丢掉，否则页面正文预览全是 CSS
    s = re.sub(r'<(script|style)\b[^>]*>.*?</\1>', ' ', s or '', flags=re.I | re.S)
    s = re.sub(r'<[^>]+>', ' ', s)
    s = html_mod.unescape(s)
    return re.sub(r'\s+', ' ', s)


@functools.lru_cache(maxsize=8)
def _anchor_pairs(page):
    """整页 <a> 解析成 (文字, href) 元组并缓存, 供 extract_anchors 复用。
    同一页在一次处理里会被反复解析(find_attack / parse_drops 都走这里),
    按『页面字符串』做 key 缓存, maxsize=8 只留最近 8 页, 不会无限占内存。
    返回 tuple 只读, 多账号线程共享安全。"""
    out = []
    for m in ANCHOR_RE.finditer(page or ''):
        href = (m.group(1) or m.group(2) or m.group(3) or '').strip()
        text = strip_tags(m.group(4)).strip()
        if href and text:
            out.append((text, href))
    return tuple(out)


def extract_anchors(page):
    # 每次返回新 dict 列表(调用方可能改动), 正则扫描本身走缓存
    return [{'text': t, 'href': h} for t, h in _anchor_pairs(page)]


def resolve(href):
    """把页面里的 href 拼成完整URL（游戏用的是 ?cmd=xxx 相对链接）"""
    if not href:
        return BASE_PATH
    if href.startswith('http://') or href.startswith('https://'):
        return href
    if href.startswith('?'):
        return BASE_PATH + href
    if href.startswith('/'):
        return HOST + href
    return BASE_PATH + href


def url_token(u):
    """取 URL 里的身份令牌 —— 游戏把角色身份放在 cmd 参数里, 所以 cmd 值就是「这个号是谁」。
    没有 cmd 就退回整串 URL。用来判断两个账号是不是在操作同一个角色。"""
    from urllib.parse import urlparse, parse_qsl
    try:
        for k, v in parse_qsl(urlparse(u or "").query, keep_blank_values=True):
            if k.lower() == "cmd" and v:
                return v
    except Exception:
        pass
    return (u or "").strip()


def find_attack(page):
    """精确匹配「攻击」三个字 —— 避开「开始自动攻击」。找不到返回None。"""
    for a in extract_anchors(page):
        if a['text'] == '攻击':
            return a['href']
    return None


_SEP_MAP = str.maketrans({"：": ":", "·": ":", "•": ":", "・": ":", "﹕": ":"})


def norm_text(s):
    """去掉空白、统一中英文冒号/间隔号，方便比对链接文字。"""
    return re.sub(r'\s+', '', s or '').translate(_SEP_MAP)


def is_dead_href(href):
    """javascript:/mailto:/# 这类不是网址，访问会得到 404 页，必须当它不存在。"""
    return (not href) or href.strip().lower().startswith(DEAD_HREF)


def find_link(page, text, contains=True):
    """按链接文字找 href：先精确匹配，再包含匹配，最后把方向前缀拼回来匹配。
    找不到返回 None。
    一次扫描同时拿到 [文字, href, 方向前缀] —— 原来这里对同一页扫两遍
    (extract_anchors 一遍 + anchors_with_prefix 一遍)。合并后匹配顺序和结果完全不变,
    只是少遍历一遍页面。"""
    want = norm_text(text)
    items = []
    for m in ANCHOR_RE.finditer(page or ''):
        href = (m.group(1) or m.group(2) or m.group(3) or '').strip()
        txt = strip_tags(m.group(4)).strip()
        if not href or not txt or is_dead_href(href):
            continue
        # 路口是「东:养牛场 西:东城门」这种写法：地名才是链接，方向写在 <a> 外面。
        # 所以把链接前面紧邻的文字也取出来放着, 后面拼回来再比一次。
        pre = strip_tags(page[max(0, m.start() - 60):m.start()])
        d = DIR_TAIL_RE.search(pre)
        items.append((txt, href, d.group(0) if d else ''))
    for txt, href, _pre in items:
        if norm_text(txt) == want:
            return href
    if contains:
        for txt, href, _pre in items:
            if want in norm_text(txt):
                return href
    for txt, href, pre in items:
        combined = norm_text(pre + txt)
        if combined == want or (contains and combined.endswith(want)):
            return href
    return None


DIR_TAIL_RE = re.compile(r'([东西南北中])\s*[:：]\s*$')


def has_dir_prefix(text):
    """是不是「东：养牛场」这种带方向的路口步骤。"""
    return bool(re.search(r'[东西南北中][:：]', text or ''))


def is_result(page):
    return KILL_MARK in (page or "")


def monster_name(page):
    m = re.search(r'你战胜了(.+?)[！!]', page or "")
    return strip_tags(m.group(1)).replace(" ", "") if m else ""


def is_throttled(page):
    """服务器防刷页（只是为了让状态栏显示得清楚，不做任何退避处理）"""
    return ("战斗机" in (page or "")) or ("反应不过来" in (page or ""))


def parse_drops(page):
    """结算页掉落解析：以『获得：』为唯一权威信号，只取其后到『获得经验』之间的物品名。
    绝不全页扫链接，避免把『继续』『状态』等按钮误当掉落物。解析不到返回{}。"""
    out = {}
    if not page or not is_result(page):
        return out
    m = re.search(r'获得\s*[:：]', page)
    if not m:
        return out
    rest = page[m.end():]
    j = re.search(r'获得(?:经验|体力|铜贝)|剩余体力|剩余经验', rest)
    seg = rest[:j.start()] if j else rest[:400]
    names = [a['text'] for a in extract_anchors(seg)]
    if not names:
        names = re.split(r'[、,，;；\s]+', strip_tags(seg))
    for raw in names:
        nm = re.sub(r'\s+', '', raw or '')
        nm = re.sub(r'[（(].*$', '', nm).strip()
        if not nm or nm in DROP_EXCLUDE:
            continue
        if len(re.sub(r'[^\u4e00-\u9fffA-Za-z0-9]', '', nm)) < 2:
            continue
        mm = re.search(r'(?:x|×)(\d+)$', nm)
        qty = int(mm.group(1)) if mm else 1
        if mm:
            nm = nm[:mm.start()].strip()
        if nm:
            out[nm] = out.get(nm, 0) + qty
    return out


def parse_exp(page):
    """结算页经验解析：抓『获得经验:1775』里的数值(挂机/副本结算页都可能出现这句)。
    纯统计用, 抓不到返回 0, 不影响掉落解析。"""
    if not page:
        return 0
    m = re.search(r'获得\s*经验\s*[:：]?\s*(\d+)', page_text(page))
    return int(m.group(1)) if m else 0


# ============================================================
# 副本引擎(从「副本挂机.pyw」合并过来, 与挂机共用会话/日志/界面回调)
# ============================================================
DUNGEONS = [
    {"id": "misheng", "name": "迷失森林", "batch": "批1", "level": "150-205",
     "region": "非洲", "city": "圣乔治", "gate": "北城门", "npc": "道格拉斯(副本)"},
    {"id": "heian", "name": "黑暗神殿", "batch": "批1", "level": "170-205",
     "region": "东亚", "city": "扬州", "gate": "酆都城", "npc": "黑暗神殿(副本)"},
    {"id": "bala",  "name": "巴拉瓦废墟", "batch": "批2", "level": "160-205",
     "region": "新大陆", "city": "玛雅潘", "sub": "黄金村", "npc": "卡卡"},
    {"id": "shilian", "name": "试炼之地", "batch": "批2", "level": "180-205",
     "region": "新大陆", "city": "玛雅潘", "sub": "试炼谷", "npc": "试炼长老"},
    {"id": "longcheng", "name": "龙城战役", "batch": "批2", "level": "185-205",
     "region": "新大陆", "city": "玛雅潘", "sub": "绿谷镇", "npc": "布洛加尔"},
    {"id": "shikong", "name": "时空裂缝", "batch": "批2", "level": "150-205",
     "region": "新大陆", "city": "玛雅潘", "sub": "神赐殿堂", "npc": "帕伦克"},
    {"id": "zulaer", "name": "祖拉尔废墟", "batch": "批2", "level": "190-210",
     "region": "新大陆", "city": "玛雅潘", "sub": "试炼谷", "npc": "维耶里"},
    # 海底副本(龙族遗迹): 走法和其他副本完全不同 —— 从码头『出航』到威尼斯 → 航行页『探险』
    # → 深海探秘下潜 → 房间页按路口遍历 → 进度100%才领奖撤离返航。所以用 special 标记,
    # 在 _do_dungeon_phase 里走单独的 ud_* 流程(见 DungeonMixin)。
    {"id": "haidi", "name": "龙族遗迹", "batch": "批2", "level": "无限制",
     "region": "欧洲", "city": "威尼斯", "special": "undersea"},
]
DUNGEON_BY_ID = {d["id"]: d for d in DUNGEONS}
BATCH_ORDER = ["批1", "批2"]


# ============================================================
# 海底副本(龙族遗迹) 专用常量与页面解析 —— 从「海底副本测试1.1.pyw」合并过来
# ============================================================
UD_MAP_PATH = os.path.join(data_dir(), "海底副本地图.json")

# 房间页的导航/功能链接, 不能当怪物或试炼入口去点
UD_NAV_WORDS = ("开启助战", "[龙族遗迹]", "[守护圣柱]", "龙族遗迹地图", "帮助", "撤离",
                "状态", "物品", "聊天", "排行", "军团", "交易", "好友", "宠物", "队伍",
                "返回游戏", "返回", "下一页", "上一页", "背包", "装备", "查看")

# 圣柱修复要两种碎片, 每种刷它对应的试炼(怪不保证每只都掉, 按结算页实际掉落累加)
UD_FRAGS = ("幻金矿石碎片", "圣柱修复碎片")
UD_TRIALS = {
    "幻金矿石碎片": "幻境试炼",   # 幻镜迷城 → 幻境之灵
    "圣柱修复碎片": "恶龙试炼",   # 赤色大殿 → 恶龙之灵
}
# 物品→道具 搜索: 关键字最多4个字(超了服务器拒), 用4字子串搜, 再用全名数数量
UD_FRAG_KW = {
    "幻金矿石碎片": "矿石碎片",
    "圣柱修复碎片": "修复碎片",
}
UD_VOYAGE_MIN = 200          # 『返航』门槛: 不足200海里会被游戏拒绝

# 出航途中概率中『坏血病』DEBUFF: 航行页每走一段就掉一次体力(实测原文
# 「你被坏血病缠身，体力下降了966点」), 不管会一路掉到角色死亡, 复活后 DEBUFF 还在。
# 解除办法只有背包『药品』里的朗姆酒(物品说明: 可以解除坏血病负面状态), 用一次即可;
# 背包没有就去威尼斯『商店→商人』买(游戏 [?] 提示: 购买请前往威尼斯/伦敦商店)。
SCURVY_MARK = "坏血病"
RUM_NAME = "朗姆酒"
RUM_BUY = 100                # 背包没朗姆酒时一次买够的数量
SCURVY_COOL = 120            # 两次处理的最小间隔(秒): 页面文案残留时别连着重复喝

# 受伤恢复收尾: 神父『治疗』只补 1000 点血, 血没满就进副本会被怪一下 1000+ 直接打死
# (用户口径) → 治完先回泉州花场原地打两只怪, 靠体力宝自动回血把血补满再进本。
HEAL_FARM_KILLS = 2


def ud_seg(page, start, end):
    """取 start 之后到 end 之前的一段 HTML(找不到起点返回空串)。"""
    i = (page or "").find(start)
    if i < 0:
        return ""
    s = page[i + len(start):]
    j = s.find(end)
    return s[:j] if j >= 0 else s


def ud_room_name(page):
    """房间名: 『龙族遗迹-恶龙试炼探险倒计时』→ 恶龙试炼; 不在房间页返回 None。"""
    txt = page_text(page)
    m = re.search(r"探险倒计时", txt)
    if not m:
        return None
    pre = txt[:m.start()].strip()
    m2 = re.search(r"龙族遗迹-([^\-\s]{1,14})$", pre)
    return m2.group(1) if m2 else None


def ud_parse_exits(page):
    """房间出口: 只认『东:/西:/南:/北:』后面紧跟的链接, 返回 [(方向, 地名, href), ...]"""
    road = ud_seg(page, "请选择路口", "龙族遗迹地图")
    out = []
    for m in re.finditer(r"([东南西北])\s*[:：]\s*<a[^>]*" + _HREF + r"[^>]*>(.*?)</a>", road, re.S):
        t = strip_html(m.group(3))
        if t:
            out.append((m.group(1), t, m.group(2)))
    return out


def ud_parse_enemy(page):
    """『你附近的敌人』到『请选择路口』之间的链接=当前房间的怪(跳过导航与『助战』)。"""
    seg = ud_seg(page, "你附近的敌人", "请选择路口")
    for t, href in _simple_anchors(seg):
        if t and t not in UD_NAV_WORDS and "助战" not in t:
            return t, href
    return None


def ud_parse_trial_link(page, name=None):
    """试炼入口: 房间里的『XX试炼』链接(排除试炼页上的开启/退出按钮与『助战』)。"""
    for t, href in _simple_anchors(page):
        if not t.endswith("试炼") or t in ("开启试炼", "退出试炼"):
            continue
        if "助战" in t:
            continue
        if name and t != name:
            continue
        return t, href
    return None


def ud_parse_progress(page):
    """主页『请击败所有敌人(进度:N%)』→ N; 通关后文字变成『你已完成龙族遗迹探秘任务』→ 100。"""
    txt = page_text(page)
    if "你已完成龙族遗迹探秘任务" in txt:
        return 100
    m = re.search(r"请击败所有敌人[^0-9]{0,14}?(\d{1,3})\s*%", txt)
    if m:
        v = int(m.group(1))
        if 0 <= v <= 100:
            return v
    return None


def ud_parse_speed(page):
    """航行页『(时速55)』→ 55(每次『航行』走的里程)"""
    m = re.search(r"时速(\d+)", page_text(page))
    return int(m.group(1)) if m else None


def ud_parse_remaining(page):
    """航行页『…剩余11230海里』→ 11230(到目的港还剩多远)"""
    m = re.search(r"剩余(\d+)海里", page_text(page))
    return int(m.group(1)) if m else None


def ud_parse_sailed(page):
    """航行页『你本次航行了55海里』→ 55(这一次点击走了多少)"""
    m = re.search(r"本次航行了(\d+)海里", page_text(page))
    return int(m.group(1)) if m else None


def ud_parse_pillar_state(page):
    """守护圣柱状态: 实测房间页形如 [守护圣柱]:未修复(你的攻击防御-30%...)"""
    txt = page_text(page)
    m = re.search(r"\[?守护圣柱\]?[:：]?\s*(未修复|已修复|正常|受损|异常|损坏)", txt)
    if m:
        return m.group(1)
    m = re.search(r"圣柱状态\s*([^\s,。]{0,8})", txt)
    if m:
        return "圣柱状态" + m.group(1)
    m = re.search(r"状态(正常|受损|异常|损坏)", txt)
    return m.group(0) if m else "未识别"


def ud_count_item(page, name):
    """搜索结果里数某道具: 只认整条『名称[x数量]』链接, 绑定/非绑定两种写法都累加。"""
    total = 0
    pat = re.compile(r"^" + re.escape(name) + r"(?:[\(\[][^\)\]]*[\)\]])?\s*[x×X]\s*(\d+)$")
    for raw, _href in _simple_anchors(page):
        t = re.sub(r"\s+", "", raw)
        mm = pat.match(t)
        if mm:
            total += int(mm.group(1))
    return total


def ud_parse_search_form(page, btn):
    """从含[btn]提交按钮的<form>里取出全部字段(物品搜索表单: cmd=getbagdj/dyp + sid)"""
    for m in re.finditer(r"<form[^>]*>(.*?)</form>", page or "", re.S):
        block = m.group(1)
        if btn not in block:
            continue
        d = {}
        for i in re.finditer(r"<input[^>]*>", block, re.S):
            tag = i.group(0)
            n = re.search(r'name=["\']?([^"\'>\s]+)', tag)
            v = re.search(r'value=["\']([^"\']*)', tag)
            if n:
                d[n.group(1)] = v.group(1) if v else ""
        return d
    return None


def ud_bad_debuff(page):
    """只在『怪状态:(...)』这一段里找 debuff(如『点燃2』), 没有则 None。
    玩家自己的『你状态:(虚弱3,沮丧2)』不算 —— 那些不用管; 只有怪身上的 debuff
    够层数(名单 DEBUFF_MARKS 里)才嗑神圣药水。(与海底测试脚本同款, 比主脚本的 bad_debuff 更严)"""
    txt = page_text(page)
    m = re.search(r"怪状态[^()（）]{0,8}[（(]([^)）]*)[)）]", txt)
    seg = m.group(1) if m else ""
    for mark in DEBUFF_MARKS:
        if mark in seg:
            return mark
    return None


def ud_parse_drops(page):
    """海底结算页掉落 → {物品名: 数量}(碎片按结算页实际掉落累加)。
    实测结算页: 『战斗结果: 你战胜了恶龙之灵！ 继续 圣柱修复碎片x1获得经验:1775 状态.物品 返回游戏』
    —— 没有『获得：』标记, 所以按三段依次找: ①『获得：』②『继续』③全页扫碎片/材料。"""
    txt = page_text(page)
    out = {}

    def grab(seg):
        for mm in re.finditer(r"([\u4e00-\u9fa5A-Za-z0-9\[\]()·]{2,20}?)\s*[x×X]\s*(\d+)", seg):
            nm = re.sub(r"[\(\[][^\)\]]*[\)\]]", "", mm.group(1)).strip()
            if nm:
                out[nm] = out.get(nm, 0) + int(mm.group(2))

    m = re.search(r"获得\s*[:：]", txt)
    if m:
        rest = txt[m.end():]
        j = re.search(r"获得(?:经验|体力|铜贝|银贝)|剩余(?:体力|经验)|你体力", rest)
        grab(rest[:j.start()] if j else rest[:300])
        if out:
            return out
    m = re.search(r"继续", txt)
    if m:
        rest = txt[m.end():]
        j = re.search(r"获得(?:经验|体力|铜贝|银贝)|返回游戏|剩余", rest)
        grab(rest[:j.start()] if j else rest[:200])
        if out:
            return out
    for mm in re.finditer(r"([\u4e00-\u9fa5]{2,12})\s*[x×X]\s*(\d+)", txt):
        name, qty = mm.group(1), int(mm.group(2))
        if "碎片" in name or "材料" in name:
            out[name] = out.get(name, 0) + qty
    return out

# 没有『体力宝』卖的城市: 去这些城市的副本, 要在【传送前】先在本城(泉州/上一站)把体力宝买好,
# 到了当地买不到(用户实测: 圣乔治没有体力宝卖; 泉州/扬州/玛雅潘都有)。
NO_TILI_SHOP_CITIES = ("圣乔治",)

# [v2.9] 有万能药卖、且要进本前补满的城市(用户实测: 泉州商店只有体力宝/神圣药水, 不卖万能药;
# 扬州/玛雅潘卖)。传送前补给(人在泉州)、海底出航前补给(也在泉州)都不买万能药 —— 迷失森林
# 这类圣乔治系副本消耗不了多少, 先用背包存货, 没有就带着debuff继续打(怪很弱, 无妨)。
WANYAO_SHOP_CITIES = ("扬州", "玛雅潘")

# 副本相关的参数模板(新建账号时拿它当起始值; 每个账号实际用的是自己那份 dgc)
DG_DEFAULTS = {
    "low_hp": 30000,          # 回血线: 血量低于它就延时等回血(0=不看)
    "blood_low_delay": 8000,  # 血量低于回血线后延时多少毫秒
    "low_tili": 500000,       # 体力宝低线: 体力宝≤它就主动补充(0=不补)
    "step_delay": 50,         # 副本内打怪间隔(副本外导航一律强制≥500ms)
    "fight_delay": 50,        # 点一次攻击后的等待
    "buy_tilibao": 22,        # 进本前补给: 体力宝目标数(0=不做补给检查)
    "supply_tili": 25,        # 进本前体力宝目标(补到这么多)
    "supply_holy": 1000,      # 进本前神圣药水目标
    "supply_wanyao": 300,     # 进本前万能药目标(0=不补; 只在扬州/玛雅潘这类有卖的城市补)
    "max_cycles": 3000,       # 一个副本最多刷多少轮
    "max_per_monster": 2000,  # 单只怪最多打多少次
    "frag_need": 30,          # 海底副本: 每种试炼碎片刷到多少个(修复守护圣柱用)
}

# 每个账号的副本设置(跟着账号存在 简易挂机配置.json 里, 界面顶部那一行改的就是这些)
ROLE_DG_DEFAULTS = {
    "farm_on": True,                                    # 勾「挂机打怪」: 平时挂机打怪
    "dungeon_on": False,                                # 勾「打副本」: 到点自动去打副本
    "escort_on": False,                                 # 勾「押镖」: 押镖时段内自动去押镖
    "commission_on": False,                             # 勾「委任刷分」: 到点自动去军团委任战场刷积分
    "team_auto": True,                                  # 打完副本回挂机点后自动组队
    "dungeon_at": "00:00",                              # 每天几点打副本(默认0点 = 跨天就打)
    "pause_at": "",                                     # 暂停挂机时间(HH:mm, 空=不启用; 勾了「挂机打怪」才生效)
    "resume_at": "",                                    # 恢复挂机时间(HH:mm, 空=不启用; 必须晚于暂停挂机时间)
    "sel": [d["id"] for d in DUNGEONS],                 # 这个号要打哪些副本
}

# ---------------- 押镖 ----------------
# 用户流程: 主页面点「押镖」→「申请押镖」→(没镖旗会提示「龙门镖旗数量不足」→结束押镖→去挂机)
# →「刷新」→「领取镖车」→「进入押镖地图」→押镖地图每5秒刷新 → 读秒结束 →
# 「领取押镖奖励」点两次 → 「返回游戏」, 一趟结束。一趟约5分钟, 每日上限30趟。
# 入口在「返回游戏」后的主页面(不是挂机点的战斗页), 所以要专门走一趟主页面。
# 时段按游戏押镖页自己写的来(实测页面上是「镖局开放时间: 每天：(10:00:00-23:30:00)」)。
ESCORT_OPEN = "10:00"
ESCORT_CLOSE = "23:30"
ESCORT_MAX_PER_DAY = 30
ESCORT_REFRESH_GAP = 1.0            # 押镖地图里每 1 秒刷新一次页面(读秒走得更准)
# 实测原文: 「距离本次完成押镖任务剩余:300秒」—— 剩余和数字之间有个冒号, 必须容忍。
ESCORT_LEFT_RE = re.compile(r"剩余\s*[：:]?\s*(\d+)\s*秒")
ESCORT_FLAG_LACK = "龙门镖旗数量不足"                        # 没镖旗时的提示(当天直接放弃)
# 押镖期间游戏会把其它功能全锁掉: 遇怪URL会回这一页, 页面上只有『返回游戏』(点了也是回网络异常)。
# 用来判断「角色正卡在一趟押镖里」, 这时只能安静等, 不能去走导航。
ESCORT_LOCK_MARK = "押镖期间不可使用"
# 兜底: 游戏改文案时, 只要页面还同时带「押镖」+ 下面任一“锁”字样, 也判定为押镖锁定页。
ESCORT_LOCK_WORDS = ("不可使用", "无法使用", "不能使用", "已被锁定", "暂时无法",
                     "请先结束", "押镖进行中", "正在押镖")
# 页面上要找的文字。写成多个候选是为了容忍「镖车/飙车」这类同音字写法。
ESCORT_ENTRY_KEYS = ("押镖",)                    # 主页面入口
ESCORT_APPLY_KEYS = ("申请押镖",)
ESCORT_REFRESH_KEYS = ("刷新",)
ESCORT_CAR_KEYS = ("领取镖车", "领取飙车")
ESCORT_MAP_KEYS = ("进入押镖地图",)
ESCORT_REWARD_KEYS = ("领取押镖奖励", "押镖奖励")
ESCORT_END_KEYS = ("结束押镖",)                  # 镖旗不足时若有这个收尾按钮就点掉

# ---------------- 军团委任刷分 ----------------
# 用户流程: 主页面「军团」→「军团大厅」→「任务」→ 军团委任点「申请/进入战场」→
# 战场里打怪刷积分到 ≥目标分 → 点「退出」→「确定退出」→「返回游戏」→
# 回「军团大厅→任务」点「领奖」→「返回游戏」。一趟结束。
# 任务时间按游戏页面实测: 每日 10:00-23:00 (官方达标条件 = 当天累计最少300积分)。
# 用户要求: 达标留 10 分冗余(打到310); 与押镖同为10:00准点, 撞车时先押镖、押镖跑完再委任;
# 委任做完才回挂机打怪。积分以页面上的「[军团委任]积分排名:第N名(X积分)」为准(服务端记账)。
COMMISSION_OPEN = "10:00"               # 任务开放时间(页面上写的)
COMMISSION_CLOSE = "23:00"
COMMISSION_TARGET = 310                 # 目标积分(官方最低300, 留10分冗余)
COMMISSION_MAX_ROUNDS = 600             # 战场里最多打/走多少轮(保险上限)
COMMISSION_SKIP_AFTER = 2              # 同一只怪连续被抢N次后跳过, 避免紧循环空转
COMMISSION_ENTRY_KEYS = ("军团",)                     # 主页面入口
COMMISSION_HALL_KEYS = ("军团大厅",)                   # 军团页入口
COMMISSION_TASK_KEYS = ("任务",)                       # 军团大厅里的「任务」入口
COMMISSION_ENTER_KEYS = ("再次进入", "进入战场", "申请")   # 任务页「进入战场」入口(状态不同文字不同)
COMMISSION_LEAVE_KEYS = ("退出",)                      # 战场页「退出」
COMMISSION_LEAVE_OK_KEYS = ("确定退出",)                # 退出二次确认
COMMISSION_CLAIM_KEYS = ("领奖",)                      # 达标后任务页的「领奖」
COMMISSION_BACK_KEYS = ("返回游戏",)                    # 各处回主页面的收尾按钮
COMMISSION_DONE_MARK = "任务完成"                        # 任务页委任项的达标文案
COMMISSION_CLAIM_OK = "领取奖励成功"                     # 领奖结果页文案
# 战场页积分: 「[军团委任]积分排名:第1名(320积分)」→ 取括号里的数字(全半角冒号都容忍)
COMMISSION_SCORE_RE = re.compile(r"积分排名\s*[：:]\s*第?\s*\d+\s*名\s*[（(]\s*(\d+)")
# 战场页「附近野怪:」到「战场方向:」之间的怪链接块(游戏用半角冒号)
COMMISSION_MON_RE = re.compile(r"附近野怪[:：]([\s\S]*?)战场方向")
# 战场页「战场方向:」到「军团委任地图」之间的方向链接块
COMMISSION_DIR_RE = re.compile(r"战场方向[:：]([\s\S]*?)军团委任地图")


def is_escort_locked(text):
    """判断这一页是不是「角色正卡在一趟押镖里」的锁定页。
    第一层: 命中实测原文『押镖期间不可使用』。
    兜底1: 同时带「押镖」和任一“锁”字样 —— 游戏改文案时的保险。
    兜底2: 带「押镖」且出现『剩余N秒』的押镖读秒 —— 锁页整段换文案时也能认出来。
    拿到这种页时只能安静等这趟押镖结束, 绝不能去点链接/走导航(硬走只会把页面带乱)。"""
    t = text or ""
    if ESCORT_LOCK_MARK in t:
        return True
    if "押镖" in t:
        for w in ESCORT_LOCK_WORDS:
            if w in t:
                return True
        if ESCORT_LEFT_RE.search(t):
            return True
    return False


def dg_params_load():
    """副本参数的「模板」: 新建账号时拿它当起始值。
    优先用「副本配置.json」里已经调好的值, 没有再退回 DG_DEFAULTS ——
    这样从「副本挂机.pyw」搬过来时, 原来在那边调好的参数不用重新设一遍。"""
    p = dict(DG_DEFAULTS)
    try:
        with open(os.path.join(cfg_dir(), "副本配置.json"), "r", encoding="utf-8") as f:
            old = json.load(f)
        if isinstance(old, dict):
            for k in list(p):
                if isinstance(old.get(k), (int, float)) and not isinstance(old.get(k), bool):
                    p[k] = old[k]
    except Exception:
        pass
    return p


# 模板全局只存一份: role_dgc() 给老配置/新账号补默认值时要用。
# 界面读配置时会把存档里的 dg 段盖上来(load_cfg), 所以用户调过的模板值不会丢。
DG_TEMPLATE = dg_params_load()


def role_dgc(cfg):
    """取这个账号自己的副本参数(每个号一套: 回血线/体力宝低线/各种延时/补给目标)。
    缺的键用模板补齐, 保证取出来的 dict 键齐全; 顺手写回 cfg, 界面改完直接存。"""
    cur = cfg.get("dgc")
    if not isinstance(cur, dict):
        cur = {}
    out = {}
    for k, dv in DG_DEFAULTS.items():
        v = cur.get(k, DG_TEMPLATE.get(k, dv))
        out[k] = v if isinstance(v, (int, float)) and not isinstance(v, bool) else dv
    cfg["dgc"] = out
    return out


def role_norm(cfg):
    """给账号配置补齐副本相关的默认字段(老配置文件里没这些字段, 读进来时补上)。"""
    for k, v in ROLE_DG_DEFAULTS.items():
        if k not in cfg:
            cfg[k] = list(v) if isinstance(v, list) else v
    if not isinstance(cfg.get("sel"), list):
        cfg["sel"] = [d["id"] for d in DUNGEONS]
    cfg["sel"] = [i for i in cfg["sel"] if i in DUNGEON_BY_ID]
    role_dgc(cfg)
    return cfg


# ---------------- 页面解析工具 ----------------
def strip_html(s):
    return re.sub(r"<[^>]+>", "", s).strip()


def page_text(page):
    """给日志看的页面纯文本: 先整块丢掉 <style>/<script>, 否则预览全是CSS(之前诊断里那一堆
    "html {background:#ffffff;} body {...}"), 真正的正文反而被截掉看不见。"""
    s = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", page or "", flags=re.I | re.S)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", s).strip()


_CHARSET_RE = re.compile(r'charset\s*=\s*["\']?\s*([\w\-]+)', re.I)


MAX_HITS_PER_MONSTER = 20     # 单只怪最多点几下『攻击』——纯保险, 界面上不开放设置


def maxhit_note(hit, max_hits, page):
    """打怪循环「没结算就退出」时的说明文字。

    循环有三条退出路径: 真打满保险上限 / 中途『攻击』链接消失(典型是服务器甩回防刷页) /
    请求失败。三种情况以前都报成「打满N次连击」, 日志看不出到底发生了什么 ——
    现在如实写清打了几下、退出时页面长什么样, 一眼就能分清是「怪太硬」还是「被限流打断」。"""
    if hit >= max_hits:
        head = "打满上限%d下仍未结算(怪可能太硬)" % max_hits
    else:
        head = "只打了%d下就被打断(『攻击』链接消失了)" % hit
    tail = page_text(page)[:70] if page else "(页面没拿到)"
    return "%s, 退出时页面: %s —— 下一轮重进遇怪URL(换下一只, 不是原地重试)" % (head, tail)


def decode_page(r):
    """按『utf-8 → 服务器声明的 charset → gb18030 → 启发式』顺序解码响应正文。

    不能拿 apparent_encoding 去覆盖服务器声明的 charset: 服务器上的 chardet 会把 UTF-8
    中文页猜成 Windows-1251, 整页变成西里尔乱码 —— 「攻击」「你战胜了」这些中文一个都找不到,
    角色明明站在战斗页上却被判成『非战斗页』, 一路空转到回挂机点又走不动(真机日志实锤:
    黑土连续 20 分钟 0 击杀, 日志里的页面预览就是 cp1251 乱码)。
    UTF-8 自带校验, strict 解码几乎不会误判, 所以放第一位; 页面真是 GBK 时它必然失败,
    再交给服务器声明的 charset / gb18030。

    解出来的正文统一先过 strip_broadcast(): 页顶世界频道播报对所有场景(挂机/副本/押镖)都只有
    干扰、没有用处, 在这里一次性丢掉, 下游解析拿到的就是干净页面。"""
    body = r.content or b""
    m = _CHARSET_RE.search(r.headers.get("Content-Type") or "")
    cands = ["utf-8", m.group(1) if m else "", "gb18030", r.apparent_encoding or ""]
    for enc in cands:
        if not enc:
            continue
        try:
            return strip_broadcast(body.decode(enc))
        except (LookupError, UnicodeDecodeError):
            continue
    return strip_broadcast(body.decode("utf-8", "replace"))


_HREF = r"href=[\"']?([^\"'>\s]+)[\"']?"

# 下面几个 find_* 的整页解析器: 正则和「取文字」方式完全一样, 合一并缓存。
_SIMPLE_ANCHOR_RE = re.compile(r"<a[^>]*" + _HREF + r"[^>]*>(.*?)</a>", re.S)


@functools.lru_cache(maxsize=8)
def _simple_anchors(page):
    """整页 <a> 解析成 (原文字, href) 元组并缓存, 给 find_anchor / find_links /
    find_exact_anchor / link_texts 共用 —— 这四个原来各自把整页正则扫一遍。
    按『页面字符串』做 key 缓存(maxsize=8), 返回 tuple 只读, 多线程共享安全。"""
    out = []
    for m in _SIMPLE_ANCHOR_RE.finditer(page or ""):
        out.append((strip_html(m.group(2)), m.group(1)))
    return tuple(out)


# 页面里的 NPC/按钮常用全角括号与全角标点(如「道格拉斯（副本）」), 而配置里写的是半角,
# 直接用 in 比对会「未找到NPC」。比对前统一转成半角并去掉空白。
_FW_MAP = str.maketrans({"（": "(", "）": ")", "：": ":", "，": ",", "．": ".",
                         "！": "!", "？": "?", "　": " ", "・": "·"})


def norm_key(s):
    return re.sub(r"\s+", "", (s or "").translate(_FW_MAP)).strip()


# ---- 怪物 debuff 名单: 页面上出现这些「名字+层数」才用神圣药水 ----
# 一层不解(太浪费药水), 只解下面这些够层数的。
DEBUFF_MARKS = ("致残2", "致残3", "致残4", "致残5",
                "替身2", "替身3", "替身4", "替身5",
                "坚甲2", "坚甲3", "坚甲4", "坚甲5",
                "减速3", "减速4", "减速5",
                "点燃2", "点燃3", "点燃4", "点燃5")


def bad_debuff(page):
    """页面上出现名单里的 debuff 就返回它(如「致残3」), 没有则返回 None。
    不看它出现在哪一段 —— 页面上任何位置出现就算。"""
    for m in DEBUFF_MARKS:
        if m in (page or ""):
            return m
    return None


# ---- 万能药(只在打副本时用; 与神圣药水解的负面状态不同) ----
# 神圣药水解的是「怪的」debuff(致残/替身/坚甲...); 万能药解的是「你状态」里玩家自己的
# 诅咒/虚弱/制裁。使用条件(用户口径): 战斗页「你状态:(...)」出现 诅咒5~10 / 虚弱5~10 /
# 制裁5~10 才点一次『万能药』, 其他状态(沮丧/缓慢/一层诅咒之类)一律忽略。
# 挂机时无论人物出现什么状态都不用万能药(毒蜂这类挂机怪伤害小, 别浪费药)。
# 万能药在物品栏哪个格子无所谓 —— 和神圣药水一样, 按当前页面上『万能药』链接现找现点。
WANYAO_MARKS = tuple("%s%d" % (w, lv)
                     for w in ("诅咒", "虚弱", "制裁")
                     for lv in range(5, 11))
WANYAO_NAME = "万能药"


def my_bad_status(page):
    """只在「你状态:(...)」这一段里找负面状态。命中名单返回状态名(如『诅咒5』), 否则 ''。
    注意是玩家自己的状态(不是怪的): 副本里的这些负面状态由万能药解除。"""
    txt = page_text(page)
    m = re.search(r"你状态\s*[:：][^（(]{0,10}[（(]([^)）]*)[)）]", txt)
    seg = m.group(1) if m else ""
    for mark in WANYAO_MARKS:
        if mark in seg:
            return mark
    return ""


def find_anchor(page, *keys, mode="any"):
    ks = [norm_key(k) for k in keys if k]
    if not ks:
        return None
    for text, href in _simple_anchors(page):
        if not text:
            continue
        nt = norm_key(text)
        if mode == "and":
            if all(k in nt for k in ks):
                return text, href
        else:
            if any(k in nt for k in ks):
                return text, href
    return None


def parse_buy_form(page):
    """解析购买数量页的隐藏字段表单, 返回 {name: value}"""
    fields = {}
    for m in re.finditer(r"<input[^>]*name=[\"']([^\"']+)[\"'][^>]*value=[\"']([^\"']*)[\"']", page, re.I):
        fields[m.group(1)] = m.group(2)
    return fields


def find_links(page, start="", end=None):
    seg = page
    if start:
        i = page.find(start)
        if i < 0:
            # 指定了区间起点却不存在 → 返回空, 禁止退化为整页扫描(否则会把『物品/返回游戏』等导航当目标误点)
            return []
        seg = page[i:]
        if end:
            j = seg.find(end)
            if j >= 0:
                seg = seg[:j]
    return [(text, href) for text, href in _simple_anchors(seg) if text]


def _num(s):
    """把『1,000,000』『1，000，000』这类带千分位的数字转成 int。"""
    return int(s.replace(",", "").replace("，", ""))


_NUM = r"(\d[\d,，]*)"
# 两个数字之间只允许隔很短的一段非数字(通常是 ": "、"/" 或一两个标签),
# 窗口收窄是为了避免『体力宝』后面本来没数字, 却把老远的别的数字当成它的值。
_GAP1 = r"\D{0,60}?"
_GAP2 = r"\D{1,60}?"


def _parse_two_nums(page, label):
    """页面上『label』后第1个数字=当前值, 第2个=上限(只写一个数字时上限记 0); 容错千分位逗号。"""
    m = re.search(label + _GAP1 + _NUM + _GAP2 + _NUM, page)
    if m:
        return _num(m.group(1)), _num(m.group(2))
    m = re.search(label + _GAP1 + _NUM, page)
    return (_num(m.group(1)), 0) if m else (None, None)


def parse_vitals(page):
    """『你体力』后第1个数字=当前血量, 第2个=上限。例 你体力234 800。
    容错: 千分位逗号; 只写了一个数字(如 你体力0)时上限记 0。"""
    return _parse_two_nums(page, "你体力")


def parse_tilibao(page):
    """『体力宝』后第1个数字=当前容量, 第2个=最大。
    容错: 千分位逗号; 体力宝空了只剩一个数字(如 体力宝0)时也能读到, 上限记 0。"""
    return _parse_two_nums(page, "体力宝")


def find_exact_anchor(page, text):
    """精确匹配链接文字==text(排除『开始自动攻击』被包含匹配误当『攻击』)。"""
    for raw, href in _simple_anchors(page):
        if raw.strip() == text:
            return text, href
    return None


def link_texts(page, limit=30):
    """把页面上所有 <a> 的文字按出现顺序去重列出 —— 页面文字对不上时打进日志, 好按真实文字校准。"""
    out = []
    for raw, _href in _simple_anchors(page):
        t = raw.strip()
        if t and t not in out:
            out.append(t)
    return " | ".join(out[:limit]) if out else "(本页没有任何链接)"


# ============================================================
# 异常快照 / 页面指纹（3.7 失败快照 + 4.13 页面指纹库）
# 每次「没打成 / 卡住 / 防刷 / 被打死」时, 存一张整页 HTML 快照 + 记一条结构化事件,
# 让失败现场能离线复盘(日志被裁到 1500 行后现场全没了, 只能靠猜);
# 同时按页面指纹攒一本「页面指纹库」, 给散落各处的页面判据提供统一参照。
# ============================================================
SNAP_DIR_NAME = "异常快照"        # 整页 HTML 快照目录(和脚本同目录)
SNAP_EVENT_FILE = "异常事件.jsonl"  # 结构化事件日志(每行一条 JSON)
PAGE_FP_FILE = "页面指纹.json"      # 页面指纹库
SNAP_MAX_FILES = 300               # 快照文件上限, 超了删最旧的
SNAP_MIN_GAP = 15.0                # 同一(事件+指纹)至少隔这么久才再存一张, 防刷屏
_snap_lock = threading.Lock()
_snap_seen = {}                    # (事件, 指纹) -> 上次存盘时间


def snap_dir():
    return os.path.join(log_dir(), SNAP_DIR_NAME)


def _safe_name(s):
    """账号名/事件名里可能有文件名不允许的字符, 统一替换掉。"""
    return re.sub(r'[\\/:*?"<>|\s]+', "_", str(s or ""))[:40] or "x"


def page_fingerprint(page):
    """给一个页面算稳定指纹 + 特征标签。
    不能拿整页 HTML 当指纹 —— 页顶世界频道/倒计时每刷必变, 那样每个页面都会被算成「新的」。
    改用「特征标签 + 链接文字集合」当身份, 同一类页面(哪怕分属不同副本)指纹一致。"""
    h = page or ""
    feat = []
    if find_exact_anchor(h, "攻击") or "开始自动攻击" in h:
        feat.append("攻击")
    if KILL_MARK in h:
        feat.append("结算")
    if is_throttled(h):
        feat.append("防刷")
    if "网络异常" in h:
        feat.append("网络异常")
    if any(k in h for k in INJURED_MARKS):
        feat.append("受伤")
    if any(k in h for k in ("副本地图", "需击败", "副本倒计时")):
        feat.append("副本内")
    if not any(find_anchor(h, k) for k in ("码头", "城内地图", "传送")):
        feat.append("无导航")
    links = []
    for a in extract_anchors(h):
        t = re.sub(r"\s+", "", a.get("text") or "")
        if t and t not in links:
            links.append(t)
    sig = "|".join(feat) + "##" + ",".join(links[:40])
    fp = hashlib.md5(sig.encode("utf-8", "ignore")).hexdigest()[:10]
    return fp, feat, links[:40]


def _snap_trim_files():
    """快照文件太多时, 按修改时间删最旧的, 只留最近 SNAP_MAX_FILES 张。"""
    try:
        d = snap_dir()
        fs = [os.path.join(d, f) for f in os.listdir(d) if f.endswith(".html")]
        if len(fs) <= SNAP_MAX_FILES:
            return
        fs.sort(key=lambda p: os.path.getmtime(p))
        for p in fs[:len(fs) - SNAP_MAX_FILES]:
            try:
                os.remove(p)
            except Exception:
                pass
    except Exception:
        pass


def snap_record(account, event, page, url="", tag="", extra=None):
    """记录一次异常/关键页面现场:
      1) 整页 HTML 存到 异常快照/<时间>_<账号>_<事件>.html（离线回放）
      2) 追加一行结构化事件到 异常事件.jsonl（便于统计脚本直接读）
      3) 按指纹更新 页面指纹.json（计数/首末时间/样例快照）
    全过程静默 —— 记不下去也绝不影响挂机。"""
    h = page or ""
    try:
        fp, feat, links = page_fingerprint(h)
    except Exception:
        return
    now = time.time()
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    key = (event, fp)
    # 锁内只做去重判定与时间戳更新, 缩小锁范围避免多账号互相拖慢
    with _snap_lock:
        if now - _snap_seen.get(key, 0) < SNAP_MIN_GAP:
            return          # 同一类页面刚存过, 不重复刷快照
        _snap_seen[key] = now
        fn = "%s_%s_%s.html" % (time.strftime("%Y%m%d_%H%M%S", time.localtime(now)),
                                _safe_name(account), _safe_name(event))
    # 锁外执行文件操作(HTML写盘、事件JSON追加、指纹库读写、文件裁剪)
    try:
        os.makedirs(snap_dir(), exist_ok=True)
        with open(os.path.join(snap_dir(), fn), "w", encoding="utf-8") as f:
            f.write("<!-- %s | %s | %s | url=%s -->\n" % (ts, account, event, url))
            f.write(h)
    except Exception:
        fn = ""
    # 结构化事件
    ev = {"t": ts, "acc": account, "ev": event, "tag": tag or "",
          "url": url or "", "fp": fp, "feat": feat, "snap": fn}
    if extra:
        ev["extra"] = extra
    try:
        with open(os.path.join(data_dir(), SNAP_EVENT_FILE), "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    except Exception:
        pass
    # 页面指纹库
    try:
        p = os.path.join(data_dir(), PAGE_FP_FILE)
        lib = {}
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8") as f:
                lib = json.load(f) or {}
        it = lib.get(fp) or {}
        it["feat"] = feat
        it["links"] = links
        it["count"] = int(it.get("count", 0)) + 1
        it["first"] = it.get("first") or ts
        it["last"] = ts
        evc = it.get("events") or {}
        evc[event] = int(evc.get(event, 0)) + 1
        it["events"] = evc
        if fn:
            it["sample"] = fn
        lib[fp] = it
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(lib, f, ensure_ascii=False, indent=1)
        os.replace(tmp, p)
    except Exception as e:
        # 指纹库写入失败: 关键路径, 丢了会影响异常分析, 补节流日志
        _throttle_log("snap_record_fp",
                      "snap_record 页面指纹库写入失败: %s" % e,
                      every=300)
    try:
        _snap_trim_files()
    except Exception:
        pass


def gate_candidates(page, markers, gate):
    """副本列表页里可能有【多个同名城门】(不止一个『北城门』, 分属不同城市),
    只按文字找会点到别的副本, 于是改成: 先收集所有同名城门链接,
    再用消歧词排序 —— 优先看它离【城市名】(如圣乔治)最近的那个, 城市名在页面上找不到时再用副本名。
    返回 [(链接文字, href), ...]（最可能是本副本的排最前）。"""
    cands = []
    for m in re.finditer(r"<a[^>]*" + _HREF + r"[^>]*>(.*?)</a>", page or "", re.S):
        text = strip_html(m.group(2)).strip()
        if text and norm_key(gate) in norm_key(text):
            cands.append({"pos": m.start(), "text": text, "href": m.group(1)})
    if not cands:
        return []
    for mk in markers:
        if not mk:
            continue
        pos = [mm.start() for mm in re.finditer(re.escape(mk), page or "")]
        if not pos:
            continue
        for c in cands:
            c["dist"] = min(abs(c["pos"] - p) for p in pos)
        cands.sort(key=lambda c: c["dist"])
        break                      # 用第一个能在页面上找到的消歧词(城市名优先)排序
    return [(c["text"], c["href"]) for c in cands]


def is_drop(text):
    """判定链接文字是否为装备/材料掉落物(带等级后缀 / [ 包裹 / 精魄 / xN数量 / 数量词 / 宝箱)"""
    if "[" in text or "精魄" in text:
        return True
    if "宝箱" in text:
        # 2026-12-14: 『龙城宝箱』『龙城精英宝箱』这类纯名字宝箱不带 xN/等级特征,
        # 旧逻辑认不出它是掉落, 只能靠「恰好排在最后一条链接」的运气才捡得到 ——
        # 龙城战役实测漏捡龙城宝箱。宝箱必是地上可捡物, 直接按硬特征识别。
        return True
    if re.search(r"\d+\s*级", text):              # 103级
        return True
    if re.search(r"[x×Xx]\s*\d+", text):           # 黑夜女神印记x1, 材料x3
        return True
    if re.search(r"\d+\s*(个|块|颗|组)", text):    # 数量词
        return True
    return False


def is_nav(text):
    """判定链接文字是否为页面导航/功能按钮(点了会离开当前刷怪场景, 不能当怪物/掉落去点)。"""
    for k in ("返回游戏", "领取通关奖励", "返回", "物品", "背包", "下一页", "关闭", "退出", "收起", "展开"):
        if k in text:
            return True
    return False


def parse_mission(page):
    """副本任务进度: [(怪名, 需击败, 已完成), ...]。
    先剥HTML标签/转义实体——真实页面怪名被<a>/<span>包裹, 直接匹配HTML会因换行等失配;
    解析用与诊断预览一致的去标签文本, 兼容全/半角括号。"""
    clean = strip_html(page.replace("&nbsp;", " ").replace("&amp;", "&"))
    clean = re.sub(r"\s+", " ", clean)   # 压平换行/多空格, 防怪名与『已完成』之间夹换行致 .+? 失配
    out = []
    for m in re.finditer(r"需击败[（(]?\s*(\d+)\s*[）)]?\s*只\s*(.+?)\s*已完成[（(]?\s*(\d+)\s*[）)]?", clean):
        out.append((m.group(2).strip(), int(m.group(1)), int(m.group(3))))
    return out


_MISSION_ITEM_RE = re.compile(
    r"需击败[（(]?\s*\d+\s*[）)]?\s*只\s*(.+?)\s*已完成[（(]?\s*"
    r"<a[^>]*" + _HREF + r"[^>]*>\s*(\d+)\s*</a>", re.S)


def mission_entry_link(page, name):
    """找该怪『已完成(done)数字』的链接 href（位于怪名之后）。

    只在『需击败(N)只<怪名> 已完成(<a>M</a>)』这条副本任务进度里匹配, 不再拿怪名去整页乱找:
    页顶世界频道播报会写『妆台在毁灭神殿拾取了毁灭之神印记』『晚风在妖鬼巢穴拾取了魑魅魍魉碎片』
    这种含 BOSS 名的句子, 旧逻辑 page.find(name) 会先命中它, 再顺手取到后面第一个『数字链接』——
    那其实是进度表第一只小怪(如迷失幽灵)的刷怪点, 于是 BOSS 阶段被传过去打不到 BOSS,
    又反复重定位重试, 永远打不完(实测三个号一起卡了 8 分钟)。播报里没有『需击败…只…已完成』
    结构, 按整条进度匹配天然不会误命中。"""
    if not page:
        return None
    for m in _MISSION_ITEM_RE.finditer(page):
        nm = strip_html(m.group(1)).strip()
        if nm == name or name in nm or nm in name:
            return m.group(2)
    return None


# ---------------- 每日已通关记录(按账号分开存) ----------------
# 以前只按日期存 {"2026-09-24": [副本id...]}, 所有账号共用一份:
# A号打完了, 换成B号一看全被置灰, 根本没法换号打。现在改成 {"角色名": {"日期": [副本id...]}}。
DONE_PATH = os.path.join(data_dir(), "副本已打记录.json")
# 多账号是并行打本的, 三个线程可能同时写这个文件 —— 不加锁会互相覆盖(丢记录)或写坏临时文件
_done_lock = threading.Lock()


def _read_done_all():
    return _json_read(DONE_PATH)


def _write_done_all(d):
    # 顺手丢掉旧的「只有日期」条目(账号未知, 已无意义), 下次写入自动把文件理干净
    # [v2.11] 和「简易低级副本1.0」一样用 2 空格缩进落盘，别再挤成一行不方便查看
    _json_write(DONE_PATH, d, indent=2, clean=True)


def load_done(role):
    """读某账号今天的已通关列表。旧格式(只有日期、账号未知)直接忽略, 不再拦住任何账号。"""
    if not role:
        return []
    with _done_lock:
        acc = _read_done_all().get(role)
    if not isinstance(acc, dict):
        return []
    v = acc.get(str(time.strftime("%Y-%m-%d")), [])
    return v if isinstance(v, list) else []


def save_done(role, done_ids):
    if not role:
        return
    with _done_lock:                    # 读-改-写整段加锁, 免得两个号同时改丢一个
        d = _read_done_all()
        if not isinstance(d.get(role), dict):
            d[role] = {}
        d[role][str(time.strftime("%Y-%m-%d"))] = sorted(set(done_ids))
        _write_done_all(d)


def clear_done(role):
    if not role:
        return
    with _done_lock:
        d = _read_done_all()
        if isinstance(d.get(role), dict):
            d[role].pop(str(time.strftime("%Y-%m-%d")), None)
        _write_done_all(d)


# ---------------- 每日打本调度记录 ----------------
# 记「今天这一轮打本什么时候跑的、跑了几次」。有它才能在启动时判断"今天打没打",
# 也才能保证一天只跑一轮(否则每次循环都发现没打, 会一直重复打)。
DG_STATE_PATH = os.path.join(data_dir(), "副本调度.json")
_dg_state_lock = threading.Lock()


def _dg_state_read():
    return _json_read(DG_STATE_PATH)


def dg_state_get(role):
    with _dg_state_lock:
        v = _dg_state_read().get(role)
    return v if isinstance(v, dict) else {}


def dg_state_set(role, **kw):
    with _dg_state_lock:
        d = _dg_state_read()
        cur = d.get(role) if isinstance(d.get(role), dict) else {}
        cur.update(kw)
        d[role] = cur
        _json_write(DG_STATE_PATH, d, indent=2)     # 原子替换, 写一半被杀不会把记录弄坏


# ---------------- 每日押镖记录(按账号分开存) ----------------
# {"角色名": {"日期": {"count": 已押趟数, "giveup": 今天镖旗不足已放弃}}}
# 和副本已打记录同样的思路: 记录落在文件里, 关掉脚本重开还认账, 当天不会重复押超 30 趟。
ESCORT_PATH = os.path.join(data_dir(), "押镖记录.json")
_escort_lock = threading.Lock()


def _escort_read():
    return _json_read(ESCORT_PATH)


def _escort_write(d):
    _json_write(ESCORT_PATH, d, indent=2, clean=True)


# ---------------- 每日委任记录(按账号分开存) ----------------
# {"角色名": {"日期": {"done": 今天是否已刷完并领奖, "score": 上次刷到的积分}}}
# 和押镖记录同样的思路: 落在文件里, 关掉脚本重开还认账, 当天只自动刷一轮、不重复跑。
COMMISSION_PATH = os.path.join(data_dir(), "委任记录.json")
_commission_lock = threading.Lock()


def _commission_read():
    return _json_read(COMMISSION_PATH)


def _commission_write(d):
    _json_write(COMMISSION_PATH, d, indent=2, clean=True)


def commission_day(role):
    """读某账号今天的委任进度 → {"done": 是否已刷完并领奖, "score": 上次积分}。"""
    if not role:
        return {"done": False, "score": 0}
    with _commission_lock:
        acc = _commission_read().get(role)
        v = acc.get(time.strftime("%Y-%m-%d")) if isinstance(acc, dict) else None
    if not isinstance(v, dict):
        return {"done": False, "score": 0}
    return {"done": bool(v.get("done", False)), "score": int(v.get("score", 0) or 0)}


def commission_set(role, **kw):
    """更新今天的委任进度(整段读-改-写加锁, 免得两个号同时改丢一个)。"""
    if not role:
        return
    day = time.strftime("%Y-%m-%d")
    with _commission_lock:
        d = _commission_read()
        if not isinstance(d.get(role), dict):
            d[role] = {}
        cur = d[role].get(day)
        if not isinstance(cur, dict):
            cur = {"done": False, "score": 0}
        cur.update(kw)
        d[role][day] = cur
        _commission_write(d)


def escort_day(role):
    """读某账号今天的押镖进度 → {"count": 已押趟数, "giveup": 是否已放弃}。"""
    if not role:
        return {"count": 0, "giveup": False}
    with _escort_lock:
        acc = _escort_read().get(role)
        v = acc.get(time.strftime("%Y-%m-%d")) if isinstance(acc, dict) else None
    if not isinstance(v, dict):
        return {"count": 0, "giveup": False}
    return {"count": int(v.get("count", 0) or 0), "giveup": bool(v.get("giveup", False))}


def escort_set(role, **kw):
    """更新今天的押镖进度(整段读-改-写加锁, 免得两个号同时改丢一个)。"""
    if not role:
        return
    day = time.strftime("%Y-%m-%d")
    with _escort_lock:
        d = _escort_read()
        if not isinstance(d.get(role), dict):
            d[role] = {}
        cur = d[role].get(day)
        if not isinstance(cur, dict):
            cur = {"count": 0, "giveup": False}
        cur.update(kw)
        d[role][day] = cur
        _escort_write(d)


class DungeonMixin:
    """副本引擎: 和挂机线程共用同一个 requests 会话、同一套日志与界面回调。
    所有方法都靠 self.html / self.current_url 这一对『当前页面』状态工作。"""

    def fetch(self, url, referer=None, data=None):
        if not url:
            return ""
        # 已判定作废的链接在冷却期内不再重复请求: 同一条死令牌再试几次还是『网络异常』,
        # 只会白等 2×2 秒(日志实锤: 补给期间同一批链接被反复重试, 1 分钟里全是网络异常)。
        dead = getattr(self, "_dead_links", None)
        if dead is None:
            dead = self._dead_links = {}
        _now = time.time()
        if dead.get(url, 0) > _now:
            self.log_throttled("deadlink", "该链接已作废(冷却中), 跳过并换新链接", every=30)
            return ""
        attempt = 0
        net_try = 0
        backoff_total = 0    # 连续退避累计秒数(15分钟上限, 见 except 分支)
        while not self.stop_flag:
            try:
                if self.reqs >= 500:
                    self.sess = new_session(); self.reqs = 0
                    gc.collect()
                h = {"Referer": referer if referer and referer.isascii() else (self.current_url or "")}
                if data:
                    r = gated_request(self.sess, "POST", url, timeout=25, data=data, headers=h)
                else:
                    r = gated_request(self.sess, "GET", url, timeout=25, headers=h)
                self.reqs += 1
                if r.status_code >= 500 or "502 Bad Gateway" in r.text[:120]:
                    raise RuntimeError("HTTP5xx")
                # 和 get() 用同一套解码: r.text 走的是 requests 自己的编码猜测,
                # 服务器上会把 UTF-8 中文页猜成 Windows-1251(整页西里尔乱码) —— 副本流程
                # 就是靠页面文字认路的, 认不出就会一路走错。
                txt = decode_page(r)
                # 游戏页自己返回的『网络异常!』(HTTP是200, 不是HTTP错误): 服务端抖动/限流,
                # 也可能是这条 cmd 令牌已经被服务器作废了(游戏的链接是一次性令牌)。
                # 这页绝不能写进 self.html / self.current_url, 更不能当正常页返回 —— 否则下游
                # 会把"页面真的变了"当真, 拿着网络异常页去解析任务进度, 整个副本流程一路走偏
                # (日志实锤: 展开任务进度 → 6次网络异常 → 拿着网络异常页报"解析不到需击败")。
                # 正确做法: 页面状态一律不动, 重取几次还不行就返回空串, 让调用方自己决定下一步。
                # 只要正文里出现「网络异常」就一律按异常页处理: 以前限 len<4000, 服务器抖动时
                # 返回的大页面(带完整导航框架)也会带这四个字, 却被当成正常页放行, 下游拿着
                # 异常页解析任务进度整个走偏。
                if "网络异常" in txt:
                    net_try += 1
                    if net_try == 1:
                        self.net_fails += 1        # 一次抖动只记一次, 汇报里不虚高
                    if net_try <= 2:
                        self.log(f"页面提示『网络异常』(第{net_try}次), 稍后重取")
                        time.sleep(2)
                        continue
                    # 同一条链接最多试2次就交回上层: 打本时拿到的往往是【已被服务器作废的一次性令牌】,
                    # 对同一条死链接再试多少次都没用(旧日志实锤: 每次都是「进本后刷新任务进度」紧接着
                    # 网络异常)。以前连试6次要空刷12秒, 这里砍掉, 让上层去换新链接。
                    self.log_throttled("netdone", "连续3次拿到游戏页『网络异常』, 该链接可能已作废, 交回上层换新链接")
                    dead[url] = time.time() + 20      # 冷却20秒, 期间不再重试这条死链接
                    if len(dead) > 200:               # 顺手清掉过期项, 免得越攒越多
                        for k in [k for k, v in dead.items() if v <= time.time()]:
                            dead.pop(k, None)
                    return ""
                self.current_url = url
                self.html = txt
                if CAPTURE_ON:      # 页面采集(v2.4): 成功页发界面线程存档(研究直达URL用)
                    self.sig_page.emit(self.name, url, txt)
                self._pace()
                return txt
            except Exception as e:
                attempt += 1
                if attempt == 1:
                    self.net_fails += 1
                    self.log(f"请求异常: {repr(e)}")
                elif attempt in (5, 12, 25, 39):
                    self.log(f"已连续失败{attempt}次(疑似服务器故障/网络中断), 正在自动退避重试, 无需操作; 若等待过久可点[停止]")
                    self.alert(f"已连续失败{attempt}次({repr(e)[:80]}), 正在自动退避重试")
                backoff_total += self._backoff(repr(e))
                if self.stop_flag or attempt >= 40:
                    return ""
                if backoff_total >= 900:
                    # 连续退避累计超过15分钟: 放弃当前这条URL, 交回调用方走主循环换路子,
                    # 免得在一条不通的链接上空转(40次×153秒 ≈ 1.7小时)。下次请求 attempt 从0重计。
                    self.log_throttled("netgiveup", "网络已连续退避超过15分钟, 放弃本次请求, 稍后自动重试",
                                       every=300)
                    return ""
        # stop_flag 一开始就是真(已经点过停止)时, while 一次都不进 → 千万别返回 None:
        # 调用方会拿它直接做 in 判断(kill_batch / pickup_before_claim / buy_item_at_store),
        # 那会抛 TypeError 把线程打断, 还会误报一条"脚本崩溃"。
        return ""

    def _pace(self):
        sd = self.cfg.get("step_delay", 300)
        # 副本外的导航/传送/商店/修装等: 无论面板设多小, 强制至少500ms, 避免刷新过快
        # 副本内打怪仍用面板 step_delay(可设短一些, 如10ms)
        d = sd if getattr(self, "in_dungeon", False) else max(500, sd)
        time.sleep(d / 1000.0)

    def _backoff(self, why):
        # 文案刻意避开「异常」二字: 否则每轮退避(最长153秒一轮)都会命中 ERROR_LOG_MARKS
        # 往飞书推一条「挂机异常日志」, 连续退避时等于轰炸。改走 log_throttled 节流,
        # 持续退避期间最多每5分钟在日志里留一条痕。
        self.log_throttled("netbackoff", "网络不畅(%s), 退避等待后自动重试" % why, every=300)
        total = 0
        for d in (3, 6, 12, 24, 48, 60):
            if self.stop_flag:
                break
            # 0.5秒粒度等待, 每0.5秒检查一次停止标志, 发现停止立即中断
            waited = 0
            while waited < d:
                if self.stop_flag:
                    break
                time.sleep(0.5)
                waited += 0.5
            total += waited
            if self.stop_flag:
                break
        return total

    def _abs(self, href):
        from urllib.parse import urlparse, quote
        safe = "/?#&=:%+@"
        if href.startswith("http"):
            return quote(href, safe=safe)
        if href.startswith("//"):
            return quote("http:" + href, safe=safe)
        if href.startswith("/"):
            # 从当前URL推导 origin
            if self.current_url:
                p = urlparse(self.current_url)
                url = f"{p.scheme}://{p.netloc}" + href
            else:
                url = HOST + href
            return quote(url, safe=safe)
        base = self.current_url.split("?")[0] if self.current_url else HOST + "/game/g.g"
        sep = "&" if href.startswith("&") else "?"
        url = base + sep + href.lstrip("&?")
        return quote(url, safe=safe)

    # ---- 点击 ----
    def dg_click(self, text, href=None, step="点击", quiet=False):
        if href is None and self.html:
            a = find_anchor(self.html, text)
            if a:
                text, href = a
        if href:
            # 这条链接若刚被服务器判废(在 _dead_links 的 20 秒冷却里), 点了也是白点:
            # 当作"没找到"返回 False, 让调用方去找页面上的下一条候选。否则会在同一条
            # 死链上空转(日志实锤: 补给收尾点『返回』撞作废链, back_to_city 转4圈出不去)。
            if self.is_link_dead(href):
                self.log_throttled("deadclick", f"『{text}』已作废(冷却中), 换下一条", every=30)
                return False
            # quiet: 不逐次打日志。打怪时每点一下『攻击』都记一行会把日志刷掉一半,
            # 交给调用方(do_battle)在打完这只怪后汇总成一行。
            if not quiet:
                self.log(f"[{step}] {text}")
            self.fetch(self._abs(href))
            return True
        self.log(f"未找到『{text}』")
        return False

    def _ai_assist(self, goal):
        """规则全失手时的兜底: 把【当前页真实存在的链接】交给 AI, 让它挑一个该点的。
        下面这几种情况一律不调用, 直接放弃 —— 避免画蛇添足或违反既定规则:
          · 已请求停止 / 已暂停        · 当前页是防刷页(战斗机, 用户规定只能重进遇怪URL)
          · 正在打怪(页上有『攻击』)
        返回 True = AI 帮忙点了一条链接并刷新了页面。任何异常都吞掉返回 False。"""
        try:
            if self.stop_flag or getattr(self, "paused", False):
                return False
            page = self.html or ""
            if not page or is_throttled(page):
                return False
            if find_exact_anchor(page, "攻击") or "开始自动攻击" in page:
                return False
            links = [(t, h) for t, h in _simple_anchors(page) if t and not is_dead_href(h)]
            pick = ai_decide(page, goal, links)
            if not pick:
                return False
            text, href = pick
            self.log(f"[AI] 规则失手, 兜底判断 → 点『{text}』")
            self.ai_assist_count += 1       # 只在 AI 真点了东西时计数, 弃权返回 False 不算
            self.fetch(self._abs(href), "AI兜底")
            return True
        except Exception:
            return False

    def click_or_submit(self, text, step="点击"):
        """先按普通链接点; 找不到再当【表单按钮】提交。
        游戏里『进入副本/创建副本』这类动作有时是 <input value="进入副本"> 而不是 <a> 链接,
        只按链接找就会一直"未找到『进入副本』"(日志里卡的就是这一步)。"""
        if self.dg_click(text, None, step):
            return True
        return self.submit_button(text, step)

    def submit_button(self, text, step="点击"):
        """提交页面上的表单按钮: 找 value 与 text 相同的 input/button, 用其所在表单的
        action/method + 表单内所有字段发起请求(等价于在浏览器里点这个按钮)。"""
        page = self.html or ""
        tag = None
        for m in re.finditer(r"<(input|button)\b[^>]*>", page, re.I):
            v = re.search(r"value\s*=\s*[\"']([^\"']{1,20})[\"']", m.group(0))
            if v and norm_key(v.group(1)) == norm_key(text):
                tag = m
                break
        if not tag:
            return False
        head = page.rfind("<form", 0, tag.start())
        if head < 0:
            self.log(f"未找到『{text}』(页面上有同名按钮, 但不在表单里, 无法提交)")
            return False
        ftag = page[head: page.find(">", head)]
        tail = page[tag.end():]
        close = re.search(r"</form\s*>", tail, re.I)
        body = tail[: close.start()] if close else tail
        act = re.search(r"action\s*=\s*[\"']([^\"']*)[\"']", ftag)
        meth = re.search(r"method\s*=\s*[\"']?(\w+)", ftag)
        method = (meth.group(1).lower() if meth else "get")
        fields = {}
        for im in re.finditer(r"<input\b[^>]*>", ftag + body, re.I):
            n = re.search(r"name\s*=\s*[\"']([^\"']+)[\"']", im.group(0))
            if n:
                vv = re.search(r"value\s*=\s*[\"']([^\"']*)[\"']", im.group(0))
                fields[n.group(1)] = vv.group(1) if vv else ""
        url = self._abs(act.group(1)) if (act and act.group(1)) else (self.current_url or "")
        if not url:
            self.log(f"未找到『{text}』(按钮所在表单没有 action, 当前也没有页面URL)")
            return False
        self.log(f"[{step}] {text}(表单按钮{'' if method == 'get' else '/' + method})")
        if method == "post":
            self.fetch(url, data=fields)
        else:
            from urllib.parse import urlencode
            sep = "&" if "?" in url else "?"
            self.fetch(url + sep + urlencode(fields))
        return True

    # ---- 暂停门: 引擎每步循环入口调用, 暂停(true)时挂起等待, 停止(stop_flag)则跳过 ----
    def _pause_gate(self):
        while getattr(self, "paused", False) and not self.stop_flag:
            time.sleep(0.25)

    def _pause_if_requested(self, page=None):
        """两段式暂停的落地点 —— 只在「当前不在战斗中」的时刻调用: 刚打死一只怪(传结算页,
        会先点「返回游戏」再挂起), 或当前页没有「攻击」按钮。返回 False = 线程已被停止。

        旧写法只在 fight_all 里、一整批怪打完之后才看 pausing, 于是副本里点「暂停」要等
        这批怪(可能几十只)全打完才生效 —— 界面一直显示「收尾中」而脚本还在打(用户实测反馈)。"""
        if not self.pausing or self.stop_flag:
            return True
        return self.finish_pause(page)

    # ---- 血量 ----
    def handle_blood(self):
        cur, mx = parse_vitals(self.html)
        low = self.cfg.get("low_hp", 0)
        tc, tm = parse_tilibao(self.html)
        tlow = self.cfg.get("low_tili", 500000)
        # 顺序很关键: 回血是游戏自己消耗『体力宝』做的, 体力宝见底就不会回血,
        # 这时只延时(等自然回血)永远等不到 → 血量会一直卡在低位下不来。所以先处理体力宝。
        if tc is not None:
            if tlow and tc <= tlow:
                self.log(f"[体力宝] {tc}/{tm} ≤ 低线{tlow} → 主动补充")
                prev = self.current_url
                ok = self.drink_tilibao()
                self._back_after_bag(prev)
                if ok is False:
                    # 背包体力宝耗尽 → 池子再也补不回来, 血只会一路掉到死。
                    # 用户口径(2026-10-13): 这种情况【停下来报警】, 不要反复开背包空转。
                    self.stop_for_no_tilibao(tc, tm)
                return True
        else:
            # 当前页面没有『体力宝』数值(可能是非战斗/进度页等)。
            # 血量已低到回血线却读不到体力宝, 多半就是体力宝空了连数值都不显示 →
            # 去背包(物品→药品)确认一次并补齐; 带60秒冷却, 免得每只怪都翻一遍背包
            if cur is not None and low and cur < low and time.time() >= self._next_tili_probe:
                self._next_tili_probe = time.time() + 60
                self.log("血量低且本页读不到体力宝 → 去背包确认并补齐")
                prev = self.current_url
                ok = self.drink_tilibao()
                self._back_after_bag(prev)
                if ok is False:
                    self.stop_for_no_tilibao(tc, tm)
                return True
        if cur is not None and low and cur < low:
            # 血量低到回血线, 延时后靠自然回血/药水缓过来(默认8秒)
            bd = self.cfg.get("blood_low_delay", 8000) / 1000.0
            self.log(f"血量低 {cur}/{mx}<{low} 延时{bd:.0f}s回血")
            time.sleep(bd)
            return True
        return False

    def stop_for_no_tilibao(self, tc=None, tm=None):
        """背包体力宝耗尽 → 停本号 + 报警(用户口径 2026-10-13: 停下来报警, 不要空转)。

        为什么必须停: 补一次『补充』= 消耗背包1个、池子+100000。背包空了就再也补不回来,
        池子见底 → 游戏不再自动回血 → 血一路掉到死(思雨 2026-10-13 00:32 就是这样阵亡的)。
        继续重试只是反复开背包、反复挨打, 没有任何恢复可能。
        只停本号(self.stop() → running=False), 其他号照常; run() 的 finally 会收尾并把状态刷成「已停止」。"""
        if not self.running:
            return                      # 已经被停了, 不重复报警
        pool = "%s/%s" % (tc, tm) if tc is not None else "读不到"
        # 文案刻意避开 ERROR_LOG_MARKS(异常/错误/失败/!!/超时…) —— 那些词会让这行日志
        # 额外自动推一条飞书, 叠加下面的 alert 就是双推, 用户嫌吵(2026-10-13)。
        # 报警统一走 alert(), 消息里直接写清「要用户做什么」。
        self.log("背包体力宝耗尽, 池子补不回来(当前 %s), 停止本号" % pool)
        self.alert("背包体力宝耗尽, 池子无法补充(当前 %s), 血会一路掉到死; "
                   "已停止本号, 请补充体力宝后再点开始" % pool)
        self.stop()

    def _back_after_bag(self, prev):
        """翻背包补体力宝后, 把页面拉回原来那一页(和海底 ud_handle_blood 同款)。
        否则战斗循环会拿着『背包/药品』页当战斗页空刷(日志实锤: 思雨 连续4次无『攻击』
        且未打赢, 该页正文其实是『冒险世界(风吹之旅)【我的背包】』)。"""
        if not prev:
            return
        if prev == self.current_url and find_exact_anchor(self.html or "", "攻击"):
            return
        self.fetch(prev, "补完回原页")

    def _open_bag_entry(self, in_battle_ok=False):
        """确保当前页有『物品』入口: 物品/药品只在码头页有, 而买药收尾 back_to_city()
        会把页面停在『城内地图』(那页只有码头链接、没有物品) —— 直接找『物品』必然失败
        (日志实锤: 黑土/思雨 打本前补给都卡在『未找到物品』, 体力宝池一直没补上)。
        当前页找不到『物品』就先回码头页再找。返回是否找到。"""
        # 副本内正在打怪时直接放弃翻背包: 战斗页物品浮层里的『药品3』会被子串匹配误当成
        # 药品页签, 点出『药品不存在！』进而误判背包没体力宝(海底同款实锤)。等打完到任务
        # 进度页再补, 期间靠自然回血顶。只限定副本(in_dungeon), 挂机怪一刀秒不耗体力宝,
        # 挂机路径保持原样一行不动。
        #
        # 2026-10-13 修复: 上面这条「等打完再补」的保险, 在体力宝池见底时是致命的 ——
        # 池子空了游戏就不再自动回血, 血只会一路掉到死, 根本等不到「打完」。
        # 实锤: 思雨 00:29~00:32 池子 321338→0、血 28903→2558 后阵亡, 而 drink_tilibao()
        # 因为这里返回 False 静默 return(连一行日志都没有), 一次都没补上。
        # 所以补体力宝的调用方传 in_battle_ok=True 放行(那个坑由 drink_tilibao 的副本分支
        # 用精确匹配+落点校验兜住); 其他调用方(读背包/打本前补给/吃药)保持原样不放行。
        if (not in_battle_ok) and getattr(self, "in_dungeon", False) and (
                find_exact_anchor(self.html or "", "攻击") or "开始自动攻击" in (self.html or "")):
            return False
        if find_anchor(self.html or "", "物品"):
            return True
        if not find_anchor(self.html or "", "码头"):
            if find_anchor(self.html or "", "城内地图"):
                self.dg_click("城内地图", None, "回城")
        self.dg_click("码头", None, "到码头")
        return bool(find_anchor(self.html or "", "物品"))

    def drink_tilibao(self):
        """把体力宝池补满。返回 True=补过了(可能没补满), False=背包里没有体力宝可用。

        2026-10-13 修复: 传 in_battle_ok=True —— 池子见底时血只会一路掉到死,
        「等打完再补」等不到那一刻(思雨 00:32 就是这样阵亡的)。战斗中允许开背包补池子,
        补完由调用方(_back_after_bag)把页面拉回原来那一页继续打。"""
        if not self._open_bag_entry(in_battle_ok=True):
            return True   # 到不了『物品』入口: 不是「背包空了」, 按「没补成」处理, 不上报停号
        if getattr(self, "in_dungeon", False):
            # 副本内: 药品页签精确匹配+落点校验。战斗浮层的『药品3』被子串匹配误点会出
            # 『药品不存在！』并误判背包空(2026-10-12海底快照实锤同款链路)。
            # 背包激活页签服务器渲染成纯文本(不带<a>), 据此判断已停在药品页。
            ok = False
            for _ in range(3):
                if "【我的背包】" in (self.html or ""):
                    if find_exact_anchor(self.html, "药品") is None and "药品" in self.html:
                        ok = True
                        break
                    a = find_exact_anchor(self.html, "药品")
                    if a:
                        self.fetch(self._abs(a[1]), "药品")
                        if "【我的背包】" in (self.html or ""):
                            ok = True
                            break
                if not self.dg_click("物品"):
                    break
            if not ok:
                self.log("药品页签打不开: " + strip_tags(self.html or "")[:80])
                return True   # 页面问题, 不是「背包空了」, 不上报停号
        else:
            for k in ("物品", "药品"):
                if not self.dg_click(k):
                    self.log("补血路径缺失"); return True
        found = False
        for _ in range(6):
            a = find_anchor(self.html, "体力宝")
            if a:
                self.fetch(self._abs(a[1])); found = True; break
            a = find_anchor(self.html, "下一页")
            if not a:
                break
            self.fetch(self._abs(a[1]))
        if not found:
            # 背包里一个体力宝都没有 → 返回 False, 由调用方决定(停号+报警)。
            # 2026-10-13: 以前这里只是 return(None), 下一轮攻击又会重新开一次背包 ——
            # 池子补不回来、血继续掉, 就是这个循环把号送走的(思雨 00:32 实锤)。
            self.log("背包无体力宝(补不了池子)")
            return False
        # 把体力宝补到上限: 有的体力宝要先『开封』再『补充』, 两个都认;
        # 出现上限提示/两个按钮都没有了就停; 40 为防呆保险(正常几次就满)
        # 词典实锤(2026-10-10): 补充URL会话内可重放, 进一次=补一个体力宝 →
        # 第一次点到『补充』后把URL缓存, 之后直接重放 —— 页面偶发空白/链接被判废时
        # 也能继续补, 不会像旧写法那样找不到『补充』按钮就提前退出(池子没补满)。
        for _ in range(40):
            if getattr(self, "_tili_refill_url", None):
                res = self.fetch(self._tili_refill_url, "补充(重放)") or ""
                page = self.html or ""
                if any(k in page for k in ("上限", "已满", "至上限", "满了", "满仓")):
                    self.log("体力宝已补充至上限")
                    break
                # 重放返回的不是体力宝页(重登录/会话失效/结果页无"体力宝"字样等) →
                # 清缓存后 continue 回退到点击路径兜底, 不提前放弃补满
                # (点击路径自带退出保护: 补充/开封按钮都没了就 break, 不会空转)
                if "网络异常" in res or "不可跨地图" in res or "体力宝" not in res:
                    self.log("补充重放失效, 清缓存回退页面点击")
                    self._tili_refill_url = None
                    continue
            elif self.dg_click("补充", None, "补充"):
                a = find_anchor(self.html or "", "补充")
                if a and "?" in a[1]:
                    self._tili_refill_url = self._abs(a[1])   # 记下这条补充URL供后续重放
            elif not self.dg_click("开封", None, "开封"):
                break
            page = self.html or ""
            if any(k in page for k in ("上限", "已满", "至上限", "满了", "满仓")):
                self.log("体力宝已补充至上限")
                break
            if not getattr(self, "_tili_refill_url", None) \
                    and not (find_anchor(page, "补充") or find_anchor(page, "开封")):
                break
        self.dg_click("返回游戏")
        return True   # 背包有货、补充流程走完(可能补满也可能只补了一部分)

    def refresh(self, quiet=False):
        """刷新当前页: 【优先点页面上现成的『刷新』链】(那是服务器刚签发的新令牌);
        页面上没有『刷新』入口时, 才退回重取 current_url。
        直接重取 current_url 等于把一条已经用过的旧链接再发一次, 游戏的链接是一次性令牌,
        用过的会被作废 → 直接回一张『网络异常』页(日志实锤: 进本后刷新任务进度紧接网络异常)。
        注(2026-10-08 真机实测): 战斗页是例外 —— 重取 current_url 完全有效, 且会复刻上一次
        操作(=攻击)。所以 do_battle 里用它「刷新代替点攻击」; quiet=True 时不写日志(每只怪刷很多次)。"""
        a = None
        # 防刷页(战斗机)上不点任何链接(用户要求: 战斗机页只能重进遇怪URL, 不许原地重试)
        if not is_throttled(self.html or ""):
            a = find_exact_anchor(self.html or "", "刷新") or find_anchor(self.html or "", "刷新")
        if a:
            if not quiet:
                self.log(f"刷新页面[{a[0]}]")
            return self.fetch(self._abs(a[1]))
        if not quiet:
            self.log("刷新页面")
        return self.fetch(self.current_url or "")

    def try_back_from_unknown(self, allow_reset=False):
        """兜底: 页面卡住/不认识/找不到任务进度时, 先点『返回游戏』回主地图, 再刷新。
        allow_reset=True(仅副本主循环调用)时才回初始URL重来——避免打怪途中被拉出副本。"""
        snap_record(self.name, "unknown_page", self.html or "", self.current_url)
        a = find_anchor(self.html, "返回游戏")
        if a:
            self.log(f"未知页面, 点返回游戏[{a[0]}]")
            self.fetch(self._abs(a[1]))
            return True
        if allow_reset and self.login_url:
            self.log("页面卡住, 回到初始URL重新开始")
            self.current_url = self.login_url
            self.was_reset = True     # 标记: 已被重置出副本, 供主循环判断是否中止本副本
            self.fetch(self.login_url, "重置")
            return True
        self.log("未知页面无返回游戏, 刷新重试")
        self.refresh()
        return False

    # ---- 导航 ----
    def goto_dungeon(self, dg):
        name, city = dg["name"], dg["city"]
        self.log(f"前往 {name} [{dg.get('level','')}]")
        # 受伤页(被打死/坏血病致死复活后): 游戏把所有导航请求都踢回『请先治疗』, 先治疗再导航。
        if not self.check_injured():
            return
        # 船在海上(航行页/航行遭遇『海盗船』页)时先开回出发港: 这两页没有『返回游戏』可点,
        # _escape_to_map 脱不了困, 会一路空转(日志实锤: 黑土 遇『坏血病+海盗船』时走『前往副本』
        # 卡死, 整晚没进本)。_sea_recover_home 顺带把坏血病用朗姆酒解掉。
        self._sea_recover_home()
        # 脱困: 上一站(修装/重置/上一个副本)可能把人留在"战斗提醒『野怪不存在』/网络异常/
        # 正在跳转中"这类没有码头·城内地图·传送的页面上, 这时先点『返回游戏』回地图页再导航,
        # 否则下面每一步都会"未找到", 整个副本直接白跳。
        self._escape_to_map()
        # 脱困点『返回游戏』后可能正好落到受伤页 → 再判一次, 别带着受伤状态硬走导航。
        if not self.check_injured():
            return
        # 城市名只在【码头页】显示(形如"圣乔治★码头"), 城内地图页无城市名。因此先确保到达码头页, 再读当前城。
        # 判据用「城市★码头」标签, 不能只看页上有没有『码头』入口 —— 城内地图页也挂着『码头』链接,
        # 旧写法会以为已经在码头页, 直接在城内地图上读城市名(2026-10-07 黑暗神殿卡死的起点)。
        if self.dock_city() is None:
            if find_anchor(self.html, "城内地图"):
                self.dg_click("城内地图", None, "回城")
            if find_anchor(self.html, "码头"):
                self.dg_click("码头", None, "到码头")
        # 点完『城内地图/码头』页面可能被游戏顶成『你已经受伤,请先治疗』(受伤页只在导航请求之后才出现)。
        if self.bail_if_injured():
            return
        here = self.current_city()
        dock_url = self.current_url if self.dock_city() else None   # 传送失败时回码头页复核城市名用
        if here == city:
            self.log(f"已在{here}, 跳过'传送→{city}'直接进入副本流程")
        else:
            if here:
                self.log(f"当前在[{here}], 需传送到[{city}]")
            else:
                self.log("本页读不到所在城市(可能停在广播电视页), 按需传送; 页面预览: " + page_text(self.html)[:80])
            # 目标城市买不到体力宝(圣乔治) → 趁还在本城(泉州/上一站)先把打本前补给做完再传送
            if city in NO_TILI_SHOP_CITIES and getattr(self, "_supplied_dg", None) != dg["id"]:
                # [v2.9] 此刻人在泉州(商店不卖万能药) → 不补万能药。迷失森林这类圣乔治系副本
                # 消耗不了多少, 先用背包剩下的, 就算用完也带着debuff继续打(怪很弱, 无妨)。
                self.ensure_supplies(want_wanyao=False)
                self._supplied_dg = dg["id"]
                # 补给完停在城内地图, 传送要从码头起步, 先回码头页
                if self.dock_city() is None:
                    if find_anchor(self.html, "城内地图"):
                        self.dg_click("城内地图", None, "回城")
                    if find_anchor(self.html, "码头"):
                        self.dg_click("码头", None, "到码头")
            # 此刻人已在码头页(上面已确保), 码头页里没有文字正好是『码头』的链接(只有一条「★码头」,
            # 包含匹配会命中, 但那只是重复点自己, 无意义) → 与 go_home 的传送循环保持一致, 从『传送』起步。
            for k in ("传送", dg["region"], city):
                if self.stop_flag:
                    return
                self.dg_click(k)
                if self.dock_city():
                    dock_url = self.current_url     # 刚点到的就是码头页 → 记下, 传送失败时回读城市名
            # 传送页常只列出「当前地区」的城市, 点完地区偶发没刷出目标城 —— 一次没点中就整条路线崩
            # (日志实锤: 《黑暗神殿》卡在传送页找不到『扬州』, 直接跳过本副本)。没到目标城就刷新重试。
            for _try in range(3):
                if self.stop_flag or self.current_city() == city:
                    break
                if not ("请选择城市" in page_text(self.html or "")
                        or find_anchor(self.html or "", "传送")):
                    break          # 已离开传送页(例如其实已经到目的地), 不要再点
                self.log("传送后未到[%s](当前读到[%s]), 刷新传送页重试(第%d/3次)"
                         % (city, self.current_city(), _try + 1))
                self.refresh()
                if not self.dg_click(dg["region"]):
                    self.dg_click("传送")
                self.dg_click(city)
            # 传送列表里没有目标城市时, 多半是人已经在该城市 —— 游戏不会把「自己所在的城市」列进
            # 传送目的地(2026-10-07 用户实锤: 人在扬州, 所以列表里只有马六甲/长安/泉州)。
            # 回码头页读一次城市名: 确认已在目标城就跳过传送, 直接走去副本入口。
            if self.current_city() != city:
                if dock_url:
                    self.fetch(dock_url, "回码头复核")
                elif find_anchor(self.html, "码头"):
                    self.dg_click("码头")
                here_now = self.current_city()
                if here_now == city:
                    self.log(f"传送列表里没有[{city}], 确认人已经在[{city}], 跳过传送直接去打本")
                else:
                    self.log(f"传送后仍未到[{city}](当前读到[{here_now}]), 按原路线继续尝试")
        # 传送(点『传送/地区/城市』)同样会被游戏顶成受伤页 → 传完再判一次。
        if self.bail_if_injured():
            return
        # 打本前补给(所有副本): 先把体力宝池补到「无法补充」, 再确认背包体力宝≥25(不够去当地商店买)。
        # 同一个副本只做一次(修装失败重走入口路线时会再进这里, 不重复翻背包)。
        if getattr(self, "_supplied_dg", None) != dg["id"]:
            # [v2.9] 传送后已到副本所在城市: 只有扬州/玛雅潘这类有卖万能药的城市才补到目标数;
            # 圣乔治系(迷失森林)在传送前泉州那次已补过体力宝/神圣药水, 这里也不再买万能药。
            self.ensure_supplies(want_wanyao=(city in WANYAO_SHOP_CITIES))
            self._supplied_dg = dg["id"]
            # 补给要逛『码头→物品→药品→商店→商人』, 受伤时这些导航全被顶成受伤页 → 补完再判一次。
            if self.bail_if_injured():
                return
        if "sub" in dg:
            # 玛雅潘系(巴拉瓦/试炼/龙城/时空/祖拉尔)
            # ensure_supplies 可能已把人留在城内地图; 已在则不再重复点, 免得多一条"未找到"
            if not find_anchor(self.html, dg["sub"]):
                self.dg_click("城内地图", None, "城图")
            self.dg_click(dg["sub"], None, "子图")
            self.dg_click(dg["npc"], None, "NPC")
        else:
            # 直达系(迷失森林/黑暗神殿): 从码头点"副本"列表 → 城门(北城门/酆都城) 直达副本门口。不走"城内地图→城门"。
            # ensure_supplies 逛完商店会停在城内地图, 这条路要从码头起步, 先回码头页。
            if self.dock_city() is None:
                if find_anchor(self.html, "城内地图"):
                    self.dg_click("城内地图", None, "回城")
                if find_anchor(self.html, "码头"):
                    self.dg_click("码头", None, "到码头")
            self.goto_gate(dg)
        # 玛雅潘系点完NPC后落在「副本面板页」(队伍列表/创建副本/进入副本), 页上没有文字为NPC名的
        # 链接(2026-10-08 实跑帕伦克页实锤: 该页6条链接无一条叫『帕伦克』)。只认NPC链接会把到面板
        # 误判成"没到", 白触发一次 AI 兜底乱点 —— 面板页也算到门口。
        at_panel = any(k in page_text(self.html) for k in ("队伍列表", "创建副本", "进入副本"))
        if find_anchor(self.html, dg["npc"]):
            self.log(f"到达 {name} 门口(已看到NPC『{dg['npc']}』)")
        elif at_panel:
            self.log(f"到达 {name} 门口(已到副本面板)")
        else:
            self.log(f"到达 {name} 门口(未见NPC『{dg['npc']}』)")
            # 入口路线全走完还看不到NPC → 规则失手, 让 AI 从本页挑一条最像副本入口的链接
            if self._ai_assist(f"要进入副本『{name}』的门口(页面上应出现入口NPC『{dg['npc']}』), "
                               "帮我在本页挑一条最像『继续前往副本入口』的链接"):
                if find_anchor(self.html, dg["npc"]):
                    self.log(f"[AI] 兜底后已看到NPC『{dg['npc']}』")

    def goto_gate(self, dg):
        """直达系: 码头 →『副本』列表 → 城门直达副本门口。
        列表页上【不止一个『北城门』】(分属不同城市), 只按文字点容易串到别的副本,
        所以先按城市名(圣乔治/扬州)就近挑, 挑不准就逐个试, 直到落到页上有本副本NPC的那一页。"""
        # 页面上可能同时有『展开/收起副本任务进度』这类链接, 按『副本』包含匹配会先命中它
        # (日志里黑土就是这么点到『展开副本任务进度』的) —— 优先精确匹配文字为『副本』的入口。
        a = find_exact_anchor(self.html or "", "副本") or find_anchor(self.html or "", "副本")
        if a:
            self.dg_click(a[0], a[1], "副本列表")
        else:
            self.log("未找到『副本』入口")
        cands = gate_candidates(self.html, (dg["city"], dg["name"]), dg["gate"])
        if not cands:
            self.dg_click(dg["gate"], None, "直达")
            return
        if len(cands) > 1:
            self.log(f"[副本列表] 页面上有{len(cands)}处『{dg['gate']}』, 按『{dg['city']}』就近挑")
        for i, (text, href) in enumerate(cands, 1):
            if self.stop_flag:
                return
            self.log(f"[直达] {text} (第{i}/{len(cands)}处)")
            self.fetch(self._abs(href))
            if find_anchor(self.html, dg["npc"]) or dg["name"] in strip_html(self.html):
                return
            self.log(f"这处『{text}』不是{dg['name']}, 试下一处")
        self.log(f"试完{len(cands)}处『{dg['gate']}』都没到{dg['name']}门口")

    # ---- 进本 ----
    def _parse_daily_times(self):
        """解析点NPC后面板的『今日次数』。返回 (值, 型类)。
        used=今日已进次数(>=1表示打过), left=今日剩余可进次数(<=0表示打过); 未识别返回 (None,None)。"""
        clean = strip_html(self.html)
        m = re.search(r"今日\s*次数\D*?(\d+)", clean)
        if m:
            return int(m.group(1)), "used"
        m = re.search(r"剩余\s*次数\D*?(\d+)", clean)
        if m:
            return int(m.group(1)), "left"
        m = re.search(r"今日\s*可进\D*?(\d+)", clean)
        if m:
            return int(m.group(1)), "left"
        return None, None

    def _in_dungeon(self):
        """当前页是不是【副本内】页面。
        不能拿『你看到』当凭证 —— 码头/城门等室外页也有"你看到: 请选择路口", 会误判成已进入副本。
        也不能用泛化的『任务进度』: 真机确认过泉州花场这类普通地图页上本来就有『任务』字样
        (导航链接), 用泛化词判断迟早误判。这里只留副本专属文字 + 『副本倒计时』(副本内的纯文本)。"""
        h = self.html or ""
        # 过渡页(「当前队伍副本已创建成功, 正在跳转中…如果没有自动跳转, 请点击刷新」)不是副本内页。
        # 若把它认成"已进本", 就会跳过"点它的『刷新』真跳进副本"这一步, 接着拿这张过渡页上的
        # 死链接去『展开任务进度』→ 网络异常 → 主循环判"页面卡住"→ 整轮副本被重置。
        if any(k in h for k in ("正在跳转", "副本已创建成功", "点击刷新")):
            return False
        return (any(k in h for k in ("副本地图", "需击败", "副本倒计时"))
                or find_exact_anchor(h, "攻击") is not None
                or "开始自动攻击" in h)

    # 页面顶部会写「当前地图:[迷失森林]-幽灵小径」; 标签可能把括号和名字拆开, 所以先剥标签再匹配。
    _MAP_NAME_RE = re.compile(r"当前地图\s*[:：]\s*[\[【（(]?\s*([^\]】）)\n<>]{2,16})")

    def map_dungeon_name(self, page=None):
        """从页面顶部『当前地图:[XX]』里认出所在副本名, 不是副本则返回 ''。
        这是"脚本重启时人已经在副本里"的唯一可靠凭证 —— 副本内没有码头/城门这些导航入口,
        靠导航入口判断会一路"未找到"然后白跳过本副本。"""
        m = self._MAP_NAME_RE.search(page_text(self.html if page is None else page))
        if not m:
            return ""
        seg = re.sub(r"\s+", "", m.group(1))
        for d in DUNGEONS:
            if d["name"] in seg:
                return d["name"]
        return ""

    def _in_dungeon_of(self, dg):
        """当前页是不是就在 dg 这个副本里。"""
        return self.map_dungeon_name() == dg["name"]

    def probe_inside_dungeon(self, page):
        """人是不是在副本里 —— 连「遇怪URL返回『野怪不存在或已消失！』」这种情况也要认出来。
        人一旦进了副本, 遇怪URL就不会再给挂机点的战斗页, 而是给
        「【战斗提醒】野怪不存在或已消失！ 返回 返回游戏」; 点它的『返回游戏』就回到副本地图页
        (副本内点『返回游戏』不会把人传出副本)。只靠 map_dungeon_name() 看遇怪URL是认不出来的,
        于是主循环会一直"非战斗页"空转、走回挂机点也走不通。
        返回副本名; 不是副本则返回 ''。"""
        nm = self.map_dungeon_name(page)
        if nm:
            return nm
        if not any(k in (page or "") for k in ("野怪不存在", "战斗提醒")):
            return ""
        a = find_anchor(page or "", "返回游戏") or find_exact_anchor(page or "", "返回")
        if not a:
            return ""
        # 这条每秒都会走一次(遇怪URL一直给『野怪不存在』), 必须节流 ——
        # 否则日志缓冲区会被它刷满, 把别的账号的有用记录挤掉。
        self.log_throttled("probe", "本页提示『野怪不存在』, 点『%s』看看是不是人在副本里" % a[0], 30)
        self.html = self.fetch(self._abs(a[1]), "探副本") or ""
        nm = self.map_dungeon_name()
        if nm:
            self.log("探到角色正在《%s》副本内" % nm)
        return nm

    def _escape_to_map(self, tries=3, allow_in_dungeon=False):
        """页面停在【没有任何导航入口】的提示页上时(战斗提醒『野怪不存在或已消失』/网络异常/
        『正在跳转中』过渡页), 先点『返回游戏』把页面拉回真正的地图页, 再走导航 ——
        否则后面每一步都是"未找到", 一个副本都进不去。
        注意: 副本内点『返回游戏』是【不会】把人传出副本的(只回到副本地图页), 所以它只能把
        「战斗提醒/网络异常」这类副本外的提示页拉回地图页; 真要离开副本得把当前副本打完(或副本
        失败时游戏自动传送出去)。allow_in_dungeon=True 只是允许在副本内也点一次(换副本时的兜底
        尝试), 正常情况下「人还在旧副本」由打本阶段「把当前副本排到最前先打完」处理。
        返回 True 表示现在页面上已经有导航入口了。"""
        nav = ("码头", "城内地图", "传送")
        for _ in range(tries):
            if self.stop_flag:
                return False
            if any(find_anchor(self.html or "", k) for k in nav):
                return True
            # 船在海上(航行页/返航页): 这页没有导航入口, 点『返回游戏』也脱不了困 → 直接收手,
            # 交给上层 _sea_recover_home() 先把船开回泉州。
            # 2026-10-08 思雨实跑: 脱困前页面是提示页判不出海上, 点一次『返回游戏』后才露出航行页,
            # 结果被连点2次还触发AI兜底, 空耗4秒。
            if self.ud_on_voyage():
                return False
            if find_exact_anchor(self.html or "", "攻击") or "开始自动攻击" in (self.html or ""):
                return False        # 正在打怪, 别在这里动页面
            if self._in_dungeon() and not allow_in_dungeon:
                # 副本内点『返回游戏』退不出副本(只回到副本地图页), 点了也是白点, 还打断打怪节奏。
                # 真正要离开副本交给上层「把当前副本排到最前先打完」。
                return False
            a = find_anchor(self.html or "", "返回游戏") or find_exact_anchor(self.html or "", "返回")
            if not a:
                # 页面没有「返回游戏」「返回」可点(如服务器崩溃页/404) → 优先网页后退, 其次网页刷新。
                # 纯HTTP脚本无浏览器历史: 后退=重取初始URL(self.url); 刷新=重取当前URL(self.current_url)
                if self.url and self.url != (self.current_url or ""):
                    self.log("[脱困] 本页无『返回游戏/返回』, 尝试网页后退")
                    self.fetch(self.url, "网页后退")
                    if any(find_anchor(self.html or "", k) for k in nav):
                        continue
                refresh_url = self.current_url or self.url
                if refresh_url:
                    self.log("[脱困] 后退无效, 尝试网页刷新")
                    self.fetch(refresh_url, "网页刷新")
                continue
            before = self.html
            self.log(f"[脱困] 本页无导航入口, 点『{a[0]}』回地图页")
            self.fetch(self._abs(a[1]), "脱困")
            if self.html == before:
                # 点了页面没变(典型: 人就在副本里, 副本内点『返回游戏』只回到副本地图页) → 再点也一样
                self.log("[脱困] 点了『返回游戏』页面没变化, 不再重复点")
                break
        ok = any(find_anchor(self.html or "", k) for k in nav)
        if not ok:
            snap_record(self.name, "stuck", self.html or "", self.current_url)   # 3.7: 卡死页现场
            # 规则全失手(连『返回游戏』都点不动) → 让 AI 从本页挑一条最像出口的链接试试。
            # 副本内不会走到这里(上面已 return False), 所以不会干扰打怪。
            self._ai_assist("当前页没有任何『码头/城内地图/传送』导航入口, "
                            "帮我在本页挑一条最像『回到地图/主城』的链接")
            ok = any(find_anchor(self.html or "", k) for k in nav)
        return ok

    def enter_dungeon(self, first):
        self.daily_skipped = False
        npc = self.dg["npc"]
        # 修装放在"到达副本门口"之后、点NPC前, 修完会自动回到门口(页上有NPC)。
        # 「已到门口」有两种形态: 直达系页面上看得到NPC链接; 玛雅潘系 goto_dungeon 末尾已经点开了
        # NPC面板(上面是队伍列表/创建副本/今日次数, 没有NPC链接)。两种都算到了, 都要修装。
        # 连门口都没走到(卡在战斗提醒/网络异常页)时不要修 —— 那是导航失败, 修了也白修, 而且修装页
        # 的返回会把页面带到别处, 后面每个副本都跟着连锁失败。
        arrived = bool(find_anchor(self.html, npc)) or any(
            k in page_text(self.html) for k in ("队伍列表", "创建副本", "今日"))
        if arrived:
            self.repair()
        else:
            self.log(f"未到副本门口(页上既无NPC『{npc}』也无NPC面板), 跳过修装, 直接走入口路线")
        # 修装后当前页若看不到NPC(常见: 修装页的"返回"把人带去别处), 重新走一遍入口路线, 别在这里硬点。
        # 但「副本面板页」(队伍列表/创建副本/进入副本)本来就没有文字为NPC名的链接, 那是正常落点,
        # 不能当成"没到门口"再走一遍入口路线(2026-10-08 实跑帕伦克页实锤: 白跑一轮的元凶)。
        at_panel = any(k in page_text(self.html) for k in ("队伍列表", "创建副本", "进入副本"))
        if not find_anchor(self.html, npc) and not at_panel:
            self.log(f"修装后当前页没有『{npc}』, 重新走一遍入口路线")
            # 页面卡在不认识的地方(战斗提醒『野怪不存在』/网络异常/公告页)时, 上面那条路线一步都
            # 点不动, 后面每个副本都会跟着连锁失败 —— 先点『返回游戏』把页面拉回地图页;
            # 实在点不动才回初始URL重置(注意: 有些号的遇怪URL本身就返回"野怪不存在"提示页, 重置没用)。
            if not self._escape_to_map():
                if self.login_url:
                    self.log("当前页无法导航(无码头/城内地图/传送), 回初始URL重置")
                    self.fetch(self.login_url)
                    self._escape_to_map()
            self.goto_dungeon(self.dg)
        # ① 点NPC查今日次数: 1次=已打过→跳过本副本; 0次=没打过→继续
        #    玛雅潘系在 goto_dungeon 末尾已点过NPC(正停在NPC面板页), 这时页上没有NPC链接, 不再重复点
        if find_anchor(self.html, npc):
            self.dg_click(npc)
        if not any(k in page_text(self.html) for k in ("队伍列表", "创建队伍", "创建副本", "今日")):
            self.log(f"当前页既没有NPC『{npc}』也没有队伍面板, 进不了本, 跳过本副本")
            return False
        val, kind = self._parse_daily_times()
        if val is not None:
            skipped = (kind == "used" and val >= 1) or (kind == "left" and val <= 0)
            self.log(f"NPC今日次数[{kind}]={val}次 -> {'今日已打过,跳过本副本' if skipped else '未打过,继续打'}")
            if skipped:
                self.daily_skipped = True
                if find_anchor(self.html, "返回游戏"):
                    self.dg_click("返回游戏")
                return False
        else:
            clean = page_text(self.html)
            m = re.search(r".{0,20}(?:今日|次数|剩余|可进).{0,40}", clean)
            self.log("未解析到今日次数(请按实际NPC面板文字校准格式); 面板片段: "
                     + (m.group(0) if m else clean[:120]))
        # ② 队伍检查 —— 必须在【NPC面板页】上做: 门口页没有『队伍列表』入口。
        #    第一个本不管打哪个副本都要查(有旧队伍时直接点『创建副本』会失败, 根本进不去)。
        #    路线: 队伍列表 → 我的队伍 → 有队伍就退出 / 确认无队伍 → 回队伍列表页
        team_url = None
        if find_anchor(self.html, "队伍列表"):
            self.log("检查队伍状态…")
            self.dg_click("队伍列表")
            team_url = self.current_url       # 队伍列表页(『创建队伍』入口在这一页)
            if find_anchor(self.html, "我的队伍"):
                self.dg_click("我的队伍")
                quit_key = None
                for k in ("退出队伍", "离开队伍", "解散队伍"):
                    if find_anchor(self.html, k):
                        quit_key = k
                        break
                if quit_key:
                    self.dg_click(quit_key)
                    self.log(f"有旧队伍, 已{quit_key}")
                elif "当前未加入队伍" in page_text(self.html):
                    self.log("确认无队伍(当前未加入队伍!)")
                else:
                    self.log("队伍页没看到『退出队伍』也没看到『当前未加入队伍』, 继续")
            else:
                # 没有『我的队伍』入口: 多半是确实没队伍(队伍列表页只剩『创建队伍』)。
                # 把这页的链接都记下来, 万一文字不一样下次好按真实文字校准。
                self.log("队伍列表页没有『我的队伍』入口, 视为无队伍; 该页链接: " + link_texts(self.html))
        else:
            self.log("NPC面板没有『队伍列表』入口, 跳过队伍检查")
        if team_url and team_url != self.current_url:
            self.fetch(team_url)
            self.log("回到队伍列表")
        # ③ 创建队伍 → 返回游戏
        #    真机队伍列表页的入口文字就只有「创建」两个字(不是「创建队伍」), 两种都认,
        #    否则会一步都点不动, 后面「创建副本」自然也跟着失败。
        ck = find_exact_anchor(self.html, "创建") or find_anchor(self.html, "创建队伍")
        if ck:
            self.dg_click(ck[0])
        else:
            self.log("队伍列表页没找到『创建』入口, 该页链接: " + link_texts(self.html))
        self.dg_click("返回游戏")
        # ④ 再点NPC → 创建副本 → 进副本
        if find_anchor(self.html, npc):
            self.dg_click(npc)
        self.click_or_submit("创建副本")
        # 点『创建副本』后有两种返回:
        #   ① 真机实测: 直接就是【副本内】页 —— 那就立刻进下一步, 不再等;
        #   ② 有些服返回一张【过渡页】: 文字「当前队伍副本已创建成功，正在跳转中...如果没有自动
        #      跳转，请点击刷新」。这页既没有『进入副本』也没有副本内标志, 以前到这一步就直接判
        #      "进本失败"跳过本副本了。正确做法: 点它的『刷新』等它跳进副本。
        for _ in range(10):
            if self.stop_flag:
                return False
            self._pause_gate()
            # 词典实锤(2026-10-10, 采集672页中21次这两种提示页): 出现即注定进不了本,
            # 立即放弃, 不再空转剩余重试轮数、也不触发AI兜底乱点。
            if "今日进入副本次数已达到上限" in (self.html or ""):
                self.log("今日该副本次数已达上限, 放弃进本(词典实锤判据)")
                return False
            if "需要在副本队伍内" in (self.html or ""):
                self.log("提示需在副本队伍内(普通队伍不可进/组队可能已散), 放弃进本(词典实锤判据)")
                return False
            # 过渡页优先: 「当前队伍副本已创建成功, 正在跳转中…请点击刷新」必须先点它的『刷新』
            # 真跳进副本。以前先判 _in_dungeon(), 过渡页上带别的字样时会被误当成"已进本",
            # 导致跳过这一步、拿过渡页上的死链接去『展开任务进度』→ 网络异常 → 整轮副本被重置。
            if any(k in (self.html or "") for k in ("正在跳转", "副本已创建成功", "点击刷新")):
                r = find_exact_anchor(self.html, "刷新") or find_anchor(self.html, "刷新")
                if r:
                    self.log(f"副本已创建, 点『{r[0]}』跳进副本")
                    self.fetch(self._abs(r[1]))
                else:
                    self.log("副本创建后停在过渡页, 重取当前页等跳转")
                    self.refresh()
                continue
            if self._in_dungeon():
                break
            if find_anchor(self.html, "队伍列表") or find_anchor(self.html, "创建副本"):
                self.click_or_submit("创建副本")     # 还停在NPC面板 = 上一步没点成功, 再点一次
                continue
            a = find_exact_anchor(self.html, "刷新")
            if not a and ("正在跳转" in self.html or "点击刷新" in self.html):
                a = find_anchor(self.html, "刷新")
            if a:
                self.log(f"副本已创建, 点『{a[0]}』跳进副本")
                self.fetch(self._abs(a[1]))
                continue
            if find_anchor(self.html, "进入副本"):
                self.click_or_submit("进入副本")
                continue
            if find_anchor(self.html, "确定", "确认"):
                self.click_or_submit("确定", "确认创建")
                continue
            self.log("副本创建后停在过渡页, 重取当前页等跳转")
            self.refresh()
        if self._in_dungeon():
            self.log("已进入副本")
            self.in_dungeon = True     # 确认进本后才切到"副本内延时"(面板step_delay)
            # 进本第一件事: 确认副本任务进度是【展开】的。收起状态下页面看不到
            # 『需击败(N)只XX 已完成(M)』, 后面的传送/打怪全都找不到目标。
            self._ensure_mission_open()
            return True
        self.dump_page("进本失败(没看到副本内标志)")
        return False

    def _ensure_mission_open(self):
        """进本后确认任务进度已展开; 收起就点开。已展开(能解析到进度)则什么都不做。"""
        if parse_mission(self.html):
            return True
        # 还可能停在过渡页(「正在跳转中…请点击刷新」): 先点『刷新』真跳进副本,
        # 别去点『展开』(过渡页上的链接多半已作废, 点了就是一条『网络异常』)。
        if any(k in (self.html or "") for k in ("正在跳转", "副本已创建成功", "点击刷新")):
            r = find_exact_anchor(self.html, "刷新") or find_anchor(self.html, "刷新")
            if r:
                self.log(f"仍在过渡页, 点『{r[0]}』跳进副本")
                self.fetch(self._abs(r[1]))
                if parse_mission(self.html):
                    return True
        # 进本后这一页是『创建副本』的响应页, 它签发的『展开副本任务进度』令牌在服务器端多半
        # 已失效: 直接点展开必被甩回『网络异常!』页(实机日志实锤: 每次进本都刷出网络异常)。
        # 页面上自己带的『刷新』链能换到一批新令牌, 点它一次再展开, 一次就成, 不再产生网络异常。
        if find_anchor(self.html, "刷新"):
            self.log("进本后先刷新换新令牌, 再展开任务进度")
            self.refresh()
            if parse_mission(self.html):
                return True
        self.log("副本任务进度未展开, 先展开")
        ok = self._expand_mission()
        if not ok:
            # 展开失败不用慌: 打怪循环每轮都会重新解析任务进度, 到那时还会再试。
            self.log("任务进度展开失败(页面可能正在抖动), 交给打怪循环重试")
        return ok

    def dump_page(self, why):
        """进本失败时, 把当前页的【正文文本】和【全部链接文字】写进日志, 并存一份HTML备查 ——
        这样下次就能按页面上真实的文字把流程对准, 不用靠猜。"""
        self.log(f"[诊断] {why}; 页面文本: {page_text(self.html)[:180]}")
        self.log("[诊断] 页面链接: " + link_texts(self.html))
        # 有些"进入/创建"按钮不是 <a> 链接, 而是表单按钮(input/button) —— 只找<a>会永远找不到, 一并打出来
        vals = []
        for m in re.finditer(r"<(?:input|button)\b[^>]*>", self.html or "", re.I):
            v = re.search(r"value\s*=\s*[\"']([^\"']{1,20})[\"']", m.group(0))
            if v and v.group(1) not in vals:
                vals.append(v.group(1))
        if vals:
            self.log("[诊断] 表单按钮: " + " | ".join(vals[:20]))
        try:
            p = os.path.join(log_dir(), "副本调试页.html")
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.html or "")
            self.log("[诊断] 已把当前页原文存到 副本调试页.html")
        except Exception:
            pass

    # ---- 刷怪通关 ----
    def fight_all(self, first):
        if getattr(self, "entered_in_dungeon", False):
            # 人已经在这个副本里了(重启脚本/上一轮被打断) → 不导航不修装不进本, 直接开打
            self.entered_in_dungeon = False
            self.log("已在《%s》副本内, 直接开始打怪" % (self.dg or {}).get("name", ""))
            self._ensure_mission_open()
        elif not self.enter_dungeon(first):
            return False   # 今日次数已打过 → 跳过本副本
        self.reset_pick()
        self.stuck_batch = 0     # 连续「这只怪传送过去就卡住」的次数, 到 3 就放弃本副本
        # 进本直接开始(不再强制刷新——刷新往往拿到空进度页, 反而触发误收尾)。若闪退/中途退出遗留停在战斗页, 先打完当前怪。
        self.handle_blood()
        if find_exact_anchor(self.html, "攻击") or "开始自动攻击" in self.html:
            self.log("检测到正停在战斗页(闪退遗留), 先把当前怪打完再继续")
            self.do_battle()
        for cycle in range(self.cfg.get("max_cycles", 3000)):
            if self.stop_flag:
                return False
            self._pause_gate()
            self.handle_blood()
            # 循环里也可能撞上仍在进行的战斗页(如上一场误判退出): 先把当前怪打完, 再解析任务进度
            if find_exact_anchor(self.html, "攻击") and "你战胜了" not in self.html:
                self.log("检测到战斗尚未结束, 先打完再继续")
                self.do_battle()
            ms = parse_mission(self.html)
            if not ms:
                self.info_refresh()
                ms = parse_mission(self.html)
            if not ms:
                # —— 关键防护: 未解析到任务进度时, 分情况处理, 不要一解析不到就乱收尾 ——
                # 0. 「您已经受伤，请先治疗」提示页: 角色在副本里被怪打死了。这页没有攻击按钮
                #    也没有任务进度, 不处理就会一直「解析不到进度」空转。被打死时游戏已把人传回
                #    城里神父处(已不在副本内), 且该副本今日次数已耗尽(显示"已完成") → 当场治疗恢复,
                #    再按「今日已打过」收尾: 记进已打记录、不排进重试, 直接打下一个副本。
                if self.is_injured(self.html):
                    self.log("副本内检测到『受伤』提示页(角色被打死) → 中断本副本, 走治疗恢复")
                    self.recover_injured(self.html)
                    self.daily_skipped = True
                    return False
                # 1. 还在战斗页(有"攻击"按钮) → 先把这场战斗打完再谈别的
                if find_exact_anchor(self.html, "攻击"):
                    self.log("未解析任务进度, 但检测到战斗中, 先打完当前怪")
                    self.do_battle()
                    continue
                # 2. 有明确通关奖励链接 / 有"领取通关奖励"按钮 → 说明真通关了, 去领奖
                if find_anchor(self.html, "领取通关奖励", "领取副本通关奖励"):
                    self.log("未解析任务进度, 但看到领取通关奖励链接, 尝试领奖收尾")
                    self.pickup_before_claim()
                    if self.claim():
                        return True
                # 3. 其余情况: 页面未加载/还在战斗结算/未知态, 不主动领奖/退出, 继续刷新等待
                self.no_parse += 1
                if self.no_parse % 5 == 1:
                    self.log(f"[诊断] 当前页文本预览: {page_text(self.html)[:160]}")
                    self.log("当前页解析不到『需击败(N)只XX 已完成(M)』: 请确认已进入副本内, 且该页能展开/看到副本任务进度")
                self.try_back_from_unknown(allow_reset=True)
                self.log("未解析任务进度,延时重试")
                # 已被重置出副本(回到初始URL)却仍解析不到进度 → 本副本无法继续, 中止并转下一个, 避免死循环
                if self.was_reset and self.no_parse >= 3:
                    self.log("已重置出副本且多次解析不到任务进度, 放弃本副本, 转下一个")
                    return False
                time.sleep(2); continue
            self.was_reset = False
            todo = [m for m in ms if m[2] < m[1]]
            self.progress(ms)
            if not todo:
                self.pickup_before_claim()
                self.log("全部怪已完成,通关"); return True
            nm, need, done = todo[0]
            self.log(f"目标: {nm} [{done}/{need}]")
            self.goto_monster(nm, done)
            if self.kill_batch(nm, need) is False:
                # 这只怪「传送过去之后页面就不动了」: 再传一次试试, 连着几次都不行就放弃本副本。
                # 不放弃的话外层会一直「重新定位→传送→卡住」, 和旧版一样刷到天荒地老。
                self.stuck_batch += 1
                if self.stuck_batch >= 3:
                    self.log(f"{nm} 连续{self.stuck_batch}次传送后都卡住, 放弃本副本转下一个")
                    return False
                self.log(f"{nm} 这次卡住了, 重新定位再试({self.stuck_batch}/3)")
                time.sleep(2)
                continue
            self.stuck_batch = 0
            # 暂停是两段式的: 打完当前这只怪 → 点「返回游戏」→ 才真正挂起。
            # 副本里也必须能暂停, 否则点了「暂停」会一直显示「收尾中」直到整个副本打完。
            if self.pausing and not self.finish_pause():
                return False
        return False

    def progress(self, ms=None):
        """副本任务进度: 把游戏里的『已完成(M)』按怪名实时累加后报给界面。
        游戏里换一只怪后『已完成』会从 0 重新数, 直接显示就会来回跳;
        这里按怪名取见过的最大值(只增不减), 再汇总出『累计』——界面上就是一路往上加。"""
        if not ms:
            if self.ui and hasattr(self.ui, "set_progress"):
                self.ui.set_progress("")
            return
        for nm, nd, dn in ms:
            if dn > self.prog_acc.get(nm, 0):
                self.prog_acc[nm] = dn
        parts = " · ".join("%s %d/%d" % (nm, self.prog_acc.get(nm, dn), nd)
                           for nm, nd, dn in ms)
        txt = "累计击败 %d 只 · %s" % (sum(self.prog_acc.values()), parts)
        if self.ui and hasattr(self.ui, "set_progress"):
            self.ui.set_progress(txt)

    def info_refresh(self):
        for k in ("副本地图", "任务进度", "副本任务"):
            a = find_anchor(self.html, k)
            if a:
                self.log(f"刷新任务进度({k})")
                self.fetch(self._abs(a[1])); return
        self.log("本页无任务进度入口，继续重试")

    def goto_monster(self, name, done):
        href = mission_entry_link(self.html, name)
        if not href:
            # 任务进度可能被『收起』(领奖残余/误折叠), 先展开再找『已完成数字』链接
            self._expand_mission()
            href = mission_entry_link(self.html, name)
        if href:
            self.fetch(self._abs(href)); self.log(f"传送至 {name} 刷怪点"); return
        a = find_anchor(self.html, name)
        if a:
            self.fetch(self._abs(a[1])); self.log(f"兜底点怪名[{name}]传送")

    def _expand_mission(self):
        """点『展开副本任务进度』, 并且【确认真的展开了】才算成功(旧版点完就无脑 return True,
        展开失败也当成功, 后面的传送/打怪全对着一个没有进度的页面找目标)。
        游戏的每个链接都是一次性 cmd 令牌: 令牌被服务器作废时会回一张『网络异常』页,
        对着同一条死链接反复点永远不会成功 —— 所以展开后看不到进度就重取当前页换新令牌再试。"""
        for attempt in (1, 2, 3):
            hit = False
            for k in ("展开副本任务进度", "展开任务进度", "展开副本任务", "展开任务", "展开"):
                a = find_anchor(self.html, k)
                if a:
                    self.log(f"展开任务进度[{a[0]}]" + ("" if attempt == 1 else f"(第{attempt}次)"))
                    self.fetch(self._abs(a[1]))
                    hit = True
                    break
            if not hit and self.submit_button("展开"):
                self.log("展开任务进度(表单按钮)")
                hit = True
            if parse_mission(self.html):
                return True
            if not hit:
                return False          # 页面上根本没有『展开』入口, 重取也没用
            self.log("展开后仍看不到任务进度, 重取当前页换新令牌再试")
            self.refresh()
        return False

    def kill_batch(self, name, need):
        """打够 need 只 name。返回 False = 「页面一直原地不动」卡住了, 调用方必须防死循环。"""
        guard = 0
        # 「卡住」= 连着若干轮既没让任务进度数字动、也没真打上一架。只认这两样真进展:
        # 不能拿「页面地址变没变」当判据 —— 反复点『返回游戏』『刷新任务进度』会在两个页面之间
        # 来回弹, 地址每轮都在变, 反而永远判不出卡住。也不能拿整页 HTML 当指纹: 页顶有实时
        # 世界频道, 每刷一次内容都不同。(实测: 迷失森林打到毁灭之神, 三个号一起刷了 8 分钟不停)
        stuck = 0
        last_ms = None
        tried_expand = False   # 卡住时的「展开任务进度」只试一次, 免得反复展开又被当成有动作
        # 0(或负数) = 不限次数, 一直打到打够为止; 只有填了正数才当上限用。
        _mpm = int(self.cfg.get("max_per_monster", 2000) or 0)
        while not self.stop_flag and (_mpm <= 0 or guard < _mpm):
            guard += 1
            self._pause_gate()
            # 当前页没有「攻击」按钮 = 不在战斗中 → 暂停请求立即生效(与挂机主循环一致)
            if self.pausing and not find_exact_anchor(self.html or "", "攻击"):
                self._pause_if_requested()
            self.handle_blood()
            if self.was_reset:
                self.log(f"{name}: 本副本已被重置退出(回到初始URL), 结束该怪")
                return True
            ms = parse_mission(self.html)
            if not ms:
                self.info_refresh(); ms = parse_mission(self.html)
            if ms:
                self.was_reset = False
                # 每解一次进度就刷新UI, 实现"杀一只已完成+1"逐只上涨
                self.progress(ms)
            for nm, nd, dn in ms:
                if name in nm or nm in name:
                    if dn >= need:
                        self.log(f"{name} 杀够 {dn}/{need}")
                        # 2026-12-14 修复拾取遗漏: 以前打够就 return, 刚打死这只怪掉在地上的
                        # 东西还没点, 人就传送去下一只怪了 —— 这份掉落永远捡不到(收尾拾取
                        # 只扫当前所在位置, 扫不到之前刷怪点的地面)。走之前先捡干净。
                        self.pick_ground_drops()
                        return True
                    break
            # 任务进度数字动了 = 真的杀到了怪, 这是最硬的进展
            progressed = bool(ms) and tuple(ms) != last_ms
            last_ms = tuple(ms)
            links = find_links(self.html, "你看到", "请选择路口")
            if not links:
                links = find_links(self.html, "你看到", "请选择")
            acted = False
            if links:
                t, href = links[-1]
                if is_nav(t):
                    # 区间内最后一个竟然是导航按钮(页面还没刷出怪物/掉落地图), 绝不能点, 改回正常刷怪流程
                    # 2026-12-14 修复拾取遗漏: 旧逻辑只点最后一条, 最后一条是导航时, 排在它
                    # 前面的掉落链接从来不会被点 —— 传送走后就成了永久遗漏。先扫区间捡一轮。
                    if self.pick_ground_drops():
                        continue
                    self.log(f"最后链接是导航[{t}], 跳过不点, 重新定位怪物")
                    a = find_anchor(self.html, name)
                    if a:
                        self.fetch(self._abs(a[1])); acted = True
                    else:
                        self.info_refresh(); time.sleep(1)
                        href = mission_entry_link(self.html, name)
                        if href:
                            self.fetch(self._abs(href)); acted = True
                else:
                    self.log(f"点最后链接[{t}]")
                    nxt = self.fetch(self._abs(href)); acted = True
                    if "攻击" in nxt:
                        self.do_battle(); progressed = True
                        # 刚打死一只怪(现在在结算页, 不在战斗中) → 两段式暂停在这里落地
                        self._pause_if_requested(self.html)
                    elif is_drop(t):
                        # 副本里的掉落是「躺在地上、点一下才捡」的: 这一下已经把它捡走了,
                        # 得记进拾取统计(日志 + 界面金色汇总), 否则地上捡了什么日志里看不到。
                        self.record_pick(t); progressed = True
            else:
                a = find_anchor(self.html, name)
                if a:
                    self.fetch(self._abs(a[1])); acted = True
                elif find_exact_anchor(self.html, "攻击"):
                    # 打怪循环撞上战斗页(上一场怪没打完/误判退出): 先把它打完, 页面才会有怪物传送链接
                    self.log("打怪循环遇到战斗页, 先打完再继续")
                    self.do_battle(); acted = True; progressed = True
                    self._pause_if_requested(self.html)
                else:
                    self.log("无链接可点,尝试恢复")
                    if not tried_expand:
                        # 第一次卡住: 先把这一页的原文落到日志 + 副本调试页.html(服务器上跑, 看不到
                        # 界面, 只能靠日志校准), 再依次试「展开任务进度」和「同名表单按钮」——
                        # 有些进入/攻击按钮不是 <a>, 只找链接会永远找不到。
                        tried_expand = True
                        self.dump_page(f"{name}: 传送过去后既无怪可打也无处可去")
                        acted = bool(self._expand_mission())
                        if not acted:
                            acted = self.submit_button(name)
                    if not acted:
                        acted = self.try_back_from_unknown()
                    if not acted and not is_throttled(self.html or ""):
                        # 过渡页(『正在跳转中, 请点击刷新』)上既没有怪链接、也没有『返回游戏』,
                        # 只有一个『刷新』——点它才会真正落到刷怪点。防刷页上绝不能点(越点越糟)。
                        if self.submit_button("刷新"):
                            self.log("点『刷新』过渡页")
                            acted = True
                        else:
                            a = find_anchor(self.html, "刷新")
                            if a:
                                self.log(f"点『{a[0]}』过渡页")
                                self.fetch(self._abs(a[1])); acted = True
                    if not acted:
                        # 最后一招: 点『副本地图/任务进度』回副本地图页, 那里通常会重新出现怪链接
                        self.info_refresh()
                        time.sleep(2)
            if progressed:
                stuck = 0
            else:
                stuck += 1
            if stuck >= 8:
                self.log(f"{name}: 连续{stuck}轮页面没有进展(既打不上架也点不到怪), 结束该怪重新定位")
                return False
        self.log(f"{name} 远超上限,结束该怪")
        return True

    def do_battle(self):
        guard = 0
        won = False
        blank = 0     # 连续「刷新后既没『攻击』也没『你战胜了』」的次数
        hits = 0      # 本只怪一共点了几下『攻击』(打完汇总成一行, 不再每下记一行)
        last_atk = False   # 上一轮操作是不是「攻击」: 是 → 本轮可用刷新复刻; 首次必须真点一次
        # 不设攻击次数上限(用户要求): 怪 80 下打不死就永远打不死, 一直打到打赢为止。
        # 脱困保险仍然在: 页面连续4次不对(blank>=4)会退出、手动停止、打死判定 —— 不会死循环。
        while not self.stop_flag:
            self._pause_gate()
            self.handle_blood()
            # 战斗页上出现名单里的 debuff → 点一次『神圣药水』清除, 再继续攻击。
            # 不看出现在哪一段, 页面上任何位置出现就算; 一层不解(太浪费药水)。
            # 怪没死时下一轮会重新判断, 所以每出现一次就点一次。
            bad = bad_debuff(self.html)
            if bad:
                holy = find_anchor(self.html, "神圣药水")
                if holy:
                    self.log("怪状态: %s, 使用神圣药水清除debuff" % bad)
                    self.fetch(self._abs(holy[1]), "使用神圣药水")
                    last_atk = False   # 上次操作变成用药水了, 下次必须重新点一次攻击
            # [万能药] 只在打副本时用(dg_phase/in_dungeon 任一为真才判): 「你状态:(...)」
            # 出现 诅咒5~10/虚弱5~10/制裁5~10 才点一次『万能药』, 其他状态忽略。
            # 挂机时无论人物出现什么状态都不用万能药(毒蜂这类挂机怪伤害小, 别浪费药)。
            # 万能药在物品栏哪个格子无所谓 —— 按当前页面上『万能药』链接现找现点。
            if getattr(self, "dg_phase", False) or getattr(self, "in_dungeon", False):
                badw = my_bad_status(self.html)
                if badw:
                    med = find_anchor(self.html, WANYAO_NAME)
                    if med:
                        self.log("你状态: %s, 使用万能药解除负面状态" % badw)
                        self.fetch(self._abs(med[1]), "使用万能药")
                        last_atk = False   # 上次操作变成用药水了, 下次必须重新点一次攻击
                        # 用完药如果没回到战斗页, 点『返回游戏/返回』回去再继续攻击
                        if (not find_exact_anchor(self.html, "攻击")
                                and "你战胜了" not in (self.html or "")):
                            ra = find_anchor(self.html, "返回游戏") or find_exact_anchor(self.html, "返回")
                            if ra:
                                self.fetch(self._abs(ra[1]), "用药后返回")
            atk = find_exact_anchor(self.html, "攻击")
            if not atk:
                # 页面上没有『攻击』按钮要分情况:
                # - 出现『你战胜了』且已无攻击按钮(战争胜利结算)= 真把怪打死了, 怪物死亡唯一凭证, 正常退出;
                # - 否则多是点击攻击后刷新太快、攻击按钮还没返回的中间态, 刷新页面拿最新战斗页。
                #   注意:『你战胜了』若在页面残留但又还有攻击按钮, 说明仍在战斗, 不退出。
                if "你战胜了" in self.html:
                    won = True
                    break
                blank += 1
                if blank >= 4:
                    # 连着刷几次都既没『攻击』也没『你战胜了』: 这页不是战斗页, 也不是结算页
                    # (常见于: 角色被打死、掉线、被踢回地图)。把正文和链接打进日志好定位,
                    # 然后交回上层流程(上层会重新找怪/点返回游戏), 别再空刷 80 次。
                    self.log("连续%d次无『攻击』且未打赢, 该页正文: %s" % (blank, strip_tags(self.html)[:160]))
                    self.log("该页链接: " + link_texts(self.html))
                    self.mark_death(strip_tags(self.html))
                    break
                self.log("战斗页瞬态(无『攻击』), 刷新页面重试")
                self.refresh()
                last_atk = False   # 这轮刷新没拿到战斗页, 退回点击更稳
                guard += 1
                continue
            blank = 0
            if last_atk:
                # 副本内实测(2026-10-08): 重取 current_url = 游戏复刻上一次操作(攻击), 省掉找/点攻击链接。
                # 首次必须真点一次(last_atk=False 时走下面 dg_click), 之后才轮到复刻;
                # 出现结算页(无攻击按钮+『你战胜了』)会在上面 won=True 处停下, 不再复刻。
                # 注意这里不走 refresh(): 它优先点页面上的「刷新」锚点, 战斗页若带该锚点
                # 就变成普通刷新、不复刻攻击 → 只刷不攻空转。直接 fetch current_url 才稳。
                if self.fetch(self.current_url or ""):
                    hits += 1   # 只在重取成功(=攻击真发生了)时计数, 免得「攻击 x N」虚高
            else:
                if self.dg_click(atk[0], atk[1], "攻击", quiet=True):
                    hits += 1
                    last_atk = True
            fd = self.cfg.get("fight_delay", 0)
            if fd:
                time.sleep(fd / 1000.0)
            guard += 1
            if "你战胜了" in self.html and find_exact_anchor(self.html, "攻击") is None:
                won = True
                break
        if hits:
            # 每只怪只记一行: 攻击 x N。原来每点一下记一行, 实测占了日志近一半篇幅。
            self.log("[攻击] 攻击 x %d%s" % (hits, "" if won else " (未打死)"))
        if not won:
            self.log("战斗未结束(超时/被停止), 刷新重试")
            if not self.stop_flag:
                self.refresh()
            return
        if not self.dg_click("返回游戏", None, "返回"):
            # 刚打赢那一瞬页面可能还没渲染出『返回游戏』: 先试『返回』, 再刷新结算页重试几次, 最后才走通用兜底
            left = self.dg_click("返回")
            for _ in range(3):
                if left or self.stop_flag:
                    break
                self.log("未找到『返回游戏』, 刷新结算页重试")
                self.refresh()
                left = bool(self.dg_click("返回游戏", None, "返回"))
            if not left:
                self.try_back_from_unknown()
        self.dg_after_battle()

    # ---- 捡掉落 + 通关领奖 ----
    def reset_pick(self):
        self.picked.clear()
        self.summary_printed = False

    def record_pick(self, text):
        """按掉落物文字『物品名x数量/×数量』累计拾取; 无数量标记则按1个计。"""
        qty = 1
        m = re.search(r"[x×X]\s*(\d+)\s*$", text)
        name = text
        if m:
            qty = int(m.group(1))
            name = re.sub(r"[x×X]\s*\d+\s*$", "", text).strip()
        self.picked[name] = self.picked.get(name, 0) + qty
        self.dg_drops[name] = self.dg_drops.get(name, 0) + qty
        if hasattr(self, "sig_pickitem"):
            self.sig_pickitem.emit(self.name, name, qty)   # 给界面按小时统计拾取用
        agg = " ".join(f"{k}x{v}" for k, v in self.picked.items())
        # 日志只写刚捡的这一件(实时)。以前把「累计: 一长串」也塞进同一行, 捡一次刷两行字、
        # 内容还大半重复, 看不出"这一下捡到了什么"(用户反馈)。累计汇总仍在界面上那行
        # 「拾取: ...」和副本结束的「本副本拾取汇总」里。
        self.log(f"拾取掉落[{name}x{qty}]")
        if self.ui and hasattr(self.ui, "set_pick"):
            self.ui.set_pick(agg)

    def print_pick_summary(self):
        if not self.picked or self.summary_printed:
            return
        self.summary_printed = True
        agg = " ".join(f"{k}x{v}" for k, v in self.picked.items())
        self.log(f"本副本拾取汇总: {agg}")
        if self.ui and hasattr(self.ui, "set_pick"):
            self.ui.set_pick(agg)

    def pick_ground_drops(self):
        """把当前地图页『你看到...请选择』区间里的掉落物捡干净, 返回捡到的件数。
        旧逻辑只点『最后一条链接』: 最后一条若是出口/导航, 排在它前面的掉落就永远
        捡不到; 地上同时躺着龙城宝箱+龙城精英宝箱时也只捡得到一条。
        这里改为扫区间内所有链接, 命中掉落特征的逐个点掉, 直到地上没有掉落为止。"""
        picked_cnt = 0
        for _ in range(30):
            if self.stop_flag:
                break
            links = find_links(self.html, "你看到", "请选择路口")
            if not links:
                links = find_links(self.html, "你看到", "请选择")
            if not links:
                break
            cand = None
            for t, href in reversed(links):        # 从后往前, 优先捡最新刷出来的
                if is_nav(t):
                    continue
                # 这些是功能/出口入口, 即使名字里带等级(如『103级装备商店』)也绝不能点
                if any(f in t for f in ("商店", "仓库", "任务进度", "副本地图", "前往",
                                         "离开", "领取", "奖励", "修装", "上一页",
                                         "下一页", "传送", "返回游戏")):
                    continue
                if is_drop(t):
                    cand = (t, href)
                    break
            if not cand:
                break                              # 区间里已经没有明确掉落物了
            t, href = cand
            nxt = self.fetch(self._abs(href))
            if "攻击" in nxt:
                self.do_battle()                   # 保险: 误把残留怪当掉落点进去了, 打完继续捡
            else:
                self.record_pick(t)
            picked_cnt += 1
        return picked_cnt

    def pickup_before_claim(self):
        """杀完最后一只怪后的收尾拾取, 直到无怪也无掉落才停, 再领奖。
        掉落物出现在『返回游戏后到达的地图页』的『你看到...请选择路口』区间内。"""
        monster_names = {m[0] for m in parse_mission(self.html)}
        guard = 0
        drop_picked = self.pick_ground_drops()     # 先把带明确特征的掉落(宝箱/xN/等级/精魄)捡干净
        while not self.stop_flag and guard < 120:
            links = find_links(self.html, "你看到", "请选择路口")
            if not links:
                links = find_links(self.html, "你看到", "请选择")
            if not links:
                break
            # 2026-12-14 修复拾取遗漏: 旧逻辑只看最后一条链接, 最后一条是出口/导航时,
            # 排在它前面的纯名字掉落(如『龙城宝箱』)和残留怪就永远轮不到。改为从后往前
            # 找第一条「明确该点」的链接(掉落特征或任务怪残留), 找不到再退回旧行为。
            target = None
            for t, href in reversed(links):
                if is_nav(t):
                    continue
                if is_drop(t) or any(name in t or t in name for name in monster_names):
                    target = (t, href)
                    break
            if target is None:
                # 兜底维持旧行为: 最后一条不是明显功能词就点(纯名字特殊掉落)
                t, href = links[-1]
                if (is_drop(t)
                        or any(name in t or t in name for name in monster_names)
                        or not any(f in t for f
                                   in ("返回游戏", "领取", "通关奖励", "任务进度", "副本地图",
                                        "收起", "展开", "前往", "离开", "商店", "仓库", "修装",
                                        "物品", "背包", "装备", "仓库2", "下一页", "上一页"))):
                    target = (t, href)
            if target is None:
                break                              # 区间里全是导航/功能词, 收尾完成
            t, href = target
            self.log(f"收尾点击[{t}]")
            nxt = self.fetch(self._abs(href))
            if "攻击" in nxt:
                self.do_battle()
            else:
                self.record_pick(t)
                drop_picked += 1
            guard += 1
            continue
        if drop_picked == 0 and not self.stop_flag:
            self.log("无掉落 地上没有掉落物")

    def _find_back(self):
        """找『返回游戏』出副本; 若任务进度处于展开态致其不显示, 先点『收起副本任务进度』再找。"""
        a = find_anchor(self.html, "返回游戏")
        if a:
            return a
        r = find_anchor(self.html, "收起副本任务进度", "收起任务进度", "收起任务")
        if r:
            self.log(f"收起任务进度[{r[0]}]")
            self.fetch(self._abs(r[1]), "收起")
            return find_anchor(self.html, "返回游戏")
        return None

    def claim(self):
        """领奖: 用『通关奖励』关键词(兼容『领取通关奖励』/『领取副本通关奖励』)逐个点, 直到链接消失;
        只有确实看到通关奖励后才点返回游戏出副本。未看到则不动返回游戏(防没通关误出副本)。"""
        claimed = False
        for _ in range(3):
            a = find_anchor(self.html, "通关奖励")
            if not a:
                break
            self.dg_click(a[0], a[1], "领奖")
            claimed = True
        if not claimed:
            self.log("未看到通关奖励链接, 未领奖")
            return False
        a = self._find_back()
        if a:
            self.dg_click(a[0], a[1], "出副本")
        self.log("已回副本外" if a else "已领奖(未见返回游戏,未出副本)")
        return True

    # ---- 回挂机点导航 ----
    def dock_city(self):
        """码头页上的「城市★码头」标签(形如 扬州★码头) → 城市名; 读不到返回 None。
        比宽匹配可靠: 城内地图页列着「北城门 东城门…」, 宽匹配会先命中城门名(扬州卡死实锤)。"""
        m = re.search(r"(?<![\u4e00-\u9fa5])([\u4e00-\u9fa5]{2,6})[★☆·•]\s*码头",
                      strip_html(self.html or ""))
        return m.group(1) if m else None

    def current_city(self):
        """在【去标签后的纯文本】里找 城市名+码头/城内/城门…(允许中间夹★☆·空格)。
        源码里的“圣乔治★码头”因被<font>/<a>等标签打断, 在原始HTML上匹配会失败, 故先剥标签。
        优先认「城市★码头」精确标签 —— 2026-10-07 黑暗神殿卡死: 人在扬州, 页上还列着城门名,
        宽匹配读成『北城门』→ 以为不在扬州 → 反复传送去扬州(游戏不会列自己所在城市) → 白跳整晚。"""
        c = self.dock_city()
        if c:
            return c
        clean = strip_html(self.html)
        for m in re.finditer(r"([\u4e00-\u9fa5]{2,6}?)[★☆·•\s]*(?:码头|城内|东城门|西城门|北城门|南城门|花场|养牛场|郊外|平原|矿区|港口|水岸|海滨)", clean):
            return m.group(1)
        return None

    # 「在哪里」用: 城市/地点标签(如 泉州花场 / 扬州码头), 先剥标签再匹配。
    _PLACE_RE = re.compile(
        r"([\u4e00-\u9fa5]{2,4})[★☆·•\s]*"
        r"(花场|养牛场|郊外|平原|矿区|港口|水岸|海滨|码头|城内)")

    def place(self):
        """账号列表要显示的「在哪里」。带缓存: 同一页面只解析一次, 供列表高频刷新调用。
        副本内→副本城市; 押镖→押镖中; 海上→航行中; 挂机→城市+地点(如 泉州花场); 读不到→''。"""
        h = self.html or ""
        key = (self.current_url, len(h))
        if self._place_key == key:
            return self._place_val
        val = self._place_calc(h)
        self._place_key = key
        self._place_val = val
        return val

    def _place_calc(self, h):
        prev = getattr(self, "_last_place", "")
        if not h:
            return prev
        # 押镖锁定页 / 押镖比赛地图
        if is_escort_locked(h) or "押镖比赛地图" in h:
            return "押镖中"
        # 海上航行
        if any(k in h for k in ("正在起航", "航行中", "即将到达")):
            return "航行中"
        # 副本内 → 用当前目标副本的城市名。
        # 只在「打副本」阶段(dg_phase)才认这页: 挂机的遇怪战斗页上也带『攻击/开始自动攻击』,
        # 会被 _in_dungeon() 误判成副本内, 再叠加 self.dg 残留(上一轮副本的城市, 如海底本的威尼斯)
        # → 明明在泉州花场挂机, 界面却显示「威尼斯」(2026-10-08 用户实拍 + 实跑复核)。
        if self.dg_phase and self._in_dungeon():
            d = self.dg or {}
            return d.get("city") or "副本内"
        # 普通地图页 → 城市 + 地点。挂机的遇怪战斗页上没有地点信息, 记下最近一次真实地点兜底,
        # 免得战斗页占大多数时间时那栏变成空白「挂机中」来回闪(用户有强迫症, 要稳)。
        m = self._PLACE_RE.search(strip_html(h))
        if m:
            self._last_place = m.group(1) + m.group(2)
            return self._last_place
        c = self.current_city()
        if c:
            self._last_place = c
        return c or prev

    def repair(self):
        rurl = self.repair_url
        prev = self.current_url          # 修装前页面URL, 用于"后退回上一页"(等价浏览器后退一次)
        if rurl:
            self.fetch(self._abs(rurl))
            # 必须看结果, 不能一请求完就报「一键修理完成」: 修装URL里的令牌就是账号身份,
            # 万一填成别的号的URL, 这里请求的是别人的角色 —— 旧写法照样打印「完成」, 谎报成功
            # 会让「这个号不修装备」这种问题完全查不出来(实测踩过)。
            txt = strip_tags(self.html or "")
            if any(m in txt for m in REPAIR_OK_MARKS):
                self.log("修装结果: 一键修理成功")
            elif any(m in txt for m in REPAIR_NONE_MARKS):
                self.log("修装结果: 暂无可修理的装备")
            elif is_throttled(self.html or ""):
                self.log("修装URL返回防刷页, 跳过修装")
                return
            else:
                self.log("!! 修装页结果未知(修装URL可能填成了别的号的URL): " + txt[:120])
                self.log("   该页链接: " + link_texts(self.html))
        else:
            # 没配修装URL时的兜底。旧写法只点第一个命中的链接(永远是「铁匠铺」)就打印
            # 「已修理(铁匠铺)」—— 其实一点没修, 谎报成功比报错更难查; 而且它把页面带到铁匠铺后
            # 回不到副本门口, 后面的副本会连锁带崩。修装URL一打开就自动修好(实测页面文字
            # 「一键修理成功,共消耗N铜贝。」), 所以这里宁可不修也不乱点。
            self.log("未配置修装URL, 跳过修装(可在账号里保存修装URL)")
            return
        # 修完后必须回到【修装前的同一场景】(副本门口, 页上有NPC)。
        # 顺序: ①"返回游戏"; ②直接Fetch回修装前URL(等价浏览器后退, 一定回到副本门口);
        #       ③兜底: 精确匹配"返回", 且必须是真网址 —— 修装页的"返回"是 javascript:history.back(-1),
        #         直接访问会落到404; 而且"返回"用包含匹配会误点"返回登录", 所以这里必须精确匹配。
        if find_anchor(self.html, "返回游戏"):
            self.dg_click("返回游戏", None, "返回游戏"); self.log("修装完成,已返回游戏"); return
        if prev and prev != self.current_url:
            self.fetch(prev); self.log("修装完成,无返回游戏,已回到修装前位置(副本门口)"); return
        if prev:
            self.log("修装完成,当前页就是修装前位置"); return
        a = find_exact_anchor(self.html, "返回")
        if a and not str(a[1]).lower().startswith(("javascript:", "mailto:", "#")):
            self.dg_click("返回", a[1], "返回"); self.log("修装完成,已点返回"); return
        self.log("修装完成,但无法回到副本门口")

    # ---- 进本前补给检查: 读背包并补齐 体力宝(>=25) / 神圣药水(>=1000) / 万能药(>=300, 限有卖的城市) ----
    def read_bag_quantities(self, names=("体力宝", "神圣药水", "万能药")):
        """点 物品->药品, 遍历药品栏所有页面, 统计指定物品的持有数量。
        读完自动退回入口页(码头/城内地图), 避免停在背包装断后续导航。
        返回 {物品名: 数量或None}; 未进入背包或读不到返回 {}。"""
        self._open_bag_entry()
        save = self.current_url
        if not self.dg_click("物品"):
            self.log("无[物品]入口,无法读背包"); return {}
        if not self.dg_click("药品"):
            self.log("无[药品]入口,无法读药品栏")
            self.fetch(save, "退回入口"); return {}
        seen = {}
        for _ in range(20):
            clean = re.sub(r"\s+", " ", strip_html(self.html))
            for nm in names:
                i = clean.find(nm)
                if i >= 0:
                    seg = clean[i + len(nm):]
                    head = seg[:24]
                    # 优先取紧跟在物品名后的『xN』或纯数字, 避免抓到说明文字里的无关数字
                    m = (re.search(r"^\s*[x×X]\s*(\d+)", head)
                         or re.search(r"^\s*(\d+)", head)
                         or re.search(r"[x×X]\s*(\d+)", seg))
                    if m:
                        seen[nm] = int(m.group(1))
            nxt = find_anchor(self.html, "下一页")
            if not nxt:
                break
            self.log("药品栏翻页继续查找")
            self.fetch(self._abs(nxt[1]), "下一页")
        self.fetch(save, "退回入口")   # 退出背包, 回到码头/城内地图
        return seen

    def buy_item_at_store(self, item, deficit, stop_on_limit):
        """在『购买药品』列表页对某物品进购买页购买 deficit 份。
        词典实锤(2026-10-10): 购买URL(明文cmd=npc)会话内可重放, 进一次=执行一次购买;
        服务端按"人当前所在商店"解析(nid不绑城市) → 循环里不再每轮重读购买页;
        buysum数量参数可一次买N个 → 先一次买足, 被拒再降级逐个买(原来买25个要50个请求, 现在1-2个)。
        stop_on_limit 参数保留兼容旧调用, 行为已统一为"一次买足+上限即停"。
        新停止判据(词典实锤): 「该城市没有体力宝出售!」=当前商店不卖此物品;
        「不可跨地图使用该功能!」=人不在商店页面 —— 都立即停, 防空转。"""
        from urllib.parse import urlencode
        a = find_anchor(self.html, item)
        if not a:
            self.log(f"商店无[{item}],跳过"); return
        self.fetch(self._abs(a[1]), "进购买页")
        Q = self.current_url
        fields = parse_buy_form(self.html)
        if not fields:
            self.log(f"未解析到购买表单,停止补[{item}]"); return
        fields.pop("buysum", None)
        # 购买URL模板: 表单字段(sid/lx/ypid等)会话内固定, 只变 buysum → 可直接重放
        base = Q.split("?")[0] + "?" + urlencode(fields) + "&buysum="
        bought = 0
        tries = 0
        while not self.stop_flag and bought < deficit and tries < 45:
            tries += 1
            want = (deficit - bought) if tries == 1 else 1   # 第1次一次买足, 被拒后降级逐个
            if want <= 0:
                break
            res = self.fetch(base + str(want), "购买") or ""
            if any(k in res for k in ("携带数量达到限制", "购买上限", "已经到上限")):
                self.log(f"{item}已到上限,停止补"); break
            if "没有体力宝出售" in res or "该城市没有" in res:
                self.log(f"当前城市商店不卖[{item}], 停止购买(词典实锤判据)"); break
            if "不可跨地图" in res:
                self.log(f"购买[{item}]被拒: 不可跨地图(人不在商店), 停止"); break
            if "不足" in res or "失败" in res or "认证异常" in res or "错误" in res:
                t = strip_html(res).replace("\n", " ")
                self.log(f"购买异常[{item}]: {t[-50:]}")
                if tries == 1 and deficit - bought > 1:
                    continue          # 一次买足被拒 → 降级逐个再试一轮
                break
            bought += want
            self.log(f"{item}+{want}(本轮{bought})")
        # 回到购买药品列表页, 便于接续购买其它物品(『返回游戏』优先, 它是核心返回机制)
        if not find_anchor(self.html, "购买药品"):
            for k in ("返回游戏", "返回"):
                if self.dg_click(k, None, k):
                    break

    def ensure_supplies(self, want_wanyao=True):
        """打本前补给(所有副本, 不再只在玛雅潘): 到本副本所在城市后,
        ① 背包体力宝不足 supply_tili(默认25)先买够(补池子要消耗背包, 得先有货);
        ② 开封/补充把体力宝池补到「无法补充」为止(回血靠它, 补满才不会进本后被打死);
        ③ 补池子消耗掉多少就再买回多少, 最终 = 池子满 + 背包25;
        ④ 神圣药水补到 supply_holy(默认1000);
        ⑤ 万能药补到 supply_wanyao(默认300; 只在副本战斗时用)—— 仅当 want_wanyao=True,
           且调用方确认当前城市有卖(扬州/玛雅潘); 泉州传送前补给、海底出航前补给都传 False,
           因为泉州商店不卖万能药, 白跑一趟商店还会刷「没有出售」日志。
        圣乔治/扬州等城市若没有『商店→商人』链路, 只补池子、跳过购买, 不影响打本。
        收尾一律回城内地图(回副本门口交给外层 goto_dungeon 继续)。"""
        if not int(self.cfg.get("buy_tilibao", 25) or 0):
            self.log("已关闭打本前补给(buy_tilibao=0)"); return
        t_target = int(self.cfg.get("supply_tili", 25) or 0)
        h_target = int(self.cfg.get("supply_holy", 1000) or 0)
        w_target = int(self.cfg.get("supply_wanyao", 300) or 0)
        q = self.read_bag_quantities()
        tili, holy, wanyao = q.get("体力宝"), q.get("神圣药水"), q.get("万能药")
        self.log("打本前补给: 背包 体力宝=%s 神圣药水=%s 万能药=%s"
                 % (tili if tili is not None else "未读到",
                    holy if holy is not None else "未读到",
                    wanyao if wanyao is not None else "未读到"))
        if tili is None and holy is None and wanyao is None:
            self.log("数量都未读到, 跳过补给(请确认物品-药品栏格式)"); return

        def buy_trip(item, count, stop_on_limit):
            """去商店买一次, 买完回城内地图; 到不了商店返回 False(只补池子、不买)。"""
            if not self.goto_buy_drugs():
                self.log("打本前补给: 到不了『购买药品』, 跳过补[%s]" % item)
                return False
            self.buy_item_at_store(item, count, stop_on_limit=stop_on_limit)
            self.back_to_city()
            return True

        if t_target > 0 and (tili or 0) < t_target:
            # 背包里一个体力宝都没有时, 药品栏压根不显示这一项 → 读出来是 None。
            # 这里必须把 None 当 0 处理, 否则「未读到就跳过购买」→ 永远补不上体力宝,
            # 进本后血量低没法回血, 会一路掉血被打死(日志实锤: 思雨 背包无体力宝, 29668→20164)。
            self.log("体力宝x%s < 目标%d → 先买够"
                     % (tili if tili is not None else "未读到(按0算)", t_target))
            buy_trip("体力宝", t_target - (tili or 0), True)
        if holy is not None and h_target > 0 and holy < h_target:
            self.log("神圣药水x%d < 目标%d → 买够" % (holy, h_target))
            buy_trip("神圣药水", h_target - holy, False)
        if want_wanyao and w_target > 0 and (wanyao or 0) < w_target:
            # 万能药没摆上药品栏(消耗光)时读出来是 None → 按 0 算照样去买(同体力宝的处理)。
            # 只有 want_wanyao=True(确认当前城市有卖)才走到这里; 泉州/圣乔治传 False 直接跳过。
            self.log("万能药x%s < 目标%d → 买够"
                     % (wanyao if wanyao is not None else "未读到(按0算)", w_target))
            buy_trip("万能药", w_target - (wanyao or 0), False)
        elif not want_wanyao:
            self.log("本城不卖万能药(如泉州), 跳过补给, 用背包存货")
        # 补池子: 开封/补充到「无法补充」为止, 会消耗背包里的体力宝
        self.log("打本前补给: 开封/补充, 把体力宝池补到无法补充")
        self.drink_tilibao()
        # 补池子消耗掉多少就买回多少, 最终背包仍留 t_target 个
        if t_target > 0:
            t2 = self.read_bag_quantities(("体力宝",)).get("体力宝")
            if (t2 or 0) < t_target:
                self.log("补池子后背包体力宝x%s < 目标%d → 买回"
                         % (t2 if t2 is not None else "未读到(按0算)", t_target))
                buy_trip("体力宝", t_target - (t2 or 0), True)
            else:
                self.log("补池子后背包仍有x%d, 无需回补" % t2)
        self.back_to_city()          # 收尾: 回城内地图, 外层 goto_dungeon 接着走
        self.log("打本前补给完成")

    # ---- 主流程 ----

    # ============================================================
    # 以下是合并时新写的胶水代码: 打本调度 / 自动组队 / 统计 / 界面钩子
    # (上面那些方法是从「副本挂机.pyw」原样搬过来的引擎, 这里负责把它接到挂机线程上)
    # ============================================================
    @property
    def stop_flag(self):
        """引擎里到处用 stop_flag 判断"是否被停止"。这里直接映射挂机线程的 running,
        只维护一个停止标志, 免得点「停止」后副本流程还在自顾自跑。"""
        return not getattr(self, "running", False)

    def dg_init_state(self):
        """副本引擎需要的全部状态(原 DungeonBot.__init__ 的内容)。run() 开头调用一次。"""
        self.reqs = 0
        self.current_url = ""
        self.html = ""
        # 2026-10-13: 清掉上一个副本/上一轮留下的『补充体力宝』URL缓存。
        # 这条URL是会话内的重放令牌, 换副本后多半已作废; 不清的话补充循环会一直重放它,
        # 返回页只要含「体力宝」三个字就不会被判失效 → 空转满 40 次。
        self._tili_refill_url = None
        self.login_url = self.url       # 页面卡住时的重置URL: 用本账号自己的遇怪URL, 不会串到别的号
        self.was_reset = False
        self.no_parse = 0
        self.in_dungeon = False
        self.dg_phase = False           # True = 正处于「打副本」阶段(界面据此显示副本数据, 与暂停无关)
        self.entered_in_dungeon = False   # True = 这一轮不用走导航/修装/进本, 人本来就在副本里
        self.force_dungeon = False      # [v2.8] True = 人此刻物理上就在副本里, 必须打完(绕过打本时间闸门)
        self.dg = None
        self._place_key = None          # place() 缓存键(current_url + 页面长度)
        self._place_val = ""            # place() 缓存值(账号列表显示「在哪里」)
        self.daily_skipped = False
        self._supplied_dg = None        # 已做过「打本前补给」的副本id(同一副本不重复翻背包)
        self._scurvy_cool = 0           # 坏血病处理冷却时间戳(航行页文案残留时别重复喝朗姆酒)
        self.picked = {}
        self.summary_printed = False
        self.prog_acc = {}          # 任务进度累加: {怪名: 见过的最大已完成数}
        self.ui = self              # 引擎用 self.ui.set_xxx 回报界面 → 直接指回自己
        self.dg_kills = 0
        self.dg_drops = {}
        self.want_dungeon_now = False
        self.dg_retry_at = 0
        self.pending_team_check = bool(self.team_auto)
        st = dg_state_get(self.name)
        self.dg_run_date = st.get("last_run", "") or ""
        self.dg_tries = int(st.get("tries", 0) or 0)
        self._last_due_log = ""

    # ---- 引擎回报界面用的钩子(引擎里写的是 self.ui.set_pick / set_progress) ----
    def set_pick(self, t):
        self.sig_pick.emit(self.name, t)

    def set_progress(self, t):
        self.sig_progress.emit(self.name, t)

    def dg_after_battle(self):
        """副本里打赢一只怪: 计数 + 记一条和挂机同样格式的日志。
        掉落物在副本里是「地上要点才捡」的, 统一由拾取流程(record_pick)统计, 这里不重复计。"""
        self.dg_kills += 1
        nm = (self.dg or {}).get("name", "")
        drops = parse_drops(self.html or "")
        self.sig_dgkill.emit(self.name, nm, drops, parse_exp(self.html or ""))
        txt = " ".join("%sx%d" % (k, v) for k, v in (drops or {}).items())
        if txt:
            self.log("副本第%d只 %s 掉落: %s" % (self.dg_kills, nm, txt))
        else:
            self.log("副本第%d只 %s" % (self.dg_kills, nm))

    def dg_pick_text(self):
        """单行汇总(给日志用): 「龙鳞x3 觉醒石x1」。

        2026-10-15: 原来飞书也用这个方法 → 所有掉落挤成一行, 用户反馈
        「一大堆信息挤在一起, 看着很乱」。飞书改用 dg_pick_lines()(每行一件)。
        本方法保留原样给日志行, 日志是单行显示、不能换行。"""
        return " ".join("%sx%d" % (k, v) for k, v in self.dg_drops.items()) or "无"

    def dg_pick_lines(self):
        """多行掉落(给飞书用): 每行「物品 x 数量」, 按数量从多到少排。

        用户 2026-10-15 要求: 「正常来说应该每一行一个掉落物*数量」。
        排序理由: 值钱的/掉得多的排前面, 一眼看到重点。
        数量相同时按名称排, 保证输出稳定(不然两次推送顺序不一样, 看着像数据变了)。"""
        if not self.dg_drops:
            return "无掉落"
        items = sorted(self.dg_drops.items(), key=lambda kv: (-kv[1], kv[0]))
        return "\n".join("  · %s × %d" % (k, v) for k, v in items)

    def dg_fail_note(self, name):
        """某个副本没打成时, 把当时的页面现场记进日志。
        2026-09-28 那轮有 5 个副本没打通, 但日志被裁到最近 1500 行后现场全没了, 只能靠猜 ——
        以后照着这三行就能看出是卡在导航、被限流, 还是人根本没出上一个副本。"""
        h = self.html or ""
        tags = []
        if not h:
            tags.append("页面为空")
        if is_throttled(h):
            tags.append("防刷页")
        if "网络异常" in h:
            tags.append("网络异常页")
        if "野怪不存在" in h:
            tags.append("战斗提醒页")
        if find_exact_anchor(h, "攻击") or "开始自动攻击" in h:
            tags.append("还在战斗页")
        if any(k in h for k in ("副本地图", "需击败", "副本倒计时")):
            tags.append("人在副本内")
        if not any(find_anchor(h, k) for k in ("码头", "城内地图", "传送")):
            tags.append("页上没有导航入口")
        self.log("  《%s》失败现场: %s" % (name, "/".join(tags) or "普通地图页"))
        self.log("  本页链接: " + link_texts(h, 15))
        self.log("  本页正文: " + strip_tags(h)[:150])
        snap_record(self.name, "dg_fail", h, self.current_url, name,
                    {"tags": tags, "links": link_texts(h, 15)})

    # ---------------- 每日打本调度 ----------------
    def now_hm(self):
        return time.strftime("%H:%M")

    def dg_today(self):
        return time.strftime("%Y-%m-%d")

    def dg_unfinished(self):
        """今天勾选的副本里还没打通的(按勾选顺序)。
        「打没打通」只认 副本已打记录.json, 不看本轮跑没跑过 —— 一轮里成功一两个就
        把剩下的算作「今天打过了」正是用户看到「副本 2/7 却在刷怪」的原因。"""
        done = set(load_done(self.name))
        return [x for x in self.dungeons if x not in done]

    def dungeon_due(self):
        """现在该不该去打副本。
        - 没勾「打副本」或一个副本都没选 → 不打
        - [v2.8] 打本时间闸门是硬条件, 放在最前面: 没到 dungeon_at 一律先挂机。
          want_dungeon_now(启动补打/刚勾选/治完补打)和今日重试都不能绕过它 —— 以前它排在
          时间判断之前, 导致设了 20:00 却在凌晨启动就把当天副本全打了。
          唯一例外 force_dungeon: 人此刻物理上就在副本里, 不打完会把人卡在副本, 放行。
        - 今天这一轮还没跑过 → 到点(默认 00:00)就打
        - 今天跑过了 → 只要还有勾选的副本没打通, 就接着重试(间隔 10 分钟, 最多 3 次);
          全打通了、或重试次数用完 → 不打"""
        if not self.dungeon_on or not self.dungeons:
            return False
        # [v2.8] 打本时间硬闸门: 没到点一律不打(force_dungeon=人已在副本里, 唯一放行例外)。
        if self.now_hm() < self.dungeon_at and not self.force_dungeon:
            hm = self.now_hm()
            if hm != self._last_due_log:
                self._last_due_log = hm
                self.log("今天还没到打本时间(%s), 先挂机" % self.dungeon_at)
            return False
        if self.want_dungeon_now:
            return True
        # 跨过 0 点算新的一天: 重试次数必须从 0 重新开始。以前 tries 从 副本调度.json 读出来之后
        # 再也不归零, 累计到 3 以后, 第二天(以及以后每一天)的 10 分钟自动重试就永久失效了。
        if self.dg_run_date and self.dg_run_date != self.dg_today():
            self.dg_tries = 0
            self.dg_retry_at = 0
            dg_state_set(self.name, tries=0)
        if self.dg_run_date == self.dg_today():
            # 今天已经跑过一轮。以前这里一律「不打」, 于是只要一轮里成功过一两个副本, 剩下的
            # 就得等第二天 —— 用户看到的就是「副本 2/7 却在刷毒蜂」, 而且全部停止再开始也不打。
            # 现在改成: 还有没打通的副本就接着重试(和「一个都没成功」同样的 10 分钟/3 次上限)。
            left = self.dg_unfinished()
            if not left:
                return False
            if self.dg_tries >= 3:
                self.log_throttled("dggiveup", "还有%d个副本没打完(%s), 但今天已重试满3次, 今天不再重试"
                                   % (len(left), "、".join(left)), every=86400)
                return False
            if self.dg_retry_at and time.time() < self.dg_retry_at:
                self.log_throttled("dgwait", "还有%d个副本没打完(%s), 等%d秒后自动重试(第%d/3次)"
                                   % (len(left), "、".join(left),
                                      int(self.dg_retry_at - time.time()) + 1, self.dg_tries + 1),
                                   every=120)
                return False
            return True
        # [v2.8] 原来的时间判断已挪到函数开头当硬闸门, 这里不用再判一次。
        return True

    def dg_stat_text(self):
        if not self.dungeon_on:
            return "副本 关闭"
        # 正在打本轮 → 显示「今日已完成数 + 本轮排到第几个待打的」(打第1个就是 1/7)。
        # dg_pos 在 _do_dungeon_phase 里按「跳过的已打副本不占号」算好, 所以中途重启脚本
        # 接着打时显示的是真实进度(今日已打完3个 → 接着打第4个显示 4/7), 不会退回 1/7。
        # 不能再用 load_done 的今日累计: 今天已经打过一轮时, 记录里 7 个全算完成,
        # 一开打就显示 7/7 而且全程不变(用户反馈的问题)。
        if self.dg_total and self.running:
            return "副本 %d/%d" % (min(self.dg_pos, self.dg_total), self.dg_total)
        done = set(load_done(self.name)) & set(self.dungeons)
        return "副本 %d/%d" % (len(done), len(self.dungeons))

    # ---------------- 押镖阶段 ----------------
    def escort_left(self, page):
        """读押镖地图上的读秒: 「距离本次完成押镖任务剩余:300秒」→ 300。读不到返回 None。"""
        m = ESCORT_LEFT_RE.search(page or "")
        return int(m.group(1)) if m else None

    def escort_due(self):
        """现在该不该去押镖。
        - 没勾「押镖」→ 不押
        - 不在开放时段(10:00-23:30) → 不押(这个时段是游戏押镖页自己写的)
        - 今天镖旗不足已放弃 / 今天已押满30趟 → 不押
        - 上一趟押镖失败后有一段冷却, 免得一直空转"""
        if not self.escort_on or not self.running:
            return False
        if self.escort_try_at and time.time() < self.escort_try_at:
            return False
        hm = self.now_hm()
        if hm < ESCORT_OPEN or hm > ESCORT_CLOSE:
            return False
        st = escort_day(self.name)
        if st["giveup"] or st["count"] >= ESCORT_MAX_PER_DAY:
            return False
        return True

    def do_escort_phase(self, page):
        """押镖阶段的外壳: 和打副本一样, 立起/放下「当前在押镖」的标记,
        结束后把状态文字刷回挂机(否则界面会一直停在「押镖」)。"""
        self.escort_phase = True
        try:
            return self._do_escort_phase(page)
        finally:
            self.escort_phase = False
            if self.running:
                self.sig_status.emit(self.name, "运行中")

    def _do_escort_phase(self, page):
        """一趟押镖: 走到押镖页 → 申请 → 刷新 → 领取镖车 → 进入押镖地图 →
        等读秒 → 领取押镖奖励×2 → 返回游戏。返回 False 表示线程已被停止。"""
        st = escort_day(self.name)
        self.sig_status.emit(self.name, "押镖")
        self.sig_action.emit(self.name, "押镖")
        self.log("=== 开始押镖 (今日第%d/%d趟) ===" % (st["count"] + 1, ESCORT_MAX_PER_DAY))
        page = self._escort_enter(page)
        if not self.running:
            return False
        if not page:
            self.log("没走到押镖页(可能不在开放时段/页面没变), 5分钟后再试")
            self.escort_try_at = time.time() + 300
            return True

        # ① 申请押镖
        a = find_anchor(page, *ESCORT_APPLY_KEYS)
        if not a:
            self.log("押镖页上没找到『申请押镖』, 5分钟后再试")
            self.escort_try_at = time.time() + 300
            return True
        page = self.fetch(self._abs(a[1]), "申请押镖") or page

        # ② 没有镖旗 → 当天放弃(用户要求: 提示不足就直接放弃, 别再试)
        if ESCORT_FLAG_LACK in (page or ""):
            self.log("龙门镖旗数量不足, 今天不再押镖")
            escort_set(self.name, giveup=True)
            # 2026-10-08 用户定 A: 不再点『结束押镖』。实测该链接返回『网络异常』,
            # 白等 3 次重取才放过(日志实锤), 直接收尾返回即可。
            self._escort_back_to_farm(page)
            return True

        # ③ 刷新 → 领取镖车
        a = find_anchor(page, *ESCORT_REFRESH_KEYS)
        if a:
            page = self.fetch(self._abs(a[1]), "刷新") or page
        a = find_anchor(page, *ESCORT_CAR_KEYS)
        if not a:
            self.log("没看到『领取镖车』, 这趟先不押, 5分钟后再试")
            self.escort_try_at = time.time() + 300
            self._escort_back_to_farm(page)
            return True
        page = self.fetch(self._abs(a[1]), "领取镖车") or page

        # ④ 进入押镖地图
        a = find_anchor(page, *ESCORT_MAP_KEYS)
        if not a:
            self.log("没看到『进入押镖地图』, 这趟先不押, 5分钟后再试")
            self.escort_try_at = time.time() + 300
            self._escort_back_to_farm(page)
            return True
        page = self.fetch(self._abs(a[1]), "进入押镖地图") or page

        # ⑤ 押镖地图: 每5秒刷新, 等读秒走完
        if not self.running:
            return False
        page = self._escort_wait_done(page)
        if not self.running:
            return False

        # ⑥ 领取押镖奖励(用户实测: 要点两次) → 返回游戏
        self._escort_claim(page)

        # ⑦ 记一趟
        escort_set(self.name, count=st["count"] + 1)
        self.log("=== 押镖第%d趟完成 (今日 %d/%d) ===" % (
            st["count"] + 1, st["count"] + 1, ESCORT_MAX_PER_DAY))
        self.sig_action.emit(self.name, "押镖完成, 回挂机点")
        return True

    def _escort_enter(self, page):
        """从挂机战斗页走到押镖页。
        用户实测: 遇怪URL进去要先把怪打死、出结算页, 才能在结算页点『返回游戏』回主页面,
        主页面那一排导航里才有『押镖』。所以这里先收尾当前这只怪, 再逐级点进去。"""
        if find_anchor(page or "", *ESCORT_APPLY_KEYS):
            return page or ""                    # 已经在押镖页了(重启脚本时可能出现)
        if not page:
            page = self.get(self.url) or ""
        # ① 把手上的怪打完, 拿到结算页
        hit = 0
        while self.running and not is_result(page) and hit < self.max_hits:
            if is_throttled(page or ""):
                self.log("押镖前遇到防刷页, 稍后再去押镖")
                return ""
            href = find_attack(page)
            if not href:
                break
            hit += 1
            page = self.get(resolve(href)) or ""
            if self.gap:
                self.nap(self.gap)
        if not self.running:
            return ""
        # ② 结算页 → 返回游戏 → 主页面
        if is_result(page):
            self.report_kill(page)               # 这只怪照常算挂机击杀
            a = find_anchor(page, "返回游戏")
            if a:
                page = self.fetch(self._abs(a[1]), "返回游戏") or page
        # ③ 主页面找『押镖』; 找不到就再点一次返回游戏兜底
        a = find_anchor(page, *ESCORT_ENTRY_KEYS)
        if not a:
            a2 = find_anchor(page, "返回游戏") or find_anchor(page, "返回")
            if a2:
                page = self.fetch(self._abs(a2[1]), "返回游戏") or page
                a = find_anchor(page, *ESCORT_ENTRY_KEYS)
        if not a:
            return ""
        self.log("进入押镖")
        return self.fetch(self._abs(a[1]), "押镖页") or ""

    def _escort_refresh(self, page):
        """在押镖地图上点一次『刷新』(没有刷新链接就重取当前URL), 返回新页面。"""
        a = find_anchor(page, *ESCORT_REFRESH_KEYS)
        url = self._abs(a[1]) if a else (self.current_url or self.url)
        return self.fetch(url, "押镖刷新") or page

    def _escort_wait_reward(self, page):
        """读秒结束后继续每秒刷新, 等『领取押镖奖励』出现。
        实测(2026-09-27): 读秒读到 1 秒时页面上还没有领奖入口, 服务器要再过一下才结算出
        「恭喜，您已完成押镖任务 + 领取押镖奖励」。最多等 15 秒, 到点还没有就原样返回。"""
        for _ in range(15):
            if not self.running:
                return page
            if find_anchor(page, *ESCORT_REWARD_KEYS):
                return page
            self.nap(ESCORT_REFRESH_GAP)
            if not self.running:
                return page
            page = self._escort_refresh(page)
        return page

    def _escort_wait_done(self, page):
        """押镖地图里每秒刷新一次, 等『剩余N秒』读到 0(或读秒消失 = 已结束)。
        每秒的读秒都写一条日志, 方便对着日志看读秒在走。
        读秒结束后不能马上领奖(那会儿领奖入口还没出来), 要接着等服务器结算。"""
        for i in range(3000):                    # 保险上限: 1秒×3000 ≈ 50分钟
            if not self.running:
                return page
            left = self.escort_left(page)
            if left is not None:
                self.sig_action.emit(self.name, "押镖读秒 %d" % left)
                # 每秒一条太刷屏: 只在剩余秒数整30时记一条(30/60/90...), 状态栏照常每秒更新
                if left % 30 == 0:
                    self.log("押镖读秒剩余 %d 秒" % left)
                if left <= 1:
                    self.log("押镖读秒结束, 等服务器结算出领奖入口")
                    return self._escort_wait_reward(page)
            elif i >= 2:
                # 连着几页都读不到读秒 → 镖已结算/页面变了, 一样等领奖入口出来
                self.log("押镖读秒已消失, 等服务器结算出领奖入口")
                return self._escort_wait_reward(page)
            self.nap(ESCORT_REFRESH_GAP)
            if not self.running:
                return page
            page = self._escort_refresh(page)
        return page

    def _escort_claim(self, page):
        """读秒结束后: 点『领取押镖奖励』两次 → 『返回游戏』。
        只认『领取押镖奖励』: 押镖地图上那个『奖励』链接和『帮助』是同一个href(实测),
        拿它当兜底会点错到帮助页, 所以不做兜底。"""
        for k in (1, 2):
            a = find_anchor(page, *ESCORT_REWARD_KEYS)
            if not a:
                if k == 1:
                    self.log("读秒结束但没看到『领取押镖奖励』入口")
                break
            page = self.fetch(self._abs(a[1]), "领取押镖奖励(%d/2)" % k) or page
        a = find_anchor(page, "返回游戏")
        if a:
            page = self.fetch(self._abs(a[1]), "返回游戏") or page
        self.html = page or ""

    def _escort_back_to_farm(self, page):
        """这趟没押成 → 直接清页面收尾, 交给挂机主循环继续打怪。
        2026-10-08 思雨实跑: 押镖页上那条『返回游戏』是一次性令牌, 点了必报网络异常
        (日志实锤: 连续3次, 白等4秒)。这里本就不硬走导航, 主循环重进遇怪URL就能接着挂机,
        所以不再点任何链接, 只把页面清空。"""
        self.html = ""

    # ---------------- 军团委任刷分阶段 ----------------
    def _commission_score(self, page):
        """读战场页的委任积分: 「[军团委任]积分排名:第1名(320积分)」→ 320。读不到返回 None。"""
        m = COMMISSION_SCORE_RE.search(page or "")
        return int(m.group(1)) if m else None

    def _commission_monsters(self, page):
        """取战场页「附近野怪」块里的怪 → [(名称, href)]。"""
        m = COMMISSION_MON_RE.search(page or "")
        out = []
        for text, href in _simple_anchors(m.group(1) if m else ""):
            t = (text or "").strip()
            if t and not is_dead_href(href):
                out.append((t, href))
        return out

    def _commission_dirs(self, page):
        """取战场页「战场方向」块里的方向 → [(文字, href)]。"""
        m = COMMISSION_DIR_RE.search(page or "")
        out = []
        for text, href in _simple_anchors(m.group(1) if m else ""):
            t = (text or "").strip()
            if t and not is_dead_href(href):
                out.append((t, href))
        return out

    def _in_commission_battle(self, page):
        """这一页是不是委任战场系页面。
        战场主页(怪块/方向块/积分排名) 和 战场内部页(击败排行/战斗信息 —— 特殊地图提示页点
        『返回游戏』后实测落的就是这种页, 上面仍有『退出』入口, 黑土2026-10-09实测) 都算。
        只要人还在战场里就不该走『重新进入』(回任务页再进=白跑一趟还可能失败)。"""
        p = page or ""
        return bool(COMMISSION_MON_RE.search(p) or COMMISSION_DIR_RE.search(p)
                    or COMMISSION_SCORE_RE.search(p) or "委任战场" in p
                    or "击败排行" in p or "战斗信息" in p)

    def commission_due(self):
        """现在该不该去刷军团委任积分。
        - 没勾「委任刷分」→ 不刷
        - 押镖优先: 押镖时段内还没押完(没满30趟/没放弃) → 先押镖, 委任往后排
        - 不在任务时段(10:00-23:00) → 不刷
        - 今天已经刷完并领奖 → 不刷
        - 上一趟失败后有一段冷却, 免得一直空转"""
        if not self.commission_on or not self.running:
            return False
        if self.escort_due():
            return False
        if self.commission_try_at and time.time() < self.commission_try_at:
            return False
        hm = self.now_hm()
        if hm < COMMISSION_OPEN or hm > COMMISSION_CLOSE:
            return False
        if commission_day(self.name)["done"]:
            return False
        return True

    def do_commission_phase(self, page):
        """委任阶段的外壳: 立起/放下「当前在委任」的标记, 结束后把状态刷回挂机。"""
        self.commission_phase = True
        try:
            return self._do_commission_phase(page)
        finally:
            self.commission_phase = False
            if self.running:
                self.sig_status.emit(self.name, "运行中")

    def _do_commission_phase(self, page):
        """一趟委任: 走到军团任务页 → 进战场 → 打怪刷到 ≥目标分 → 退出 →
        回任务页领奖 → 返回游戏。返回 False 表示线程已被停止。"""
        st = commission_day(self.name)
        self.sig_status.emit(self.name, "委任")
        self.sig_action.emit(self.name, "委任")
        self.commission_score = st["score"]
        self.log("=== 开始军团委任刷分 (目标 %d 分) ===" % COMMISSION_TARGET)

        # ① 走到「军团大厅→任务」页
        page = self._commission_to_task(page)
        if not self.running:
            return False
        if not page:
            self.log("没走到军团任务页, 30分钟后再试")
            self.commission_try_at = time.time() + 1800
            return True

        # ② 今天已经达标过(任务完成) → 直接试着领奖收尾
        if COMMISSION_DONE_MARK in self._commission_task_section(page):
            if self._commission_claim(page):
                commission_set(self.name, done=True)
            else:
                # 能走到这里说明委任区块完整加载、且游戏已明确显示「任务完成」,
                # 此时没有「领奖」链接 = 奖励早已领过(手动领的/之前脚本领的)。
                # 一样记完成 —— 以前不记, 导致 UI 永远「未完成」且每 5 分钟白查一遍。
                commission_set(self.name, done=True)
                self.log("军团任务页已显示「任务完成」且无领奖入口, 奖励应已领过, 记为已完成")
            self._commission_back_to_farm(page)
            return True

        # ③ 进委任战场
        page = self._commission_enter_battle(page)
        if not self.running:
            return False
        if not self._in_commission_battle(page):
            self.log("没进到委任战场, 30分钟后再试")
            self.commission_try_at = time.time() + 1800
            self._commission_back_to_farm(page)
            return True

        # ④ 打怪刷分, 直到达标(循环内自愈, 正常只有『达标』或『600轮耗尽』两种结局)
        page = self._commission_battle(page)
        if not self.running:
            return False
        reached = getattr(self, "_commission_reached", False)

        # ⑤ 退出战场(三步: 退出→确定退出→返回游戏 —— 黑土实测这才是真正出战场的路;
        #    不管达标与否都要走, 不然人留在战场里, 挂机主循环会『读不到所在城市』死循环)
        page = self._commission_leave(page)
        if not self.running:
            return False

        if reached:
            # ⑥ 达标 → 回任务页领奖 → 收尾
            page = self._commission_to_task(page)
            if not self.running:
                return False
            ok = self._commission_claim(page) if page else False
            if ok:
                # 领奖成功 → 今天的委任彻底结束
                commission_set(self.name, done=True, score=self.commission_score)
                self.log("=== 军团委任完成: 积分 %d, 已领奖 ===" % self.commission_score)
            else:
                # 积分已达标但没看到领奖入口: 可能奖励已领过/页面没刷出来。5分钟后只重试领奖,
                # 重进战场会立即达标退出(页面积分≥310), 不会重复刷分。
                commission_set(self.name, score=self.commission_score)
                self.commission_try_at = time.time() + 300
                self.log("=== 军团委任积分已达标(%d), 但没看到领奖入口, 5分钟后重试领奖 ===" % self.commission_score)
        else:
            # 异常中断保底(循环内自愈失败/600轮耗尽): 如实报中断, 不冒充完成。
            # 人已随 _commission_leave 真正退出战场, 5分钟后从头再来。
            commission_set(self.name, score=self.commission_score)
            self.commission_try_at = time.time() + 300
            self.log("=== 军团委任异常中断(本次未达标), 已退出战场, 5分钟后重试 ===")
        self.sig_action.emit(self.name, "委任完成, 回挂机点")
        self._commission_back_to_farm(page)
        return True

    def _commission_to_task(self, page):
        """从挂机战斗页走到「军团大厅→任务」页。走到返回 HTML, 失败返回 ""。"""
        if not page:
            page = self.get(self.url) or ""
        # ① 先收尾手上的怪, 拿到结算页(和押镖入口同一套思路)
        hit = 0
        while self.running and not is_result(page) and hit < self.max_hits:
            if is_throttled(page or ""):
                self.log("委任前遇到防刷页, 稍后再去")
                return ""
            href = find_attack(page)
            if not href:
                break
            hit += 1
            page = self.get(resolve(href)) or ""
            if self.gap:
                self.nap(self.gap)
        if not self.running:
            return ""
        # ② 结算页 → 返回游戏 → 主页面
        if is_result(page):
            a = find_anchor(page, *COMMISSION_BACK_KEYS)
            if a:
                page = self.fetch(self._abs(a[1]), "返回游戏") or page
        # ③ 主页面 → 军团 → 军团大厅 → 任务
        for keys, note in ((COMMISSION_ENTRY_KEYS, "军团"),
                           (COMMISSION_HALL_KEYS, "军团大厅"),
                           (COMMISSION_TASK_KEYS, "军团任务")):
            a = find_anchor(page, *keys)
            if not a:
                a2 = find_anchor(page, *COMMISSION_BACK_KEYS) or find_anchor(page, "返回")
                if a2:
                    page = self.fetch(self._abs(a2[1]), "返回游戏") or page
                    a = find_anchor(page, *keys)
            if not a:
                return ""
            page = self.fetch(self._abs(a[1]), note) or page
            if not self.running:
                return ""
        return page

    def _commission_task_section(self, page):
        """只截出任务页里「[军团任务：军团委任]」那一段(该区块排在页面最下方)。
        委任相关的「入口/达标/领奖」判断都只在这段里做, 免得整页扫描先撞上上面
        「军团任务：封魔之路」区块, 把号误带进封魔之路(2026-10-08 用户实跑反馈)。
        页面里没有委任区块时返回 ""。"""
        p = page or ""
        i = p.find("军团委任")
        return p[i:] if i >= 0 else ""

    def _commission_enter_battle(self, page):
        """任务页点「进入战场」; 若进到的是提醒页(既没怪也没方向也没积分),
        就对同 URL 重新 GET 一次 —— 实测申请后这样能直接进战场。
        注意: 入口只在「[军团任务：军团委任]」区块内找 —— 任务页上方还有
        「军团任务：封魔之路」区块, 整页扫描会先命中它而误入封魔之路。"""
        seg = self._commission_task_section(page)
        a = find_anchor(seg, *COMMISSION_ENTER_KEYS)
        if a:
            page = self.fetch(self._abs(a[1]), "进入委任战场") or page
        if not self._in_commission_battle(page):
            url = self.current_url or self.url
            page = self.fetch(url, "刷新委任战场") or page
        return page

    def _commission_kill(self, page, name, href):
        """打一只怪: 点怪名 → 攻击 → 结算页点「继续战斗」回本区域。
        返回 (page, robbed) —— robbed=True 表示怪被抢/已消失, 调用方据此计数跳过。"""
        self.log("委任战场: 打「%s」" % name)
        page = self.fetch(self._abs(href), "打怪") or page
        if not self.running:
            return (page, False)
        if is_throttled(page or ""):
            # 防刷页: current_url 此时指向怪的战斗页(一次性令牌), 重进无效。
            # 直接返回, 交给下一轮 _commission_battle 检测到不在战场页后重新走进去。
            self.log("委任战场: 遇到防刷页, 重新进入战场")
            return (page, False)
        # find_attack 返回 href 字符串, find_anchor 返回 (text, href) 元组 —— 必须分开取
        atk = find_attack(page)
        if not atk:
            a = find_anchor(page, "开始自动攻击")
            atk = a[1] if a else None
        if atk:
            page = self.fetch(self._abs(atk), "攻击") or page
        if not self.running:
            return (page, False)
        if is_result(page):
            a = find_anchor(page, "继续战斗")
            if a:
                page = self.fetch(self._abs(a[1]), "继续战斗") or page
            # 正常击杀 → 清掉该怪的被抢计数(但 skip 名单本轮保留, 稳妥起见一并清除)
            self._commission_robbed.pop(href, None)
            self._commission_skip.discard(href)
            return (page, False)
        # 不是战斗页也不是结算页 → 多半被抢/怪已没了, 点返回游戏脱困
        a = find_anchor(page, *COMMISSION_BACK_KEYS) or find_anchor(page, "返回")
        if a:
            # 被抢是正常情况, 不推飞书; 首次也直接用普通日志(含 UI 日志卡 + 日志文件全量写盘)
            self.log("委任战场: 怪疑似被抢, 点「返回游戏」脱困")
            page = self.fetch(self._abs(a[1]), "返回游戏") or page
            return (page, True)
        return (page, False)

    def _commission_battle(self, page):
        """在战场里循环: 有怪打第一只, 没怪随机走一个方向, 直到积分达标。
        核心原则(2026-10-09 用户要求+黑土实测): 进一次战场就打满出来 —— 任何异常都在循环内
        自愈(提示页点『返回游戏』拉回 / 排行页点『返回游戏』回战场主页), 绝不轻易『重新进入』
        (回任务页再进=时间成本高还可能失败), 只有连续拉不回战场才作为最后手段。"""
        self._commission_reached = False
        self._commission_skip = set()          # 本轮战场内跳过的怪标识(href)
        self._commission_robbed = {}            # 怪标识 -> 连续被抢次数
        off_cnt = 0      # 连续「人不在战场系页面」的次数, 拉回3次不成才重新进入
        nomon_cnt = 0    # 连续「在战场系页面但无怪无方向」的次数, 拉2次不成才重新进入
        for _ in range(COMMISSION_MAX_ROUNDS):
            if not self.running:
                return page
            # 游戏BUG: 委任里偶尔蹦出「特殊地图内禁止攻击野怪」提示页 —— 黑土实测: 点『返回游戏』
            # 落回战场内部页(击败排行页, 上面仍有怪块/方向块/退出入口), 接着刷分即可。
            if "特殊地图内禁止攻击" in (page or ""):
                a = find_anchor(page or "", *COMMISSION_BACK_KEYS)
                if a:
                    self.log("委任战场: 撞上『特殊地图禁止攻击』提示, 点『返回游戏』拉回战场")
                    page = self.fetch(self._abs(a[1]), "返回游戏") or page
                    continue
            # 不在战场系页面(结算残留/被踢出) → 分级自愈: 先点『继续战斗』/『返回游戏』拉回,
            # 连续3次拉不回才走『重新进入』(回任务页再进战场)。
            # 兜底再试『撤退』: 撤退只弃当前这只怪的战斗, 人仍留在战场地图(花200铜),
            # 符合"中途不出战场"原则 —— 打不动的怪直接撤退换下一只。
            if not self._in_commission_battle(page):
                off_cnt += 1
                if off_cnt <= 3:
                    a = (find_anchor(page, "继续战斗")
                         or find_anchor(page, *COMMISSION_BACK_KEYS)
                         or find_anchor(page, "撤退"))
                    if a:
                        self.log("委任战场: 停在战场外页, 点「%s」拉回战场 (%d/3)" % (a[0], off_cnt))
                        page = self.fetch(self._abs(a[1]), "拉回战场") or page
                        continue
                self.log("委任战场: 连续%d次拉不回战场, 重新进入" % off_cnt)
                off_cnt = 0
                page = self._commission_to_task(page)
                if not page or not self.running:
                    return page
                page = self._commission_enter_battle(page)
                continue
            off_cnt = 0
            score = self._commission_score(page)
            if score is not None:
                self.commission_score = score
                self.sig_action.emit(self.name, "委任积分 %d/%d" % (score, COMMISSION_TARGET))
                self.log("委任战场积分: %d (目标 %d)" % (score, COMMISSION_TARGET))
                if score >= COMMISSION_TARGET:
                    self._commission_reached = True
                    return page
            mons = self._commission_monsters(page)
            if mons:
                nomon_cnt = 0
                # 从怪列表中剔除已跳过的, 选第一只可打的
                live_mons = [(n, h) for n, h in mons if h not in self._commission_skip]
                if live_mons:
                    page, robbed = self._commission_kill(page, live_mons[0][0], live_mons[0][1])
                    if robbed:
                        href = live_mons[0][1]
                        cnt = self._commission_robbed.get(href, 0) + 1
                        self._commission_robbed[href] = cnt
                        if cnt >= COMMISSION_SKIP_AFTER:
                            self._commission_skip.add(href)
                            self.log("委任战场: 同一只怪连续%d次打空, 跳过该怪" % COMMISSION_SKIP_AFTER)
                    continue
                # 全部怪都被跳过 → 当作"没怪"处理, 走下面的随机走方向分支
            dirs = self._commission_dirs(page)
            if not dirs:
                # 战场内部页(击败排行等)没有怪块/方向块: 先点『返回游戏』试回战场主页
                # (黑土实测: 提示页点它落战场内部页, 反向同样拉得回), 连2次不成才重新进入。
                nomon_cnt += 1
                if nomon_cnt <= 2:
                    a = find_anchor(page, *COMMISSION_BACK_KEYS) or find_anchor(page, "返回")
                    if a:
                        self.log("委任战场: 页面无怪无方向, 点「%s」回战场主页 (%d/2)" % (a[0], nomon_cnt))
                        page = self.fetch(self._abs(a[1]), "回战场主页") or page
                        continue
                self.log("委任战场: 既没怪也没方向, 重新进入")
                nomon_cnt = 0
                page = self._commission_to_task(page)
                if not page or not self.running:
                    return page
                page = self._commission_enter_battle(page)
                continue
            nomon_cnt = 0
            dname, dhref = random.choice(dirs)
            self.log("委任战场: 附近没怪, 随机走「%s」" % dname)
            page = self.fetch(self._abs(dhref), "走-" + dname) or page
        return page

    def _commission_leave(self, page):
        """退出委任战场: 点「退出」→「确定退出」→「返回游戏」。"""
        a = find_anchor(page, *COMMISSION_LEAVE_KEYS)
        if a:
            page = self.fetch(self._abs(a[1]), "退出委任战场") or page
        a = find_anchor(page, *COMMISSION_LEAVE_OK_KEYS)
        if a:
            page = self.fetch(self._abs(a[1]), "确定退出") or page
        a = find_anchor(page, *COMMISSION_BACK_KEYS)
        if a:
            page = self.fetch(self._abs(a[1]), "返回游戏") or page
        return page

    def _commission_claim(self, page):
        """在任务页「[军团任务：军团委任]」区块内点「领奖」。领到返回 True。"""
        a = find_anchor(self._commission_task_section(page), *COMMISSION_CLAIM_KEYS)
        if not a:
            return False
        page = self.fetch(self._abs(a[1]), "领取委任奖励") or page
        if COMMISSION_CLAIM_OK in (page or ""):
            self.log("委任奖励已领取: " + strip_tags(page)[:80])
            return True
        return False

    def _commission_back_to_farm(self, page):
        """收尾: 从当前页退回主页面, 交给挂机主循环继续打怪。"""
        a = find_anchor(page or "", *COMMISSION_BACK_KEYS) or find_anchor(page or "", "返回")
        if a:
            self.fetch(self._abs(a[1]), "返回游戏")
        self.html = ""

    def _commission_force_leave(self):
        """主循环兜底: 检测到人还困在委任战场/特殊地图里时(页面预览带『特殊地图内禁止攻击』
        /『军团委任』/『击败排行』), 对当前页走三步退出真正出战场。
        黑土2026-10-09实测: 战场里传送无效, 不先退出就会『读不到所在城市』一直空转。"""
        page, cur = self.html or "", self.current_url or ""
        for keys, note in ((COMMISSION_LEAVE_KEYS, "退出委任战场"),
                           (COMMISSION_LEAVE_OK_KEYS, "确定退出"),
                           (COMMISSION_BACK_KEYS, "返回游戏")):
            a = find_anchor(page, *keys)
            if not a:
                continue
            page = self.fetch(self._abs(a[1]), note) or page
        self.html = page

    # ---------------- 打本阶段 ----------------
    def dg_reach_map(self, page):
        """打本前先把角色从战斗页/提示页拉回「能导航的地图页」。
        用户要求: 挂机中到点触发 → 打完这只怪 → 返回游戏 → 再走 城内地图/码头/传送。
        所以这里先把当前这只怪打完(半路跳出战斗容易出岔子), 再点「返回游戏」到地图页。"""
        if not page:
            page = self.fetch(self.url, "取当前页") or ""
        # 人已经在副本里了(重启脚本/上一轮被打断) → 绝对不能点『返回游戏』, 那会把角色弄出副本。
        # 直接把这页交出去, 后面的「已在副本内」判断会跳过导航开打。
        # 注意这里不用 _in_dungeon(): 它把「有攻击按钮」也算副本内, 那样挂机打到一半就收不了尾了。
        if self.map_dungeon_name() or any(
                k in (page or "") for k in ("副本地图", "任务进度", "需击败", "副本倒计时")):
            self.log("打本前检查: 角色已在副本内, 保持当前页不再导航")
            self.html = page or ""
            self.current_url = self.cur_url or self.url
            return self.html
        hit = 0
        while self.running and hit < self.max_hits:
            href = find_attack(page)
            if not href:
                break
            hit += 1
            self.sig_action.emit(self.name, "打完这只怪再打副本 %d" % hit)
            nxt = self.get(resolve(href))
            if nxt is None:
                break
            page = nxt
            if is_result(page):
                self.report_kill(page)
                break
            if self.gap:
                self.nap(self.gap)
        # 站到有「码头/城内地图/传送」的地图页上; 没有就点「返回游戏」出来
        nav = ("码头", "城内地图", "传送")
        for _ in range(3):
            if not self.running:
                break
            if any(find_anchor(page, k) for k in nav):
                break
            a = find_anchor(page, "返回游戏") or find_anchor(page, "返回")
            if not a:
                break
            page = self.fetch(self._abs(a[1]), "返回游戏") or page
        self.html = page or ""
        self.current_url = self.cur_url or self.url
        return self.html

    def do_dungeon_phase(self, page):
        """打本阶段的外壳: 只负责把「现在是在打副本」这个标记立起来/放下去。
        界面靠它决定详情卡显示副本数据还是挂机数据 —— 不能再用状态文字判断,
        因为「收尾中/已暂停」会把状态文字顶掉, 详情卡就会在打本途中突然切成挂机卡。"""
        self.dg_phase = True
        try:
            return self._do_dungeon_phase(page)
        finally:
            self.dg_phase = False
            # 打本阶段结束 → 状态文字必须刷回挂机。run() 只在启动时发过一次「运行中」,
            # 打本时发的是「打副本」, 不补这一下 state_text 会一直停在「打副本」,
            # 界面(账号行 + 详情卡)就永远显示副本数据 —— 哪怕人早回花场打怪了。
            if self.running:
                self.sig_status.emit(self.name, "运行中")

    def _do_dungeon_phase(self, page):
        """打本阶段: 收尾当前战斗 → 依次打勾选的副本 → 回挂机点 → 自动组队。
        返回 False 表示线程已被停止。"""
        self.want_dungeon_now = False
        self.force_dungeon = False   # [v2.8] 已正式进入打本流程, 清掉「人已在副本里」的临时放行
        self.dg_retry_at = 0
        self.dg_tries += 1
        dg_state_set(self.name, tries=self.dg_tries)
        self.sig_status.emit(self.name, "打副本")
        self.log("=== 开始打副本 (第%d次尝试, 共%d个副本) ===" % (self.dg_tries, len(self.dungeons)))
        done = list(load_done(self.name))
        # 今日已打过的副本不再排进本轮队列: 以前要一个个跑过去问 NPC 才知道「今日次数:1次」,
        # 白跑一趟, 界面进度也会被这些跳过的副本顶得乱跳(用户反馈"重启后显示 1/7")。
        # 进度号 = 今日已完成数 + 本轮打第几个 → 中途重启脚本接着打时显示的就是真实进度。
        self.dg_done0 = set(done) & set(self.dungeons)
        # 本轮一开打就把进度摆到「今日已完成数+1」: 后面还要收尾当前这只怪、走导航,
        # 那段时间界面不该继续挂着今日累计的 7/7(用户反馈"打本时这7/7不会变成1/7")
        self.dg_pos, self.dg_total = len(self.dg_done0) + 1, len(self.dungeons)
        self.sig_dgstat.emit(self.name, self.dg_stat_text())
        page = self.dg_reach_map(page)
        self.reset_pick()
        self.prog_acc = {}
        self.progress(None)
        self.dg_kills = 0
        self.dg_drops = {}
        self.sig_dgclear.emit(self.name)
        got = 0
        failed = []
        # 重启脚本/上一轮被打断时, 人可能还留在某个副本里(页面顶部『当前地图:[XX]』)。
        # 副本内没有码头/城门, 再走一遍导航只会一路"未找到"然后白跳过本副本 —— 排到最前面先打完。
        order = [x for x in self.dungeons if x not in self.dg_done0]
        inside = self.map_dungeon_name()
        if inside:
            extra = next((x["id"] for x in DUNGEONS if x["name"] == inside), None)
            if extra:
                # 记录说这个副本今天已打过、人却又在里面 → 以实际情况为准, 从「已完成」里摘掉
                self.dg_done0.discard(extra)
                if extra in order:
                    order.remove(extra)
                    self.log("角色当前已在《%s》副本内, 先把它打完" % inside)
                elif extra in self.dungeons:
                    self.log("角色当前已在《%s》副本内(记录说今天已打过, 按实际情况重打)" % inside)
                else:
                    self.log("当前所在《%s》不在勾选列表里, 先把它打完" % inside)
                order = [extra] + order
                self.dg_pos = len(self.dg_done0) + 1
        if not order:
            self.log("今日勾选的副本都已打过, 本轮无需再打")
        for pos, did in enumerate(order, 1):
            if not self.running:
                return False
            d = DUNGEON_BY_ID.get(did)
            if not d:
                continue
            self.dg = d
            # 界面「副本进度」: 每开打一个就报一次。今日已打过的副本不排进本轮, 所以显示号 =
            # 今日已完成数 + 本轮打第几个(打第1个显示 1/7, 中途重启接着打显示真实进度)
            self.dg_pos, self.dg_total = len(self.dg_done0) + pos, len(self.dungeons)
            self.sig_dgstat.emit(self.name, self.dg_stat_text())
            self.was_reset = False
            self.no_parse = 0
            self.prog_acc = {}           # 换副本 → 任务进度累加从 0 重新数
            self.progress(None)
            self.in_dungeon = False      # 进本前都算「副本外」: 延时强制≥500ms
            self.daily_skipped = False
            self.entered_in_dungeon = False
            self.sig_action.emit(self.name, "前往%s" % d["name"])
            if d.get("special") == "undersea":
                # 海底副本(龙族遗迹)走法和其他副本完全不同: 自带「补给→组队→出航入本→逐房清怪→
                # 进度100%领奖→撤离返航」完整流程, 不套用常规「导航→城门/NPC→进本」那套。
                # 今日已探寻过时 ud_run_dungeon 内部会置 daily_skipped, 外层照常跳过并回挂机。
                self.sig_action.emit(self.name, "打%s" % d["name"])
                ok = self.ud_run_dungeon(d)
            else:
                if self._in_dungeon_of(d):
                    # 人已经在这个副本里了 → 跳过导航/修装/进本, 直接开打
                    self.log("检测到角色已在《%s》副本内, 跳过导航直接打" % d["name"])
                    self.in_dungeon = True
                    self.entered_in_dungeon = True
                else:
                    # 副本内点『返回游戏』是退不出副本的, 所以「人还留在旧副本」主要靠上面「把当前
                    # 副本排到最前先打完」来化解; 这里只是换副本前的兜底尝试(把副本外的提示页拉回地图页)。
                    self._escape_to_map(allow_in_dungeon=True)
                    self._supplied_dg = None      # 换副本 → 重新做一次打本前补给
                    self.goto_dungeon(d)
                self.sig_action.emit(self.name, "打%s" % d["name"])
                ok = self.fight_all(False)
            if ok:
                # 通关奖励可能已在 fight_all 内部领过, 链接没了就不用再领。
                # 海底副本例外: 它在 ud_run_dungeon 内部点『领奖』就离开副本了, 这里再点常规的
                # 『通关奖励』会跟着点『返回游戏』, 把已经在海上的船弄丢(后面就没法返航回泉州)。
                if d.get("special") != "undersea" and find_anchor(self.html or "", "通关奖励"):
                    self.claim()
                self.print_pick_summary()
                got += 1
                self.sig_dgresult.emit(self.name, True)    # 记一次副本成功(界面算成功率)
            elif self.daily_skipped:
                self.log("《%s》今日已打过, 跳到下一副本" % d["name"])
                got += 1
            else:
                self.log("《%s》没打成, 回遇怪URL重置后再跑下一个" % d["name"])
                self.dg_fail_note(d["name"])
                failed.append(d["name"])
                self.sig_dgresult.emit(self.name, False)   # 记一次副本失败(界面算成功率)
                if self.running:
                    self.fetch(self.url, "重置")
            if ok or self.daily_skipped:
                done = sorted(set(done + [did]))
                save_done(self.name, done)
                self.sig_dgstat.emit(self.name, self.dg_stat_text())
        # 副本循环一跑完就把 last_run 落盘 —— 以前放在 go_home/组队之后, 那段路要走好几步
        # 导航, 中途关掉脚本时 last_run 还没写, 重开就被当成"今天没打过", 白跑一轮(用户反馈)。
        self.dg_run_date = self.dg_today()
        dg_state_set(self.name, last_run=self.dg_run_date, tries=self.dg_tries)
        # 收尾: 回挂机点 → 组队 → 继续挂机
        self.in_dungeon = False
        if self.running:
            self.sig_action.emit(self.name, "回挂机点")
            self.go_home()
            self.ensure_team()
        self.pending_team_check = False      # 这一轮已经组过队了, 回挂机后不用再查一次
        # 重试条件 = 「今天还有勾选的副本没打通」, 不再要求「本轮一个都没成功」。
        # 以前一轮里成功一两个就不安排重试, 剩下的副本要等第二天(用户反馈「副本2/7却在刷怪」)。
        left = self.dg_unfinished()
        if left and self.running and self.dg_tries < 3:
            self.dg_retry_at = time.time() + 600
            self.log("本轮打完: 成功%d个, 还剩%d个没打通(%s), 10分钟后自动重试(第%d/3次)"
                     % (got, len(left), "、".join(left), self.dg_tries + 1))
        self.log("=== 打副本结束: 击杀%d只 拾取汇总: %s ===" % (self.dg_kills, self.dg_pick_text()))
        self.sig_dgclear.emit(self.name)      # 副本击杀/掉落清零, 不混进挂机统计
        self.dg_pos = self.dg_total = 0       # 本轮结束 → 进度退回按今日已打记录算
        self.sig_dgstat.emit(self.name, self.dg_stat_text())
        self.sig_action.emit(self.name, "回挂机点继续打怪")
        if not order:
            return True                       # 本轮无事可做, 不推「完成 0/0」这种飞书通知
        # 一轮副本打完 → 交给界面回调发飞书(引擎只负责把结果算成一行字, 开关在界面那边判断)
        # 2026-10-15: 飞书内容改为「标题行 + 逐行掉落」(用户要求每行一件), 与日志的单行分开。
        head = "完成 %d/%d 个副本 · 副本击杀 %d 只" % (got, len(order), self.dg_kills)
        if failed:
            head += " · 未打成: " + "、".join(failed)
        if got == 0 and self.running:
            head += " · 10分钟后自动重试"
        line = head + "\n本副本掉落:\n" + self.dg_pick_lines()
        self.sig_dgdone.emit(self.name, line)
        return True

    def go_home(self, why="(副本结束回挂机点)"):
        """从副本城市回到挂机点[泉州花场]。
        ① 先到码头页(城市名只在码头页显示, 形如「圣乔治★码头」); ② 不在泉州就 传送→东亚→泉州;
        ③ 到城内地图; ④ 最后一程交给 goto_farm_spot(城内地图→东城门→东→东→南→花场),
           和卖装回程用的是同一条已跑通的路线。
        挂机循环里也会调它(连续非战斗页自动找回): 那时页面常是「野怪不存在」提示页, 所以先脱困回地图页。"""
        self.log("--- 回挂机点(泉州花场) ---")
        # 正在押镖(押镖比赛地图/遇怪URL被锁): 这期间游戏把导航全锁了, 走也走不动, 直接跳过,
        # 交给主循环等这趟押镖结束 —— 否则会反复报『回不到挂机点』, 攒够3次还误推飞书空转告警。
        if is_escort_locked(self.html) or "押镖比赛地图" in page_text(self.html or ""):
            self.log("回挂机点: 正在押镖中, 跳过导航(等这趟结束)")
            return False
        # 受伤页(被打死/坏血病致死复活后): 导航全被游戏拒绝, 先去神父处治疗再回挂机点。
        if not self.check_injured():
            return False
        # 船在海上(航行页 / 航行遭遇『海盗船』页)时, 遇怪URL和导航一步都走不动: 这一页没有
        # 『码头/城内地图/返回游戏』, _escape_to_map 也脱不了困 —— 必须先把船开回泉州。
        self._sea_recover_home()
        # 页面上连码头/城内地图/传送都没有(战斗提醒『野怪不存在』/网络异常这类提示页) → 先点『返回游戏』
        # 拉回地图页, 否则下面读不到城市、也没有『城内地图』可点, 这一程直接走不动。
        self._escape_to_map(tries=2)
        # 脱困点『返回游戏』后可能正好落到受伤页 → 再判一次, 别带着受伤状态硬走导航。
        if not self.check_injured():
            return False
        # 脱困点『返回游戏』后可能正好落到航行页(日志实锤: 黑土 玛雅潘→威尼斯 航行中, 脱困前页面还是
        # 『野怪不存在』提示页、判不出海上, 脱困后才出现『航行/自动航行/返航』) → 再判一次, 别漏。
        self._sea_recover_home()
        if not find_anchor(self.html or "", "码头"):
            if find_anchor(self.html or "", "城内地图"):
                self.dg_click("城内地图", None, "回城")
            if find_anchor(self.html or "", "码头"):
                self.dg_click("码头", None, "到码头")
        # 点完『城内地图/码头』页面可能被游戏顶成『你已经受伤,请先治疗』(受伤页只在导航请求之后才出现)。
        if self.bail_if_injured():
            return False
        city = self.current_city()
        if city and city != "泉州":
            self.log("当前在[%s], 传送回泉州" % city)
            # 此刻人已在码头页(上一段已点过『码头』), 而码头页里没有文字为『码头』的链接
            # (2026-10-08 实跑: 该页0条), 再点一次必报「未找到『码头』」白刷日志 → 直接从『传送』起步。
            for k in ("传送", "东亚", "泉州"):
                self.dg_click(k)
            # 传送同样会被顶成受伤页 → 传完再判一次。
            if self.bail_if_injured():
                return False
        elif not city:
            # 兜底: 页面预览带『特殊地图内禁止攻击』/『军团委任』/『击败排行』= 人还困在委任
            # 战场里(2026-10-09 黑土实测: 战场里传送无效, 不先退出就一直『读不到所在城市』空转)。
            # 先走三步退出拉回主页面, 再按需传送。
            pv = page_text(self.html or "")[:300]
            if ("特殊地图内禁止攻击" in pv or "军团委任" in pv or "击败排行" in pv):
                self.log("检测到人还困在委任战场/特殊地图里, 先走『退出→确定退出→返回游戏』拉回主页面")
                self._commission_force_leave()
            self.log("读不到所在城市, 按需传送; 页面预览: " + page_text(self.html or "")[:80])
        if not find_anchor(self.html or "", "城内地图"):
            self.home_fails += 1
            self.log("回挂机点: 当前页没有『城内地图』, 这一程走不动了")
            if self.home_fails >= 3:
                # 连续走不动 = 角色已经在没有导航入口的页面上空转很久了。界面上只是「非战斗页」
                # 一闪一闪, 人不在电脑前根本看不出来(黑土就是这么空转 20 分钟 0 击杀的) → 推飞书。
                self.alert("已连续%d次回不到挂机点(页面没有导航入口), 角色疑似在空转。"
                           "若游戏页上还能看到『攻击』按钮, 请换一个遇怪URL" % self.home_fails)
                self.home_fails = 0
            return False
        ok = self.goto_farm_spot(self.html, why)
        if ok:
            self.home_fails = 0
        return ok

    def _sea_recover_home(self):
        """船在海上(航行页 / 航行遭遇『海盗船』页)时, 先把船开回出发港。
        只在「页面没有正常导航入口」时才走这套, 免得误伤普通页(普通页上『返航』之类文字会误判)。
        go_home 在『脱困』前后各调一次: 脱困前页面可能还是『野怪不存在』提示页, 点『返回游戏』
        之后才会落到航行页(日志实锤: 黑土 玛雅潘→威尼斯 航行中, 只判一次就漏了)。"""
        if (find_anchor(self.html or "", "码头")
                or find_anchor(self.html or "", "城内地图")):
            return False
        if self._in_dungeon():
            return False        # 人就在副本里(海底本页面上有『海里』等字样, 别误判成船在海上)
        for _ in range(4):
            if self.stop_flag:
                break
            if self.ud_on_voyage() or self.ud_at_sea():
                break
            if self.ud_handle_scurvy():
                continue        # 处理完坏血病页面可能回到航行页 → 再判一次海上状态, 把船开回去
            if not self.ud_resolve_encounter():
                break
        if self.ud_on_voyage() or self.ud_at_sea():
            self._sail_off_sea()
            return True
        return False

    # ---------------- 自动组队 ----------------
    def _team_candidates(self):
        """从队伍列表页里找「还没满员」的队伍, 返回 [(人数, 加入链接文字, href), ...] 人数多的排前面。
        页面形如「队伍名 4/5 [加入]」—— 用 N/5 判人数; 只在紧跟着的那个 N/5 之前的一小段里找
        「加入」, 免得把下一支队伍的「加入」错配过来。"""
        page = self.html or ""
        out = []
        for m in re.finditer(r"(\d)\s*[人]?\s*/\s*5\s*[人]?", page):
            n = int(m.group(1))
            if n >= 5:
                continue
            tail = page[m.end(): m.end() + 400]
            nxt = re.search(r"\d\s*[人]?\s*/\s*5", tail)
            seg = tail[:nxt.start()] if nxt else tail
            a = find_anchor(seg, "加入")
            if a:
                out.append((n, a[0], a[1]))
        out.sort(key=lambda x: -x[0])
        return out

    def ensure_team(self):
        """去队伍列表找空位加入: 4/5 最优先(加进去正好满员, 满员有20%攻击加成), 其次 3/5、2/5、1/5;
        一个空位都没有就自己创建一支队伍, 等别人加入(加入不需要同意)。
        找不到「队伍」入口时只记日志, 不影响后面的挂机。"""
        if not self.team_auto:
            return
        self.sig_action.emit(self.name, "自动组队")
        self.log("--- 自动组队 ---")
        if not find_anchor(self.html or "", "队伍"):
            a = find_anchor(self.html or "", "返回游戏")
            if a:
                self.fetch(self._abs(a[1]), "回主页面")
        if not find_anchor(self.html or "", "队伍"):
            self.log("组队: 当前页没有『队伍』入口, 跳过组队")
            return
        self.dg_click("队伍", None, "队伍列表")
        # 真机队伍列表页的创建入口文字只有「创建」两个字(不是「创建队伍」), 两种都认 ——
        # 跟进本流程里的写法保持一致, 否则每轮副本打完的自动组队都会白跑一次。
        create_a = find_exact_anchor(self.html or "", "创建") or find_anchor(self.html or "", "创建队伍")
        if not create_a:
            # 没有『创建』入口分两种情况: ①人已经在一个队伍里(队伍页显示成员/退出队伍)→ 无需重复组队;
            # ②根本没进到队伍列表页(网络/提示页)→ 记一条便于排查。两种情况都不再往下走。
            if any(find_anchor(self.html or "", k) for k in ("退出队伍", "解散队伍", "离开队伍", "我的队伍")):
                self.log("组队: 已在队伍中, 无需重复组队")
            else:
                self.log("组队: 没进到队伍列表页(无『创建』入口), 该页链接: " + link_texts(self.html))
            self.dg_click("返回游戏")
            return
        best, best_page = None, ""
        seen = set()
        page_no = 0
        for _ in range(10):                 # 最多翻 10 页
            if not self.running:
                return
            if self.current_url in seen:
                break
            seen.add(self.current_url)
            page_no += 1
            cands = self._team_candidates()
            if cands:
                # 把真实解析结果打进日志, 方便核对页面上 N/5 到底是怎么写的
                self.log("组队: 第%d页有空位队伍 %s" % (
                    page_no, " ".join("%d/5" % c[0] for c in cands)))
                n, text, href = cands[0]
                if best is None or n > best[0]:
                    best, best_page = (n, text, href), self.current_url
                if n >= 4:
                    break                   # 4/5 加进去就满员, 不用再往后翻
            else:
                # 没解析到: 把这一页的正文/链接原文打进日志, 好确认真实的人数写法
                self.log("组队: 第%d页没解析到空位队伍, 该页正文: %s" % (
                    page_no, strip_tags(self.html or "")[:200]))
                self.log("组队: 该页链接: " + link_texts(self.html))
            nxt = find_anchor(self.html or "", "下一页")
            if not nxt:
                break
            self.fetch(self._abs(nxt[1]), "队伍下一页")
        if best and best_page:
            if self.current_url != best_page:
                self.fetch(best_page, "回最优队伍页")
            cands = self._team_candidates()
            if cands:
                n, text, href = cands[0]
                self.dg_click(text, href, "加入队伍")
                if n >= 4:
                    self.log("已加入队伍(%d/5), 满员20%%攻击加成到手" % n)
                else:
                    self.log("已加入队伍(%d/5)" % n)
            else:
                self.log("组队: 回到最优队伍页后没再找到『加入』, 该页链接: " + link_texts(self.html))
        else:
            self.log("组队: 翻完所有页都没有空位队伍, 自己创建一支")
            # 顺带把『创建』的形态打进日志: 是 <a> 链接还是 <input>/<button> 表单按钮
            ck = find_exact_anchor(self.html or "", "创建") or find_anchor(self.html or "", "创建队伍")
            kind = "链接" if ck else "表单按钮"
            if ck:
                self.dg_click(ck[0], ck[1], "创建队伍")
            else:
                self.click_or_submit("创建", "创建队伍")
            self.log("已创建队伍(%s), 等别人加入(加入不需要同意)" % kind)
        if find_anchor(self.html or "", "返回游戏"):
            self.dg_click("返回游戏", None, "返回游戏")
        self.sig_dgstat.emit(self.name, self.dg_stat_text())

    # ============================================================
    # 海底副本(龙族遗迹) 专用流程 —— 从「海底副本测试1.1.pyw」的 UnderseaBot 合并过来,
    # 改成用主脚本的会话/日志/停止标志。走法与其他副本完全不同:
    #   码头出航 → 航行到威尼斯 → 探险 → 深海探秘下潜 → 房间页按路口遍历 → 进度100%领奖撤离返航。
    # 由 _do_dungeon_phase 里 d.get("special")=="undersea" 分支调用(入口 ud_run_dungeon)。
    # ============================================================

    # ---- 通用点击(绝不点『助战』: 助战会让别人分走副本奖励) ----
    def ud_click_any(self, keys, tag=""):
        for k in keys:
            a = find_anchor(self.html or "", k)
            if a:
                if "助战" in a[0]:
                    self.log(f"跳过[{a[0]}]: 助战会分走副本奖励, 脚本绝不点")
                    continue
                self.fetch(self._abs(a[1]), tag or f"点击[{a[0]}]")
                return a[0]
        return None

    def ud_click_text(self, key, tag=""):
        return bool(self.ud_click_any([key], tag or f"点击[{key}]"))

    # ---- 页面判定 ----
    def ud_in_room(self):
        return ud_room_name(self.html) is not None

    def ud_on_voyage(self):
        return "航行" in page_text(self.html) and find_anchor(self.html or "", "探险") is not None

    def ud_in_trial_room(self):
        rn = ud_room_name(self.html)
        return bool(rn and rn.endswith("试炼"))

    def ud_is_battle(self):
        return find_exact_anchor(self.html or "", "攻击") is not None

    def ud_is_trial_page(self):
        return (find_anchor(self.html or "", "开启试炼") is not None
                or find_anchor(self.html or "", "退出试炼") is not None)

    def ud_in_undersea(self):
        """是否已在海底副本里(不要求已到房间页): 潜水/探秘/洞口这些中间页也算。"""
        if self.ud_on_voyage():
            return False
        txt = page_text(self.html)
        if "海底探索龙族遗址" in txt or "深海探秘" in txt:
            return True
        return "龙族遗迹" in txt and any(
            find_anchor(self.html or "", k)
            for k in ("继续探秘", "继续潜水", "前往探寻", "进入探秘", "进入洞口"))

    # ---- 血量/体力宝(与主脚本 handle_blood 同款, 但补完回原页, 不点『返回游戏』离开副本) ----
    def ud_handle_blood(self):
        cur, mx = parse_vitals(self.html)
        low = int(self.cfg.get("low_hp", 0) or 0)
        tc, tm = parse_tilibao(self.html)
        tlow = int(self.cfg.get("low_tili", 500000) or 0)
        if tc is not None:
            if tlow and tc <= tlow and time.time() >= self._ud_tili_refill:
                self._ud_tili_refill = time.time() + 30
                prev = self.current_url
                self.log(f"[体力宝] {tc}/{tm} ≤ 低线{tlow} → 主动补充")
                ok = self.ud_drink_tilibao()
                self.ud_tili_dry = not ok
                if prev:
                    self.fetch(prev, "补完回原页")
                return True
        elif cur is not None and low and cur < low and time.time() >= self._ud_tili_probe:
            prev = self.current_url
            self._ud_tili_probe = time.time() + 60
            self.log("血量低且本页读不到体力宝 → 去背包确认并补齐")
            ok = self.ud_drink_tilibao()
            self.ud_tili_dry = not ok
            if prev:
                self.fetch(prev, "补完回原页")
            return True
        if cur is not None and low and cur < low:
            # 和主脚本 handle_blood 用同一个参数, 否则界面改了「血量低延时」海底不生效
            bd = self.cfg.get("blood_low_delay", 8000) / 1000.0
            self.log(f"血量低 {cur}/{mx} < {low}, 等待{bd:.0f}秒回血")
            time.sleep(bd)
            return True
        return False

    # ---- 背包(物品→道具 搜索 / 物品→药品) ----
    def ud_save_room(self):
        if self.ud_in_room():
            self.ud_room_url = self.current_url

    def ud_back_from_bag(self):
        if self.ud_room_url:
            self.fetch(self.ud_room_url, "回房间页")
        else:
            self.ud_click_any(["返回游戏"], "返回游戏")

    def ud_open_bag_tab(self, tab):
        """打开背包页签(药品/道具…)。
        必须精确匹配页签链接: 战斗页快捷栏有『药品3』, 子串匹配会误点出『药品不存在！』
        错误页, 进而误判背包没体力宝(2026-10-12 暧昧12张快照实锤, 连续三天中招)。
        落点校验: 背包页里当前激活的页签服务器渲染成纯文本(不带<a>), 据此判断已停在目标页签。"""
        for _ in range(3):
            in_bag = "【我的背包】" in page_text(self.html or "")
            if in_bag:
                if find_exact_anchor(self.html, tab) is None and tab in (self.html or ""):
                    return True   # 已停在目标页签(激活页签是纯文本, 无链接)
                a = find_exact_anchor(self.html, tab)   # 在背包别的页签 → 精确点过去
                if a:
                    self.fetch(self._abs(a[1]), tab)
                    if "【我的背包】" in page_text(self.html):
                        return True
                    self.log(f"点[{tab}]后落点不是背包页, 重试: " + page_text(self.html)[:80])
            if not self.ud_click_any(["物品"], "物品"):
                self.ud_back_from_bag()
        self.log(f"背包[{tab}]页签打不开, 页面预览: " + page_text(self.html or "")[:80])
        return False

    def ud_bag_search_page(self, kw, tries=6):
        from urllib.parse import urlencode
        q = dict(self._ud_bag_form); q["kw"] = kw
        url = HOST + "/game/g.g?" + urlencode(q)
        for _ in range(tries):
            if self.stop_flag:
                break
            page = self.fetch(url, f"搜索[{kw}]")
            if "不能超过" in page:
                return page, "long"
            if (find_exact_anchor(page, "攻击") or "野怪不存在" in page
                    or "反应不过来" in page):
                if self._ud_bag_tab_url:
                    self.fetch(self._ud_bag_tab_url, "复位道具页")
                else:
                    time.sleep(2)
                continue
            return page, "ok"
        return "", "fail"

    def ud_bag_search(self, names):
        """物品→道具 搜索: 精确读多个道具数量(碎片以背包为准)。
        关键字用 UD_FRAG_KW 的 4 字子串(碎片全名 6 字服务器不收), 再按全名数数量。"""
        out = {}
        for _ in range(3):
            if not self._ud_bag_form:
                if not self.ud_open_bag_tab("道具"):
                    return out
                self._ud_bag_tab_url = self.current_url
                self._ud_bag_form = ud_parse_search_form(self.html, "搜索道具")
                if not self._ud_bag_form:
                    self.log("道具页没找到搜索表单, 页面预览: " + page_text(self.html)[:100])
                    return out
            ok = True
            for nm in names:
                kw = UD_FRAG_KW.get(nm) or nm[:4]
                page, st = self.ud_bag_search_page(kw)
                if st == "long":
                    kw2 = kw[:2]
                    self.log(f"关键字[{kw}]被拒(限4字) → 改用[{kw2}]")
                    page, st = self.ud_bag_search_page(kw2)
                if st != "ok":
                    ok = False
                    break
                out[nm] = ud_count_item(page, nm)
            if ok:
                break
            self.log("搜索被反刷/弹回, 重新进背包再试")
            self._ud_bag_form = None
            self._ud_bag_tab_url = None
        self.ud_back_from_bag()
        return out

    def ud_drink_tilibao(self):
        """物品→药品→[体力宝]→反复[补充]/[开封]到上限。
        返回 True=背包里有体力宝且已补充; False=背包没有体力宝(补不了)。"""
        if not self.ud_open_bag_tab("药品"):
            return False
        found = False
        for _ in range(8):
            a = find_anchor(self.html or "", "体力宝")
            if a:
                self.fetch(self._abs(a[1]), "点[体力宝]")
                found = True
                break
            nxt = find_anchor(self.html or "", "下一页")
            if not nxt:
                break
            self.fetch(self._abs(nxt[1]), "下一页")
        if not found:
            # 取证(2026-10-09 用户报暧昧背包明明有体力宝x25却判"没有"):
            # 把药品页签的真实内容存快照+打进日志, 下次触发就能看到页面长什么样
            # (体力宝是不是链接形式/在第几页/页签是否真的切过去了), 有实锤再修。
            snap_record(self.name, "no_tilibao", self.html or "", self.current_url)
            self.log("背包无体力宝, 药品页签正文: " + page_text(self.html or "")[:100])
            self.log("药品页签链接: " + link_texts(self.html or "", 15))
            self.log("背包无体力宝, 跳过补充")
            return False
        for _ in range(40):
            if not (self.ud_click_any(["补充"], "补充") or self.ud_click_any(["开封"], "开封")):
                break
            page = self.html or ""
            if any(k in page for k in ("上限", "已满", "至上限", "满了", "满仓")):
                self.log("体力宝已补充至上限")
                break
            if not (find_anchor(page, "补充") or find_anchor(page, "开封")):
                break
        self.log("体力宝补充完成")
        return True

    def ud_refresh_frags(self):
        """以背包为准刷新两种碎片数量(怪不保证每只都掉, 结算页只是过程, 背包才是权威)。"""
        self.ud_save_room()
        got = self.ud_bag_search(UD_FRAGS)
        if got:
            for n in UD_FRAGS:
                if n in got:
                    self.ud_frags[n] = got[n]
        self.log("背包碎片: " + self.ud_frag_text())
        self.ud_show_progress()

    # ---- 碎片计数 ----
    def ud_frag_target(self):
        return max(1, int(self.cfg.get("frag_need", 30) or 30))

    def ud_frag_short(self, target=None):
        t = target or self.ud_frag_target()
        return {n: t - self.ud_frags.get(n, 0) for n in UD_FRAGS if self.ud_frags.get(n, 0) < t}

    def ud_frag_text(self):
        return " ".join(f"{n}x{self.ud_frags.get(n, 0)}" for n in UD_FRAGS)

    def ud_trial_frag(self, trial_name):
        for frag, tn in UD_TRIALS.items():
            if tn == trial_name:
                return frag
        return None

    def ud_show_progress(self, p=None, room=None):
        if p is None:
            p = ud_parse_progress(self.html)
        txt = "海底 进度%s" % (f"{p}%" if p is not None else "?")
        if room:
            txt += f" · {room}"
        txt += " · " + self.ud_frag_text()
        self.set_progress(txt)

    # ---- 战斗 ----
    def ud_do_battle(self):
        """海底战斗: 无限刀(不设攻击次数上限, 用户要求『慢慢磨』), 只有胜利结算或角色被打死才停。
        打赢后点[继续]回房间 —— 绝不点[返回游戏], 那会提前离开副本(要求进度100%才撤离)。"""
        guard = 0
        won = False
        blank = 0
        while not self.stop_flag:
            self._pause_gate()
            self.ud_handle_blood()
            bad = ud_bad_debuff(self.html)
            if bad:
                if find_anchor(self.html or "", "神圣药水"):
                    self.log(f"怪状态[{bad}] → 使用神圣药水清除")
                    self.ud_click_text("神圣药水")
                else:
                    self.log(f"怪状态[{bad}], 但本页没有[神圣药水]可用")
            # [万能药] 海底也是副本, 同样只在这里用: 「你状态:(...)」出现
            # 诅咒5~10/虚弱5~10/制裁5~10 才点一次『万能药』, 其他状态忽略。
            badw = my_bad_status(self.html)
            if badw:
                if find_anchor(self.html or "", WANYAO_NAME):
                    self.log(f"你状态[{badw}] → 使用万能药解除")
                    self.ud_click_text(WANYAO_NAME)
                else:
                    self.log(f"你状态[{badw}], 但本页没有[万能药]可用")
            atk = find_exact_anchor(self.html or "", "攻击")
            if not atk:
                if "你战胜了" in page_text(self.html):
                    won = True
                    break
                blank += 1
                if blank >= 4:
                    txt = page_text(self.html)
                    if any(k in txt for k in DEATH_MARKS):
                        self.ud_deaths += 1
                        self._ud_dead_pending = True   # 主循环据此只计一次数, 并先点[继续]复活
                        self.log(f"!! 角色被打死/重伤(第{self.ud_deaths}次): {txt[:70]}")
                    else:
                        self.log("连续4次无『攻击』且未打赢, 该页不是战斗页: " + txt[:80])
                    return False
                self.log("战斗页瞬态(无『攻击』), 刷新重试")
                self.fetch(self.current_url)
                guard += 1
                continue
            blank = 0
            self.fetch(self._abs(atk[1]), "攻击")
            guard += 1
            fd = self.cfg.get("fight_delay", 50)
            if fd:
                time.sleep(fd / 1000.0)
        if not won:
            self.log(f"战斗未结束(打了{guard}刀仍未胜)")
            return False
        drops = ud_parse_drops(self.html)
        for name, qty in drops.items():
            self.ud_frags[name] = self.ud_frags.get(name, 0) + qty
            # 和其他副本一样走拾取统计: 本副本拾取汇总(界面) + 按小时拾取统计(界面)都要算上,
            # 只写 dg_drops 的话海底的掉落会从这两处漏掉。
            self.picked[name] = self.picked.get(name, 0) + qty
            self.dg_drops[name] = self.dg_drops.get(name, 0) + qty
            if hasattr(self, "sig_pickitem"):
                self.sig_pickitem.emit(self.name, name, qty)
            if name in UD_FRAGS:
                self.log(f"结算掉落[{name}x{qty}] → {self.ud_frag_text()}")
            else:
                self.log(f"结算掉落[{name}x{qty}](非目标碎片)")
        self.dg_kills += 1
        self.sig_dgkill.emit(self.name, (self.dg or {}).get("name", "龙族遗迹"), drops or {},
                             parse_exp(self.html))
        # 副本内打赢后点[继续]回房间; 找不到就重取房间页URL
        if not self.ud_click_text("继续", "继续"):
            self.log("结算页没有[继续], 重取房间页URL(不点返回游戏, 免得提前离开副本)")
            self.fetch(self.ud_room_url or self.ud_login_url or self.current_url, "回房间页")
        return True

    # ---- 试炼(刷碎片) ----
    def ud_open_trial(self, link):
        """点试炼入口 → 开启试炼 → 返回探险(此时房间变成试炼房)"""
        self.log(f"发现试炼入口[{link[0]}], 进入")
        self.fetch(self._abs(link[1]), f"点击[{link[0]}]")
        if find_anchor(self.html or "", "开启试炼"):
            self.ud_click_text("开启试炼")
            self.log("已开启试炼")
        elif find_anchor(self.html or "", "退出试炼"):
            self.log("试炼已处于开启状态")
        else:
            self.log("试炼页异常: " + page_text(self.html)[:120])
        self.ud_click_text("返回探险", "返回探险")
        if self.ud_in_trial_room():
            self.log(f"进入试炼房[{ud_room_name(self.html)}]")
        else:
            self.log("返回探险后不在试炼房: " + page_text(self.html)[:120])
        return True

    def ud_exit_trial(self):
        """点试炼入口 → 退出试炼 → 返回探险(回到原房间)"""
        link = ud_parse_trial_link(self.html)
        if not link:
            self.log("试炼房没找到试炼入口链接, 尝试直接返回探险")
            self.ud_click_text("返回探险", "返回探险")
            return False
        self.log(f"退出试炼[{link[0]}]")
        self.fetch(self._abs(link[1]), f"点击[{link[0]}]")
        if find_anchor(self.html or "", "退出试炼"):
            self.ud_click_text("退出试炼")
        self.ud_click_text("返回探险", "返回探险")
        return True

    def ud_farm_frags(self, need=None):
        """去对应试炼刷碎片, 刷到两种碎片各 frag_target(默认30)个。
        传入 need(如圣柱提示还差多少)时, 目标取 max(碎片目标, 还差的数量), 保证真够修。"""
        if need is None:
            need = self.ud_frag_short()
        target = max(self.ud_frag_target(), max(need.values()) if need else 0)
        if not need:
            self.log(f"两种碎片都已够{target}个, 无需刷")
            return True
        self.log("需刷碎片: " + " ".join(f"{k}还差{v}" for k, v in need.items()))
        done = set()
        tried = {}
        guard = 0
        max_guard = int(self.cfg.get("max_steps", 0) or 0) or 900
        while not self.stop_flag and guard < max_guard and self.ud_frag_short(target):
            self._pause_gate()
            if self.pausing and not self.ud_is_battle():
                if not self._pause_if_requested():
                    break
            guard += 1
            self.ud_handle_blood()
            if self.ud_is_battle():
                self.log("当前是战斗页, 先打完这场")
                self.ud_do_battle()
                continue
            if self.ud_is_trial_page():
                self.log("当前是试炼开启/退出页, 返回探险")
                self.ud_click_text("返回探险", "返回探险")
                continue
            if not self.ud_in_room():
                self.log("当前不在房间页, 回起点URL")
                self.fetch(self.ud_login_url)
                continue
            rn = ud_room_name(self.html)
            if self.ud_in_trial_room():
                frag = self.ud_trial_frag(rn)
                mon = ud_parse_enemy(self.html)
                enough = (frag is None) or (self.ud_frags.get(frag, 0) >= target)
                if mon and not enough:
                    self.log(f"打试炼怪[{mon[0]}]  碎片{self.ud_frag_text()}")
                    self.fetch(self._abs(mon[1]), f"打[{mon[0]}]")
                    self.ud_do_battle()
                    continue
                self.log(f"试炼[{rn}]已刷够, 退出试炼")
                self.ud_exit_trial()
                continue
            link = None
            for frag in self.ud_frag_short(target):
                tname = UD_TRIALS.get(frag)
                link = ud_parse_trial_link(self.html, tname)
                if link:
                    self.log(f"碎片[{frag}]还差, 去试炼[{tname}]")
                    break
            if link:
                self.ud_open_trial(link)
                continue
            if not self.ud_goto_next_room(done, tried):
                self.log("本房间没有可用路口, 回起点URL")
                self.fetch(self.ud_login_url)
        if self.stop_flag:
            return False
        if self.ud_in_trial_room() or self.ud_is_trial_page():
            self.ud_exit_trial()
        short = self.ud_frag_short(target)
        if short:
            self.log("!! 刷碎片未达标: " + " ".join(f"{k}还差{v}" for k, v in short.items()))
            return False
        self.log("刷碎片完成: " + self.ud_frag_text())
        return True

    def ud_farm_trial_room(self, frag):
        """已在试炼房: 反复打试炼怪直到该碎片够, 再退出试炼回原房间(供清怪阶段顺路刷碎片用)。"""
        target = self.ud_frag_target()
        guard = 0
        while not self.stop_flag and guard < 400:
            self._pause_gate()
            guard += 1
            self.ud_handle_blood()
            if self.ud_is_battle():
                self.ud_do_battle()
                continue
            if self.ud_is_trial_page():
                self.ud_click_text("返回探险", "返回探险")
                continue
            if not self.ud_in_trial_room():
                break
            if self.ud_frags.get(frag, 0) >= target:
                break
            mon = ud_parse_enemy(self.html)
            if not mon:
                break
            self.log(f"打试炼怪[{mon[0]}]  碎片{self.ud_frag_text()}")
            self.fetch(self._abs(mon[1]), f"打[{mon[0]}]")
            self.ud_do_battle()
        if self.ud_in_trial_room() or self.ud_is_trial_page():
            self.ud_exit_trial()
        self.ud_refresh_frags()
        ok = self.ud_frags.get(frag, 0) >= target
        self.log(f"顺路刷[{frag}]{'完成' if ok else '未达标'}: {self.ud_frag_text()}")
        return ok

    # ---- 修守护圣柱 ----
    def ud_open_pillar(self):
        if not self.ud_click_any(["守护圣柱"], "点击[守护圣柱]"):
            self.log("房间页没找到[守护圣柱]")
            return False
        return True

    def ud_back_to_room(self):
        self.ud_click_text("返回探险", "返回探险")
        if not self.ud_in_room():
            self.log("返回探险后不在房间页, 回起点URL")
            self.fetch(self.ud_login_url)

    def ud_parse_pillar_need(self, page):
        txt = page_text(page)
        need = {}
        for name in UD_TRIALS:
            if name not in txt:
                continue
            m = re.search(re.escape(name) + r"[^\d]{0,8}(\d+)\s*/\s*(\d+)", txt)
            if m:
                have, req = int(m.group(1)), int(m.group(2))
                if req > have:
                    need[name] = req - have
                continue
            m = re.search(re.escape(name) + r"[^\d]{0,4}[x×]\s*(\d+)", txt)
            if m:
                req = int(m.group(1))
                if req > self.ud_frags.get(name, 0):
                    need[name] = req - self.ud_frags.get(name, 0)
                continue
            if "不足" in txt:
                need[name] = max(0, self.ud_frag_target() - self.ud_frags.get(name, 0))
        return {k: v for k, v in need.items() if v > 0}

    def ud_default_pillar_need(self):
        n = self.ud_frag_target()
        return {name: n - self.ud_frags.get(name, 0) for name in UD_FRAGS if self.ud_frags.get(name, 0) < n}

    def ud_submit_pillar_repair(self):
        """在圣柱页提交修复。返回 (ok, need): ok=False 表示材料不足, need={碎片名: 还差几个}。"""
        self.log("圣柱状态: " + ud_parse_pillar_state(self.html))
        need = self.ud_parse_pillar_need(self.html)
        for key in ("修复圣柱", "提交修复", "提交材料", "提交", "修复"):
            hit = self.ud_click_any([key])
            if not hit:
                continue
            self.log(f"发现修复入口[{hit}], 提交修复")
            if "不足" in page_text(self.html):
                self.log("修复材料不足 → 需要去试炼刷碎片")
                return False, need or self.ud_default_pillar_need()
            self.log("修复已提交")
            return True, {}
        if "不足" in page_text(self.html):
            self.log("页面提示材料不足(没有修复按钮) → 需要去试炼刷碎片")
            return False, need or self.ud_default_pillar_need()
        self.log("没有修复按钮(圣柱状态正常), 无需修复")
        return True, {}

    def ud_repair_pillar(self, farm=True):
        """守护圣柱: 状态正常直接返回; 受损则提交修复; 材料不足时按 UD_TRIALS 去试炼刷够再回来修。"""
        if not self.ud_open_pillar():
            self.log("跳过修复")
            return
        ok, need = self.ud_submit_pillar_repair()
        if not ok:
            if not farm:
                self.log("!! 材料不足, 本次不刷(清怪阶段), 跳过修复")
                self.ud_back_to_room()
                return
            self.log("需刷碎片: " + " ".join(f"{k}x{v}" for k, v in need.items()))
            self.ud_back_to_room()
            self.ud_farm_frags(need)
            if not self.stop_flag and self.ud_in_room():
                self.ud_open_pillar()
                ok2, need2 = self.ud_submit_pillar_repair()
                if not ok2:
                    self.log("!! 刷完仍不足, 本次放弃修复: "
                             + (" ".join(f"{k}x{v}" for k, v in need2.items()) or "未知"))
        self.ud_back_to_room()

    # ---- 遍历房间 ----
    def ud_goto_next_room(self, done, tried):
        """走本节点的路口。『房间名 done + 方向 tried』双层剪枝: 每间每个方向只走一次,
        优先走『通往还没到过房间』的方向(往深处推进), 本间方向试尽就随机跳去别的房间。
        done 只影响走位偏好, 不阻止打怪(本副本的怪会原地刷新, 打不打只看本页有没有怪)。"""
        ex = ud_parse_exits(self.html)
        if not ex:
            return False
        rn = ud_room_name(self.html) or "?"
        tr = tried.setdefault(rn, set())
        cand = [e for e in ex if e[0] not in tr]
        if cand:
            fresh = [e for e in cand if e[1] not in done]
            d, t, h = fresh[0] if fresh else cand[0]
            tr.add(d)
            self.log(f"走[{d}:{t}] (本间已试{len(tr)}/{len(ex)}方向, 通往新房间{len(fresh)}个)")
        else:
            d, t, h = random.choice(ex)
            self.log(f"本间方向({len(ex)})已试尽 → 随机跳[{d}:{t}]去下一间继续推进")
        self.fetch(self._abs(h), f"走[{d}:{t}]")
        return True

    def ud_record_room(self):
        """把当前房间记进地图: 名字 / 出口(方向→目的地名) / 这里的怪。按房间名为主键
        (同一房间每次进出的URL cmd都不同, 出口目的地每次随机, 所以按多次见到取并集累积)。"""
        rn = ud_room_name(self.html) or "?"
        e = self.ud_room_map.setdefault(rn, {"name": rn, "exits": {}, "monsters": []})
        e["name"] = rn
        for d, t, _ in ud_parse_exits(self.html):
            e["exits"][d] = t
        mon = ud_parse_enemy(self.html)
        if mon and mon[0] not in e["monsters"]:
            e["monsters"].append(mon[0])
        return e

    def ud_load_map(self):
        try:
            with open(UD_MAP_PATH, "r", encoding="utf-8") as f:
                old = json.load(f)
            if isinstance(old, dict):
                for name, v in old.items():
                    if isinstance(v, dict):
                        v.setdefault("name", name)
                        v.setdefault("exits", {})
                        v.setdefault("monsters", [])
                return old
        except Exception as e:
            # 海底副本地图加载失败: 关键路径, 补节流日志
            self.log_throttled("ud_load_map",
                               "海底副本地图加载失败: %s" % e,
                               every=300)
        return {}

    def ud_log_map(self):
        """把探索出的地图并入落盘文件(跨轮次累积), 并按房间打日志。"""
        merged = {}
        try:
            with open(UD_MAP_PATH, "r", encoding="utf-8") as f:
                old = json.load(f)
            if isinstance(old, dict):
                merged = old
        except Exception as e:
            # 海底副本地图读取失败: 关键路径, 补节流日志
            self.log_throttled("ud_log_map_read",
                               "海底副本地图读取失败: %s" % e,
                               every=300)
        for name, v in self.ud_room_map.items():
            m = merged.setdefault(name, {"name": name, "exits": {}, "monsters": []})
            m.setdefault("exits", {})
            m.setdefault("monsters", [])
            for d, t in (v.get("exits") or {}).items():
                m["exits"][d] = t
            for mon in (v.get("monsters") or []):
                if mon not in m["monsters"]:
                    m["monsters"].append(mon)
        try:
            with open(UD_MAP_PATH, "w", encoding="utf-8") as f:
                json.dump(merged, f, ensure_ascii=False, indent=2)
        except Exception as e:
            # 海底副本地图写入失败: 关键路径, 地图丢失影响探索, 补节流日志
            self.log_throttled("ud_log_map_write",
                               "海底副本地图写入失败: %s" % e,
                               every=300)
        for name, v in merged.items():
            ex = " ".join(f"{d}→{t}" for d, t in (v.get("exits") or {}).items())
            self.log(f"地图[{name}] 出口: {ex or '—'}  怪: {'/'.join(v.get('monsters') or []) or '—'}")

    # ---- 入本: 深海探秘下潜 / 航行 ----
    def ud_dive_down(self):
        """深海探秘下潜: 反复点『继续潜水』, 遇遭遇战先打完, 直到出现『进入探秘』。"""
        self.log("深海探秘: 开始下潜")
        guard = int(self.cfg.get("dive_max", 40))
        n = 0
        while not self.stop_flag and n < guard:
            self._pause_gate()
            if find_anchor(self.html or "", "进入探秘"):
                self.log(f"下潜到达洞口(共{n}次)")
                return True
            if find_anchor(self.html or "", "去战斗"):
                self.log("下潜途中遭遇怪, 先打完")
                self.ud_click_any(["去战斗"], "去战斗")
                self.ud_do_battle()
                n += 1
                continue
            if find_anchor(self.html or "", "前往探寻"):
                self.log("潜水途中发现龙族遗迹, 点[前往探寻]")
                self.ud_click_any(["前往探寻"], "前往探寻")
                n += 1
                continue
            if find_anchor(self.html or "", "进入洞口"):
                self.ud_click_any(["进入洞口"], "进入洞口")
                n += 1
                continue
            if not self.ud_click_any(["继续潜水", "继续下潜", "继续探秘"], "下潜"):
                self.log("!! 下潜中断: 本页没有『继续潜水/继续下潜/进入探秘』")
                self.log("   页面预览: " + page_text(self.html)[:120])
                return False
            n += 1
        if not self.stop_flag:
            self.log(f"!! 下潜{n}次仍未到洞口, 中止")
        return False

    def ud_resume_in_dungeon(self):
        """已在海底副本内(探险/潜水/探秘页)时, 一路点到房间页。返回 True=已站到房间页。"""
        for _ in range(4):
            if self.ud_in_room():
                return True
            self.ud_dive_down()
            if self.ud_in_room():
                return True
            if self.ud_click_any(["进入探秘", "继续探秘"], "进入探秘") and self.ud_in_room():
                return True
        return self.ud_in_room()

    def ud_resolve_encounter(self):
        """航行遭遇(如海盗船): 一律选『不管，继续航行』(不打架, 专心赶路)。返回 True=处理了。"""
        a = find_anchor(self.html or "", "不管，继续航行") or find_anchor(self.html or "", "继续航行")
        if not a:
            return False
        self.log(f"航行遭遇: 选[{a[0]}]继续赶路(不打架)")
        self.ud_click_any([a[0]], "继续航行")
        return True

    # ---- 坏血病(出航途中概率中招, 不管会掉体力致死; 朗姆酒解除) ----
    def ud_use_bag_item(self, name):
        """『物品』→『药品』→ 找到 name 点进去 → 点『使用』。返回 True=已点到『使用』。
        航行页上本来就有『物品』入口(实测), 所以海上也能开背包吃药; 找不到该物品返回 False。"""
        if not self._open_bag_entry():
            self.log(f"用[{name}]: 到不了『物品』入口")
            return False
        for k in ("物品", "药品"):
            if not self.dg_click(k):
                self.log(f"用[{name}]: 路径缺失[{k}]")
                return False
        found = False
        for _ in range(8):
            a = find_anchor(self.html or "", name)
            if a:
                self.fetch(self._abs(a[1]), f"点[{name}]")
                found = True
                break
            nxt = find_anchor(self.html or "", "下一页")
            if not nxt:
                break
            self.fetch(self._abs(nxt[1]), "药品翻页")
        if not found:
            self.log(f"背包药品栏没有[{name}]")
            return False
        # 物品详情页上解除用的是 [使用] 链接(实测原文), 少数服可能做成按钮, 两种都试
        if self.dg_click("使用", None, f"使用[{name}]") or self.submit_button("使用", f"使用[{name}]"):
            return True
        self.log(f"!! [{name}]页没有『使用』按钮, 该页链接: " + link_texts(self.html or ""))
        return False

    def ud_buy_rum_at_venice(self):
        """背包没有朗姆酒时: 先返航上岸 → 传送威尼斯 → 城内地图 → 商店 → 商人 → 购买药品 →
        买朗姆酒×100 → 回泉州。返回 True=买完(人停在泉州码头/城内)。"""
        # 脱身到有导航入口的地图页: 背包/物品详情这类页先点『返回游戏』回上一页; 还在海上
        # (航行页/遭遇页)就返航上岸 —— 海上点不动『码头/传送』(用户口径: 没朗姆酒就返航回去买)。
        for _ in range(4):
            if self.stop_flag:
                return False
            if (find_anchor(self.html or "", "码头")
                    or find_anchor(self.html or "", "城内地图")):
                break
            if self.ud_at_sea() or self.ud_on_voyage():
                self.log("在海上, 先返航上岸再去买朗姆酒")
                self._sail_off_sea()
                continue
            if not self.ud_click_any(["返回游戏", "返回"], "回游戏"):
                break
        # 传送要从码头页起步(城市名也只在码头页显示)
        if not find_anchor(self.html or "", "码头"):
            if find_anchor(self.html or "", "城内地图"):
                self.dg_click("城内地图", None, "回城")
            if find_anchor(self.html or "", "码头"):
                self.dg_click("码头", None, "到码头")
        city = self.current_city()
        if city != "威尼斯":
            self.log(f"当前在[{city or '未知'}], 传送威尼斯买朗姆酒")
            for k in ("码头", "传送", "欧洲", "威尼斯"):
                if self.stop_flag:
                    return False
                self.dg_click(k)
        if self.current_city() != "威尼斯":
            self.log(f"!! 没到威尼斯(当前[{self.current_city() or '未知'}]), 买朗姆酒失败")
            return False
        if not self.goto_buy_drugs():
            self.log("!! 威尼斯找不到『商店→商人→购买药品』, 买朗姆酒失败")
            return False
        self.buy_item_at_store(RUM_NAME, RUM_BUY, stop_on_limit=False)
        self.back_to_city()
        # 人还在威尼斯: 从威尼斯的『出航』页不会列出威尼斯这个目的地, 这样回不去海底副本。
        # 传送回泉州(家港), 让上层重新走『泉州→出航→威尼斯』。
        if self.current_city() == "威尼斯":
            if find_anchor(self.html or "", "城内地图"):
                self.dg_click("码头", None, "到码头")
            for k in ("码头", "传送", "东亚", "泉州"):
                if self.stop_flag:
                    break
                self.dg_click(k)
        return True

    def ud_handle_scurvy(self):
        """出航途中概率中『坏血病』: 不管会一路掉体力直到角色死亡, 复活后 DEBUFF 仍在。
        处理顺序(用户口径): ① 遭遇页先点『不管，继续航行』回到航行页; ② 背包有朗姆酒 →
        『物品→药品→朗姆酒→使用』解除, 继续任务; ③ 没有 → 返航上岸 → 传送威尼斯 → 城内地图
        → 商店 → 商人 → 买朗姆酒×100 → 使用 → 继续任务。
        返回 True=检测到坏血病并已处理(页面已被带离航行页, 调用方需重新导航/出航)。"""
        if SCURVY_MARK not in page_text(self.html or ""):
            return False
        if self.stop_flag:
            return False
        if time.time() < getattr(self, "_scurvy_cool", 0):
            return False
        self._scurvy_cool = time.time() + SCURVY_COOL
        self.log("!! 检测到『坏血病』DEBUFF(不管会掉体力致死), 去背包用朗姆酒解除")
        # 海盗船遭遇页上没有『物品』入口, 先选『不管，继续航行』回到航行页
        for _ in range(3):
            if self.stop_flag:
                return True
            if (find_anchor(self.html or "", "物品") or find_anchor(self.html or "", "码头")
                    or find_anchor(self.html or "", "城内地图")):
                break
            if not self.ud_resolve_encounter():
                break
        if self.ud_use_bag_item(RUM_NAME):
            self.log("已使用朗姆酒, 坏血病解除")
            self.ud_click_any(["返回游戏", "返回"], "回游戏")
            return True
        self.log(f"背包没有朗姆酒 → 返航上岸, 传送威尼斯购买x{RUM_BUY}")
        if not self.ud_buy_rum_at_venice():
            self.log("!! 买朗姆酒失败, 请人工处理坏血病")
            return True
        if self.ud_use_bag_item(RUM_NAME):
            self.log("已买到并使用朗姆酒, 坏血病解除")
            self.ud_click_any(["返回游戏", "返回"], "回游戏")
        else:
            self.log("!! 买到朗姆酒但使用失败, 请人工确认")
        return True

    def ud_enter_dungeon(self, city):
        """从主城/任意页自动走到海底副本房间页。返回 True=已站到房间页。"""
        self.log(f"=== 自动入本: 主城 → 城内地图 → 码头 → 出航 → {city} → 探险 ===")
        # 入本途中(补给/出航等导航之后)游戏可能把页面顶成『你已经受伤,请先治疗』——
        # 这一页会吞掉后面所有导航, 先治疗再继续。
        if not self.check_injured():
            return False
        # 入本阶段(出航/航行等)没有战斗页, 用户点『暂停』就地挂起, 不用等进房间清怪才生效。
        self._pause_gate()
        if self.pausing and not self._pause_if_requested():
            return False
        for _ in range(6):
            if self.ud_resolve_encounter():
                continue
            if (find_anchor(self.html or "", "城内地图") or find_anchor(self.html or "", "码头")
                    or self.ud_on_voyage()):
                break
            if not self.ud_click_any(["返回游戏"], "回主城"):
                break
        if self.ud_on_voyage():
            self.log("已在航行页(船在海上), 跳过『城内地图→码头→出航』")
        else:
            if not find_anchor(self.html or "", "码头"):
                self.ud_click_any(["城内地图"], "进『城内地图』")
            if not self.ud_click_any(["码头"], "到『码头』"):
                self.log("!! 入本中断: 到不了『码头』, 页面预览: " + page_text(self.html)[:100])
                # 规则失手 → 让 AI 从本页挑一条最像『去码头』的链接; 点到出口才继续, 否则照旧放弃
                if not self._ai_assist("本页找不到『码头』入口, 帮我在本页挑一条最像『前往码头』的链接"):
                    return False
                if not (find_anchor(self.html or "", "码头") or find_anchor(self.html or "", "出航")
                        or find_anchor(self.html or "", "传送") or self.ud_on_voyage()):
                    return False
            if not self.ud_click_any(["出航", "传送"], "出航"):
                self.log("!! 入本中断: 码头页没有『出航/传送』入口")
                if not self._ai_assist("本页找不到『出航/传送』入口, 帮我在本页挑一条最像『出航』的链接"):
                    return False
                if not (find_anchor(self.html or "", "出航") or find_anchor(self.html or "", "传送")):
                    return False
            # 号本身已经在目的地城市时, 出航页不会列出这个目的地。这时别硬点『立即出航』
            # (那会随便开去别的城市), 直接放弃 —— 回挂机后 go_home 会把号传回泉州, 下次从泉州出航就正常了。
            if not self.ud_click_any([city], f"选目的地[{city}]"):
                self.log(f"!! 入本中断: 出航页没有目的地『{city}』(号已在{city}时不会有这项)。"
                         f"本次放弃, 回挂机后自动传回泉州, 下次从泉州出航")
                return False
            self.ud_click_any(["立即出航", "确定", "确认"], "确认出航")
        if not self.ud_on_voyage():
            self.ud_click_any(["自动航行"], "开启自动航行")
        waited = 0
        while not self.stop_flag and waited < 900:
            self._pause_gate()
            if self.pausing and not self._pause_if_requested():
                return False
            if self.ud_handle_scurvy():
                # 出航途中中了坏血病: 已上岸用朗姆酒解除, 页面被带回码头/城里 → 重新从码头出航。
                # 用计数器兜底, 免得一晚反复中招时无限自我递归。
                if getattr(self, "_ud_scurvy_retry", 0) >= 3:
                    self.log("!! 出航途中反复中坏血病(已重试3次), 本次放弃入本")
                    self._ud_scurvy_retry = 0
                    return False
                self._ud_scurvy_retry = getattr(self, "_ud_scurvy_retry", 0) + 1
                self.log("坏血病已处理, 重新从码头出航")
                ok = self.ud_enter_dungeon(city)
                self._ud_scurvy_retry = 0
                return ok
            if self.ud_resolve_encounter():
                waited += 1
                continue
            if self.ud_on_voyage():
                break
            self.fetch(self.current_url)
            waited += 1
            time.sleep(1)
        if not self.ud_on_voyage():
            self.log("!! 入本中断: 没等到航行页的『探险』入口, 页面预览: " + page_text(self.html)[:100])
            return False
        self.ud_click_any(["探险"], "点『探险』")
        txt = page_text(self.html)
        if "已探寻过" in txt or "明天再来" in txt:
            self.log("!! 该号今天已探寻过海底遗迹(每日一次), 入本中止")
            # 记住日期: 当天后续轮次直接在开局跳过, 不再白跑传送/出航/潜水几十步
            self._ud_daily_date = time.strftime('%Y-%m-%d')
            self.ud_daily_done = True
            return False
        return self.ud_resume_in_dungeon()

    # ---- 领奖 / 撤离返航 ----
    def ud_claim_reward(self):
        """点『领奖』领奖离开副本 —— 只在进度100%时点(没到100%点了也领不到)。"""
        hit = self.ud_click_any(["领奖"])
        if not hit:
            self.log("进度100%, 但本页没找到[领奖]入口")
            return False
        self.log(f"进度100% → 点[{hit}]")
        txt = page_text(self.html)
        if any(k in txt for k in ("获得", "恭喜", "奖励")):
            self.log("领奖结果: " + txt[:120])
        else:
            self.log("领奖后页面: " + txt[:120])
        return True

    def ud_exit_and_sail_home(self):
        """收尾: 撤离出本 → 回海上 → 航行够200海里 → 返航掉头 → 一路航到泉州码头。
        不管撤离成不成功, 最后都走一次 ud_sail_home_from_sea —— 船留在海上会让下个副本的
        『城内地图/码头』导航一步都走不动; 船已经在城里时 ud_sail_home_from_sea 自己会跳过。"""
        self.log("收尾: 撤离出本 → 航行返航回泉州")
        self.in_dungeon = False
        if not self.ud_on_voyage():
            for _ in range(6):
                if self.stop_flag:
                    break
                if self.ud_is_battle():
                    self.ud_do_battle()
                    continue
                if self.ud_in_room():
                    break
                if self.ud_in_undersea():
                    if not self.ud_resume_in_dungeon():
                        break
                    continue
                if not self.ud_click_any(["返回游戏", "返回"], "返回游戏"):
                    break
            if self.ud_in_room():
                if self.ud_click_any(["撤离"], "点[撤离]"):
                    if "确定撤离" in page_text(self.html):
                        self.ud_click_any(["确定撤离"], "点[确定撤离]")
                    if "撤离成功" in page_text(self.html):
                        self.ud_click_any(["返回游戏"], "返回游戏")
                else:
                    self.log("撤离: 本页没有[撤离]入口(可能已领奖出本), 跳过撤离")
            else:
                self.log("撤离: 没能回到副本房间页(可能已领奖出本), 跳过撤离")
        self.ud_sail_home_from_sea()

    def ud_at_sea(self):
        """船还在海上: 航行页、或探险完『探险』链接已消失的探险结果页都算。
        用航海入口『自动航行/返航/海里』判定, 比 ud_on_voyage 宽松, 免得船滞留海上。"""
        if self.ud_in_room():
            return False
        txt = page_text(self.html)
        return ("自动航行" in txt or "海里" in txt
                or find_anchor(self.html or "", "返航") is not None)

    def ud_sail_home_from_sea(self):
        """船已在海上时: 航行够200海里 → 返航掉头 → 一路航到泉州码头。
        撤离出本、以及『今日已探寻过』提前中止这两条路都会调它, 保证船不留海上
        (船留海上时下个副本的『城内地图/码头』导航一步都走不动)。"""
        if not self.ud_on_voyage() and self.ud_at_sea():
            # 还在海上但『探险』链接已消失(已探寻过) → 点返回游戏/继续航行把航行页拉回来
            for _ in range(3):
                if self.stop_flag or self.ud_on_voyage():
                    break
                if not self.ud_click_any(["返回游戏", "继续航行", "返回"], "回航行页"):
                    break
        if not self.ud_on_voyage():
            if self.ud_at_sea():
                # 中途航行页(只有『航行/自动航行/返航』, 没有『探险』): ud_on_voyage() 判不出来,
                # 交给 _sail_off_sea 直接点『返航』掉头回出发港 —— 否则这趟船会一直留在海上,
                # 之后所有『城内地图/码头』导航一步都走不动(日志实锤: 黑土 玛雅潘→威尼斯)。
                self._sail_off_sea()
            # 既不在航行页也不在海上(人已上岸/在码头): 本就无需返航, 静默收尾即可。
            # 以前这里打「不在航行页, 跳过返航」, 正常收尾也刷一条, 看着像异常(2026-10-08 用户反馈噪音)。
            return
        sailed = 0
        guard = 0
        while self.ud_on_voyage() and not self.stop_flag and guard < 60:
            self._pause_gate()
            if self.ud_handle_scurvy():
                return                      # 中坏血病: 已上岸用朗姆酒解除, 返航交给上层重新导航
            if sailed >= UD_VOYAGE_MIN:
                break
            guard += 1
            if not self.ud_click_any(["航行"], f"航行(第{guard}次, 已{sailed}海里)"):
                break
            d = ud_parse_sailed(self.html)
            if d:
                sailed += d
        self.log(f"已航行{sailed}海里(返航门槛{UD_VOYAGE_MIN}海里)")
        for _ in range(8):
            self._pause_gate()
            if self.stop_flag or not self.ud_on_voyage():
                break
            self.ud_click_any(["返航"], "点[返航]")
            txt = page_text(self.html)
            if "返航成功" in txt:
                self.log("返航成功(已掉头回泉州)")
                self.ud_click_any(["返回游戏"], "返回游戏")
                break
            if "至少航行200海里" in txt:
                self.log("返航被拒(还没够200海里), 继续航行")
                self.ud_click_any(["继续航行"], "继续航行")
                self.ud_click_any(["航行"], "再航行一次")
                continue
            break
        guard = 0
        while self.ud_on_voyage() and not self.stop_flag and guard < 400:
            self._pause_gate()
            if self.ud_handle_scurvy():
                return                      # 中坏血病: 已上岸用朗姆酒解除, 返航交给上层重新导航
            r = ud_parse_remaining(self.html)
            if r is not None and r <= 0:
                break
            guard += 1
            if not self.ud_click_any(["航行"], f"回航(第{guard}次, 剩余{r})"):
                break
        self.log("仍在海上(未进港)" if self.ud_on_voyage() else "已航行到港, 收尾完成")

    def _sail_off_sea(self):
        """回挂机点专用: 把船开下海(点『返航』掉头回出发港)。
        航行页(带『探险』)走 ud_sail_home_from_sea 的正规返航; 只有『航行/自动航行/返航』
        没有『探险』的中途航行页, ud_on_voyage() 判不出来, 就直接点『返航』——
        被拒(『至少航行200海里』)就先『继续航行/航行』几下再返。
        (日志实锤: 黑土 玛雅潘→威尼斯 途中卡死, 回挂机点反复『当前页没有城内地图』。)"""
        if self.ud_on_voyage():
            self.ud_sail_home_from_sea()
            return
        for _ in range(10):
            self._pause_gate()
            if self.stop_flag or not self.ud_at_sea():
                return
            if self.ud_handle_scurvy():
                return                      # 中坏血病: 已上岸用朗姆酒解除, 返航交给上层重新导航
            self.ud_click_any(["返航"], "点[返航]回出发港")
            txt = page_text(self.html)
            if "返航成功" in txt:
                self.log("返航成功(已掉头回出发港)")
                self.ud_click_any(["返回游戏"], "返回游戏")
                return
            if "至少航行200海里" in txt:
                self.ud_click_any(["继续航行"], "继续航行")
                self.ud_click_any(["航行"], "再航行一次")
                continue
            self.ud_click_any(["航行"], "航行")

    # ---- 阶段1: 逐房间清怪 ----
    def ud_clear_rooms(self):
        """一路走一路打, 直到进度100%领奖; 顺路把下次进本的碎片也刷够。
        本副本的怪会『原地刷新』—— 同一间房清掉后立刻又刷出同一只怪, 所以『遇怪就打,
        不管这间房之前打没打过』; 只有本页没怪时才换下一间找怪。"""
        self.log("阶段1: 逐房间清怪(遇怪就打, 因为怪会原地刷新; 没怪才换房间), 直到进度100%再领奖")
        self.ud_cleared = False
        if self.ud_in_room():
            self.ud_refresh_frags()
        steps = 0
        max_steps = int(self.cfg.get("max_steps", 0) or 0)   # 0=不限步数, 跑到进度100%为止
        lost = 0
        done = set()
        tried = {}
        last_p = None       # 循环内最后一次读到的有效进度(领奖后主页进度字样会消失, 结束日志用它)
        while not self.stop_flag and (max_steps <= 0 or steps < max_steps):
            self._pause_gate()
            # 用户点『暂停』: 只在「当前不在战斗中」时落地 —— 也就是把这只怪打完再暂停,
            # 和主脚本 fight_all 的两段式暂停一致(否则海底一场要磨很久, 暂停半天不生效)。
            if self.pausing and not self.ud_is_battle():
                if not self._pause_if_requested():
                    break
            self.ud_handle_blood()
            p = ud_parse_progress(self.html)
            if p is not None:
                last_p = p
                self.ud_show_progress(p, ud_room_name(self.html))
                if p >= 100:
                    self.log("主页显示『请击败所有敌人(进度:100%)』→ 海底副本已通关")
                    # 领奖撤离前先把下次进本修圣柱的两种碎片刷够。阶段1只是顺路刷,
                    # 实测靠随机走位有约六成号走到通关也没经过幻镜迷城(幻金矿石碎片x0),
                    # 下次进本阶段0还得折返补刷约1分半; 这里统一补一次。
                    # [v2.7] 去掉 not ud_tili_dry 门控: 体力宝只影响回血, 试炼怪很弱且碎片掉落与
                    #        体力宝无关; 旧逻辑在体力宝耗尽时会连这个兜底补刷一起跳过, 导致
                    #        (冬天 2026-12-17 实锤)幻金x0也照常领奖退出。通关后无条件补刷。
                    short = self.ud_frag_short()
                    if short and not self.stop_flag:
                        self.log("领奖前补齐下次修圣柱储备: "
                                 + " ".join(f"{k}还差{v}" for k, v in short.items()))
                        self.ud_farm_frags(short)
                        if not self.ud_in_room():
                            self.fetch(self.ud_login_url, "补刷后回房间页领奖")
                    self.ud_claim_reward()
                    self.ud_cleared = True
                    break
            if self.ud_is_battle():
                self.log("当前是战斗页, 先打完这场")
                self.ud_do_battle()
                steps += 1
                continue
            if self.ud_is_trial_page():
                self.log("当前是试炼页, 退出返回探险")
                if find_anchor(self.html or "", "退出试炼"):
                    self.ud_click_text("退出试炼")
                self.ud_click_text("返回探险", "返回探险")
                steps += 1
                continue
            if not self.ud_in_room():
                txt = page_text(self.html)
                self.in_dungeon = False
                if any(k in txt for k in DEATH_MARKS):
                    # 死亡页链接是[继续|返回游戏], [继续]才是复活入口。死亡状态不解除时,
                    # 刷新/重进拿到的永远是同一张死亡页 —— 旧逻辑点[返回游戏]再重进, 会把
                    # 同一次死亡重复计数并空转10轮(2026-10-12暧昧实锤: 实死1次被记11次)。
                    if not getattr(self, "_ud_dead_pending", False):
                        self.ud_deaths += 1
                        self._ud_dead_pending = True
                        self.log(f"!! 角色被打死/重伤(第{self.ud_deaths}次), 点[继续]复活")
                    else:
                        self.log("仍处死亡状态, 继续点[继续]复活")
                    if not self.ud_click_text("继续", "复活[继续]"):
                        self.ud_click_any(["返回游戏"], "死亡页无[继续], 返回游戏")
                    time.sleep(1)
                    self.fetch(self.ud_login_url, "复活后重进副本")
                    steps += 1
                    lost += 1
                    if lost >= 6:
                        self.log("复活后连续6次回不到副本, 结束清怪(今日限一次, 本次放弃)")
                        break
                    continue
                self._ud_dead_pending = False   # 已回到正常非房间页, 死亡状态解除
                lost += 1
                # 人已经不在房间页了(被打死/被弹飞) → 延时切回「副本外≥500ms」,
                # 否则还挂着副本内的 50ms 一路快刷, 重进副本时页面会识别失败。
                self.log(f"当前不在房间页(第{lost}次), 点返回游戏回地图再重进副本")
                self.ud_click_any(["返回游戏", "返回"], "返回游戏")
                self.fetch(self.ud_login_url, "重进副本")
                steps += 1
                if lost >= 10:
                    self.log("连续10次回不到房间页, 结束清怪")
                    break
                continue
            lost = 0
            self._ud_dead_pending = False   # 回到房间页, 死亡状态彻底解除
            self.in_dungeon = True
            rn = ud_room_name(self.html)
            self.ud_show_progress(p, rn)
            if self.ud_in_trial_room():
                self.log("已在试炼房, 退出试炼")
                self.ud_exit_trial()
                steps += 1
                continue
            self.ud_record_room()            # 先记地图(有没有怪都记)
            # 顺路刷碎片: 遍历到这间房时, 若本房正好有某种还缺的碎片对应的试炼入口, 就顺手进去打够再出来。
            if self.ud_frag_short() and rn not in done and not self.ud_tili_dry:
                for frag in list(self.ud_frag_short()):
                    tname = UD_TRIALS.get(frag)
                    link = ud_parse_trial_link(self.html, tname) if tname else None
                    if not link:
                        continue
                    self.log(f"顺路刷碎片: [{frag}]还差{self.ud_frag_short()[frag]} → 进试炼[{tname}]")
                    self.ud_open_trial(link)
                    self.ud_farm_trial_room(frag)
                    steps += 1
                    break
            mon = ud_parse_enemy(self.html)
            if mon:
                # 怪会原地刷新: 不看『这间房打没打过』, 只要本页有怪就打
                self.log(f"房间[{rn}] 打怪[{mon[0]}] 进度{p if p is not None else '?'}%")
                self.fetch(self._abs(mon[1]), f"打[{mon[0]}]")
                self.ud_do_battle()
                done.add(rn)
                steps += 1
                continue
            done.add(rn)                  # 空房间也记上, 避免反复进出空房打转
            if not self.ud_goto_next_room(done, tried):
                self.log("当前房间没有可走的路口, 结束清怪")
                break
            steps += 1
        self.ud_log_map()
        if self.stop_flag:
            self.log("已停止")
        elif max_steps > 0 and steps >= max_steps:
            self.log(f"达到最大步数{max_steps}, 结束")
        if self.ud_deaths:
            self.log(f"本次共被打死/重伤 {self.ud_deaths} 次")
        # 领奖后主页不再显示进度, ud_parse_progress 会返回 None → 用循环内最后有效值收尾
        fin_p = ud_parse_progress(self.html)
        self.log(f"本次结束: 进度{fin_p if fin_p is not None else last_p}%  下次进本碎片储备 {self.ud_frag_text()}")

    # ---- 入口: 海底副本完整流程 ----
    def ud_run_dungeon(self, d):
        """海底副本《龙族遗迹》完整流程。返回 True=跑完(进度100%); False=失败/今日已打。
        今日已打(探险页提示『已探寻过』)时置 self.daily_skipped=True, 让外层跳过并回挂机。"""
        self.log("=== 海底副本《龙族遗迹》开始 ===")
        # 当日已探寻过(每日一次) → 开局直接跳过, 传送/补给/出航全免
        # (晨报实锤2026-10-10: 4个号都白跑一趟才在中止点发现"已探寻过")
        if getattr(self, "_ud_daily_date", None) == time.strftime('%Y-%m-%d'):
            self.daily_skipped = True
            self.log("《龙族遗迹》今日已探寻过(当日记忆), 直接跳过并回挂机")
            return False
        # 受伤页(被怪打死/坏血病致死复活): 游戏会把补给/入本等所有导航都踢回『你已经受伤,
        # 请先治疗』, 这时硬走海底入本只会一路"未找到"然后放弃本副本(日志实锤: 思雨 带伤走
        # 《龙族遗迹》, 码头页找不到『出航/传送』→ 自动入本失败)。进本前先去神父处治疗。
        if not self.check_injured():
            return False
        self.ud_frags = {}
        self.ud_deaths = 0
        self._ud_dead_pending = False   # 死亡未复活标记: 同一次死亡只计一次数
        self.ud_tili_dry = False
        self.ud_cleared = False
        self.ud_daily_done = False
        self.ud_room_map = self.ud_load_map()
        self.ud_room_url = None
        # 海底流程专用的「重进副本」URL。绝不写 self.login_url —— 那是挂机循环卡住时的重置URL,
        # 被海底房间URL覆盖后, 副本结束回挂机时一重置就会跳回海底房间页。
        self.ud_login_url = self.url
        self._ud_bag_form = None
        self._ud_bag_tab_url = None
        self._ud_tili_probe = 0
        self._ud_tili_refill = 0
        self.set_progress("")
        city = (d.get("city") or "威尼斯").strip()
        self.in_dungeon = False
        if self.ud_in_room():
            self.ud_save_room()
            self.ud_login_url = self.current_url
            self.ud_room_url = self.current_url
            self.in_dungeon = True
            self.log(f"起点已是副本房间页[{ud_room_name(self.html)}], 跳过补给与入本")
        elif self.ud_in_undersea():
            self.log("起点已在海底副本内(潜水/探秘页), 跳过补给与入本, 直接继续探秘进房间")
            if not self.ud_resume_in_dungeon():
                self.log("继续探秘失败, 结束")
                return False
            self.ud_login_url = self.current_url
            self.ud_room_url = self.current_url
            self.in_dungeon = True
        else:
            if self.ud_is_battle():
                self.log("起点是战斗页(遇怪URL), 先打完这只怪再走补给")
                self.ud_do_battle()
            self.log("--- 打本前补给 ---")
            # 进本前先查坏血病残留(复活后DEBUFF仍在): 当前页文案若带着『坏血病』
            # 就趁在岸上先解掉 —— 别等出航掉血才发现, 海上处理要多跑一趟返航威尼斯。
            # 页面没有坏血病文案时这是纯文本判断, 零成本。
            self.ud_handle_scurvy()
            # [v2.9] 海底补给发生在出航前(人在泉州), 泉州商店不卖万能药 → 不补, 用背包存货。
            self.ensure_supplies(want_wanyao=False)
            self.log("--- 打本前修装 ---")
            self.repair()
            # 进海底前确认队伍: 打完前面几个副本后队伍可能已经散了, 海底全程吃不到20%攻防加成。
            # ensure_team 自带检测 —— 已在队伍里就只瞄一眼队伍页、不会重复加入/创建。
            self.ensure_team()
            if not self.ud_enter_dungeon(city):
                if self.ud_daily_done:
                    self.daily_skipped = True
                    self.log("《龙族遗迹》今日已探寻过, 跳过并回挂机")
                else:
                    self.log("自动入本失败, 本副本放弃")
                if not self.stop_flag:
                    self.ud_sail_home_from_sea()   # 已出海, 先返航回泉州, 免得下个副本导航全废
                return False
            self.ud_login_url = self.current_url
            self.ud_room_url = self.current_url
            self.in_dungeon = True
            self.log(f"已进入副本房间: {ud_room_name(self.html)}")

        self.ud_show_progress(None, ud_room_name(self.html))

        # 阶段0: 修守护圣柱(用上次储备的碎片, 去掉攻防-30%的debuff)
        if self.cfg.get("do_repair", True) and self.ud_in_room():
            self.log("阶段0: 修守护圣柱(消耗上次储备的碎片)")
            self.ud_refresh_frags()
            self.ud_repair_pillar(farm=True)

        # 阶段1: 逐房间清怪, 进度100%才领奖
        self.ud_clear_rooms()

        ok = bool(self.ud_cleared)
        if ok:
            self.log("《龙族遗迹》进度100%, 通关")
        else:
            self.log("《龙族遗迹》未到100%就结束(可能被打断/无路口)")
        if not self.stop_flag:
            self.ud_exit_and_sail_home()
        return ok


# ============================================================
# 角色识别
# ============================================================
class RoleIdentify(QThread):
    done = pyqtSignal(str, str)     # (角色名, 错误信息)

    _NAME_RE = re.compile(r'昵称[：:]*\s*<a[^>]*>([^<]+)</a>')

    # 昵称只在「状态」页有。遇怪URL经常只返回极简提示页（例如
    # 「野怪不存在或已消失！」），整页只有一个「返回游戏」链接。
    # 所以按优先级跟着这些只读页面走，直到读到昵称为止。
    _NAV_ORDER = ("状态", "返回游戏", "城内地图", "帮助", "物品", "装备",
                  "聊天", "排行", "军团", "好友", "宠物", "队伍", "任务")
    _MAX_HOPS = 3
    _MAX_REQ = 8

    def __init__(self, url):
        super().__init__()
        self.url = url

    def _fetch(self, sess, url):
        r = gated_get(sess, url)
        return decode_page(r)

    def _name_in(self, page):
        m = self._NAME_RE.search(page or "")
        if m:
            nm = strip_tags(m.group(1)).strip()
            if nm and "昵称" not in nm:
                return nm
        return ""

    def run(self):
        name, err = "", ""
        try:
            sess = new_session()
            seen = set()
            queue = [(self.url, 0)]
            reqs = 0
            while queue and reqs < self._MAX_REQ and not name:
                url, depth = queue.pop(0)
                if url in seen:
                    continue
                seen.add(url)
                reqs += 1
                page = self._fetch(sess, url)
                name = self._name_in(page)
                if name or depth >= self._MAX_HOPS:
                    continue
                found = {}
                for a in extract_anchors(page):
                    if a['text'] in self._NAV_ORDER and a['text'] not in found:
                        found[a['text']] = a['href']
                for t in self._NAV_ORDER:            # 按优先级入队，「状态」最优先
                    if t in found:
                        queue.append((resolve(found[t]), depth + 1))
            if not name:
                err = "没识别到角色名，请确认这个URL能打开游戏页面"
        except Exception as e:
            err = "识别失败: %s" % e
        self.done.emit(name, err)


class UrlDiscover(QThread):
    """只给一个游戏页 URL, 实机导航自动找出「遇怪URL」与「修装URL」。

    实测路线(2026-10-08 测试号真机):
      ① 起始页若在战斗中(页上有「攻击」): 一直打到结算页 →「返回游戏」→ 回到地图页;
         状态页/结算页这类没有导航入口的页, 也先点「返回游戏」脱困再继续。
      ② 遇怪URL = 花场页「你看到: … 请选择路口」区间里第一个怪物链接的 href
         (花场上的怪物链接是可重复进入的战斗入口, 和手填的遇怪URL是同一种)。
      ③ 修装URL =「城内地图」→「铁匠铺」→「铁匠」→「修理装备」进修理页
         →「一键修理装备」链接的 href (该链接一打开就自动修好, 和用户手填的
         修装URL是同一种令牌; 「修理装备」本身只是菜单链接, 打开是修理列表页)。

    任一步走不过去就返回空串, 由界面保留原值 / 提示手填 —— 绝不猜一个URL存进去。
    一次性动作, 不赶时间, 但每步都过全局出网闸门 + 副本外 500ms 间隔。"""

    done = pyqtSignal(str, str, str)     # (遇怪URL, 修装URL, 错误信息)

    def __init__(self, url):
        super().__init__()
        self.url = url
        self.page = ""       # 当前服务器页面(每 fetch 一次更新), 供导航接续用

    def _fetch(self, sess, url):
        try:
            self.page = decode_page(gated_get(sess, url))
        except Exception:
            self.page = ""
        return self.page

    def _click(self, sess, page, text):
        """按链接文字走一步, 返回新页面; 找不到或打不开返回空串。"""
        href = find_link(page, text)
        if not href:
            return ""
        time.sleep(OUT_GAP)
        return self._fetch(sess, resolve(href))

    def _to_map(self, sess, page):
        """把页面带到有「城内地图」的地图页。战斗中先打完这一只再「返回游戏」。"""
        for _ in range(6):
            if find_anchor(page, "城内地图"):
                return page
            if find_attack(page):
                p = page
                for _ in range(30):        # 单只怪最多打30下, 防死循环
                    ah = find_attack(p)
                    if not ah:
                        break
                    time.sleep(OUT_GAP)
                    p = self._fetch(sess, resolve(ah)) or p
                a = find_anchor(p, "返回游戏")
                page = self._fetch(sess, resolve(a[1])) if a else p
                continue
            # 没有导航入口的页(状态页/提示页): 点「返回游戏」脱困
            a = find_anchor(page, "返回游戏")
            if not a:
                break
            time.sleep(OUT_GAP)
            page = self._fetch(sess, resolve(a[1])) or page
        return page

    def _grab_monster(self, page):
        """在花场页抓「你看到: … 请选择路口」区间里第一个怪物链接。
        只在确实站在花场时才抓(页面文字含「花场」), 免得把半路养牛场的怪当成挂机怪。"""
        if "花场" not in page_text(page):
            return ""
        for text, href in find_links(page, "你看到", "请选择路口"):
            if is_dead_href(href):
                continue
            t = norm_text(text)
            if not t or any(k in t for k in ("养牛场", "花场", "返回", "物品",
                                              "状态", "帮助", "查看", "耳语")):
                continue
            return resolve(href)
        return ""

    def _find_farm(self, sess, page):
        """先看当前页是不是花场; 不是就走 FARM_TAIL 到花场, 再抓怪物链接。"""
        farm = self._grab_monster(page)
        if farm:
            return farm
        p = page
        for t in FARM_TAIL:
            p = self._click(sess, p, t)
            if not p:
                break
            farm = self._grab_monster(p)
            if farm:
                return farm
        return ""

    def _find_repair(self, sess, page):
        """城内地图 → 铁匠铺 → 铁匠 →「修理装备」进修理页 →「一键修理装备」链接。
        实测「修理装备」只是菜单链接, 打开是修理列表页(不会自动修);
        真正一打开就自动修好的是修理页上的「一键修理装备」链接。"""
        p = page
        for t in ("城内地图", "铁匠铺", "铁匠", "修理装备"):
            p = self._click(sess, p, t)
            if not p:
                return ""
        a = find_exact_anchor(p, "一键修理装备")
        return resolve(a[1]) if a else ""

    def run(self):
        farm = repair = err = ""
        try:
            sess = new_session()
            page = self._fetch(sess, self.url)
            if not page:
                self.done.emit("", "", "打不开这个URL, 请确认网络和URL是否正确")
                return
            page = self._to_map(sess, page)
            repair = self._find_repair(sess, page)      # 先去修装, 抓「一键修理装备」
            page = self._to_map(sess, self.page)        # 修装流程会停在修理页, 回地图页
            farm = self._find_farm(sess, page)          # 最后到花场抓怪物链接, 结束在花场
            if not farm and not repair:
                err = "没自动找到遇怪URL和修装URL，请手填"
        except Exception as e:
            err = "识别出错: %s" % e
        self.done.emit(farm, repair, err)


# ============================================================
# 挂机线程：核心闭环
# ============================================================
class GameBot(DungeonMixin, QThread):
    sig_status = pyqtSignal(str, str)          # (账号名, 状态)
    sig_action = pyqtSignal(str, str)          # (账号名, 当前动作)
    sig_kill = pyqtSignal(str, str, object, int)    # (账号名, 怪名, {物品:数量}, 本只经验)
    sig_log = pyqtSignal(str, str)             # (账号名, 详细日志) → 写文件
    sig_dgkill = pyqtSignal(str, str, object, int)  # (账号名, 副本名, {物品:数量}, 本只经验) 副本击杀
    sig_dgstat = pyqtSignal(str, str)          # (账号名, "副本 3/7") 副本进度
    sig_dgclear = pyqtSignal(str)              # (账号名) 副本击杀/掉落清零
    sig_dgresult = pyqtSignal(str, bool)       # (账号名, 该副本是否成功通关) 副本成功率统计
    sig_pick = pyqtSignal(str, str)            # (账号名, "拾取: 物品x数量 ...")
    sig_progress = pyqtSignal(str, str)        # (账号名, 任务进度文本)
    sig_dgdone = pyqtSignal(str, str)          # (账号名, 一轮副本打完的汇报文本)
    sig_pickitem = pyqtSignal(str, str, int)   # (账号名, 物品名, 数量) 捡起一件掉落物
    sig_alert = pyqtSignal(str, str)           # (账号名, 异常文本) 严重异常 → 界面即时推飞书
    sig_learn_url = pyqtSignal(str, str, str)  # (账号名, 字段名, url) 学到可长期复用的场景URL → 交界面线程落盘
    sig_page = pyqtSignal(str, str, str)       # (账号名, url, html) 页面采集(v2.4): 成功页发界面线程存档

    def __init__(self, name, url, gap_ms=50,
                 repair_url="", sell_every=0, sell_url="",
                 farm_on=True, dungeon_on=False, dungeons=None,
                 dungeon_at="00:00", team_auto=True, dgcfg=None, escort_on=False, commission_on=False,
                 pause_at="", resume_at=""):
        super().__init__()
        self.name = name
        self.url = url
        self.repair_url = repair_url or ""
        self.sell_url = sell_url or ""   # 卖装页URL缓存(自动学习维护, 命中可跳过前面几跳)
        self.sell_every = max(0, int(sell_every or 0))   # 0 = 不卖装
        self.kills_since_sell = 0
        self.sell_fail_streak = 0        # 连续卖装失败次数
        self.nonbattle = 0               # 连续「非战斗页」次数
        self.throttle_hits = 0           # 本次「防刷页」风暴里连续被打断了几次
        self._storm_start = 0            # 本次风暴开始的时间戳(风暴结束时算持续了多久)
        self.net_fails = 0               # 累计网络异常次数(给准点汇报用)
        self.ai_assist_count = 0         # 累计 AI 兜底出手次数(给 UI 显示今日 AI 介入)
        self.deaths = 0                  # 累计「角色被打死」提示次数(给准点汇报用)
        self._death_txt = ""             # 上次记过日志的死亡提示正文(同一页只记一次)
        self._throttle = {}              # 静默重试的日志节流: 同类提示最多每N秒写一条, 见 log_throttled
        # 下次允许「翻背包确认体力宝」的时间戳(带冷却, 免得每只怪都翻一遍)。
        # 以前写在 DungeonMixin 的类属性上 = 所有账号共用一个时间戳, 必须放实例上。
        self._next_tili_probe = 0
        self.next_recover_at = 0         # 下次允许自动走回挂机点的时间戳
        # [v2.5 修复 2026-12-13] 花场页点怪拿到的战斗页, 主循环下一轮直接拿它开打。
        # 遇怪URL 的 cmd 只绑「上一只已死怪」, 点完怪再重进遇怪URL 只会回「野怪不存在」,
        # 刚点进去的战斗就白点了(日志实锤: 「点毒蜂进战斗」和「怪已消失」每秒交替刷屏)。
        self._pending_battle_page = None
        self._pending_battle_at = 0.0    # pending 页的时间戳: 超过 30 秒作废(被副本/押镖插队拖太久)
        self._next_injured_at = 0        # 下次允许尝试「受伤」恢复的时间戳(失败后退避, 免得刷屏)
        self.home_fails = 0              # 连续「回挂机点走不动」次数(空转看门狗)
        self._last_bad_txt = ""          # 上次记过日志的非战斗页正文
        self.gap = max(0, gap_ms) / 1000.0
        self.max_hits = MAX_HITS_PER_MONSTER   # 保险上限(以前是界面上的「最多连击」, 已删)
        self.retry_gap = 0.5      # 进URL没攻击也没结算(防刷/地图/空白)时的等待
        self.round_gap = 0.05     # 一轮打完到下一轮之间的等待(0.2→0.05: 一只怪少空等150ms)
        self.running = False
        self.paused = False       # 已真正进入暂停
        self.pausing = False      # 用户点了暂停，但当前这只怪还没打完
        self.cur_url = ""         # 最近一次请求的URL
        self.sess = new_session()
        # ---- 副本相关(每个账号一份设置; 参数 dgcfg 是全局共享的那个 dict, 改了就立即生效) ----
        self.farm_on = bool(farm_on)
        self.dungeon_on = bool(dungeon_on)
        self.dungeons = list(dungeons or [])
        self.dg_pos = 0           # 本轮正在打第几个副本(1起) —— 界面「副本进度」用
        self.dg_total = 0         # 本轮共几个(0=没在打本轮, 界面退回按今日已打记录算)
        self.dungeon_at = dungeon_at or "00:00"
        # [v2.11] 暂停挂机时段(HH:mm, 空=不启用): 到暂停点停挂机、到恢复点接着挂,
        # 只影响挂机打怪(暂停时间被校验在打本时间2小时之外, 不会撞上打本)。
        self.pause_at = (pause_at or "").strip()
        self.resume_at = (resume_at or "").strip()
        self.team_auto = bool(team_auto)
        self.cfg = dgcfg if isinstance(dgcfg, dict) else dict(DG_DEFAULTS)
        # ---- 押镖(和副本一样, 每个账号一份开关) ----
        self.escort_on = bool(escort_on)
        self.escort_phase = False  # True = 正处于「押镖」阶段
        self.escort_try_at = 0     # 押镖失败后的冷却截止时间戳, 免得主循环一直空转重试
        # ---- 军团委任刷分(和副本/押镖一样, 每个账号一份开关) ----
        self.commission_on = bool(commission_on)
        self.commission_phase = False  # True = 正处于「委任刷分」阶段
        self.commission_try_at = 0     # 委任失败后的冷却截止时间戳, 免得主循环一直空转重试
        self.commission_score = 0      # 本轮/今天刷到的委任积分(给界面和日志用)

    def get(self, url):
        self.cur_url = url
        # 最多尝试3次(原递归_retry从0开始, _retry<2时重试, 等价于attempt<2时重试)
        for attempt in range(3):
            t0 = time.time()
            try:
                r = gated_get(self.sess, url)
            except Exception:
                return None
            # 5xx/网关错误页不是「页面真的变了」: 当没拿到, 让主循环按网络异常重试。
            # (以前 502 的正文会被直接当成页面消费掉, 日志里就是「非战斗页: 502 Bad Gateway nginx」)
            if r.status_code >= 500 or "502 Bad Gateway" in r.text[:120]:
                return None
            txt = decode_page(r)
            # 慢请求留痕: 「两只怪之间空了好几秒」到底是服务器慢还是脚本在等, 有这条就分得清
            dt = time.time() - t0
            if dt >= 1.5:
                self.log_throttled("slow", "本次请求耗时 %.1fs(服务器慢, 不是脚本在空等)" % dt, every=30)
            # 游戏页自己返回的『网络异常!』(HTTP 200, 正文很短): 重取两次, 免得被下游当成真页面
            if "网络异常" in txt and len(txt) < 4000:
                if attempt < 2:
                    # 以前这里是「静默 sleep 1 秒再重取」, 一只怪能白等 2 秒、日志里一个字都没有 —— 补上留痕,
                    # 并把第一次等待压到 0.5 秒(第二次仍 1 秒, 给限流窗口留够解除时间)。
                    self.log_throttled("netpage", "页面返回『网络异常』, 第%d次重取" % (attempt + 1), every=30)
                    # 短粒度等待, 每0.5秒检查停止标志, 发现停止立即返回None
                    wait_time = 0.5 if attempt == 0 else 1.0
                    waited = 0
                    while waited < wait_time:
                        if self.stop_flag:
                            return None
                        time.sleep(0.5)
                        waited += 0.5
                    continue
                # 重取两次还是『网络异常』: 这条 cmd 令牌多半已被服务器作废。绝不能把这页当正常页返回
                # —— 调用方会拿它做 in 判断、当战斗页解析(日志实锤: 网络异常页被当成真页面一路走偏)。
                # 统一返回 None: 主循环/校准位置/修装都按 `is None` 处理, 会重进遇怪URL换新链接。
                self.log_throttled("netpage2", "页面持续返回『网络异常』, 该链接可能已作废, 当作没拿到", every=30)
                snap_record(self.name, "net_dead", txt, url)   # 3.7: 链接被作废的现场
                return None
            return txt
        return None

    def log(self, text):
        """路线/卖装类的关键步骤：既显示在界面，也写进日志文件。"""
        self.sig_action.emit(self.name, text)
        self.sig_log.emit(self.name, text)

    def alert(self, text):
        """严重异常(连续掉线重试等) → 交给界面即时推一条飞书, 人不在电脑前也能知道。"""
        try:
            self.sig_alert.emit(self.name, text)
        except Exception:
            pass

    def log_throttled(self, key, text, every=60):
        """静默重试也要在文件日志里留痕, 但不能刷屏 —— 同一类提示最多每 every 秒写一条。
        之前「请求超时/打满连击上限」这几条路只在界面闪一下, 日志上完全看不出角色在干什么,
        结果就是「日志里空了 110 秒」, 看着像卡死。"""
        now = time.time()
        if now - self._throttle.get(key, 0) < every:
            return
        self._throttle[key] = now
        # 最小清理: throttle字典超过50条时, 删除1小时前的旧条目, 防止长期运行内存泄漏
        if len(self._throttle) > 50:
            cutoff = now - 3600
            old_keys = [k for k, v in self._throttle.items() if v < cutoff]
            for k in old_keys:
                del self._throttle[k]
        self.log(text)

    def note_throttle(self):
        """记一次「防刷页(战斗机)」打断, 返回这是本次风暴里的第几次。"""
        if self.throttle_hits == 0:
            self._storm_start = time.time()
        self.throttle_hits += 1
        obs_break(self.throttle_hits)   # [v2.13] 只读观测: 记一次真实打断
        return self.throttle_hits

    def throttle_backoff(self):
        """[v2.14] 防刷页退避秒数 → 探测式短冷却。

        历史: 2026-10-13 从 0.05 秒改成 3/6/12/24/60 秒指数退避, 是为了避免「限流中继续
        20 次/秒硬刷」导致 3.5 小时零击杀。但 v2.13 观测日志(2026-12-26)实测:
          59 次风暴里 57 次是 n=1、dur=3.8~4.0 秒, 6/12/24/60 秒从未用上;
          3 号段命中后 1 秒内仍有 12.7 个请求也没引发二次触底, 单号睡醒后 4 秒内
          8.8 个请求同样正常 —— 服务器命中后约 1~2 秒即恢复, 3.9 秒里大半是白等。
        所以改为「睡一小下就探测页面, 真又被打才逐级加长」, 封顶 4 秒:
            第1次 1.2s → 第2次 2.0s → 第3次 3.0s → 第4次起 4.0s
        只影响防刷分支, 正常打怪节奏(round_gap)、REQ_MIN_GAP、请求链一行没动。"""
        n = max(1, int(self.throttle_hits or 1))
        return float([1.2, 2.0, 3.0, 4.0][min(n, 4) - 1])

    def end_throttle_storm(self):
        """一次限流风暴结束 → 把「被打断几次、卡了多久」汇总成一条日志。

        以前只在 60 秒节流窗口里写一条「连续第N次」, 于是风暴最猛的那十几秒在日志里
        是一片空白(看着像脚本凭空卡死); 而且 throttle_hits 会被下一次击杀清零,
        那个「连续第N次」反映不了风暴的真实规模 —— 真机日志里 96 秒有 72 秒是这种空白。"""
        n = self.throttle_hits
        self.throttle_hits = 0
        if n <= 0:
            return
        dur = (time.time() - self._storm_start) if self._storm_start else 0.0
        self._storm_start = 0
        obs_storm(n, max(0.0, dur))   # [v2.13] 只读观测: 记风暴规模/空窗秒数
        self.log("限流风暴结束: 本次被防刷页打断 %d 次, 持续 %.1f 秒" % (n, max(0.0, dur)))

    def nap(self, sec):
        end = time.time() + sec
        while self.running and time.time() < end:
            time.sleep(min(0.1, max(0.01, end - time.time())))

    def pause_window_now(self):
        """[v2.11] 现在是否处于「暂停挂机」时段(暂停点≤现在<恢复点)。
        界面上失焦时已校验过: 恢复必须晚于暂停(同日窗口), 且窗口和打本后2小时无交集,
        所以这里只做最简单的字符串比较。两个时间任一为空 = 不启用。"""
        p, r = self.pause_at, self.resume_at
        if not p or not r:
            return False
        now = self.now_hm()
        return p <= now < r

    def request_pause(self):
        """用户点暂停：只标记。等当前怪打完、点了「返回游戏」才真正暂停。"""
        self.pausing = True

    def wait_if_paused(self):
        """已在暂停状态时原地等待；返回False表示已被停止。"""
        while self.running and self.paused:
            time.sleep(0.15)
        if self.running:
            self.pausing = False
            self.sig_status.emit(self.name, "运行中")
            self.sig_action.emit(self.name, "-")
        return self.running

    def finish_pause(self, page=None):
        """暂停收尾：有结算页就先点「返回游戏」出战斗，然后进入暂停。"""
        if page is not None:
            href = None
            for a in extract_anchors(page):
                if a['text'] == '返回游戏':
                    href = a['href']
                    break
            if href:
                self.sig_action.emit(self.name, "返回游戏")
                self.get(resolve(href))
            else:
                self.sig_action.emit(self.name, "没找到返回游戏")
        self.pausing = False
        self.paused = True
        self.sig_status.emit(self.name, "已暂停")
        self.sig_action.emit(self.name, "已暂停")
        return self.wait_if_paused()

    # ---------- 卖装 + 修装 ----------
    def click(self, page, text, contains=True):
        """点当前页里文字匹配的链接，返回新页面；找不到返回 None。
        副本外操作一律先等 500ms 再发请求，太快服务器会挡。"""
        href = find_link(page, text, contains)
        if not href:
            return None
        self.log("点「%s」" % text)
        self.nap(OUT_GAP)
        return self.get(resolve(href))

    def dump_links(self, page):
        """把当前页的链接文字和正文写进日志，方便校正路线文字、认出提示页。"""
        texts = [a['text'] for a in extract_anchors(page)]
        self.sig_log.emit(self.name, "  本页链接(%d): %s" % (len(texts), " | ".join(texts[:60])))
        self.sig_log.emit(self.name, "  本页正文: " + strip_tags(page)[:200])

    def dump_context(self, page, text):
        """把和要找的地名相近的链接、连同它前面的原文一起写进日志，
        用来确认「东:」这种方向前缀到底在链接里面还是外面。"""
        core = norm_text(text).split(":")[-1]
        if not core:
            return
        n = 0
        for m in ANCHOR_RE.finditer(page or ''):
            if core not in norm_text(strip_tags(m.group(4))):
                continue
            raw = re.sub(r'\s+', ' ', page[max(0, m.start() - 30):m.end() + 10])
            self.sig_log.emit(self.name, "  相近链接原文: ..." + raw)
            n += 1
            if n >= 5:
                break

    def note_bad_page(self, page, tag):
        """非战斗/防刷页：只在正文变化时记一次文件日志，避免刷屏。"""
        txt = strip_tags(page)[:120]
        if txt == self._last_bad_txt:
            return
        self._last_bad_txt = txt
        self.sig_log.emit(self.name, "%s: %s" % (tag, txt))
        self.mark_death(txt)
        self.warn_unknown_page(page)     # 4.13: 陌生页面报警(必须在 snap_record 之前, 后者会把指纹写进库)
        snap_record(self.name, "bad_page", page, self.current_url, tag)

    def warn_unknown_page(self, page):
        """4.13: 页面指纹库里没见过的页面 → 记一条「陌生页面」日志(快照已由 snap_record 存)。
        只报警、不改任何流程; 指纹一旦进库就不再报, 天然不刷屏。"""
        try:
            fp, _feat, _links = page_fingerprint(page)
            lib = _json_read(os.path.join(data_dir(), PAGE_FP_FILE))
            if fp not in lib:
                self.log("陌生页面(指纹 %s) 首次出现, 已存快照" % fp)
        except Exception:
            pass

    def mark_death(self, txt):
        """角色被打死时游戏给的是「好心人/重伤/受伤」这类提示页(不是链接, 也没有攻击按钮)。
        只做计数+记一条日志, 不改变任何路线 —— 汇报里能看到「被打死N次」。"""
        if not txt or not any(m in txt for m in DEATH_MARKS):
            return
        if txt == self._death_txt:
            return
        self._death_txt = txt
        self.deaths += 1
        self.log("检测到角色被打死/重伤提示(第%d次): %s" % (self.deaths, txt[:80]))
        snap_record(self.name, "death", self.html or "", self.current_url, txt[:40])

    # ---- 「您已经受伤，请先治疗」恢复: 治疗 → 体力宝补货 → 修装 → 打本 ----
    def is_injured(self, page):
        """这页既没有攻击按钮也没有导航入口, 旧逻辑当普通非战斗页一路空转到走不动。
        命中就交给 recover_injured() 走治疗恢复。
        加严判定: 死亡页关键词(DEATH_MARKS)必须同时满足无攻击按钮且非结算页,
        避免战斗日志中的"重伤/受伤"字样误触发。"""
        txt = strip_tags(page or "")
        # 原受伤标记: 照旧判定
        if any(m in txt for m in INJURED_MARKS):
            return True
        # 死亡标记: 必须无攻击按钮且非结算页(加严判定)
        if any(m in txt for m in DEATH_MARKS):
            if not find_attack(page) and not is_result(page):
                return True
        return False

    def check_injured(self):
        """受伤页(被打死/坏血病致死复活后)只有『返回游戏』一个链接, 游戏会把所有导航请求
        都踢回这一页 —— 不治疗就一路空转(日志实锤: 思雨 去海底副本途中被坏血病缠身掉血
        致死, 死回就近城市后卡在『你已经受伤,请先治疗』, 打副本+回挂机点全线失败)。
        命中就先去神父处治疗再继续。返回 False = 线程已被停止。"""
        if not self.is_injured(self.html or ""):
            return True
        if time.time() < self._next_injured_at:
            return True
        return self.recover_injured(self.html or "")

    def bail_if_injured(self):
        """导航动作(点『城内地图/码头/传送/出航』)会被游戏用『你已经受伤,请先治疗』页顶回来 ——
        这一页只在【请求导航之后】才出现: 点导航前线程手里的 self.html 还是上一张正常页, 所以
        goto_dungeon/go_home 入口处的 check_injured 判不出来, 后面每一步都变成「未找到/读不到城市」,
        一路空转到『回挂机点走不动』(日志实锤: 思雨 死在海上受伤后连着好几轮都卡在这页)。
        每次点完导航就调一下它, 命中就当场治疗。
        返回 True = 命中受伤(已处理或正在退避), 调用方应中止本次导航、回主循环重来。"""
        if not self.is_injured(self.html or ""):
            return False
        if time.time() < self._next_injured_at:
            return True
        self.log("导航被『你已经受伤,请先治疗』顶回 → 转治疗恢复")
        self.recover_injured(self.html or "")
        return True

    def recover_injured(self, page):
        """受伤页恢复: 返回游戏 → 神父 → 恢复体力 → 返回游戏 → 体力宝补货 → 修装 →
        回泉州花场打两只怪回血(神父只补1000, 血不满进本会再死)。
        返回 False 表示线程已被停止(调用方应 break)。"""
        self.log("=== 检测到『受伤』提示页, 开始治疗恢复 ===")
        self.nonbattle = 0
        self.end_throttle_storm()
        # 恢复要出副本去城里(神父/商店), 属于「副本外操作」→ 延时必须切回 ≥500ms,
        # 否则在副本里被怪打死时 in_dungeon 还是 True, 一路 50ms 刷太快会识别失败。
        self.in_dungeon = False
        # ① 返回游戏 → 神父 → 治疗 → 返回游戏
        self.dg_click("返回游戏", None, "返回游戏")
        # 神父在『城内地图』里(码头页上没有神父入口): 返回游戏后停在码头/教堂页没有神父时先回城再找。
        # 受伤时点『城内地图』有概率又被游戏顶回受伤页(日志实锤: 点了『城内地图』下一跳就是受伤页)
        # → 这时再点一次『返回游戏』脱开, 最多试 3 轮; 免得一进恢复就报『本页没有神父入口』白等 60 秒。
        for _ in range(3):
            if self.stop_flag:
                return False
            if find_anchor(self.html or "", "神父"):
                break
            if self.is_injured(self.html or ""):
                self.dg_click("返回游戏", None, "返回游戏")
                continue
            if find_anchor(self.html or "", "城内地图"):
                self.dg_click("城内地图", None, "进城内地图找神父")
            elif find_anchor(self.html or "", "码头"):
                self.dg_click("码头", None, "到码头找入口")
            else:
                break
        if not self.click_or_submit("神父", "神父"):
            self.log("!! 受伤恢复中断: 本页没有『神父』入口, 等下次再试")
            self.dump_links(self.html or "")
            self._next_injured_at = time.time() + 60
            return True
        # 神父页上的按钮名不一定叫『治疗』: 本服实测只有『恢复体力 | 返回游戏』两个链接
        # (说明文字里的『神父(治疗)』不是链接, 点不到 —— 日志实锤: 思雨 卡在『未找到『治疗』』,
        # 体力(0/5639) 一直为 0, 后面所有导航都被顶回受伤页)。两个名字都试一遍。
        healed = self.click_or_submit("治疗", "治疗") or self.click_or_submit("恢复体力", "恢复体力")
        if not healed:
            self.log("!! 受伤恢复中断: 本页没有『治疗/恢复体力』入口, 等下次再试")
            self.dump_links(self.html or "")
            self._next_injured_at = time.time() + 60
            return True
        self.dg_click("返回游戏", None, "返回游戏")
        self.log("治疗完成")
        if not self.running:
            return False
        # ② 体力宝补货: 先看背包/池子有没有体力宝(背包一个都没有就先去买25) → 开封/补充把池子
        #    补满 → 再买回消耗掉的量。池子不补满, 下面打怪回血那一步就是白做。
        self.restock_tilibao()
        if not self.running:
            return False
        # ③ 单独修装一次, 再进打本流程(副本流程还会在门口再修一次, 这里按用户要求先修)
        self.log("受伤恢复: 修装")
        self.repair()
        if not self.running:
            return False
        # ④ 回泉州花场打两只怪, 让体力宝自动把血回满 —— 神父只补1000点血, 血不满就进副本会被
        #    怪一下1000+ 当场打死(用户口径)。走不回花场就跳过, 至少治疗+补给+修装已经做完。
        self.log("受伤恢复: 回泉州花场打%d只怪回血(神父只补1000, 血不满进本会再死)" % HEAL_FARM_KILLS)
        if self.go_home("(受伤恢复: 回花场打怪回血)"):
            got = self.farm_heal_kills(HEAL_FARM_KILLS)
            self.log("受伤恢复: 打怪回血 %d/%d 只" % (got, HEAL_FARM_KILLS))
        else:
            self.log("受伤恢复: 回不到花场, 跳过打怪回血(下次再补)")
        if not self.running:
            return False
        self.log("受伤恢复完成, 继续打本流程")
        return True

    def farm_heal_kills(self, need=HEAL_FARM_KILLS):
        """在花场原地打几只怪, 靠体力宝自动回血把血补满(受伤恢复专用)。
        和主循环一样: 进遇怪URL → 有『攻击』就一直点 → 结算页 report_kill。
        只打死怪, 不做卖装/暂停那套收尾(那是挂机循环的活)。返回实际打死只数。"""
        killed = 0
        miss = 0
        while killed < need and self.running and not self.stop_flag:
            page = self.get(self.url)
            if page is None:
                self.log("打怪回血: 遇怪URL请求失败, 先不打了")
                break
            if is_throttled(page or ""):
                self.log("打怪回血: 撞上防刷页, 先不打了")
                break
            if is_result(page):
                # 上一只的结算页还没翻过去 → 记一只, 下一轮重进遇怪URL就是新怪
                self.report_kill(page)
                killed += 1
                self.nap(self.round_gap)
                continue
            if not find_attack(page):
                miss += 1
                if miss >= 3:
                    self.log("打怪回血: 遇怪URL连着%d次没有『攻击』(人可能不在花场), 先不打了" % miss)
                    break
                self.nap(self.round_gap)
                continue
            miss = 0
            hit = 0
            got = False
            while self.running and hit < self.max_hits:
                href = find_attack(page)
                if not href:
                    break
                hit += 1
                page = self.get(resolve(href))
                if page is None:
                    break
                if is_throttled(page or ""):
                    break
                if is_result(page):
                    self.report_kill(page)
                    got = True
                    break
                if self.gap:
                    self.nap(self.gap)
            if got:
                killed += 1
                self.log("打怪回血: 第%d只已击杀" % killed)
                self.nap(self.round_gap)
            else:
                self.log("打怪回血: 这只没打成, 先不打了")
                break
        return killed

    def restock_tilibao(self):
        """受伤恢复专用补货: 复活后必须把『体力宝』补齐 —— 回血是游戏自己消耗『体力宝』做的,
        背包和池子都空时, 后面回花场打怪那一步纯白做(用户口径: 思雨 神父恢复体力后背包无体力宝、
        池子也空 → 打怪不回血)。旧版只要背包『还有』就直接 return, 池子根本没补, 就是这个坑。
        流程(和打本前补给同款): ① 背包一个都没有(读不到按0算) → 先去商店买25;
                                ② 开封/补充把池子填满(会消耗背包里的体力宝);
                                ③ 池子填满后背包不够25 → 再买回差额。
        到不了商店时只做②(补池子), 不影响后面打本。"""
        tili = self.read_bag_quantities(("体力宝",)).get("体力宝")
        if tili is None:
            # 背包里一个体力宝都没有时, 药品栏压根不显示这一项 → 读出来是 None, 必须当 0 处理
            self.log("受伤补货: 读不到背包体力宝(按0算, 池子多半也空了)")
            tili = 0
        if tili <= 0:
            if self.goto_buy_drugs():
                self.log("受伤补货: 背包体力宝=0 → 先买25")
                self.buy_item_at_store("体力宝", 25, stop_on_limit=True)
                self.back_to_city()
            else:
                self.log("受伤补货: 到不了『购买药品』, 只补池子(可能补不满)")
        else:
            self.log("受伤补货: 背包体力宝还有x%d, 先开封/补充把池子填满" % tili)
        # 关键: 不管背包有没有货都要补池子 —— 池子见底时打怪不回血, 这正是这次卡住的原因
        self.drink_tilibao()
        # 补完池子看背包还剩多少: 不够25就再买回差额(够25直接跳过, 不白跑一趟商店)
        t2 = self.read_bag_quantities(("体力宝",)).get("体力宝")
        if t2 is None:
            self.log("受伤补货: 补充后读不到背包数量, 跳过回补"); return
        back = 25 - t2
        if back <= 0:
            self.log("受伤补货: 池子已补满, 背包仍有x%d, 无需回补" % t2); return
        if not self.goto_buy_drugs():
            self.log("受伤补货: 回补时到不了『购买药品』"); return
        self.buy_item_at_store("体力宝", back, stop_on_limit=True)
        self.back_to_city()
        self.log("受伤补货完成: 已买回%d个, 背包体力宝回到25" % back)

    def goto_buy_drugs(self):
        """走到可买药品的页面: 城内地图 → 商店 → 商人(→『购买药品』, 有的服点完商人就是
        购买列表, 没这一步)。前两步找不到就返回 False 并打出本页链接, 便于校准入口文字。"""
        self.back_to_city()
        for k in ("商店", "商人"):
            if not self.dg_click(k):
                self.log("受伤补货: 商店链路缺失[%s]" % k)
                self.dump_links(self.html or "")
                return False
        # 有『购买药品』才点, 没有就当商人页已经是购买列表(两种服都兼容)
        if find_anchor(self.html, "购买药品"):
            self.dg_click("购买药品", None, "购买药品")
        return True

    def is_link_dead(self, href):
        """这条链接是不是刚被服务器判废、还在冷却里(fetch 遇到『网络异常』会把它记 20 秒)。
        冷却表由 fetch 懒创建, 可能还不存在。"""
        dead = getattr(self, "_dead_links", None) or {}
        return dead.get(self._abs(href), 0) > time.time()

    def _live_anchor(self, *keys):
        """按 keys 的顺序找第一条『还能用』的链接: 先按关键词优先级(越靠前越优先,
        和 find_anchor 相反 —— 它只看链接在页面上的先后), 同优先级里跳过已进作废冷却的。
        find_anchor 不认 _dead_links, 只会一直返回同一条死链 —— back_to_city 于是
        抱着『返回』转 4 圈也出不去(日志实锤: 反复点『返回』→ 回不到『城内地图』)。"""
        pairs = list(_simple_anchors(self.html or ""))
        for k in keys:
            if not k:
                continue
            nk = norm_key(k)
            for text, href in pairs:
                if text and nk in norm_key(text) and not self.is_link_dead(href):
                    return text, href
        return None

    def back_to_city(self):
        """回到『城内地图』页(找不到就点返回/返回游戏)。返回是否到位。"""
        for _ in range(4):
            if find_anchor(self.html, "城内地图"):
                self.dg_click("城内地图", None, "回城图")
                return True
            # 『返回游戏』是这游戏的核心返回机制, 优先用它; 它没了/废了才退回普通『返回』。
            # 只挑还没进作废冷却的: 点过被判废的下轮自动跳过换下一条, 不抱着死链空转。
            a = self._live_anchor("返回游戏", "返回")
            if not a:
                break
            self.dg_click(a[0], a[1], a[0])
        if not find_anchor(self.html, "城内地图"):
            self.log("回不到『城内地图』")
            return False
        return True

    def stop_on_throttle(self, page, what):
        """防刷页（「你的手机就是手机中的战斗机…」）= 页面上没有攻击按钮的提示页。
        这种页不要点任何东西，直接回主循环重进遇怪URL。返回True表示已拦下。"""
        if not is_throttled(page or ""):
            return False
        self.log("防刷页(无攻击按钮): %s, 直接重进遇怪URL" % what)
        return True

    def after_result(self, page):
        """结算页收尾：先看要不要卖装，再处理暂停。返回False表示已被停止。"""
        if self.sell_every and self.kills_since_sell >= self.sell_every:
            self.do_sell_trip(page)
            if not self.running:
                return False
            if self.pausing:
                return self.finish_pause()
            return True
        if self.pending_team_check and not self.in_dungeon:
            # 启动挂机时的组队检查：这时怪已经打死了、人停在结算页，
            # 正好点「返回游戏」回主页面 → 队伍 → 找空位加入(优先4/5满员) / 没空位就自己开一队。
            self.pending_team_check = False
            self.html = page or ""
            self.current_url = self.cur_url or self.url
            self.ensure_team()
            if not self.running:
                return False
        if self.pausing:
            return self.finish_pause(page)
        return True

    def goto_farm_spot(self, page, why=""):
        """把角色走回挂机点（花场）。尽力而为：走不通就记日志停下。"""
        self.log("--- 走回挂机点(花场) %s ---" % why)
        if self.stop_on_throttle(page, "放弃走回挂机点"):
            return False
        if find_link(page, "城内地图") is None:
            # 先站到「城内地图」页上，才有后面的路可走
            nxt = self.click(page, "返回游戏")
            if nxt is None:
                nxt = self.click(page, "返回", contains=False)
            if nxt is None:
                self.log("  连「城内地图」都到不了, 走回失败")
                self.dump_links(page)
                return False
            page = nxt
        for i, text in enumerate(FARM_TAIL):
            if not self.running:
                return False
            if self.stop_on_throttle(page, "放弃走回挂机点"):
                return False
            if find_link(page, text) is None:
                if (has_dir_prefix(text) and i + 1 < len(FARM_TAIL)
                        and find_link(page, FARM_TAIL[i + 1]) is not None):
                    self.log("  跳过「%s」(当前页已有「%s」)" % (text, FARM_TAIL[i + 1]))
                    continue
                self.log("  走回时找不到「%s」, 停在这里" % text)
                self.dump_links(page)
                self.dump_context(page, text)
                snap_record(self.name, "farm_back_fail", page, self.current_url, text)   # 3.7: 走回挂机点失败现场
                return False
            page = self.click(page, text)
            if page is None:
                self.log("  走回时「%s」打不开" % text)
                return False
        self.log("--- 已回到花场 ---")
        return True

    def do_sell_trip(self, page):
        """结算页 → 返回游戏 → 卖装 → 走回花场 → 修装URL 收尾。
        返回 True 表示整条路线走完了。"""
        self.log("=== 开始卖装路线 (本周期已打 %d 只) ===" % self.kills_since_sell)
        self.kills_since_sell = 0
        sold = False
        learn_url = ""      # 走到「一键卖出白装」那页时记下的URL, 卖成后回报界面缓存
        start = 0           # 遍历 SELL_ROUTE 的起点(有缓存URL时跳过前面几跳)

        # 有缓存URL就直接打开它: 命中(页上就有「一键卖出白装」)则直达装备出售页;
        # 打不开或页面不含该链接 → 视为缓存失效, 清掉并走完整导航。
        if self.sell_url:
            p2 = self.get(self.sell_url)
            if p2 is not None and find_link(p2, "一键卖出白装") is not None:
                self.log("用缓存卖装URL直达装备出售页")
                page = p2
                start = SELL_HEAD.index("一键卖出白装")
            else:
                self.log("缓存卖装URL已失效, 清掉后走完整导航")
                self.sell_url = ""
                # 缓存失效时必须先点「返回游戏」回到游戏页, 否则卖装第一步「城内地图」在结算页上找不到
                nxt = self.click(page, "返回游戏")
                if nxt is None:
                    self.log("结算页没找到「返回游戏」, 用当前页继续")
                else:
                    page = nxt
        else:
            nxt = self.click(page, "返回游戏")
            if nxt is None:
                self.log("结算页没找到「返回游戏」, 用当前页继续")
            else:
                page = nxt

        for i, text in enumerate(SELL_ROUTE):
            if i < start:
                continue
            if not self.running:
                return False
            if self.stop_on_throttle(page, "本次卖装中断"):
                if not sold:
                    self.kills_since_sell = self.sell_every   # 下只怪结算后重试
                return False
            if find_link(page, text) is None:
                # 带方向的岔路步骤允许跳过：例如走到养牛场后「南：养牛场」这个路口
                # 不存在，但「南：花场」就在眼前，直接走下一步即可
                if (has_dir_prefix(text) and i + 1 < len(SELL_ROUTE)
                        and find_link(page, SELL_ROUTE[i + 1]) is not None):
                    self.log("跳过「%s」(当前页已有「%s」)" % (text, SELL_ROUTE[i + 1]))
                    continue
                self.log("!! 第%d步找不到「%s」，本次卖装中断" % (i + 1, text))
                self.dump_links(page)
                self.dump_context(page, text)
                snap_record(self.name, "sell_fail", page, self.current_url, text)   # 3.7: 卖装失败现场
                self.sell_fail_streak += 1
                if not sold and self.sell_fail_streak <= 3:
                    self.kills_since_sell = self.sell_every   # 没卖成 → 下只怪结算后重试
                    self.log("   第%d次卖装失败, 下一只怪结算后重试" % self.sell_fail_streak)
                elif not sold:
                    self.log("   已连续%d次卖装失败, 暂停自动卖装, 请把日志发我"
                             % self.sell_fail_streak)
                self.goto_farm_spot(page, "(卖装中断)")
                return False
            if text == "一键卖出白装":
                learn_url = self.current_url or ""   # 这一页就是「装备出售」页, 先记下它的URL
            nxt = self.click(page, text)
            if nxt is None:
                self.log("!! 第%d步「%s」点击后打不开，本次卖装中断" % (i + 1, text))
                self.sell_fail_streak += 1
                if not sold and self.sell_fail_streak <= 3:
                    self.kills_since_sell = self.sell_every
                    self.log("   第%d次卖装失败, 下一只怪结算后重试" % self.sell_fail_streak)
                self.goto_farm_spot(page, "(卖装中断)")
                return False
            page = nxt
            if text == "一键卖出白装":
                sold = True
                self.log("   卖装结果页: " + strip_tags(page)[:120])

        self.log("=== 路线走完, 开始修装 ===")
        self.do_repair()
        self.sell_fail_streak = 0
        # 卖装确实成功 → 把「装备出售页」的URL回报给界面存进账号配置, 下次可直达
        if sold and learn_url and learn_url != self.sell_url:
            self.sell_url = learn_url
            self.sig_learn_url.emit(self.name, "sell_url", learn_url)
            self.log("   记住卖装URL, 下次直达")
        self.log("=== 卖装+修装结束 ===")
        return True

    def do_repair(self):
        if not self.repair_url:
            self.log("没配置修装URL, 跳过修装")
            return
        self.log("进入修装URL")
        back_to = self.cur_url          # 进修装URL之前那一页（网页后退用）
        self.nap(OUT_GAP)
        page = self.get(self.repair_url)
        if page is None:
            self.log("修装URL打不开, 跳过修装")
            return
        if self.stop_on_throttle(page, "跳过修装"):
            return
        txt = strip_tags(page)
        if any(m in txt for m in REPAIR_OK_MARKS):
            self.log("修装结果: 修理成功")
            if self.click(page, "返回游戏") is None:
                self.log("修装页没有「返回游戏」, 改用网页后退")
                if back_to:
                    self.get(back_to)
        elif any(m in txt for m in REPAIR_NONE_MARKS):
            self.log("修装结果: 暂无可修理的装备")
            # 这页的「返回」是 javascript:history.back(-1); 脚本点不了(会落到404),
            # 所以直接网页后退回修装前那一页。
            if self.click(page, "返回游戏") is None:
                self.log("该页没有「返回游戏」, 改用网页后退")
                if back_to:
                    self.get(back_to)
                else:
                    self.log("没有可后退的页面")
        else:
            self.log("修装页结果未知: " + txt[:120])
            if self.click(page, "返回游戏") is None:
                self.log("修装页没有「返回游戏」, 改用网页后退")
                if back_to:
                    self.get(back_to)

    def run(self):
        """线程入口: 跑主循环 + 保证任何情况下都把 running 放下来。

        主循环原来直接写在 run() 里, 中间一旦抛异常(解析/网络/编码都可能), 线程结束了但
        self.running 还是 True → 界面永远显示「运行中」, 点「开始」又被 start_bot 的
        running 检查静默挡掉, 只能关掉整个程序才能恢复。所以异常必须在这里就地兜住。"""
        self.running = True
        try:
            import ctypes; ctypes.windll.winmm.timeBeginPeriod(1)   # 只在本线程开跑时提一次计时精度, 配 finally 里的 timeEndPeriod
        except Exception:
            pass
        try:
            self._run_loop()
        except Exception:
            _crash_record(*sys.exc_info())      # 和未捕获异常一样: 写 crash.log + 推飞书
            try:
                self.log("!! 线程异常退出(详见 crash.log): %s" % (sys.exc_info()[1],))
            except Exception:
                pass
        finally:
            try:
                import ctypes; ctypes.windll.winmm.timeEndPeriod(1)
            except Exception:
                pass
            self.running = False
            try:
                self.end_throttle_storm()      # 停止时风暴还没结束 → 也要把这次汇总写进日志
            except Exception:
                pass
            self.sig_status.emit(self.name, "已停止")
            self.sig_action.emit(self.name, "-")

    def _run_loop(self):
        self.dg_pos = self.dg_total = 0   # 新线程开跑 → 副本进度清零, 免得带出上一轮的旧数字
        self._pos_calibrated = False    # 本次「开始」还没做启动位置校准(见 _calibrate_position)
        self.dg_init_state()            # 副本引擎要的状态(当前页/已打记录/调度日期)先备好
        self.sig_status.emit(self.name, "运行中")
        self.sig_dgstat.emit(self.name, self.dg_stat_text())
        # 启动检查: 用户可能是【在副本里】关掉脚本的 —— 重开后页面顶部会写着「当前地图:[副本名]」。
        # 这时直接进打本流程继续打, 否则挂机主循环会一路"非战斗页"空转, 甚至把人拉出副本。
        # 注意: 人已在副本里时遇怪URL给的是「【战斗提醒】野怪不存在或已消失！」, 上面那行看不到
        # 「当前地图」, 得再点一次『返回游戏』才看得到 —— 交给 probe_inside_dungeon 一起处理。
        if self.dungeon_on and self.dungeons:
            self.html = self.fetch(self.url, "启动检查") or ""
            self.current_url = self.cur_url or self.url
            nm = self.probe_inside_dungeon(self.html)
            if nm:
                self.log("启动检查: 角色当前已在《%s》副本内, 直接进入打副本流程" % nm)
                self.want_dungeon_now = True
                self.force_dungeon = True   # [v2.8] 人已在副本里, 不受打本时间限制, 必须接着打完
            else:
                # 今天还有没打通的副本(上一轮中途失败/被停掉) → 重启后接着打, 不等第二天。
                # 这里直接置 want_dungeon_now, 是为了绕开「今天已重试满3次」的上限: 用户手动
                # 全部停止再开始, 本身就是一次明确的「去把没打完的补上」的指令。
                left = self.dg_unfinished()
                if left:
                    self.log("启动检查: 今天还有%d个副本没打完(%s), 直接进入打副本流程"
                             % (len(left), "、".join(left)))
                    self.want_dungeon_now = True
        while self.running:
            if self.paused and not self.wait_if_paused():
                break

            # 正在押镖(脚本重启/上一趟被打断, 游戏把导航全锁了): 这时打副本/押镖都走不动,
            # 硬闯只会一路"未找到"再白跳本副本(日志实锤: 黑土/测试 重启时人在押镖地图,
            # 硬走副本入口路线, 整轮副本白跳)。安静等这趟结束 —— 主动探一次遇怪URL,
            # 押镖一结束它就恢复正常, 好及时接上; 不点任何链接, 免得把页面带乱。
            if is_escort_locked(self.html or "") or "押镖比赛地图" in page_text(self.html or ""):
                self.sig_action.emit(self.name, "押镖中, 等这趟结束")
                self.log_throttled("escortlock", "角色正在押镖中, 等这趟押镖结束再继续", every=60)
                page = self.get(self.url)
                if page is not None:
                    self.html = page
                self.nap(10)
                continue

            # ---- 打本调度：副本优先于押镖。副本默认0点打; 若上午10点后副本还没打
            # (0点没跑上/打了没打通, 到重试点), 先把副本打完再去押镖, 别让押镖插队。
            # 正常情况0点打完副本后 dungeon_due 已为 False, 不会和押镖(10:00-23:30)抢道。 ----
            if self.dungeon_due():
                if not self.do_dungeon_phase(None):
                    break
                continue

            # ---- 押镖调度：开放时段(10:00-23:30)内、今天没放弃也没押满30趟 → 押镖优先于挂机 ----
            if self.escort_due():
                if not self.do_escort_phase(None):
                    break
                continue

            # ---- 委任刷分调度：押镖优先(上面已让位), 押镖跑完后、挂机之前, 去刷军团委任积分 ----
            if self.commission_due():
                if not self.do_commission_phase(None):
                    break
                continue

            # ---- [v2.11] 暂停挂机时段(勾了挂机打怪才生效): 到暂停点停掉挂机刷怪,
            # 窗口留给用户上手机玩, 到恢复点自动接着挂。按需求放在打本/押镖/委任调度
            # 之后 —— 暂停时间段被校验为与「打本时间起2小时」无交集, 打本不会撞上暂停,
            # 所以这里只管挂机打怪这一段, 不碰打本逻辑。 ----
            if self.farm_on and self.pause_window_now():
                self.sig_action.emit(self.name, "暂停挂机(%s恢复)" % self.resume_at)
                self.log_throttled("pausewin", "已到暂停挂机时间(%s), 暂停挂机打怪(时段留给手机玩), %s自动恢复"
                                   % (self.pause_at, self.resume_at), every=600)
                self.nap(10)
                continue

            if not self.farm_on:
                # 只勾了「打副本」：不挂机，空转到下一个打本时间点（0点跨天后再自动打）
                self.sig_action.emit(self.name, "只打副本, 等待下次打本")
                self.nap(5)
                continue

            # 启动校准位置(每次开始只做一次): 到这一步说明确实要去挂机了 —— 探一次遇怪URL,
            # 人不在花场就立刻走回, 不等下面「连续10次非战斗页」那套慢兜底。副本/押镖优先时
            # 走不到这里, 所以不会在打本前白走一趟。
            if not self._pos_calibrated:
                self._pos_calibrated = True
                self._calibrate_position()

            self.sig_action.emit(self.name, "进遇怪URL")
            # [v2.5 修复 2026-12-13] 上一轮刚点过怪 → 直接用点怪拿到的战斗页开打, 不重进遇怪URL。
            # (遇怪URL 绑的是上一只已死怪, 重进只会再回「野怪不存在」, 刚点的战斗就丢了)
            page = self._pending_battle_page
            self._pending_battle_page = None
            if page is not None and time.time() - self._pending_battle_at > 30:
                page = None            # pending 拖太久(副本/押镖/暂停插了队) → 作废, 走正常找怪流程
            if page is not None:
                self.log("接上一轮点怪的战斗页, 直接开打")
            if page is None:
                page = self.get(self.url)
            if not self.running:
                break
            if page is None:
                self.net_fails += 1
                self.log_throttled("net", "遇怪URL请求失败(网络异常), 正在重试 —— 已累计%d次" % self.net_fails)
                self.nap(self.retry_gap)
                continue

            # 一进来就是结算页（上一轮的尾巴）→ 记一下
            if is_result(page):
                self.report_kill(page)
                if not self.after_result(page):
                    break
                self.nap(self.retry_gap)
                continue

            # 打当前这只怪。暂停请求不在这里打断 —— 必须打到结算页为止
            hit = 0
            killed = False
            throttled = False
            while self.running and hit < self.max_hits:
                href = find_attack(page)
                if not href:            # 「攻击」消失 = 这轮结束
                    break
                hit += 1
                self.sig_action.emit(self.name, "攻击中 %d" % hit)
                page = self.get(resolve(href))
                if page is None:
                    self.net_fails += 1
                    self.log_throttled("atk", "点了『攻击』但请求失败, 这只怪没打完, 稍后重来 —— 已累计%d次" % self.net_fails)
                    break
                if is_throttled(page or ""):
                    # 攻击打到一半, 服务器直接把防刷页(战斗机)甩回来: 上面一个链接都不点,
                    # 也不在原地重试 —— 结束这轮, 回主循环重进遇怪URL。
                    throttled = True
                    break
                if self.is_injured(page):
                    # 攻击过程中角色死亡/重伤 → 跳出攻击循环, 进入治疗恢复
                    break
                if is_result(page):
                    self.report_kill(page)
                    killed = True
                    break
                if self.gap:
                    self.nap(self.gap)

            if not self.running:
                break

            if killed:
                # 结算页已出现 → 先看要不要去卖装/修装，再处理暂停
                if not self.after_result(page):
                    break
                self.sig_action.emit(self.name, "等待下一轮")
                self.nap(self.round_gap)
            elif self.is_injured(page) and hit > 0:
                # 攻击过程中角色死亡/重伤 → 跳出攻击循环, page已是死亡/受伤页
                self.log("角色在攻击过程中死亡/重伤, 进入治疗恢复")
                self.note_bad_page(page, "死亡/受伤页")
                if not self.recover_injured(page):
                    break
                self.want_dungeon_now = True   # 治完直接去补副本
                self.nap(self.retry_gap)
                continue
            elif hit == 0:
                # ---- [v2.5] 2026-12-13 游戏改版: 每只怪独立, 打完那只就消失 ----
                # 遇怪URL 里的 cmd 只绑定「那一只怪」, 怪死了再请求只会回
                # 「【战斗提醒】野怪不存在或已消失！」; 人停在花场页时同样是
                # 「你看到…请选择路口」但没有攻击按钮。
                # 这两种情况都只能「回花场 + 点怪名进战斗」, 否则就是无限非战斗页空转。
                if self._resume_by_clicking_monster(page):
                    self.nap(self.round_gap)
                    continue
                # 当前没有正在打的怪（防刷/地图/提示页）→ 暂停请求立即生效
                if self.pausing and not self.finish_pause():
                    break
                if is_throttled(page or ""):
                    self.sig_action.emit(self.name, "防刷页, 重进遇怪URL")
                    self.note_bad_page(page, "防刷页")
                    # 防刷页正文每次都一字不差, note_bad_page 会去重成「只记一次」→ 限流持续多久
                    # 完全看不见(整份日志只剩击杀行就是这么来的)。这里按次数单独留一条节流日志。
                    self.note_throttle()
                    self.log_throttled("throttle", "防刷页已连续%d次(服务器限流中), 仍在等它解除" % self.throttle_hits)
                    # 2026-10-13 修复: 限流期间必须真退避, 不能 0.5 秒又撞上去。
                    self.nap(self.throttle_backoff())
                    continue
                else:
                    self.end_throttle_storm()
                    # 「您已经受伤，请先治疗」提示页: 没有攻击按钮也没有导航入口, 不处理就会
                    # 一路空转到「回挂机点走不动」。按用户给的流程治疗+补体力宝+修装, 再去打本。
                    if self.is_injured(page) and time.time() >= self._next_injured_at:
                        self.note_bad_page(page, "受伤页")
                        if not self.recover_injured(page):
                            break
                        self.want_dungeon_now = True   # 治完直接去把今天没打完的副本补上
                        self.nap(self.retry_gap)
                        continue
                    # 人在押镖里(脚本重启/上一趟被打断): 遇怪URL只会回「押镖期间不可使用该功能」,
                    # 这时页面上能点的『返回游戏』在押镖期间也被锁死(实测点了一律回『网络异常』)。
                    # 所以什么都不点、也不去走导航(硬走只会把页面带乱), 安静等这趟押镖结束。
                    if is_escort_locked(page):
                        self.sig_action.emit(self.name, "押镖中, 等这趟结束")
                        self.log_throttled("escortlock",
                                           "角色正在押镖中(遇怪URL被锁), 等这趟押镖结束再挂机", every=60)
                        self.nonbattle = 0
                        self.nap(10)
                        continue
                    # 等级提升提示页: 页面有「恭喜，你的等级提升了」但无攻击按钮,
                    # 按 继续→返回游戏→返回→刷新 的顺序脱困, 不记为 bad_page。
                    # find_anchor 是子串包含匹配, 搜「继续」会误命中「继续战斗」, 所以用 find_exact_anchor 精确匹配。
                    if ("等级提升" in (page or "")) or ("恭喜" in (page or "") and "级" in (page or "")):
                        if "等级提升" in (page or ""):
                            self.log("等级提升提示页, 尝试脱困")
                        else:
                            self.log("等级提升提示页(恭喜级), 尝试脱困")
                        rescued = False
                        # 第一优先: 精确匹配「继续」(升级页独有, 避免误命中「继续战斗」)
                        a = find_exact_anchor(page, "继续")
                        if not a:
                            # 退而求其次: find_anchor 子串匹配「继续」(极端页面兜底)
                            a = find_anchor(page, "继续")
                        if a:
                            self.fetch(self._abs(a[1]), "升级页脱困-继续")
                            self.log("等级提升提示页, 已点「继续」继续")
                            rescued = True
                        else:
                            # 第二优先: 点「返回游戏」
                            a = find_anchor(page, "返回游戏")
                            if a:
                                self.fetch(self._abs(a[1]), "升级页脱困-返回游戏")
                                self.log("等级提升提示页, 已点「返回游戏」继续")
                                rescued = True
                            else:
                                # 第三优先: 点「返回」
                                a = find_anchor(page, "返回")
                                if a:
                                    self.fetch(self._abs(a[1]), "升级页脱困-返回")
                                    self.log("等级提升提示页, 已点「返回」继续")
                                    rescued = True
                        if not rescued:
                            # 前三者都找不到 → 刷新当前页(升级页是一次性提示, 刷新后回原页面)
                            self.log("等级提升提示页, 无脱困按钮, 刷新当前页")
                            page = self.refresh() or page
                        self.sig_action.emit(self.name, "等级提升")
                        self.nonbattle = 0
                        continue
                    self.sig_action.emit(self.name, "非战斗页")
                    self.note_bad_page(page, "非战斗页")
                    # 人可能还在副本里(脚本重启/上一轮被打断): 这时遇怪URL给的是「野怪不存在」提示页,
                    # 先点『返回游戏』探一下 —— 落到副本地图页就立刻转去打副本, 别在这儿一直空转。
                    if self.dungeon_on and self.dungeons and self.probe_inside_dungeon(page):
                        self.log("角色还在副本里, 转去打副本")
                        self.want_dungeon_now = True
                        self.force_dungeon = True   # [v2.8] 人已在副本里, 不受打本时间限制
                        self.nonbattle = 0
                        self.nap(self.retry_gap)
                        continue
                    # 一直非战斗页 = 角色可能不在挂机点了（例如卖装中断被留在城内地图，
                    # 或者被打死复活落到了别的城市）→ 隔一段时间试着走回花场一次。
                    # 必须走 go_home()(先读城市、不在泉州先传送回泉州) —— 只用 goto_farm_spot()
                    # 是"默认人已在泉州", 人在圣乔治/扬州时会卡在城门口找不到「东：养牛场」, 无限空转。
                    self.nonbattle += 1
                    if self.nonbattle >= 10 and time.time() >= self.next_recover_at:
                        self.nonbattle = 0
                        self.next_recover_at = time.time() + 120
                        self.go_home("(连续非战斗页, 自动找回挂机点)")
                self.nap(self.retry_gap)
            elif throttled:
                # 攻击被防刷页(战斗机)打断 —— 词典实锤(2026-10-10): 5156页防刷页100%带「返回游戏」链接。
                # 用户修正: 不再死磕直接重进遇怪URL, 先点「返回游戏」回主界面清场, 再回主循环重新找怪;
                # 万一某天页面没有该链接(异常情况), 保留原逻辑直接重进遇怪URL兜底。
                #
                # 2026-10-13 修复: 这里原来查的是 self.html —— 但挂机主循环走的是 get(), 它只设
                # self.cur_url、不设 self.html, 所以 self.html 一直是上一轮遗留的旧页(甚至旧账号页),
                # 在这页上永远找不到『返回游戏』。日志实锤: 三个号 132/126/141 次打断里,
                # 「点返回游戏回主界面」出现 0 次, 100% 都走了兜底分支 —— 用户要的清场从未执行过。
                # 防刷页就在 page 里(攻击循环 break 前刚拿到), 直接用它, 不再绕 self.html。
                self.nonbattle = 0
                self.note_throttle()
                a = find_anchor(page or "", "返回游戏")
                if a:
                    self.log_throttled("throttle", "攻击被防刷页(战斗机)打断(连续第%d次), 点返回游戏回主界面" % self.throttle_hits)
                    self.sig_action.emit(self.name, "防刷页, 返回游戏")
                    self.fetch(self._abs(a[1]))
                else:
                    self.log_throttled("throttle", "攻击被防刷页(战斗机)打断(连续第%d次), 无返回游戏链接, 直接重进遇怪URL" % self.throttle_hits)
                    self.sig_action.emit(self.name, "防刷页, 重进遇怪URL")
                # 2026-10-13 修复: 原来是 nap(round_gap=0.05秒) —— 被限流后 0.05 秒又硬刷,
                # 把限流越打越死(实锤 3.5 小时零击杀)。改为按连续次数指数退避(3s→60s 封顶)。
                self.nap(self.throttle_backoff())
            else:
                # 没结算就退出了：真打满上限 / 『攻击』链接莫名其妙消失。
                # 一律不点页面上的任何链接, 直接回主循环重进遇怪URL再点攻击。
                self.nonbattle = 0
                self.end_throttle_storm()
                self.log_throttled("maxhit_full" if hit >= self.max_hits else "maxhit_break",
                                   maxhit_note(hit, self.max_hits, page))
                self.sig_action.emit(self.name, "等待下一轮")
                self.nap(self.round_gap)

    def _resume_by_clicking_monster(self, page):
        """[v2.5] 2026-12-13 改版后: 每只怪独立, 打完就消失, 必须重新点怪名才进战斗。

        当前页没有『攻击』按钮时, 这里负责两条恢复路径:
          1) 页面是「【战斗提醒】野怪不存在或已消失！」-> 点『返回游戏』回挂机点;
          2) 页面是花场页(有「你看到 … 请选择路口」) -> 抓第一只怪点进去。
        点到怪就返回 True(调用方 continue, 下一轮直接拿 pending 战斗页开打);
        没点到返回 False, 交回原来的「非战斗页」兜底逻辑。"""
        p = page or ""
        t = page_text(p)

        # ---- 1) 旧怪已消失: 先点『返回游戏』把页面带回挂机点 ----
        if ("野怪不存在" in t) or ("已消失" in t):
            a = find_anchor(p, "返回游戏")
            if a:
                self.log("遇怪URL 指向的那只怪已消失(改版后每只怪独立), 点『返回游戏』回挂机点")
                self.sig_action.emit(self.name, "怪已消失, 回挂机点")
                p = self.get(self._abs(a[1])) or ""
            else:
                a = find_anchor(p, "返回")
                if a:
                    p = self.get(self._abs(a[1])) or ""
            t = page_text(p)

        # ---- 2) 花场页: 点「你看到 … 请选择路口」区间里第一只怪 ----
        if ("你看到" in t) and ("请选择" in t):
            links = find_links(p, "你看到", "请选择路口") or find_links(p, "你看到", "请选择")
            for _tx, _hr in links:
                _n = norm_text(_tx)
                if not _n or is_dead_href(_hr):
                    continue
                if any(k in _n for k in MONSTER_SKIP_WORDS):
                    continue
                if not self.running:
                    return False
                self.log("花场页上没有正在打的怪, 点「%s」进入战斗" % _n)
                self.sig_action.emit(self.name, "点怪「%s」" % _n)
                self.nonbattle = 0
                np = self.get(self._abs(_hr))
                if np is not None:
                    self.html = np
                    # [v2.5 修复 2026-12-13] 战斗页存进 pending, 主循环下一轮直接拿它开打。
                    # 只写 self.html 没用 —— 主循环取页用的是 page 变量, 而且下一轮会重进
                    # 遇怪URL(cmd 只绑上一只已死怪 → 「野怪不存在」), 刚点的战斗就丢了。
                    self._pending_battle_page = np
                    self._pending_battle_at = time.time()
                return True
        return False

    def _calibrate_position(self):
        """启动时主动校准位置: 探一次遇怪URL, 判断人到底在不在挂机点(花场)。

        - 出「攻击」按钮 或 结算页 → 人就在挂机点, 直接开打;
        - 出防刷页/受伤页/押镖锁 → 交给主循环那几套专门逻辑, 这里不动页面;
        - 其余非战斗页 → 基本就是「人不在花场」(在泉州码头/别的城/城内地图), 立刻 go_home() 走回。
        比主循环「连续10次非战斗页才找回」快得多, 用户一点开始就自动归位。
        只在启动时做一次; 挂机中途漂走仍由主循环那套兜底处理。"""
        if not self.running:
            return
        self.log("--- 启动校准位置 ---")
        # 用 get(和主循环同一条路): 网络异常/5xx 会返回 None, 直接交回主循环重试,
        # 不像 fetch 那样一口气退避重试很久, 免得一开始就卡住。
        page = self.get(self.url)
        if not self.running or page is None:
            return
        self.html = page            # 让后面的 go_home() 基于这一页做脱困/导航
        if find_attack(page) or is_result(page):
            self.log("启动校准: 遇怪URL正常, 人已在挂机点")
            return
        if is_throttled(page):
            self.log("启动校准: 当前是防刷页, 交给主循环处理")
            return
        if is_escort_locked(page):
            self.log("启动校准: 正在押镖, 交给主循环等待")
            return
        if self.is_injured(page):
            self.log("启动校准: 当前是受伤页, 交给主循环处理")
            return
        self.log("启动校准: 人不在挂机点(遇怪URL出的是非战斗页), 立即走回花场")
        self.go_home("(启动校准位置)")

    def report_kill(self, page):
        obs_kill()                # [v2.13] 只读观测: 记一次击杀
        self.kills_since_sell += 1
        self.nonbattle = 0
        nm = monster_name(page)
        drops = parse_drops(page)
        self.sig_kill.emit(self.name, nm, drops, parse_exp(page))
        drop_txt = " ".join("%sx%d" % (k, v) for k, v in drops.items()) or "无掉落"
        tail = ""
        if self.sell_every:
            tail = " (距卖装 %d 只)" % max(0, self.sell_every - self.kills_since_sell)
        self.sig_log.emit(self.name, "本周期第%d只 %s 掉落: %s%s" % (
            self.kills_since_sell, nm or "?", drop_txt, tail))
        self.end_throttle_storm()      # 打死一只 = 限流解除, 顺手把这次风暴的汇总打出来

    def stop(self):
        self.running = False
        self.pausing = False
        self.paused = False      # 急停：不等当前怪打完


# ============================================================
# 界面 · 主题令牌
#   默认「黑底白字」= 午夜·数据舱: 深蓝黑打底 + 青绿数据高亮。
#   另内置「米黄底黑字」「白底黑字」, 右上角「设置」里切换, 选择记进配置文件。
#   每套主题把所有用到的颜色令牌一次给全 —— QSS 里不再留硬编码色值,
#   换主题就是「换一份令牌 + 重建 QSS + 刷一遍运行时读色的内联样式」。
# ============================================================
THEME_ORDER = ["夜", "日"]
# 2026-10-15: 用户要求「只保留黑白(日夜)两套主题 + 毛玻璃效果」，
# 原 10 套主题(晨蓝/黑底白字/米黄/白底/午夜靛蓝/曜石蓝紫/炭黑琥珀/墨玉翠绿/暖白灰蓝/深空)
# 全部删除。日夜两套共用同一套毛玻璃结构，只换色值。
THEME_DEFAULT = "夜"

# ============================================================
# 主题令牌（每套 64 个字段，QSS 里不留任何硬编码色值）
# ------------------------------------------------------------
# 毛玻璃实现说明（Qt 限制）:
#   QSS 不支持 CSS 的 backdrop-filter(真磨砂模糊)。本方案用「伪毛玻璃」:
#     · 卡片用半透明底(alpha 150~210)叠在渐变窗口底上, 形成层次
#     · 每张卡顶部有 1px 高光边(见 QSS 的 tile 高光), 模拟玻璃受光
#     · 阴影加深, 让卡片"浮"起来
#   这样在截图/远程桌面下都稳定, 不依赖系统合成器。
# ============================================================
THEMES = {
    # ---------------- 夜（深色毛玻璃，默认） ----------------
    "夜": {
        # 窗口底: 带一点蓝的深色渐变(纯黑会显得死板)
        "bg": "#0B0F16", "bgtop": "#121826", "bgbot": "#070A10",
        "card": "#141A26", "input_bg": "#0F141E",
        # panel1/panel2 = 毛玻璃卡片底(半透明, 叠在渐变上形成层次)
        "panel1": "rgba(28,36,52,150)", "panel2": "rgba(38,48,68,175)",
        "card_det": "rgba(28,36,52,150)", "hero_bg": "rgba(36,46,66,170)",
        "brand1": "#1E2C4A", "brand2": "#101828",
        # 文字四级
        "text": "#F4F7FC", "tx1": "#C8D2E4", "sub": "#8E9AB4", "tx3": "#5E6A82",
        # 线条: 玻璃边缘高光用 soft_bd, 分隔线用 line
        "line": "rgba(255,255,255,18)", "linesoft": "rgba(255,255,255,10)",
        "line_strong": "rgba(255,255,255,34)", "line_acc": "#4A6BA8",
        # 强调色
        "accent": "#5B9DFF", "accentdk": "#3D7AE8", "onacc": "#06101F",
        "prim1": "#7BB0FF", "prim2": "#3D7AE8", "prim1h": "#93C0FF", "prim2h": "#5289F0",
        "accbright": "#A8C8FF",
        # 语义色
        "mint": "#3DDC97", "gold": "#F5B942", "red": "#FF6B7A", "esc": "#A78BFA",
        "input": "rgba(255,255,255,14)", "logbg": "rgba(10,14,22,140)",
        "btn": "rgba(255,255,255,18)", "btnh": "rgba(255,255,255,32)",
        "dis": "#4E5A72", "disbg": "rgba(255,255,255,10)",
        "soft0": "rgba(255,255,255,12)", "soft1": "rgba(255,255,255,20)",
        "soft2": "rgba(91,157,255,30)", "soft3": "rgba(91,157,255,36)",
        "soft4": "rgba(255,255,255,52)", "soft5": "rgba(255,255,255,96)",
        "soft_bd": "rgba(255,255,255,30)",
        "sel1": "rgba(91,157,255,44)", "sel2": "rgba(91,157,255,14)",
        "sel3": "rgba(91,157,255,96)",
        # 账号行选中底: 2026-10-15 新增。深色主题下原来用 accsoft(蓝38)叠在
        # 深容器上会「暗下去」(实测选中43 < 容器60, 反了)。改用白+蓝混合,
        # 让选中行在深色主题里真正「亮起」。
        "selbg": "rgba(120,170,255,58)",
        "accsoft": "rgba(91,157,255,38)", "accbd": "rgba(91,157,255,80)",
        "accbd2": "rgba(91,157,255,64)",
        "goldsoft": "rgba(245,185,66,30)", "goldbd": "rgba(245,185,66,76)",
        "redsoft": "rgba(255,107,122,28)", "redbd": "rgba(255,107,122,76)",
        "redhover": "rgba(255,107,122,58)", "redhoverbd": "rgba(255,107,122,124)",
        "bar1": "#3D7AE8", "bar2": "#93C0FF",
        "ulog_time": "#5E6A82", "ulog_normal": "#C8D2E4", "ulog_orange": "#F5B942",
        "ulog_red": "#FF6B7A", "ulog_empty": "#5E6A82",
        "shadow": 1.25,
    },
    # ---------------- 日（浅色毛玻璃） ----------------
    "日": {
        # 窗口底: 浅灰蓝渐变。
        # 2026-10-15 二次调整: 上一版 #DCE3EE 实测「卡片254 vs 缝隙250」只差 4 点,
        # 玻璃层次几乎看不出来。再压深一档 → 卡片(白)与底拉开差距, 玻璃才浮得起来。
        "bg": "#C8D2E2", "bgtop": "#D8E0EE", "bgbot": "#B8C4D8",
        "card": "#FFFFFF", "input_bg": "#F5F7FB",
        # 毛玻璃卡片底: 浅色玻璃。透明度是关键 —— 实测 205 的不透明度下,
        # 卡片(253) 与缝隙(247) 只差 6 点, 玻璃感出不来。
        # 降到 165~195: 窗口底的灰蓝渐变能明显透上来, 卡片变成"磨砂玻璃"而非白纸。
        "panel1": "rgba(255,255,255,168)", "panel2": "rgba(255,255,255,196)",
        "card_det": "rgba(255,255,255,168)", "hero_bg": "rgba(255,255,255,182)",
        "brand1": "#FFFFFF", "brand2": "#E8EDF6",
        "text": "#0F1729", "tx1": "#46536B", "sub": "#6E7A91", "tx3": "#98A2B4",
        "line": "rgba(15,23,41,24)", "linesoft": "rgba(15,23,41,14)",
        "line_strong": "rgba(15,23,41,42)", "line_acc": "#8AA8DC",
        "accent": "#2563EB", "accentdk": "#1D4ED8", "onacc": "#FFFFFF",
        "prim1": "#3B82F6", "prim2": "#1D4ED8", "prim1h": "#60A5FA", "prim2h": "#2563EB",
        "accbright": "#1D4ED8",
        "mint": "#0E9F6E", "gold": "#B4770F", "red": "#DC2626", "esc": "#7C5CE0",
        "input": "rgba(255,255,255,220)", "logbg": "rgba(255,255,255,180)",
        "btn": "rgba(15,23,41,14)", "btnh": "rgba(15,23,41,26)",
        "dis": "#B4BCC8", "disbg": "rgba(15,23,41,8)",
        "soft0": "rgba(15,23,41,10)", "soft1": "rgba(15,23,41,16)",
        "soft2": "rgba(37,99,235,26)", "soft3": "rgba(37,99,235,32)",
        "soft4": "rgba(15,23,41,48)", "soft5": "rgba(15,23,41,88)",
        # 浅色玻璃的边: 用纯白高光, 在压深后的底上才有"玻璃受光"感
        "soft_bd": "rgba(255,255,255,255)",
        "sel1": "rgba(37,99,235,38)", "sel2": "rgba(37,99,235,12)",
        "sel3": "rgba(37,99,235,90)",
        # 账号行选中底: 浅色主题下蓝色淡底即可(浅底上蓝是"亮"的)
        "selbg": "rgba(37,99,235,30)",
        "accsoft": "rgba(37,99,235,26)", "accbd": "rgba(37,99,235,72)",
        "accbd2": "rgba(37,99,235,54)",
        "goldsoft": "rgba(180,119,15,26)", "goldbd": "rgba(180,119,15,72)",
        "redsoft": "rgba(220,38,38,24)", "redbd": "rgba(220,38,38,72)",
        "redhover": "rgba(220,38,38,48)", "redhoverbd": "rgba(220,38,38,112)",
        "bar1": "#2563EB", "bar2": "#60A5FA",
        "ulog_time": "#98A2B4", "ulog_normal": "#46536B", "ulog_orange": "#B4700F",
        "ulog_red": "#C0362C", "ulog_empty": "#98A2B4",
        "shadow": 0.55,
    },
}

# 当前主题名 + 由它派生出的全局令牌(下面的 QSS 和运行时内联样式都读这些名字)。
THEME = THEME_DEFAULT

BG_TOP = DARK_BG = BG_BOT = CARD_BG = INPUT_BG = ""
ACCENT = ACCENT_DK = MINT = GOLD = RED = ESC = ""
TEXT = TX1 = SUBTEXT = TX3 = ""
LINE = LINE_SOFT = LINE_STRONG = ""
ULOG_TIME = ULOG_NORMAL = ULOG_ORANGE = ULOG_RED = ULOG_EMPTY = ""
SHADOW_K = 1.0


def apply_theme(name):
    """切主题: 把一套令牌刷进模块全局。返回这套令牌。
    模块全局一变, 那些「运行时才读色」的地方(账号名/状态点/日志行/箭头小图)下次刷新就跟上了;
    QSS 是启动时一次性拼的, 得由调用方再 setStyleSheet(build_qss()) 重建一次。"""
    global THEME, BG_TOP, DARK_BG, BG_BOT, CARD_BG, INPUT_BG
    global ACCENT, ACCENT_DK, MINT, GOLD, RED, ESC
    global TEXT, TX1, SUBTEXT, TX3, LINE, LINE_SOFT, LINE_STRONG
    global ULOG_TIME, ULOG_NORMAL, ULOG_ORANGE, ULOG_RED, ULOG_EMPTY, SHADOW_K
    THEME = name if name in THEMES else THEME_DEFAULT
    t = THEMES[THEME]
    BG_TOP, DARK_BG, BG_BOT = t["bgtop"], t["bg"], t["bgbot"]
    CARD_BG, INPUT_BG = t["card"], t["input_bg"]
    ACCENT, ACCENT_DK, MINT = t["accent"], t["accentdk"], t["mint"]
    GOLD, RED, ESC = t["gold"], t["red"], t["esc"]
    TEXT, TX1, SUBTEXT, TX3 = t["text"], t["tx1"], t["sub"], t["tx3"]
    LINE, LINE_SOFT = t["line"], t["linesoft"]
    LINE_STRONG = t["line_strong"]
    ULOG_TIME, ULOG_NORMAL = t["ulog_time"], t["ulog_normal"]
    ULOG_ORANGE, ULOG_RED, ULOG_EMPTY = t["ulog_orange"], t["ulog_red"], t["ulog_empty"]
    SHADOW_K = t["shadow"]
    if HAS_GUI:
        _refresh_shadows()
    return t


def theme_pref_load():
    """读配置里存的主题名, 没有/坏了就回默认。"""
    try:
        with open(cfg_path(), "r", encoding="utf-8") as f:
            t = (json.load(f) or {}).get("theme")
        if t in THEMES:
            return t
    except Exception:
        pass
    return THEME_DEFAULT


def ulog_color(text):
    """按日志内容挑界面日志行的底色。
    判断顺序有讲究: 「网络异常」要先被橙色接走, 否则会落到下面的红色分支去。

    用户定的规则: 击杀行整行灰, 只有拾取行金色。
    挂机击杀行里的「掉落: xxx」由 ulog_html 行内单独染金 —— 行是灰的, 掉落物是黄的。"""
    if "拾取" in text or "通关奖励" in text:
        return GOLD
    if ("防刷页" in text or "打断" in text or "网络异常" in text
            or "重试" in text or "超时" in text):
        return ULOG_ORANGE
    if "错误" in text or "失败" in text:
        return ULOG_RED
    # 击杀行(挂机「本周期第N只…」/ 副本「副本第N只…」)一律普通灰。
    # 必须拦在「卖装」规则前面: 击杀行尾巴常带「(距卖装 N 只)」, 不拦就会被拉成暗灰,
    # 同一个面板里出现两种灰(用户一眼就看出来了)。
    if "本周期第" in text or "副本第" in text:
        return ULOG_NORMAL
    if "卖装" in text or "修装" in text or "耗时" in text:
        return SUBTEXT
    return ULOG_NORMAL


# 击杀行(挂机「本周期第N只 怪 掉落: xx」/ 副本「副本第N只 怪 掉落: xx」)——
# UI 上精简为「怪名 掉落物」: 去掉「第N只」「掉落:」「(距卖装 N 只)」这些冗余。
# 副本无掉落时原文没有「掉落:」段, 也要补成「无掉落」。
_KILL_RE = re.compile(
    r"^(?:本周期第\d+只|副本第\d+只)\s+(\S+?)"
    r"(?:\s+掉落[:：]\s*(.*?))?"
    r"\s*(?:\(距卖装[^)]*\))?$")


def ulog_html(text):
    """日志行 → HTML。
    击杀行(挂机/副本)精简为「怪名 掉落物」, 有掉落时掉落物单独染金, 无掉落整行普通灰;
    其余日志行沿用原逐字着色规则(击杀行整行灰, 只有拾取行金色)。"""
    t = text or ""
    m = _KILL_RE.match(t)
    if m:
        mon = html_mod.escape(m.group(1))
        drop = (m.group(2) or "").strip() or "无掉落"
        if drop != "无掉落":
            return ('<span style="color:%s">%s </span>'
                    '<span style="color:%s">%s</span>'
                    % (ULOG_NORMAL, mon, GOLD, html_mod.escape(drop)))
        return '<span style="color:%s">%s 无掉落</span>' % (ULOG_NORMAL, mon)
    base = ulog_color(t)
    esc = html_mod.escape(t)
    if base != GOLD and "掉落:" in esc:
        head, _, rest = esc.partition("掉落:")
        body, tail = rest, ""
        i = rest.find(" (距卖装")
        if i >= 0:                      # 「(距卖装 N 只)」不是掉落物, 留灰
            body, tail = rest[:i], rest[i:]
        if body.strip() and body.strip() != "无掉落":
            return ('<span style="color:%s">%s掉落:</span>'
                    '<span style="color:%s">%s</span>'
                    '<span style="color:%s">%s</span>'
                    % (base, head, GOLD, body, base, tail))
    return '<span style="color:%s">%s</span>' % (base, esc)


def _spin_arrow(up):
    """步进器的三角箭头。QSS 画不出来 —— Qt 不支持 CSS 那套「宽高设 0 + 三边 border」
    的三角技巧(试过, 只会渲染成两个方块), 所以运行时生成一张 9x6 的小图给 QSS 引用。
    图放临时目录, 不往脚本目录塞 png, 拷去服务器也不会漏文件。"""
    if not HAS_GUI:          # 没有 PyQt5 时这个 QSS 根本用不上, 别在这里炸掉
        return ""
    d = os.path.join(tempfile.gettempdir(), "gj2_ui")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    # 文件名带颜色: 换主题时箭头颜色变了, 复用同名文件会被 Qt 的图片缓存卡住旧色。
    tag = (SUBTEXT or "").lstrip("#").lower()
    path = os.path.join(d, ("spin_up_%s.png" if up else "spin_down_%s.png") % tag)
    img = QImage(int(round(9 * UI_SCALE)), int(round(6 * UI_SCALE)), QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing, True)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor(SUBTEXT))

    def _pt(x, y):
        return QPoint(int(round(x * UI_SCALE)), int(round(y * UI_SCALE)))

    if up:
        p.drawPolygon(QPolygon([_pt(1, 5), _pt(8, 5), _pt(4, 1)]))
    else:
        p.drawPolygon(QPolygon([_pt(1, 1), _pt(8, 1), _pt(4, 5)]))
    p.end()
    img.save(path, "PNG")
    return path.replace("\\", "/")


def _ui_dir():
    d = os.path.join(tempfile.gettempdir(), "gj2_ui")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    return d


def _brand_pixmap(px=38):
    """顶栏品牌标识: 六边形 + 内部三条棱线(和概念稿的 brand-mark 一致)。
    概念稿是内联 SVG, Qt 的 QLabel 认不了 SVG, 所以运行时画一张 PNG。"""
    if not HAS_GUI:
        return None
    path = os.path.join(_ui_dir(), "brand_%s.png" % (ACCENT or "").lstrip("#").lower())
    s = px * 2
    img = QImage(s, s, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing, True)
    pen = QPen(QColor(ACCENT))
    pen.setWidthF(px * 0.105)
    pen.setJoinStyle(Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    k = s / 38.0                       # 概念稿按 38x38 画, 这里按比例放大
    hexa = [QPoint(int(x * k), int(y * k)) for x, y in
            ((19, 4), (32, 11.5), (32, 26.5), (19, 34), (6, 26.5), (6, 11.5))]
    p.drawPolygon(QPolygon(hexa))
    p.drawLine(int(19 * k), int(19 * k), int(19 * k), int(34 * k))
    p.drawLine(int(19 * k), int(19 * k), int(6 * k), int(11.5 * k))
    p.drawLine(int(19 * k), int(19 * k), int(32 * k), int(11.5 * k))
    p.end()
    img.save(path, "PNG")
    pm = QPixmap(path)
    if not pm.isNull() and px > 0:
        pm.setDevicePixelRatio(s / float(px))   # 逻辑尺寸=px, 高分底板在高分屏上才不糊
    return pm


def _ui_icon(kind, color=None, px=14):
    """账号卡上的小图标(开始/暂停/停止)。按概念稿的 24x24 视口画, 再缩到 px。
    QSS 换不了图标颜色, 所以颜色在生成时就定死; 悬停反馈交给按钮底色。"""
    if not HAS_GUI:
        return None
    color = color or SUBTEXT
    path = os.path.join(_ui_dir(), "ic_%s_%s.png" % (kind, (color or "").lstrip("#").lower()))
    s = px * 3
    img = QImage(s, s, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing, True)
    pen = QPen(QColor(color))
    pen.setWidthF(s * 0.075)
    pen.setJoinStyle(Qt.RoundJoin)
    pen.setCapStyle(Qt.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    u = s / 24.0

    def rrect(x, y, w, h, r):
        p.drawRoundedRect(QRect(int(x * u), int(y * u), int(w * u), int(h * u)),
                          int(r * u), int(r * u))

    if kind == "play":
        p.drawPolygon(QPolygon([QPoint(int(7 * u), int(4 * u)),
                                QPoint(int(20 * u), int(12 * u)),
                                QPoint(int(7 * u), int(20 * u))]))
    elif kind == "pause":
        rrect(7, 5, 3.6, 14, 1.2)
        rrect(13.4, 5, 3.6, 14, 1.2)
    elif kind == "stop":
        rrect(6.5, 6.5, 11, 11, 1.8)
    elif kind == "trash":
        rrect(6, 8.5, 12, 11.5, 2)      # 桶身
        p.drawLine(QPoint(int(5 * u), int(7 * u)), QPoint(int(19 * u), int(7 * u)))  # 桶盖横线
        rrect(9.5, 5, 5, 2.6, 1)        # 提手
        p.drawLine(QPoint(int(10.5 * u), int(11 * u)), QPoint(int(10.5 * u), int(17.5 * u)))
        p.drawLine(QPoint(int(13.5 * u), int(11 * u)), QPoint(int(13.5 * u), int(17.5 * u)))
    p.end()
    img.save(path, "PNG")
    return QIcon(QPixmap(path))


_SHADOWED = []      # [(effect, 基准alpha)] 换主题时按 SHADOW_K 重算, 浅色底上别投出黑框


def _shadow(w, blur=30, dy=10, alpha=170):
    """卡片投影。QSS 没有 box-shadow, 深色底上不投影面板会和背景糊成一片。
    强度乘 SHADOW_K: 深色主题 1.0, 米黄/白底压到 0.45/0.32, 否则白底上一圈黑边很脏。"""
    if not HAS_GUI:
        return
    eff = QGraphicsDropShadowEffect(w)
    eff.setBlurRadius(blur)
    eff.setOffset(0, dy)
    eff.setColor(QColor(0, 0, 0, int(alpha * SHADOW_K)))
    w.setGraphicsEffect(eff)
    _SHADOWED.append((eff, alpha))


def _refresh_shadows():
    for eff, base in list(_SHADOWED):
        try:
            eff.setColor(QColor(0, 0, 0, int(base * SHADOW_K)))
        except Exception:
            pass


_QSS_TPL = """
/* 页面底: 竖向渐变(顶部偏亮 → 中段主色 → 底部再深一档), 纯色会显得平。 */
QMainWindow, QWidget#root {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 %(bgtop)s, stop:0.45 %(bg)s, stop:1 %(bgbot)s);
}
QLabel { color: %(text)s; font-size: 13px; }

/* 全局字重已恢复默认: 标题类在各自规则里显式 bold, 正文/副标题/日志/chip 常规字重, 层次更清晰。 */

/* 通用: 1px 贯穿竖分割线(三栏之间 / KPI 数字之间) */
QFrame#vsep { background: %(line)s; border: none; }

/* ================= 顶栏（毛玻璃） =================
   2026-10-15: 顶栏原来是「贯穿式 + 底部 1px 横线」的平面分栏语言,
   与下方三块玻璃不统一。改为独立玻璃块: 半透明底 + 亮边 + 18px 圆角,
   与 railpanel/logpanel/中栏卡片同一套语言。 */
QFrame#apphead {
    background: %(panel2)s;
    border: 1px solid %(soft_bd)s;
    border-radius: 18px;
}
QLabel#brandmark {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 %(brand1)s, stop:1 %(brand2)s);
    border: 1px solid %(line_strong)s; border-radius: 9px;
}
QLabel#brandtitle { font-size: 18px; font-weight: bold; color: %(text)s; }
/* 顶栏 KPI 数字: 等宽字体, 多位数字对齐不跳动 */
QLabel#hstatv { font-size: 20px; font-weight: bold; color: %(text)s;
    font-family: "Consolas", "Cascadia Mono", monospace; }
QLabel#hstatvok { font-size: 20px; font-weight: bold; color: %(mint)s;
    font-family: "Consolas", "Cascadia Mono", monospace; }
QLabel#hstatv_bad { font-size: 20px; font-weight: bold; color: %(text)s;
    font-family: "Consolas", "Cascadia Mono", monospace; }
QLabel#hstatv_bad[alert="true"] { color: %(red)s; }
QLabel#hstatmono {
    font-size: 20px; font-weight: bold; color: %(text)s;
    font-family: "Consolas", "Cascadia Mono", monospace;
}
QLabel#hstatk { font-size: 12.5px; color: %(sub)s; }
QLabel#brandsmall { font-size: 12px; color: %(sub)s; }

/* ================= 控制区（毛玻璃） ================= */
QFrame#toolbar {
    background: %(panel1)s;
    border: 1px solid %(soft_bd)s;
    border-radius: 18px;
    border-bottom: 1px solid %(line)s;
}
QFrame#tsep { background: %(line)s; border: none; max-height: 1px; min-height: 1px; }
QFrame#paramfold { background: transparent; border: none; }
QLabel#pflbl { font-size: 12.5px; color: %(tx1)s; }

/* ================= 输入控件 ================= */
QLineEdit, QSpinBox, QTimeEdit {
    background: %(input)s; color: %(text)s; border: 1px solid %(line_strong)s;
    border-radius: 7px; padding: 6px 10px; font-size: 13px;
    selection-background-color: %(accent)s; selection-color: %(onacc)s;
}
QLineEdit:hover, QSpinBox:hover, QTimeEdit:hover { border: 1px solid %(line_acc)s; }
QLineEdit:focus, QSpinBox:focus, QTimeEdit:focus { border: 1px solid %(accent)s; }
QSpinBox, QTimeEdit { padding-right: 22px; }
QSpinBox::up-button, QTimeEdit::up-button {
    subcontrol-origin: border; subcontrol-position: top right;
    width: 18px; background: %(btn)s;
    border-left: 1px solid %(line_strong)s; border-bottom: 1px solid %(line_strong)s;
    border-top-right-radius: 6px;
}
QSpinBox::down-button, QTimeEdit::down-button {
    subcontrol-origin: border; subcontrol-position: bottom right;
    width: 18px; background: %(btn)s;
    border-left: 1px solid %(line_strong)s; border-bottom-right-radius: 6px;
}
QSpinBox::up-button:hover, QSpinBox::down-button:hover,
QTimeEdit::up-button:hover, QTimeEdit::down-button:hover { background: %(btnh)s; }
QSpinBox::up-button:pressed, QSpinBox::down-button:pressed,
QTimeEdit::up-button:pressed, QTimeEdit::down-button:pressed { background: %(accsoft)s; }
QSpinBox::up-button:disabled, QSpinBox::down-button:disabled,
QTimeEdit::up-button:disabled, QTimeEdit::down-button:disabled { background: %(disbg)s; }
QSpinBox::up-arrow, QTimeEdit::up-arrow { image: url("%(arrow_up)s"); width: 9px; height: 6px; }
QSpinBox::down-arrow, QTimeEdit::down-arrow { image: url("%(arrow_down)s"); width: 9px; height: 6px; }

QCheckBox { color: %(tx1)s; font-size: 13px; spacing: 7px; }
QCheckBox::indicator {
    width: 16px; height: 16px; border-radius: 5px;
    border: 1px solid %(line_strong)s; background: %(input)s;
}
QCheckBox::indicator:hover { border: 1px solid %(line_acc)s; }
QCheckBox::indicator:checked {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 %(prim1)s, stop:1 %(prim2)s);
    border: 1px solid %(accentdk)s;
}
QCheckBox:disabled { color: %(dis)s; }

/* ================= 按钮 ================= */
QPushButton {
    background: %(btn)s; color: %(text)s; border: 1px solid %(line_strong)s;
    border-radius: 7px; padding: 7px 15px; font-size: 13px;
}
QPushButton:hover { background: %(btnh)s; border: 1px solid %(line_acc)s; }
QPushButton:pressed { background: %(accsoft)s; }
QPushButton:disabled { color: %(dis)s; background: %(disbg)s; border: 1px solid %(linesoft)s; }
QPushButton#primary {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 %(prim1)s, stop:1 %(prim2)s);
    color: %(onacc)s; font-weight: bold; border: 1px solid %(accentdk)s;
}
QPushButton#primary:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 %(prim1h)s, stop:1 %(prim2h)s);
}
QPushButton#primary:disabled {
    background: %(disbg)s; color: %(dis)s; border: 1px solid %(linesoft)s;
}
QPushButton#ghost { background: transparent; color: %(tx1)s; border: 1px solid %(line_strong)s; }
QPushButton#ghost:hover { background: %(btn)s; color: %(text)s; border: 1px solid %(line_acc)s; }
QPushButton#ghost:disabled { color: %(dis)s; background: transparent; border: 1px solid %(linesoft)s; }
QPushButton#tonal { background: %(accsoft)s; color: %(accent)s; border: 1px solid %(accbd)s; }
QPushButton#tonal:hover { background: %(accbd2)s; color: %(accbright)s; border: 1px solid %(accent)s; }
QPushButton#danger { background: %(redsoft)s; color: %(red)s; border: 1px solid %(redbd)s; }
QPushButton#danger:hover { background: %(redhover)s; border: 1px solid %(redhoverbd)s; }
QPushButton#mini2 {
    background: %(btn)s; color: %(tx1)s; border: 1px solid %(line_strong)s;
    border-radius: 7px; padding: 6px 11px; font-size: 12px;
}
QPushButton#mini2:hover { border: 1px solid %(line_acc)s; color: %(text)s; }
/* mini2 可勾选(日志筛选「全部/掉落/异常」): 选中态用 tonal 同款强调色, 一眼看出当前筛的哪类 */
QPushButton#mini2:checked { background: %(accsoft)s; color: %(accent)s; border: 1px solid %(accbd)s; }
QPushButton#mini2:checked:hover { background: %(accbd2)s; color: %(accbright)s; border: 1px solid %(accent)s; }
/* 账号栏头: ＋添加账号 / 垃圾桶删除 小按钮 */
QPushButton#addacct {
    background: %(accsoft)s; color: %(accent)s; border: 1px solid %(accbd)s;
    border-radius: 7px; padding: 4px 9px; font-size: 12px;
}
QPushButton#addacct:hover { background: %(accbd2)s; color: %(accbright)s; border: 1px solid %(accent)s; }
QPushButton#delbtn {
    background: %(redsoft)s; color: %(red)s; border: 1px solid %(redbd)s;
    border-radius: 6px; padding: 0px; font-size: 11px;
}
QPushButton#delbtn:hover { background: %(redhover)s; border: 1px solid %(redhoverbd)s; }
QPushButton#delbtn:disabled { color: %(dis)s; background: %(disbg)s; border: 1px solid %(linesoft)s; }
/* 顶栏可点击的「异常 N」悬停反馈 */
QLabel#hstatv_bad[clickable="true"]:hover { text-decoration: underline; }

/* ================= 卡片（毛玻璃） =================
   2026-10-15: 用户要求毛玻璃效果。Qt 的 QSS 不支持 CSS 的 backdrop-filter
   （真磨砂模糊），所以用「伪毛玻璃」三件套:
     ① 半透明卡片底（panel1/panel2 带 alpha）叠在渐变窗口底上 → 层次感
     ② 亮色描边（soft_bd）模拟玻璃边缘受光
     ③ 卡片顶部一条更亮的 1px 高光（见下面的 ::before 等效写法, Qt 用 border-top 代替）
   这样在截图/远程桌面下都稳定，不依赖系统合成器。 */
QFrame#panel { background: transparent; border: none; }
/* 2026-10-15: 左栏(账号)与右栏(日志)各自有毛玻璃底 ——
   原来它们都是 transparent, 实测日主题下与卡片亮度几乎无差(250 vs 252),
   看着像"没上玻璃"。现在给两栏独立半透明底 + 亮边, 与中栏卡片形成三块玻璃。
   注: 用 panel2(比 panel1 略亮/略实) —— 左栏是"容器玻璃",
       里面的账号行用透明底, 靠 hover/sel 上色, 形成 容器 > 行 的正确层次。 */
QFrame#railpanel, QFrame#logpanel {
    background: %(panel2)s;
    border: 1px solid %(soft_bd)s;
    border-top: 1px solid %(line_strong)s;
    border-radius: 18px;
}
QFrame#panelhead { background: transparent; border: none; border-bottom: 1px solid %(line)s; }
QFrame#panelbody { background: transparent; border: none; }
QLabel#ptitle { font-size: 15px; font-weight: bold; color: %(text)s; }
QLabel#psub { font-size: 11px; color: %(tx3)s; }
QLabel#cnt {
    font-size: 11px; font-weight: bold; color: %(onacc)s;
    font-family: "Consolas", "Cascadia Mono", monospace;
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 %(prim1)s, stop:1 %(prim2)s);
    border-radius: 9px; padding: 1px 7px;
}
QLabel#hddg {
    font-size: 11px; color: %(tx3)s; padding: 2px 7px; border-radius: 6px;
    background: %(soft1)s; border: 1px solid %(line)s;
}

/* ================= 账号列表 ================= */
QScrollArea#listscroll, QScrollArea#dropscroll { background: transparent; border: none; }
QWidget#listhost, QWidget#drophost, QWidget#bentorow { background: transparent; }
/* 账号行: 2026-10-15 改为「透明底」——
   原来账号行也用 panel1(半透明白), 叠在账号栏的 panel1 上变成两层白,
   实测日主题下行内243 vs 栏间缝隙241 几乎无差, 整个左栏"除了白就是白"。
   现在行透明、只靠 hover/sel 上底色, 与容器形成清晰层次。 */
QFrame#acct { background: transparent; border: 1px solid transparent; border-radius: 14px; }
QFrame#acct:hover { background: %(soft1)s; border: 1px solid %(line)s; }
QFrame#acct[sel="true"] {
    background: %(selbg)s;
    border: 1px solid %(accbd)s;
}
QLabel#sname { font-size: 18px; font-weight: bold; color: %(text)s; }
QLabel#sname[sel="true"] { color: %(accent)s; }
QLabel#ssub { font-size: 14px; color: %(tx3)s; }
QLabel#ssub[st="run"] { color: %(mint)s; }
QLabel#ssub[st="dg"] { color: %(accent)s; }
QLabel#ssub[st="esc"] { color: %(esc)s; }
QLabel#ssub[st="pause"] { color: %(gold)s; }
QLabel#dotind { background: %(tx3)s; border-radius: 3px; }
QLabel#dotind[st="run"] { background: %(mint)s; }
QLabel#dotind[st="dg"] { background: %(accent)s; }
QLabel#dotind[st="esc"] { background: %(esc)s; }
QLabel#dotind[st="pause"] { background: %(gold)s; }
QPushButton#mbtn {
    background: %(input)s; border: 1px solid %(line_strong)s;
    border-radius: 9px; padding: 0px;
}
QPushButton#mbtn:enabled:hover { border: 1px solid %(line_acc)s; background: %(btnh)s; }
QPushButton#mbtn:disabled { background: %(disbg)s; border: 1px solid %(linesoft)s; }
/* 账号行底部 2px 迷你副本进度条 */
QProgressBar#slimbar { background: %(soft3)s; border: none; border-radius: 2px; }
QProgressBar#slimbar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 %(bar1)s, stop:1 %(bar2)s);
    border-radius: 2px;
}
QProgressBar#slimbar[full="true"]::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 %(mint)s, stop:1 %(mint)s);
}
/* 账号列表为空时的居中占位提示 */
QLabel#railempty { font-size: 12px; color: %(tx3)s; padding: 24px 10px; }

/* ================= 详情(中栏 bento, 对齐界面预览 · 晨蓝) ================= */
QLabel#dname { font-size: 30px; font-weight: bold; color: %(text)s; letter-spacing: 1px; }
QLabel#dsub { font-size: 14px; color: %(sub)s; }
/* 2026-10-15: KPI 分主次 —— 主数字 42px + 强调色, 次数字 21px 压灰。
   旧版 4 个数字同为 26px 等宽排列, 主次不分。 */
QLabel#statv {
    font-size: 21px; font-weight: bold; color: %(sub)s;
    font-family: "Consolas", "Cascadia Mono", monospace;
}
QLabel#statv_main {
    font-size: 42px; font-weight: bold; color: %(text)s;
    font-family: "Consolas", "Cascadia Mono", monospace;
    letter-spacing: -1px;
}
QLabel#statv[zero="true"], QLabel#statv_main[zero="true"] { color: %(sub)s; }
QLabel#statv_main[zero="true"] { font-size: 34px; }
QLabel#statk { font-size: 12.5px; color: %(sub)s; letter-spacing: 1px; }
/* 当前位置: 概览卡里的小字, 压灰不抢主数字 */
QLabel#subloc { font-size: 13px; color: %(sub)s; }
/* 概览(hero)卡: 毛玻璃 —— 半透明底 + 亮边(玻璃受光) + 顶部高光
   顶部 border 用更亮的色 → 模拟玻璃上沿受光(毛玻璃的标志性细节) */
QFrame#detblk {
    background: %(hero_bg)s;
    border: 1px solid %(soft_bd)s; border-top: 1px solid %(line_strong)s;
    border-radius: 18px;
}
QFrame#kpicell { background: transparent; border: none; }
QFrame#kpicell[ksep="true"] { border-left: 1px solid %(line)s; }
/* 中栏五张功能卡: 毛玻璃同款 */
QFrame#meter, QFrame#aiblock, QFrame#dgridblock, QFrame#dropsblock, QFrame#missionblock {
    background: %(panel1)s; border: 1px solid %(soft_bd)s;
    border-top: 1px solid %(line_strong)s; border-radius: 18px;
}
/* 中栏五卡统一标题: 字号由 13px 加大到 15px(+2px), 与 13px 说明文字拉开层级;
   仅改标题, 大数字(statv/aival)、按钮与说明文字字号均不动 */
QLabel#meterk, QLabel#aihead, QLabel#dgridhead, QLabel#drophead, QLabel#missionhead {
    font-size: 15px; font-weight: bold; color: %(sub)s;
}
QLabel#meterv { font-size: 13px; color: %(tx1)s; }
QLabel#aival { font-size: 38px; font-weight: bold; color: %(esc)s;
    font-family: "Consolas", "Cascadia Mono", monospace; }
QLabel#aidesc { font-size: 13px; color: %(sub)s; }
QLabel#dgridsub, QLabel#dropsub, QLabel#missionsub { font-size: 13px; color: %(sub)s; }

QProgressBar#bar { background: %(soft3)s; border: none; border-radius: 3px; }
QProgressBar#bar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 %(bar1)s, stop:1 %(bar2)s);
    border-radius: 3px;
}

/* 今日副本 / 军团委任 chips: 与预览 .chip 同款(12.5px / 7px 圆角 / 4px 11px 内边距) */
QLabel#dchip, QLabel#mchip {
    font-size: 12.5px; color: %(sub)s; border: 1px solid %(line_strong)s;
    border-radius: 7px; padding: 4px 11px; background: %(input)s;
}
/* 军团委任 mchip 选中态维持原有软底样式(该组不在本次调整范围) */
QLabel#mchip[on="true"] {
    color: %(mint)s; border: 1px solid %(accbd)s; background: %(accsoft)s;
}
/* 今日副本 dchip 选中态(已打 ✓): 改用强调色实心底 + onacc 对比文字色,
   与未选中的灰底灰字拉开明显层次; accent/onacc 均为调色板现成色, 8 套主题通用 */
QLabel#dchip[on="true"] {
    color: %(onacc)s; border: 1px solid %(accent)s; background: %(accent)s;
}

/* 掉落明细: 一行一件(名称在左、数量在右), 悬停淡底 */
QFrame#droprow { background: transparent; border: none; }
QFrame#droprow:hover { background: %(soft0)s; }
QLabel#dropnm { font-size: 13.5px; color: %(tx1)s; }
QLabel#dropqt { font-size: 13.5px; font-weight: bold; color: %(gold)s;
    font-family: "Consolas", "Cascadia Mono", monospace; }
QLabel#dropempty { font-size: 13px; color: %(sub)s; }

/* ================= 日志 ================= */
/* 日志正文按用户要求保持常规字重(上面那条全局 * 加粗不带它) */
QTextEdit#logtext, QPlainTextEdit#logtext {
    background: %(logbg)s; border: 1px solid %(soft_bd)s; border-radius: 14px;
    padding: 8px 10px; color: %(tx1)s; font-size: 13.5px; font-weight: normal;
}

/* 底栏(footbar / note)已随底部状态栏一并删除, 无残留样式 */

/* ================= 弹窗 ================= */
QDialog {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 %(bgtop)s, stop:0.45 %(bg)s, stop:1 %(bgbot)s);
}
QLabel#dlgtitle { font-size: 15px; font-weight: bold; }
QLabel#dlgnote { font-size: 12px; color: %(sub)s; }
QLabel#dgline { font-size: 12px; color: %(sub)s; }
QLabel#dggold { font-size: 13px; color: %(gold)s; }

/* ================= 弹出菜单(右上角「设置」) ================= */
QMenu {
    background: %(bg)s; color: %(text)s;
    border: 1px solid %(line_strong)s; border-radius: 8px; padding: 5px;
}
QMenu::item { padding: 6px 24px 6px 12px; border-radius: 6px; text-align: left; }
QMenu::item:selected { background: %(accsoft)s; color: %(accent)s; }

/* ================= 滚动条(全界面统一) ================= */
QScrollBar:vertical { background: transparent; width: 9px; margin: 0; }
QScrollBar::handle:vertical { background: %(soft4)s; border-radius: 4px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: %(soft5)s; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QScrollBar:horizontal { background: transparent; height: 9px; margin: 0; }
QScrollBar::handle:horizontal { background: %(soft4)s; border-radius: 4px; min-width: 24px; }
QScrollBar::handle:horizontal:hover { background: %(soft5)s; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal { background: transparent; }
"""     # 结尾: 模板字符串到此结束, 下面 build_qss() 负责填色


def build_qss():
    """按当前主题拼 QSS。换主题时重新调用一次, 再 setStyleSheet 上去即可。"""
    t = THEMES.get(THEME) or THEMES[THEME_DEFAULT]
    return _QSS_TPL % {
        "bg": t["bg"], "bgtop": t["bgtop"], "bgbot": t["bgbot"],
        "panel1": t["panel1"], "panel2": t["panel2"],
        # 角色详情页卡片底色: 未定义的主题回退到各自 panel1/panel2(跟随主题深浅,
        # 之前 hero 回退写死淡蓝渐变, 深色主题下概览卡会变成一大块白)。
        "card_det": t.get("card_det", t["panel2"]),
        "hero_bg": t.get("hero_bg", t["panel1"]),
        "brand1": t["brand1"], "brand2": t["brand2"],
        "prim1": t["prim1"], "prim2": t["prim2"],
        "prim1h": t["prim1h"], "prim2h": t["prim2h"],
        "sel1": t["sel1"], "sel2": t["sel2"], "sel3": t["sel3"],
        # 2026-10-15: 账号行选中底。老主题(已删)没有 selbg, 用 .get 兜底到 accsoft。
        "selbg": t.get("selbg", t["accsoft"]),
        "soft0": t["soft0"], "soft1": t["soft1"], "soft2": t["soft2"],
        "soft3": t["soft3"], "soft4": t["soft4"], "soft5": t["soft5"],
        "soft_bd": t["soft_bd"],
        "line": t["line"], "linesoft": t["linesoft"],
        "line_strong": t["line_strong"], "line_acc": t["line_acc"],
        "text": t["text"], "tx1": t["tx1"], "sub": t["sub"], "tx3": t["tx3"],
        "accent": t["accent"], "accentdk": t["accentdk"], "onacc": t["onacc"],
        "accbright": t["accbright"], "accbd2": t["accbd2"],
        "mint": t["mint"], "gold": t["gold"], "red": t["red"], "esc": t["esc"],
        "input": t["input"], "logbg": t["logbg"],
        "btn": t["btn"], "btnh": t["btnh"], "dis": t["dis"], "disbg": t["disbg"],
        "accsoft": t["accsoft"], "accbd": t["accbd"],
        "goldsoft": t["goldsoft"], "goldbd": t["goldbd"],
        "redsoft": t["redsoft"], "redbd": t["redbd"],
        "redhover": t["redhover"], "redhoverbd": t["redhoverbd"],
        "bar1": t["bar1"], "bar2": t["bar2"],
        "arrow_up": _spin_arrow(True), "arrow_down": _spin_arrow(False),
    }


class FlowLayout(QLayout):
    """自动换行的流式布局：胶囊放不下就折到下一行。"""

    def __init__(self, parent=None, margin=0, hsp=8, vsp=8):
        super().__init__(parent)
        self._items = []
        self._hsp = hsp
        self._vsp = vsp
        self.setContentsMargins(margin, margin, margin, margin)

    def addItem(self, item):
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, i):
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):
        return Qt.Orientations(Qt.Orientation(0))

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do_layout(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do_layout(rect, False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QSize()
        for it in self._items:
            size = size.expandedTo(it.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect, test_only):
        m = self.contentsMargins()
        eff = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        x, y, line_h = eff.x(), eff.y(), 0
        for it in self._items:
            hint = it.sizeHint()
            nx = x + hint.width()
            if nx - 1 > eff.right() and line_h > 0:
                x = eff.x()
                y += line_h + self._vsp
                nx = x + hint.width()
                line_h = 0
            if not test_only:
                it.setGeometry(QRect(QPoint(x, y), hint))
            x = nx + self._hsp
            line_h = max(line_h, hint.height())
        return y + line_h - rect.y() + m.bottom()


class ElideLabel(QLabel):
    """文本过长时自动省略号，且不撑宽所在行。"""

    def __init__(self, text=""):
        super().__init__(text)
        self._full = text
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)

    def setText(self, t):
        self._full = t or ""
        self._apply()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._apply()

    def _apply(self):
        fm = self.fontMetrics()
        shown = fm.elidedText(self._full, Qt.ElideRight, max(0, self.width()))
        super().setText(shown)
        # 被省略了才挂悬停提示看全文, 没省略就不挂(免得无谓地弹提示)
        self.setToolTip(self._full if shown != self._full else "")


# ---------- 卡片 / 账号卡 ----------
# 栅条底纹已按用户要求撤掉(绿底保留), 卡片就是普通 QFrame + QSS 底色描边。


class AccountRow(QFrame):
    """左侧一行账号卡: 名字 + 今日副本徽标 / 状态点 + 在干什么 / 开始·暂停·停止三个图标键。"""

    sig_click = pyqtSignal(str)
    sig_start = pyqtSignal(str)
    sig_pause = pyqtSignal(str)
    sig_stop = pyqtSignal(str)

    def __init__(self, name):
        super().__init__()
        self.name = name
        self.state = "已停止"
        self.kills = 0
        self.extra = ""
        self.dgtext = ""            # 打副本时这一行显示的副本进度, 如 "副本 3/7"
        self.dg = False             # True = 当前处于打副本阶段(收尾中/已暂停也算), 这一行就显示副本进度
        self.where = ""             # 当前位置文字(如 泉州花场 / 玛雅潘), 由 refresh_side 传入
        self.setObjectName("acct")
        self.setProperty("sel", "false")
        self.setCursor(Qt.PointingHandCursor)

        outer = QVBoxLayout(self)
        # 2026-10-15: 内边距收窄(26,18,18,18 → 18,14,14,14), 行高从 ~86px 降到 ~72px。
        # 依据: 五个号时原来一屏放不下第五个(实测 1600x900 下「测试」行被挤到边缘)。
        outer.setContentsMargins(18, 14, 14, 14)
        outer.setSpacing(5)

        h = QHBoxLayout()
        h.setSpacing(12)

        box = QVBoxLayout()
        box.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.lb_name = ElideLabel(name)
        self.lb_name.setObjectName("sname")
        self.lb_dg = QLabel("")
        self.lb_dg.setObjectName("hddg")
        self.lb_dg.hide()
        top.addWidget(self.lb_name, 1)
        top.addWidget(self.lb_dg, 0)
        box.addLayout(top)

        meta = QHBoxLayout()
        meta.setSpacing(5)
        self.dot = QLabel("")
        self.dot.setFixedSize(7, 7)
        self.dot.setObjectName("dotind")
        self.dot.setProperty("st", "default")
        self.lb_sub = ElideLabel("已停止 · 等待启动")
        self.lb_sub.setObjectName("ssub")
        self.lb_sub.setProperty("st", "default")
        meta.addWidget(self.dot, 0)
        meta.addWidget(self.lb_sub, 1)
        box.addLayout(meta)
        h.addLayout(box, 1)

        # 2026-10-15 撤销: 这里曾加过「大号击杀数」, 但用户明确要求
        # 「UI 界面不得出现重复的信息」—— 击杀数在详情卡大数字里已有,
        # 账号行再显示一遍就是重复。已删除(连同 QSS #skills / #skillsunit)。
        # 用户 2026-10-08 的原话也是「不再显示击杀数(详情页已有)」, 口径一致。

        btns = QHBoxLayout()
        btns.setSpacing(4)
        self.b_start = QPushButton()
        self.b_pause = QPushButton()
        self.b_stop = QPushButton()
        for b, kind in ((self.b_start, "play"), (self.b_pause, "pause"), (self.b_stop, "stop")):
            b.setObjectName("mbtn")
            b.setIcon(_ui_icon(kind))
            b.setIconSize(QSize(17, 17))
            b.setFixedSize(36, 36)
            b.setCursor(Qt.PointingHandCursor)
            btns.addWidget(b)
        h.addLayout(btns)
        outer.addLayout(h)

        # 底部 2px 迷你副本进度条: 今日已打/勾选; 解析不到副本进度就整条隐藏。
        self.slim = QProgressBar()
        self.slim.setObjectName("slimbar")
        self.slim.setRange(0, 100)
        self.slim.setValue(0)
        self.slim.setTextVisible(False)
        self.slim.setFixedHeight(2)
        self.slim.setProperty("full", "false")
        self.slim.hide()
        outer.addWidget(self.slim)

        self.b_start.clicked.connect(lambda: self.sig_start.emit(self.name))
        self.b_pause.clicked.connect(lambda: self.sig_pause.emit(self.name))
        self.b_stop.clicked.connect(lambda: self.sig_stop.emit(self.name))
        self.refresh_btns()
        self.refresh_sub()

    def mousePressEvent(self, e):
        self.sig_click.emit(self.name)
        super().mousePressEvent(e)

    def _repolish(self, w):
        """对单个小控件重新polish, 触发属性选择器样式生效。"""
        w.style().unpolish(w)
        w.style().polish(w)

    def set_selected(self, on):
        self.setProperty("sel", "true" if on else "false")
        self.style().unpolish(self)
        self.style().polish(self)
        self.lb_name.setProperty("sel", "true" if on else "false")
        self._repolish(self.lb_name)
        self.update()

    def set_state(self, state, kills, dgtext="", dg=False, where=""):
        self.state = state
        self.kills = kills
        self.dg = dg
        self.where = where or ""
        if dgtext:
            self.dgtext = dgtext
        self.refresh_btns()
        self.refresh_sub()

    def set_extra(self, extra):
        self.extra = extra or ""
        self.refresh_sub()

    def refresh_sub(self):
        # 账号列表只显示「在干什么-在哪里」: 挂机中-泉州花场 / 打副本-玛雅潘 / 押镖中-泉州花场。
        # 判据是 self.dg(打副本阶段), 「收尾中/已暂停」也照此显示。
        # 2026-10-08 用户要求: 不再显示击杀数(详情页已有), 只看动作 + 位置。
        if self.dg:
            act = "打副本"
        else:
            # 运行中 → 挂机中; 押镖 → 押镖中; 已暂停/已停止/停止中 原样显示
            act = {"运行中": "挂机中", "押镖": "押镖中"}.get(self.state, self.state)
        # 2026-10-15 去重: 原来写「挂机中-泉州花场」(动作+位置)。
        # 但位置在详情卡右侧的 lb_loc 已经有(且更精确: 能区分 码头/城内/航行),
        # 账号行再说一遍就是重复。账号行只保留**动作**, 位置交给详情。
        # 用户要求「UI 界面不得出现重复的信息」。
        txt = act
        self.lb_sub.setText(txt)
        self.lb_sub.setToolTip(("位置: " + self.where) if self.where else "")

        # 状态 → 样式属性值映射
        st_map = {"运行中": "run", "打副本": "dg", "押镖": "esc",
                  "已暂停": "pause", "收尾中": "pause", "停止中": "pause"}
        st_val = st_map.get(self.state, "default")
        self.lb_sub.setProperty("st", st_val)
        self._repolish(self.lb_sub)
        self.dot.setProperty("st", st_val)
        self._repolish(self.dot)

        # 账号列表不再显示副本进度徽标和迷你进度条(详情页已有) —— 强制隐藏
        self.lb_dg.hide()
        self.slim.hide()
        # 2026-10-15: 账号行右侧的击杀数已撤销(与详情卡大数字重复), 见 __init__ 注释。

    def refresh_btns(self):
        running = self.state in ("运行中", "打副本", "押镖", "已暂停", "收尾中")
        # 停止中 = 已经点过停止、线程还在收尾: 三个键都别让点, 等它停稳(状态变「已停止」)
        busy = running or self.state == "停止中"
        self.b_start.setEnabled(not busy)
        self.b_pause.setEnabled(running)
        self.b_stop.setEnabled(running)
        self.b_start.setToolTip("开始（进入挂机流程）")
        self.b_pause.setToolTip(
            {"已暂停": "继续挂机", "收尾中": "正在收尾，稍候…"}.get(self.state, "暂停") +
            "：打完当前这只怪、点「返回游戏」出战斗后才生效（再点一次可取消）")
        self.b_stop.setToolTip("立即停止（急停），不等当前怪打完")


class IncomeChart(QWidget):
    """收益可视化: 纯 QPainter 自绘, 不引第三方库。
    左 = 近7天各账号击杀(分组柱状); 右 = 近7天掉落 TOP10(横条)。
    数据 = 收益统计.json(历史, 0点归档) + 今日界面实时 stats(当天还没落盘, 用实时顶上)。
    配色全部取自当前主题的模块全局令牌(apply_theme 会刷新), 深浅主题都看得清。"""

    def __init__(self, income, today_stats, order, parent=None):
        super().__init__(parent)
        self.income = income or {}
        self.today = today_stats or {}
        self.order = list(order or [])
        self.setMinimumHeight(340)

    # ---------- 数据整理 ----------
    def _days(self):
        """最近 7 天(含今天), 从旧到新。用 time 倒退日期, 免得再引 datetime.timedelta。"""
        now = time.time()
        return [time.strftime("%Y-%m-%d", time.localtime(now - i * 86400))
                for i in range(6, -1, -1)]

    def _merged(self):
        """[(日期, {账号: {"kills":int, "drops":{物品:数量}}}), ...]; 今天这格叠加界面实时数据。"""
        days = self._days()
        today_key = days[-1]
        out = []
        for day in days:
            cell = {}
            for n, v in (self.income.get(day) or {}).items():
                v = v or {}
                cell[n] = {"kills": int(v.get("kills", 0) or 0),
                           "drops": dict(v.get("drops") or {})}
            if day == today_key:
                for n, st in (self.today or {}).items():
                    st = st or {}
                    cur = cell.setdefault(n, {"kills": 0, "drops": {}})
                    cur["kills"] += int(st.get("kills", 0) or 0)
                    for it, q in (st.get("drops") or {}).items():
                        cur["drops"][it] = cur["drops"].get(it, 0) + int(q or 0)
            out.append((day, cell))
        return out

    def _accounts(self, rows):
        """柱子要画的账号顺序: 先按界面顺序(order), 再把只在数据里露过面的补在后面。"""
        accs, seen = [], set()
        for n in self.order:
            if n not in seen:
                seen.add(n); accs.append(n)
        for _d, cell in rows:
            for n in cell:
                if n not in seen:
                    seen.add(n); accs.append(n)
        return accs

    @staticmethod
    def _top_drops(rows, k=10):
        """近7天掉落按数量汇总, 取前 k 名。"""
        agg = {}
        for _d, cell in rows:
            for v in cell.values():
                for it, q in (v.get("drops") or {}).items():
                    agg[it] = agg.get(it, 0) + int(q or 0)
        return sorted(agg.items(), key=lambda kv: kv[1], reverse=True)[:k]

    # ---------- 绘制 ----------
    def paintEvent(self, _e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        W, H = self.width(), self.height()

        txt = QColor(TEXT or "#E4F0FF")
        sub = QColor(SUBTEXT or "#6C839E")
        faint = QColor(TX3 or "#4E6178")
        line = QColor(LINE or "#1D2E45")
        palette = [QColor(c) for c in (ACCENT, MINT, GOLD, ESC, RED, ACCENT_DK) if c]

        pad, gap = 14, 16
        half = (W - pad * 2 - gap) // 2
        left = QRect(pad, pad, half, H - pad * 2)
        right = QRect(pad + half + gap, pad, W - pad - (pad + half + gap), H - pad * 2)

        # 两半各画一个圆角描边底板, 背景透出弹窗渐变
        p.setPen(QPen(line, 1)); p.setBrush(Qt.NoBrush)
        p.drawRoundedRect(left, 10, 10)
        p.drawRoundedRect(right, 10, 10)

        rows = self._merged()
        accs = self._accounts(rows)
        self._draw_kills(p, left, rows, accs, txt, sub, faint, line, palette)
        self._draw_drops(p, right, rows, txt, sub, faint, line, palette)
        p.end()

    def _use_font(self, p, size, bold=False):
        """按字号改画笔字体(QFont 没 import, 直接拿画笔现有字体的副本改)。"""
        f = p.font()
        f.setPointSizeF(size)
        f.setBold(bold)
        p.setFont(f)

    def _draw_kills(self, p, rect, rows, accs, txt, sub, faint, line, palette):
        base = max(7.5, (p.font().pointSizeF() or 9.0) - 1)
        self._use_font(p, base + 1, True)
        p.setPen(txt)
        p.drawText(QRect(rect.x() + 8, rect.y() + 6, rect.width() - 16, 18),
                   Qt.AlignLeft | Qt.AlignVCenter, "近7天 · 各账号击杀")
        self._use_font(p, base)
        # 图例(账号 -> 颜色), 铺在标题下面一行
        lx, ly = rect.x() + 10, rect.y() + 26
        for i, name in enumerate(accs):
            nm = name if len(name) <= 6 else name[:5] + "…"
            w = 16 + len(nm) * 8
            if lx + w > rect.right() - 6:
                break
            p.setPen(Qt.NoPen)
            p.setBrush(palette[i % len(palette)] if palette else txt)
            p.drawRect(QRect(lx, ly + 4, 8, 8))
            p.setPen(sub)
            p.drawText(QRect(lx + 11, ly, w - 11, 16),
                       Qt.AlignLeft | Qt.AlignVCenter, nm)
            lx += w

        top = rect.y() + 46
        bot = rect.bottom() - 24
        left = rect.x() + 34
        right = rect.right() - 10
        if bot - top < 20 or right - left < 20:
            return

        max_v = 1
        for _d, cell in rows:
            for v in cell.values():
                max_v = max(max_v, int(v.get("kills", 0) or 0))

        p.setPen(QPen(line, 1))
        for i in range(5):
            y = int(bot - (bot - top) * i / 4)
            p.drawLine(left, y, right, y)
            p.setPen(faint)
            p.drawText(QRect(rect.x() + 2, y - 8, 30, 16),
                       Qt.AlignRight | Qt.AlignVCenter, str(int(max_v * i / 4)))
            p.setPen(QPen(line, 1))

        n_day = len(rows)
        colw = (right - left) / max(1, n_day)
        n_acc = max(1, len(accs))
        inner = colw * 0.74
        barw = inner / n_acc
        for di, (day, cell) in enumerate(rows):
            cx = left + colw * di + colw / 2
            x0 = cx - inner / 2
            for ai, name in enumerate(accs):
                v = int((cell.get(name) or {}).get("kills", 0) or 0)
                h = int((bot - top) * v / max_v) if max_v else 0
                p.setPen(Qt.NoPen)
                p.setBrush(palette[ai % len(palette)] if palette else txt)
                p.drawRect(QRect(int(x0 + barw * ai), bot - h,
                                 max(2, int(barw) - 1), h))
            p.setPen(faint)
            p.drawText(QRect(int(cx - colw / 2), bot + 3, int(colw), 16),
                       Qt.AlignHCenter | Qt.AlignVCenter, day[5:])

    def _draw_drops(self, p, rect, rows, txt, sub, faint, line, palette):
        base = max(7.5, (p.font().pointSizeF() or 9.0) - 1)
        self._use_font(p, base + 1, True)
        p.setPen(txt)
        p.drawText(QRect(rect.x() + 8, rect.y() + 6, rect.width() - 16, 18),
                   Qt.AlignLeft | Qt.AlignVCenter, "近7天 · 掉落 TOP10")
        self._use_font(p, base)

        items = self._top_drops(rows, 10)
        top = rect.y() + 32
        bot = rect.bottom() - 10
        if not items or bot - top < 20:
            p.setPen(faint)
            p.drawText(QRect(rect.x(), top, rect.width(), bot - top),
                       Qt.AlignCenter, "暂无掉落数据")
            return
        max_v = max(q for _it, q in items) or 1
        rowh = (bot - top) / len(items)
        labw = min(100, int(rect.width() * 0.34))
        valw = 42
        bar_x = rect.x() + 10 + labw + 6
        bar_w = max(10, rect.right() - 10 - valw - bar_x)
        for i, (name, q) in enumerate(items):
            y = int(top + rowh * i + rowh * 0.18)
            h = max(6, int(rowh * 0.64))
            nm = name if len(name) <= 8 else name[:7] + "…"
            p.setPen(sub)
            p.drawText(QRect(rect.x() + 10, y, labw, h),
                       Qt.AlignLeft | Qt.AlignVCenter, nm)
            p.setPen(Qt.NoPen)
            p.setBrush(palette[i % len(palette)] if palette else txt)
            p.drawRect(QRect(bar_x, y, int(bar_w * q / max_v), h))
            p.setPen(sub)
            p.drawText(QRect(rect.right() - 10 - valw, y, valw, h),
                       Qt.AlignRight | Qt.AlignVCenter, str(q))


class _LogWriterThread(threading.Thread):
    """日志写盘后台线程: 从队列取日志行, 攒批写盘, 每日 23:59 统一清空。
    正常关闭时 flush 剩余日志, 确保不丢最后几条。"""
    def __init__(self, main_window):
        super().__init__(daemon=True, name="日志写盘")
        self.mw = main_window
        self._stop_event = threading.Event()

    def run(self):
        batch = []
        last_flush = time.time()
        FLUSH_INTERVAL = 0.5   # 每0.5秒至少flush一次, 延迟体感不明显
        MAX_BATCH = 50          # 最多攒50行就flush, 避免延迟累积
        while not self._stop_event.is_set():
            try:
                # 非阻塞获取, 带超时; 超时后检查是否该flush了
                item = self.mw._log_queue.get(timeout=0.2)
                if item is None:     # 哨兵: 收到停止信号
                    break
                batch.append(item)
                if len(batch) >= MAX_BATCH or time.time() - last_flush >= FLUSH_INTERVAL:
                    self._flush(batch)
                    batch = []
                    last_flush = time.time()
            except queue.Empty:
                # 队列暂时为空, 检查是否有积压需要flush
                if batch and time.time() - last_flush >= FLUSH_INTERVAL:
                    self._flush(batch)
                    batch = []
                    last_flush = time.time()
        # 退出前flush剩余日志
        if batch:
            self._flush(batch)

    def _flush(self, lines):
        """批量写盘(按账号独立文件), 使用 log_lock 保证线程安全。
        lines 是 [(name, line_str), ...] 列表: 按账号分组写入各自的 .log 文件。
        每日 23:59 统一清空, 不再按行数/24小时裁剪。"""
        try:
            with self.mw.log_lock:
                # 按账号分组
                groups = {}
                for item in lines:
                    if item is None:
                        continue  # 跳过哨兵
                    name, line = item
                    groups.setdefault(name, []).append(line)
                # 逐账号写入
                for name, g_lines in groups.items():
                    fp = log_path(name)
                    with open(fp, "a", encoding="utf-8") as f:
                        for line in g_lines:
                            f.write(line)
                    # 更新该账号文件的行数计数
                    cnt = self.mw._log_file_counts.get(fp, 0) + len(g_lines)
                    self.mw._log_file_counts[fp] = cnt
        except Exception as e:
            # 日志写盘失败: 关键路径, 丢日志影响排查, 补节流日志
            _throttle_log("_log_writer_flush",
                          "日志写盘后台线程 flush 失败: %s" % e,
                          every=300)

    def stop(self):
        """通知线程停止并等待队列内日志写完(超时3秒)。"""
        self._stop_event.set()
        self.mw._log_queue.put(None)   # 哨兵, 唤醒 get()
        self.join(timeout=3)


class _HmEdit(QLineEdit):
    """「暂停挂机时间 / 恢复挂机时间」输入框(HH:mm)。
    失焦时用 checker 校验: 返回 None = 合法; 返回文字 = 不合法, 清空输入框并弹出该文字。
    合法格式是「HH:mm」(如 02:30 / 14:05), 留空 = 不启用该时段。"""

    def __init__(self, checker, tip, parent=None):
        super().__init__(parent)
        self._checker = checker       # fn(text) -> None或错误提示文字
        self.setPlaceholderText("00:00")
        self.setClearButtonEnabled(True)
        self.setFixedWidth(96)
        self.setToolTip(tip)          # 鼠标悬浮提示

    def focusOutEvent(self, event):
        t = self.text().strip()
        if t:
            err = self._checker(t)
            if err:
                self.clear()          # 清空会触发 textChanged → on_param_changed, 配置同步写空
                QToolTip.showText(self.mapToGlobal(self.rect().bottomLeft()), err, self)
        super().focusOutEvent(event)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("简易挂机 v%s · 挂机+副本" % APP_VER)
        # 三栏(账号 + 详情 + 日志) + 卡片内边距。
        # 2026-10-15 改: 用户要「比 1600×900 小」的窗口(游戏全屏时挂角落用)。
        # 原来 setMinimumWidth(1400) + 两栏 setFixedWidth 把宽度锁死, 缩不下去。
        # 现改为「最小 1080」, 并把账号栏/日志栏改成可缩(见 _build_main)。
        self.resize(1600, 900)
        self.setMinimumWidth(1080)
        self.setMinimumHeight(620)
        # 主题要在建界面之前定好: 箭头/品牌/图标这些小图是建控件时按当前色现画的。
        self.theme = theme_pref_load()
        apply_theme(self.theme)
        self.setStyleSheet(build_qss())

        self.bots = {}        # 账号名 -> GameBot
        self.roles = {}       # 账号名 -> {"url","gap","sell_every",...副本设置}
        self.order = []       # 显示顺序
        self.stats = {}       # 账号名 -> {"kills":int,"drops":{物品:数量}}     挂机统计
        self.dgstats = {}     # 账号名 -> {"kills":int,"drops":{物品:数量}}     副本统计(打完清零)
        self.dg_ok = 0        # 今日副本成功通关次数(跨天清零)
        self.dg_fail = 0      # 今日副本失败次数(跨天清零)
        self._rate_t0 = time.time()   # 速率统计起点(启动时刻; 跨天取0点, 见 show_income)
        self.dgtext = {}      # 账号名 -> "副本 3/7"
        self.state_text = {}  # 账号名 -> 最近一次状态文本（挂机中 / 打副本）
        self.pick_text = {}   # 账号名 -> "拾取: 物品x数量 ..."
        self.prog_text = {}   # 账号名 -> 副本任务进度原文
        self.ulog = {}        # 账号名 -> [界面日志行HTML] 最近 ULOG_KEEP 行(单号单看)
        self.ulog_dirty = False  # 日志刷新是否已排队(节流用, 见 queue_log_view)
        self.ulog_follow = True  # 日志视图是否跟着最新一行走(用户自己往上翻才置 False)
        self._ulog_seq = {}      # 账号名 -> 该号累计写过多少行(只增不减, 给增量渲染算差值)
        self._ulog_drawn = {}    # (账号名, 筛选) -> 界面上已经画到第几行(见 render_log)
        # ---- 日志筛选(全部/掉落/异常): 筛选视图各攒一份缓冲, 切换时换数据源渲染 ----
        self.log_filter = 0      # 0=全部 1=掉落 2=异常(见 build_logcard 的筛选按钮)
        self.ulog_drop = {}      # 账号名 -> [掉落行HTML](口径与晨报统计一致: 有「掉落:」且非「无掉落」)
        self.ulog_err = {}       # 账号名 -> [异常行HTML](命中 ERROR_LOG_MARKS, 与飞书推送同口径)
        self._ulog_fseq = {}     # 账号名 -> {"drop":累计行数, "err":累计行数}(只增不减)
        self._cap_seen = {}      # 页面采集(v2.4): 已存过的页面哈希, 新页才写档
        self._cap_since_trim = 0  # 页面采集: 自上次检查上限以来新增的文件数
        self.rows = {}        # 账号名 -> AccountRow
        self.cur = None       # 当前选中的账号
        self.log_lock = threading.Lock()   # 多账号同时写日志文件时排队
        # per-文件行数计数字典: {文件路径: 行数}, 初始化时扫描日志目录下所有 *.log
        self._log_file_counts = {}
        try:
            _log_dir = log_dir()
            if os.path.isdir(_log_dir):
                for _fn in os.listdir(_log_dir):
                    if _fn.endswith(".log"):
                        _fp = os.path.join(_log_dir, _fn)
                        self._log_file_counts[_fp] = log_line_count(_fp)
        except Exception:
            pass
        # 每日日志清空标记: {年,月,日} 元组, 一天只清一次
        self._log_roll_day = None
        # 启动时跨天补清: 若日志最后一行日期不是今天, 截断该文件(见 fh_log_roll_on_start)
        try:
            self.fh_log_roll_on_start()
        except Exception:
            pass
        # ---- 晨报每日计数(方案B): 日志过 on_bot_log 时内存累加, fh_tick 落盘; 重启从文件恢复今天 ----
        self.rep_day = time.strftime("%Y-%m-%d")
        self.rep_data = rep_load(self.rep_day)
        self.dgcfg = dg_params_load()      # 副本参数模板(新建账号的起始值; 每个号实际用自己那份 dgc)
        # ---- 飞书准点汇报用 ----
        self.action_text = {}   # 账号名 -> 最近一次动作(汇报里显示"在干什么")
        self.hour_dg = {}       # 账号名 -> {"kills":int,"drops":{}} 本小时副本击杀/拾取(汇报后清零)
        # 今日副本掉落累加(用户要求「今日副本掉落全部累加」): 跨小时/跨汇报都不清零,
        # 只有跨天清零; 同时落盘进 晨报统计.json 的 dg_drops, 重启不丢当天数据。
        # hour_dg 是「本小时增量」(汇报后清), 这个是「今日总量」, 两者用途不同。
        self.day_dg = (self.rep_data.get("dg_drops") or {})   # 账号名 -> {物品: 数量}
        self.hour_snap = {}     # 账号名 -> 上次汇报时的挂机统计快照, 两者相减 = 本小时增量
        self.hour_key = ""      # 上次汇报的小时标记 "2026-09-25 16"
        self.hour_sending = False   # 后台是否正在发本小时汇报(防止 20 秒 tick 重复发)
        self.hour_send_fail = 0     # 本小时连续发送失败次数(>0 时汇报里提示一次, 便于发现漏报)
        self._hour_pending_key = "" # 正在发送的那条汇报所属小时(成功时用它占坑, 避免跨小时边界误吞)
        self._fh_was_run = False  # 上一次检查时是否有账号在跑(用来发现"全部停止")
        self._fh_alerted_stop = False
        self._fh_user_stop = False  # 用户手动点过停止 → 别把"全部停止"当成异常来报
        self.user_stopped = set()   # 用户手动停掉的账号名(这些号"已停止"不算异常)

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)
        # 2026-10-15: 毛玻璃布局 —— 顶栏/工具栏改成独立玻璃块后, 不再有「贯穿式横线」,
        # 所以外层要留边距并给块之间留间距(与 _build_main 的 14px 对齐)。
        lay.setContentsMargins(14, 14, 14, 0)
        lay.setSpacing(14)

        lay.addWidget(self._build_head())
        lay.addWidget(self._build_toolbar())
        lay.addLayout(self._build_main(), 1)
        # 底部全局状态栏已删除(统计信息全部并入顶栏)

        self.load_cfg()
        self.rebuild_list()
        if self.order:
            self.on_pick(self.order[0])
        else:
            self.show_empty()

        # ---- 飞书准点汇报: 20秒看一次表, 到点(默认整点)才发, 见 fh_tick ----
        self.hour_key = time.strftime("%Y-%m-%d %H")   # 启动这一小时不补报, 等下一个整点
        self.stat_date = time.strftime("%Y-%m-%d")     # 击杀统计所属的日期(跨天要清零, 见 daily_reset_tick)
        # 每日晨报标记: 启动时若已过 daily_at 就当「今天已报过」, 免得每次重启都补一份;
        # 没到点就留空, 让今天到点能正常触发(见 fh_check_daily)。
        _lt0 = time.localtime()
        _at0 = str(feishu_opt("daily_at", "08:00") or "08:00")
        try:
            _at0h, _at0m = (int(x) for x in _at0.split(":")[:2])
        except Exception:
            _at0h, _at0m = 8, 0
        self.daily_key = (time.strftime("%Y-%m-%d", _lt0)
                          if (_lt0.tm_hour, _lt0.tm_min) >= (_at0h, _at0m) else "")
        # 晨报失败重试状态位(2026-12-21): 成功才占 daily_key, 失败下个 tick 重试。
        self.daily_sending = False     # 后台是否正在生成/发送晨报(防重复起 worker)
        self.daily_send_fail = 0       # 连续发送失败次数
        self._daily_pending_day = ""   # 正在发送的那份晨报所属日期(成功时用它占坑)
        self._daily_summary_cache = "" # 缓存的晨报内容, 重试复用不重复调 AI
        self._daily_last_ok = None     # 后台回填的发送结果
        # 副本汇报重试队列(2026-12-21): 发送失败不静默丢, 排队重试; 全在界面线程操作, 无竞态。
        self.dg_notify_queue = []      # 待发 [{title, msg, fail}], 串行一条条发, 避开 3 秒节流
        self.dg_notify_sending = False # 后台是否正在发队首那条
        self._dg_notify_last_ok = None # 后台回填的发送结果
        if HAS_GUI:
            self.fh_timer = QTimer(self)
            self.fh_timer.setInterval(20000)
            self.fh_timer.timeout.connect(self.fh_tick)
            self.fh_timer.start()
            # 参数微调防抖: 连点步进器时不要每下都写盘(+复制 .bak), 停手 300ms 再落盘
            self.cfg_timer = QTimer(self)
            self.cfg_timer.setSingleShot(True)
            self.cfg_timer.setInterval(300)
            self.cfg_timer.timeout.connect(self.save_cfg)

        # ---- 日志写盘后台线程: 异步写日志, 不阻塞 UI ----
        self._log_queue = queue.Queue()
        self._log_writer = _LogWriterThread(self)
        self._log_writer.start()
        # ---- 顶栏击杀统计节流: 500ms 窗口内多次 kill 合并为一次顶栏刷新 ----
        self._tip_dirty = False
        self._tip_timer = QTimer(self)
        self._tip_timer.setSingleShot(True)
        self._tip_timer.setInterval(500)
        self._tip_timer.timeout.connect(self._on_tip_timeout)

    # ---------- 顶栏 ----------
    def _build_head(self):
        f = QFrame()
        f.setObjectName("apphead")
        # 2026-10-15: 去掉投影 —— Qt 的 QGraphicsDropShadowEffect 加在半透明控件上
        # 会把控件整体渲染进离屏缓冲, 半透明底会变成不透明黑块(实测踩过)。
        # 玻璃感改由「半透明底 + 亮边 + 圆角」表达, 不依赖投影。
        h = QHBoxLayout(f)
        h.setContentsMargins(28, 12, 28, 12)   # 左右留白加宽, 顶栏更舒展(预览基准 34px 方向)
        h.setSpacing(11)

        mark = QLabel()
        mark.setObjectName("brandmark")
        mark.setFixedSize(38, 38)
        mark.setAlignment(Qt.AlignCenter)
        pm = _brand_pixmap(38)
        if pm is not None:
            mark.setPixmap(pm)      # 图已带 devicePixelRatio, 逻辑尺寸就是 38, 不用再缩
        h.addWidget(mark)

        # 标题 + 副标题竖排: 主标题下面一行小字(版本·功能), 跟预览 .title small 一致
        tcol = QVBoxLayout()
        tcol.setSpacing(2)
        t1 = QLabel("简易挂机")
        t1.setObjectName("brandtitle")
        t2 = QLabel("v%s · 挂机+副本" % APP_VER)
        t2.setObjectName("brandsmall")
        t2.setToolTip("点此查看更新日志")
        t2.setCursor(Qt.PointingHandCursor)
        t2.mousePressEvent = lambda _e: self._show_changelog()   # 点版本号看更新日志
        tcol.addWidget(t1)
        tcol.addWidget(t2)
        h.addLayout(tcol)

        h.addSpacing(18)

        self.lb_hs_acct = QLabel("0")
        self.lb_hs_acct.setObjectName("hstatv")
        self.lb_hs_run = QLabel("0")
        self.lb_hs_run.setObjectName("hstatvok")
        # 异常 = 非用户主动停止、又没在跑的号; N>0 时数字变红并可点击直达第一个。
        self.lb_hs_bad = QLabel("0")
        self.lb_hs_bad.setObjectName("hstatv_bad")
        self.lb_hs_bad.setProperty("clickable", "false")
        self.lb_hs_bad.setProperty("alert", "false")
        self.lb_hs_bad.mousePressEvent = self._on_bad_click
        # 距打本倒计时(取第一个账号的 dungeon_at, 20 秒随 fh_tick 刷新一次)。
        self.lb_hs_cd = QLabel("--:--:--")
        self.lb_hs_cd.setObjectName("hstatmono")
        # 总击杀(原底部状态栏独有, 底栏删除后并入顶栏统计组末尾, 沿用普通统计数字样式)
        self.lb_hs_kill = QLabel("0")
        self.lb_hs_kill.setObjectName("hstatv")
        stat_pairs = ((self.lb_hs_acct, "账号"), (self.lb_hs_run, "运行中"),
                      (self.lb_hs_bad, "异常"), (self.lb_hs_cd, "距打本"),
                      (self.lb_hs_kill, "总击杀"))
        for i, (val, key) in enumerate(stat_pairs):
            box = QVBoxLayout()
            box.setSpacing(4)               # 数字与标签之间留呼吸感(预览基准 5px)
            k = QLabel(key)
            k.setObjectName("hstatk")
            box.addWidget(val)
            box.addWidget(k)
            if i:                           # 2026-10-15: 去掉组间 1px 竖线 ——
                # 毛玻璃语言下靠间距分隔, 再画竖线会显得像"平面分栏"。改为留白。
                h.addSpacing(16)
            h.addLayout(box)

        h.addStretch(1)

        self.btn_all = QPushButton("全部开始")
        self.btn_all.setObjectName("primary")
        self.btn_all.setCursor(Qt.PointingHandCursor)
        self.btn_all.clicked.connect(self.on_all_start)
        h.addWidget(self.btn_all)

        self.btn_allstop = QPushButton("全部停止")
        self.btn_allstop.setObjectName("ghost")
        self.btn_allstop.setCursor(Qt.PointingHandCursor)
        self.btn_allstop.clicked.connect(self.on_all_stop)
        h.addWidget(self.btn_allstop)

        self.btn_income = QPushButton("收益")
        self.btn_income.setObjectName("ghost")
        self.btn_income.setCursor(Qt.PointingHandCursor)
        self.btn_income.setToolTip("收益统计：近7天各账号击杀 与 掉落 TOP10")
        self.btn_income.clicked.connect(self.show_income)
        h.addWidget(self.btn_income)

        # 设置: 运行参数入口 + 界面背景配色(共 8 套, 见 THEME_ORDER), 选完记进配置。
        self.btn_set = QPushButton("设置")
        self.btn_set.setObjectName("ghost")
        self.btn_set.setCursor(Qt.PointingHandCursor)
        self.btn_set.setToolTip("界面设置：运行参数 · 清空今日副本记录 · 飞书通知 · AI配置 · 背景配色")
        menu = QMenu(self.btn_set)
        # [v2.10] 菜单留够宽度, 长文字(页面采集(直达研究)/飞书通知配置)不折行，统一左对齐
        menu.setMinimumWidth(220)
        # 「运行参数」原本是顶栏下方的一个按钮, 收进这里让顶栏与预览一致; 点了展开/收起参数折叠区
        self.act_runparam = menu.addAction("运行参数")
        self.act_runparam.setCheckable(True)
        self.act_runparam.triggered.connect(lambda _c=False: self.toggle_runparams())
        # [v2.11] 自检用: 清空当前账号今日副本已打记录, 重跑一遍验证没打漏(参考1.0的设置菜单)
        a_clear = menu.addAction("清空今日副本已打记录")
        a_clear.setCheckable(True)          # 只为和上面开关项文字左边缘对齐, 触发后立即取消
        a_clear.triggered.connect(lambda _c=False: a_clear.setChecked(False))
        a_clear.triggered.connect(lambda _c=False: self.on_clear_done())
        # 页面采集(v2.4): 勾上后各号 fetch 到的页面都存档到「数据\页面采集\」, 研究直达URL用
        self.act_capture = menu.addAction("页面采集(直达研究)")
        self.act_capture.setCheckable(True)
        self.act_capture.setChecked(CAPTURE_ON)
        self.act_capture.setToolTip("勾上后：所有号请求到的每个游戏页面都会存档到「数据\\页面采集\\」"
                                    "(按参数去重)。用于研究游戏的直达URL规律，平时不用开。")
        self.act_capture.triggered.connect(self.on_capture_toggle)
        menu.addSeparator()
        # [v2.10] 飞书通知 / AI 配置弹窗(参考「简易低级副本1.0」的设置菜单)
        # 这两项是「打开弹窗」不是开关，但 Qt 只会给 checkable 项留勾选标记的宽度；
        # 设成 checkable 并在触发后立即取消，文字起点就和上面的开关项完全对齐。
        a_feishu = menu.addAction("飞书通知配置")
        a_feishu.setCheckable(True)
        a_feishu.triggered.connect(lambda _c=False: a_feishu.setChecked(False))
        a_feishu.triggered.connect(lambda _c=False: self.on_feishu())
        a_ai = menu.addAction("AI配置")
        a_ai.setCheckable(True)
        a_ai.triggered.connect(lambda _c=False: a_ai.setChecked(False))
        a_ai.triggered.connect(lambda _c=False: self.on_ai_cfg())
        menu.addSeparator()
        self.theme_actions = {}
        for nm in THEME_ORDER:
            act = menu.addAction(nm)
            act.setCheckable(True)
            act.triggered.connect(lambda _c=False, n=nm: self.set_theme(n))
            self.theme_actions[nm] = act
        self.btn_set.setMenu(menu)
        h.addWidget(self.btn_set)
        self._sync_theme_menu()
        return f

    def _sync_theme_menu(self):
        for nm, act in self.theme_actions.items():
            act.setChecked(nm == self.theme)

    def set_theme(self, name):
        """右上角「设置」里选了配色。换主题 = 重建 QSS + 重建账号行(小图标按色现画)。"""
        if name not in THEMES or name == self.theme:
            self._sync_theme_menu()
            return
        self.theme = name
        apply_theme(name)
        self.setStyleSheet(build_qss())
        self.rebuild_list()
        if self.cur and self.cur in self.rows:
            self.on_pick(self.cur)
        self._sync_theme_menu()
        self.save_cfg()

    def show_income(self):
        """右上角「收益」: 弹窗看近7天各账号击杀 与 掉落 TOP10
        (数据 = 收益统计.json 历史 + 今日界面实时 stats)。"""
        dlg = QDialog(self)
        dlg.setWindowTitle("收益统计")
        dlg.setMinimumSize(860, 460)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(14, 12, 14, 12)
        v.setSpacing(8)

        title = QLabel("收益统计 · 近7天")
        title.setObjectName("dlgtitle")
        v.addWidget(title)

        note = QLabel("左：各账号每日击杀（分组柱状）　右：近7天掉落 TOP10（横条）。"
                      "今日为实时数据，0点后自动归档到 收益统计.json。")
        note.setObjectName("dlgnote")
        note.setWordWrap(True)
        v.addWidget(note)

        # 今日速率一行: 击杀/掉落/经验 ÷ 运行小时; 副本成功率 = 成功/(成功+失败)
        now = time.time()
        day0 = time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d"))
        hrs = max((now - max(self._rate_t0, day0)) / 3600.0, 1.0 / 60.0)   # 最少按1分钟防除零
        t_kills = sum(int((self.stats.get(n) or {}).get("kills", 0) or 0) for n in self.order)
        t_drops = sum(sum(((self.stats.get(n) or {}).get("drops") or {}).values()) for n in self.order)
        t_exp = sum(int((self.stats.get(n) or {}).get("exp", 0) or 0) for n in self.order)
        tot_dg = self.dg_ok + self.dg_fail
        rate = ("%.0f%%" % (100.0 * self.dg_ok / tot_dg)) if tot_dg else "—"
        rate_lb = QLabel("今日速率：击杀 %.1f/时 · 掉落 %.1f/时 · 经验 %.0f/时 · 副本成功率 %s（%d/%d）"
                         % (t_kills / hrs, t_drops / hrs, t_exp / hrs, rate, self.dg_ok, tot_dg))
        rate_lb.setObjectName("dlgnote")
        v.addWidget(rate_lb)

        v.addWidget(IncomeChart(load_income(), self.stats, self.order), 1)

        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.button(QDialogButtonBox.Close).setText("关闭")
        bb.rejected.connect(dlg.reject)
        v.addWidget(bb)
        dlg.exec_()

    @staticmethod
    def _fld(text):
        lb = QLabel(text)
        lb.setObjectName("note")
        return lb

    # ---------- 控制区(运行参数折叠区; 入口在右上角「设置」菜单里, 添加账号走弹窗) ----------
    def _build_toolbar(self):
        # 整条参数栏默认隐藏 —— 入口收进「设置」菜单后, 顶栏下面不再常驻任何按钮,
        # 与「界面预览 · 晨蓝」的顶栏完全一致; 点菜单里的「运行参数」才把这条栏露出来。
        f = QFrame()
        f.setObjectName("toolbar")
        self.toolbar = f
        v = QVBoxLayout(f)
        v.setContentsMargins(20, 9, 20, 9)
        v.setSpacing(8)

        # 遇怪/修装 URL 输入框与「识别并添加」按钮常驻存在, 但只在「添加账号」弹窗里出现,
        # 这样 on_add / load_params 的原有逻辑一行都不用改。
        self.ed_url = QLineEdit(f)
        self.ed_url.setPlaceholderText("粘贴遇怪URL 或 角色状态页URL")
        self.ed_repair = QLineEdit(f)
        self.ed_repair.setPlaceholderText("粘贴修装URL（可留空）")
        self.btn_add = QPushButton("识别并添加", f)
        self.btn_add.setObjectName("tonal")
        self.btn_add.setCursor(Qt.PointingHandCursor)
        self.btn_add.clicked.connect(self.on_add)
        for w in (self.ed_url, self.ed_repair, self.btn_add):
            w.hide()

        # 折叠容器: 默认收起, 由「设置 → 运行参数」控制显隐。
        self.paramfold = QWidget()
        self.paramfold.setObjectName("paramfold")
        pv = QVBoxLayout(self.paramfold)
        pv.setContentsMargins(0, 0, 0, 0)
        pv.setSpacing(9)

        sep = QFrame()
        sep.setObjectName("tsep")
        sep.setFrameShape(QFrame.NoFrame)
        sep.setFixedHeight(1)
        pv.addWidget(sep)

        r2 = QHBoxLayout()
        r2.setSpacing(8)

        r2.addWidget(self._fld("攻击间隔"))
        self.sp_gap = QSpinBox(); self.sp_gap.setRange(10, 5000)
        self.sp_gap.setValue(50); self.sp_gap.setSuffix(" ms"); self.sp_gap.setFixedWidth(104)
        self.sp_gap.valueChanged.connect(self.on_param_changed)
        r2.addWidget(self.sp_gap)

        r2.addWidget(self._fld("卖装间隔"))
        self.sp_sell = QSpinBox(); self.sp_sell.setRange(0, 100000)
        self.sp_sell.setValue(0); self.sp_sell.setSuffix(" 只"); self.sp_sell.setFixedWidth(114)
        self.sp_sell.setToolTip("每打够这么多只怪，结算后自动去铁匠铺卖白装再修装；填 0 = 不卖装")
        self.sp_sell.valueChanged.connect(self.on_param_changed)
        r2.addWidget(self.sp_sell)

        r2.addWidget(self._fld("打本时间"))
        self.tm_dg = QTimeEdit()
        self.tm_dg.setDisplayFormat("HH:mm")
        self.tm_dg.setTime(QTime(0, 0))
        self.tm_dg.setFixedWidth(104)
        self.tm_dg.setToolTip("每天到这个点打一轮副本；默认 00:00，也就是过了0点新的一天就打")
        self.tm_dg.timeChanged.connect(self.on_param_changed)
        r2.addWidget(self.tm_dg)

        r2.addSpacing(4)

        self.cb_farm = QCheckBox("挂机打怪")
        self.cb_farm.setChecked(True)
        self.cb_farm.setToolTip("不勾 = 这个号只打副本，平时不挂机（打完本就在挂机点等着下一次打本）")
        self.cb_farm.toggled.connect(self.on_param_changed)
        r2.addWidget(self.cb_farm)

        self.cb_dg = QCheckBox("打副本")
        self.cb_dg.setToolTip("勾上后：到打本时间（或启动时今天还没打）就自动把勾选的副本打一轮，"
                              "打完回挂机点继续挂机，第二天到点再来一遍")
        self.cb_dg.toggled.connect(self.on_param_changed)
        r2.addWidget(self.cb_dg)

        self.cb_escort = QCheckBox("押镖")
        self.cb_escort.setToolTip("勾上后：每天 10:00-23:30 自动去押镖（优先于挂机）。\n"
                                  "一趟约 5 分钟，每天最多 30 趟；没镖旗会提示并当天放弃。")
        self.cb_escort.toggled.connect(self.on_param_changed)
        r2.addWidget(self.cb_escort)

        self.cb_commission = QCheckBox("委任刷分")
        self.cb_commission.setToolTip("勾上后：每天 10:00-23:00 自动去军团委任战场打怪刷积分，"
                                      "刷到 310 分自动退出并领奖（押镖跑完后才去，优先于挂机）。")
        self.cb_commission.toggled.connect(self.on_param_changed)
        r2.addWidget(self.cb_commission)

        self.cb_team = QCheckBox("自动组队")
        self.cb_team.setChecked(True)
        self.cb_team.setToolTip("打完副本回到挂机点后，进队伍列表找没满5人的队伍加入（优先4/5，加进去正好满员，"
                                "满员有20%攻击加成）；全是满员就自己创建一支，等别人加入（加入不需要同意）")
        self.cb_team.toggled.connect(self.on_param_changed)
        r2.addWidget(self.cb_team)

        # ---- [v2.11] 暂停挂机时段: 勾了「挂机打怪」才显示(取消勾选整组隐藏)。
        # 到暂停点停掉挂机刷怪(窗口留给用户上手机玩), 到恢复点自动接着挂。
        self.lb_pause = self._fld("暂停挂机时间")
        self.lb_pause.setToolTip("暂停时间需要在打本时间2小时之后")
        self.ed_pause = _HmEdit(self._pause_time_ok,
                                "暂停时间需要在打本时间2小时之后")
        self.ed_pause.textChanged.connect(self.on_param_changed)
        r2.addWidget(self.lb_pause)
        r2.addWidget(self.ed_pause)

        self.lb_resume = self._fld("恢复挂机时间")
        self.lb_resume.setToolTip("恢复挂机时间需大于暂停挂机时间，且不能在打本时间前30分钟")
        self.ed_resume = _HmEdit(self._resume_time_ok,
                                 "恢复挂机时间需大于暂停挂机时间，且不能在打本时间前30分钟")
        self.ed_resume.textChanged.connect(self.on_param_changed)
        r2.addWidget(self.lb_resume)
        r2.addWidget(self.ed_resume)

        # 勾选状态变化 → 显隐这组输入框(初次构建时默认勾着「挂机打怪」, 直接可见)
        self.cb_farm.toggled.connect(self._update_pause_visible)

        r2.addStretch(1)

        self.btn_sel = QPushButton("选择副本")
        self.btn_sel.setObjectName("mini2")
        self.btn_sel.setCursor(Qt.PointingHandCursor)
        self.btn_sel.clicked.connect(self.on_select_dungeons)
        r2.addWidget(self.btn_sel)

        self.btn_dgcfg = QPushButton("副本参数")
        self.btn_dgcfg.setObjectName("mini2")
        self.btn_dgcfg.setToolTip("回血线 / 体力宝低线 / 副本内打怪间隔等（按账号分开存，改当前选中的号）")
        self.btn_dgcfg.setCursor(Qt.PointingHandCursor)
        self.btn_dgcfg.clicked.connect(self.on_dg_params)
        r2.addWidget(self.btn_dgcfg)

        pv.addLayout(r2)
        v.addWidget(self.paramfold)
        self.paramfold.setVisible(False)
        f.setVisible(False)          # 整条参数栏默认收起: 顶栏下面不留任何东西
        return f

    def toggle_runparams(self):
        """展开 / 收起「运行参数」栏, 只切显隐, 不动里面的控件状态。
        判断以整条栏为准 —— paramfold 是它的子控件, 栏隐藏时子控件也报不可见。"""
        show = not self.toolbar.isVisible()
        self.toolbar.setVisible(show)
        self.paramfold.setVisible(show)
        if hasattr(self, "act_runparam"):
            self.act_runparam.setChecked(show)   # 菜单勾选跟着同步

    def on_capture_toggle(self, on):
        """「设置」菜单里勾/取消页面采集: 改全局开关并落盘(下次启动沿用)。"""
        global CAPTURE_ON
        CAPTURE_ON = bool(on)
        self._save_cfg_soon()

    def on_add_dialog(self):
        """「＋ 添加账号」弹窗: 遇怪URL + 修装URL + 识别并添加, 复用常驻输入框与 on_add。"""
        dlg = QDialog(self)
        dlg.setWindowTitle("添加账号")
        dlg.setMinimumWidth(560)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(18, 16, 18, 14)
        v.setSpacing(9)

        t = QLabel("添加账号")
        t.setObjectName("dlgtitle")
        v.addWidget(t)
        note = QLabel("粘贴一个游戏页面URL（遇怪URL 或 角色状态页URL 都行）。脚本会自动认出角色，"
                      "并自动找出遇怪URL与修装URL；修装URL也可手填覆盖，留空则用自动找到的。")
        note.setObjectName("dlgnote")
        note.setWordWrap(True)
        v.addWidget(note)

        # 把常驻的输入框/按钮临时挂到弹窗里(每次打开先清空, 免得残留上一个号的URL被误当成新号)。
        self.ed_url.setText("")
        self.ed_repair.setText("")
        self.ed_url.setParent(dlg); self.ed_url.show()
        self.ed_repair.setParent(dlg); self.ed_repair.show()
        self.btn_add.setParent(dlg); self.btn_add.show()

        r1 = QHBoxLayout(); r1.setSpacing(8)
        r1.addWidget(self._fld("游戏URL"))
        r1.addWidget(self.ed_url, 1)
        v.addLayout(r1)
        r2 = QHBoxLayout(); r2.setSpacing(8)
        r2.addWidget(self._fld("修装URL"))
        r2.addWidget(self.ed_repair, 1)
        v.addLayout(r2)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(self.btn_add)
        v.addLayout(row)

        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.button(QDialogButtonBox.Close).setText("关闭")
        bb.rejected.connect(dlg.reject)
        v.addWidget(bb)

        dlg.exec_()
        # 弹窗关掉后把三件套交还给顶部控制区(隐藏), 保证 on_add/on_identified 还能安全引用。
        for w in (self.ed_url, self.ed_repair, self.btn_add):
            w.setParent(self)
            w.hide()

    # ---------- 三栏主体: 账号 | 详情(含掉落明细) | 日志 ----------
    def _build_main(self):
        split = QHBoxLayout()
        # 2026-10-15: 毛玻璃布局 —— 三栏变成「三块浮起的玻璃」。
        # 原来 spacing=0 + 1px 竖线分隔(那套是"平面分栏"的视觉语言);
        # 现在改为留 14px 间距, 让每块玻璃之间露出窗口底, 玻璃感才成立。
        # 注: 外边距为 0 —— 窗口级边距已由 MainWindow.__init__ 的 lay 统一给(14px),
        #     这里再给会叠成 28px。
        split.setSpacing(14)
        split.setContentsMargins(0, 0, 0, 0)

        rail = QFrame()
        rail.setObjectName("railpanel")
        # 2026-10-15: 原来 setFixedWidth(350) 锁死宽度, 窗口缩不下去。
        # 改成「最小 300 / 最大 350」。
        # objectName 从 panel 改为 railpanel: 让左栏有自己的毛玻璃底
        # (实测日主题下左栏亮度250 vs 卡片252, 几乎无差 —— 需要独立底色)
        rail.setMinimumWidth(300)
        rail.setMaximumWidth(350)
        rv = QVBoxLayout(rail)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.setSpacing(0)

        rh = QFrame(); rh.setObjectName("panelhead")
        rhl = QHBoxLayout(rh); rhl.setContentsMargins(20, 10, 20, 10); rhl.setSpacing(7)
        rt = QLabel("账号列表"); rt.setObjectName("ptitle")
        self.lb_acctcnt = QLabel("0"); self.lb_acctcnt.setObjectName("cnt")
        rhl.addWidget(rt); rhl.addWidget(self.lb_acctcnt)
        rhl.addStretch(1)
        # 账号栏头右侧: 「＋ 添加账号」(开弹窗) 与垃圾桶小图标键(删除选中)。
        self.btn_addacct = QPushButton("＋账号")
        self.btn_addacct.setObjectName("addacct")
        self.btn_addacct.setCursor(Qt.PointingHandCursor)
        self.btn_addacct.setToolTip("粘贴遇怪URL或状态页URL，自动识别角色与修装/遇怪URL")
        self.btn_addacct.clicked.connect(self.on_add_dialog)
        rhl.addWidget(self.btn_addacct)
        self.btn_del = QPushButton()
        self.btn_del.setObjectName("delbtn")
        self.btn_del.setIcon(_ui_icon("trash"))
        self.btn_del.setIconSize(QSize(15, 15))
        self.btn_del.setFixedSize(28, 28)
        self.btn_del.setCursor(Qt.PointingHandCursor)
        self.btn_del.setToolTip("删除当前选中的账号")
        self.btn_del.clicked.connect(self.on_del_selected)
        rhl.addWidget(self.btn_del)
        rv.addWidget(rh)

        self.scroll_list = QScrollArea()
        self.scroll_list.setObjectName("listscroll")
        self.scroll_list.setWidgetResizable(True)
        self.scroll_list.setFrameShape(QFrame.NoFrame)
        self.scroll_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list_host = QWidget()
        self.list_host.setObjectName("listhost")
        self.list_box = QVBoxLayout(self.list_host)
        # 2026-10-15: 账号行改透明底后, 行间距成为唯一的视觉分隔。
        # 原来 spacing=7 + 行内边距, 行挨得紧; 现在加到 10 并留出栏内边距,
        # 让「选中行」的圆角底块四周有呼吸空间。
        self.list_box.setContentsMargins(10, 10, 10, 10)
        self.list_box.setSpacing(10)
        self.scroll_list.setWidget(self.list_host)
        rv.addWidget(self.scroll_list, 1)

        # 账号列表为空时的居中占位提示(rebuild_list 里按需加进 list_box)。
        self.lb_railempty = QLabel("还没有账号\n点上面「＋ 添加账号」")
        self.lb_railempty.setObjectName("railempty")
        self.lb_railempty.setAlignment(Qt.AlignCenter)
        self.lb_railempty.setWordWrap(True)
        self.lb_railempty.hide()

        split.addWidget(rail)

        # 2026-10-15: 栏间 1px 竖线删除 —— 毛玻璃布局下靠 14px 间距分隔,
        # 再画竖线会显得像"平面分栏"(与玻璃质感冲突)。

        det = QWidget()
        detbox = QHBoxLayout(det)
        detbox.setContentsMargins(0, 0, 0, 0)
        detbox.setSpacing(14)
        detbox.addWidget(self.build_detail(), 1)
        logc = self.build_logcard()
        # 2026-10-15: 原来 setFixedWidth(390) 锁死。改成可缩: 大窗 390, 小窗收到 300。
        logc.setMinimumWidth(300)
        logc.setMaximumWidth(390)
        detbox.addWidget(logc, 0)
        split.addWidget(det, 1)
        return split

    # ---------- 详情卡 ----------
    def build_detail(self):
        # 注意: 这张卡不能加投影 —— 大数字要挂辉光(QGraphicsDropShadowEffect),
        # 而 Qt 的图形效果不支持父子嵌套, 父级带效果会把子级的效果吞掉。
        f = QFrame()
        f.setObjectName("panel")
        v = QVBoxLayout(f)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        body = QFrame(); body.setObjectName("panelbody")
        # 中栏 = bento 卡片网格, 严格对齐「界面预览 · 晨蓝」:
        #   概览(通栏) / 任务进度 + AI 辅助 / 今日副本 + 掉落明细 / 军团委任
        # 行高按 1fr 均分自适应, 某张卡收起时同行的卡自动顶满, 不留空档也不出滚动条。
        bv = QGridLayout(body)
        bv.setContentsMargins(24, 22, 30, 18)     # 对齐预览 .bento 的 padding
        bv.setSpacing(16)                          # 对齐预览 gap: 16px
        bv.setColumnStretch(0, 1)
        self._bento = bv

        # ---- 卡片 1: 概览(hero, 通栏) —— 角色名 + 副标题 + 统计数字 ----
        # 挂机看「击杀 / 掉落总数」, 打副本看「副本进度 / 副本击杀」——两组只显示一组(见 refresh_detail)。
        blk1 = QFrame(); blk1.setObjectName("detblk")
        b1 = QVBoxLayout(blk1); b1.setContentsMargins(30, 18, 30, 18); b1.setSpacing(0)

        trow = QHBoxLayout(); trow.setSpacing(14)
        self.lb_dname = QLabel("—"); self.lb_dname.setObjectName("dname")
        self.lb_dgbadge = QLabel(""); self.lb_dgbadge.setObjectName("hddg")
        self.lb_dgbadge.hide()
        trow.addWidget(self.lb_dname)
        trow.addWidget(self.lb_dgbadge)
        trow.addStretch(1)
        b1.addLayout(trow)

        # 副标题用 ElideLabel: 文字长且一直在变(「前往XX」「打XX」…), 普通 QLabel 会按文字
        # 把自己撑成详情卡的最小宽度, 同一行里的日志卡就被带着一会大一会小(用户反馈)。
        subrow = QHBoxLayout(); subrow.setSpacing(12)
        self.lb_dsub = ElideLabel(""); self.lb_dsub.setObjectName("dsub")
        self.lb_dsub.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        subrow.addWidget(self.lb_dsub, 1)
        # 当前位置(城市/码头/副本/押镖/航行)右对齐
        self.lb_loc = QLabel("—")
        self.lb_loc.setObjectName("subloc")
        self.lb_loc.setToolTip("角色当前所在位置(由 bot 实时页面解析得出)")
        subrow.addWidget(self.lb_loc, 0)
        b1.addSpacing(7)
        b1.addLayout(subrow)

        b1.addSpacing(10)
        # 2026-10-15 改版: KPI 数字从「一行挤 4 个小数字」改为「主数字大 + 次数字小」。
        # 依据: 用户反馈「像十年前的设计」。实测旧版 4 个 26px 数字等宽排列,
        # 主次不分, 扫视时不知道先看哪个。现改为:
        #   主数字(击杀/副本击杀) 40px + 强调色辉光, 次数字(掉落/进度) 20px 压灰。
        sr = QHBoxLayout(); sr.setSpacing(0)
        self.stat_w = {}
        self.stat_box = {}
        self.stat_bar = {}
        self.stat_glow = {}
        # (key, 标签, 是否主数字)
        _kpi = (("kills", "击杀", True), ("total", "掉落总数", False),
                ("dgprog", "副本进度", True), ("dgkills", "副本击杀", False))
        for idx, (key, label, is_primary) in enumerate(_kpi):
            holder = QFrame()
            holder.setObjectName("kpicell")
            if idx > 0:
                holder.setProperty("ksep", "true")     # 格子之间的 1px 竖线
            box = QVBoxLayout(holder)
            box.setContentsMargins(22 if idx > 0 else 0, 0, 22, 0)
            box.setSpacing(4)
            val = QLabel("0")
            val.setObjectName("statv_main" if is_primary else "statv")
            # 2026-10-15: 主数字 42px 时实测被裁成「1:」—— 根因是 QLabel 默认按文字
            # 自动收窄, 布局挤压时把字截断。这里给主数字格子定死最小宽度, 保证放得下。
            if is_primary:
                holder.setMinimumWidth(132)
            else:
                holder.setMinimumWidth(96)
            glow = QGraphicsDropShadowEffect(val)     # 大数字辉光
            glow.setBlurRadius(30 if is_primary else 14)
            glow.setOffset(0, 0)
            gc = QColor(ACCENT if is_primary else SUBTEXT)
            gc.setAlpha(120 if is_primary else 40)
            glow.setColor(gc)
            val.setGraphicsEffect(glow)
            lab = QLabel(label); lab.setObjectName("statk")
            box.addWidget(val); box.addWidget(lab)
            bar = None
            if key == "dgprog":
                bar = QProgressBar()
                bar.setObjectName("bar")
                bar.setRange(0, 100)
                bar.setValue(0)
                bar.setTextVisible(False)
                bar.setFixedSize(150, 5)
                box.addSpacing(7)
                box.addWidget(bar)
            self.stat_w[key] = val
            self.stat_box[key] = holder
            self.stat_bar[key] = bar
            self.stat_glow[key] = glow
            sr.addWidget(holder)
        sr.addStretch(1)
        # 大数字一旦被卡片压扁, Qt 会把字拦腰裁掉。给每块一个高度下限。
        # 2026-10-15: 主数字改 42px 后, sizeHint 在部分主题下算不准(实测「128」被裁成「1:」),
        # 所以直接给足高度: 主数字 62px、次数字 44px(含标签行)。
        for key, holder in self.stat_box.items():
            need = 62 if key in ("kills", "dgprog") else 44
            holder.setMinimumHeight(max(holder.sizeHint().height() + 4, need))
        b1.addLayout(sr)

        b1.addStretch(1)
        bv.addWidget(blk1, 0, 0)

        # ---- 卡片 2: 任务进度(占 2/3 宽) ----
        self.f_prog = QFrame(); self.f_prog.setObjectName("meter")
        fpv = QVBoxLayout(self.f_prog); fpv.setContentsMargins(24, 22, 24, 22); fpv.setSpacing(7)
        self.lb_progk = QLabel("任务进度"); self.lb_progk.setObjectName("meterk")
        self.lb_progv = QLabel(""); self.lb_progv.setObjectName("meterv")
        self.lb_progv.setWordWrap(True)
        self.lb_progv.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.lb_progv.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        self.bar_prog = QProgressBar(); self.bar_prog.setObjectName("bar")
        self.bar_prog.setRange(0, 100); self.bar_prog.setTextVisible(False)
        self.bar_prog.setFixedHeight(5)
        fpv.addWidget(self.lb_progk)
        fpv.addWidget(self.lb_progv, 1)
        fpv.addWidget(self.bar_prog)

        # ---- 卡片 3: AI 辅助(占 1/3 宽, 紫色强调) ----
        self.f_ai = QFrame(); self.f_ai.setObjectName("aiblock")
        aiv = QVBoxLayout(self.f_ai); aiv.setContentsMargins(24, 22, 24, 22); aiv.setSpacing(8)
        aiht = QLabel("AI 辅助"); aiht.setObjectName("aihead")
        self.lb_ai_val = QLabel("0"); self.lb_ai_val.setObjectName("aival")
        self.lb_ai_desc = QLabel("今日未触发 · 网页兜底判断"); self.lb_ai_desc.setObjectName("aidesc")
        self.lb_ai_desc.setWordWrap(True)
        aiv.addWidget(aiht)
        aiv.addWidget(self.lb_ai_val)
        aiv.addWidget(self.lb_ai_desc)
        aiv.addStretch(1)

        # 任务进度 + AI 辅助 同一行: 任务进度占左边 2/3, AI 卡恒占右边 1/3。
        # 这里用 QGridLayout(三列等分) 而不是 QHBoxLayout —— 挂机时任务进度卡会收起,
        # QHBoxLayout 会让剩下的 AI 卡直接顶满整行(看起来「AI 卡变得很宽」);
        # grid 三列都设了 stretch, 任务卡收起后空列仍占位, AI 卡保持 1/3 宽贴右。
        r1 = QWidget(); r1.setObjectName("bentorow")
        h1 = QGridLayout(r1); h1.setContentsMargins(0, 0, 0, 0); h1.setSpacing(16)
        for _c in range(3):
            h1.setColumnStretch(_c, 1)
        h1.addWidget(self.f_prog, 0, 0, 1, 2)      # 任务进度: 跨 2 列 = 2/3
        h1.addWidget(self.f_ai, 0, 2, 1, 1)        # AI 辅助: 1 列 = 1/3, 贴最右
        bv.addWidget(r1, 1, 0)

        # ---- 卡片 4: 今日副本(占 2/3 宽; 勾选的副本拍成一排 chip, 已打的加 ✓ 并高亮) ----
        self.f_dgrid = QFrame(); self.f_dgrid.setObjectName("dgridblock")
        dgv = QVBoxLayout(self.f_dgrid); dgv.setContentsMargins(24, 22, 24, 22); dgv.setSpacing(12)
        dgh = QHBoxLayout(); dgh.setSpacing(8)
        dght = QLabel("今日副本"); dght.setObjectName("dgridhead")
        self.lb_dgridsub = QLabel(""); self.lb_dgridsub.setObjectName("dgridsub")
        dgh.addWidget(dght); dgh.addStretch(1); dgh.addWidget(self.lb_dgridsub)
        dgv.addLayout(dgh)
        self.dgrid_host = QWidget()
        self.dgrid_host.setObjectName("drophost")     # 背景透明
        sp = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        sp.setHeightForWidth(True)
        self.dgrid_host.setSizePolicy(sp)
        self.dgrid_flow = FlowLayout(self.dgrid_host, margin=0, hsp=6, vsp=6)
        dgv.addWidget(self.dgrid_host)
        dgv.addStretch(1)

        # ---- 卡片 5: 掉落明细(占 1/3 宽) ----
        self.f_drops = QFrame(); self.f_drops.setObjectName("dropsblock")
        dv = QVBoxLayout(self.f_drops)
        dv.setContentsMargins(24, 22, 24, 22)
        dv.setSpacing(10)
        dh = QHBoxLayout(); dh.setSpacing(8)
        dht = QLabel("掉落明细"); dht.setObjectName("drophead")
        self.lb_dropsub = QLabel(""); self.lb_dropsub.setObjectName("dropsub")
        dh.addWidget(dht); dh.addStretch(1); dh.addWidget(self.lb_dropsub)
        dv.addLayout(dh)

        self.scroll_drops = QScrollArea()
        self.scroll_drops.setObjectName("dropscroll")
        self.scroll_drops.setWidgetResizable(True)
        self.scroll_drops.setFrameShape(QFrame.NoFrame)
        self.scroll_drops.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        # 下限压到 40: 卡片高度紧张时让掉落区先让位, 它自己能滚动
        self.scroll_drops.setMinimumHeight(40)
        self.scroll_drops.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        self.drophost = QWidget()
        self.drophost.setObjectName("drophost")
        self.drop_box = QVBoxLayout(self.drophost)
        self.drop_box.setContentsMargins(0, 0, 0, 0)
        self.drop_box.setSpacing(0)
        self.drop_empty = QLabel("暂无掉落")
        self.drop_empty.setObjectName("dropempty")
        self.drop_box.addWidget(self.drop_empty)
        self.drop_box.addStretch(1)
        self.scroll_drops.setWidget(self.drophost)
        self.drop_pool = []          # 掉落行复用池: 只改文字/显隐, 不拆了重建
        dv.addWidget(self.scroll_drops, 1)

        # 今日副本 + 掉落明细 同一行(2:1): 没开副本时掉落卡自动顶满整行
        r2 = QWidget(); r2.setObjectName("bentorow")
        h2 = QHBoxLayout(r2); h2.setContentsMargins(0, 0, 0, 0); h2.setSpacing(16)
        h2.addWidget(self.f_dgrid, 2)
        h2.addWidget(self.f_drops, 1)
        bv.addWidget(r2, 2, 0)

        # ---- 卡片 6: 军团委任(占 2/3 宽; 委任状态 + 押镖趟数) ----
        self.f_mission = QFrame(); self.f_mission.setObjectName("missionblock")
        mv = QVBoxLayout(self.f_mission); mv.setContentsMargins(24, 22, 24, 22); mv.setSpacing(12)
        mh = QHBoxLayout(); mh.setSpacing(8)
        mht = QLabel("军团委任"); mht.setObjectName("missionhead")
        self.lb_missionsub = QLabel(""); self.lb_missionsub.setObjectName("missionsub")
        mh.addWidget(mht); mh.addStretch(1); mh.addWidget(self.lb_missionsub)
        mv.addLayout(mh)
        self.mission_host = QWidget()
        self.mission_host.setObjectName("drophost")     # 背景透明
        self.mission_host.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        self.mission_flow = FlowLayout(self.mission_host, margin=0, hsp=6, vsp=6)
        mv.addWidget(self.mission_host)
        mv.addStretch(1)
        self.mission_chips = []      # 委任/押镖 chip 复用池
        r3 = QWidget(); r3.setObjectName("bentorow")
        h3 = QHBoxLayout(r3); h3.setContentsMargins(0, 0, 0, 0); h3.setSpacing(16)
        h3.addWidget(self.f_mission, 2)
        h3.addStretch(1)
        bv.addWidget(r3, 3, 0)

        # 2026-10-15: 让「今日副本 + 掉落明细」这一行吃掉剩余高度 ——
        # 这两张卡是内容最可能增长的(副本 chip 会变多、掉落会累积),
        # 让它们伸展既填满空间, 又符合「内容多的地方给空间」的直觉。
        for _r in range(2):
            bv.setRowStretch(_r, 0)
        bv.setRowStretch(2, 1)          # 今日副本/掉落行吃掉剩余高度
        bv.setRowStretch(3, 0)          # 军团委任按内容高度

        v.addWidget(body, 1)
        return f

    # ---------- 日志卡 ----------
    def build_logcard(self):
        """右侧『运行日志』卡片: 只看当前选中账号的日志, 做到「单号单看」。"""
        f = QFrame()
        f.setObjectName("logpanel")     # 2026-10-15: 独立毛玻璃底(见 QSS railpanel/logpanel)
        v = QVBoxLayout(f)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        head = QFrame(); head.setObjectName("panelhead")
        hh = QHBoxLayout(head); hh.setContentsMargins(20, 11, 20, 9); hh.setSpacing(7)
        t = QLabel("运行日志"); t.setObjectName("ptitle")
        hh.addWidget(t)
        # 筛选: 全部/掉落/异常(可勾选小按钮互斥, 选中态见 QSS mini2:checked)
        self.log_fbtns = []
        for i, ftxt in enumerate(("全部", "掉落", "异常")):
            b = QPushButton(ftxt)
            b.setObjectName("mini2")
            b.setCheckable(True)
            b.setChecked(i == 0)
            b.setCursor(Qt.PointingHandCursor)
            b.setToolTip("只看%s" % ("全部日志" if i == 0 else ("掉落物" if i == 1 else "异常行")))
            b.clicked.connect(lambda _=False, ix=i: self._set_log_filter(ix))
            hh.addWidget(b)
            self.log_fbtns.append(b)
        self.log_fgrp = QButtonGroup(self)
        self.log_fgrp.setExclusive(True)
        for b in self.log_fbtns:
            self.log_fgrp.addButton(b)
        hh.addStretch(1)
        self.lb_logwho = QLabel("—"); self.lb_logwho.setObjectName("psub")
        hh.addWidget(self.lb_logwho)
        v.addWidget(head)

        body = QFrame(); body.setObjectName("panelbody")
        bv = QVBoxLayout(body)
        bv.setContentsMargins(20, 10, 20, 12)
        bv.setSpacing(0)

        # 日志用只读 QPlainTextEdit: 专为「只往末尾加行」的大文本优化(自带换行和滚动),
        # 配合 setMaximumBlockCount 自动裁掉旧行; 渲染侧只 append 新增的行(见 render_log),
        # 不再整块 setHtml 重排 —— 整块重排会让滚动位置/长行换行反复重算, 界面看着一抖一抖的。
        self.te_log = QPlainTextEdit()
        self.te_log.setObjectName("logtext")
        self.te_log.setReadOnly(True)
        self.te_log.setFrameShape(QFrame.NoFrame)
        self.te_log.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        self.te_log.setMaximumBlockCount(ULOG_KEEP)   # 超过上限自动丢最旧的行, 不用手动裁
        self.te_log.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        # 2026-10-15: 关掉横向滚动条 —— 日志行很长(带账号名/时间戳), 出现横向滚动条时
        # 用户要左右拖才能看完一行。WidgetWidth 已让长行自动折行, 横条只是噪音。
        self.te_log.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.te_log.setWordWrapMode(QTextOption.WrapAtWordBoundaryOrAnywhere)
        # 只认 actionTriggered: 用户滚轮/拖柄/点空白才会发它, 脚本自己 setValue 不会发。
        # 用它区分「用户主动往上翻」和「脚本把视图滚到底」—— 后者不能被当成前者,
        # 否则每次刷新都会误判成"用户在翻旧日志", 从此再也不跟随(日志就永远停在最上面)。
        self.te_log.verticalScrollBar().actionTriggered.connect(self._on_log_user_scroll)
        bv.addWidget(self.te_log, 1)
        v.addWidget(body, 1)
        return f

    def _on_log_user_scroll(self, _action):
        # 用户刚动过滚动条 → 等他停稳, 以他停下的位置为准决定还要不要跟随。
        QTimer.singleShot(0, self._sync_log_follow)

    def _sync_log_follow(self):
        sb = self.te_log.verticalScrollBar()
        self.ulog_follow = sb.value() >= sb.maximum() - 4

    def _stick_log_bottom(self):
        """把日志视图钉到最新一行。

        以前连滚三轮(本轮 + 下一轮 + 60ms)是为了对付「setHtml 之后滚动条上限要等排版完才准」;
        现在日志只 append 增量, 文档长度当次就绪, 滚一次到底即可 —— 反复滚动本身就会让
        界面看着一抖一抖的。只在下一轮事件循环再兜一次, 防极端情况上限还没更新完。
        """
        def _go():
            try:
                sb = self.te_log.verticalScrollBar()
                sb.setValue(sb.maximum())
            except RuntimeError:
                pass                     # 窗口已经关掉(控件被销毁), 别再往后排队了
        _go()
        QTimer.singleShot(0, _go)

    def queue_log_view(self):
        """日志刷新节流: ULOG_REFRESH_MS 内的多条日志合并成一次重排, 免得刷界面吃满 CPU。"""
        if self.ulog_dirty:
            return
        self.ulog_dirty = True
        QTimer.singleShot(ULOG_REFRESH_MS, self.flush_log_view)

    def flush_log_view(self):
        self.ulog_dirty = False
        self.render_log()

    def _log_source(self, name):
        """按当前筛选返回该号的 (行列表, 累计行数)。0=全部 1=掉落 2=异常。"""
        f = self.log_filter
        if f == 1:
            return (self.ulog_drop.get(name) or [], self._ulog_fseq.get(name, {}).get("drop", 0))
        if f == 2:
            return (self.ulog_err.get(name) or [], self._ulog_fseq.get(name, {}).get("err", 0))
        return (self.ulog.get(name) or [], self._ulog_seq.get(name, 0))

    def _set_log_filter(self, ix):
        """点筛选按钮: 切数据源并强制整块重绘(切筛选 = 用户想从头看这类日志)。"""
        if self.log_filter == ix:
            return
        self.log_filter = ix
        self.render_log(force=True)

    def _show_changelog(self):
        """更新日志弹窗(点左上角版本号小字打开)。内容出处: 文件头 CHANGELOG 常量。"""
        dlg = QDialog(self)
        dlg.setWindowTitle("更新日志 · v%s" % APP_VER)
        dlg.resize(560, 420)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(16, 14, 16, 12)
        v.setSpacing(8)
        te = QPlainTextEdit(CHANGELOG)
        te.setReadOnly(True)
        te.setFrameShape(QFrame.NoFrame)
        v.addWidget(te, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        b = QPushButton("关闭")
        b.setObjectName("primary")
        b.clicked.connect(dlg.accept)
        row.addWidget(b)
        v.addLayout(row)
        dlg.exec_()

    def render_log(self, force=False):
        """把当前选中账号的日志铺到右侧卡片。切号时 force=True(一定翻到最新一行);
        平时只有「跟随中」才自动跟到底部, 用户往上翻旧日志时不把他拽回去。

        只 append 新增的行, 不再每次整块 setHtml 重排 —— 整块重排会把滚动位置重置、
        长行重新换行, 看日志时就一抖一抖的。只有切号(force)或新增行数已超出缓冲
        (旧行被裁掉、对不上了)时才整块重设一次。"""
        if not hasattr(self, "te_log"):
            return
        if force:
            self.ulog_follow = True          # 切号 = 想看这个号最新的, 重新跟随
        lines, total = self._log_source(self.cur)
        drawn = self._ulog_drawn.get((self.cur, self.log_filter), 0)  # 该视图已画到第几行
        new = total - drawn
        if force or drawn > total or new >= len(lines):
            # 整块重设: 切号/切筛选 / 首次 / 缓冲区对不上(新增太多, 旧行已被裁掉)
            self.te_log.clear()
            self.te_log.appendHtml("".join(lines) or
                                   '<div style="color:%s">%s</div>'
                                   % (ULOG_EMPTY, "暂无日志" if self.cur else "先选一个账号"))
        elif new > 0:
            self.te_log.appendHtml("".join(lines[len(lines) - new:]))
        self._ulog_drawn[(self.cur, self.log_filter)] = total
        if self.ulog_follow:
            self._stick_log_bottom()

    def show_empty(self):
        self.lb_dname.setText("—")
        self.lb_dsub.setText("还没有账号 —— 点右上角「＋ 添加账号」粘贴遇怪URL")
        for k in self.stat_w:
            self._paint_kpi(k, "0")
        self.lb_progv.setText("")
        self.bar_prog.setValue(0)
        self.f_prog.setVisible(False)
        self.lb_dgbadge.hide()
        self.refresh_dgrid("")
        self.refresh_mission("")
        self.render_drops([], False)
        self.render_log(force=True)

    # ---------- 配置 ----------
    def load_cfg(self):
        data = {}
        try:
            with open(cfg_path(), "r", encoding="utf-8") as f:
                data = json.load(f)
            self.roles = data.get("roles", {}) or {}
            self.order = [n for n in (data.get("order", []) or []) if n in self.roles]
            for n in self.roles:
                if n not in self.order:
                    self.order.append(n)
        except Exception:
            self.roles, self.order = {}, []
        # 先把存档里的「dg」段(参数模板)读进来, 再归一化各账号 ——
        # role_norm 给老账号补 dgc 时要拿这个模板当默认值, 顺序反了就会补成内置默认值。
        dgp = data.get("dg") if isinstance(data, dict) else None
        if isinstance(dgp, dict):
            for k in list(self.dgcfg):
                v = dgp.get(k)
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    self.dgcfg[k] = v
        global DG_TEMPLATE
        DG_TEMPLATE = dict(self.dgcfg)
        # 页面采集开关(v2.4): 上次退出时的勾选态, 同步全局开关和菜单勾选框
        global CAPTURE_ON
        CAPTURE_ON = bool(data.get("capture")) if isinstance(data, dict) else False
        if hasattr(self, "act_capture"):
            self.act_capture.setChecked(CAPTURE_ON)
        for n in self.order:
            if not isinstance(self.roles.get(n), dict):   # 手改配置把某账号改坏时, 兜底而不是启动即崩
                self.roles[n] = {}
            role_norm(self.roles[n])       # 老配置没有副本字段, 读进来时补齐默认值
            self.stats[n] = {"kills": 0, "drops": {}}
            self.dgstats[n] = {"kills": 0, "drops": {}}

    def save_cfg(self):
        try:
            p = cfg_path()
            tmp = p + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"roles": self.roles, "order": self.order, "dg": self.dgcfg,
                           "theme": getattr(self, "theme", THEME_DEFAULT),
                           "capture": CAPTURE_ON},
                          f, ensure_ascii=False, indent=2)
            if os.path.exists(p):
                try:
                    os.replace(p, p + ".bak")   # 保留上一版，误写可回滚
                except Exception:
                    pass
            os.replace(tmp, p)
        except Exception:
            pass

    # ---------- 左侧列表 ----------
    def rebuild_list(self):
        while self.list_box.count():
            it = self.list_box.takeAt(0)
            w = it.widget() if it else None
            if w and w is not self.lb_railempty:
                # 先 hide 再脱离父级: 直接 setParent(None) 会让还在显示的行变成桌面上的独立小窗
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self.rows = {}
        for name in self.order:
            r = AccountRow(name)
            r.sig_click.connect(self.on_pick)
            r.sig_start.connect(self.start_bot)
            r.sig_pause.connect(self.on_pause)
            r.sig_stop.connect(self.stop_bot)
            self.list_box.addWidget(r)
            self.rows[name] = r
        # 空列表: 用居中占位提示代替空白(不参与被清空/销毁, 只显隐切换)
        if not self.order:
            self.list_box.addWidget(self.lb_railempty)
            self.lb_railempty.show()
        else:
            self.lb_railempty.hide()
        self.lb_acctcnt.setText(str(len(self.order)))
        self.list_box.addStretch(1)
        self.refresh_side_all()
        self.update_tip()

    def bot_state(self, name):
        bot = self.bots.get(name)
        if bot and bot.running:
            if bot.paused:
                return "已暂停"
            if bot.pausing:
                return "收尾中"
            return self.state_text.get(name) or "运行中"
        # running 已经变 False, 但线程可能还在收尾(当前请求/网络退避最长 60 秒没走完)。
        # 这期间必须继续显示"没停稳", 否则「开始」会立刻变成可点 —— 新旧两个线程同时操作
        # 同一个角色就是串号。线程真正退出前会再发一次 sig_status("已停止") 把这行刷回来。
        if bot is not None and bot.isRunning():
            return "停止中"
        return "已停止"

    def refresh_side(self, name):
        r = self.rows.get(name)
        if not r:
            return
        st = self.stats.get(name, {"kills": 0})
        bot = self.bots.get(name)
        dg = self.bot_state(name) == "打副本" or bool(getattr(bot, "dg_phase", False))
        where = ""
        if bot is not None:
            try:
                where = bot.place()
            except Exception:
                where = ""
        r.set_state(self.bot_state(name), st.get("kills", 0), self.dg_text_of(name), dg, where)

    def refresh_side_all(self):
        for n in self.order:
            self.refresh_side(n)

    def update_tip(self):
        # 底部状态栏已删除: 顶栏统计(账号/运行中/异常/距打本/总击杀)统一交给 refresh_all_btn 刷新
        self.refresh_all_btn()

    def _schedule_tip_update(self):
        """顶栏击杀统计节流: 500ms 窗口内多次 kill 合并为一次顶栏刷新。
        首个 kill 启动定时器, 窗口内后续 kill 只标记 dirty, 定时器到点刷一次顶栏。"""
        self._tip_dirty = True
        if not self._tip_timer.isActive():
            self._tip_timer.start()

    def _on_tip_timeout(self):
        """节流定时器到点: 如果有 dirty 标记就刷顶栏并清标记, 保证最终一致性。"""
        if self._tip_dirty:
            self._tip_dirty = False
            self.update_tip()

    def refresh_all_btn(self):
        running = any(b.running for b in self.bots.values())
        has = bool(self.order)
        # 顶栏两个键: 有账号且没在跑 → 只亮「全部开始」; 有号在跑 → 只亮「全部停止」
        self.btn_all.setEnabled(has and not running)
        self.btn_allstop.setEnabled(has and running)
        self.lb_hs_acct.setText(str(len(self.order)))
        self.lb_hs_run.setText(str(sum(1 for b in self.bots.values() if b.running)))
        # 总击杀: 汇总各账号挂机击杀(口径与原底部状态栏一致)
        self.lb_hs_kill.setText(
            str(sum(self.stats.get(n, {}).get("kills", 0) for n in self.order)))
        self.refresh_head_alerts()

    def anomaly_names(self):
        """异常账号 = 有过 bot、既不在跑、又不是用户主动停的(线程已停稳)。
        只做展示与选中跳转, 不改任何业务逻辑。"""
        out = []
        for n in self.order:
            if n in self.user_stopped:
                continue
            bot = self.bots.get(n)
            if bot is None or bot.running or bot.isRunning():
                continue
            out.append(n)
        return out

    def refresh_head_alerts(self):
        """顶栏「异常 N」+「距打本 HH:MM:SS」。"""
        if not hasattr(self, "lb_hs_bad"):
            return
        bad = self.anomaly_names()
        self.lb_hs_bad.setText(str(len(bad)))
        clickable = bool(bad)
        # 用属性切换样式, 不再切换 objectName
        self.lb_hs_bad.setProperty("alert", "true" if clickable else "false")
        if clickable:
            self.lb_hs_bad.setCursor(Qt.PointingHandCursor)
            self.lb_hs_bad.setToolTip("有 %d 个账号已停止(非手动停止)，点击跳到第一个" % len(bad))
        else:
            self.lb_hs_bad.setCursor(Qt.ArrowCursor)
            self.lb_hs_bad.setToolTip("")
        self.lb_hs_bad.setProperty("clickable", "true" if clickable else "false")
        self.lb_hs_bad.style().unpolish(self.lb_hs_bad)
        self.lb_hs_bad.style().polish(self.lb_hs_bad)
        self._update_dungeon_countdown()

    def _on_bad_click(self, _e):
        """点「异常 N」→ 选中第一个异常账号(复用 on_pick)。"""
        try:
            self._on_bad_click_impl()
        except Exception:
            pass

    def _on_bad_click_impl(self):
        bad = self.anomaly_names()
        if not bad:
            return
        if bad[0] in self.rows:
            self.on_pick(bad[0])

    def _update_dungeon_countdown(self):
        """距打本倒计时: 取第一个账号的 dungeon_at(默认 00:00), 算到今天的下一个该时刻, 过了就算明天。"""
        if not hasattr(self, "lb_hs_cd"):
            return
        at = "00:00"
        if self.order:
            at = str((self.roles.get(self.order[0]) or {}).get("dungeon_at", "00:00") or "00:00")
        try:
            parts = at.split(":")
            hh, mm = int(parts[0]) % 24, int(parts[1]) % 60
        except Exception:
            hh, mm = 0, 0
        lt = time.localtime()
        cur = lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec
        tgt = hh * 3600 + mm * 60
        delta = tgt - cur
        if delta <= 0:
            delta += 86400
        self.lb_hs_cd.setText("%02d:%02d:%02d" % (delta // 3600, (delta % 3600) // 60, delta % 60))

    def dg_text_of(self, name):
        """详情/列表上显示的副本进度。账号还没启动时也要能显示（直接按配置和已打记录算）。"""
        t = self.dgtext.get(name)
        if t:
            return t
        cfg = self.roles.get(name, {})
        sel = cfg.get("sel", []) or []
        if not cfg.get("dungeon_on") or not sel:
            return "副本 关闭"
        done = set(load_done(name)) & set(sel)
        return "副本 %d/%d" % (len(done), len(sel))

    def render_sub(self, action=""):
        """详情页副标题 —— 2026-10-15 按「不得出现重复信息」重写。

        旧版塞了 4 类信息, 其中 3 类在别处已经显示:
          ✗ 运行状态     → 账号行状态小字已有(且它就在旁边)
          ✗ 卖装进度     → 「挂机进度」卡已有「距卖装 N 只」(同一份数据)
          ✗ 已勾选N个副本 → 「今日副本」卡里 chip 一排全看得见
          ✗ 打本时间     → 该号不常改, 属于配置项, 放「设置」里更合适
        保留: 攻击间隔 / 自动组队 / 修装URL状态 —— 这些是**配置事实**, 界面上没有第二处,
              而它们直接关系到「脚本现在怎么跑的」, 放在角色名下面正合适。
        另: action(当前动作)保留 —— 它是实时状态, 与账号行的粗粒度状态不重复。
        """
        name = self.cur
        if not name:
            return
        cfg = self.roles.get(name, {})
        if self.bot_state(name) == "打副本":
            # 打副本时: 副本相关配置
            parts = ["打本 %s" % cfg.get("dungeon_at", "00:00")]
            if not cfg.get("sel"):
                parts.append("未勾选副本")
            if not cfg.get("team_auto", True):
                parts.append("自动组队关")
        else:
            # 挂机时: 挂机相关配置
            parts = ["间隔 %dms" % cfg.get("gap", 50),
                     "修装URL %s" % ("已保存" if cfg.get("repair_url") else "未保存")]
            if not cfg.get("team_auto", True):
                parts.append("自动组队关")
        txt = " · ".join(parts)
        if action:
            txt += " · " + action
        self.lb_dsub.setText(txt)

    def on_pick(self, name):
        self.cur = name
        for n, r in self.rows.items():
            r.set_selected(n == name)
        if not name:
            self.show_empty()
            return
        self.load_params(name)
        self.refresh_detail()
        self.render_log(force=True)     # 切号 → 右侧日志立刻换成这个号的(单号单看)

    def repair_dup_owner(self, name):
        """这个账号的修装URL是不是和别的账号撞了同一个身份。返回 (撞上的账号名, 撞的是对方的哪条URL), 没有则 ("", "")。
        和遇怪URL同理: 修装URL里的令牌就是账号身份。撞了就等于「给这个号修装, 实际操作的是别人的角色」——
        自己的装备永远修不上, 而旧版日志还写着「修装成功」(实测踩过: 天荒的修装URL变成了思雨的遇怪URL)。
        所以要连对方的『遇怪URL』一起比, 只比修装URL是漏得过去的。"""
        t = url_token(((self.roles.get(name) or {}).get("repair_url") or "").strip())
        if not t:
            return "", ""
        for other, oc in self.roles.items():
            if other == name or not isinstance(oc, dict):
                continue
            if url_token((oc.get("repair_url") or "").strip()) == t:
                return other, "修装URL"
            if url_token((oc.get("url") or "").strip()) == t:
                return other, "遇怪URL"
        return "", ""

    def url_conflicts(self, name):
        """这个账号的两条URL有没有和别的账号撞令牌。返回警告文字列表(空 = 没撞)。
        遇怪URL撞 = 两个线程操作同一个角色(真串号); 修装URL撞 = 修装修的是别人的装备。
        开机时逐条打进日志, 免得「这号怎么不修装备」要靠人肉翻配置才发现。"""
        cfg = self.roles.get(name) or {}
        fu = url_token((cfg.get("url") or "").strip())
        ru = url_token((cfg.get("repair_url") or "").strip())
        out = []
        for other, oc in self.roles.items():
            if other == name or not isinstance(oc, dict):
                continue
            of = url_token((oc.get("url") or "").strip())
            orp = url_token((oc.get("repair_url") or "").strip())
            if fu and fu == of:
                out.append("遇怪URL和「%s」是同一个令牌(两个号会操作同一个角色)" % other)
            if ru and ru == of:
                out.append("修装URL和「%s」的遇怪URL是同一个令牌(修装会操作成「%s」的角色, 自己的装备修不上)"
                           % (other, other))
            if ru and ru == orp:
                out.append("修装URL和「%s」的修装URL是同一个令牌(修的是「%s」的装备)" % (other, other))
        return out

    # ---------- [v2.11] 暂停挂机时段: 校验 + 显隐 ----------
    @staticmethod
    def _hm_parse(t):
        """「HH:mm」→ 当天分钟数; 格式不对返回 None。"""
        m = re.match(r"^(\d{1,2}):(\d{2})$", (t or "").strip())
        if not m:
            return None
        h, mi = int(m.group(1)), int(m.group(2))
        if h > 23 or mi > 59:
            return None
        return h * 60 + mi

    def _dg_guard(self):
        """打本保护窗 [起点, 终点) 的分钟数。
        常规: [打本时间, 打本时间+2小时)。
        跨天兜底(打本时间≥22:00, 加2小时超出当天): 副本按0点整点重置, 次日 00:00-02:00
        也视为打本时段 —— 即保护窗延长为 [打本时间, 次日02:00), 终点按 1440+120 记。"""
        dg = self._hm_parse(self.tm_dg.time().toString("HH:mm")) or 0
        if dg >= 22 * 60:                       # ≥22:00 → 跨天, 次日 00:00-02:00 也算打本时段
            return dg, 1440 + 120
        return dg, dg + 120

    def _window_hits_dg(self, p, r):
        """暂停窗口 [暂停, 恢复+30分钟) 与打本保护窗是否有交集。
        返回 None=无交集(贴边放行: 恢复+30正好=打本、暂停正好=打本+2小时/次日02:00都算合法);
        'dg'=暂停那头撞进保护窗; 'pre'=恢复(+30分钟缓冲)那头伸进了保护窗;
        'tail'=撞上跨天保护窗的次日尾巴(00:00-02:00)。"""
        dg, end = self._dg_guard()              # end 可能是次日02:00(=1560, 跨天兜底)
        if p >= dg:
            # 暂停已在打本时间之后: 暂停只要还在保护窗内(或保护窗跨天)就是撞上
            return 'dg' if (end > 1440 or p < end) else None
        r_end = r + 30                      # 恢复时间+30分钟缓冲
        if r_end > dg:
            return 'dg' if r >= dg else 'pre'
        # 兜底: 保护窗跨天时, 次日尾巴折算成当天 0点到(end-1440), 窗口撞上也算
        return 'tail' if (end > 1440 and p < end - 1440) else None

    def _pause_time_ok(self, t):
        """校验暂停挂机时间。返回 None=合法, 返回文字=错误提示(失焦后清空并弹出)。"""
        v = self._hm_parse(t)
        if v is None:
            return "时间格式是HH:mm(如02:30)"
        rv = self._hm_parse(self.ed_resume.text())
        if rv is not None and rv <= v:
            return "暂停挂机时间需早于恢复挂机时间"
        if rv is not None:
            hit = self._window_hits_dg(v, rv)
            if hit == 'dg':
                return "暂停挂机时间段不能和打本时间起的2小时有交集"
            if hit == 'pre':
                return "恢复挂机时间不能设在打本时间前半小时内"
            if hit == 'tail':
                return "暂停挂机时间段不能设在跨天打本时段(00:00-02:00)内"
        # 恢复时间还没填: 至少拦住「暂停本身落在打本后2小时里」
        dg, end = self._dg_guard()
        if v >= dg and (end >= 1440 or v < end):
            return "暂停挂机时间需要在打本时间2小时后"
        return None

    def _resume_time_ok(self, t):
        """校验恢复挂机时间。返回 None=合法, 返回文字=错误提示(失焦后清空并弹出)。"""
        v = self._hm_parse(t)
        if v is None:
            return "时间格式是HH:mm(如02:30)"
        p = self._hm_parse(self.ed_pause.text())
        if p is None or v <= p:
            return "恢复挂机时间需大于暂停挂机时间"
        dg, end = self._dg_guard()
        if v >= dg and (end >= 1440 or v < end):
            return "恢复挂机时间段不能和打本时间起的2小时有交集"
        if dg - 30 < v < dg:
            # 恢复贴着打本(前半小时内): 加上30分钟缓冲会伸进打本时间, 一并拦下
            return "恢复挂机时间不能设在打本时间前半小时内"
        hit = self._window_hits_dg(p, v)
        if hit == 'tail':
            # 兜底: 保护窗跨天(打本≥22:00)时清晨的窗口可能撞上(00:00-02:00 也算打本时段)
            return "恢复挂机时间段不能设在跨天打本时段(00:00-02:00)内"
        if hit:
            return "恢复挂机时间段不能和打本时间起的2小时有交集"
        return None

    def _update_pause_visible(self):
        """「暂停/恢复挂机时间」只在勾了「挂机打怪」时显示。"""
        vis = self.cb_farm.isChecked()
        for w in (self.lb_pause, self.ed_pause, self.lb_resume, self.ed_resume):
            w.setVisible(vis)

    def load_params(self, name):
        """把选中账号的参数和URL回填到顶部输入框（不触发写回）。"""
        cfg = self.roles.get(name, {})
        for w, v in ((self.sp_gap, cfg.get("gap", 50)),
                     (self.sp_sell, cfg.get("sell_every", 0))):
            w.blockSignals(True)
            w.setValue(int(v))
            w.blockSignals(False)
        self.ed_url.setText(cfg.get("url", ""))
        self.ed_repair.setText(cfg.get("repair_url", ""))
        # 副本那一行
        for w, v in ((self.cb_farm, bool(cfg.get("farm_on", True))),
                     (self.cb_dg, bool(cfg.get("dungeon_on", False))),
                     (self.cb_escort, bool(cfg.get("escort_on", False))),
                     (self.cb_commission, bool(cfg.get("commission_on", False))),
                     (self.cb_team, bool(cfg.get("team_auto", True)))):
            w.blockSignals(True)
            w.setChecked(v)
            w.blockSignals(False)
        self.tm_dg.blockSignals(True)
        self.tm_dg.setTime(QTime.fromString(str(cfg.get("dungeon_at", "00:00")), "HH:mm"))
        self.tm_dg.blockSignals(False)
        # 暂停/恢复挂机时间(blockSignals 免得回填触发写回)
        for w, v in ((self.ed_pause, cfg.get("pause_at", "")),
                     (self.ed_resume, cfg.get("resume_at", ""))):
            w.blockSignals(True)
            w.setText(str(v or ""))
            w.blockSignals(False)
        self._update_pause_visible()   # cb_farm 的信号被 block 了, 显隐要手动同步
        self.render_sel_btn()

    def render_sel_btn(self):
        """「选择副本」按钮上直接显示勾了几个。"""
        cfg = self.roles.get(self.cur, {})
        n = len(cfg.get("sel", []) or [])
        self.btn_sel.setText("选择副本 (%d/%d)" % (n, len(DUNGEONS)))

    def _save_cfg_soon(self):
        """延后 300ms 再落盘(见 __init__ 的 cfg_timer); 无界面时直接写。"""
        if HAS_GUI and getattr(self, "cfg_timer", None) is not None:
            self.cfg_timer.start()     # 重启计时, 连点只写最后一下
        else:
            self.save_cfg()

    def on_param_changed(self, _=None):
        """顶部参数改动 → 立即写回当前选中账号（运行中也立刻生效）。"""
        name = self.cur
        if not name or name not in self.roles:
            return
        cfg = self.roles[name]
        cfg["gap"] = self.sp_gap.value()
        cfg["sell_every"] = self.sp_sell.value()
        cfg["farm_on"] = self.cb_farm.isChecked()
        cfg["dungeon_on"] = self.cb_dg.isChecked()
        cfg["escort_on"] = self.cb_escort.isChecked()
        cfg["commission_on"] = self.cb_commission.isChecked()
        cfg["team_auto"] = self.cb_team.isChecked()
        cfg["dungeon_at"] = self.tm_dg.time().toString("HH:mm")
        # 暂停/恢复挂机时间: 只把格式合法的存进去(格式不对先当空, 失焦校验还会清一遍)
        cfg["pause_at"] = (self.ed_pause.text().strip()
                           if self._hm_parse(self.ed_pause.text()) is not None else "")
        cfg["resume_at"] = (self.ed_resume.text().strip()
                            if self._hm_parse(self.ed_resume.text()) is not None else "")
        self._save_cfg_soon()
        bot = self.bots.get(name)
        if bot and bot.running:
            bot.gap = max(0, cfg["gap"]) / 1000.0
            bot.sell_every = max(0, cfg["sell_every"])
            # 副本这几项改了要立刻生效，不然要重启脚本才认
            bot.farm_on = bool(cfg["farm_on"])
            bot.dungeon_on = bool(cfg["dungeon_on"])
            bot.escort_on = bool(cfg["escort_on"])
            bot.commission_on = bool(cfg["commission_on"])
            bot.team_auto = bool(cfg["team_auto"])
            bot.dungeon_at = cfg["dungeon_at"]
            bot.pause_at = cfg["pause_at"]      # 暂停时段改了也立刻生效
            bot.resume_at = cfg["resume_at"]
            bot.dungeons = list(cfg.get("sel", []))
            if bot.dungeon_on and bot.dungeons and not bot.want_dungeon_now:
                # 刚勾上「打副本」而今天还没打过 → 排队等打本时间到就打(不用等第二天)
                # [v2.8] 不再说「马上安排」: want_dungeon_now 会被 dungeon_due 的时间闸门挡住,
                # 没到 dungeon_at 就先挂机, 文案按实际行为写, 免得用户以为设的时间失效了。
                # getattr 兜底: 挂机线程可能还没跑到 dg_init_state(), 此时 dg_run_date 尚不存在
                if not getattr(bot, "dg_run_date", "") or getattr(bot, "dg_run_date", "") != bot.dg_today():
                    bot.want_dungeon_now = True
                    bot.log("已勾选「打副本」, 到打本时间(%s)就安排一轮" % bot.dungeon_at)
        self.render_sub()
        self.render_sel_btn()

    # ---------- 右侧刷新 ----------
    def refresh_detail(self):
        name = self.cur
        if not name:
            return
        st = self.stats.setdefault(name, {"kills": 0, "drops": {}})
        dg = self.dgstats.setdefault(name, {"kills": 0, "drops": {}})

        self.lb_dname.setText(name)
        self.render_sub()

        # 打副本时整块换成副本数据, 挂机时整块换成挂机数据 —— 两边不混着看。
        # 用线程上的 dg_phase 而不是状态文字: 「收尾中/已暂停」时状态文字不是「打副本」,
        # 但人还在副本里干活, 这时候切成挂机卡就是用户看到的「显示收尾中却是挂机卡片」。
        bot = self.bots.get(name)
        dg_mode = self.bot_state(name) == "打副本" or bool(getattr(bot, "dg_phase", False))

        self._paint_kpi("kills", str(st.get("kills", 0)))
        self._paint_kpi("total", str(sum(st.get("drops", {}).values())))
        ptxt = self.dg_text_of(name)
        self._paint_kpi("dgprog", "—" if ptxt == "副本 关闭" else ptxt.replace("副本 ", ""))
        self._paint_kpi("dgkills", str(dg.get("kills", 0)))
        self.stat_bar["dgprog"].setValue(self._prog_ratio(ptxt))
        for k in ("kills", "total"):
            self.stat_box[k].setVisible(not dg_mode)
        for k in ("dgprog", "dgkills"):
            self.stat_box[k].setVisible(dg_mode)

        # 任务进度块: 挂机/打副本都常显(用户要求这一行始终左右各一张卡, 别留空)。
        #   打副本 → 副本任务进度(原文 + 解析出的百分比);
        #   挂机   → 卖装进度(距卖装还差几只 / 本轮已打几只), 数据取线程上的 sell_every / kills_since_sell,
        #            和日志里「(距卖装 N 只)」用的是同一份数据(见 bot.log 那段)。
        if dg_mode:
            self.lb_progk.setText("任务进度")
            self.lb_progv.setText(self.prog_text.get(name, ""))
            self.bar_prog.setValue(self._prog_ratio(self.prog_text.get(name, "")))
        else:
            every = int(getattr(bot, "sell_every", 0) or 0)      # 0 = 没开卖装
            done = int(getattr(bot, "kills_since_sell", 0) or 0)
            self.lb_progk.setText("挂机进度")
            if every:
                left = max(0, every - done)
                self.lb_progv.setText("距卖装 %d 只 · 本轮已打 %d 只" % (left, done))
                self.bar_prog.setValue(int(round(100.0 * min(done, every) / every)))
            else:
                self.lb_progv.setText("本轮已打 %d 只 · 未开启卖装" % done)
                self.bar_prog.setValue(0)
        self.f_prog.setVisible(True)

        # 今日副本进度网格: 勾选的副本拍成一排 chip, 已打加 ✓ 高亮
        self.refresh_dgrid(name)
        self.refresh_mission(name)

        # 2026-10-15 撤销重复: 名称旁的副本进度徽标曾显示「副本 3/7」,
        # 与详情卡大数字 dgprog 是同一个值(ptxt 的来源就是 dg_stat_text())。
        # 按「不得出现重复信息」删除该徽标, 只留大数字。
        self.lb_dgbadge.setText("")
        self.lb_dgbadge.hide()

        # ---- 当前位置 + 今日 AI 介入次数 ----
        loc_txt = "—"
        ai_n = 0
        try:
            h = bot.html or ""
            if dg_mode:
                # 副本内: 优先显示"当前副本名"
                cur_dg = getattr(bot, "dg", None) or {}
                dn = cur_dg.get("name") or ""
                loc_txt = (dn + " · 副本内") if dn else "副本内"
            elif "押镖期间不可使用" in h or "距离本次完成押镖" in h:
                loc_txt = "押镖中"
            elif bot._in_dungeon():
                # 正在切副本: 可能还在上一个副本地图页
                loc_txt = "副本地图"
            elif any(k in h for k in ("正在起航", "航行中", "即将到达")):
                loc_txt = "航行中"
            else:
                cc = bot.current_city()
                if cc:
                    # 城内地图页还是码头页? bot.dock_city() 能读"扬州★码头"这种标签
                    dc = bot.dock_city()
                    if dc:
                        loc_txt = dc + "码头"
                    elif "城内地图" in h or any(k in h for k in ("北城门", "东城门", "南城门", "西城门")):
                        loc_txt = cc + "城内"
                    else:
                        loc_txt = cc
                elif bot.state == "运行中":
                    loc_txt = "挂机点"
                else:
                    loc_txt = "未知"
        except Exception:
            loc_txt = "—"
        # AI 介入: 今天开跑后累计数(线程启动时清零, 重启脚本也清零 —— 用户自己知道是不是今天)
        try:
            ai_n = getattr(bot, "ai_assist_count", 0) or 0
        except Exception:
            pass
        self.lb_loc.setText(loc_txt)
        # 今日 AI 介入次数: 0 次时数字压灰, 非 0 用主题的紫色强调(对齐预览的 AI 卡)
        self.lb_ai_val.setText(str(ai_n))
        self.lb_ai_val.setToolTip("今日 AI 兜底出手次数(规则失手时才介入, 弃权不计)")
        self.lb_ai_val.setStyleSheet("" if ai_n else "color:%s;" % SUBTEXT)
        # 2026-10-15 去重: 原来写「今日已触发 3 次 · 网页兜底判断」——
        # 大数字已经显示 3, 文字里再说一次「3 次」是重复。
        # 改成只解释这个数字是什么, 不再复述数值。
        self.lb_ai_desc.setText("今日 AI 兜底介入 · 规则失手时才出手")

        src = dg if dg_mode else st
        items = sorted(src.get("drops", {}).items(), key=lambda kv: (-kv[1], kv[0]))
        # 爆率实时更新: 只在挂机模式下把击杀数传下去算每件爆率, 副本数据不显示爆率
        self.render_drops(items, dg_mode, kills=(0 if dg_mode else st.get("kills", 0)))

    def _paint_kpi(self, key, txt):
        """KPI 空值弱化: 值为 0(含「—」「0/8」)时数字压灰 + 字号回退 + 关掉辉光;
        非 0 恢复高亮与辉光。

        2026-10-15 改: 主数字(kills/dgprog)与次数字(total/dgkills)辉光强度分开 ——
        主数字要「亮」, 次数字只需要一点微光。否则四个数字看起来一样重, 主次不分。"""
        lab = self.stat_w.get(key)
        if lab is None:
            return
        lab.setText(txt)
        t = (txt or "").strip()
        m = re.match(r"(\d+)", t)
        zero = t in ("", "—") or (bool(m) and int(m.group(1)) == 0)
        # 用属性切换样式, 避免 setStyleSheet 全量解析
        lab.setProperty("zero", "true" if zero else "false")
        lab.style().unpolish(lab)
        lab.style().polish(lab)
        glow = self.stat_glow.get(key)
        if glow:
            primary = key in ("kills", "dgprog")
            c = QColor(ACCENT if primary else SUBTEXT)
            c.setAlpha(0 if zero else (130 if primary else 45))
            glow.setColor(c)
            glow.setBlurRadius(30 if primary else 14)

    def refresh_dgrid(self, name):
        """今日副本小节: 把勾选的副本渲染成一排 chip。已打(load_done & sel)加 ✓ 并高亮,
        未打压灰; 没开副本 / 没勾选就整块收起。"""
        flow = getattr(self, "dgrid_flow", None)
        if flow is None:
            return
        while flow.count():
            it = flow.takeAt(0)
            w = it.widget() if it else None
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        cfg = self.roles.get(name, {}) if name else {}
        if not isinstance(cfg, dict):
            cfg = {}
        sel = [i for i in (cfg.get("sel") or []) if i in DUNGEON_BY_ID]
        if not name or not cfg.get("dungeon_on") or not sel:
            self.f_dgrid.setVisible(False)
            return
        done = set(load_done(name)) & set(sel)
        for did in sel:
            hit = did in done
            chip = QLabel(("✓ " if hit else "") + DUNGEON_BY_ID[did]["name"])
            chip.setObjectName("dchip")
            chip.setProperty("on", "true" if hit else "false")
            flow.addWidget(chip)
        # 2026-10-15 去重: 原来写「已打 6/8」, 与详情卡大数字 dgprog(副本进度)
        # 是同一个值(dg_stat_text 与 load_done 同源)。按「不得出现重复信息」去掉数字,
        # 已打的副本 chip 上本来就有 ✓, 一眼能数。
        self.lb_dgridsub.setText("")
        flow.update()
        self.f_dgrid.setVisible(True)

    def refresh_mission(self, name):
        """军团委任小节: 显示「军团委任」完成状态 + 今日押镖趟数, 数据取当天的记录文件。
        没选账号就整块收起。"""
        flow = getattr(self, "mission_flow", None)
        if flow is None:
            return
        while flow.count():
            it = flow.takeAt(0)
            w = it.widget() if it else None
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        if not name:
            self.f_mission.setVisible(False)
            self._bento.setRowStretch(3, 0)   # 委任卡收起 → 这一行塌掉, 不留空档
            return
        cm = commission_day(name)
        es = escort_day(name)
        c_done = bool(cm.get("done"))
        cm_chip = QLabel("军团委任：%s" % ("已完成" if c_done else "未完成"))
        cm_chip.setObjectName("mchip")
        cm_chip.setProperty("on", "true" if c_done else "false")
        flow.addWidget(cm_chip)
        # 押镖 chip: 已放弃(今天没镖旗)时明示出来, 免得 ×0 趟看着像"还没开始"
        es_txt = "押镖 ×%d 趟" % int(es.get("count", 0) or 0)
        if es.get("giveup"):
            es_txt += " · 今日已放弃"
        es_chip = QLabel(es_txt)
        es_chip.setObjectName("mchip")
        es_chip.setProperty("on", "false")
        flow.addWidget(es_chip)
        self.lb_missionsub.setText("已完成" if c_done else "未完成")
        flow.update()
        self.f_mission.setVisible(True)
        # 行3 永远按内容高度(默认 stretch 已为 0), 不再恢复 1fr 抢占空白
        self._bento.setRowStretch(3, 0)

    @staticmethod
    def _prog_ratio(txt):
        """「任务进度: 牛头怪 3/3 · 蛇妖 5/6」→ 已完成的分数占比(0-100), 算不出来给 0。"""
        nums = re.findall(r"(\d+)\s*/\s*(\d+)", txt or "")
        done = sum(min(int(a), int(b)) for a, b in nums)
        total = sum(int(b) for _, b in nums)
        return int(done * 100 / total) if total else 0

    def render_drops(self, items, dg_mode, kills=0):
        """掉落明细: 一行一件(名称在左、数量在右), 行控件只复用不重建。

        和旧版一样: 不复用池里多出来的行只 hide 不销毁 —— takeAt + deleteLater 会让
        还在显示的标签脱离父级、在桌面上闪一下独立小窗。

        kills>0 且非副本模式时, 每行附实时爆率(掉落数/挂机击杀数), 副本模式不受影响。
        """
        # 2026-10-15 去歧义: 原来写「挂机 · 共 3 件 · 已击杀 128 · 爆件率 2.3%」,
        # 但「共 3 件」是**物品种类数**, 详情大数字「掉落总数」是**含数量的总件数**,
        # 两个数并排会被当成同一个(用户要求「不得出现重复信息」, 这里更严重: 是矛盾)。
        # 改法: 明确写成「N 种」(种类), 不再说「件」。
        if dg_mode or kills <= 0:
            self.lb_dropsub.setText(("副本" if dg_mode else "挂机") + " · %d 种" % len(items))
        else:
            self.lb_dropsub.setText("挂机 · %d 种 · 爆件率 %.1f%%"
                                    % (len(items),
                                       (sum(q for _, q in items) / kills * 100.0) if kills else 0.0))
        has = bool(items)
        # 「暂无掉落」是滚动区内部的占位, 不能反过来把滚动区藏掉 ——
        # 滚动区一藏, 掉落块就没有可拉伸的子项, 拉伸权会落到标题行上,
        # 标题行被撑到几百像素高, 中间就出现一大片空白。
        self.drop_empty.setVisible(not has)
        while len(self.drop_pool) < len(items):
            self._droprow(len(self.drop_pool))
        while self.drop_box.count():
            it = self.drop_box.takeAt(0)
            w = it.widget()
            if w is not None and w is not self.drop_empty:
                w.setParent(self.drophost)
        self.drop_box.addWidget(self.drop_empty)
        for i, row in enumerate(self.drop_pool):
            if i < len(items):
                nm, q = items[i]
                row.nm.setText(nm)
                # 挂机模式附每件爆率(该物品掉落数 / 总击杀), 副本模式维持纯数量
                row.qty.setText("×%d · %.1f%%" % (q, q * 100.0 / kills)
                                if (kills > 0 and not dg_mode) else "×%d" % q)
                row.show()
                self.drop_box.addWidget(row)
            else:
                row.hide()
        self.drop_box.addStretch(1)

    def _droprow(self, i):
        """第 i 行掉落(名称 / 虚线 / 数量), 不够就补一个; 父级固定为 drophost, 永不脱离父级。"""
        while len(self.drop_pool) <= i:
            row = QFrame(self.drophost)
            row.setObjectName("droprow")
            h = QHBoxLayout(row)
            h.setContentsMargins(2, 5, 2, 5)
            h.setSpacing(8)
            nm = QLabel("")
            nm.setObjectName("dropnm")
            qty = QLabel("")
            qty.setObjectName("dropqt")
            h.addWidget(nm)
            h.addStretch(1)
            h.addWidget(qty)
            row.nm = nm
            row.qty = qty
            row.hide()
            self.drop_pool.append(row)
        return self.drop_pool[i]

    # ---------- 弹窗（统一中文按钮，避免 Qt 默认的 Yes/No/OK） ----------
    def _msg(self, title, text, ok="知道了"):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setIcon(QMessageBox.Warning)
        box.setText(text)
        box.addButton(ok, QMessageBox.AcceptRole)
        box.exec_()

    def _ask(self, title, text, yes="是", no="否"):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setIcon(QMessageBox.Question)
        box.setText(text)
        b_yes = box.addButton(yes, QMessageBox.YesRole)
        box.addButton(no, QMessageBox.NoRole)
        box.exec_()
        return box.clickedButton() is b_yes

    # ---------- [v2.10] 飞书通知 / AI 配置弹窗（参考「简易低级副本1.0」） ----------
    def on_feishu(self):
        """右上角 设置 → 飞书通知…：改 配置/飞书通知.json。

        合并写回（d = dict(cfg)）—— 2.0 还有 hourly / daily / daily_at 等字段，
        不能像低级副本那样用固定几个键把整个 json 覆盖掉。
        """
        cfg = feishu_cfg()
        dlg = QDialog(self)
        dlg.setWindowTitle("飞书通知")
        dlg.setMinimumWidth(520)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(18, 16, 18, 14)
        v.setSpacing(8)

        t = QLabel("飞书通知"); t.setObjectName("dlgtitle")
        v.addWidget(t)
        note = QLabel("webhook 留空=不发；加签 secret 没有就留空。保存后立即生效，不用重启账号。")
        note.setObjectName("dlgnote"); note.setWordWrap(True)
        v.addWidget(note)

        form = QFormLayout(); form.setSpacing(8)
        ed_hook = QLineEdit(cfg.get("webhook", ""))
        ed_secret = QLineEdit(cfg.get("secret", ""))
        cb_en = QCheckBox("启用飞书通知")
        cb_en.setChecked(bool(cfg.get("enabled", True)))
        cb_dg = QCheckBox("副本打完推送(on_dungeon)")
        cb_dg.setChecked(bool(feishu_opt("on_dungeon", True)))
        cb_al = QCheckBox("严重异常推送(on_alert)")
        cb_al.setChecked(bool(feishu_opt("on_alert", True)))
        cb_er = QCheckBox("错误日志行推送(on_error)")
        cb_er.setChecked(bool(feishu_opt("on_error", True)))
        form.addRow(QLabel("webhook"), ed_hook)
        form.addRow(QLabel("加签secret"), ed_secret)
        form.addRow(cb_en); form.addRow(cb_dg); form.addRow(cb_al); form.addRow(cb_er)
        v.addLayout(form)

        # 2.0 独有的准点汇报 / 每日晨报，原本只能手改 json，一并放进来
        h2 = QLabel("准点汇报 / 每日晨报"); h2.setObjectName("dlgnote")
        v.addWidget(h2)
        form2 = QFormLayout(); form2.setSpacing(8)
        cb_hourly = QCheckBox("准点汇报(hourly)")
        cb_hourly.setChecked(bool(feishu_opt("hourly", True)))
        sp_hm = QSpinBox(); sp_hm.setRange(0, 59); sp_hm.setSuffix(" 分")
        sp_hm.setValue(int(feishu_opt("hourly_min", 0) or 0))
        cb_daily = QCheckBox("每日晨报(daily)")
        cb_daily.setChecked(bool(feishu_opt("daily", True)))
        ed_at = QLineEdit(str(feishu_opt("daily_at", "08:00") or "08:00"))
        ed_at.setMaximumWidth(90)
        cb_advice = QCheckBox("晨报让AI写建议(daily_advice)")
        cb_advice.setChecked(bool(feishu_opt("daily_advice", True)))
        form2.addRow(cb_hourly, sp_hm)
        form2.addRow(cb_daily, ed_at)
        form2.addRow(cb_advice)
        v.addLayout(form2)

        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("保存")
        bb.button(QDialogButtonBox.Cancel).setText("取消")
        bb.accepted.connect(dlg.accept); bb.rejected.connect(dlg.reject)
        v.addWidget(bb)
        if dlg.exec_() != QDialog.Accepted:
            return

        at = ed_at.text().strip() or "08:00"
        try:
            datetime.strptime(at, "%H:%M")
        except Exception:
            self._msg("提示", "晨报时间要写成 HH:MM（例如 08:00），已按 08:00 保存")
            at = "08:00"
        d = dict(cfg)                      # 保留文件里其它自定义字段
        d.update({
            "webhook": ed_hook.text().strip(),
            "secret": ed_secret.text().strip(),
            "enabled": cb_en.isChecked(),
            "on_dungeon": cb_dg.isChecked(),
            "on_alert": cb_al.isChecked(),
            "on_error": cb_er.isChecked(),
            "hourly": cb_hourly.isChecked(),
            "hourly_min": sp_hm.value(),
            "daily": cb_daily.isChecked(),
            "daily_at": at,
            "daily_advice": cb_advice.isChecked(),
        })
        _json_write(os.path.join(cfg_dir(), "飞书通知.json"), d, indent=2)

    def on_ai_cfg(self):
        """右上角 设置 → AI配置…：改 配置/AI配置.json（AI 只在规则全失手时兜底用）。"""
        cfg = ai_cfg()
        dlg = QDialog(self)
        dlg.setWindowTitle("AI配置")
        dlg.setMinimumWidth(520)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(18, 16, 18, 14)
        v.setSpacing(8)

        t = QLabel("AI配置"); t.setObjectName("dlgtitle")
        v.addWidget(t)
        note = QLabel("只在规则全部失手时才调用 AI 从当前页挑链接；不填 Key 或关掉开关则完全不用。保存后立即生效。")
        note.setObjectName("dlgnote"); note.setWordWrap(True)
        v.addWidget(note)

        form = QFormLayout(); form.setSpacing(8)
        cb_on = QCheckBox("启用 AI 兜底")
        cb_on.setChecked(bool(cfg.get("on", False)))
        ed_key = QLineEdit(str(cfg.get("key", "") or ""))
        ed_base = QLineEdit(str(cfg.get("base", "") or ""))
        ed_model = QLineEdit(str(cfg.get("model", "") or ""))
        sp_timeout = QSpinBox(); sp_timeout.setRange(1, 300); sp_timeout.setSuffix(" 秒")
        try:
            sp_timeout.setValue(int(cfg.get("timeout", 8) or 8))
        except Exception:
            sp_timeout.setValue(8)
        sp_gap = QSpinBox(); sp_gap.setRange(1, 300); sp_gap.setSuffix(" 秒")
        try:
            sp_gap.setValue(int(cfg.get("gap", 8) or 8))
        except Exception:
            sp_gap.setValue(8)
        form.addRow(cb_on)
        form.addRow(QLabel("APIKey"), ed_key)
        form.addRow(QLabel("接口地址(base)"), ed_base)
        form.addRow(QLabel("模型名(model)"), ed_model)
        form.addRow(QLabel("调用超时(timeout)"), sp_timeout)
        form.addRow(QLabel("调用间隔(gap)"), sp_gap)
        v.addLayout(form)

        hint = QLabel("默认接口：智谱 GLM（OpenAI 兼容）；换成其它兼容服务时一并改 base 和 model。")
        hint.setObjectName("dlgnote"); hint.setWordWrap(True)
        v.addWidget(hint)

        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("保存")
        bb.button(QDialogButtonBox.Cancel).setText("取消")
        bb.accepted.connect(dlg.accept); bb.rejected.connect(dlg.reject)
        v.addWidget(bb)
        if dlg.exec_() != QDialog.Accepted:
            return

        _json_write(os.path.join(cfg_dir(), "AI配置.json"), {
            "on": cb_on.isChecked(),
            "key": ed_key.text().strip(),
            "base": ed_base.text().strip() or AI_DEFAULT["base"],
            "model": ed_model.text().strip() or AI_DEFAULT["model"],
            "timeout": sp_timeout.value(),
            "gap": sp_gap.value(),
        }, indent=2)

    def on_clear_done(self):
        """[v2.11] 设置 → 清空今日副本已打记录（自检用，参考「简易低级副本1.0」）。

        清掉当前账号今天的已打副本 + 今天的打本调度(last_run/tries)，这样下次启动
        （或运行中的号到打本时间后）会重新跑一遍勾选副本；真实已打的会在跑的过程中
        重新标记回来，用来验证没有打漏。

        注意必须同时清 副本调度.json：只清已打记录的话，dungeon_due() 看到
        last_run=今天且 tries 已用满，会用「今天已重试满3次」挡住，自检根本跑不起来。
        """
        name = self.cur
        if not name:
            self._msg("提示", "请先在左边点选一个账号")
            return
        if not self._ask("确认",
                         "清空「%s」今日副本已打记录？\n"
                         "到打本时间后会重新跑一遍勾选的副本；真实已打的会再标记回来。" % name,
                         yes="清空"):
            return
        clear_done(name)
        dg_state_set(name, last_run="", tries=0)
        bot = self.bots.get(name)
        if bot:
            bot.dg_run_date = ""       # 运行中立即生效，不用等重启
            bot.dg_tries = 0
            bot.dg_retry_at = 0
        self.on_bot_log(name, "已清空今日副本已打记录，下轮到打本时间后会重新打一遍")
        if self.cur == name:
            self.refresh_detail()      # 内部会顺带 render_sub()

    # ---------- 副本设置弹窗 ----------
    def on_select_dungeons(self):
        """挑这个号要打哪些副本（按 批1/批2 分组）。"""
        name = self.cur
        if not name:
            self._msg("提示", "请先在左边点选一个账号")
            return
        cfg = self.roles.get(name, {})
        cur = set(cfg.get("sel", []) or [])
        dlg = QDialog(self)
        dlg.setWindowTitle("选择要打的副本 · %s" % name)
        dlg.setMinimumWidth(380)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(18, 16, 18, 14)
        v.setSpacing(7)

        t = QLabel("「%s」每天要打的副本（共 %d 个可选）" % (name, len(DUNGEONS)))
        t.setObjectName("dlgtitle")
        v.addWidget(t)

        boxes = {}
        for batch in BATCH_ORDER:
            g = QLabel(batch)
            g.setObjectName("dlgnote")
            v.addWidget(g)
            for d in DUNGEONS:
                if d["batch"] != batch:
                    continue
                cb = QCheckBox("%s（%s · %s）" % (d["name"], d["level"], d["city"]))
                cb.setChecked(d["id"] in cur)
                v.addWidget(cb)
                boxes[d["id"]] = cb

        note = QLabel("已打记录按角色名分开存，同一天不会重复打；跨过0点算新的一天，会自动再打一轮。")
        note.setObjectName("dlgnote")
        note.setWordWrap(True)
        v.addWidget(note)

        row = QHBoxLayout()
        b_all = QPushButton("全选")
        b_none = QPushButton("全不选")
        for b in (b_all, b_none):
            b.setObjectName("mini2")
            row.addWidget(b)
        b_all.clicked.connect(lambda: [cb.setChecked(True) for cb in boxes.values()])
        b_none.clicked.connect(lambda: [cb.setChecked(False) for cb in boxes.values()])
        row.addStretch(1)
        v.addLayout(row)

        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("保存")
        bb.button(QDialogButtonBox.Cancel).setText("取消")
        bb.accepted.connect(dlg.accept)
        bb.rejected.connect(dlg.reject)
        v.addWidget(bb)

        if dlg.exec_() != QDialog.Accepted:
            return
        cfg["sel"] = [d["id"] for d in DUNGEONS if boxes[d["id"]].isChecked()]
        self.save_cfg()
        bot = self.bots.get(name)
        if bot and bot.running:
            bot.dungeons = list(cfg["sel"])
        self.render_sel_btn()
        self.render_sub()
        if self.cur == name:
            self.refresh_detail()

    def on_dg_params(self):
        """副本参数（按账号分开存，改完运行中的这个号立即生效）。"""
        name = self.cur
        if not name:
            self._msg("提示", "请先在左边点选一个账号，再改它的副本参数")
            return
        cfg = self.roles.get(name, {})
        cur_p = role_dgc(cfg)
        fields = (
            ("low_hp", "回血线（血量低于就等回血，0=不看）", 0, 100000000, 1000, " 血"),
            ("blood_low_delay", "血量低延时", 0, 60000, 500, " ms"),
            ("low_tili", "体力宝低线（≤就补，0=不补）", 0, 100000000, 10000, ""),
            ("step_delay", "副本内打怪间隔（副本外强制≥500ms）", 0, 5000, 10, " ms"),
            ("fight_delay", "点一次攻击后的等待", 0, 5000, 10, " ms"),
            ("buy_tilibao", "进本前体力宝目标（0=不做补给检查）", 0, 100000, 1, ""),
            ("supply_tili", "进本前体力宝补到", 0, 100000, 1, ""),
            ("supply_holy", "进本前神圣药水补到", 0, 100000, 100, ""),
            ("supply_wanyao", "把万能药补到", 0, 100000, 10, ""),
            ("max_cycles", "一个副本最多刷几轮", 1, 100000, 100, ""),
            ("max_per_monster", "单只怪最多打几次（0=不限）", 0, 100000, 100, ""),
            ("frag_need", "海底·碎片目标（每种刷到几个）", 1, 9999, 5, ""),
        )
        dlg = QDialog(self)
        dlg.setWindowTitle("副本参数 · %s" % name)
        dlg.setMinimumWidth(430)
        v = QVBoxLayout(dlg)
        v.setContentsMargins(18, 16, 18, 14)
        v.setSpacing(9)

        t = QLabel("副本参数 · %s" % name)
        t.setObjectName("dlgtitle")
        v.addWidget(t)
        note = QLabel("这一份只对「%s」生效，别的账号互不影响。默认值沿用「副本配置.json」里调好的那套。" % name)
        note.setObjectName("dlgnote")
        note.setWordWrap(True)
        v.addWidget(note)

        form = QFormLayout()
        form.setSpacing(8)
        sps = {}
        for key, label, lo, hi, step, suffix in fields:
            sp = QSpinBox()
            sp.setRange(lo, hi)
            sp.setSingleStep(step)
            if suffix:
                sp.setSuffix(suffix)
            sp.setValue(int(cur_p.get(key, DG_DEFAULTS[key])))
            sps[key] = sp
            form.addRow(QLabel(label), sp)
        v.addLayout(form)

        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.button(QDialogButtonBox.Ok).setText("保存")
        bb.button(QDialogButtonBox.Cancel).setText("取消")
        bb.accepted.connect(dlg.accept)
        bb.rejected.connect(dlg.reject)
        v.addWidget(bb)

        if dlg.exec_() != QDialog.Accepted:
            return
        for key, sp in sps.items():
            cur_p[key] = sp.value()
        cfg["dgc"] = cur_p                  # 写回这个账号自己的那份
        self.save_cfg()
        bot = self.bots.get(name)
        if bot and bot.running:
            bot.cfg = cur_p                 # 运行中的线程直接读同一份 dict, 下一轮就生效

    # ---------- 账号增删 ----------
    def on_add(self):
        url = self.ed_url.text().strip()
        if not url:
            self._msg("提示", "请先粘贴一个游戏页面URL（遇怪URL 或 角色状态页URL 都可以）")
            return
        repair = self.ed_repair.text().strip()
        # 切账号时下面这条修装URL会被自动回填成那个账号自己的URL。用户通常只换上面那条遇怪URL,
        # 忘了动下面这条 —— 新账号就会悄悄带上别人的修装URL, 结果「这个号怎么都不修装备」
        # (实测踩过: 天荒的修装URL变成了别的号的)。所以只要它和「当前选中账号的修装URL」
        # 一字不差, 就当成用户没填, 不用它去覆盖。
        cur_repair = ((self.roles.get(self.cur) or {}).get("repair_url") or "").strip()
        if repair and cur_repair and repair == cur_repair:
            repair = ""
        # 先把这次要保存的东西记住; 认出角色名后接着自动找修装URL/遇怪URL
        self._pending_url = url
        self._pending_repair = repair
        self._pending_name = ""
        self.btn_add.setEnabled(False)
        self.btn_add.setText("识别中...")
        self._ident = RoleIdentify(url)
        self._ident.done.connect(self.on_identified)
        self._ident.start()

    def on_identified(self, name, err):
        if err or not name:
            self.btn_add.setEnabled(True)
            self.btn_add.setText("识别并添加")
            self._msg("识别失败", err or "没识别到角色名")
            return
        # 角色名认出来了, 接着实机导航自动找 遇怪URL / 修装URL（约需 20~30 秒）
        self._pending_name = name
        self.btn_add.setText("识别URL中...")
        self._disc = UrlDiscover(self._pending_url)
        self._disc.done.connect(self.on_urls_discovered)
        self._disc.start()

    def on_urls_discovered(self, farm, repair, err):
        self.btn_add.setEnabled(True)
        self.btn_add.setText("识别并添加")
        name = self._pending_name
        if not name:
            return
        url = self._pending_url
        manual = self._pending_repair
        # ===== [v2.6] 遇怪URL 优先级修正 (本次唯一核心改动) =====
        # url      = 用户在「识别并添加」时亲手粘贴的遇怪URL (可反复打怪的稳定入口)
        # farm     = UrlDiscover 实机导航到花场后自动抓到的URL
        #
        # v2.5 及以前: farm = farm or url  -> 自动抓到的优先, 用户填的被覆盖。
        # 问题: 游戏改版「每只怪独立」后, UrlDiscover._grab_monster() 抓的是
        #       「你看到…请选择路口」区间里第一只怪的链接(?cmd=Ts_... 这类),
        #       它只绑定当时那一只怪, 打死一次就永久失效 ->
        #       每次挂机重进都回「野怪不存在或已消失」-> 日志疯狂刷屏、效率减半。
        #       用户以为自己填的是好URL, json 里存的却是这条自动抓的一次性死链。
        # v2.6: 反过来 -> 用户填的优先保留, 自动抓的仅在用户没填时兜底。
        #       这样手填的可反复使用URL不会静默丢失, 存进配置的才是真正能打的入口。
        farm = url or farm
        # 修装URL: 手填优先, 其次自动找到; 都没有就留空(界面显示「未保存」)
        rep = manual or repair or ""
        if name in self.roles:
            old = self.roles[name].get("repair_url", "")
            tip = "账号「%s」已存在，用新URL覆盖吗？\n\n遇怪URL：%s\n修装URL：%s" % (
                name,
                "自动重新找到了一条" if farm != url else "用你粘的那条",
                "换成手填的" if manual else ("换成自动找到的" if repair
                                             else ("保留原来的" if old else "仍然为空")))
            if not self._ask("已存在", tip, yes="是，覆盖"):
                return
            self.roles[name]["url"] = farm
            if rep:
                self.roles[name]["repair_url"] = rep
            # 间隔不动，避免覆盖该账号原有设置
        else:
            self.order.append(name)
            self.stats[name] = {"kills": 0, "drops": {}}
            self.dgstats[name] = {"kills": 0, "drops": {}}
            self.roles[name] = role_norm({
                "url": farm, "repair_url": rep,
                "gap": self.sp_gap.value(),
                "sell_every": self.sp_sell.value(),
                # 新账号的副本设置直接沿用界面上当前这套(勾选/时间/自动组队)
                "farm_on": self.cb_farm.isChecked(),
                "dungeon_on": self.cb_dg.isChecked(),
                "escort_on": self.cb_escort.isChecked(),
                "commission_on": self.cb_commission.isChecked(),
                "team_auto": self.cb_team.isChecked(),
                "dungeon_at": self.tm_dg.time().toString("HH:mm"),
                # 新账号的暂停/恢复挂机时间沿用界面当前这套(只存格式合法的)
                "pause_at": (self.ed_pause.text().strip()
                             if self._hm_parse(self.ed_pause.text()) is not None else ""),
                "resume_at": (self.ed_resume.text().strip()
                              if self._hm_parse(self.ed_resume.text()) is not None else "")})
        self.save_cfg()
        dup_r, dup_kind = self.repair_dup_owner(name)
        if dup_r:
            # URL 里的令牌就是账号身份: 撞了就是「给这个号修装, 实际修的是别人」, 自己的永远修不上
            self._msg("修装URL串号",
                      "「%s」的修装URL和「%s」的%s是同一个令牌。\n\n"
                      "URL 里的令牌就是账号身份，这样「%s」修装时操作的是「%s」的角色，"
                      "「%s」自己的装备永远修不上。\n"
                      "请登录「%s」重新抓一次修装URL再填进来。"
                      % (name, dup_r, dup_kind, name, dup_r, name, name))
        cur = self.cur
        self.rebuild_list()
        self.on_pick(cur if cur in self.order else name)

    def on_del_selected(self):
        name = self.cur
        if not name:
            self._msg("提示", "请先在左边点选一个账号")
            return
        bot = self.bots.get(name)
        if bot and bot.running:
            self._msg("提示", "「%s」正在运行，请先停止" % name)
            return
        if not self._ask("确认删除", "删除账号「%s」？删掉就没了。" % name, yes="删除"):
            return
        self.roles.pop(name, None)
        self.stats.pop(name, None)
        self.dgstats.pop(name, None)
        self.dgtext.pop(name, None)
        self.pick_text.pop(name, None)
        self.prog_text.pop(name, None)
        self.ulog.pop(name, None)
        self._ulog_seq.pop(name, None)
        self._ulog_drawn.pop(name, None)
        # 日志筛选缓冲(掉落/异常)与按 (号,筛选) 记录的绘制进度: 删号一并清掉
        self.ulog_drop.pop(name, None)
        self.ulog_err.pop(name, None)
        self._ulog_fseq.pop(name, None)
        for k in [k for k in self._ulog_drawn if isinstance(k, tuple) and k[0] == name]:
            self._ulog_drawn.pop(k, None)
        if name in self.order:
            self.order.remove(name)
        self.save_cfg()
        self.cur = None
        self.rebuild_list()
        if self.order:
            self.on_pick(self.order[0])
        else:
            self.show_empty()

    # ---------- 启停 ----------
    def url_dup_owner(self, name):
        """这个账号的遇怪URL是不是和别的账号撞了同一个身份。返回撞上的那个账号名, 没有则空串。
        URL 里的 cmd 令牌就是账号身份, 两个号填同一个令牌 = 两个线程操作同一个角色(真串号)。
        以前只比整串 URL: 「同一令牌、尾巴上多/少个参数」这种撞车是漏得过去的, 现在按 cmd 值比。"""
        cfg = self.roles.get(name) or {}
        u = (cfg.get("url") or "").strip()
        if not u:
            return ""
        t = url_token(u)
        for other, oc in self.roles.items():
            if other == name:
                continue
            ou = (oc.get("url") or "").strip()
            if not ou:
                continue
            if ou == u or url_token(ou) == t:
                return other
        return ""

    def start_bot(self, name):
        bot = self.bots.get(name)
        if bot and bot.running:
            return
        # 已点过停止、但线程还在收尾(请求超时 25 秒 / 网络退避最长 60 秒): 这时绝不能开新的,
        # 两个线程会同时操作同一个角色(串号)。界面这时按钮也是灰的, 这里再兜一道。
        if bot is not None and bot.isRunning():
            self._msg("提示", "「%s」还在收尾，等状态变成「已停止」再点开始" % name)
            return
        cfg = self.roles.get(name)
        if not cfg:
            return
        role_norm(cfg)
        dup = self.url_dup_owner(name)
        if dup:
            self._msg("遇怪URL重复",
                      "「%s」和「%s」填的是同一个遇怪URL。\n\n"
                      "URL 里的令牌就是账号身份，两个号同时跑会操作同一个角色（串号）。\n"
                      "请先把其中一个的遇怪URL改掉，再开始。" % (name, dup))
            return
        if not cfg.get("farm_on", True) and not cfg.get("dungeon_on", False) \
                and not cfg.get("escort_on", False) and not cfg.get("commission_on", False):
            self._msg("提示", "「%s」既没勾「挂机打怪」也没勾「打副本」/「押镖」/「委任刷分」，先勾一个再开始" % name)
            return
        bot = GameBot(name, cfg["url"], cfg.get("gap", 50),
                      cfg.get("repair_url", ""), cfg.get("sell_every", 0),
                      cfg.get("sell_url", ""),
                      farm_on=cfg.get("farm_on", True),
                      dungeon_on=cfg.get("dungeon_on", False),
                      dungeons=cfg.get("sel", []),
                      dungeon_at=cfg.get("dungeon_at", "00:00"),
                      team_auto=cfg.get("team_auto", True),
                      dgcfg=role_dgc(cfg),
                      escort_on=cfg.get("escort_on", False),
                      commission_on=cfg.get("commission_on", False),
                      pause_at=cfg.get("pause_at", ""),
                      resume_at=cfg.get("resume_at", ""))
        bot.sig_status.connect(self.on_status)
        bot.sig_action.connect(self.on_action)
        bot.sig_kill.connect(self.on_kill)
        bot.sig_log.connect(self.on_bot_log)
        bot.sig_dgkill.connect(self.on_dgkill)
        bot.sig_dgresult.connect(self.on_dgresult)
        bot.sig_dgstat.connect(self.on_dgstat)
        bot.sig_dgclear.connect(self.on_dgclear)
        bot.sig_pick.connect(self.on_picktext)
        bot.sig_progress.connect(self.on_progress)
        bot.sig_dgdone.connect(self.on_dgdone)
        bot.sig_pickitem.connect(self.on_pickitem)
        bot.sig_alert.connect(self.on_alert)
        bot.sig_learn_url.connect(self.on_learn_url)
        bot.sig_page.connect(self.on_page)       # 页面采集(v2.4): 成功页存档
        self.bots[name] = bot
        self._fh_user_stop = False     # 有新号开起来 → 后面真"全停了"就算异常
        self.user_stopped.discard(name)
        bot.start()
        # 开机自检: 两条URL有没有和别的号撞令牌。撞了不影响开跑(遇怪URL撞已在上面拦掉),
        # 但必须留下痕迹 —— 「这号怎么不修装备」全靠这一行才查得出来。
        for w in self.url_conflicts(name):
            bot.log("!! URL 串号: " + w)
        self.refresh_side(name)
        self.update_tip()
        if self.cur == name:
            self.refresh_detail()

    def stop_bot(self, name):
        bot = self.bots.get(name)
        if bot:
            bot.stop()
        self._fh_user_stop = True      # 手动停止, 别当成"线程崩了"报警
        self.user_stopped.add(name)
        self.refresh_side(name)
        self.update_tip()
        if self.cur == name:
            self.refresh_detail()

    def on_pause(self, name):
        bot = self.bots.get(name)
        if not bot or not bot.running:
            return
        if bot.paused:
            bot.paused = False            # 继续
        elif bot.pausing:
            bot.pausing = False           # 取消暂停请求，继续打
        else:
            bot.request_pause()           # 打完这只怪、点返回游戏后再暂停
        self.refresh_side(name)
        self.update_tip()
        if self.cur == name:
            self.refresh_detail()

    def on_all_start(self):
        if not self.order:
            self._msg("提示", "还没有账号，先识别添加一个")
            return
        for n in self.order:
            if not self.bots.get(n, None) or not self.bots[n].running:
                self.start_bot(n)
        self.refresh_all_btn()

    def on_all_stop(self):
        for n in list(self.bots.keys()):
            self.stop_bot(n)
        self.refresh_all_btn()

    # ---------- 飞书准点汇报 ----------
    # 内容(每行都能一眼看懂, 不做花哨排版):
    #   账号 X 个 · 运行 Y 个
    #   每号一行: 状态(在干什么) ｜ 本小时 N杀/M掉 ｜ 累计 N杀/M掉
    #   本小时副本: 击杀 N · 拾取 物品xM ...(本小时没打本就不显示)
    #   本小时合计 / 今日副本进度 / 异常(暂停·掉线重试·被打死·停止)
    def hour_stat(self, name):
        """本小时挂机增量 = 当前统计 - 上次汇报时的快照。
        账号中途重启过(统计归零)则直接按当前值算, 免得算出负数、也不白丢这一小时的量。"""
        cur = self.stats.get(name) or {}
        snap = self.hour_snap.get(name) or {}
        ck, sk = int(cur.get("kills", 0)), int(snap.get("kills", 0))
        dk = ck - sk if ck >= sk else ck
        cd, sd = cur.get("drops") or {}, snap.get("drops") or {}
        dd = 0
        for k, v in cd.items():
            cv, sv = int(v), int(sd.get(k, 0))
            dd += cv - sv if cv >= sv else cv
        return dk, dd

    def dg_progress_text(self, name):
        """今日副本进度: 没勾打副本的账号返回空串(汇报里就不占行)。"""
        cfg = self.roles.get(name) or {}
        sel = [i for i in (cfg.get("sel") or []) if i in DUNGEON_BY_ID]
        if not cfg.get("dungeon_on") or not sel:
            return ""
        done = [i for i in load_done(name) if i in sel]
        if len(done) >= len(sel):
            return "%s: 今日副本 %d/%d 已全部完成" % (name, len(done), len(sel))
        left = [DUNGEON_BY_ID[i]["name"] for i in sel if i not in done]
        return "%s: 今日副本 %d/%d, 还没打 %s" % (name, len(done), len(sel), "、".join(left))

    def build_daily_material(self):
        """给晨报/建议准备素材(只读, 不联网)。
        2026-10-09 方案B: 数据源改为 晨报统计.json(昨天全天 + 今天合并)。
        旧版扫 简易挂机日志.log, 但日志只留最近 1500 行(十几分钟),
        "过去24小时"实际只有十几分钟, 晨报统计全是 0。
        计数在 on_bot_log 里与日志同规则累加, 不会漏; 重启由 rep_load 恢复。"""
        now = time.time()
        yday_s = time.strftime("%Y-%m-%d", time.localtime(now - 24 * 3600))
        today_s = time.strftime("%Y-%m-%d")
        # 合并昨天+今天的计数(跨天口径 ≥24h, 比旧版只覆盖十几分钟强得多)
        try:
            with open(report_path(), "r", encoding="utf-8") as f:
                all_data = json.load(f)
            if not isinstance(all_data, dict):
                all_data = {}
        except Exception:
            all_data = {}
        per = {}          # 账号 -> {"lines": 总行数, "bad": 异常行数, "drops": 掉落条数, "dg_runs": 实际跑本次数}
        kinds = {}        # 异常类别(数字归一化成#) -> 次数
        bad_s, dg_s, drop_s = [], [], []
        for day in (yday_s, today_s):
            d = all_data.get(day)
            if not isinstance(d, dict):
                continue
            for n, p in (d.get("per") or {}).items():
                q = per.setdefault(n, {"lines": 0, "bad": 0, "drops": 0, "dg_runs": 0})
                for kk in ("lines", "bad", "drops", "dg_runs"):
                    q[kk] += int(p.get(kk, 0) or 0)
            for k2, c in (d.get("kinds") or {}).items():
                kinds[k2] = kinds.get(k2, 0) + int(c or 0)
            bad_s.extend(d.get("bad_s") or [])
            dg_s.extend(d.get("dg_s") or [])
            drop_s.extend(d.get("drop_s") or [])
        bad_s, dg_s, drop_s = bad_s[:20], dg_s[:15], drop_s[:15]
        total = sum(p["lines"] for p in per.values())
        total_drops = sum(p["drops"] for p in per.values())
        total_dg_runs = sum(p["dg_runs"] for p in per.values())
        L = ["统计区间: %s 00:00 ~ %s %s (昨天全天+今天, 每日计数汇总)" % (yday_s, today_s, time.strftime("%H:%M")),
             "日志总行数: %d" % total, "", "各账号(总行数/异常/掉落/实际跑本):"]
        for n in self.order:
            p = per.get(n) or {}
            L.append("  %s: %d 行 / 异常 %d 行 / 有掉落 %d 条 / 实际跑本 %d 次"
                     % (n, p.get("lines", 0), p.get("bad", 0),
                        p.get("drops", 0), p.get("dg_runs", 0)))
        for n, p in per.items():                   # 不在账号列表里的(比如已删除的号)也列出来, 防漏
            if n not in self.order:
                L.append("  %s(已不在列表): %d 行 / 异常 %d 行 / 有掉落 %d 条 / 实际跑本 %d 次"
                         % (n, p["lines"], p["bad"], p.get("drops", 0), p.get("dg_runs", 0)))
        L.append("")
        L.append("账号参数:")
        for n in self.order:
            c = self.roles.get(n) or {}
            L.append("  %s: 挂机%s 打本%s 押镖%s 委任%s 打本时间%s 勾选副本%d个"
                     % (n, "开" if c.get("farm_on") else "关",
                        "开" if c.get("dungeon_on") else "关",
                        "开" if c.get("escort_on") else "关",
                        "开" if c.get("commission_on") else "关",
                        c.get("dungeon_at", "00:00"), len(c.get("sel") or [])))
        if kinds:
            L.append("")
            L.append("异常类别TOP(按次数):")
            for k2, c in sorted(kinds.items(), key=lambda kv: -kv[1])[:15]:
                L.append("  %d次  %s" % (c, k2))
        if dg_s:
            L.append("")
            L.append("副本相关样本:")
            L.extend("  " + x for x in dg_s)
        if drop_s:
            L.append("")
            L.append("掉落样本:")
            L.extend("  " + x for x in drop_s)
        if bad_s:
            L.append("")
            L.append("异常样本:")
            L.extend("  " + x for x in bad_s)
        # 最末尾再塞一条硬数字汇总 —— 防 AI 脑补、方便 verify_claims 抓瞎编
        L.append("")
        L.append("24h 硬数字汇总:")
        L.append("  共 %d 行日志, %d 条有物品掉落, %d 次实际进入副本" % (total, total_drops, total_dg_runs))
        return "\n".join(L)

    def _prune_daily_files(self, keep=7):
        """晨报留档只保留最近 keep 天 —— 一天一个文件, 不清理会堆一屋子(用户不喜欢堆积)。"""
        try:
            d = base_dir()
            fs = sorted(f for f in os.listdir(d)
                        if f.startswith("每日晨报_") and f.endswith(".txt"))
            for f in fs[:-keep]:
                try:
                    os.remove(os.path.join(d, f))
                except Exception:
                    pass
        except Exception:
            pass

    def _daily_worker(self, today, material):
        """后台线程: 调 AI 生成晨报 → 写本地留档 → 发飞书。
        必须放后台 —— AI 写几百字要十几秒, 塞在 fh_tick(界面线程)里同步等会把界面冻住。
        2026-12-21: 加了失败重试 —— 生成内容缓存到 self._daily_summary_cache, 重试时
        不再重复调 AI(省十几秒)、也不重复写留档; 发送结果回填 _daily_last_ok 由主线程回收。"""
        summary = getattr(self, "_daily_summary_cache", "") or ""
        if not summary:                                        # 第一次: 生成并写留档
            if feishu_opt("daily_advice", True):
                summary = ai_ask(DAILY_PROMPT % material, timeout=40)
                if summary:
                    summary = verify_claims(summary, material)     # 防忽悠: 回查每条结论的依据
            if not summary:                                        # AI 没配/失败 → 退回纯统计, 保证每天有东西
                summary = "（AI 未启用或调用失败，以下为原始统计）\n\n" + material
            self._daily_summary_cache = summary                 # 缓存, 重试复用
            body = "【每日晨报】%s\n\n%s" % (today, summary)
            try:
                with open(os.path.join(log_dir(), "每日晨报_%s.txt" % today),
                          "w", encoding="utf-8") as f:
                    f.write(body + "\n\n---------- 原始统计(供核对) ----------\n" + material)
            except Exception:
                pass
            self._prune_daily_files()
        ok = True                                              # 飞书没配好时只写留档, 视为完成不重试
        if feishu_ready() and feishu_opt("daily", True):
            try:
                ok = feishu_send("每日晨报", summary[:3500])
            except Exception:
                ok = False
        self._daily_last_ok = ok                               # 回填结果, 主线程 tick 回收

    def build_hourly_report(self):
        """拼一条准点汇报文本。纯读界面状态, 不发网络, 方便离线预览。"""
        lines = []
        running = [n for n in self.order if (self.bots.get(n) and self.bots[n].running)]
        lines.append("账号 %d 个 · 运行 %d 个" % (len(self.order), len(running)))
        hk = hd_total = hdg_total = 0
        dg_lines, alerts = [], []
        # 2026-10-15 新增: 跨账号副本掉落累加 —— 用户要求「所有账号同类掉落物累加」。
        # 逐号收集, 循环结束后统一汇总(同一物品跨号相加)。
        all_dg_drops = {}
        for n in self.order:
            bot = self.bots.get(n)
            st = self.bot_state(n)
            k = int((self.stats.get(n) or {}).get("kills", 0))
            d = sum(((self.stats.get(n) or {}).get("drops") or {}).values())
            dk, dd = self.hour_stat(n)
            hk += dk
            hd_total += dd
            # 状态后面带上"正在干什么", 卡住时一眼能看出来
            head = st
            if st == "打副本" and bot is not None and getattr(bot, "dg", None):
                head = "打副本·%s" % bot.dg.get("name", "")
            act = self.action_text.get(n, "")
            if act and st in ("打副本", "运行中", "收尾中", "已暂停"):
                head += "(%s)" % act
            lines.append("%s  %s ｜ 本小时 %d杀/%d掉 ｜ 累计 %d杀/%d掉" % (n, head, dk, dd, k, d))
            hdg = self.hour_dg.get(n) or {}
            picks = " ".join("%sx%d" % kv for kv in hdg.get("drops", {}).items())
            if hdg.get("kills") or picks:
                hdg_total += int(hdg.get("kills", 0))
                lines.append("   本小时副本: 击杀 %d · 拾取 %s" % (int(hdg.get("kills", 0)), picks or "无"))
                # 累加进跨账号汇总(同类相加)
                for _it, _q in (hdg.get("drops") or {}).items():
                    all_dg_drops[_it] = all_dg_drops.get(_it, 0) + int(_q or 0)
            p = self.dg_progress_text(n)
            if p:
                dg_lines.append(p)
            bad = []
            if bot is not None and bot.running:
                if getattr(bot, "pausing", False):
                    bad.append("收尾中(暂停待生效)")
                elif getattr(bot, "paused", False):
                    bad.append("已暂停")
                if getattr(bot, "net_fails", 0):
                    bad.append("掉线重试%d次" % bot.net_fails)
                if getattr(bot, "deaths", 0):
                    bad.append("被打死%d次" % bot.deaths)
            elif st == "已停止" and (dk or dd) and n not in self.user_stopped:
                # 本来在干活、现在停了, 而且不是用户自己点的 → 多半是线程挂了, 值得提醒
                bad.append("本小时还在干活, 现在已停止")
            if bad:
                alerts.append("%s: %s" % (n, "、".join(bad)))
        lines.append("")
        lines.append("本小时合计: 击杀 %d · 掉落 %d · 副本击杀 %d" % (hk, hd_total, hdg_total))
        # 2026-10-15 新增: 所有账号副本掉落汇总(同类累加, 每行一件)。
        # 用户要求: 「飞书现在是否有所有账号副本的掉落物总结？如果没有就加上,
        # 注意所有账号同类掉落物累加。」—— 逐号明细在上面, 这里是跨号合计。
        if all_dg_drops:
            lines.append("")
            lines.append("本小时副本掉落汇总(全部账号):")
            _sorted = sorted(all_dg_drops.items(), key=lambda kv: (-kv[1], kv[0]))
            for _it, _q in _sorted:
                lines.append("  · %s × %d" % (_it, _q))
        if dg_lines:
            lines.append("")
            lines.append("今日副本:")
            lines.extend("  " + x for x in dg_lines)
        lines.append("")
        lines.append("异常: " + ("；".join(alerts) if alerts else "无"))
        # 写盘失败是静默发生的(只记 crash.log), 准点汇报里给个计数, 0 次就不显示
        if _JSON_WRITE_FAILS:
            lines.append("今日写盘失败 %d 次(详见日志目录 crash.log)" % _JSON_WRITE_FAILS)
        return "\n".join(lines)

    def fh_tick(self):
        """20秒一次的巡检: 到点就准点汇报, 顺便盯着"是不是全停了"。任何异常都不影响挂机。"""
        try:
            self.fh_check_hourly()
        except Exception:
            pass
        try:
            self.fh_hourly_result()   # 回收准点汇报发送结果: 成功才占坑, 失败下个 tick 重试
        except Exception:
            pass
        try:
            self.fh_check_all_stop()
        except Exception:
            pass
        try:
            self.daily_reset_tick()
        except Exception:
            pass
        try:
            # 今日副本掉落累加跟着一起落盘(重启不丢当天已打到的掉落)。
            # 只在「rep_day 确实是今天」时才写 —— 跨天那一刻 daily_reset_tick 刚把
            # day_dg 清空, 若 rep_day 还是昨天, 这里会把昨日数据覆盖成空(2026-10-15 修)。
            if self.rep_day == time.strftime("%Y-%m-%d"):
                self.rep_data["dg_drops"] = self.day_dg
                rep_flush(self.rep_day, self.rep_data)   # 晨报计数落盘(文件几 KB, 20秒一次无压力)
        except Exception:
            pass
        try:
            self.fh_check_daily()
        except Exception:
            pass
        try:
            self.fh_daily_result()   # 回收晨报发送结果: 成功才占坑, 失败下个 tick 重试
        except Exception:
            pass
        try:
            self.fh_dg_notify_tick()  # 副本汇报队列: 串行发送, 失败重试
        except Exception:
            pass
        # 顶栏「异常 N」/「距打本」跟着 20 秒巡检一起刷新
        try:
            self.refresh_head_alerts()
        except Exception:
            pass
        # ---- 日志每日 23:59 清空: 替换原 24 小时裁剪 ----
        try:
            self.fh_log_daily_roll()
        except Exception:
            pass

    def fh_log_daily_roll(self):
        """每日 23:59 清空所有账号 .log 文件, 从 23:59 起记录次日日志直到次日 23:59。
        用日期 key 保证一天只清一次; fh_tick 约 20 秒一次, 23:59 这一分钟会触发多次。
        清空必须持 log_lock, 与 _flush 写盘互斥, 防止竞争。"""
        now = time.localtime()
        # 只在 23:59 触发
        if now.tm_hour != 23 or now.tm_min != 59:
            return
        today_key = (now.tm_year, now.tm_mon, now.tm_mday)
        # 实例属性: 今日是否已执行过清空
        if hasattr(self, '_log_roll_day') and self._log_roll_day == today_key:
            return
        try:
            _ld = log_dir()
            if not os.path.isdir(_ld):
                self._log_roll_day = today_key
                return
            with self.log_lock:
                for _fn in os.listdir(_ld):
                    if not _fn.endswith(".log"):
                        continue
                    # 排除 crash.log 和旧的简易挂机日志.log
                    if _fn in ("crash.log", "简易挂机日志.log"):
                        continue
                    fp = os.path.join(_ld, _fn)
                    try:
                        # truncate: 以 "w" 模式打开立即关闭, 清空文件内容
                        with open(fp, "w", encoding="utf-8") as _f:
                            pass
                        # 重置该文件的行数计数
                        self._log_file_counts[fp] = 0
                    except Exception:
                        pass
                self._log_roll_day = today_key
        except Exception:
            pass

    def fh_log_roll_on_start(self):
        """启动时跨天补清: 若日志文件最后一行日期不是今天, 则截断该文件。
        用于处理脚本 23:59 未运行、次日才启动的场景 —— 启动时补清旧日志,
        保证新日志从本次启动开始记; 当天 23:59 的正常清空仍由 fh_log_daily_roll 负责。
        不设置 self._log_roll_day, 保证当天 23:59 仍正常触发清空。"""
        try:
            _ld = log_dir()
            if not os.path.isdir(_ld):
                return
            _today = time.strftime("%Y-%m-%d")
            with self.log_lock:
                for _fn in os.listdir(_ld):
                    if not _fn.endswith(".log"):
                        continue
                    # 排除 crash.log 和旧的简易挂机日志.log
                    if _fn in ("crash.log", "简易挂机日志.log"):
                        continue
                    fp = os.path.join(_ld, _fn)
                    try:
                        # 读取文件最后一行(日志只追加, 最后一行即最近一条)
                        _last_line = ""
                        with open(fp, "r", encoding="utf-8", errors="ignore") as _f:
                            # 用 seek 优化: 从文件尾部倒着读, 找到最后一个换行
                            _f.seek(0, os.SEEK_END)
                            _size = _f.tell()
                            if _size == 0:
                                continue  # 空文件, 不动
                            _chunk_size = min(_size, 8192)
                            _pos = _size
                            _buffer = ""
                            while _pos > 0:
                                _read_size = min(_chunk_size, _pos)
                                _pos -= _read_size
                                _f.seek(_pos, os.SEEK_SET)
                                _buffer = _f.read(_read_size) + _buffer
                                if "\n" in _buffer and len(_buffer) > 256:
                                    break
                            # 取最后一行
                            if "\n" in _buffer:
                                _last_line = _buffer.rpartition("\n")[2].strip()
                            else:
                                _last_line = _buffer.strip()
                        # 匹配日志时间戳
                        _m = _LOG_LINE_RE.match(_last_line)
                        if not _m:
                            continue  # 无时间戳或解析失败, 不动(保守)
                        _line_date = _m.group(1)[:10]  # "YYYY-MM-DD"
                        if _line_date == _today:
                            continue  # 今天的日志, 不动
                        # 日期不是今天 -> 截断文件
                        with open(fp, "w", encoding="utf-8") as _f:
                            pass
                        self._log_file_counts[fp] = 0
                    except Exception:
                        pass
        except Exception:
            pass

    def daily_reset_tick(self):
        """跨天(每天0点)把每个号的「击杀」和「掉落总数」清零 —— 统计按当天算。
        用日期字符串判断, 一天只清一次; 脚本整夜不关也能自动清。
        必须排在 fh_check_hourly 后面: 0点那一趟先把上一小时的准点汇报发出去, 再清零。"""
        today = time.strftime("%Y-%m-%d")
        if today == self.stat_date:
            return
        # 先把「刚过去的那一天」的击杀/掉落归档进收益统计(用的是旧日期), 再清零
        try:
            record_income(self.stat_date, self.stats, self.order)
        except Exception:
            pass
        self.stat_date = today
        for n in self.order:
            st = self.stats.setdefault(n, {"kills": 0, "drops": {}})
            st["kills"] = 0
            st["exp"] = 0              # 经验也按当天算
            st["drops"] = {}           # 掉落明细和「掉落总数」是同一份数据, 一起清
            # 本小时增量的基准也跟着归零, 否则清零后算出来是负数
            snap = self.hour_snap.setdefault(n, {"kills": 0, "drops": {}})
            snap["kills"] = 0
            snap["drops"] = {}
            self.day_dg.pop(n, None)   # 今日副本掉落也按当天算(旧数据已随 rep_data 归档)
            self.on_bot_log(n, "每日0点 击杀数/掉落总数已清零")
        # 【关键】晨报计数也要一起切到今天。
        # 不切的话: rep_day 还是昨天 → 下面 fh_tick 会拿「已清空的 day_dg」覆盖写回昨天,
        # 而晨报要读「昨日+今日」两天 → 昨日那一半的副本掉落就被抹成空了(2026-10-15 实测复现)。
        # on_bot_log 里虽也有跨天切换, 但那只在「有新日志来」时才触发;
        # 0 点后如果几分钟内没有任何日志, 就没人切 → 必须在这里显式切。
        self.rep_day = today
        self.rep_data = rep_empty()
        self.dg_ok = 0                 # 副本成功率也按当天算
        self.dg_fail = 0
        self.refresh_side_all()
        self.update_tip()
        if self.cur:
            self.refresh_detail()

    def fh_check_hourly(self):
        if not feishu_ready() or not feishu_opt("hourly", True):
            return
        lt = time.localtime()
        key = time.strftime("%Y-%m-%d %H", lt)
        if key == self.hour_key:
            return                     # 本小时已成功发出, 不重复
        if lt.tm_min < int(feishu_opt("hourly_min", 0) or 0):
            return                     # 还没到本小时的汇报分钟(默认0=整点)
        if self.hour_sending:
            return                     # 后台正在发(最长8秒), 等结果, 别重复发
        # 后台线程只回填一个布尔结果, 状态变更全在界面线程这个 tick 里做, 避免跨线程改状态。
        # 只在真正发出时才记 self.hour_key（见下方回调）—— 失败则下个 tick 自动重试同一小时。
        report = self.build_hourly_report()
        if self.hour_send_fail:
            report += "\n\n(提示: 本小时准点汇报前 %d 次发送失败, 已自动重试)" % self.hour_send_fail
        self.hour_sending = True
        self._hour_pending_key = key

        def _on_result(ok):
            # 运行在后台线程, 只置结果标志; 真正推进 hour_key 由下一个 tick 完成。
            self._hour_last_ok = ok

        self._hour_last_ok = None
        feishu_send_async("准点汇报", report, on_result=_on_result)

    def fh_hourly_result(self):
        """由 fh_tick 在 fh_check_hourly 之后调用: 回收后台发送结果, 成功才占坑/重置基准。"""
        if not self.hour_sending:
            return
        ok = getattr(self, "_hour_last_ok", None)
        if ok is None:
            return                     # 还没发完, 继续等下一个 tick
        self.hour_sending = False
        if ok:
            # 用"发送那条汇报时"的小时占坑, 而不是回收时刻——避免 59分发送、跨小时后回收时
            # 把下一小时的汇报 Key 占掉。
            self.hour_key = self._hour_pending_key or time.strftime("%Y-%m-%d %H")
            self.hour_send_fail = 0
            # 汇报完把基准重置 → 下一小时算出来的才是"这一小时"的增量
            self.hour_snap = {n: {"kills": (self.stats.get(n) or {}).get("kills", 0),
                                  "drops": dict((self.stats.get(n) or {}).get("drops") or {})}
                              for n in self.order}
            self.hour_dg = {}
        else:
            self.hour_send_fail += 1   # 失败不占 hour_key, 下个 tick 会重发同一小时

    def fh_check_daily(self):
        """每天到点(默认 08:00, 见 飞书通知.json 的 daily_at)发一次晨报。
        界面线程只做「拼素材」这件快事, 调 AI + 发送甩给后台线程, 绝不卡界面。任何异常都不影响挂机。
        2026-12-21: 改成「成功才占坑」—— 后台生成+发送期间用 daily_sending 拦住重复启动,
        成功后才写 daily_key; 失败则下个 tick 重试(复用缓存内容, 不重复调 AI)。"""
        if not feishu_opt("daily", True):
            return
        lt = time.localtime()
        today = time.strftime("%Y-%m-%d", lt)
        if today == self.daily_key:
            return                          # 今天已成功发出
        if self.daily_sending:
            return                          # 后台正在生成(AI 十几秒)或发送, 别重复起 worker
        at = str(feishu_opt("daily_at", "08:00") or "08:00")
        try:
            hh, mm = (int(x) for x in at.split(":")[:2])
        except Exception:
            hh, mm = 8, 0
        if (lt.tm_hour, lt.tm_min) < (hh, mm):
            return                          # 还没到今天的发送时间
        self.daily_sending = True
        self._daily_pending_day = today
        self._daily_last_ok = None
        material = self.build_daily_material()
        threading.Thread(target=self._daily_worker, args=(today, material),
                         daemon=True).start()

    def fh_daily_result(self):
        """由 fh_tick 调用: 回收晨报后台发送结果, 成功才占坑/清缓存, 失败下个 tick 重试。"""
        if not self.daily_sending:
            return
        ok = getattr(self, "_daily_last_ok", None)
        if ok is None:
            return                          # 后台还在生成/发送
        self.daily_sending = False
        if ok:
            # 用发起那天的日期占坑, 避免 08:00 生成到 09:00 才回收时误吞下一天。
            self.daily_key = self._daily_pending_day or time.strftime("%Y-%m-%d")
            self.daily_send_fail = 0
            self._daily_summary_cache = ""   # 发成功, 清缓存, 留待明天重新生成
        else:
            self.daily_send_fail += 1        # 失败不占坑, 下个 tick 重试同一天(复用缓存)

    def fh_check_all_stop(self):
        """本来有号在跑, 忽然一个都不跑了 → 多半是线程崩了, 立刻推一条。
        用户自己点「停止/全部停止」不算(那种情况 _fh_user_stop 是 True)。"""
        if any(b.running for b in self.bots.values()):
            self._fh_was_run = True
            self._fh_alerted_stop = False
            return
        if self._fh_was_run and not self._fh_alerted_stop and not self._fh_user_stop:
            self._fh_alerted_stop = True
            if feishu_ready() and feishu_opt("on_alert", True):
                feishu_send_async("全部账号已停止",
                                  "界面上已经没有账号在运行了(不是手动停止), 可能是线程崩了。\n\n"
                                  + self.build_hourly_report())
        self._fh_was_run = False

    # ---------- 线程回调 ----------
    def on_status(self, name, text):
        self.state_text[name] = text
        self.refresh_side(name)
        self.update_tip()
        if self.cur == name:
            self.refresh_detail()

    def on_action(self, name, text):
        r = self.rows.get(name)
        # 正常攻击不刷屏，只把异常类动作显示出来
        if text.startswith("攻击中") or text in ("进遇怪URL", "等待下一轮", "已暂停"):
            self.action_text[name] = ""
            if r:
                r.set_extra("")
        else:
            self.action_text[name] = text
            if r:
                r.set_extra(text)
        if self.cur == name:
            self.render_sub(text)

    def on_bot_log(self, name, text):
        """日志写本地文件(带时间戳和账号名), 同时按账号各攒一份给右侧日志卡用。
        阶段过滤: 副本/委任/押镖全写; 普通挂机只写异常行(复用 ERROR_LOG_MARKS)。
        每日 23:59 统一清空, 不再按行数/24小时裁剪。"""
        now = datetime.now()
        line = "[%s][%s] %s\n" % (now.strftime("%Y-%m-%d %H:%M:%S"), name, text)
        # ---- 阶段过滤: 判断该账号当前所处阶段, 决定是否写盘 ----
        # 2026-10-15 用户要求: 「除了普通挂机不写入账号日志里面, 只写副本+押镖+军团委任,
        # 不然日志文件太大拷贝到本地会很久」。实测发现真正的大头不是阶段问题 ——
        # 日志里 40.5% 是「点击轨迹行」([攻击] 攻击 x 1 / [返回] 返回游戏 等),
        # 其中 [攻击] 和 [返回] 两类就占 37.6%(各 9940 行)。这类行每次点击都记,
        # 排查价值极低(要打了几下看汇总行「攻击 x 12」就够), 所以整体不写盘。
        write_to_file = True  # 默认写盘
        try:
            bot = self.bots.get(name)
            # 点击轨迹行: 形如「[攻击] 攻击 x 1」「[返回] 返回游戏」。这类一律不写盘,
            # 但两种例外必须保留:
            #   ① 含异常词的轨迹行(如「未找到『XX』」) —— 是问题线索
            #   ② 含决策依据的轨迹行(如「页面上有5处『北城门』, 按『圣乔治』就近挑」)
            is_trace = bool(_CLICK_TRACE_RE.match(text or ""))
            has_err = any(k in (text or "") for k in ERROR_LOG_MARKS)
            keep_trace = any(k in (text or "") for k in _TRACE_KEEP_MARKS)
            if is_trace and not has_err and not keep_trace:
                write_to_file = False
            elif bot is not None:
                in_dungeon = getattr(bot, "dg_phase", False)
                in_escort = getattr(bot, "escort_phase", False)
                in_commission = getattr(bot, "commission_phase", False)
                # 副本/委任/押镖阶段: 全写(轨迹行已在上面排除)
                if in_dungeon or in_escort or in_commission:
                    write_to_file = True
                else:
                    # 普通挂机阶段: 异常行 或 关键轨迹行 → 写盘
                    write_to_file = has_err or any(k in (text or "") for k in KEY_TRACE_MARKS)
        except Exception:
            # 判断失败时保守写入, 避免漏日志
            write_to_file = True
        # 日志写盘改为异步: 放入队列(账号名, 行)元组, 后台线程批量写入, 不阻塞 UI
        if write_to_file:
            self._log_queue.put((name, line))
        # ---- 晨报每日计数(方案B): 纯内存累加, 与日志文件同源同规则, fh_tick 每20秒落盘 ----
        with self.log_lock:
            try:
                d = now.strftime("%Y-%m-%d")
                if d != self.rep_day:              # 跨天: 切到新一天的空表重新累计
                    self.rep_day = d
                    self.rep_data = rep_empty()
                p = self.rep_data["per"].setdefault(
                    name, {"lines": 0, "bad": 0, "drops": 0, "dg_runs": 0})
                p["lines"] += 1
                tag = "%s [%s] %s" % (now.strftime("%m-%d %H:%M"), name, text)
                if any(k in (text or "") for k in ERROR_LOG_MARKS):
                    p["bad"] += 1
                    k2 = re.sub(r"\d+", "#", text)     # 归一化: 「掉线重试3次」「23次」算同一类
                    self.rep_data["kinds"][k2] = self.rep_data["kinds"].get(k2, 0) + 1
                    if len(self.rep_data["bad_s"]) < 20:
                        self.rep_data["bad_s"].append(tag)
                if "副本" in text and len(self.rep_data["dg_s"]) < 15:
                    self.rep_data["dg_s"].append(tag)
                if "掉落:" in text:
                    if "无掉落" not in text:
                        p["drops"] += 1
                    if len(self.rep_data["drop_s"]) < 15:
                        self.rep_data["drop_s"].append(tag)
                # 实际跑本统计: 只要出现「前往XX门口」或「已进入副本」就算一次本
                if ("已进入副本" in text) or ("前往" in text and "门口" in text):
                    p["dg_runs"] += 1
            except Exception:
                pass
        # 界面日志(单号单看): 每个号各攒各的, 只有当前选中的号才刷到右侧卡片上。
        # 不带账号名 —— 卡片本身显示的就是这个号, 省下的宽度能多放几个字。
        html = '<div><span style="color:%s">%s</span> %s</div>' \
               % (ULOG_TIME, now.strftime("%H:%M:%S"), ulog_html(text))
        buf = self.ulog.setdefault(name, [])
        buf.append(html)
        # 筛选缓冲(掉落/异常): 同一行HTML各存一份, 切筛选时换数据源渲染(见 _log_source)。
        # 掉落口径: 挂机击杀行有「掉落:」且非「无掉落」; 副本掉落是地上捡的, 走拾取流程,
        #           原文只有「拾取掉落[...]」「拾取汇总」, 没有「掉落:」—— 这两类也算掉落(v2.3)。
        # 异常口径: 命中 ERROR_LOG_MARKS(与飞书推送同款)。
        if (("掉落:" in text and "无掉落" not in text)
                or "拾取掉落" in text or "拾取汇总" in text):
            db = self.ulog_drop.setdefault(name, [])
            db.append(html)
            if len(db) > ULOG_KEEP:
                del db[:len(db) - ULOG_KEEP]
            fs = self._ulog_fseq.setdefault(name, {})
            fs["drop"] = fs.get("drop", 0) + 1
        if any(k in (text or "") for k in ERROR_LOG_MARKS):
            eb = self.ulog_err.setdefault(name, [])
            eb.append(html)
            if len(eb) > ULOG_KEEP:
                del eb[:len(eb) - ULOG_KEEP]
            fs = self._ulog_fseq.setdefault(name, {})
            fs["err"] = fs.get("err", 0) + 1
        self._ulog_seq[name] = self._ulog_seq.get(name, 0) + 1   # 累计行数(只增不减, 供增量渲染算新增)
        if len(buf) > ULOG_KEEP:
            del buf[:len(buf) - ULOG_KEEP]
        if name == self.cur:
            self.queue_log_view()
        # 日志里出现错误关键词 → 把该行日志原文推一条飞书(开关: on_error), 免得人不在电脑前错过报错
        if any(m in (text or "") for m in ERROR_LOG_MARKS) \
                and feishu_ready() and feishu_opt("on_error", True):
            feishu_send_async("挂机异常日志",
                              "[%s] %s\n%s" % (name, now.strftime("%Y-%m-%d %H:%M:%S"), text))

    def on_kill(self, name, monster, drops, exp=0):
        st = self.stats.setdefault(name, {"kills": 0, "drops": {}})
        st["kills"] = st.get("kills", 0) + 1
        st["exp"] = st.get("exp", 0) + int(exp or 0)     # 经验按天累加(界面算经验/时)
        for k, v in (drops or {}).items():
            st["drops"][k] = st["drops"].get(k, 0) + v
        self.refresh_side(name)
        # 顶栏汇总统计用节流刷新: 500ms 窗口内多次 kill 合并为一次
        self._schedule_tip_update()
        if self.cur == name:
            self.refresh_detail()

    # ---------- 副本回调 ----------
    def on_dgkill(self, name, dungeon, drops, exp=0):
        """副本里打死一只怪：算进「副本击杀」，和挂机击杀分开。"""
        st = self.dgstats.setdefault(name, {"kills": 0, "drops": {}})
        st["kills"] = st.get("kills", 0) + 1
        st["exp"] = st.get("exp", 0) + int(exp or 0)     # 副本经验(存档用, 不打乱挂机经验)
        for k, v in (drops or {}).items():
            st["drops"][k] = st["drops"].get(k, 0) + v
        hd = self.hour_dg.setdefault(name, {"kills": 0, "drops": {}})
        hd["kills"] = hd.get("kills", 0) + 1
        if self.cur == name:
            self.refresh_detail()

    def on_pickitem(self, name, item, qty):
        """捡起一件掉落物 → 记进本小时的副本拾取(准点汇报里用)。"""
        hd = self.hour_dg.setdefault(name, {"kills": 0, "drops": {}})
        hd["drops"][item] = hd["drops"].get(item, 0) + int(qty or 1)
        # 同时累加进「今日总量」—— 跨小时不清零, 晨报里要按天汇总所有账号的副本掉落。
        dd = self.day_dg.setdefault(name, {})
        dd[item] = int(dd.get(item, 0) or 0) + int(qty or 1)

    def on_dgdone(self, name, text):
        """一轮副本打完 → 推一条飞书(想关掉就在 飞书通知.json 里写 "on_dungeon": false)。

        2026-10-15: 推送末尾追加「所有角色副本掉落汇总」—— 用户要求
        「打完副本那里推送所有角色的副本掉落」, 且「同类掉落物累加」。
        汇总用 day_dg(今日累计, 跨小时/跨汇报都不清零, 只有跨天才清),
        所以这一条里能看到每个号今天一共打了什么, 而不只是刚打完这一轮。"""
        if feishu_ready() and feishu_opt("on_dungeon", True):
            body = "%s\n%s" % (name, text)
            all_dg = {}
            for n, dd in self.day_dg.items():
                for it, q in (dd or {}).items():
                    all_dg[it] = int(all_dg.get(it, 0) or 0) + int(q or 0)
            if all_dg:
                lines = ["", "── 所有角色副本掉落汇总(今日, 同类累加) ──"]
                for it, q in sorted(all_dg.items(), key=lambda kv: (-kv[1], kv[0])):
                    lines.append("· %s × %d" % (it, q))
                body += "\n" + "\n".join(lines)
            # 2026-12-21: 入队而不是直接发 —— 失败可重试; 串行发送避开 3 秒节流。
            # on_dgdone 由 Qt 信号在主线程执行, 这里动队列没有跨线程竞态。
            if len(self.dg_notify_queue) >= 30:   # 飞书长时间不通时别无限堆积, 丢最老的一条
                self.dg_notify_queue.pop(0)
            self.dg_notify_queue.append({"title": "副本一轮打完", "msg": body, "fail": 0})

    def fh_dg_notify_tick(self):
        """由 fh_tick 调用: 串行发送副本汇报队列; 成功出队, 失败下轮重试。
        先回收上一次结果, 再决定要不要发下一条 —— 全程在界面线程, 后台只回填 bool。"""
        # ① 回收后台发送结果
        if self.dg_notify_sending:
            ok = getattr(self, "_dg_notify_last_ok", None)
            if ok is None:
                return                          # 还在发(最长8秒), 这一轮不动
            self.dg_notify_sending = False
            if ok:
                if self.dg_notify_queue:
                    self.dg_notify_queue.pop(0)  # 成功: 出队
            else:
                if self.dg_notify_queue:
                    self.dg_notify_queue[0]["fail"] += 1
            return                              # 一轮只推进一条, 天然错开 3 秒节流
        # ② 没有在发且队列非空 → 发队首
        if not self.dg_notify_queue:
            return
        if not feishu_ready() or not feishu_opt("on_dungeon", True):
            return
        item = self.dg_notify_queue[0]
        if item["fail"] >= 30:                  # 失败 30 次(约10分钟)仍发不出, 放弃这条
            self.dg_notify_queue.pop(0)
            return
        msg = item["msg"]
        if item["fail"]:
            msg += "\n\n(提示: 本条副本汇报前 %d 次发送失败, 已自动重试)" % item["fail"]
        self.dg_notify_sending = True
        self._dg_notify_last_ok = None

        def _on_result(ok):
            self._dg_notify_last_ok = ok        # 后台线程只置结果

        feishu_send_async(item["title"], msg, on_result=_on_result)

    def on_alert(self, name, text):
        """账号报上来的严重异常(连续掉线重试等) → 即时推飞书(开关: on_alert)。"""
        if feishu_ready() and feishu_opt("on_alert", True):
            feishu_send_async("挂机异常", "%s\n%s" % (name, text))

    def on_learn_url(self, name, key, url):
        """子线程学到可长期复用的场景URL(如卖装页) → 写进该账号配置并落盘。"""
        cfg = self.roles.get(name)
        if not cfg or not url or cfg.get(key) == url:
            return
        cfg[key] = url
        self._save_cfg_soon()

    # ---------- 页面采集(v2.4) ----------
    def on_page(self, name, url, html):
        """页面采集: 各号 fetch 到的成功页存档到「数据\页面采集\」。
        归一化(参数排序)去重 —— 同一页面只存第一次; 供研究游戏直达URL的参数规律。
        在界面线程执行(信号队列), 天然串行, 不用加锁。任何异常静默, 绝不影响挂机。"""
        try:
            from urllib.parse import urlparse, parse_qsl, urlencode
            import hashlib as _hl
            u = urlparse(url or "")
            q = sorted(parse_qsl(u.query, keep_blank_values=True))
            norm = u.path + ("?" + urlencode(q) if q else "")
            h = _hl.md5(norm.encode("utf-8")).hexdigest()[:16]
            if h in self._cap_seen:
                return
            self._cap_seen[h] = True
            cap_dir = os.path.join(data_dir(), "页面采集")
            pg_dir = os.path.join(cap_dir, "页")
            os.makedirs(pg_dir, exist_ok=True)
            with open(os.path.join(pg_dir, h + ".html"), "w", encoding="utf-8") as f:
                f.write(html or "")
            with open(os.path.join(cap_dir, "索引_脚本.jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "t": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "acct": name, "url": url, "norm": norm,
                    "file": h + ".html", "len": len(html or "")},
                    ensure_ascii=False) + "\n")
            # 页面采集上限检查: 每新增100个文件检查一次, 超上限时按mtime清理
            self._cap_since_trim += 1
            if self._cap_since_trim >= 100:
                self._cap_since_trim = 0
                try:
                    html_files = []
                    for fn in os.listdir(pg_dir):
                        if fn.endswith(".html"):
                            fp = os.path.join(pg_dir, fn)
                            html_files.append((os.path.getmtime(fp), fp))
                    if len(html_files) > CAPTURE_MAX_FILES:
                        html_files.sort()  # 按mtime从旧到新
                        to_delete = len(html_files) - 1800
                        for _, fp in html_files[:to_delete]:
                            try:
                                os.remove(fp)
                            except Exception:
                                pass
                except Exception:
                    pass
        except Exception:
            pass

    def on_dgstat(self, name, text):
        self.dgtext[name] = text
        self.refresh_side(name)
        if self.cur == name:
            self.refresh_detail()

    def on_dgresult(self, name, ok):
        """某个副本这轮打成了没 → 累计今日副本成功/失败数(收益弹窗算成功率)。"""
        if ok:
            self.dg_ok += 1
        else:
            self.dg_fail += 1

    def on_dgclear(self, name):
        """一轮副本打完 → 副本击杀/掉落清零（不混进挂机统计），进度重新读。"""
        self.dgstats[name] = {"kills": 0, "drops": {}}
        self.pick_text[name] = ""
        self.prog_text[name] = ""
        if self.cur == name:
            self.refresh_detail()

    def on_picktext(self, name, text):
        self.pick_text[name] = "拾取: " + text if text and not text.startswith("拾取") else text
        if self.cur == name:
            self.refresh_detail()

    def on_progress(self, name, text):
        # 卡片里已有「任务进度」标题, 这里只存正文, 不再加前缀(否则标题会重复一遍)
        self.prog_text[name] = text or ""
        if self.cur == name:
            self.refresh_detail()

    def closeEvent(self, e):
        for n in list(self.bots.keys()):
            self.stop_bot(n)
        # 关窗时必须等所有账号线程真正跑完再 accept: 线程可能正卡在网络退避里(单步最长
        # sleep 60秒), 旧的 wait(1500) 等不到就会把还在跑的 QThread 连线程一起销毁,
        # Windows 上直接崩掉进程, 还会被看门狗误判成「崩溃」而重启+推飞书告警。
        # 改用 QTimer 每500ms 检查线程状态, 总超时60秒, 避免 while+sleep 阻塞事件循环。
        # 添加账号时的 _ident/_disc 两个探测线程也一并等完(QThread 没退干净就销毁同样会崩)。
        self._close_deadline = time.time() + 60
        self._close_loop = QEventLoop()
        self._close_check_timer = QTimer(self)
        self._close_check_timer.setInterval(500)
        self._close_check_timer.timeout.connect(self._on_close_threads_check)
        self._close_check_timer.start()
        # 阻塞等待所有线程结束或超时
        self._close_loop.exec_()
        # 日志写盘 flush: 关闭前确保队列内日志全部写完(含最后一批)
        try:
            self._log_writer.stop()
        except Exception:
            pass
        self.save_cfg()
        e.accept()

    def _on_close_threads_check(self):
        """closeEvent 中 QTimer 回调: 每500ms检查一次所有线程是否已结束。"""
        alive = [b for b in self.bots.values() if b.isRunning()]
        probes = [t for t in (getattr(self, "_ident", None), getattr(self, "_disc", None))
                  if t is not None and t.isRunning()]
        if not alive and not probes:
            # 所有线程已结束, 停止定时器并退出事件循环
            self._close_check_timer.stop()
            self._close_loop.quit()
        elif time.time() >= self._close_deadline:
            # 60秒还没收尾干净: 不再走正常关闭流程(accept 会销毁仍在跑的线程导致崩溃),
            # 直接整进程退出; 退出码 0 = 看门狗眼里的「正常关窗」, 不会触发重启+告警。
            self._close_check_timer.stop()
            self._close_loop.quit()
            os._exit(0)


# ---------------- 看门狗常驻: 界面进程崩溃/闪退后自动重新拉起 ----------------
# Python 未捕获异常后进程必然退出(excepthook 拦不住退出), 所以"复活"必须靠一个不受影响的父进程:
# 双击本脚本时, 不带下方参数的进程充当看门狗, 真正跑界面的是它用相同解释器拉起的子进程
# (--jygj-worker 身份)。子进程正常关窗退出码 0 → 收工不重启; 崩溃(非 0) → 记日志+告警后重拉。
WATCHDOG_FLAG = "--jygj-worker"
WATCHDOG_INTERVAL = 10      # 崩溃后重拉前等待的秒数
WATCHDOG_MAX_FAILS = 5      # 连续崩溃达到这个次数就停止重拉(防止"一启动就崩"变成无限重启)


def watchdog_parent():
    import subprocess
    fails = 0
    while True:
        try:
            proc = subprocess.Popen([sys.executable, os.path.abspath(__file__), WATCHDOG_FLAG])
        except Exception as e:
            _crash_record(type(e), e, None)
            time.sleep(WATCHDOG_INTERVAL)
            continue
        code = proc.wait()
        if code in (0, 2):      # 0=正常关窗; 2=环境性硬错误(如缺 PyQt5), 重启也没用
            return
        fails += 1
        try:
            pv = log_dir()
            with open(os.path.join(pv, "crash.log"), "a", encoding="utf-8") as f:
                f.write("\n=== " + time.strftime("%Y-%m-%d %H:%M:%S") + " ===\n")
                f.write("看门狗: 界面进程异常退出(退出码 %s), 第 %d 次\n" % (code, fails))
        except Exception:
            pass
        try:
            if feishu_opt("on_alert", True):
                feishu_send("脚本异常退出", "界面进程退出码 %s(第 %d 次), 详见同目录 crash.log" % (code, fails))
        except Exception:
            pass
        if fails >= WATCHDOG_MAX_FAILS:
            try:
                if feishu_opt("on_alert", True):
                    feishu_send("看门狗停止", "已连续崩溃 %d 次, 停止自动重启, 请人工检查" % fails)
            except Exception:
                pass
            return
        time.sleep(WATCHDOG_INTERVAL)


def main():
    if not HAS_GUI:
        print("缺少 PyQt5，无法启动界面")
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, "缺少 PyQt5，无法启动界面。请先执行: pip install PyQt5", "简易挂机 v%s" % APP_VER, 0x10)
        except Exception:
            pass
        raise SystemExit(2)     # 退出码 2: 环境性硬错误, 告诉看门狗"别重启"
    # 界面整体缩放: 必须在 QApplication 创建前设好(见文件头的 detect_ui_scale)
    global UI_SCALE
    UI_SCALE = detect_ui_scale()
    if UI_SCALE != 1.0:
        os.environ["QT_SCALE_FACTOR"] = str(UI_SCALE)
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication([])
    obs_start()                 # [v2.13] 只读观测: 只在本界面子进程启动, 看门狗父进程不写
    # 目录分类迁移: 老版本平铺在脚本根目录的配置/数据/日志文件搬进对应子目录。
    # 放在 MainWindow 之前 —— 读配置/写日志的第一笔就要用新路径。幂等, 服务器更新后
    # 首次启动自动把服务器上的旧文件归位, 不用人工搬。
    try:
        _n = migrate_flat_files()
        if _n:
            print("[启动] 目录分类迁移: 已归位 %d 个旧文件" % _n)
    except Exception:
        pass
    # 全局指定微软雅黑: Qt 默认的 Tahoma 系中文渲染发糊发旧, 是界面"不协调"的主因之一。
    # 只换字体族, 字号/字重保持系统默认; QSS 里显式写的字体(如数字的 Consolas)不受影响。
    _f = app.font()
    _f.setFamily("Microsoft YaHei")
    app.setFont(_f)
    w = MainWindow()
    w.show()
    app.exec_()


if __name__ == "__main__":
    if WATCHDOG_FLAG in sys.argv:
        main()              # 子进程: 真正跑界面
    else:
        watchdog_parent()   # 父进程: 常驻看护, 界面崩溃就自动重拉
