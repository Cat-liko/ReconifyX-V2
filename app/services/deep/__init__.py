"""深度情报层(1.1.9)—— 资产清单 / 主机型号 / IP 画像 / 域名注册。

为什么单独一层而不是塞进 services/
-----------------------------------
`app/services/` 里的每个模块(probe / tls / headers / audit / takeover)都对应
**一次独立的网络动作**,它们之间有严格的先后依赖。这一层不是"又一个探测动作",
而是"把已有结果并成一份可读的清单" —— 只有 inventory.py 会产出对外模型,
其余四个模块都是给它的证据供给者:

    resolve.py    主机名 → IP / CNAME        (DNS,被动)
    ip_intel.py   IP → ASN / 云厂商 / 反解 / Shodan 观测  (第三方,被动)
    whois.py      域名 → 注册商 / 到期时间    (RDAP / WHOIS,被动)
    device.py     证据 → 厂商 / 型号 / 类别   (纯 CPU,零网络)
    banner.py     端口 → 服务横幅 / SNMP 描述 (主动,会碰目标)
    inventory.py  ↑ 全部 → Inventory(资产清单)

三层代价必须能分开控制,所以配置也分成三段(见 config.py 的"深度情报"一节):
被动第三方(`DEEP_IP_INTEL_ENABLED`)、会碰目标的(`DEEP_BANNER_ENABLED`,
仍受主动探测授权闸约束)、纯 CPU 的(`device.py`,无条件跑)。

本包**不在 __init__ 里 import 子模块**:`banner.py` 会开 socket,`ip_intel.py` 会
发 HTTPS。让 `import app.services.deep` 保持零副作用,调用方就能只 import 它需要的
那一个,测试也可以单独打桩。
"""
