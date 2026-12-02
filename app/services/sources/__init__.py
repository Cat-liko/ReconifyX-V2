"""被动数据源包 —— 一个源一个文件,import 本包即完成注册。

为什么是"显式 import 一长串",而不是 `pkgutil` 自动扫目录
------------------------------------------------------
自动发现写起来很诱人(加一个文件就生效,不会漏改清单),但它有一个只在
**打包之后**才暴露的坑:PyInstaller 把模块放进 PYZ 归档,`pkgutil.iter_modules`
在一个冻结的包里扫不到那些名字 —— 结果是源码运行时 12 个源都在,打出来的 exe
里一个源都没有(`reconifyx tools` 会诚实地显示 "被动冗余源 0/0 在用")。

这个坑是打包后跑 `tools` 时才发现的,而不是写代码时。所以改成显式 import:
静态依赖分析能看见每一行,PyInstaller 会老实把它们打进去。

代价是"新增一个源要回来加一行"。这条用一条测试守住(见
`tests/test_sources_orchestration.py::test_every_source_file_is_imported`:
目录里有 `foo.py` 却没被 import,测试立刻失败),所以它不会退化成"某个源永远不跑"
这种不报错、只让覆盖率悄悄变差的故障。

顺序:按模块名升序 import,保证注册顺序稳定 —— 输出与 diff 都依赖这一点。
"""

#: `state` 不是数据源,但它是同一个 PyInstaller 风险面的一部分(见上面那段说明):
#: 显式 import 才能保证"冷却状态"这个模块也被打进 exe。少打进去的后果是所有源
#: 永远处于"现在就能跑"的状态 —— 而且没有任何报错。
from app.services.sources import (  # noqa: F401  (import 是为了触发 @source 注册)
    anubis,
    binaryedge,
    chaos,
    hackertarget,
    otx,
    rapiddns,
    securitytrails,
    shodan,
    state,  # noqa: F401
    subdomaincenter,
    threatminer,
    urlscan,
    virustotal,
    wayback,
)
from app.services.sources.base import (
    PassiveSource,
    SourceResult,
    all_sources,
    cap_for,
    clean_host,
    clear_registry,
    describe,
    merge_ip_maps,
    parse_source_list,
    registered_names,
    select_sources,
    source,
    source_names,
)

__all__ = [
    # 源模块(注册用;名字列在这里也让 pyflakes 不再抱怨"imported but unused")
    "anubis",
    "binaryedge",
    "chaos",
    "hackertarget",
    "otx",
    "rapiddns",
    "securitytrails",
    "shodan",
    "subdomaincenter",
    "threatminer",
    "urlscan",
    "virustotal",
    "wayback",
    # 429 冷却状态(不是数据源,但必须一起打包,见上)
    "state",
    # 契约与工具函数
    "PassiveSource",
    "SourceResult",
    "all_sources",
    "cap_for",
    "clean_host",
    "clear_registry",
    "describe",
    "merge_ip_maps",
    "parse_source_list",
    "registered_names",
    "select_sources",
    "source",
    "source_names",
]
