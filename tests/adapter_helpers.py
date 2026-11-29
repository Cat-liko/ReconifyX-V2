"""适配器测试的共享工具（不是测试文件本身）。

三条约束（来自 docs/ADAPTERS.md §15）
------------------------------------
1. **不访问外网**：所有工具输出都来自 `tests/fixtures/adapters/`。
2. **不要求外部二进制已安装**：测试不调用 `shutil.which` 的真实结果，也不用真的
   跑 subfinder。
3. **唯一的注入点**：`app.services.adapters.runner.execute` + `locate.resolve`。
   只要把这两个函数换掉，任意适配器就能在离线下"跑起来"，测试覆盖的是真实的
   `run()` 模板方法、真实的解析逻辑、真实的合并逻辑。
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.services.adapters import locate, runner

FIXTURES = Path(__file__).parent / "fixtures" / "adapters"


def fixture(tool: str, name: str) -> str:
    """读一个 fixture 的固定文本输出。"""
    return (FIXTURES / tool / name).read_text(encoding="utf-8")


def make_settings(**overrides: Any) -> Any:
    """造一个"适配层已启用"的 Settings。

    刻意用真实的 `Settings` 类而不是 SimpleNamespace：
    配置字段名写错时测试会立刻失败，而不是悄悄用默认值。
    """
    from app.core.config import Settings

    settings = Settings()
    settings.ADAPTERS_ENABLED = True
    settings.ADAPTER_ROUTE = "both"
    settings.ADAPTER_ACTIVE_ENABLED = True
    # 授权范围:适配器测试关心的是"命令怎么拼、输出怎么解",不是"这个域归谁"。
    # 用 any 把范围闸的干扰排除掉;范围闸自己有专门的测试(test_adapter_scope.py)。
    settings.ADAPTER_ACTIVE_SCOPE = "any"
    settings.ADAPTER_SAFE_MODE = False
    settings.ADAPTER_ALLOW_ROOT_ACTIVE = True
    settings.ADAPTER_DNS_MEMORY_ENABLED = False
    settings.ADAPTER_TIMEOUT_SECONDS = 5.0
    # 429 冷却默认关掉:它会把状态写进 data/ 之类的真实目录,单元测试不该留痕。
    # 冷却本身有专门的测试(tests/test_source_cooldown.py),那里显式打开并用临时目录。
    settings.PASSIVE_COOLDOWN_ENABLED = False
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def install_fake_tool(
    monkeypatch,
    output: str = "",
    *,
    version: str = "1.2.3",
    returncode: int = 0,
    timed_out: bool = False,
    truncated: bool = False,
    error: Optional[str] = None,
    stderr: str = "",
    path: str = "/opt/tools/tool",
    name: str = "",
) -> Dict[str, Any]:
    """把"工具存在 + 输出固定"两件事打桩。

    返回一个记录器，测试可以断言 argv / timeout / env_extra 是否被正确传下去 ——
    命令行的正确性是适配器最容易写错、也最难靠结果发现的部分。
    """
    recorder: Dict[str, Any] = {"calls": []}

    async def fake_resolve(tool_name, **kwargs):
        recorder["resolved"] = (tool_name, kwargs)
        return locate.ToolInfo(
            name=tool_name,
            path=path,
            version=version,
            ok=True,
            reason="ok",
        )

    async def fake_execute(argv, **kwargs):
        recorder["calls"].append({"argv": list(argv), **kwargs})
        return runner.CommandResult(
            argv=[str(a) for a in argv],
            returncode=returncode,
            stdout=output,
            stderr=stderr,
            timed_out=timed_out,
            truncated=truncated,
            error=error,
        )

    monkeypatch.setattr(locate, "resolve", fake_resolve)
    monkeypatch.setattr(runner, "execute", fake_execute)
    return recorder


def parse_only(adapter_cls, settings, output: str, target: str = "example.com"):
    """只跑解析逻辑（不碰子进程）。给"解析器本身"的单元测试用。"""
    from app.services.adapters.base import AdapterOptions

    adapter = adapter_cls(settings)
    return adapter._parse(output, target, AdapterOptions(domain=target))


def argv_of(adapter_cls, settings, target: str = "example.com", **option_kwargs) -> List[str]:
    """只看某适配器会怎么调工具（发现 CLI 契约写错的最快方式）。"""
    from app.services.adapters.base import AdapterOptions

    adapter = adapter_cls(settings)
    adapter._tool_version = option_kwargs.pop("tool_version", "5.0.0")
    options = AdapterOptions(domain=target, **option_kwargs)
    return adapter._build_argv(target, options, "/opt/tools/tool", "/tmp/workdir")


def hosts_of(observations) -> List[str]:
    return [obs.host for obs in observations]


def jsonl(rows) -> str:
    return "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n"
