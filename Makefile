# ReconifyX 开发用 Makefile（POSIX 写法；Windows 上用 Git Bash / WSL 执行）
#
# 常用：make help / make test / make lint / make run

PYTHON ?= python
PORT ?= 8000

.DEFAULT_GOAL := help

.PHONY: help install install-dev test lint format tools fixtures fake-tools run build-exe build-exe-locked smoke docker-build docker-run clean

help: ## 显示本帮助
	@echo "用法：make <target>"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

install: ## 安装运行时依赖
	$(PYTHON) -m pip install -r requirements.txt

install-dev: ## 安装开发/测试依赖
	$(PYTHON) -m pip install -r requirements-dev.txt

test: ## 运行测试（全部离线，无需外网）
	$(PYTHON) -m pytest -q

tools: ## 查看外部工具适配层状态（哪些就绪 / 缺什么 / 怎么装）
	$(PYTHON) -m reconifyx tools

fixtures: ## 重新生成适配器测试 fixture（一般只在改工具输出格式时用）
	$(PYTHON) scripts/make_adapter_fixtures.py

fake-tools: ## 装一套假工具到 ./tools，用于零网络端到端联调
	$(PYTHON) scripts/fake_tools.py --install ./tools

lint: ## 静态检查：ruff + pyflakes + compileall
	$(PYTHON) -m ruff check .
	$(PYTHON) -m pyflakes app launcher.py reconifyx tests
	$(PYTHON) -m compileall -q app reconifyx tests launcher.py

format: ## 自动修复（只做导入排序与未用导入清理；规则集见 ruff.toml）
	@$(PYTHON) -m ruff --version >/dev/null 2>&1 || { echo "ruff 未安装：$(PYTHON) -m pip install ruff"; exit 1; }
	$(PYTHON) -m ruff check --fix .

run: ## 本地启动 Web 服务（默认 127.0.0.1:$(PORT)）
	$(PYTHON) -X utf8 -m uvicorn app.main:app --host 127.0.0.1 --port $(PORT)

build-exe: ## 用 PyInstaller 打包 Windows 单文件 exe（装最新 PyInstaller，快速迭代用）
	$(PYTHON) -m pip install pyinstaller
	$(PYTHON) -m PyInstaller --noconfirm --clean ReconifyX.spec

# 交付/回归用这一条:按 requirements.lock 装确定的版本,并写 dist\BUILD-INFO.txt。
# 和 build-exe 的区别只在“依赖是否锁定、是否留元数据”—— 打包配置仍是同一个 spec。
build-exe-locked: ## 可复现打包:按 requirements.lock 装依赖 + 写 dist\BUILD-INFO.txt
	pwsh -NoProfile -File scripts/build_exe.ps1 -Python $(PYTHON)

smoke: ## 对已打好的 exe 跑冒烟(打包完整性守门人;需要 pwsh)
	pwsh -NoProfile -File scripts/smoke_exe.ps1 -ExePath dist/ReconifyX.exe

docker-build: ## 构建 Docker 镜像
	docker build -t reconifyx:local .

docker-run: ## 运行镜像，并把结果目录挂到宿主 ./res
	docker run --rm -p $(PORT):8000 -v "$(CURDIR)/res:/data" reconifyx:local

clean: ## 清理构建/缓存产物（保留 res/ 里的扫描结果）
	rm -rf build dist .pytest_cache .ruff_cache
	find . -path ./.venv -prune -o -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -path ./.venv -prune -o -type f -name '*.pyc' -delete 2>/dev/null || true
