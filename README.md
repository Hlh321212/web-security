# 安全WEB应用

西南科技大学 · 信息安全专业《安全WEB应用》课程实验与作业仓库。

## 目录结构

```
.
├── lab01/      实验一
├── lab02/      实验二
├─ lab03/      实验三
├── CleanScope/           软项课设：CleanScope 服务端、网页端、客户端与扫描引擎
│   ├── server/           FastAPI 服务端（第 6.2 节接口 1–21）
│   ├── web/             浏览器网页端（原生 HTML/JS，同源托管于 /web）
│   ├── client/           PyQt6 图形客户端（登录/任务/命中清单/副本复验）
│   └── engine/           本地扫描引擎 TDD 示例（scanner.py + 5 条攻击测试）
├── CleanScope需求规格说明书.docx
├── CleanScope概要设计说明书.docx
├── CleanScope接口测试方案与用例.docx
├── CleanScope任务创建接口测试用例_5条.docx  单接口 POST /api/tasks 的 5 条用例（1 正向/1 幂等/1 边界/2 攻击）
├── CleanScope测试用例设计.docx        35 条用例（状态迁移/终态幂等/安全攻击/查询组合边界）
├── CleanScope可判定验收标准_FR01_FR03_FR05.docx  FR-01/03/05 各一条可判定验收标准（含 SC-04）
├── CleanScope实现侧测试说明_TDD与变异测试.docx  TDD 红绿重构、五处防护缺口、变异测试判定
├── 净界CleanScope-案例课第一次课-课后作业.docx  需求评审、验收标准、接口用例
├── 净界CleanScope-冒烟清单与五站复盘.docx      冒烟六步通过标准与五站评审对照
├── CleanScope测试报告.docx           测试执行汇总与结论（52 接口自动化 + 5 引擎用例通过）
├── CleanScope测试报告.md              测试报告 Markdown 版（内容与 .docx 一致）
├── CleanScope用例表.xlsx             用例明细台账
├── 技术选型决策图.png     概要设计 1.2 节选型决策图示
├── demo-data/            演示用样本目录（身份证/手机号/银行卡/api_key）
└── README.md
```

## CleanScope 软项课设

本地敏感文件扫描与脱敏系统，设计见 `CleanScope/CleanScope概要设计说明书.docx`，
代码见 `CleanScope/server/`（FastAPI + JWT + SQLite，接口 1–21 全部实现）；
浏览器网页端见 `CleanScope/web/`（原生 HTML/JS，由服务端同源托管）；
桌面客户端见 `CleanScope/client/`（PyQt6，调用服务端任务接口完成扫描与复验）。

配套文档：
- `CleanScope需求规格说明书.docx`：FR-01～FR-08、SC-01～SC-06、状态机与权限矩阵
- `CleanScope概要设计说明书.docx`：八章设计 + 追踪矩阵（21 个接口、4 张表、6 处防护）
- `CleanScope接口测试方案与用例.docx`：接口测试分类、用例与执行记录
- `CleanScope任务创建接口测试用例_5条.docx`：单接口深挖，POST /api/tasks 的 5 条用例（正向、幂等、文件数 N+1、../ 路径穿越、目录外符号链接），附追溯矩阵与执行记录表
- `CleanScope测试用例设计.docx`：按状态机覆盖推导的 35 条可判定用例，映射 FR/SC 与接口
- `CleanScope可判定验收标准_FR01_FR03_FR05.docx`：FR-01/FR-03/FR-05 各一条可判定验收标准，其中 AC-03 为 SC-04 安全约束
- `CleanScope实现侧测试说明_TDD与变异测试.docx`：TDD 顺序、五处防护缺口反例、变异测试有效性判定
- `净界CleanScope-案例课第一次课-课后作业.docx`：需求 10 项评审、验收标准与接口用例
- `净界CleanScope-冒烟清单与五站复盘.docx`：冒烟六步通过标准与需求/设计/测试/实现/冒烟五站对照
- `CleanScope测试报告.docx`：测试执行汇总与结论（52 条接口自动化 + 5 条引擎用例通过，SC-01～06 覆盖对照与遗留问题）
- `CleanScope测试报告.md`：测试报告 Markdown 版，内容与 .docx 一致
- `CleanScope用例表.xlsx`：用例明细台账
- `技术选型决策图.png`：概要设计 1.2 节技术选型决策图示

```powershell
cd CleanScope\server
python -m pip install -r requirements.txt
python main.py       # 接口文档 /docs；网页端 /web（http://127.0.0.1:8000/web/）
python -m pytest -q  # 52 passed

# 本地扫描引擎 TDD 示例（仅依赖标准库 unittest）
cd ..\engine
python -m unittest test_scanner -v   # 5 tests OK

# PyQt6 图形客户端（先启动上面的 server，再另开终端运行）
cd ..\client
python -m pip install -r requirements.txt
python main.py
```

引导账号：系统管理员 `admin / Admin@123456`，安全管理员 `secaudit / Sec@123456`。
扫描白名单默认是当前用户主目录，演示时把 `demo-data` 的路径填进创建任务接口即可。

## 实验环境

- 靶场：DVWA（Docker 或 虚拟机部署）
- 抓包：Wireshark
- 演示语言：PHP / JavaScript

## 提交说明

每个 `labXX/` 目录下放置该次实验的源码与实验报告，报告以 PDF 或 Word 形式一并提交。

## 仓库地址

https://github.com/Hlh321212/web-security
