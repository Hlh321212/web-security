# 安全WEB应用

西南科技大学 · 信息安全专业《安全WEB应用》课程实验与作业仓库。

## 目录结构

```
.
├── lab01/      实验一
├── lab02/      实验二
├─ lab03/      实验三
├── CleanScope/           软项课设：CleanScope 服务端与设计文档
│   └── server/           FastAPI 服务端（第 6.2 节接口 1–21）
├── CleanScope需求规格说明书.docx
├── CleanScope概要设计说明书.docx
├── CleanScope接口测试方案与用例.docx
├── 技术选型决策图.png     概要设计 1.2 节选型决策图示
├── demo-data/            演示用样本目录（身份证/手机号/银行卡/api_key）
└── README.md
```

## CleanScope 软项课设

本地敏感文件扫描与脱敏系统，设计见 `CleanScope/CleanScope概要设计说明书.docx`，
代码见 `CleanScope/server/`（FastAPI + JWT + SQLite，接口 1–21 全部实现）。

配套文档：
- `CleanScope需求规格说明书.docx`：FR-01～FR-08、SC-01～SC-06、状态机与权限矩阵
- `CleanScope概要设计说明书.docx`：八章设计 + 追踪矩阵（21 个接口、4 张表、6 处防护）
- `CleanScope接口测试方案与用例.docx`：接口测试分类、用例与执行记录
- `技术选型决策图.png`：概要设计 1.2 节技术选型决策图示

```powershell
cd CleanScope\server
python -m pip install -r requirements.txt
python main.py       # http://127.0.0.1:8000/docs
python -m pytest -q  # 52 passed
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
