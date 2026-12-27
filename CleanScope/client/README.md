# CleanScope 客户端（PyQt6 图形界面）

净界 CleanScope 的桌面客户端，基于 **PyQt6** 编写，通过 HTTP 调用本地 FastAPI 服务端接口，
覆盖认证登录、任务创建 / 列表、扫描进度、脱敏命中清单、停止 / 续扫、脱敏副本生成与复验、任务删除等功能。

## 目录结构

```
client/
├── main.py            # 程序入口：启动登录窗，登录成功后进入主窗口
├── api_client.py      # HTTP 封装（标准库 urllib，无第三方 HTTP 依赖），统一 code/message/data 解析
├── login_dialog.py    # 登录 / 自助注册对话框
├── main_window.py     # 主窗口：任务列表、详情统计、命中清单与操作按钮
├── constants.py       # 类别 / 状态 / 复验 / 角色的中文展示映射
├── requirements.txt   # 客户端依赖（PyQt6）
└── README.md
```

## 运行方式

### 1. 先启动服务端

```
cd CleanScope\server
python main.py
```

服务端默认监听 <http://127.0.0.1:8000>，接口文档见 <http://127.0.0.1:8000/docs>。

### 2. 安装客户端依赖并启动

```
cd CleanScope\client
pip install -r requirements.txt
python main.py
```

在登录窗填写服务端地址、账号、口令；新账号可点击「注册新账号」自助注册（仅普通用户）。

## 功能与接口对照

| 界面功能 | 服务端接口 |
| --- | --- |
| 登录 / 退出 / 注册 | `POST /api/auth/login`、`/auth/logout`、`/auth/register` |
| 新建扫描任务 | `POST /api/tasks` |
| 任务列表与进度轮询 | `GET /api/tasks` |
| 停止扫描（断点） | `POST /api/tasks/{id}/stop` |
| 断点续扫 | `POST /api/tasks/{id}/resume` |
| 任务详情与统计 | `GET /api/tasks/{id}/detail` |
| 脱敏命中清单 | `GET /api/tasks/{id}/hits` |
| 删除任务 | `DELETE /api/tasks/{id}` |
| 生成脱敏副本 | `POST /api/tasks/{id}/masked-copy` |
| 副本复验 | `GET /api/tasks/{id}/copy-verify` |

## 说明

- 扫描任务在服务端创建后即进入后台线程执行，客户端每 8 秒轮询一次任务详情与命中清单刷新进度。
- 命中清单只展示脱敏后的预览值（`masked_preview`），接口不返回明文片段。
- 安全管理员 / 系统管理员不参与扫描业务，调用任务接口由服务端返回 403；扫描操作请使用普通用户账号。
- 任务状态机：仅「扫描中」可停止；仅「已停止 / 异常」可续扫；仅「已完成」可生成脱敏副本；进行中任务删除前会由服务端先停止。
