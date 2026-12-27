# CleanScope 服务端（第 6.2 节接口 1–21）

对应《CleanScope 概要设计说明书》：第 1.2 节选型（FastAPI + JWT + SQLite）、
第 2.1/2.3 节架构与认证、第 3 章 4 张表、第 5.5 节任务状态机、
第 6.2 节接口 1–21、第 7 章目录结构、第 8.1 节安全约束落点。

## 快速开始

```powershell
cd CleanScope\server
python -m pip install -r requirements.txt
python main.py
```

- 接口文档：http://127.0.0.1:8000/docs （FastAPI 自带，答辩时可现场点）
- 数据库：`server/data/cleanscope.db`（首次启动自动建表 + 4 条默认规则）
- 安全留痕：`server/logs/audit.log`
- 引导账号（管理员不开放自助注册）：
  - 系统管理员 `admin / Admin@123456` —— 账号管理（18–21）
  - 安全管理员 `secaudit / Sec@123456` —— 规则库与看板（13–17）
- 默认扫描白名单：当前用户主目录（`CS_ALLOWED_ROOTS` 可改）

## 已实现接口

| 编号 | 方法 | 路径 | 权限 | 关键校验 / 行为 | 失败码 |
|---|---|---|---|---|---|
| 1 | POST | `/api/auth/register` | 未登录 | 账号格式、口令强度、账号唯一 | 400 / 409 |
| 2 | POST | `/api/auth/login` | 未登录 | 账号口令、账号状态，签发 JWT | 401 / 403 |
| 3 | POST | `/api/auth/logout` | 登录 | 当前凭证 jti 立即失效 | 401 |
| 4 | POST | `/api/tasks` | 普通用户 | 路径白名单、`../` 与符号链接逃逸、文件数/深度/并发上限；同根目录未结束任务幂等返回原编号 | 400 |
| 5 | GET | `/api/tasks` | 普通用户 | 本人任务列表，可按 state 过滤、分页 | 400 |
| 6 | POST | `/api/tasks/{id}/stop` | 任务所属人 | 记录断点与中间结果，状态置已停止 | 403/404/409 |
| 7 | POST | `/api/tasks/{id}/resume` | 任务所属人 | 从断点索引续扫，不重复记录 | 403/404/409 |
| 8 | GET | `/api/tasks/{id}/detail` | 任务所属人 | 统计概要，出参全脱敏；越权拒绝并留痕 | 403/404 |
| 9 | GET | `/api/tasks/{id}/hits` | 任务所属人 | 脱敏命中清单，分页，永不返回明文片段 | 403/404/409 |
| 10 | DELETE | `/api/tasks/{id}` | 任务所属人 | 进行中先停止，事务内清结果与断点，仅留计数 | 403/404/409 |
| 11 | POST | `/api/tasks/{id}/masked-copy` | 任务所属人 | 按掩码策略生成副本，重复生成以最新为准 | 400/403/404/409 |
| 12 | GET | `/api/tasks/{id}/copy-verify` | 任务所属人 | 复验副本，检出数 > 0 判不通过并隔离 | 403/404/409 |
| 13 | GET | `/api/rules` | 安全管理员 | 规则列表，可按 category 过滤、分页；默认不含已删除，`include_deleted=true` 才显示 | 400 |
| 14 | POST | `/api/rules` | 安全管理员 | 名称唯一、正则必须可编译、类别合法、规则数上限；**新增默认禁用**（忽略请求里的 enabled） | 400 / 409 |
| 15 | PUT | `/api/rules/{id}/status` | 安全管理员 | 启用/禁用，记录 `updated_by` 并留痕 | 404 / 409 |
| 16 | DELETE | `/api/rules/{id}` | 安全管理员 | 逻辑删除（名称加【已删除】前缀 + 停用），历史命中保留 | 404 / 409 |
| 17 | GET | `/api/dashboard/summary` | 安全管理员 | 按区间/类别/用户汇总：总量、类别分布、按日趋势、用户 Top10；无数据返回“暂无数据” | 400 |
| 18 | GET | `/api/admin/users` | 系统管理员 | 账号列表，可按 role/status 过滤、分页；不返回口令哈希 | 400 |
| 19 | PUT | `/api/admin/users/{id}/status` | 系统管理员 | 启用/禁用；禁用后该账号旧凭证立即失效 | 400/404 |
| 20 | POST | `/api/admin/users/{id}/reset-password` | 系统管理员 | 复用口令强度校验，不改角色；重置后旧凭证立即失效 | 400/404 |
| 21 | DELETE | `/api/admin/users/{id}` | 系统管理员 | 同事务级联清任务与命中，删副本；拒绝删自己、拒绝删最后一个系统管理员 | 400/404 |

### 一次跑通全流程

```powershell
$base = 'http://127.0.0.1:8000'
$json = 'application/json; charset=utf-8'
Invoke-RestMethod "$base/api/auth/register" -Method Post -ContentType $json -Body (@{username='zhangsan';password='Passw0rd123'} | ConvertTo-Json)
$tok = (Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType $json -Body (@{username='zhangsan';password='Passw0rd123'} | ConvertTo-Json)).data.access_token
$h = @{ Authorization = "Bearer $tok" }

$id = (Invoke-RestMethod "$base/api/tasks" -Method Post -Headers $h -ContentType $json -Body (@{root_path='C:\Users\你\Desktop\demo-data'} | ConvertTo-Json)).data.id
Invoke-RestMethod "$base/api/tasks/$id/detail" -Headers $h          # 状态、命中条数、类别分布
Invoke-RestMethod "$base/api/tasks/$id/hits?page_size=50" -Headers $h   # 脱敏命中清单
Invoke-RestMethod "$base/api/tasks/$id/masked-copy" -Method Post -Headers $h
Invoke-RestMethod "$base/api/tasks/$id/copy-verify" -Headers $h     # passed / failed

# 安全管理员：规则库与看板
$sec = (Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType $json -Body (@{username='secaudit';password='Sec@123456'} | ConvertTo-Json)).data.access_token
$hs = @{ Authorization = "Bearer $sec" }
Invoke-RestMethod "$base/api/rules?page_size=50" -Headers $hs
$rid = (Invoke-RestMethod "$base/api/rules" -Method Post -Headers $hs -ContentType $json -Body (@{name='工号规则';category='secret_key';pattern='BADGE-\d{6}'} | ConvertTo-Json)).data.id
Invoke-RestMethod "$base/api/rules/$rid/status" -Method Put -Headers $hs -ContentType $json -Body (@{enabled=$true} | ConvertTo-Json)
Invoke-RestMethod "$base/api/dashboard/summary?start_date=2026-12-01&end_date=2026-12-31" -Headers $hs

# 系统管理员：账号管理
$adm = (Invoke-RestMethod "$base/api/auth/login" -Method Post -ContentType $json -Body (@{username='admin';password='Admin@123456'} | ConvertTo-Json)).data.access_token
$ha = @{ Authorization = "Bearer $adm" }
Invoke-RestMethod "$base/api/admin/users?role=ordinary" -Headers $ha
Invoke-RestMethod "$base/api/admin/users/3/status" -Method Put -Headers $ha -ContentType $json -Body (@{status='disabled'} | ConvertTo-Json)
```

项目根目录 `demo-data/` 已放好演示样本（身份证、手机号、银行卡、api_key 各一条）。

## 目录与分层

```
server/
├── main.py                       # 服务端入口
├── conftest.py                   # 测试引导（临时库、白名单、小上限）
├── requirements.txt
├── app/
│   ├── main.py                   # 装配：生命周期、异常处理、路由挂载
│   ├── api/
│   │   ├── auth.py               # 接入层：接口 1-3
│   │   ├── tasks.py              # 接入层：接口 4-12
│   │   ├── rules.py              # 接入层：接口 13-16
│   │   ├── dashboard.py          # 接入层：接口 17
│   │   └── admin.py              # 接入层：接口 18-21
│   ├── services/
│   │   ├── auth_service.py       # 注册/登录/退出规则
│   │   ├── task_service.py       # 任务与副本业务规则、状态机守卫
│   │   ├── scanner.py            # 扫描引擎：遍历、匹配、断点、逐文件容错
│   │   ├── masking.py            # 掩码策略解析与套用
│   │   ├── validators.py         # 身份证 MOD 11-2、银行卡 Luhn 校验位
│   │   ├── rule_service.py       # 规则库：默认禁用、正则可编译、上限、逻辑删除
│   │   ├── dashboard_service.py  # 看板：区间/类别/用户过滤与空数据口径
│   │   └── admin_service.py      # 账号：启停、重置口令、级联注销与保护约束
│   ├── repositories/             # 只写 SQL：user / task / result / rule / stats
│   ├── models/                   # Pydantic 出入参、枚举常量
│   └── core/
│       ├── config.py             # 环境变量（前缀 CS_）
│       ├── database.py           # 4 表 DDL、引导管理员、默认规则
│       ├── path_guard.py         # SC-02 路径白名单与符号链接校验
│       ├── security.py           # PBKDF2、JWT、jti 黑名单、令牌纪元
│       ├── deps.py               # get_db、凭证解析、require_roles
│       ├── errors.py             # 统一错误码
│       └── audit.py              # 安全事件留痕
├── data/                         # SQLite 库、copies/、quarantine/（运行期生成）
├── logs/                         # audit.log（运行期生成）
└── tests/                        # auth / tasks / rules / dashboard / admin 五个文件
```

分层严格按第 2 章：`api`（参数解析、响应封装）→ `services`（业务规则）→
`repositories`（只写 SQL）→ `core`（配置、连接、安全、依赖、错误、留痕）。

## 数据库与规则

四张表与索引按第 3 章建好（`idx_user_username` 唯一、`idx_task_user`、`idx_task_status`、
`idx_result_task`、`idx_rule_category`、`idx_rule_enabled`），`CHECK` 约束把角色、任务状态、
复验结论、命中类别钉死在设计取值内，`PRAGMA foreign_keys = ON`。

首次启动写入 4 条默认规则（身份证、手机号、银行卡、密钥赋值），`enabled=1` 便于直接演示；
通过接口 14 新增的规则默认 `enabled=0`，需接口 15 启用后才参与匹配。

扫描时正则只负责“像不像”，再叠加校验位（身份证 MOD 11-2、银行卡 Luhn）判断“是不是”，
把随机 18 位数字、16 位订单号排除在命中之外；`secret_key` 类别不做校验位检查，
自定义模式可直接生效（测试里用它验证“新增默认禁用 → 启用才命中”）。

规则删除是**逻辑删除**：`name` 加【已删除】前缀、`enabled=0`，行保留。
这样 `scan_result.rule_id` 外键与历史命中的类别说明都不破，列表默认按前缀过滤掉。

## 状态机与权限

- `pending → scanning → stopped / completed / abnormal → deleted`，`deleted` 唯一终态；
  非法迁移（对已完成任务停止或续扫、重复删除）一律 409。
- 创建即触发本地扫描（第 6.2 节没有独立的“开始扫描”接口），状态由待扫描转扫描中。
- 任务类接口用 `require_roles("ordinary")` 挡住两类管理员（第 5.2/5.3 节不参与扫描业务），
  再由 `user_id` 校验“任务所属人”，越权返回 403 并写 `audit.log`。
- 规则库与看板只给 `sec_admin`，账号管理只给 `sys_admin`；三者越权都 403 并留痕。

## 账号失效：令牌纪元

禁用账号、重置口令、注销账号后，该账号此前签发的 JWT 必须立刻作废。
逐条拉黑要枚举所有 jti，代价高；这里给每个账号记一个“纪元时间戳”：
令牌 `iat` 落在纪元（含同一秒）之前即判过期。重置后立即重新登录时，
签发时间自动抬到纪元之后，避免新凭证被误判。
与 jti 黑名单一样存在进程内，跨进程/重启失效需新增凭证表，会突破“4 张表”设计。

## 安全约束落点（第 8.1 节）

| 约束 | 落点 |
|---|---|
| SC-01 原始文件不上传 | 扫描在本机进程内完成，`scan_result` 只存脱敏值，报文只有统计字段 |
| SC-02 路径不越界 | `core/path_guard.py`：`resolve(strict=True)` 解掉 `..` 与符号链接后做白名单前缀匹配；遍历时符号链接一律跳过 |
| SC-03 畸形文件不崩 | `scanner.read_text_file` + 逐文件 try/except，失败记入 `exception_files`，任务不中断 |
| SC-04 展示必脱敏 | 入库即脱敏（`masking.mask_value`），接口 8/9/17 出参无明文；测试断言返回体里搜不到明文 |
| SC-05 接口必鉴权 | `core/deps.py`：JWT + 角色依赖 + 任务归属，401/403 全部留痕 |
| SC-06 任务与数据可清理 | 接口 10 与接口 21：先停线程，再在同一事务内清 `scan_result` 与断点，同步删副本与隔离区 |

## 测试

```powershell
cd CleanScope\server
python -m pytest -q      # 52 passed
```

- `tests/test_auth_api.py`（19 条）：认证闭环、口令/账号边界、幂等注册、退出失效。
- `tests/test_tasks_api.py`（11 条）：创建-扫描-命中-脱敏-副本-复验-删除闭环；
  路径越界、文件数/深度超限、创建幂等、断点续扫不重复、非法迁移 409、越权与 404。
- `tests/test_rules_api.py`（10 条）：权限、列表过滤与分页、新增默认禁用、坏正则/重名/类别/掩码策略/
  保留名前缀校验、规则数上限、启用后才命中、逻辑删除后历史保留且新扫描不再命中。
- `tests/test_dashboard_api.py`（5 条）：权限、空区间“暂无数据”、按类别/日期/用户聚合、
  复验通过率出现在看板、日期与类别参数边界。
- `tests/test_admin_api.py`（7 条）：权限（安全管理员也进不去）、列表过滤、禁用后旧凭证 401 且登录 403、
  恢复可登录、不能禁用自己、重置口令后旧凭证与旧口令均失效、注销级联清任务与命中、不能删自己。

## 设计文档未写明、本实现补齐的 12 处（代码就近注释）

1. **口令强度阈值**：8–64 位、必须同时含字母与数字、不含空白；注册与管理员重置共用。
2. **成功响应包裹**：`{"code": 0, "message": "ok", "data": ...}`；错误由公共处理器返回 `{"code": 4xx, "message": "..."}`。
3. **JWT**：HS256、有效期 120 分钟；`CS_SECRET_KEY` 上线前必须换成 32 字节以上随机值。
4. **退出登录失效**：进程内 jti 黑名单（跨进程持久化需新增凭证表，会突破“4 张表”设计）。
5. **创建即扫描**：接口清单无“开始扫描”，创建任务后立即起后台线程，状态 pending→scanning。
6. **数量上限的判定时机**：接口 4 在创建时先做一次受限遍历拿到文件数与深度，超限即 400，不落库；
   并发上限按“同一用户 pending/scanning 任务数”计（默认 2）。
7. **单文件 5 MB 文本上限**、**单文件命中 200 条上限**、**异常清单 200 条上限**：避免演示时被大文件拖死。
8. **副本复验时机**：接口 12 首次查询时执行复验并落库（`verify_status`），之后复用结论；
   删除任务后命中条数不可还原（第 3 章 `scan_task` 无命中计数字段，补列会改动表设计）。
9. **规则逻辑删除**：第 3 章 `rule` 表没有删除标记列，接口 16 落地为“名称加【已删除】前缀 + 停用”，
   行保留以维持 `scan_result.rule_id` 外键与历史命中可追溯；列表默认按前缀过滤。
10. **安全管理员引导账号**：第 6.2 节没有“改角色”的接口，注册又固定发 `ordinary`，
    若不引导，规则库与看板首次启动无人可调。故 `init_db` 引导 `secaudit`（`CS_BOOTSTRAP_SEC_ADMIN_*`）。
11. **禁用/重置/注销后旧凭证作废**：用进程内“令牌纪元”实现，见上文。
12. **看板统计口径**：已删除任务不计入；`verify_pass_rate` 只在存在已复验任务时给值，否则 `null`；
    无数据时 `message` 为“暂无数据”，前端据此显示占位。

## 环境变量

`CS_DB_PATH`、`CS_LOG_DIR`、`CS_SECRET_KEY`、`CS_TOKEN_EXPIRE_MINUTES`、
`CS_ALLOWED_ROOTS`（多目录用 `;` 分隔）、`CS_COPY_ROOT`、`CS_QUARANTINE_ROOT`、
`CS_MAX_FILES_PER_TASK`、`CS_MAX_DIR_DEPTH`、`CS_MAX_ACTIVE_TASKS`、`CS_MAX_RULES`、
`CS_BOOTSTRAP_ADMIN_USERNAME`、`CS_BOOTSTRAP_ADMIN_PASSWORD`、
`CS_BOOTSTRAP_SEC_ADMIN_USERNAME`、`CS_BOOTSTRAP_SEC_ADMIN_PASSWORD`。
