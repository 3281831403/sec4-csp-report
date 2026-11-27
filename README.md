内容安全策略的上报接口没做限速，一个页面就能把报警队列打满，真正的攻击报告被淹掉了：页面被拦截时浏览器会持续回传违规记录，每条记录带有指令名、来源地址和发生时间，服务端必须先做体积门禁与内容类型校验，再按来源分别计数、确认上报来源在允许清单内、去掉重复条目，批量处理时每条上报各算各的额度，任何来源都无法无限量写入报告，重复上报只计一次。

## 契约

- 上报必须限速，并且按来源分别计数
- 必须校验上报来源是否在允许清单内
- 必须校验内容类型
- 必须按内容去重
- 必须设置单条与整批的体积上限
- 不得信任上报中自述的脚本来源
- 批量处理时各条上报互不影响

## 不变量

- 任何来源都无法无限量写入报告
- 重复上报只计一次

## 公开接口

- parse_report(body)：解析一条上报，返回类型、指令、来源与时间
- check_content_type(header, policy)：判断内容类型是否可接受
- check_origin(report, allowed)：判断上报来源是否在允许清单内
- check_size(body, policy)：判断上报体积是否在上限内
- dedupe(reports)：去掉重复上报，保留首次出现的那条
- rate_limit(store, origin, now, policy)：为来源记一次额度，返回是否放行
- validate_report(report)：返回这条上报的问题列表
- report_batch(reports, store, now)：批量处理，返回 accepted rejected issues 三个键

## 约定

上报是普通字典，字段为 type directive origin time received size；策略也是字典，字段为 max_bytes window limit content_types。时间一律使用带时区的 datetime。store 由调用方持有并跨请求复用。

## 运行

在仓库根目录执行：

    python -m pytest tests -q

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

