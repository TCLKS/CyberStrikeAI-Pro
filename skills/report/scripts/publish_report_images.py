#!/usr/bin/env python3
"""把报告里引用的本地图片发布到 web/static/reports/<slug>/ 并把图片改写成 /static/reports/<slug>/<file>
原因：平台前端不改写相对图片路径，静态路由只有 /static；报告界面与“下载报告”都读 DB reports.content。
用法：
  python3 publish_report_images.py <报告md> [--slug <slug>] [--report-id <id>] [--db <path>] [--no-db]
可选：REPO_ROOT 环境变量覆盖仓库根目录（默认按脚本路径推断）。
"""
import argparse, hashlib, os, re, sqlite3, sys
from pathlib import Path

def sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(65536), b''):
            h.update(b)
    return h.hexdigest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('report')
    ap.add_argument('--slug')
    ap.add_argument('--report-id')
    ap.add_argument('--db')
    ap.add_argument('--no-db', action='store_true')
    ap.add_argument('--workspace', help='会话工作区根目录（默认推断为报告路径向上到含 pwn/shots 的目录）')
    a = ap.parse_args()

    repo = Path(os.environ.get('REPO_ROOT') or Path(__file__).resolve().parents[3])
    static_root = repo / 'web' / 'static' / 'reports'
    md_path = Path(a.report).resolve()
    text = md_path.read_text(encoding='utf-8')
    slug = a.slug or md_path.stem

    # 工作区根：优先参数，其次沿报告目录向上找带 shots/ 或 pwn/ 的目录，再退回报告父目录
    ws = Path(a.workspace).resolve() if a.workspace else None
    if ws is None:
        for p in [md_path.parent] + list(md_path.parents):
            if (p / 'shots').is_dir() or (p / 'pwn').is_dir():
                ws = p
                break
        if ws is None:
            ws = md_path.parent

    img_re = re.compile(r'(!\[[^\]]*\]\()([^)\s]+)(\s*"[^"]*")?(\))')
    copies, missing, skipped = [], [], []

    def repl(m):
        pre, src, title, post = m.group(1), m.group(2), m.group(3) or '', m.group(4)
        if src.startswith(('http://', 'https://', 'data:')):
            skipped.append(src); return m.group(0)
        if src.startswith('/static/'):
            skipped.append(src); return m.group(0)
        cands = [ws / src.lstrip('/'), md_path.parent / src, ws / 'shots' / Path(src).name, md_path.parent / 'shots' / Path(src).name]
        found = next((c for c in cands if c.is_file()), None)
        if found is None:
            missing.append(src); return m.group(0)
        outdir = static_root / slug
        outdir.mkdir(parents=True, exist_ok=True)
        dst = outdir / found.name
        if not dst.exists() or sha(dst) != sha(found):
            dst.write_bytes(found.read_bytes())
        copies.append((str(found), str(dst.relative_to(repo)), sha(dst)[:12]))
        return f'{pre}/static/reports/{slug}/{dst.name}{title}{post}'

    new_text = img_re.sub(repl, text)
    if not copies and not missing:
        print('没有需要发布的本地图片（已是 /static/ 或外链）')
    if copies:
        bak = md_path.with_suffix(md_path.suffix + '.bak')
        if not bak.exists():
            bak.write_text(text, encoding='utf-8')
        md_path.write_text(new_text, encoding='utf-8')
    print(f'仓库根: {repo}\n静态目录: {static_root}/{slug}\n报告: {md_path}')
    for s, d, h in copies:
        print(f'  [复制] {s} -> {d}  sha256={h}')
    for s in missing:
        print(f'  [缺失] 未找到本地文件: {s}')
    for s in skipped:
        print(f'  [跳过] {s}')

    if a.no_db or not a.report_id:
        print('未同步数据库（需 --report-id）')
        return
    db = Path(a.db) if a.db else repo / 'data' / 'conversations.db'
    con = sqlite3.connect(str(db))
    cur = con.cursor()
    cur.execute('UPDATE reports SET content=? WHERE id=?', (new_text, a.report_id))
    con.commit()
    n = cur.rowcount
    con.close()
    print(f'数据库 {db} 更新 reports.content: 受影响行数 {n}，字符数 {len(new_text)}')
    if n == 0:
        print('警告: 未命中报告 ID，请核对 --report-id', file=sys.stderr)

if __name__ == '__main__':
    main()
