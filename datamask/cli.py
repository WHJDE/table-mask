"""Command line interface: `datamask detect` and `datamask mask`."""
from __future__ import annotations

import argparse
import json
import os
import sys
import unicodedata
from pathlib import Path

from . import __version__
from .detector import TYPE_LABEL, detect_columns
from .io_utils import read_csv, write_csv
from .masker import DEFAULT_SALT, apply_rules


def _width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _width(text))


def _table(rows: list[list[str]]) -> str:
    widths = [max(_width(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = []
    for row in rows:
        lines.append("  ".join(_pad(cell, widths[i]) for i, cell in enumerate(row)).rstrip())
    return "\n".join(lines)


def cmd_detect(args: argparse.Namespace) -> int:
    headers, rows = read_csv(args.input)
    detected = detect_columns(headers, rows, threshold=args.threshold)

    table = [["列名", "检测类型", "命中/样本", "置信度", "依据"]]
    for header in headers:
        info = detected.get(header)
        if info:
            table.append([
                header,
                TYPE_LABEL.get(info["type"], info["type"]),
                f"{info['matched']}/{info['total']}",
                f"{info['ratio'] * 100:.0f}%",
                "表头" if info["by"] == "header" else "内容",
            ])
        else:
            table.append([header, "-", "-", "-", "-"])

    print(f"共 {len(rows)} 行，{len(headers)} 列，检测到 {len(detected)} 个敏感列：\n")
    print(_table(table))
    return 0


def cmd_mask(args: argparse.Namespace) -> int:
    headers, rows = read_csv(args.input)
    detected = detect_columns(headers, rows, threshold=args.threshold)

    rules: dict[str, str] = {}
    if args.rules:
        rules = json.loads(Path(args.rules).read_text(encoding="utf-8"))
        if not isinstance(rules, dict):
            raise ValueError("rules 文件必须是 {列名: 策略} 形式的 JSON 对象")

    new_headers, new_rows, stats = apply_rules(headers, rows, detected, rules, salt=args.salt)
    write_csv(args.output, new_headers, new_rows)

    print(f"输入 {args.input}：{len(rows)} 行 × {len(headers)} 列")
    print(f"输出 {args.output}：{len(new_rows)} 行 × {len(new_headers)} 列\n")

    table = [["列名", "类型", "策略", "改动"]]
    for header, info in stats.items():
        table.append([
            header,
            info["pii_label"] or "-",
            info["action"],
            str(info["changed"]),
        ])
    print(_table(table))

    if args.report:
        report = {
            "input": str(args.input),
            "output": str(args.output),
            "rows": len(rows),
            "columns": stats,
            "rules": rules,
        }
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n审计报告已写入 {args.report}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="datamask",
        description="CSV 敏感信息检测与脱敏（零依赖）",
    )
    parser.add_argument("--version", action="version", version=f"datamask {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect", help="只检测敏感列，不改数据")
    p_detect.add_argument("input", help="输入 CSV 路径")
    p_detect.add_argument("--threshold", type=float, default=0.8, help="列命中比例阈值（默认 0.8）")
    p_detect.set_defaults(func=cmd_detect)

    p_mask = sub.add_parser("mask", help="输出脱敏后的 CSV")
    p_mask.add_argument("input", help="输入 CSV 路径")
    p_mask.add_argument("-o", "--output", required=True, help="输出 CSV 路径")
    p_mask.add_argument("--rules", help='JSON 规则文件，例如 {"手机号":"hash","备注":"drop"}')
    p_mask.add_argument("--salt", default=os.getenv("DATAMASK_SALT", DEFAULT_SALT), help="hash 策略使用的盐")
    p_mask.add_argument("--report", help="审计报告 JSON 输出路径")
    p_mask.add_argument("--threshold", type=float, default=0.8, help="列命中比例阈值（默认 0.8）")
    p_mask.set_defaults(func=cmd_mask)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
