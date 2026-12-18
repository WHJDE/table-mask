"""CSV reading/writing with encoding auto-detection (UTF-8 / GB18030)."""
from __future__ import annotations

import csv
import io
from pathlib import Path

ENCODINGS = ("utf-8-sig", "utf-8", "gb18030")


def read_csv(path: str | Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read a CSV file, trying common Chinese encodings in order."""
    raw = Path(path).read_bytes()
    text = None
    for enc in ENCODINGS:
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError("无法识别文件编码（支持 UTF-8 / GB18030）")

    reader = csv.DictReader(io.StringIO(text))
    headers = [h for h in (reader.fieldnames or []) if h is not None]
    rows: list[dict[str, str]] = []
    for raw_row in reader:
        if None in raw_row:  # extra unnamed columns
            raw_row.pop(None, None)
        rows.append({h: (raw_row.get(h) or "") for h in headers})
    return headers, rows


def write_csv(path: str | Path, headers: list[str], rows: list[dict[str, str]]) -> None:
    """Write UTF-8 with BOM so Excel opens Chinese characters correctly."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({h: row.get(h, "") for h in headers})
