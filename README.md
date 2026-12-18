# table-mask

[![tests](https://github.com/WHJDE/table-mask/actions/workflows/ci.yml/badge.svg)](https://github.com/WHJDE/table-mask/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-3776ab)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**零依赖的 CSV 敏感信息检测与脱敏命令行工具。** 把一份客户表交给外包、导入测试环境或者发给合作方之前，一条命令把手机号、身份证号、邮箱、银行卡号、姓名批量脱敏，并留下可审计的报告。

> **English summary**: A zero-dependency CLI that detects and masks PII in CSV files — Chinese mobile numbers, ID cards (with checksum validation), emails, bank cards (Luhn), names — with `mask / hash / drop / keep` strategies, an audit report and GB18030 input detection. 26 tests.

```
$ python -m datamask mask examples/sample.csv -o out.csv
输入 examples/sample.csv：8 行 × 8 列
输出 out.csv：8 行 × 8 列

列名        类型      策略  改动
客户编号    -         keep  0
姓名        姓名      mask  8
手机号      手机号    mask  8
身份证号    身份证号  mask  8
邮箱        邮箱      mask  8
银行卡号    银行卡号  mask  8
城市        -         keep  0
备注        -         keep  0
```

| | 姓名 | 手机号 | 身份证号 | 邮箱 | 银行卡号 |
|---|---|---|---|---|---|
| 原始 | 欧阳娜娜 | 18600001111 | 440106199209180441 | ounana@example.com | 6225886281948219938 |
| 脱敏后 | 欧*** | 186****1111 | 440106********0441 | o***@example.com | ***************9938 |

## 特性

- **自动识别**：按内容识别手机号、身份证号（带 GB 11643 校验位验证）、邮箱、银行卡号（Luhn 校验），姓名按表头启发式识别
- **五种策略**：`mask` 遮盖、`hash` 可关联假名化、`drop` 删列、`keep` 保留、或强制指定某一类型
- **可关联假名**：`hash` 策略同一手机号得到同一 `h_` 开头的令牌，脱敏后仍能按客户聚合，又无法直接还原
- **审计报告**：`--report` 输出 JSON，记录每列的策略与改动条数
- **编码友好**：输入自动识别 UTF-8 / UTF-8-BOM / GB18030；输出带 BOM，Excel 直接打开不乱码
- **零第三方依赖**：Python 3.10+ 标准库即可运行
- **26 个单测 + 命令行测试**

## 使用

无需安装，直接运行；或 `pip install -e .` 后使用 `datamask` 命令：

```bash
# 只检测，不改数据
python -m datamask detect examples/sample.csv

# 自动检测 + 遮盖
python -m datamask mask examples/sample.csv -o out.csv

# 自定义规则：手机号改为 hash，备注列删除，并输出审计报告
echo '{"手机号":"hash","备注":"drop"}' > rules.json
python -m datamask mask examples/sample.csv -o out.csv --rules rules.json --report report.json
```

## 策略说明

| 策略 | 效果（示例） | 适用 |
|---|---|---|
| `mask` | 138****5678 / 110105********002X / z***@example.com | 展示、测试数据 |
| `hash` | `h_3f9a2c...`（SHA-256 加盐，取前 16 位） | 需要保持关联的统计、分组 |
| `drop` | 整列删除 | 完全不需要的字段 |
| `keep` | 原样保留 | 误判时手动纠正 |
| `phone` / `idcard` / `email` / `bankcard` / `name` | 不看检测结果，强制按该类型脱敏 | 检测没命中的列 |

规则 JSON 形如 `{ "列名": "策略" }`；未出现在规则里的列走自动检测。`hash` 的盐用 `--salt` 或环境变量 `DATAMASK_SALT` 指定，**生产环境请换成自己的长随机串**。

## 原理

1. `detector.py`：每列抽样最多 200 个非空值，逐格用强校验函数分类；某类型命中比例 ≥ 阈值（默认 0.8）即判定该列类型。身份证会验校验位，银行卡会验 Luhn，无效号码不会被误判成敏感列。
2. `masker.py`：按规则逐列替换，空白单元格保持原样。
3. `cli.py`：`detect` / `mask` 两个子命令，错误返回码 2。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 局限

- 只处理 CSV；Excel 请先另存为 CSV（或自行接 openpyxl）
- 姓名只靠表头识别，`客户`、`负责人` 这类列名请在规则里显式指定 `"name"`
- `hash` 是加盐哈希而非加密，弱盐可被字典枚举；只要不可逆、不要可还原就用它
- 不扫描图片、PDF 与文件内容里的隐藏字段

## License

MIT
