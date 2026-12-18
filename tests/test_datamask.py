"""Unit + CLI tests for table-mask (stdlib unittest, no network)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from datamask import cli  # noqa: E402
from datamask.detector import classify_value, is_bankcard, is_idcard, is_phone, detect_columns  # noqa: E402
from datamask.io_utils import read_csv, write_csv  # noqa: E402
from datamask.masker import (  # noqa: E402
    apply_rules,
    hash_value,
    mask_bankcard,
    mask_email,
    mask_idcard,
    mask_name,
    mask_phone,
)

SAMPLE = ROOT / "examples" / "sample.csv"


class ValidatorTests(unittest.TestCase):
    def test_phone(self):
        self.assertTrue(is_phone("13812345678"))
        self.assertFalse(is_phone("12812345678"))
        self.assertFalse(is_phone("1381234567"))
        self.assertFalse(is_phone("138123456789"))

    def test_idcard_checksum(self):
        self.assertTrue(is_idcard("11010519491231002X"))
        self.assertTrue(is_idcard("11010519491231002x"))
        self.assertFalse(is_idcard("110105194912310021"))
        self.assertFalse(is_idcard("12345"))

    def test_bankcard_luhn(self):
        self.assertTrue(is_bankcard("6222025260181590832"))
        self.assertTrue(is_bankcard("6222 0252 6018 1590 832"))
        self.assertFalse(is_bankcard("6222025260181590833"))

    def test_classify_order(self):
        self.assertEqual(classify_value("a@b.com"), "email")
        self.assertEqual(classify_value("11010519491231002X"), "idcard")
        self.assertEqual(classify_value("13812345678"), "phone")
        self.assertEqual(classify_value("6222025260181590832"), "bankcard")
        self.assertIsNone(classify_value("杭州"))


class MaskerTests(unittest.TestCase):
    def test_phone_format(self):
        self.assertEqual(mask_phone("13812345678"), "138****5678")

    def test_idcard_format(self):
        self.assertEqual(mask_idcard("11010519491231002X"), "110105********002X")

    def test_email_format(self):
        self.assertEqual(mask_email("zhangwei@example.com"), "z***@example.com")
        self.assertEqual(mask_email("not-an-email"), "***")

    def test_name_format(self):
        self.assertEqual(mask_name("张伟"), "张*")
        self.assertEqual(mask_name("欧阳娜娜"), "欧***")
        self.assertEqual(mask_name("张"), "*")

    def test_bankcard_format(self):
        self.assertEqual(mask_bankcard("6222025260181590832"), "***************0832")

    def test_hash_is_deterministic_and_salted(self):
        a = hash_value("13812345678", salt="s1")
        b = hash_value("13812345678", salt="s1")
        c = hash_value("13812345678", salt="s2")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("h_"))
        self.assertNotIn("138", a)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.headers, self.rows = read_csv(SAMPLE)

    def test_sample_columns_detected(self):
        detected = detect_columns(self.headers, self.rows)
        types = {col: info["type"] for col, info in detected.items()}
        self.assertEqual(types["姓名"], "name")
        self.assertEqual(types["手机号"], "phone")
        self.assertEqual(types["身份证号"], "idcard")
        self.assertEqual(types["邮箱"], "email")
        self.assertEqual(types["银行卡号"], "bankcard")
        self.assertNotIn("城市", types)
        self.assertNotIn("备注", types)

    def test_name_requires_header_hint(self):
        headers = ["备注", "联系人"]
        rows = [{"备注": "张伟", "联系人": "李娜"}]
        detected = detect_columns(headers, rows)
        self.assertEqual(set(detected), {"联系人"})

    def test_low_ratio_column_ignored(self):
        headers = ["混合"]
        rows = [{"混合": "13812345678"}, {"混合": "普通文本"}, {"混合": "更多文本"}]
        self.assertEqual(detect_columns(headers, rows, threshold=0.8), {})


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.headers, self.rows = read_csv(SAMPLE)

    def test_auto_mask_hides_every_pii_value(self):
        detected = detect_columns(self.headers, self.rows)
        new_headers, new_rows, stats = apply_rules(self.headers, self.rows, detected)
        self.assertEqual(new_headers, self.headers)
        flat = json.dumps(new_rows, ensure_ascii=False)
        for secret in ["13812345678", "11010519491231002X", "zhangwei@example.com", "6222025260181590832"]:
            self.assertNotIn(secret, flat)
        self.assertEqual(new_rows[0]["手机号"], "138****5678")
        self.assertEqual(new_rows[0]["城市"], "杭州")
        self.assertEqual(stats["手机号"]["changed"], 8)

    def test_hash_and_drop_rules(self):
        detected = detect_columns(self.headers, self.rows)
        rules = {"手机号": "hash", "备注": "drop"}
        new_headers, new_rows, stats = apply_rules(self.headers, self.rows, detected, rules, salt="unit-test")
        self.assertNotIn("备注", new_headers)
        self.assertEqual(stats["备注"]["action"], "drop")
        self.assertTrue(new_rows[0]["手机号"].startswith("h_"))
        self.assertEqual(
            new_rows[0]["手机号"],
            hash_value("13812345678", salt="unit-test"),
        )

    def test_keep_rule_leaves_column_untouched(self):
        detected = detect_columns(self.headers, self.rows)
        new_headers, new_rows, stats = apply_rules(self.headers, self.rows, detected, {"手机号": "keep"})
        self.assertEqual(new_rows[0]["手机号"], "13812345678")
        self.assertEqual(stats["手机号"]["changed"], 0)

    def test_type_override(self):
        headers = ["账号"]
        rows = [{"账号": "备注内容"}, {"账号": "更多"}]
        _, new_rows, stats = apply_rules(headers, rows, {}, {"账号": "phone"})
        # forced phone masking on non-phone text still hides the middle
        self.assertNotEqual(new_rows[0]["账号"], "备注内容")
        self.assertEqual(stats["账号"]["action"], "mask")

    def test_unknown_column_in_rules(self):
        with self.assertRaises(ValueError):
            apply_rules(self.headers, self.rows, {}, {"不存在的列": "drop"})

    def test_unknown_strategy_in_rules(self):
        with self.assertRaises(ValueError):
            apply_rules(self.headers, self.rows, {}, {"手机号": "blur"})

    def test_empty_cells_are_preserved(self):
        headers = ["姓名", "手机号"]
        rows = [{"姓名": "张伟", "手机号": ""}]
        _, new_rows, _ = apply_rules(headers, rows, detect_columns(headers, rows))
        self.assertEqual(new_rows[0]["手机号"], "")


class CliTests(unittest.TestCase):
    def test_mask_end_to_end_writes_csv_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.csv"
            report = Path(tmp) / "report.json"
            code = cli.main(["mask", str(SAMPLE), "-o", str(out), "--report", str(report)])
            self.assertEqual(code, 0)

            headers, rows = read_csv(out)
            self.assertEqual(rows[0]["手机号"], "138****5678")
            self.assertEqual(rows[0]["邮箱"], "z***@example.com")
            self.assertEqual(rows[0]["客户编号"], "C0001")

            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["rows"], 8)
            self.assertEqual(data["columns"]["身份证号"]["action"], "mask")

    def test_detect_prints_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "x.csv"
            self.assertEqual(cli.main(["detect", str(SAMPLE)]), 0)
            self.assertFalse(out.exists())

    def test_missing_file_returns_error_code(self):
        self.assertEqual(cli.main(["mask", "no-such-file.csv", "-o", "x.csv"]), 2)

    def test_bad_rules_json_returns_error_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules.json"
            rules.write_text('["not", "an", "object"]', encoding="utf-8")
            code = cli.main(["mask", str(SAMPLE), "-o", str(Path(tmp) / "o.csv"), "--rules", str(rules)])
            self.assertEqual(code, 2)


class EncodingTests(unittest.TestCase):
    def test_gb18030_input_is_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gbk.csv"
            path.write_bytes("姓名,手机号\n张伟,13812345678\n".encode("gb18030"))
            headers, rows = read_csv(path)
            self.assertEqual(headers, ["姓名", "手机号"])
            self.assertEqual(rows[0]["手机号"], "13812345678")

    def test_write_outputs_bom_for_excel(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.csv"
            write_csv(path, ["姓名"], [{"姓名": "张*"}])
            self.assertTrue(path.read_bytes().startswith(b"\xef\xbb\xbf"))


if __name__ == "__main__":
    unittest.main()
