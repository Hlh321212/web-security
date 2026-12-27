# -*- coding: utf-8 -*-
"""
净界 CleanScope · 扫描器攻击测试（红）
对应课件第 4 站·实现：第一版 scanner.py 五处缺失，每处一条攻击测试。

TDD 顺序：先写这些测试跑“红”——证明对应防护还不存在；
再补 scanner.py 中五处校验跑“绿”——证明防护已存在。

运行：python -m unittest test_scanner -v
（仅依赖标准库 unittest，无需 pytest）

变异测试（P21）提示：把 scanner.is_within_scope 故意改成恒真 return True，
test_path_traversal_rejected 应当转红；若仍绿，说明该测试是假测试，保护不了你。
"""

import tempfile
import unittest
from pathlib import Path

import scanner


class TestScannerAttacks(unittest.TestCase):
    def setUp(self):
        # 每个用例独立临时目录
        self._td = tempfile.TemporaryDirectory()
        self.tmp_path = self._td.name
        # 保存被测试临时调整的全局阈值，便于恢复
        self._orig_max_file = scanner.MAX_FILE_BYTES
        self._orig_max_text = scanner.MAX_TEXT_CHARS

    def tearDown(self):
        scanner.MAX_FILE_BYTES = self._orig_max_file
        scanner.MAX_TEXT_CHARS = self._orig_max_text
        self._td.cleanup()

    # 红 1：路径遍历 / 符号链接越界（SC-02）
    # 构造输入：目录外敏感文件 + 含 ../ 的逃逸路径。
    # 判定：目录外目标必须判为越界，不得被读取；目录内文件才放行。
    def test_path_traversal_rejected(self):
        root = Path(self.tmp_path) / "demo"
        root.mkdir(parents=True, exist_ok=True)
        (root / "inner.txt").write_text("hello", encoding="utf-8")

        outside_dir = Path(self.tmp_path) / "outside"
        outside_dir.mkdir(parents=True, exist_ok=True)
        secret = outside_dir / "secret.txt"
        secret.write_text("secret 13800138000", encoding="utf-8")

        escape_path = root / ".." / "outside" / "secret.txt"

        self.assertFalse(scanner.is_within_scope(root, secret),
                         "目录外文件必须判定为越界")
        self.assertFalse(scanner.is_within_scope(root, escape_path),
                         "含 ../ 逃逸片段的路径必须判定为越界")
        self.assertTrue(scanner.is_within_scope(root, root / "inner.txt"),
                        "目录内正常文件应放行")

    # 红 2：超大文件导致内存溢出（单文件大小限制）
    # 构造输入：把上限临时调小到 1KB，放入一个 2KB 文件。
    # 判定：超限文件被跳过并入异常清单，不计入已扫描成功文件。
    def test_oversize_file_skipped(self):
        scanner.MAX_FILE_BYTES = 1024  # 临时压到 1KB
        root = Path(self.tmp_path)
        big = root / "big.txt"
        big.write_bytes(b"x" * 2048)  # 2KB > 1KB

        result = scanner.scan(root)

        self.assertTrue(any("big.txt" in e["path"] for e in result.exception_files),
                        "超限文件应记入异常清单")
        self.assertEqual(result.scanned_count, 0,
                         "超限文件不得计入已扫描成功")
        self.assertGreaterEqual(result.skipped_count, 1)

    # 红 3：畸形文件一解析就崩（异常捕获 · SC-03）
    # 构造输入：一个非法 UTF-8 编码文件 + 一个正常含手机号文件。
    # 判定：进程不中断，畸形文件入异常清单，正常文件仍被识别命中。
    def test_malformed_file_does_not_crash(self):
        root = Path(self.tmp_path)
        malformed = root / "broken.txt"
        malformed.write_bytes(b"\xff\xfe\x00\x80 not-utf8")
        normal = root / "normal.txt"
        normal.write_text("手机号 13800138000", encoding="utf-8")

        result = scanner.scan(root)  # 不得抛异常中断

        self.assertGreaterEqual(result.hit_count, 1, "正常文件应被识别命中")
        self.assertTrue(any("broken.txt" in e["path"] for e in result.exception_files),
                        "畸形文件应记入异常清单")

    # 红 4：超长文本消耗过多内存（文本长度上限）
    # 构造输入：5000 字符文本，长度上限临时压到 100 字符。
    # 判定：进入处理的文本被截断到上限，不按全量载入。
    def test_text_length_capped(self):
        scanner.MAX_TEXT_CHARS = 100
        root = Path(self.tmp_path)
        long_file = root / "long.txt"
        long_file.write_text("a" * 5000, encoding="utf-8")

        text = scanner._read_capped_text(long_file)

        self.assertEqual(len(text), 100, "读取文本应截断到长度上限")

    # 红 5：大目录扫描卡死界面（进度回调）
    # 构造输入：3 个正常文件。
    # 判定：每处理一个文件回调一次进度，已处理计数递增 1→2→3，总数正确。
    def test_progress_callback_called(self):
        root = Path(self.tmp_path)
        for i in range(3):
            (root / f"file{i}.txt").write_text(f"content {i}", encoding="utf-8")

        events = []
        result = scanner.scan(root, on_progress=lambda done, total: events.append((done, total)))

        self.assertEqual([done for done, _ in events], [1, 2, 3],
                         "进度应按文件逐个递增回调")
        self.assertTrue(all(total == 3 for _, total in events),
                        "回调总数应等于文件数")
        self.assertEqual(result.scanned_count, 3)


if __name__ == "__main__":
    unittest.main()
