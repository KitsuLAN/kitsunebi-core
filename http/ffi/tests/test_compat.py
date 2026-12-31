# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression cases for the public C header comparison."""
import shutil
import tempfile
import unittest
from pathlib import Path

from compat import FEATURES, FFI, changes, inventory


class Compatibility(unittest.TestCase):
    def test_header_changes(self):
        include = FFI / "include"
        before = inventory(include, FEATURES)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "include"
            shutil.copytree(include, copy)
            header = copy / "kitsunebi.h"
            source = header.read_text()
            edits = [
                ("uint32_t code, http_status;", "uint32_t http_status, code;"),
                ("KN_STALE = 8", "KN_STALE = 88"),
                ("kn_read(const kn_client *", "kn_read(kn_client *"),
                ("int32_t (*kn_progress)", "int64_t (*kn_progress)"),
                ("#define KN_FEATURE_HTTP2        (UINT64_C(1) << 0)",
                 "#define KN_FEATURE_HTTP2 (UINT64_C(1) << 12)"),
                ("uint32_t kn_abi_version(void);", ""),
            ]
            changed = source
            for old, new in edits:
                self.assertIn(old, changed)
                changed = changed.replace(old, new, 1)
            header.write_text(changed)
            problems = {msg.split(":")[0] for msg in changes(before, inventory(copy, FEATURES))}
            self.assertEqual(problems, {
                "kn_result.code.offset", "kn_result.http_status.offset", "kn_result.members",
                "KN_STALE", "kn_read", "kn_progress", "KN_FEATURE_HTTP2", "kn_abi_version",
            })
            header.write_text(source.replace("#define KN_API_REVISION 1u", "#define KN_API_REVISION 2u")
                              + "\nvoid kn_added(void);\n")
            after = inventory(copy, FEATURES)
            self.assertIn("kn_added", after)
            self.assertGreater(after["KN_API_REVISION"], before["KN_API_REVISION"])
            self.assertEqual(list(changes(before, after)), [])
            after["KN_API_REVISION"] = 0
            self.assertTrue(list(changes(before, after)))


if __name__ == "__main__":
    unittest.main()
