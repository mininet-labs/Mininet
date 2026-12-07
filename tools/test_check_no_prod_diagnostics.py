import pathlib
import tempfile
import unittest

import check_no_prod_diagnostics as check


def write(root: pathlib.Path, name: str, text: str):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class StaticCheck(unittest.TestCase):
    def test_a_clean_manifest_passes(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            write(root, "a/Cargo.toml", '[features]\nbeta-diagnostics = ["mini-diag/beta"]\n')
            self.assertEqual(check.static_problems(root), [])

    def test_a_default_feature_that_enables_diagnostics_is_caught(self):
        for body in ('["beta-diagnostics"]', '["x", "mini-diag/beta"]'):
            with tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                write(
                    root,
                    "a/Cargo.toml",
                    f'[features]\ndefault = {body}\nbeta-diagnostics = ["mini-diag/beta"]\n',
                )
                self.assertEqual(len(check.static_problems(root)), 1, body)

    def test_multiline_default_lists_are_checked(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            write(root, "a/Cargo.toml", '[features]\ndefault = [\n  "x",\n  "beta-diagnostics",\n]\n')
            self.assertEqual(len(check.static_problems(root)), 1)

    def test_target_and_vendor_directories_are_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            write(root, "target/x/Cargo.toml", 'default = ["beta-diagnostics"]\n')
            write(root, "vendor/x/Cargo.toml", 'default = ["beta-diagnostics"]\n')
            self.assertEqual(check.static_problems(root), [])


if __name__ == "__main__":
    unittest.main()
