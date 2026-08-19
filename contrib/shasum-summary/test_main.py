import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import main


@contextlib.contextmanager
def repo(files):
    """Create a temporary directory holding files and chdir into it."""
    previous = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        for path, content in files.items():
            full = os.path.join(tmp, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write(content)
        os.chdir(tmp)
        try:
            yield tmp
        finally:
            os.chdir(previous)


def git_diff(stdout):
    return mock.patch.object(
        main.subprocess,
        "run",
        return_value=subprocess.CompletedProcess([], 0, stdout=stdout, stderr=""),
    )


class TestChangedFiles(unittest.TestCase):
    def test_diff_range_is_passed_to_git(self):
        with git_diff("") as run:
            main.changed_files("HEAD~..HEAD")
        run.assert_called_once_with(
            ["git", "diff", "--no-commit-id", "--name-only", "HEAD~..HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )

    def test_empty_diff(self):
        with git_diff("\n"):
            self.assertEqual(main.changed_files("range"), set())

    def test_collects_release_and_filename(self):
        with git_diff("22.0/user/all.SHA256SUMS\n22.0/other/all.SHA256SUMS\n"):
            self.assertEqual(
                main.changed_files("range"), {("22.0", "all.SHA256SUMS")}
            )

    def test_ignores_signatures_and_non_release_paths(self):
        diff = "\n".join(
            [
                "22.0/user/all.SHA256SUMS.asc",
                "README.md",
                "contrib/shasum-summary/main.py",
                "builder-keys/user.gpg",
                "22.0/user/nested/dir/all.SHA256SUMS",
                "22.0/user",
                "",
            ]
        )
        with git_diff(diff):
            self.assertEqual(main.changed_files("range"), set())

    def test_multiple_releases_and_filenames(self):
        diff = "\n".join(
            [
                "22.0/user/all.SHA256SUMS",
                "22.0/user/noncodesigned.SHA256SUMS",
                "23.0/user/all.SHA256SUMS",
            ]
        )
        with git_diff(diff):
            self.assertEqual(
                main.changed_files("range"),
                {
                    ("22.0", "all.SHA256SUMS"),
                    ("22.0", "noncodesigned.SHA256SUMS"),
                    ("23.0", "all.SHA256SUMS"),
                },
            )


class TestReadFiles(unittest.TestCase):
    def test_reads_all_builders_of_a_release(self):
        files = {
            "22.0/alice/all.SHA256SUMS": "aa  bitcoin-22.0-x86_64-linux-gnu.tar.gz\n",
            "22.0/bob/all.SHA256SUMS": "bb  bitcoin-22.0-x86_64-linux-gnu.tar.gz\n\n",
            # not part of the requested (release, filename) pairs
            "22.0/alice/noncodesigned.SHA256SUMS": "cc  bitcoin-22.0-win64.zip\n",
        }
        with repo(files):
            data = main.read_files({("22.0", "all.SHA256SUMS")})
        self.assertEqual(
            data,
            {
                "22.0": {
                    "all.SHA256SUMS": {
                        "alice": {"bitcoin-22.0-x86_64-linux-gnu.tar.gz": "aa"},
                        "bob": {"bitcoin-22.0-x86_64-linux-gnu.tar.gz": "bb"},
                    }
                }
            },
        )

    def test_release_without_matching_files(self):
        with repo({}):
            self.assertEqual(
                main.read_files({("22.0", "all.SHA256SUMS")}), {"22.0": {}}
            )

    def test_artifact_must_contain_release_version(self):
        files = {"22.0/alice/all.SHA256SUMS": "aa  bitcoin-23.0-win64.zip\n"}
        with repo(files):
            with self.assertRaises(AssertionError) as ctx:
                main.read_files({("22.0", "all.SHA256SUMS")})
        self.assertIn("does not contain release version 22.0", str(ctx.exception))

    def test_codesignatures_must_match_release_tag(self):
        files = {
            "22.0/alice/all.SHA256SUMS": "aa  bitcoin-22.0-codesignatures-22.1.tar.gz\n"
        }
        with repo(files):
            with self.assertRaises(AssertionError) as ctx:
                main.read_files({("22.0", "all.SHA256SUMS")})
        self.assertIn("signatures attached from incorrect tag", str(ctx.exception))

    def test_matching_codesignatures_tag_is_accepted(self):
        files = {
            "22.0/alice/all.SHA256SUMS": "aa  bitcoin-codesignatures-22.0.tar.gz\n"
        }
        with repo(files):
            data = main.read_files({("22.0", "all.SHA256SUMS")})
        self.assertEqual(
            data["22.0"]["all.SHA256SUMS"]["alice"],
            {"bitcoin-codesignatures-22.0.tar.gz": "aa"},
        )


class TestHashToSymbol(unittest.TestCase):
    def test_single_hash_matches(self):
        self.assertEqual(main.hash_to_symbol("aa", {"aa": 3}), main.SYMBOL_MATCH)

    def test_most_common_hash_is_stable_across_builders(self):
        hashes = {"aa": 1, "bb": 5}
        self.assertEqual(main.hash_to_symbol("bb", hashes), main.SYMBOLS[0])
        self.assertEqual(main.hash_to_symbol("aa", hashes), main.SYMBOLS[1])

    def test_symbols_wrap_around(self):
        hashes = {f"h{idx}": 1 for idx in range(len(main.SYMBOLS) + 1)}
        self.assertEqual(
            main.hash_to_symbol(f"h{len(main.SYMBOLS)}", hashes), main.SYMBOLS[0]
        )


class TestPrintSummaries(unittest.TestCase):
    @staticmethod
    def summary(data):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main.print_summaries(data)
        return out.getvalue()

    def test_matching_missing_and_mismatching_hashes(self):
        data = {
            "22.0": {
                "all.SHA256SUMS": {
                    "alice": {
                        "bitcoin-22.0-win64.zip": "aa",
                        "bitcoin-22.0-arm-linux.tar.gz": "cc",
                    },
                    "bob": {"bitcoin-22.0-win64.zip": "bb"},
                }
            }
        }
        text = self.summary(data)
        self.assertIn("`all.SHA256SUMS` summary for release `22.0`", text)
        # both builders report a different hash for win64
        self.assertRegex(text, r"win64\.zip\s+[^\s]+ [^\s]+\n")
        self.assertNotIn(f"win64.zip     {main.SYMBOL_MATCH}", text)
        # only alice attested the arm build
        self.assertRegex(text, rf"arm-linux\.tar\.gz\s+█ {main.SYMBOL_MISSING}")
        self.assertIn("- a: alice", text)
        self.assertIn("- b: bob", text)

    def test_all_hashes_match(self):
        data = {
            "22.0": {
                "all.SHA256SUMS": {
                    "alice": {"bitcoin-22.0-win64.zip": "aa"},
                    "bob": {"bitcoin-22.0-win64.zip": "aa"},
                }
            }
        }
        text = self.summary(data)
        self.assertIn(f"win64.zip {main.SYMBOL_MATCH} {main.SYMBOL_MATCH}", text)

    def test_releases_are_sorted(self):
        data = {
            release: {
                "all.SHA256SUMS": {"alice": {f"bitcoin-{release}-win64.zip": "aa"}}
            }
            for release in ["23.0", "22.0"]
        }
        text = self.summary(data)
        self.assertLess(text.index("release `22.0`"), text.index("release `23.0`"))

    def test_release_without_files_prints_nothing(self):
        self.assertEqual(self.summary({"22.0": {}}), "")


class TestMain(unittest.TestCase):
    def test_end_to_end(self):
        files = {
            "22.0/alice/all.SHA256SUMS": "aa  bitcoin-22.0-win64.zip\n",
            "22.0/bob/all.SHA256SUMS": "aa  bitcoin-22.0-win64.zip\n",
        }
        argv = ["main.py", "HEAD~..HEAD"]
        with repo(files), git_diff("22.0/alice/all.SHA256SUMS\n"):
            with mock.patch.object(sys, "argv", argv):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    main.main()
        text = out.getvalue()
        self.assertIn("`all.SHA256SUMS` summary for release `22.0`", text)
        self.assertIn(f"win64.zip {main.SYMBOL_MATCH} {main.SYMBOL_MATCH}", text)


if __name__ == "__main__":
    unittest.main()
