#
# SPDX-License-Identifier: Apache-2.0
#
import textwrap

import testtools

import bandit
from bandit.core import config
from bandit.core import issue
from bandit.core import meta_ast
from bandit.core import metrics
from bandit.core import node_visitor
from bandit.core import test_set


class TarfileUnsafeMembersPluginTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        b_conf = config.BanditConfig()
        self.testset = test_set.BanditTestSet(
            b_conf, profile={"include": ["B202"]}
        )

    def _run_b202(self, code):
        source = textwrap.dedent(code)
        visitor = node_visitor.BanditNodeVisitor(
            fname="./test_sample.py",
            fdata=None,
            metaast=meta_ast.BanditMetaAst(),
            testset=self.testset,
            debug=True,
            nosec_lines={},
            metrics=metrics.Metrics(),
        )
        visitor.process(source)
        return visitor.tester.results

    def test_unsafe_extract_from_tarfile_open(self):
        results = self._run_b202(
            """
            import tarfile
            import tempfile

            def handler(filename):
                tar = tarfile.open(filename)
                for member in tar.getmembers():
                    tar.extract(member, path=tempfile.mkdtemp())
                tar.close()
            """
        )
        self.assertEqual(1, len(results))
        self.assertEqual("B202", results[0].test_id)
        self.assertEqual(bandit.HIGH, results[0].severity)
        self.assertEqual(bandit.HIGH, results[0].confidence)
        self.assertEqual(issue.Cwe.PATH_TRAVERSAL, results[0].cwe.id)

    def test_unsafe_extract_with_statement_and_closing(self):
        results = self._run_b202(
            """
            import contextlib
            import tarfile

            def handler(filename):
                with tarfile.open(filename) as tar:
                    tar.extract("a.txt")
                with contextlib.closing(tarfile.TarFile(filename)) as tar2:
                    tar2.extract("b.txt")
            """
        )
        self.assertEqual(2, len(results))
        self.assertTrue(all(r.severity == bandit.HIGH for r in results))

    def test_unsafe_extract_import_aliases_and_chained_calls(self):
        results = self._run_b202(
            """
            import tarfile as tf
            from tarfile import TarFile
            from tarfile import open as topen

            def handler(filename, member):
                tf.open(filename).extract(member)
                TarFile.gzopen(filename).extract(member)
                tar = topen(filename)
                TarFile.extract(tar, member)
            """
        )
        self.assertEqual(3, len(results))
        self.assertTrue(all(r.severity == bandit.HIGH for r in results))

    def test_unsafe_extract_type_annotation_and_self_attr(self):
        results = self._run_b202(
            """
            import tarfile

            def helper(tar: tarfile.TarFile, member):
                tar.extract(member)

            class Extractor:
                def __init__(self, filename):
                    self.tar = tarfile.open(filename)

                def unpack_one(self, member):
                    self.tar.extract(member)
            """
        )
        self.assertEqual(2, len(results))
        self.assertTrue(all(r.severity == bandit.HIGH for r in results))

    def test_unsafe_extract_non_data_filter(self):
        results = self._run_b202(
            """
            import tarfile

            with tarfile.open("archive.tar") as tar:
                tar.extract("a.txt", filter="fully_trusted")
                tar.extract("b.txt", filter="tar")
            """
        )
        self.assertEqual(2, len(results))
        self.assertTrue(all(r.severity == bandit.HIGH for r in results))

    def test_safe_extract_with_data_filter(self):
        results = self._run_b202(
            """
            import tarfile

            with tarfile.open("archive.tar") as tar:
                tar.extract("a.txt", filter="data")
                tar.extractall(filter="data")
            """
        )
        self.assertEqual(0, len(results))

    def test_no_false_positive_for_zipfile_extract(self):
        results = self._run_b202(
            """
            import tarfile
            import zipfile

            def handle_zip(filename):
                zf = zipfile.ZipFile(filename)
                zf.extract("a.txt")
                zf.extractall()
                with zipfile.ZipFile(filename) as zf2:
                    zf2.extract("b.txt")
                zipfile.ZipFile(filename).extract("c.txt")
            """
        )
        self.assertEqual(0, len(results))

    def test_no_false_positive_for_html_regex_and_unrelated_extract(self):
        results = self._run_b202(
            """
            import re
            import tarfile
            from bs4 import BeautifulSoup

            def extract(value):
                return value

            def clean_html(html):
                soup = BeautifulSoup(html, "html.parser")
                for tag in soup.find_all("script"):
                    tag.extract()

            def parse_with_param(parser, text):
                extract(text)
                return parser.extract(text)
            """
        )
        self.assertEqual(0, len(results))

    def test_no_false_positive_after_reassignment_or_separate_scope(self):
        results = self._run_b202(
            """
            import tarfile
            import zipfile

            def reassigned(f1, f2):
                archive = tarfile.open(f1)
                archive.extractall(filter="data")
                archive = zipfile.ZipFile(f2)
                archive.extract("a.txt")

            def tar_scope(fn):
                archive = tarfile.open(fn)
                archive.close()

            def unrelated_scope(archive):
                archive.extract("a.txt")

            def branch_isolated(cond, f1, f2):
                if cond:
                    archive = tarfile.open(f1)
                    archive.close()
                else:
                    archive = zipfile.ZipFile(f2)
                    archive.extract("a.txt")
            """
        )
        self.assertEqual(0, len(results))

    def test_branch_merge_detects_possible_tarfile(self):
        results = self._run_b202(
            """
            import tarfile
            import zipfile

            def maybe_tar(cond, f1, f2):
                if cond:
                    archive = tarfile.open(f1)
                else:
                    archive = zipfile.ZipFile(f2)
                archive.extract("a.txt")
            """
        )
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.HIGH, results[0].severity)

    def test_extractall_severity_levels(self):
        results = self._run_b202(
            """
            import tarfile

            def safe_members(tf):
                return []

            def handler(filename):
                tar = tarfile.open(filename)
                tar.extractall()
                tar.extractall(members=safe_members(tar))
                tar.extractall(members=[])
            """
        )
        self.assertEqual(3, len(results))
        self.assertEqual(bandit.HIGH, results[0].severity)
        self.assertEqual(bandit.LOW, results[1].severity)
        self.assertEqual(bandit.MEDIUM, results[2].severity)
