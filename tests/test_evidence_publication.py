import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from traceguard import evidence_publication
from traceguard.evidence_publication import publish_text_pair_atomic, write_text_atomic


class EvidencePublicationTests(unittest.TestCase):
    def assert_no_publication_siblings(self, *destinations: Path) -> None:
        for destination in destinations:
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.tmp")), [])

    def test_write_text_atomic_writes_content_with_private_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "nested" / "report.json"

            write_text_atomic(destination, "new-report")

            self.assertEqual(destination.read_text(encoding="utf-8"), "new-report")
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
            self.assert_no_publication_siblings(destination)

    def test_write_text_atomic_failure_preserves_destination_and_cleans_staging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            destination.write_text("old-report", encoding="utf-8")

            with patch.object(
                evidence_publication,
                "_write_text_and_sync",
                side_effect=OSError("disk full"),
            ):
                with self.assertRaisesRegex(OSError, "disk full"):
                    write_text_atomic(destination, "new-report")

            self.assertEqual(destination.read_text(encoding="utf-8"), "old-report")
            self.assert_no_publication_siblings(destination)

    def test_write_text_atomic_replace_failure_preserves_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            destination.write_text("old-report", encoding="utf-8")

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=OSError("replace failed"),
            ):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    write_text_atomic(destination, "new-report")

            self.assertEqual(destination.read_text(encoding="utf-8"), "old-report")
            self.assert_no_publication_siblings(destination)

    def test_write_text_atomic_cleanup_failure_does_not_mask_original_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=OSError("replace failed"),
            ), patch.object(Path, "unlink", side_effect=OSError("cleanup failed")):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    write_text_atomic(destination, "new-report")

    def test_write_text_atomic_flushes_and_fsyncs_file_and_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            original_fsync = evidence_publication.os.fsync
            directory_fds: list[int] = []
            fsynced_types: list[int] = []

            original_open = evidence_publication.os.open

            def record_open(path: object, flags: int, *args: object) -> int:
                descriptor = original_open(path, flags, *args)
                if Path(path) == destination.parent:
                    directory_fds.append(descriptor)
                return descriptor

            def record_fsync(descriptor: int) -> None:
                fsynced_types.append(stat.S_IFMT(os.fstat(descriptor).st_mode))
                original_fsync(descriptor)

            with patch.object(evidence_publication.os, "open", side_effect=record_open), patch.object(
                evidence_publication.os, "fsync", side_effect=record_fsync
            ):
                write_text_atomic(destination, "new-report")

            self.assertTrue(directory_fds)
            self.assertIn(stat.S_IFREG, fsynced_types)
            self.assertIn(stat.S_IFDIR, fsynced_types)

    def test_publish_pair_writes_both_complete_documents_with_private_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            staged_modes: list[int] = []
            original_write = evidence_publication._write_text_and_sync

            def record_staging_mode(file_handle: object, text: str) -> None:
                staged_modes.append(stat.S_IMODE(os.fstat(file_handle.fileno()).st_mode))  # type: ignore[attr-defined]
                original_write(file_handle, text)

            with patch.object(
                evidence_publication, "_write_text_and_sync", side_effect=record_staging_mode
            ):
                publish_text_pair_atomic(
                    (json_path, '{"status": "ok"}'),
                    (html_path, "<html>ok</html>"),
                )

            self.assertEqual(json_path.read_text(encoding="utf-8"), '{"status": "ok"}')
            self.assertEqual(html_path.read_text(encoding="utf-8"), "<html>ok</html>")
            self.assertEqual(staged_modes, [0o600, 0o600])
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(html_path.stat().st_mode), 0o600)
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_backup_staging_files_have_private_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_mkstemp = evidence_publication.tempfile.mkstemp
            staged_modes: list[int] = []

            def record_mode(*args: object, **kwargs: object) -> tuple[int, str]:
                descriptor, name = original_mkstemp(*args, **kwargs)
                staged_modes.append(stat.S_IMODE(os.fstat(descriptor).st_mode))
                return descriptor, name

            with patch.object(
                evidence_publication.tempfile, "mkstemp", side_effect=record_mode
            ):
                publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(staged_modes, [0o600, 0o600, 0o600, 0o600])
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(html_path.stat().st_mode), 0o600)

    def test_publish_pair_fsyncs_files_and_each_unique_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            json_path.parent.mkdir()
            html_path.parent.mkdir()
            original_open = evidence_publication.os.open
            original_fsync = evidence_publication.os.fsync
            directory_opens: list[tuple[int, Path]] = []
            fsynced_types: list[int] = []

            def record_open(path: object, flags: int, *args: object) -> int:
                descriptor = original_open(path, flags, *args)
                path_value = Path(path)
                if path_value in {json_path.parent, html_path.parent}:
                    directory_opens.append((descriptor, path_value))
                return descriptor

            def record_fsync(descriptor: int) -> None:
                fsynced_types.append(stat.S_IFMT(os.fstat(descriptor).st_mode))
                original_fsync(descriptor)

            with patch.object(evidence_publication.os, "open", side_effect=record_open), patch.object(
                evidence_publication.os, "fsync", side_effect=record_fsync
            ):
                publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(
                {parent for _, parent in directory_opens},
                {json_path.parent, html_path.parent},
            )
            self.assertGreaterEqual(fsynced_types.count(stat.S_IFREG), 2)
            self.assertGreaterEqual(fsynced_types.count(stat.S_IFDIR), 2)

    def test_publish_pair_second_staging_failure_preserves_both_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_write = evidence_publication._write_text_and_sync
            calls = 0

            def fail_second_write(file_handle: object, text: str) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("html staging failed")
                original_write(file_handle, text)

            with patch.object(
                evidence_publication, "_write_text_and_sync", side_effect=fail_second_write
            ):
                with self.assertRaisesRegex(OSError, "html staging failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_first_replace_failure_preserves_both_destinations(self) -> None:
        self._assert_replace_failure_rolls_back(failing_call=1)

    def test_publish_pair_second_replace_failure_rolls_back_both_destinations(self) -> None:
        self._assert_replace_failure_rolls_back(failing_call=2)

    def _assert_replace_failure_rolls_back(self, failing_call: int) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            calls = 0

            def fail_replace(source: object, destination: object) -> None:
                nonlocal calls
                calls += 1
                if calls == failing_call:
                    raise OSError(f"replace {failing_call} failed")
                original_replace(source, destination)

            with patch.object(evidence_publication.os, "replace", side_effect=fail_replace):
                with self.assertRaisesRegex(OSError, f"replace {failing_call} failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_partial_failure_restores_absent_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            calls = 0

            def fail_second_replace(source: object, destination: object) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("html replace failed")
                original_replace(source, destination)

            with patch.object(evidence_publication.os, "replace", side_effect=fail_second_replace):
                with self.assertRaisesRegex(OSError, "html replace failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertFalse(json_path.exists())
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_rollback_fsyncs_affected_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            json_path.parent.mkdir()
            html_path.parent.mkdir()
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            original_open = evidence_publication.os.open
            calls = 0
            opened_parents: list[Path] = []

            def fail_second_replace(source: object, destination: object) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("html replace failed")
                original_replace(source, destination)

            def record_open(path: object, flags: int, *args: object) -> int:
                opened_parents.append(Path(path))
                return original_open(path, flags, *args)

            with patch.object(
                evidence_publication.os, "replace", side_effect=fail_second_replace
            ), patch.object(evidence_publication.os, "open", side_effect=record_open):
                with self.assertRaisesRegex(OSError, "html replace failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertIn(json_path.parent, opened_parents)

    def test_publish_pair_cleans_staging_and_backups_when_rollback_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            calls = 0

            def fail_publish_and_rollback(source: object, destination: object) -> None:
                nonlocal calls
                calls += 1
                if calls in {2, 3}:
                    raise OSError("publication failed" if calls == 2 else "rollback failed")
                original_replace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=fail_publish_and_rollback
            ):
                with self.assertRaisesRegex(OSError, "publication failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_requires_exactly_two_entries_before_touching_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "missing" / "report.json"

            other = Path(tmp) / "other" / "report.html"
            third = Path(tmp) / "third" / "report.txt"
            for entries in (
                (),
                ((destination, "one"),),
                ((destination, "one"), (other, "two"), (third, "three")),
            ):
                with self.subTest(entry_count=len(entries)):
                    with self.assertRaisesRegex(ValueError, "exactly two"):
                        publish_text_pair_atomic(*entries)
                    self.assertFalse(destination.parent.exists())
                    self.assertFalse(other.parent.exists())
                    self.assertFalse(third.parent.exists())

    def test_publish_pair_rejects_same_resolved_destination_before_touching_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "missing"
            destination = parent / "report.json"
            alias = parent / "child" / ".." / "report.json"

            with self.assertRaisesRegex(ValueError, "distinct"):
                publish_text_pair_atomic((destination, "one"), (alias, "two"))

            self.assertFalse(parent.exists())


if __name__ == "__main__":
    unittest.main()
