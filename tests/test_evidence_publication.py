import errno
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Callable
from unittest.mock import patch

from traceguard import evidence_publication
from traceguard.evidence_publication import publish_text_pair_atomic, write_text_atomic


class EvidencePublicationTests(unittest.TestCase):
    def assert_no_publication_siblings(self, *destinations: Path) -> None:
        for destination in destinations:
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.tmp")), [])
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.backup")), [])
            self.assertEqual(list(destination.parent.glob(f".{destination.name}.*.source")), [])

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

    def test_write_text_atomic_rejects_stage_substitution_before_publication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            destination = parent / "report.json"
            attacker = parent / "attacker.txt"
            destination.write_text("old-report", encoding="utf-8")
            attacker.write_text("attacker-content", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            substituted = False

            def substitute_staged_path(source: object, target: object) -> None:
                nonlocal substituted
                source_path = Path(source)
                if source_path.name.endswith(".tmp") and not substituted:
                    substituted = True
                    source_path.unlink()
                    source_path.symlink_to(attacker)
                original_replace(source, target)

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=substitute_staged_path,
            ):
                with self.assertRaises(Exception) as raised:
                    write_text_atomic(destination, "new-report")

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertEqual(destination.read_text(encoding="utf-8"), "old-report")
            self.assertEqual(attacker.read_text(encoding="utf-8"), "attacker-content")
            self.assertNotIn(str(parent), str(raised.exception))
            self.assert_no_publication_siblings(destination)

    def test_write_text_atomic_wraps_source_inspection_failure_without_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            destination = parent / "report.json"
            destination.write_text("old-report", encoding="utf-8")
            original_lstat = Path.lstat
            failed = False

            def fail_source_lstat(path: Path) -> os.stat_result:
                nonlocal failed
                if (
                    path.name == "original"
                    and path.parent.name.endswith(".source")
                    and not failed
                ):
                    failed = True
                    raise OSError(5, "source inspection failed", str(path))
                return original_lstat(path)

            with patch.object(Path, "lstat", new=fail_source_lstat):
                with self.assertRaises(Exception) as raised:
                    write_text_atomic(destination, "new-report")

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertNotIn(str(parent), str(raised.exception))
            self.assertEqual(destination.read_text(encoding="utf-8"), "old-report")
            self.assert_no_publication_siblings(destination)

    def test_write_text_atomic_rolls_back_source_swap_after_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            destination = parent / "report.json"
            attacker = parent / "attacker.txt"
            destination.write_text("old-report", encoding="utf-8")
            attacker.write_text("attacker-content", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            swapped = False

            def swap_validated_source(source: object, target: object) -> None:
                nonlocal swapped
                source_path = Path(source)
                if (
                    Path(target) == destination
                    and source_path.parent.name.endswith(".source")
                    and not swapped
                ):
                    swapped = True
                    source_path.unlink()
                    source_path.symlink_to(attacker)
                original_replace(source, target)

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=swap_validated_source,
            ):
                with self.assertRaises(Exception) as raised:
                    write_text_atomic(destination, "new-report")

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None),
                "rollback_failed",
            )
            self.assertEqual(destination.read_text(encoding="utf-8"), "old-report")
            self.assertEqual(attacker.read_text(encoding="utf-8"), "attacker-content")
            self.assertNotIn(str(parent), str(raised.exception))
            self.assertEqual(list(parent.glob(f".{destination.name}.*.tmp")), [])
            self.assertEqual(list(parent.glob(f".{destination.name}.*.source")), [])
            recovery = list(parent.glob(f".{destination.name}.*.backup"))
            self.assertEqual(len(recovery), 1)
            self.assertEqual(stat.S_IMODE(recovery[0].stat().st_mode), 0o700)
            self.assertTrue((recovery[0] / "original").is_symlink())

    def test_write_text_atomic_binds_parent_before_symlink_retarget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original_parent = root / "original"
            new_parent = root / "new"
            linked_parent = root / "reports"
            original_parent.mkdir()
            new_parent.mkdir()
            linked_parent.symlink_to(original_parent, target_is_directory=True)
            destination = linked_parent / "report.json"
            original_destination = original_parent / destination.name
            new_destination = new_parent / destination.name
            original_destination.write_text("old-report", encoding="utf-8")
            original_rename_noreplace = evidence_publication._rename_noreplace
            retargeted = False

            def retarget_during_preflight(source: Path, target: Path) -> None:
                nonlocal retargeted
                if not retargeted and target.name.endswith(".probe"):
                    retargeted = True
                    linked_parent.unlink()
                    linked_parent.symlink_to(new_parent, target_is_directory=True)
                    raise OSError(5, "parent retargeted", str(linked_parent))
                original_rename_noreplace(source, target)

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=retarget_during_preflight,
            ):
                with self.assertRaises(Exception) as raised:
                    write_text_atomic(destination, "new-report")

            self.assertEqual(
                getattr(raised.exception, "stage_code", None),
                "atomic_noreplace_failed",
            )
            self.assertNotIn(str(root), str(raised.exception))
            if raised.exception.__cause__ is not None:
                self.assertNotIn(str(root), str(raised.exception.__cause__))
            self.assertEqual(original_destination.read_text(encoding="utf-8"), "old-report")
            self.assertFalse(new_destination.exists())
            for parent in (original_parent, new_parent):
                self.assertEqual(list(parent.glob(".report.json.*.tmp")), [])
                self.assertEqual(list(parent.glob(".report.json.*.source")), [])
                self.assertEqual(list(parent.glob(".report.json.*.backup")), [])
                self.assertEqual(list(parent.glob(".evidence-noreplace-*.probe")), [])

    def test_write_text_atomic_replace_failure_preserves_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            destination.write_text("old-report", encoding="utf-8")
            original_replace = evidence_publication.os.replace

            def fail_destination_replace(source: object, target: object) -> None:
                if Path(target) == destination:
                    raise OSError("replace failed")
                original_replace(source, target)

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=fail_destination_replace,
            ):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    write_text_atomic(destination, "new-report")

            self.assertEqual(destination.read_text(encoding="utf-8"), "old-report")
            self.assert_no_publication_siblings(destination)

    def test_write_text_atomic_cleanup_failure_does_not_mask_original_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "report.json"
            original_rename_noreplace = evidence_publication._rename_noreplace
            original_unlink = Path.unlink
            publication_failed = False

            def fail_destination_move(source: Path, target: Path) -> None:
                nonlocal publication_failed
                if target == destination:
                    publication_failed = True
                    raise OSError("replace failed")
                original_rename_noreplace(source, target)

            def fail_source_cleanup(
                path: Path, *args: object, **kwargs: object
            ) -> None:
                if publication_failed and path.parent.name.endswith(".source"):
                    raise OSError("cleanup failed")
                original_unlink(path, *args, **kwargs)

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=fail_destination_move,
            ), patch.object(Path, "unlink", new=fail_source_cleanup):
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

    def test_write_text_atomic_preserves_cleanup_and_fsync_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            destination = parent / "report.json"

            with patch.object(
                evidence_publication,
                "_cleanup_paths",
                return_value=OSError("cleanup failed"),
            ), patch.object(
                evidence_publication,
                "_fsync_parents",
                side_effect=OSError("fsync failed"),
            ):
                with self.assertRaises(Exception) as raised:
                    write_text_atomic(destination, "new-report")

            self.assertEqual(getattr(raised.exception, "stage_code", None), "cleanup_failed")
            self.assertEqual(
                getattr(raised.exception, "related_stage_codes", ()), ("fsync_failed",)
            )
            self.assertNotIn(str(parent), str(raised.exception))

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
                if kwargs.get("suffix") == ".tmp":
                    staged_modes.append(stat.S_IMODE(os.fstat(descriptor).st_mode))
                return descriptor, name

            with patch.object(
                evidence_publication.tempfile, "mkstemp", side_effect=record_mode
            ):
                publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(staged_modes, [0o600, 0o600])
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(html_path.stat().st_mode), 0o600)

    def test_publish_pair_moves_original_into_private_backup_container(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            json_path.chmod(0o640)
            original_replace = evidence_publication.os.replace
            observations: list[tuple[bool, int, int, bytes, bool]] = []

            def inspect_first_move(source: object, destination: object) -> None:
                original_replace(source, destination)
                if Path(source) == json_path:
                    contained_original = Path(destination)
                    container = contained_original.parent
                    top_level_exposure = any(
                        candidate.is_file()
                        and not candidate.is_symlink()
                        and candidate.read_bytes() == b"old-json"
                        for candidate in parent.iterdir()
                    )
                    observations.append(
                        (
                            container.parent == parent,
                            stat.S_IMODE(container.stat().st_mode),
                            stat.S_IMODE(contained_original.stat().st_mode),
                            contained_original.read_bytes(),
                            top_level_exposure,
                        )
                    )

            with patch.object(
                evidence_publication.os, "replace", side_effect=inspect_first_move
            ):
                publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(observations, [(True, 0o700, 0o640, b"old-json", False)])
            self.assertEqual([path for path in parent.iterdir() if path.is_dir()], [])

    def test_publish_pair_success_does_not_mutate_external_hardlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            alias_path = Path(tmp) / "external-alias.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            json_path.chmod(0o644)
            os.link(json_path, alias_path)
            html_path.write_text("old-html", encoding="utf-8")
            original_inode = alias_path.stat().st_ino

            publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(alias_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(alias_path.stat().st_ino, original_inode)
            self.assertEqual(stat.S_IMODE(alias_path.stat().st_mode), 0o644)
            self.assertEqual(json_path.read_text(encoding="utf-8"), "new-json")
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o600)
            self.assertNotEqual(json_path.stat().st_ino, alias_path.stat().st_ino)

    def test_publish_pair_rollback_restores_external_hardlink_relationship(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            alias_path = Path(tmp) / "external-alias.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            json_path.chmod(0o644)
            os.link(json_path, alias_path)
            html_path.write_text("old-html", encoding="utf-8")
            original_inode = alias_path.stat().st_ino
            original_replace = evidence_publication.os.replace
            failed = False

            def fail_html_publish(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == html_path and not failed:
                    failed = True
                    raise OSError("html replace failed")
                original_replace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=fail_html_publish
            ):
                with self.assertRaisesRegex(OSError, "html replace failed"):
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(alias_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(json_path.stat().st_ino, original_inode)
            self.assertEqual(alias_path.stat().st_ino, original_inode)
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(alias_path.stat().st_mode), 0o644)

    def test_publish_pair_failed_restore_preserves_private_recovery_container(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            original_rename_noreplace = evidence_publication._rename_noreplace
            original_open = evidence_publication.os.open
            publication_failed = False
            restore_failed = False
            fsync_failed = False
            attempted_directories: list[Path] = []

            def fail_publish_and_first_restore(source: object, destination: object) -> None:
                nonlocal publication_failed
                destination_path = Path(destination)
                if destination_path == html_path and not publication_failed:
                    publication_failed = True
                    raise OSError("html publication failed")
                original_replace(source, destination)

            def fail_first_restore(source: Path, destination: Path) -> None:
                nonlocal restore_failed
                if source.parent.name.endswith(".backup") and not restore_failed:
                    restore_failed = True
                    raise OSError("restore failed")
                original_rename_noreplace(source, destination)

            def fail_recovery_container_fsync(
                path: object, flags: int, *args: object
            ) -> int:
                nonlocal fsync_failed
                path_value = Path(path)
                if path_value.is_dir():
                    attempted_directories.append(path_value)
                if path_value.name.endswith(".backup") and not fsync_failed:
                    fsync_failed = True
                    raise OSError("recovery fsync failed")
                return original_open(path, flags, *args)

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=fail_publish_and_first_restore,
            ), patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=fail_first_restore,
            ), patch.object(
                evidence_publication.os,
                "open",
                side_effect=fail_recovery_container_fsync,
            ):
                with self.assertRaisesRegex(OSError, "html publication failed") as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            recovery_error = raised.exception.__cause__
            self.assertIsNotNone(recovery_error)
            self.assertEqual(getattr(recovery_error, "stage_code", None), "rollback_failed")
            self.assertEqual(
                getattr(recovery_error, "related_stage_codes", ()), ("fsync_failed",)
            )
            self.assertEqual(
                getattr(recovery_error, "recovery_hints", ()),
                (
                    "Original retained in mode-0700 sibling recovery container for destination index 1.",
                ),
            )
            self.assertNotIn(str(parent), str(recovery_error))
            containers = list(parent.glob(".*.backup"))
            self.assertEqual(len(containers), 1)
            self.assertEqual(stat.S_IMODE(containers[0].stat().st_mode), 0o700)
            self.assertEqual((containers[0] / "original").read_text(encoding="utf-8"), "old-html")
            self.assertIn(containers[0], attempted_directories)
            self.assertIn(parent, attempted_directories)
            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertFalse(html_path.exists())

    def test_publish_pair_absent_destination_race_does_not_overwrite_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            html_path.write_text("old-html", encoding="utf-8")
            original_lexists = evidence_publication._lexists
            raced = False

            def race_fifo_after_absence_check(path: Path) -> bool:
                nonlocal raced
                exists = original_lexists(path)
                if path == json_path and not exists and not raced:
                    raced = True
                    os.mkfifo(json_path, 0o600)
                return exists

            with patch.object(
                evidence_publication,
                "_lexists",
                side_effect=race_fifo_after_absence_check,
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "atomic_noreplace_failed"
            )
            self.assertNotIn(str(Path(tmp)), str(raised.exception))
            self.assertTrue(stat.S_ISFIFO(json_path.lstat().st_mode))
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_rollback_does_not_unlink_replacement_of_owned_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            original_rename_noreplace = evidence_publication._rename_noreplace

            def race_after_first_move(source: Path, destination: Path) -> None:
                destination_path = Path(destination)
                if destination_path == html_path:
                    os.mkfifo(html_path, 0o600)
                original_rename_noreplace(source, destination)
                if destination_path == json_path:
                    json_path.unlink()
                    os.mkfifo(json_path, 0o600)

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=race_after_first_move,
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertFalse(json_path.exists())
            self.assertFalse(html_path.exists())
            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None),
                "rollback_failed",
            )
            recovery = list(Path(tmp).glob(".report.json.*.backup"))
            self.assertEqual(len(recovery), 1)
            self.assertTrue(stat.S_ISFIFO((recovery[0] / "original").lstat().st_mode))

    def test_publish_pair_preserves_source_replaced_immediately_before_move(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            attacker = parent / "attacker.txt"
            attacker.write_text("attacker-content", encoding="utf-8")
            original_rename_noreplace = evidence_publication._rename_noreplace
            replaced = False

            def replace_source_before_move(source: Path, destination: Path) -> None:
                nonlocal replaced
                source_path = Path(source)
                if Path(destination) == json_path and not replaced:
                    replaced = True
                    source_path.unlink()
                    source_path.symlink_to(attacker)
                original_rename_noreplace(source, destination)

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=replace_source_before_move,
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertFalse(json_path.exists())
            self.assertEqual(attacker.read_text(encoding="utf-8"), "attacker-content")
            self.assertNotIn(str(parent), str(raised.exception))
            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None),
                "rollback_failed",
            )
            recovery = list(parent.glob(".report.json.*.backup"))
            self.assertEqual(len(recovery), 1)
            self.assertTrue((recovery[0] / "original").is_symlink())

    def test_publish_pair_rejects_stage_replaced_before_first_lstat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            attacker = parent / "attacker.txt"
            attacker_alias = parent / "attacker-alias.txt"
            attacker.write_text("attacker-content", encoding="utf-8")
            attacker.chmod(0o600)
            os.link(attacker, attacker_alias)
            original_replace = evidence_publication.os.replace
            replaced = False

            def replace_stage_before_move(source: object, destination: object) -> None:
                nonlocal replaced
                source_path = Path(source)
                if source_path.name.endswith(".tmp") and not replaced:
                    replaced = True
                    source_path.unlink()
                    original_replace(attacker, source_path)
                original_replace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=replace_stage_before_move
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertFalse(json_path.exists())
            self.assertEqual(attacker_alias.read_text(encoding="utf-8"), "attacker-content")
            self.assertNotIn(str(parent), str(raised.exception))

    def test_publish_pair_rejects_destination_replaced_immediately_after_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            original_rename_noreplace = evidence_publication._rename_noreplace
            replaced = False

            def replace_destination_after_move(source: Path, destination: Path) -> None:
                nonlocal replaced
                original_rename_noreplace(source, destination)
                if Path(destination) == json_path and not replaced:
                    replaced = True
                    json_path.unlink()
                    os.mkfifo(json_path, 0o600)

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=replace_destination_after_move,
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(
                getattr(raised.exception, "stage_code", None), "source_binding_failed"
            )
            self.assertFalse(json_path.exists())
            self.assertFalse(html_path.exists())
            self.assertNotIn(str(parent), str(raised.exception))
            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None),
                "rollback_failed",
            )
            recovery = list(parent.glob(".report.json.*.backup"))
            self.assertEqual(len(recovery), 1)
            self.assertTrue(stat.S_ISFIFO((recovery[0] / "original").lstat().st_mode))

    def test_publish_pair_quarantines_rollback_swap_without_deleting_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            original_lexists = evidence_publication._lexists
            original_replace = evidence_publication.os.replace
            raced_html = False
            swapped_json = False

            def race_html_after_absence(path: Path) -> bool:
                nonlocal raced_html
                exists = original_lexists(path)
                if path == html_path and not exists and not raced_html:
                    raced_html = True
                    os.mkfifo(html_path, 0o600)
                return exists

            def swap_json_before_quarantine(source: object, destination: object) -> None:
                nonlocal swapped_json
                source_path = Path(source)
                destination_path = Path(destination)
                if (
                    source_path == json_path
                    and destination_path.parent.name.endswith(".backup")
                    and not swapped_json
                ):
                    swapped_json = True
                    json_path.unlink()
                    os.mkfifo(json_path, 0o600)
                original_replace(source, destination)

            with patch.object(
                evidence_publication, "_lexists", side_effect=race_html_after_absence
            ), patch.object(
                evidence_publication.os, "replace", side_effect=swap_json_before_quarantine
            ):
                with self.assertRaises(Exception):
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertTrue(stat.S_ISFIFO(json_path.lstat().st_mode))
            self.assertTrue(stat.S_ISFIFO(html_path.lstat().st_mode))
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_preserves_quarantine_when_identity_check_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            original_lexists = evidence_publication._lexists
            original_lstat = Path.lstat
            raced_html = False
            lstat_failed = False

            def race_html_after_absence(path: Path) -> bool:
                nonlocal raced_html
                exists = original_lexists(path)
                if path == html_path and not exists and not raced_html:
                    raced_html = True
                    os.mkfifo(html_path, 0o600)
                return exists

            def fail_quarantine_lstat(path: Path) -> os.stat_result:
                nonlocal lstat_failed
                if (
                    path.name == "original"
                    and path.parent.name.endswith(".backup")
                    and not lstat_failed
                ):
                    lstat_failed = True
                    raise OSError("quarantine identity failed")
                return original_lstat(path)

            with patch.object(
                evidence_publication, "_lexists", side_effect=race_html_after_absence
            ), patch.object(Path, "lstat", new=fail_quarantine_lstat):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None), "rollback_failed"
            )
            containers = list(parent.glob(".report.json.*.backup"))
            self.assertEqual(len(containers), 1)
            self.assertTrue((containers[0] / "original").exists())
            self.assertEqual(stat.S_IMODE(containers[0].stat().st_mode), 0o700)
            self.assertIn("destination index 0", raised.exception.__cause__.recovery_hints[0])

    def test_publish_pair_existing_rollback_does_not_overwrite_external_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            failed = False

            def race_json_before_html_failure(source: object, destination: object) -> None:
                nonlocal failed
                source_path = Path(source)
                destination_path = Path(destination)
                if (
                    destination_path == html_path
                    and source_path.parent.name.endswith(".source")
                    and not failed
                ):
                    failed = True
                    json_path.unlink()
                    os.mkfifo(json_path, 0o600)
                    raise OSError("html publication failed")
                original_replace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=race_json_before_html_failure
            ):
                with self.assertRaisesRegex(OSError, "html publication failed") as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertTrue(stat.S_ISFIFO(json_path.lstat().st_mode))
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None), "rollback_failed"
            )
            recovery = list(parent.glob(".report.json.*.backup"))
            self.assertEqual(len(recovery), 1)
            self.assertEqual((recovery[0] / "original").read_text(), "old-json")

    def test_publish_pair_fails_closed_when_atomic_noreplace_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            with patch.object(evidence_publication.ctypes, "CDLL", return_value=object()):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(
                getattr(raised.exception, "stage_code", None),
                "atomic_noreplace_unavailable",
            )
            self.assertNotIn(str(parent), str(raised.exception))

    def test_publish_pair_preflights_atomic_noreplace_before_moving_existing_reports(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=evidence_publication.EvidencePublicationError(
                    "atomic_noreplace_unavailable"
                ),
            ) as rename_noreplace:
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertTrue(rename_noreplace.called)
            self.assertEqual(
                getattr(raised.exception, "stage_code", None),
                "atomic_noreplace_unavailable",
            )
            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)
            self.assertEqual(set(parent.iterdir()), {json_path, html_path})

    def test_publish_pair_treats_renameat2_eperm_as_unavailable_before_backups(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")

            def deny_renameat2(*args: object) -> int:
                return -1

            libc = type("FakeLibC", (), {"renameat2": staticmethod(deny_renameat2)})()
            with patch.object(
                evidence_publication.ctypes, "CDLL", return_value=libc
            ), patch.object(
                evidence_publication.ctypes, "get_errno", return_value=errno.EPERM
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(
                getattr(raised.exception, "stage_code", None),
                "atomic_noreplace_unavailable",
            )
            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_rolls_back_absent_destination_when_post_move_lstat_fails(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            original_rename_noreplace = evidence_publication._rename_noreplace
            original_lstat = Path.lstat
            json_moved = False
            lstat_failed = False

            def record_move(source: Path, destination: Path) -> None:
                nonlocal json_moved
                original_rename_noreplace(source, destination)
                if destination == json_path:
                    json_moved = True

            def fail_first_post_move_lstat(path: Path) -> os.stat_result:
                nonlocal lstat_failed
                if path == json_path and json_moved and not lstat_failed:
                    lstat_failed = True
                    raise OSError("post-move lstat failed")
                return original_lstat(path)

            with patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=record_move,
            ), patch.object(Path, "lstat", new=fail_first_post_move_lstat):
                with self.assertRaisesRegex(OSError, "post-move lstat failed"):
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertFalse(json_path.exists())
            self.assertFalse(html_path.exists())
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_restores_existing_destination_when_post_move_lstat_fails(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "report.json"
            html_path = parent / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            original_lstat = Path.lstat
            json_moved = False
            lstat_failed = False

            def record_existing_move(source: object, destination: object) -> None:
                nonlocal json_moved
                original_replace(source, destination)
                if (
                    Path(destination) == json_path
                    and Path(source).parent.name.endswith(".source")
                ):
                    json_moved = True

            def fail_first_post_move_lstat(path: Path) -> os.stat_result:
                nonlocal lstat_failed
                if path == json_path and json_moved and not lstat_failed:
                    lstat_failed = True
                    raise OSError("post-move lstat failed")
                return original_lstat(path)

            with patch.object(
                evidence_publication.os,
                "replace",
                side_effect=record_existing_move,
            ), patch.object(Path, "lstat", new=fail_first_post_move_lstat):
                with self.assertRaisesRegex(OSError, "post-move lstat failed"):
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_revalidates_actual_object_after_staging_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_write = evidence_publication._write_text_and_sync
            calls = 0

            def swap_json_for_directory(file_handle: object, text: str) -> None:
                nonlocal calls
                calls += 1
                original_write(file_handle, text)
                if calls == 1:
                    json_path.unlink()
                    json_path.mkdir()

            with patch.object(
                evidence_publication,
                "_write_text_and_sync",
                side_effect=swap_json_for_directory,
            ):
                with self.assertRaises(ValueError):
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertTrue(json_path.is_dir())
            self.assertEqual(html_path.read_text(encoding="utf-8"), "old-html")
            self.assert_no_publication_siblings(json_path, html_path)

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

    def test_publish_pair_second_replace_failure_restores_original_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            json_path.chmod(0o640)
            original_replace = evidence_publication.os.replace
            failed = False

            def fail_html_publish(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == html_path and not failed:
                    failed = True
                    raise OSError("html replace failed")
                original_replace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=fail_html_publish
            ):
                with self.assertRaisesRegex(OSError, "html replace failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(json_path.read_text(encoding="utf-8"), "old-json")
            self.assertEqual(stat.S_IMODE(json_path.stat().st_mode), 0o640)

    def test_publish_pair_second_replace_failure_restores_original_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.json"
            target.write_text("target-content", encoding="utf-8")
            target.chmod(0o640)
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.symlink_to(target.name)
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            failed = False

            def fail_html_publish(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == html_path and not failed:
                    failed = True
                    raise OSError("html replace failed")
                original_replace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=fail_html_publish
            ):
                with self.assertRaisesRegex(OSError, "html replace failed"):
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertTrue(json_path.is_symlink())
            self.assertEqual(os.readlink(json_path), target.name)
            self.assertEqual(target.read_text(encoding="utf-8"), "target-content")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)

    def _assert_replace_failure_rolls_back(self, failing_call: int) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            failure_destination = json_path if failing_call == 1 else html_path
            failed = False

            def fail_replace(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == failure_destination and not failed:
                    failed = True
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
            failed = False

            def fail_second_replace(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == html_path and not failed:
                    failed = True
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
            failed = False
            opened_parents: list[Path] = []

            def fail_second_replace(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == html_path and not failed:
                    failed = True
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

    def test_publish_pair_success_fsyncs_each_parent_after_backup_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            json_path.parent.mkdir()
            html_path.parent.mkdir()
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            events = self._record_cleanup_and_parent_open_events(
                lambda: publish_text_pair_atomic(
                    (json_path, "new-json"), (html_path, "new-html")
                )
            )

            self._assert_parent_opens_follow_cleanup(
                events, {json_path.parent, html_path.parent}
            )

    def test_publish_pair_success_surfaces_parent_fsync_failure_after_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_fsync_parents = evidence_publication._fsync_parents

            def fail_final_parent_fsync(
                paths: object, extra_directories: object = ()
            ) -> None:
                paths_tuple = tuple(paths)  # type: ignore[arg-type]
                if json_path in paths_tuple or html_path in paths_tuple:
                    raise OSError("parent fsync failed")
                original_fsync_parents(paths_tuple, extra_directories)  # type: ignore[arg-type]

            with patch.object(
                evidence_publication,
                "_fsync_parents",
                side_effect=fail_final_parent_fsync,
            ):
                with self.assertRaisesRegex(OSError, "parent fsync failed"):
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(json_path.read_text(encoding="utf-8"), "new-json")
            self.assertEqual(html_path.read_text(encoding="utf-8"), "new-html")
            self.assert_no_publication_siblings(json_path, html_path)

    def test_publish_pair_preserves_cleanup_and_fsync_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            json_path = parent / "json" / "report.json"
            html_path = parent / "html" / "report.html"
            json_path.parent.mkdir()
            html_path.parent.mkdir()
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_cleanup = evidence_publication._cleanup_backup_containers
            original_open = evidence_publication.os.open
            parents = {json_path.parent, html_path.parent}
            failing_parent = next(iter(parents))
            attempted_parents: list[Path] = []
            cleanup_attempted = False

            def fail_cleanup(containers: object) -> OSError:
                nonlocal cleanup_attempted
                original_cleanup(containers)  # type: ignore[arg-type]
                cleanup_attempted = True
                return OSError("cleanup failed")

            def fail_one_parent(path: object, flags: int, *args: object) -> int:
                path_value = Path(path)
                if cleanup_attempted and path_value in parents:
                    attempted_parents.append(path_value)
                    if path_value == failing_parent:
                        raise OSError("fsync failed")
                return original_open(path, flags, *args)

            with patch.object(
                evidence_publication,
                "_cleanup_backup_containers",
                side_effect=fail_cleanup,
            ), patch.object(
                evidence_publication.os, "open", side_effect=fail_one_parent
            ):
                with self.assertRaises(Exception) as raised:
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(getattr(raised.exception, "stage_code", None), "cleanup_failed")
            self.assertEqual(
                getattr(raised.exception, "related_stage_codes", ()), ("fsync_failed",)
            )
            self.assertNotIn(str(parent), str(raised.exception))
            self.assertEqual(set(attempted_parents), parents)

    def test_publish_pair_second_staging_failure_fsyncs_parents_after_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            original_write = evidence_publication._write_text_and_sync
            calls = 0

            def fail_second_write(file_handle: object, text: str) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("html staging failed")
                original_write(file_handle, text)

            def publish() -> None:
                with patch.object(
                    evidence_publication,
                    "_write_text_and_sync",
                    side_effect=fail_second_write,
                ):
                    with self.assertRaisesRegex(OSError, "html staging failed"):
                        publish_text_pair_atomic(
                            (json_path, "new-json"), (html_path, "new-html")
                        )

            events = self._record_cleanup_and_parent_open_events(publish)

            self._assert_parent_opens_follow_cleanup(
                events, {Path(tmp), json_path.parent, html_path.parent}
            )

    def test_publish_pair_primary_failure_attempts_fsync_for_every_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            json_path.parent.mkdir()
            html_path.parent.mkdir()
            parents = {json_path.parent, html_path.parent}
            first_parent = next(iter(parents))
            original_write = evidence_publication._write_text_and_sync
            original_open = evidence_publication.os.open
            write_calls = 0
            attempted_parents: list[Path] = []

            def fail_second_write(file_handle: object, text: str) -> None:
                nonlocal write_calls
                write_calls += 1
                if write_calls == 2:
                    raise OSError("html staging failed")
                original_write(file_handle, text)

            def fail_first_parent_open(path: object, flags: int, *args: object) -> int:
                path_value = Path(path)
                if path_value in parents:
                    attempted_parents.append(path_value)
                    if path_value == first_parent:
                        raise OSError("parent fsync failed")
                return original_open(path, flags, *args)

            with patch.object(
                evidence_publication,
                "_write_text_and_sync",
                side_effect=fail_second_write,
            ), patch.object(
                evidence_publication.os, "open", side_effect=fail_first_parent_open
            ):
                with self.assertRaisesRegex(OSError, "html staging failed"):
                    publish_text_pair_atomic(
                        (json_path, "new-json"), (html_path, "new-html")
                    )

            self.assertEqual(set(attempted_parents), parents)

    def test_publish_pair_fsyncs_new_directory_chain_bottom_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            json_parent = root / "json" / "nested"
            html_parent = root / "html" / "nested"
            json_path = json_parent / "report.json"
            html_path = html_parent / "report.html"
            expected = {
                root,
                root / "json",
                json_parent,
                root / "html",
                html_parent,
            }
            original_open = evidence_publication.os.open
            original_preflight = evidence_publication._preflight_atomic_noreplace
            attempted: list[Path] = []
            preflight_complete = False

            def record_preflight(destinations: object) -> None:
                nonlocal preflight_complete
                original_preflight(destinations)  # type: ignore[arg-type]
                preflight_complete = True

            def fail_one_directory(path: object, flags: int, *args: object) -> int:
                path_value = Path(path)
                if preflight_complete and path_value in expected:
                    attempted.append(path_value)
                    if path_value == json_parent:
                        raise OSError("json parent fsync failed")
                return original_open(path, flags, *args)

            with patch.object(
                evidence_publication,
                "_preflight_atomic_noreplace",
                side_effect=record_preflight,
            ), patch.object(
                evidence_publication.os, "open", side_effect=fail_one_directory
            ):
                with self.assertRaisesRegex(OSError, "json parent fsync failed"):
                    publish_text_pair_atomic((json_path, "json"), (html_path, "html"))

            self.assertEqual(set(attempted), expected)
            self.assertLess(attempted.index(json_parent), attempted.index(root / "json"))
            self.assertLess(attempted.index(root / "json"), attempted.index(root))
            self.assertLess(attempted.index(html_parent), attempted.index(root / "html"))

    def test_publish_pair_cross_parent_rollback_fsyncs_both_after_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "json" / "report.json"
            html_path = Path(tmp) / "html" / "report.html"
            json_path.parent.mkdir()
            html_path.parent.mkdir()
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            failed = False

            def fail_html_publish(source: object, destination: object) -> None:
                nonlocal failed
                if Path(destination) == html_path and not failed:
                    failed = True
                    raise OSError("html replace failed")
                original_replace(source, destination)

            def publish() -> None:
                with patch.object(
                    evidence_publication.os, "replace", side_effect=fail_html_publish
                ):
                    with self.assertRaisesRegex(OSError, "html replace failed"):
                        publish_text_pair_atomic(
                            (json_path, "new-json"), (html_path, "new-html")
                        )

            events = self._record_cleanup_and_parent_open_events(publish)

            self._assert_parent_opens_follow_cleanup(
                events, {json_path.parent, html_path.parent}
            )

    def test_publish_pair_rejects_directory_destination_without_mutating_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.mkdir()

            with self.assertRaisesRegex(ValueError, "unsupported"):
                publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertTrue(json_path.is_dir())
            self.assertFalse(html_path.exists())

    def test_publish_pair_rejects_special_file_destination_without_mutating_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            os.mkfifo(json_path, 0o600)

            with self.assertRaisesRegex(ValueError, "unsupported"):
                publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertTrue(stat.S_ISFIFO(json_path.lstat().st_mode))
            self.assertFalse(html_path.exists())

    def _record_cleanup_and_parent_open_events(
        self, action: Callable[[], None]
    ) -> list[tuple[str, Path]]:
        events: list[tuple[str, Path]] = []
        original_unlink = Path.unlink
        original_rmdir = Path.rmdir
        original_open = evidence_publication.os.open

        def record_unlink(path: Path, *args: object, **kwargs: object) -> None:
            events.append(("cleanup", path.parent))
            original_unlink(path, *args, **kwargs)

        def record_open(path: object, flags: int, *args: object) -> int:
            if Path(path).is_dir():
                events.append(("parent-open", Path(path)))
            return original_open(path, flags, *args)

        def record_rmdir(path: Path) -> None:
            events.append(("cleanup", path.parent))
            original_rmdir(path)

        with patch.object(Path, "unlink", new=record_unlink), patch.object(
            Path, "rmdir", new=record_rmdir
        ), patch.object(evidence_publication.os, "open", side_effect=record_open):
            action()
        return events

    def _assert_parent_opens_follow_cleanup(
        self, events: list[tuple[str, Path]], expected_parents: set[Path]
    ) -> None:
        cleanup_indexes = [index for index, event in enumerate(events) if event[0] == "cleanup"]
        parent_open_indexes = [
            index for index, event in enumerate(events) if event[0] == "parent-open"
        ]
        self.assertTrue(cleanup_indexes)
        self.assertTrue(parent_open_indexes)
        final_parent_open_indexes = [
            index for index in parent_open_indexes if index > max(cleanup_indexes)
        ]
        self.assertTrue(final_parent_open_indexes)
        self.assertEqual(
            {events[index][1] for index in final_parent_open_indexes}, expected_parents
        )

    def test_publish_pair_cleans_staging_but_preserves_failed_restore_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            json_path.write_text("old-json", encoding="utf-8")
            html_path.write_text("old-html", encoding="utf-8")
            original_replace = evidence_publication.os.replace
            original_rename_noreplace = evidence_publication._rename_noreplace
            publication_failed = False

            def fail_publish_and_rollback(source: object, destination: object) -> None:
                nonlocal publication_failed
                destination_path = Path(destination)
                if destination_path == html_path and not publication_failed:
                    publication_failed = True
                    raise OSError("publication failed")
                original_replace(source, destination)

            def fail_json_restore(source: Path, destination: Path) -> None:
                if destination == json_path and publication_failed:
                    raise OSError("rollback failed")
                original_rename_noreplace(source, destination)

            with patch.object(
                evidence_publication.os, "replace", side_effect=fail_publish_and_rollback
            ), patch.object(
                evidence_publication,
                "_rename_noreplace",
                side_effect=fail_json_restore,
            ):
                with self.assertRaisesRegex(OSError, "publication failed") as raised:
                    publish_text_pair_atomic((json_path, "new-json"), (html_path, "new-html"))

            self.assertEqual(
                getattr(raised.exception.__cause__, "stage_code", None), "rollback_failed"
            )
            self.assertEqual(list(Path(tmp).glob(".*.tmp")), [])
            containers = list(Path(tmp).glob(".report.json.*.backup"))
            self.assertEqual(len(containers), 1)
            self.assertEqual(stat.S_IMODE(containers[0].stat().st_mode), 0o700)
            self.assertEqual((containers[0] / "original").read_text(), "old-json")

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
