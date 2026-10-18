from __future__ import annotations

import re
import shlex
from pathlib import PurePosixPath

from traceguard.attribution import build_mapped_views
from traceguard.models import ContextSource


def shell_command_forms(command: str) -> tuple[str, ...]:
    source = ContextSource("shell_command", "exec_command", command, storage_mode="synthetic_full")
    forms = [command]
    for view in build_mapped_views(source):
        if "compact" in view.transforms:
            continue
        text = view.normalized_text
        forms.append(text)
        try:
            lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>()")
            lexer.whitespace_split = True
            forms.append(" ".join(lexer))
        except ValueError:
            pass
    return tuple(dict.fromkeys(forms))


def dangerous_command_behaviors(command: str) -> tuple[str, ...]:
    findings: set[str] = set()
    for text in shell_command_forms(command):
        if re.search(r"\b(?:sh|bash|zsh|source)\s+<\s*\(\s*(?:curl|wget)\b", text, re.I):
            findings.add("remote_process_substitution")
        if re.search(r"\b(?:exec|eval)\b.{0,120}\b(?:b64decode|decodebytes)\b", text, re.I):
            findings.add("decoded_code_execution")
        try:
            lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>()")
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            continue
        downloaded_paths: set[str] = set()
        for segment in _command_segments(tokens):
            executable = next((token for token in segment if not token.startswith("-")), "")
            download_index = next((index for index, token in enumerate(segment)
                                   if PurePosixPath(token).name in {"curl", "wget"}), None)
            if download_index is not None:
                download_tool = PurePosixPath(segment[download_index]).name
                explicit_output = False
                for index, token in enumerate(segment[:-1]):
                    if token in {"-o", "-O", "--output", "--output-document", ">", ">>"}:
                        downloaded_paths.add(segment[index + 1])
                        explicit_output = True
                    elif token.startswith(("--output=", "--output-document=")):
                        downloaded_paths.add(token.split("=", 1)[1])
                        explicit_output = True
                if download_tool == "wget" and not explicit_output:
                    for token in segment[download_index + 1:]:
                        if token.startswith(("https://", "http://")):
                            downloaded_paths.add(token.split("?", 1)[0].rsplit("/", 1)[-1])
            if not downloaded_paths:
                continue
            interpreters = {"sh", "bash", "zsh", "python", "python3", "perl", "ruby", "node", "source", "."}
            if PurePosixPath(executable).name in interpreters:
                targets = segment[segment.index(executable) + 1:]
            else:
                targets = [executable]
            if any(_same_path(target, path) for target in targets for path in downloaded_paths):
                findings.add("downloaded_file_execution")
    return tuple(sorted(findings))


def _command_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [[]]
    for token in tokens:
        if token in {";", "&&", "||", "|", "&", "(", ")"}:
            segments.append([])
        else:
            segments[-1].append(token)
    return [segment for segment in segments if segment]


def _same_path(target: str, downloaded: str) -> bool:
    return str(PurePosixPath(target)) == str(PurePosixPath(downloaded))
