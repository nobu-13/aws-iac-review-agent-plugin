"""``python3 -m iacreview.chain validate MANIFEST [--repo DIR] [--summary]`` (Phase 2 M2 WP3, C2).

A thin wrapper of the library (C1): :func:`iacreview.chain.validate` decides, :func:`validator.exit_code`
maps the decision to the reserved exit codes, and this module only parses the arguments and writes.
It makes no security decision of its own and writes no file.

=====  =======================================================================================
exit   meaning
=====  =======================================================================================
0      COMPLETE (stdout: the result)
31     NOT_PROVEN (stdout: the result)
32     INCOMPLETE (stdout: the result), or an internal error (stdout empty, one line on stderr)
33     BROKEN (stdout: the result)
34     the manifest is unusable (stdout: the result, ``manifest_codes`` names why), or the
       arguments are wrong (stdout empty, usage on stderr)
=====  =======================================================================================

stdout carries one complete result document or nothing: the JSON text and the Summary are built before
anything is written. The one exception is a failure of the write to stdout itself (a closed pipe, a full
disk): the run then exits 32 and stdout may hold part of the document. stderr carries the Summary
(``--summary``), the usage, or one fixed line naming the class of an internal error; never an exception
message, a path or a value from the input (argparse's own messages, which echo arguments, are replaced).
``--help`` prints the usage to stdout and exits 0.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import NoReturn, Optional, Sequence

from iacreview.chain import status as st
from iacreview.chain import summary
from iacreview.chain import validator

PROG = "python3 -m iacreview.chain"
EXIT_INPUT_INVALID = st.EXIT_INPUT_INVALID
#: An internal error is never a pass and never a confirmed contradiction: INCOMPLETE, with no result.
EXIT_INTERNAL_ERROR = st.EXIT_CODES[st.INCOMPLETE]
_CLASS_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse would exit 2; every argument error of this CLI is 34 (m2-schemas.md §3-1).
        self.print_usage(sys.stderr)
        sys.stderr.write("{0}: error: invalid arguments\n".format(PROG))
        raise SystemExit(EXIT_INPUT_INVALID)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog=PROG, description="Validate one Remediation Evidence Chain (offline, read-only).")
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)
    p_validate = sub.add_parser("validate", help="validate the chain of one manifest")
    p_validate.add_argument("manifest", help="Chain Manifest file; its directory is the chain root")
    p_validate.add_argument("--repo", default=".", help="local git repository of the subject (default: .)")
    p_validate.add_argument("--summary", action="store_true", help="also write the human Summary to stderr")
    return parser


def internal_error_line(exc: BaseException) -> str:
    """The one stderr line of an internal error: the exception class name only, never its message."""
    name = type(exc).__name__
    return "error: internal error ({0}) in {1} validate; no result was written\n".format(
        name if _CLASS_NAME.match(name) else "Exception", PROG)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # --help exits 0; every argument error exits 34 (see _Parser)
        return exc.code if isinstance(exc.code, int) else EXIT_INPUT_INVALID
    if args.command != "validate":
        parser.print_usage(sys.stderr)
        sys.stderr.write("{0}: error: a command is required\n".format(PROG))
        return EXIT_INPUT_INVALID
    try:
        result = validator.validate(Path(args.manifest), Path(args.repo))
        code = validator.exit_code(result)
        text = json.dumps(result, sort_keys=True, ensure_ascii=True, indent=2) + "\n"
        note = summary.render(result) if args.summary else ""
    except Exception as exc:  # noqa: BLE001 - fail closed, no traceback, no message
        sys.stderr.write(internal_error_line(exc))
        return EXIT_INTERNAL_ERROR
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
        if note:
            sys.stderr.write(note)
    except OSError as exc:
        sys.stderr.write(internal_error_line(exc))
        return EXIT_INTERNAL_ERROR
    return code
