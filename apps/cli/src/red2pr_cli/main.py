"""Cross-platform Red2PR CLI entry point."""

from __future__ import annotations

import argparse
import sys

from red2pr_cli.commands import COMMANDS, execute_command


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="red2pr")
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("args", nargs=argparse.REMAINDER)
    parsed = parser.parse_args(argv)
    if parsed.args and any(arg in ("-h", "--help") for arg in parsed.args):
        # REMAINDER would otherwise execute the command; print usage instead.
        sys.stdout.write(f"Usage: red2pr {parsed.command} [flags]\n")
        parser.print_help()
        return 0
    result = execute_command(parsed.command, args=parsed.args)
    if result.output:
        sys.stdout.write(result.output + "\n")
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
