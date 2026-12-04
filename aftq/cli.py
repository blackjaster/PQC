"""Command-line entry point: `aftq <command> ...` (see each subcommand's --help).

Typical flow on a real project:
    aftq analyze ./some-project -o report.md
    aftq keygen ./release-keys
    aftq plan ./some-project --trust-key ./release-keys/aftq-release-key.pub.json -o plan.json
    aftq apply ./some-project --plan plan.json
    # ... later, to sign a real update you build and ship:
    aftq sign ./dist/update.zip --key ./release-keys/aftq-release-key.pem
    # and if you ever need to back out the changes aftq made:
    aftq revert ./some-project --plan-id <id from plan.json>

Try it risk-free first:
    aftq demo ./demo-project
    aftq analyze ./demo-project
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import AftqError
from .applier import apply_plan, list_applied, revert_plan
from .analyzer import analyze as run_analyze
from .analyzer import render_report
from .planner import build_plan
from .sample import write_sample_project
from . import signing


def _passphrase(args) -> bytes | None:
    if getattr(args, "passphrase_env", None):
        value = os.environ.get(args.passphrase_env)
        if value is None:
            raise AftqError(f"environment variable {args.passphrase_env!r} is not set")
        return value.encode("utf-8")
    if getattr(args, "prompt_passphrase", False):
        value = getpass.getpass("signing key passphrase: ")
        return value.encode("utf-8") if value else None
    return None


def cmd_analyze(args: argparse.Namespace) -> int:
    result = run_analyze(Path(args.path))
    if args.json:
        text = json.dumps(result, indent=2)
    else:
        text = render_report(result)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"written to {args.output}")
    else:
        print(text)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    dest = write_sample_project(Path(args.directory))
    print(f"demo project written to {dest}")
    print("try: aftq analyze", dest)
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    passphrase = _passphrase(args)
    priv, pub = signing.generate_keypair(Path(args.out_dir), passphrase)
    print(f"private key: {priv}  (keep offline; never commit this)")
    print(f"public key:  {pub}  (safe to commit / share)")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    passphrase = _passphrase(args)
    key = signing.load_private_key(Path(args.key), passphrase)
    sig_path = signing.sign_archive(Path(args.archive), key, Path(args.output) if args.output else None)
    print(f"signature written to {sig_path}")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    analysis = run_analyze(Path(args.path))
    entries = [signing.load_public_entry(Path(p)) for p in args.trust_key]
    plan = build_plan(Path(args.path), analysis, entries, guard_dir=args.guard_dir)
    text = json.dumps(plan, indent=2)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"plan written to {args.output}")
    else:
        print(text)
    print(f"plan id: {plan['plan_id']}", file=sys.stderr)
    print(f"covers {len(plan['sinks_covered'])} update path(s); "
          f"{len(plan['sinks_skipped'])} skipped (see 'sinks_skipped' for why)", file=sys.stderr)
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    if not args.yes:
        print(f"about to apply plan {plan['plan_id']} to {args.path}:")
        for change in plan["changes"]:
            print(f"  {change['action']:7s} {change['path']}")
        reply = input("proceed? [y/N] ")
        if reply.strip().lower() not in ("y", "yes"):
            print("aborted")
            return 1
    manifest_path = apply_plan(Path(args.path), plan, force=args.force)
    print(f"applied. manifest: {manifest_path}")
    return 0


def cmd_revert(args: argparse.Namespace) -> int:
    revert_plan(Path(args.path), args.plan_id, force=args.force)
    print(f"reverted plan {args.plan_id}")
    return 0


def cmd_applied(args: argparse.Namespace) -> int:
    print(json.dumps(list_applied(Path(args.path)), indent=2))
    return 0


def cmd_vault(args: argparse.Namespace) -> int:
    from .vault.cli import main as vault_main
    return vault_main(args.vault_args)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aftq", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("analyze", help="read-only analysis of a project")
    s.add_argument("path")
    s.add_argument("--json", action="store_true", help="print the raw analysis as JSON")
    s.add_argument("-o", "--output", help="write the report/JSON to a file instead of stdout")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("demo", help="write a small sample project to try aftq against")
    s.add_argument("directory")
    s.set_defaults(func=cmd_demo)

    s = sub.add_parser("keygen", help="generate an Ed25519 release signing key")
    s.add_argument("out_dir")
    s.add_argument("--passphrase-env", help="env var holding a passphrase to encrypt the private key")
    s.add_argument("--prompt-passphrase", action="store_true")
    s.set_defaults(func=cmd_keygen)

    s = sub.add_parser("sign", help="sign a release/update archive")
    s.add_argument("archive")
    s.add_argument("--key", required=True, help="path to aftq-release-key.pem")
    s.add_argument("--passphrase-env")
    s.add_argument("--prompt-passphrase", action="store_true")
    s.add_argument("-o", "--output", help="defaults to <archive>.aftqsig")
    s.set_defaults(func=cmd_sign)

    s = sub.add_parser("plan", help="build a reviewable plan to add update-signature verification")
    s.add_argument("path")
    s.add_argument("--trust-key", action="append", required=True,
                   help="a *.pub.json release key to trust; repeatable")
    s.add_argument("--guard-dir", default=None, help="where to place the guard module (default: project root)")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("apply", help="apply a plan to disk (reversible)")
    s.add_argument("path")
    s.add_argument("--plan", required=True)
    s.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_apply)

    s = sub.add_parser("revert", help="undo a previously applied plan")
    s.add_argument("path")
    s.add_argument("--plan-id", required=True)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_revert)

    s = sub.add_parser("applied", help="list plans currently applied to a project")
    s.add_argument("path")
    s.set_defaults(func=cmd_applied)

    s = sub.add_parser(
        "vault", help="encrypted .aftq archives with device-limited access (see 'aftq vault --help')"
    )
    s.add_argument("vault_args", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_vault)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AftqError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("aborted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        # e.g. output piped into `head`; not a real error
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
