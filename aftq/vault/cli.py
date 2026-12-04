"""Command-line interface for aftq's encrypted-vault feature.

Usage overview (see the USAGE_*.txt files for full walkthroughs):

  aftq-vault owner-init   --out owner.json
  aftq-vault device-init  --out device.json [--label NAME]
  aftq-vault pack <input> -o out.aftq --owner owner.json
                          [--mode unlimited|count|named]
                          [--max-devices N] [--device-request req.json ...]
  aftq-vault authorize    <vault.aftq> <device_request.json> --owner owner.json
  aftq-vault open         <vault.aftq> -o <output_path>
                          [--device device.json] [--distribution-key dist.json]
  aftq-vault info         <vault.aftq>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import AftqError
from . import container as C
from .identity import DeviceIdentity, OwnerIdentity


def _load_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_owner_init(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise AftqError(f"{out} already exists (use --force to overwrite)")
    owner = OwnerIdentity.generate(args.label)
    owner.save(out)
    print(f"owner identity written to {out}")
    print("keep this file private and offline; it decides who may open your vaults.")
    print(f"public key (safe to share): {owner.public_b64()[:32]}...")
    return 0


def cmd_device_init(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise AftqError(f"{out} already exists (use --force to overwrite)")
    device = DeviceIdentity.generate(args.label)
    device.save(out)
    req_path = out.with_suffix(".request.json")
    req_path.write_text(json.dumps(device.request_blob(), indent=2), encoding="utf-8")
    print(f"device identity written to {out} (keep private, do not share)")
    print(f"device request written to {req_path} (send this to the vault owner)")
    print(f"device id: {device.device_id}")
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    owner = OwnerIdentity.load(Path(args.owner))
    requests = [_load_json(p) for p in (args.device_request or [])]
    result = C.pack(
        Path(args.input),
        Path(args.output),
        owner,
        limit_mode=args.mode,
        max_devices=args.max_devices,
        device_requests=requests or None,
    )
    print(f"vault written to {args.output}")
    print(f"vault id: {result['vault_id']}")
    if result["distribution_key"]:
        dk_path = Path(args.output).with_suffix(".distribution_key.json")
        dk_path.write_text(json.dumps(result["distribution_key"], indent=2), encoding="utf-8")
        print(f"distribution key written to {dk_path}")
        print("give this file ONLY to whoever should be able to open the vault.")
    return 0


def cmd_authorize(args: argparse.Namespace) -> int:
    owner = OwnerIdentity.load(Path(args.owner))
    request = _load_json(args.device_request)
    C.authorize_device(Path(args.vault), request, owner)
    info = C.info(Path(args.vault))
    print(f"authorized. devices used: {info['devices_used']}/{info['max_devices']}")
    return 0


def cmd_open(args: argparse.Namespace) -> int:
    device = DeviceIdentity.load(Path(args.device)) if args.device else None
    dist_key = _load_json(args.distribution_key) if args.distribution_key else None
    result = C.open_vault(Path(args.vault), Path(args.output), device=device, distribution_key=dist_key)
    print(f"opened '{result['original_name']}' as device '{result['opened_as']}' -> {args.output}")
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    print(json.dumps(C.info(Path(args.vault)), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aftq-vault", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("owner-init", help="create the owner signing identity (ML-DSA-65)")
    s.add_argument("--out", default="owner.json")
    s.add_argument("--label", default="owner")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_owner_init)

    s = sub.add_parser("device-init", help="create a device identity (ML-KEM-768 + X25519)")
    s.add_argument("--out", default="device.json")
    s.add_argument("--label", default=None)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_device_init)

    s = sub.add_parser("pack", help="create a new .aftq vault from a file, archive, or folder")
    s.add_argument("input", help="file, .zip/.rar archive, or folder to protect")
    s.add_argument("-o", "--output", required=True)
    s.add_argument("--owner", required=True, help="owner identity json (from owner-init)")
    s.add_argument("--mode", choices=["unlimited", "count", "named"], default="unlimited")
    s.add_argument("--max-devices", type=int, default=None)
    s.add_argument("--device-request", action="append", help="device request json; repeatable")
    s.set_defaults(func=cmd_pack)

    s = sub.add_parser("authorize", help="add one more device to a 'count' vault")
    s.add_argument("vault")
    s.add_argument("device_request")
    s.add_argument("--owner", required=True)
    s.set_defaults(func=cmd_authorize)

    s = sub.add_parser("open", help="decrypt a vault on this device")
    s.add_argument("vault")
    s.add_argument("-o", "--output", required=True)
    s.add_argument("--device", help="device identity json (for count/named vaults)")
    s.add_argument("--distribution-key", help="distribution key json (for unlimited vaults)")
    s.set_defaults(func=cmd_open)

    s = sub.add_parser("info", help="show a vault's metadata (no secrets)")
    s.add_argument("vault")
    s.set_defaults(func=cmd_info)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AftqError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
