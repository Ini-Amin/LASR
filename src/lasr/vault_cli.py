"""CLI subcommands for operator vault (mode 600 outside repo) and read-only IMAP."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Any

from .credential_broker import (
    HeaderEntry,
    MailboxConfig,
    OperatorVault,
    ProgramProfile,
    ToolCredential,
    VaultError,
    is_secret_header_name,
    parse_header_spec,
)
from .imap_client import ReadOnlyImapClient
from .store import EventStore


def add_vault_parser(sub: argparse._SubParsersAction[Any]) -> None:
    vault = sub.add_parser(
        "vault",
        help="manage out-of-repo mode-600 headers, tool credentials, IMAP, and program profiles",
    )
    vault.add_argument("--vault", dest="vault_path", default=None,
                       help="vault path outside any git repo (default ~/.config/lasr/vault.json)")
    vsub = vault.add_subparsers(dest="vault_command", required=True)

    status = vsub.add_parser("status", help="show vault status (metadata only, zero secret values)")
    status.add_argument("--json", action="store_true")

    # -- headers ---------------------------------------------------------
    hdr = vsub.add_parser("header", help="manage global mandatory bug bounty headers")
    hsub = hdr.add_subparsers(dest="header_command", required=True)
    hset = hsub.add_parser("set", help="set a global header")
    hset.add_argument("name")
    hset.add_argument("value", nargs="?", default=None,
                      help="header value (omit to read hidden input when --secret)")
    hset.add_argument("--secret", action="store_true",
                      help="mark header as secret so value is masked in logs/events/reports")
    hset.add_argument("--value-stdin", action="store_true",
                      help="read header value from stdin (trimmed)")
    hsub.add_parser("list", help="list configured global headers")
    hrm = hsub.add_parser("remove", help="remove a global header")
    hrm.add_argument("name")

    # -- external tool credentials ---------------------------------------
    cred = vsub.add_parser("cred", help="manage scoped external tool credentials")
    csub = cred.add_subparsers(dest="cred_command", required=True)
    cset = csub.add_parser("set", help="store or update a scoped tool credential")
    cset.add_argument("name", help="logical credential name (e.g. shodan, github)")
    cset.add_argument("--env-var", required=True,
                      help="target env var injected to allowed tools (e.g. SHODAN_API_KEY)")
    cset.add_argument("--tools", default="",
                      help="comma-separated allowed tool/binary names (e.g. shodan,subfinder)")
    cset.add_argument("--source-env", default="",
                      help="read value dynamically from this host env var instead of storing")
    cset.add_argument("--value-stdin", action="store_true",
                      help="read secret value from stdin (never pass secrets in shell history)")
    cset.add_argument("--description", default="")
    csub.add_parser("list", help="list tool credentials (names, env vars, scopes, present status)")
    crm = csub.add_parser("remove", help="remove a tool credential")
    crm.add_argument("name")

    # -- IMAP mailboxes (strictly read-only) -----------------------------
    mb = vsub.add_parser("mailbox", help="manage read-only IMAP mailboxes")
    msub = mb.add_subparsers(dest="mailbox_command", required=True)
    mset = msub.add_parser("set", help="store or update a read-only IMAP mailbox")
    mset.add_argument("name", help="logical mailbox name (e.g. bb_inbox)")
    mset.add_argument("--host", required=True)
    mset.add_argument("--port", type=int, default=993)
    mset.add_argument("--username", required=True)
    mset.add_argument("--password-env", default="",
                      help="host env var holding the IMAP app password")
    mset.add_argument("--password-stdin", action="store_true",
                      help="read IMAP password from stdin")
    mset.add_argument("--folder", default="INBOX")
    mset.add_argument("--plus-template", default="",
                      help="optional test alias template with {tag}, e.g. user+{tag}@example.com")
    mset.add_argument("--triager-senders", default="",
                      help="comma-separated triager/program sender substrings or domains")
    mset.add_argument("--no-ssl", action="store_true")
    mset.add_argument("--starttls", action="store_true")
    msub.add_parser("list", help="list configured read-only IMAP mailboxes")
    mrm = msub.add_parser("remove", help="remove an IMAP mailbox")
    mrm.add_argument("name")

    # -- reusable program profiles ---------------------------------------
    prog = vsub.add_parser("program", help="manage reusable bug bounty program profiles")
    psub = prog.add_subparsers(dest="program_command", required=True)
    pset = psub.add_parser("set", help="create or update a program profile")
    pset.add_argument("slug", help="short program slug (e.g. acme-h1)")
    pset.add_argument("--name", default=None)
    pset.add_argument("--target", default=None)
    pset.add_argument("--scope", action="append", default=None,
                      help="extra in-scope hosts or *.wildcards (repeatable, comma-separated ok)")
    pset.add_argument("--identify", default=None,
                      help="primary identification header 'Name: Value'")
    pset.add_argument("--header", action="append", default=None,
                      help="extra mandatory header 'Name: Value' (repeatable)")
    pset.add_argument("--secret-header", action="append", default=None,
                      help="extra secret header 'Name: Value' (masked in logs/reports)")
    pset.add_argument("--creds", default=None,
                      help="comma-separated vault credential names allowed for this program")
    pset.add_argument("--mailbox", default=None,
                      help="named read-only IMAP mailbox from vault")
    pset.add_argument("--identities", default=None,
                      help="path to mode-600 identities JSON file")
    pset.add_argument("--oob-base", default=None)
    pset.add_argument("--proxy-pool", default=None,
                      help="comma-separated proxy URLs")
    pset.add_argument("--max-rps", type=float, default=None)
    pset.add_argument("--max-concurrency", type=int, default=None)
    pset.add_argument("--guidelines", default=None)
    pset.add_argument("--notes", default=None)
    pset.add_argument("--roe", default=None)
    pset.add_argument("--policy", default=None)
    pset.add_argument("--approval-mode", default=None)
    psub.add_parser("list", help="list saved program profiles")
    pshow = psub.add_parser("show", help="show one program profile (metadata only)")
    pshow.add_argument("slug")
    prm = psub.add_parser("remove", help="remove a program profile")
    prm.add_argument("slug")


def add_imap_parser(sub: argparse._SubParsersAction[Any]) -> None:
    imap = sub.add_parser(
        "imap",
        help="read-only IMAP utilities: connection test, OTP/verification lookup, triager status",
    )
    imap.add_argument("--vault", dest="vault_path", default=None,
                      help="vault path (default ~/.config/lasr/vault.json)")
    isub = imap.add_subparsers(dest="imap_command", required=True)

    test_cmd = isub.add_parser("test", help="test read-only IMAP login and folder access")
    test_cmd.add_argument("--mailbox", required=True)

    alias_cmd = isub.add_parser("alias", help="generate a plus-address alias for a test account")
    alias_cmd.add_argument("--mailbox", required=True)
    alias_cmd.add_argument("--tag", default="test")

    verify_cmd = isub.add_parser("verify", help="find OTP codes and verification links (read-only)")
    verify_cmd.add_argument("--mailbox", required=True)
    verify_cmd.add_argument("--to", default="")
    verify_cmd.add_argument("--sender", default="")
    verify_cmd.add_argument("--subject", default="")
    verify_cmd.add_argument("--since-seconds", type=float, default=900.0)
    verify_cmd.add_argument("--wait", type=float, default=0.0,
                            help="optional poll wait seconds (0-60)")
    verify_cmd.add_argument(
        "--folders", default="",
        help="comma-separated extra IMAP folders to search (e.g. \"[Gmail]/All Mail\"); "
             "relay/forwarded mail often bypasses INBOX")
    verify_cmd.add_argument(
        "--include-spam", action="store_true",
        help="also search Spam/Junk/All Mail folder candidates")

    triager_cmd = isub.add_parser(
        "triager",
        help="monitor triager/program replies, dedup threads per submission, extract status (read-only)",
    )
    triager_cmd.add_argument("--mailbox", required=True)
    triager_cmd.add_argument("--db", default="",
                             help="optional SQLite event DB to persist deduplicated updates")
    triager_cmd.add_argument("--run-id", default="")
    triager_cmd.add_argument("--senders", default="",
                             help="optional comma-separated sender filters")
    triager_cmd.add_argument("--max-messages", type=int, default=50)


def _split_csv(values: list[str] | str) -> list[str]:
    if isinstance(values, str):
        items = values.split(",")
    else:
        items = []
        for entry in values:
            items.extend(str(entry).split(","))
    return [item.strip() for item in items if item.strip()]


def _read_secret(prompt_label: str, *, from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.read().strip()
    if sys.stdin.isatty():
        return getpass.getpass(f"{prompt_label} (hidden): ").strip()
    return sys.stdin.readline().strip()


def cmd_vault(args: argparse.Namespace) -> None:
    try:
        vault = OperatorVault(args.vault_path)
        command = args.vault_command
        if command == "status":
            print(json.dumps(vault.public_status(), indent=2, sort_keys=True))
            return
        if command == "header":
            sub = args.header_command
            if sub == "list":
                print(json.dumps(
                    [entry.metadata() for entry in vault.headers().values()],
                    indent=2, sort_keys=True))
                return
            if sub == "remove":
                ok = vault.remove_header(args.name)
                print(json.dumps({"removed": ok, "name": args.name}, indent=2))
                return
            val = args.value
            if args.value_stdin or val is None:
                val = _read_secret(f"Header value for {args.name}", from_stdin=args.value_stdin)
            entry = vault.set_header(
                args.name, val,
                secret=(True if args.secret else None),
            )
            print(json.dumps(entry.metadata(), indent=2, sort_keys=True))
            return
        if command == "cred":
            sub = args.cred_command
            if sub == "list":
                print(json.dumps(
                    [c.metadata() for c in vault.credentials().values()],
                    indent=2, sort_keys=True))
                return
            if sub == "remove":
                ok = vault.remove_credential(args.name)
                print(json.dumps({"removed": ok, "name": args.name}, indent=2))
                return
            value = ""
            if not args.source_env:
                value = _read_secret(
                    f"Credential value for {args.name} ({args.env_var})",
                    from_stdin=args.value_stdin,
                )
            cred = ToolCredential(
                name=args.name,
                env_var=args.env_var,
                tools=tuple(_split_csv(args.tools)),
                value=value,
                source_env=args.source_env,
                description=args.description,
            )
            saved = vault.set_credential(cred)
            print(json.dumps(saved.metadata(), indent=2, sort_keys=True))
            return
        if command == "mailbox":
            sub = args.mailbox_command
            if sub == "list":
                print(json.dumps(
                    [m.metadata() for m in vault.mailboxes().values()],
                    indent=2, sort_keys=True))
                return
            if sub == "remove":
                ok = vault.remove_mailbox(args.name)
                print(json.dumps({"removed": ok, "name": args.name}, indent=2))
                return
            password = ""
            if not args.password_env:
                password = _read_secret(
                    f"IMAP password for {args.name} ({args.username})",
                    from_stdin=args.password_stdin,
                )
            mb = MailboxConfig(
                name=args.name,
                host=args.host,
                port=args.port,
                use_ssl=not args.no_ssl,
                starttls=args.starttls,
                username=args.username,
                password=password,
                password_env=args.password_env,
                folder=args.folder,
                plus_address_template=args.plus_template,
                triager_senders=tuple(_split_csv(args.triager_senders)),
                read_only=True,
            )
            saved_mb = vault.set_mailbox(mb)
            print(json.dumps(saved_mb.metadata(), indent=2, sort_keys=True))
            return
        if command == "program":
            sub = args.program_command
            if sub == "list":
                print(json.dumps(
                    [p.metadata() for p in vault.programs().values()],
                    indent=2, sort_keys=True))
                return
            if sub == "show":
                prog = vault.get_program(args.slug)
                if prog is None:
                    print(f"lasr vault: unknown program {args.slug!r}", file=sys.stderr)
                    raise SystemExit(2)
                print(json.dumps(prog.metadata(), indent=2, sort_keys=True))
                return
            if sub == "remove":
                ok = vault.remove_program(args.slug)
                print(json.dumps({"removed": ok, "slug": args.slug}, indent=2))
                return
            existing = vault.get_program(args.slug)
            if args.header is not None or args.secret_header is not None:
                headers: list[HeaderEntry] = list(existing.headers) if existing else []
                for raw in args.header or []:
                    hk, hv = parse_header_spec(raw)
                    headers.append(HeaderEntry(hk, hv, secret=is_secret_header_name(hk)))
                for raw in args.secret_header or []:
                    hk, hv = parse_header_spec(raw)
                    headers.append(HeaderEntry(hk, hv, secret=True))
                # A header updated again replaces the prior entry with the same name.
                deduped: dict[str, HeaderEntry] = {}
                for entry in headers:
                    deduped[entry.name] = entry
                headers = list(deduped.values())
            else:
                headers = list(existing.headers) if existing else []
            def pick(value, attr, default=""):
                if value is not None:
                    return value
                return getattr(existing, attr) if existing is not None else default

            profile = ProgramProfile(
                slug=args.slug,
                name=pick(args.name, "name") or args.slug,
                target=pick(args.target, "target"),
                scope=(
                    tuple(_split_csv(args.scope))
                    if args.scope is not None
                    else (existing.scope if existing else ())
                ),
                identify=pick(args.identify, "identify"),
                headers=tuple(headers),
                credential_names=(
                    tuple(_split_csv(args.creds))
                    if args.creds is not None
                    else (existing.credential_names if existing else ())
                ),
                mailbox=pick(args.mailbox, "mailbox"),
                identities=(existing.identities if existing is not None else {}),
                identities_path=pick(args.identities, "identities_path"),
                oob_base=pick(args.oob_base, "oob_base"),
                proxy_pool=(
                    tuple(_split_csv(args.proxy_pool))
                    if args.proxy_pool is not None
                    else (existing.proxy_pool if existing else ())
                ),
                max_rps=(args.max_rps if args.max_rps is not None
                         else (existing.max_rps if existing else None)),
                max_concurrency=(args.max_concurrency if args.max_concurrency is not None
                                 else (existing.max_concurrency if existing else None)),
                scanner_allowed=(existing.scanner_allowed if existing else None),
                automation_allowed=(existing.automation_allowed if existing else None),
                program_guidelines=pick(args.guidelines, "program_guidelines"),
                program_notes=pick(args.notes, "program_notes"),
                roe_path=pick(args.roe, "roe_path"),
                policy_path=pick(args.policy, "policy_path"),
                approval_mode=pick(args.approval_mode, "approval_mode"),
            )
            saved_prog = vault.set_program(profile)
            print(json.dumps(saved_prog.metadata(), indent=2, sort_keys=True))
    except VaultError as exc:
        print(f"lasr vault: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def cmd_imap(args: argparse.Namespace) -> None:
    try:
        vault = OperatorVault(args.vault_path)
        mb = vault.get_mailbox(args.mailbox)
        if mb is None:
            print(f"lasr imap: unknown mailbox {args.mailbox!r}", file=sys.stderr)
            raise SystemExit(2)
        client = ReadOnlyImapClient(mb)
        sub = args.imap_command
        if sub == "test":
            res = client.test_connection()
            print(json.dumps(res, indent=2, sort_keys=True))
            if not res.get("ok"):
                raise SystemExit(1)
            return
        if sub == "alias":
            res = client.generate_alias(args.tag)
            print(json.dumps(res, indent=2, sort_keys=True))
            if res.get("error"):
                raise SystemExit(1)
            return
        if sub == "verify":
            extra_folders = _split_csv(getattr(args, "folders", "")) or None
            include_spam = bool(getattr(args, "include_spam", False))
            if args.wait and args.wait > 0:
                res = client.wait_for_verification(
                    to_address=args.to, sender=args.sender,
                    subject_contains=args.subject,
                    since_seconds=args.since_seconds,
                    timeout_seconds=args.wait,
                    folders=extra_folders,
                    include_spam=include_spam,
                )
            else:
                res = client.find_verification(
                    to_address=args.to, sender=args.sender,
                    subject_contains=args.subject,
                    since_seconds=args.since_seconds,
                    folders=extra_folders,
                    include_spam=include_spam,
                )
            print(json.dumps(res, indent=2, sort_keys=True))
            return
        if sub == "triager":
            store = EventStore(args.db) if args.db else None
            try:
                res = client.sync_triager_updates(
                    store=store,
                    run_id=args.run_id,
                    senders=_split_csv(args.senders),
                    max_messages=args.max_messages,
                )
            finally:
                if store is not None:
                    store.close()
            print(json.dumps(res, indent=2, sort_keys=True))
            return
    except (VaultError, Exception) as exc:
        if isinstance(exc, SystemExit):
            raise
        print(f"lasr imap: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def apply_program_defaults_to_hunt_args(args: argparse.Namespace) -> tuple[dict[str, str], tuple[str, ...]]:
    """Apply saved ProgramProfile defaults onto ``lasr hunt`` CLI args (explicit flags win)."""
    extra_headers: dict[str, str] = {}
    secret_names: list[str] = []

    program_slug = str(getattr(args, "program", "") or "").strip()
    vault_path = getattr(args, "vault_path", None)
    if program_slug:
        vault = OperatorVault(vault_path)
        profile = vault.get_program(program_slug)
        if profile is None:
            raise ValueError(f"unknown vault program profile: {program_slug!r}")
        if not args.target and profile.target:
            args.target = profile.target
        if not args.scope and profile.scope:
            args.scope = list(profile.scope)
        if args.identify == "X-Bug-Bounty: Ini-Amin" and profile.identify:
            args.identify = profile.identify
        if not args.program_name:
            args.program_name = profile.name or profile.slug
        if not args.identities and profile.identities_path:
            args.identities = profile.identities_path
        if not args.oob_base and profile.oob_base:
            args.oob_base = profile.oob_base
        if args.proxy_pool is None and profile.proxy_pool:
            args.proxy_pool = ",".join(profile.proxy_pool)
        if args.max_rps is None and profile.max_rps is not None:
            args.max_rps = profile.max_rps
        if args.max_concurrency is None and profile.max_concurrency is not None:
            args.max_concurrency = profile.max_concurrency
        if args.scanner_allowed is None and profile.scanner_allowed is not None:
            args.scanner_allowed = profile.scanner_allowed
        if args.automation_allowed is None and profile.automation_allowed is not None:
            args.automation_allowed = profile.automation_allowed
        if not args.program_guidelines and profile.program_guidelines:
            args.program_guidelines = profile.program_guidelines
        if not args.program_notes and profile.program_notes:
            args.program_notes = profile.program_notes
        if not args.roe and profile.roe_path:
            args.roe = profile.roe_path
        if not args.policy and profile.policy_path:
            args.policy = profile.policy_path
        if args.approval_mode == "auto" and profile.approval_mode:
            args.approval_mode = profile.approval_mode
        if not getattr(args, "mailbox", "") and profile.mailbox:
            args.mailbox = profile.mailbox

    for raw in getattr(args, "headers", None) or []:
        hk, hv = parse_header_spec(raw)
        extra_headers[hk] = hv
        if is_secret_header_name(hk) and hk not in secret_names:
            secret_names.append(hk)
    for raw in getattr(args, "secret_headers", None) or []:
        hk, hv = parse_header_spec(raw)
        extra_headers[hk] = hv
        if hk not in secret_names:
            secret_names.append(hk)

    return extra_headers, tuple(secret_names)
