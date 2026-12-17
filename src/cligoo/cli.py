"""Degoo CLI — rich command-line interface for Degoo cloud storage.

Usage:
    cligoo login
    cligoo login --browser
    cligoo logout
    cligoo token <TOKEN> [--refresh TOKEN]
    cligoo whoami
    cligoo pwd
    cligoo cd [PATH]
    cligoo ls [PATH] [--long] [--depth N] [--limit N]
    cligoo tree [PATH] [--depth N]
    cligoo info <ID>
    cligoo search <TERM> [--limit N]
    cligoo mkdir <PATH>
    cligoo upload <FILE> [PARENT_PATH] [--name NAME]
    cligoo download <ID_OR_PATH> [DEST]
    cligoo mv <ID> <DEST_FOLDER_ID>
    cligoo cp <ID> <DEST_FOLDER_ID>
    cligoo rename <ID> <NEW_NAME>
    cligoo rm <ID>... [--permanent]
    cligoo trash [--limit N]
    cligoo shared [--limit N]
    cligoo share <ID> [USERNAMES...]
    cligoo unshare <ID>
    cligoo quota
"""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import click
from rich import box
from rich.console import Console
from rich.markup import escape as _esc
from rich.table import Table
from rich.tree import Tree as RichTree

from . import __version__
from .api import DegooAlreadyExistsError, DegooAPIError, DegooClient
from .auth import AuthError, fetch_token_via_browser, get_saved_credentials, save_token_direct
from .config import (
    get_compact_json,
    get_default_upload_dir,
    get_login_method,
    get_output_format,
    get_standalone_nav_enabled,
    get_transfer_workers,
    get_upload_retries,
)
from .constants import CATEGORY_NAMES, FOLDER_CATEGORIES

if TYPE_CHECKING:
    from .vault import Vault, VaultRegistry

console = Console()
err_console = Console(stderr=True)

# ── Persistent CWD ────────────────────────────────────────────────────────────
_CWD_FILE = Path.home() / ".config" / "cligoo" / "cwd.json"


def _load_cwd() -> str:
    """Return the stored working directory path (default '/')."""
    try:
        if _CWD_FILE.exists():
            return json.loads(_CWD_FILE.read_text()).get("path", "/")
    except Exception:
        pass
    return "/"


def _save_cwd(path: str) -> None:
    _CWD_FILE.parent.mkdir(parents=True, exist_ok=True)
    _CWD_FILE.write_text(json.dumps({"path": path}))


def _err(msg: object) -> None:
    """Print an error message, safely escaping Rich markup in the text."""
    err_console.print(f"[red]✗[/red] {_esc(str(msg))}")


def _json_output(data: Any) -> str:
    """Serialise *data* to JSON, compact or pretty based on config."""
    if get_compact_json():
        return json.dumps(data, default=str)
    return json.dumps(data, indent=2, default=str)


def _safe_int(value: Any) -> int:
    """Parse *value* as int, tolerating float-strings (e.g. "1048576.0") and None."""
    try:
        return int(float(value)) if value not in (None, "", "None") else 0
    except (ValueError, TypeError):
        return 0


def _item_json(item: dict) -> dict:
    """Normalise a raw Degoo item dict to a clean JSON-safe structure.

    Vault-decorated items surface the *logical* name in ``name`` and expose
    the stored form plus vault metadata separately.  ``size_bytes`` always
    reflects stored (encrypted, +32 B) bytes for vault files.
    """
    cat = item.get("Category", 0)
    data = {
        "id": str(item.get("ID", "")),
        "name": item.get("Name", ""),
        "category": cat,
        "category_name": CATEGORY_NAMES.get(cat, str(cat)),
        "is_folder": cat in FOLDER_CATEGORIES,
        "size_bytes": _safe_int(item.get("Size")) if cat not in FOLDER_CATEGORIES else None,
        "parent_id": str(item.get("ParentID", "")),
        "path": item.get("FilePath"),
        "created": item.get("CreationTime"),
        "modified": item.get("LastModificationTime"),
        "uploaded": item.get("LastUploadTime"),
        "url": item.get("URL") or None,
        "thumbnail_url": item.get("ThumbnailURL") or None,
        "in_recycle_bin": item.get("IsInRecycleBin", False),
    }
    if "_StoredName" in item:
        data["stored_name"] = item["_StoredName"]
        data["vault"] = {
            "root": item.get("_VaultRoot"),
            "size_note": "size_bytes is encrypted (stored) bytes",
        }
    if item.get("_LogicalPath"):
        data["logical_path"] = item["_LogicalPath"]
        # Consumers address vault entries by logical path; the server FilePath
        # below is a stored (encrypted) path and is not usable for that.
        data["path"] = item["_LogicalPath"]
    if item.get("_VaultStatus"):
        data["vault_status"] = item["_VaultStatus"]
    return data


_OUTPUT_OPTION = click.option(
    "--output",
    "-o",
    "output_format",
    type=click.Choice(["table", "json"], case_sensitive=False),
    default=None,
    help='Output format: "table" (default) or "json".',
)


def _want_json(output_format: Optional[str]) -> bool:
    """Return True when JSON output is requested (flag or config)."""
    if output_format is not None:
        return output_format.lower() == "json"
    return get_output_format() == "json"


def _collect_tree_flat(
    client: "DegooClient",
    parent_id: str,
    parent_path: str,
    max_depth: int,
    current_depth: int,
    limit: int,
    _vault: Optional["Vault"] = None,
    _registry: Optional["VaultRegistry"] = None,
    _root_ids: Optional[dict[str, "Vault"]] = None,
) -> tuple[list, bool]:
    """Recursively collect all items under parent_id as a flat list with full paths.

    Returns ``(items, incomplete)`` where *incomplete* is True if any API error
    was encountered while walking sub-folders (results may be partial), or if
    a folder's child list was truncated at *limit* (more items may exist).

    When *_vault* is set, *parent_path* is a logical path and children are
    shown with logical names (foreign/corrupt entries keep raw names and are
    walked without vault context).  ``_root_ids`` lets a walk that starts
    above a vault enter vault context at the root transition.
    """
    from .vault import decorate_child

    if current_depth >= max_depth:
        return [], False
    try:
        children = client.list_dir(parent_id, limit=limit)
    except DegooAPIError:
        return [], True
    result = []
    # If the returned count equals the limit the folder may have more children
    # that were silently dropped — flag the whole tree as potentially incomplete.
    incomplete = len(children) >= limit
    for child in children:
        if _vault is not None:
            child, status = decorate_child(
                _registry if _registry is not None else _vault_registry(), _vault, child, parent_path
            )
            child_vault = _vault if status == "ok" else None
        elif _registry is not None and str(child.get("ID", "")) in (_root_ids or {}):
            child_vault = (_root_ids or {})[str(child["ID"])]
        else:
            child_vault = None
        child_path = parent_path.rstrip("/") + "/" + child.get("Name", "")
        entry = _item_json(child)
        entry["path"] = child_path
        result.append(entry)
        child_id = str(child.get("ID") or "")
        if child.get("Category", 0) in FOLDER_CATEGORIES and child_id:
            # On a root transition from above, the vault remote — not the
            # spelled ancestor path — is the logical parent below.
            next_parent = child_vault.remote if (child_vault is not None and _vault is None) else child_path
            sub, sub_incomplete = _collect_tree_flat(
                client,
                child_id,
                next_parent,
                max_depth,
                current_depth + 1,
                limit,
                _vault=child_vault,
                _registry=_registry,
                _root_ids=_root_ids,
            )
            result.extend(sub)
            if sub_incomplete:
                incomplete = True
    return result, incomplete


def _to_absolute(path: str) -> str:
    """Return *path* as an absolute Degoo path.

    If *path* already starts with ``/`` it is returned unchanged.  Otherwise
    it is joined to the current working directory so that bare filenames like
    ``photo.jpg`` or relative paths like ``2024/summer.jpg`` work the same way
    they would in a POSIX shell.
    """
    if path.startswith("/"):
        return path
    cwd = _load_cwd()
    if cwd == "/":
        return "/" + path
    return cwd.rstrip("/") + "/" + path


def _client() -> DegooClient:
    from .auth import get_token as _get_token

    try:
        _get_token()  # eagerly validate — raises AuthError if no valid token
        # Do NOT pass token= explicitly: DegooClient.token calls get_token() on
        # every request so short-lived access tokens are refreshed transparently
        # during long-running uploads/downloads without interrupting the transfer.
        return DegooClient()
    except AuthError as e:
        _err(e)
        raise SystemExit(1)


def _humanize_size(size: int | str | None) -> str:
    if size is None:
        return "—"
    try:
        import humanize

        return humanize.naturalsize(int(size), binary=True)
    except Exception:
        return str(size)


def _format_time(ts: str | int | None) -> str:
    if not ts:
        return "—"
    try:
        from datetime import datetime, timezone

        if isinstance(ts, str):
            # Try ISO 8601 first (e.g. "2023-05-16T16:03:19+00:00")
            try:
                dt = datetime.fromisoformat(ts)
                return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
            except ValueError:
                pass
            # Fall back to unix timestamp string
            ts = int(ts)
        # Degoo timestamps arrive in seconds, milliseconds, or (rarely) microseconds.
        # Thresholds use year-5138 (~1e11 s) and year-2001 (~1e15 µs) as boundaries
        # so all realistic timestamps are classified correctly.
        if ts > 1e15:  # microseconds
            ts = ts // 1_000_000
        elif ts > 1e11:  # milliseconds
            ts = ts // 1000
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(ts)


def _category_icon(cat: int | None) -> str:
    icons = {
        0: "📄",
        1: "💻",
        2: "📁",
        3: "🖼️",
        4: "🎬",
        5: "🎵",
        6: "📃",
        10: "🗑️",
    }
    return icons.get(cat or 0, "❓")


# ═══════════════════════════════════════════════════════════════════════════════
# Custom group — prints subcommand help when a required arg is missing
# ═══════════════════════════════════════════════════════════════════════════════
class DegooGroup(click.Group):
    """Click group that prints the failing subcommand's help on UsageError."""

    def invoke(self, ctx: click.Context):
        try:
            return super().invoke(ctx)
        except click.UsageError as exc:
            # Print the subcommand's full help, then the error — avoid the
            # double-usage-line that click's standalone_mode would produce.
            if exc.ctx is not None:
                click.echo(exc.ctx.get_help())
                click.echo()
            click.echo(f"Error: {exc.format_message()}", err=True)
            raise SystemExit(2)


# ═══════════════════════════════════════════════════════════════════════════════
# CLI group
# ═══════════════════════════════════════════════════════════════════════════════
@click.group(
    cls=DegooGroup,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(__version__, prog_name="cligoo")
def main():
    """Degoo CLI — manage your Degoo cloud storage from the terminal."""


# ── Auth ──────────────────────────────────────────────────────────────────────
@main.command()
@click.option("--email", default=None, help="Degoo account email")
@click.option("--password", default=None, help="Degoo account password")
@click.option(
    "--browser",
    "-b",
    is_flag=True,
    help="Open a browser window to sign in (for Google OAuth / SSO accounts)",
)
def login(email: Optional[str], password: Optional[str], browser: bool):
    """Authenticate with your Degoo account.

    \b
    Email / password accounts:
      cligoo login
      cligoo login --email user@example.com

    \b
    Google OAuth / SSO accounts (no password):
      cligoo login --browser

    \b
    The default method can be configured once with:
      cligoo config
    """
    # If no explicit flag was given, check the saved preference
    if not browser and email is None and password is None:
        if get_login_method() == "browser":
            browser = True

    if browser:
        from .chrome import list_profiles as _list_profiles
        from .config import get_chrome_profile

        profile_dir = get_chrome_profile()
        if profile_dir:
            # Resolve the display name for the configured profile
            profiles_map = {p["dir"]: p for p in _list_profiles()}
            p_info = profiles_map.get(profile_dir)
            label = (
                f"[bold]{p_info['name']}[/bold]" + (f"  [dim]({p_info['email']})[/dim]" if p_info.get("email") else "")
                if p_info
                else f"[bold]{profile_dir}[/bold]"
            )
            console.print(f"  Opening browser using Chrome profile {label}…")
            console.print("  [dim]Your existing session will be used if still active.[/dim]")
        else:
            console.print("  Opening browser… Sign in with Google when prompted.")
            console.print("  [dim]The browser will close automatically once the token is captured.[/dim]")
            console.print(
                "  [dim]Tip: run [bold]cligoo config[/bold] to use your real Chrome profile"
                " and skip the sign-in step next time.[/dim]"
            )
        try:
            tok, ref = fetch_token_via_browser()
            save_token_direct(tok, ref)
            if ref:
                console.print("[green]✓[/green] Token and refresh token captured and saved.")
            else:
                console.print("[green]✓[/green] Token captured and saved.")
            console.print("  Run [bold]cligoo whoami[/bold] to verify.")
        except AuthError as e:
            _err(e)
            raise SystemExit(1)
        return

    # Email / password flow
    from .auth import login as do_login

    saved_email, saved_password = get_saved_credentials()

    if not email and not password:
        # No flags — try refresh token first to avoid hitting the password endpoint
        if saved_email and saved_password:
            from .auth import get_token as _get_token

            console.print(f"  Signing in as [bold]{saved_email}[/bold] using stored credentials…")
            console.print("  [dim]Pass --email to sign in with a different account.[/dim]")
            try:
                _get_token()
                console.print(f"[green]✓[/green] Signed in as [bold]{saved_email}[/bold]. Token refreshed.")
                return
            except AuthError:
                pass  # refresh token expired or missing — fall through to password login
            email = saved_email
            password = saved_password
        else:
            # Partially missing — prompt for what we need
            email = click.prompt("Email", default=saved_email) if saved_email else click.prompt("Email")
            if saved_password and (saved_email is None or saved_email == email):
                password = saved_password
                console.print("  [dim]Using stored password.[/dim]")
            else:
                password = click.prompt("Password", hide_input=True)
    else:
        # At least one flag was passed explicitly
        if not email:
            email = click.prompt("Email", default=saved_email) if saved_email else click.prompt("Email")
        else:
            console.print(f"  Signing in as [bold]{email}[/bold]…")
        if not password:
            if saved_password and (saved_email is None or saved_email == email):
                password = saved_password
                console.print("  [dim]Using stored password.[/dim]")
            else:
                password = click.prompt("Password", hide_input=True)

    try:
        do_login(email, password)
        console.print(f"[green]✓[/green] Logged in as [bold]{email}[/bold]. Token saved.")
    except AuthError as e:
        _err(e)
        raise SystemExit(1)


@main.command()
def logout():
    """Clear stored credentials and tokens."""
    from .auth import logout as do_logout

    do_logout()
    console.print("[green]✓[/green] Logged out. Credentials removed.")


@main.command(name="config")
def config_cmd():
    """Configure cligoo settings interactively.

    \b
    Currently configures:
      • Default login method (browser or password)
      • Chrome profile to seed for browser-based login

    \b
    When a Chrome profile is configured, cligoo login --browser copies that
    profile's session cookies into a temporary directory and launches Chrome
    from there.  If you are already signed into Google and Degoo in that
    profile the token is captured in seconds with no interaction required.
    Chrome can be open or closed — there is no conflict either way.
    """
    from .chrome import chrome_is_installed, list_profiles
    from .config import get_chrome_profile, get_login_method, save_config

    console.print()
    console.print("[bold]cligoo Configuration[/bold]")
    console.print()

    # ── Section 1: Login method ────────────────────────────────────────────
    console.print("[bold underline]Login Method[/bold underline]")
    console.print()
    console.print("  How should [bold]cligoo login[/bold] (no flags) authenticate by default?\n")

    current_method = get_login_method()
    b_marker = (
        "  [green]← current[/green]"
        if current_method == "browser"
        else ("  [green]← current[/green]" if current_method is None else "")
    )
    p_marker = "  [green]← current[/green]" if current_method == "password" else ""

    # When nothing is configured the default is password
    if current_method is None:
        p_marker = "  [green]← current[/green]"

    console.print(f"  [bold cyan]1)[/bold cyan]  Browser  [dim](Google OAuth — opens Chrome)[/dim]{b_marker}")
    console.print(f"  [bold cyan]2)[/bold cyan]  Password  [dim](email + password prompt)[/dim]{p_marker}")
    console.print()

    raw = click.prompt("  Select", default="1" if current_method == "browser" else "2", show_default=True).strip()
    try:
        method_idx = int(raw)
    except ValueError:
        _err(f"Invalid choice: {raw!r}")
        raise SystemExit(1)

    if method_idx == 1:
        save_config({"login_method": "browser"})
        console.print()
        console.print("[green]✓[/green] Default login method: [bold]browser[/bold].")
        console.print("  [dim]Running [bold]cligoo login[/bold] will open Chrome automatically.[/dim]")
    elif method_idx == 2:
        save_config({"login_method": "password"})
        console.print()
        console.print("[green]✓[/green] Default login method: [bold]password[/bold].")
    else:
        _err(f"Invalid choice: {method_idx}")
        raise SystemExit(1)

    console.print()

    # ── Section 2: Chrome profile (only relevant for browser method) ───────
    console.print("[bold underline]Browser Login — Chrome Profile[/bold underline]")
    console.print()

    if not chrome_is_installed():
        console.print(
            "[yellow]⚠[/yellow]  System Chrome not found.\n"
            "   Browser login will use a fresh temporary Playwright Chromium profile.\n"
            "   Install Google Chrome to enable profile selection."
        )
        console.print()
        return

    profiles = list_profiles()
    if not profiles:
        console.print("[yellow]⚠[/yellow]  No Chrome profiles found in Local State.")
        console.print()
        return

    current = get_chrome_profile()

    console.print(
        "  When you run [bold]cligoo login --browser[/bold], cligoo can seed\n"
        "  the browser with a copy of your real Chrome profile so your existing\n"
        "  Google and Degoo sessions carry over automatically.\n"
    )

    # Option 0 — fresh temporary profile
    current_marker = "  [green]← current[/green]" if current is None else ""
    label = "  [bold cyan]0)[/bold cyan]  Fresh temporary profile  [dim](no sign-in session)[/dim]"
    console.print(f"{label}{current_marker}")

    # Options 1…N — real profiles
    for i, p in enumerate(profiles, start=1):
        current_marker = "  [green]← current[/green]" if p["dir"] == current else ""
        email_str = f"  [dim]{p['email']}[/dim]" if p.get("email") else ""
        console.print(f"  [bold cyan]{i})[/bold cyan]  {p['name']}{email_str}{current_marker}")

    console.print()
    raw = click.prompt("  Select", default="0", show_default=True).strip()

    try:
        idx = int(raw)
    except ValueError:
        _err(f"Invalid choice: {raw!r}")
        raise SystemExit(1)

    if idx == 0:
        save_config({"chrome_profile": None})
        console.print()
        console.print("[green]✓[/green] Configured: fresh temporary profile.")
    elif 1 <= idx <= len(profiles):
        chosen = profiles[idx - 1]
        save_config({"chrome_profile": chosen["dir"]})
        console.print()
        name_str = chosen["name"]
        email_str = f"  ({chosen['email']})" if chosen.get("email") else ""
        console.print(f"[green]✓[/green] Configured: Chrome profile [bold]{name_str}[/bold]{email_str}.")
        console.print("  Run [bold]cligoo login --browser[/bold] — your existing session will be used.")
    else:
        _err(f"Invalid choice: {idx}")
        raise SystemExit(1)

    console.print()


@main.command(name="token")
@click.argument("access_token")
@click.option(
    "--refresh",
    "refresh_token",
    default="",
    help="Refresh token (extends session life, optional)",
)
def token_cmd(access_token: str, refresh_token: str):
    """Store a JWT token directly (for Google OAuth / SSO accounts).

    \b
    Paste a token extracted from Chrome DevTools:
      cligoo token <TOKEN>

    \b
    For automatic browser-based sign-in use:
      cligoo login --browser

    \b
    How to extract manually (Chrome DevTools):
      1. Open app.degoo.com and sign in with Google
      2. Open DevTools → Network tab  (F12)
      3. Reload the page or browse your files
      4. Click any request to production-appsync.degoo.com
      5. Open the Payload / Request Body tab
      6. Copy the value of "Token" inside "variables"
      7. Run: cligoo token <paste-here>
    """
    try:
        save_token_direct(access_token, refresh_token)
        console.print("[green]✓[/green] Token saved. Run [bold]cligoo whoami[/bold] to verify.")
    except AuthError as e:
        _err(e)
        raise SystemExit(1)


@main.command()
@_OUTPUT_OPTION
def whoami(output_format: Optional[str]):
    """Show the authenticated user's profile and quota."""
    client = _client()
    try:
        info = client.get_user_info()
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    used = int(info.get("UsedQuota") or 0)
    total = int(info.get("TotalQuota") or 0)
    pct = (used / total * 100) if total else 0

    if _want_json(output_format):
        console.print(
            _json_output(
                {
                    "name": f"{info.get('FirstName', '')} {info.get('LastName', '')}".strip(),
                    "email": info.get("Email"),
                    "account_type": info.get("AccountType"),
                    "used_bytes": used,
                    "total_bytes": total,
                    "free_bytes": max(0, total - used),
                    "usage_pct": round(pct, 2),
                    "file_size_limit_bytes": _safe_int(info.get("FileSizeLimit")),
                }
            )
        )
        return

    table = Table(title="Degoo Account", box=box.ROUNDED)
    table.add_column("Field", style="cyan")
    table.add_column("Value")

    table.add_row("Name", f"{info.get('FirstName', '')} {info.get('LastName', '')}".strip())
    table.add_row("Email", info.get("Email", "—"))
    table.add_row("Account Type", str(info.get("AccountType", "—")))
    table.add_row("Used", _humanize_size(info.get("UsedQuota")))
    table.add_row("Total", _humanize_size(info.get("TotalQuota")))
    table.add_row("Usage", f"{pct:.1f}%")
    table.add_row("File Size Limit", _humanize_size(info.get("FileSizeLimit")))

    console.print(table)


@main.command()
@_OUTPUT_OPTION
def quota(output_format: Optional[str]):
    """Show storage quota usage."""
    client = _client()
    try:
        info = client.get_user_info()
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)
    used = int(info.get("UsedQuota") or 0)
    total = int(info.get("TotalQuota") or 0)
    pct = (used / total * 100) if total else 0

    if _want_json(output_format):
        console.print(
            _json_output(
                {
                    "used_bytes": used,
                    "total_bytes": total,
                    "free_bytes": max(0, total - used),
                    "usage_pct": round(pct, 2),
                }
            )
        )
        return

    console.print(f"  Used:  {_humanize_size(used)}")
    console.print(f"  Total: {_humanize_size(total)}")
    console.print(f"  Free:  {_humanize_size(max(0, total - used))}")
    console.print(f"  Usage: {pct:.1f}%")


# ── Navigation ────────────────────────────────────────────────────────────────

_NAV_DISABLED_MSG = (
    "'{cmd}' is only available inside the interactive shell.\n"
    "  Run: cligoo shell\n\n"
    "  To enable standalone use, add to ~/.config/cligoo/config.toml:\n"
    "    [advanced]\n"
    "    standalone_nav = true"
)


@main.command()
def pwd():
    """Print the current working directory (shell only by default).

    \b
    Enable standalone use in config.toml:
      [advanced]
      standalone_nav = true
    """
    if not get_standalone_nav_enabled():
        _err(_NAV_DISABLED_MSG.format(cmd="pwd"))
        raise SystemExit(1)
    console.print(_load_cwd())


@main.command()
@click.argument("path", default="/")
def cd(path: str):
    """Change the current working directory (shell only by default).

    \b
    Enable standalone use in config.toml:
      [advanced]
      standalone_nav = true

    \b
    Examples:
      cligoo cd /iPhone
      cligoo cd /iPhone/Camera
      cligoo cd /          (back to root)
    """
    if not get_standalone_nav_enabled():
        _err(_NAV_DISABLED_MSG.format(cmd="cd"))
        raise SystemExit(1)

    client = _client()

    if path == "/" or path == "0":
        _save_cwd("/")
        console.print("[green]✓[/green] Now at  /")
        return

    from . import vault as _vault_mod

    registry = _vault_registry()
    abs_path = path if path.startswith("/") else _to_absolute(path)
    norm = "/" + abs_path.strip("/")
    try:
        # Always resolve the same absolute path that is persisted below —
        # resolving the raw argument could select a different folder.
        if registry and registry.find(norm):
            item = _vault_mod.resolve_logical(client, registry, norm)
        else:
            item = client.resolve_path(norm)
    except (DegooAPIError, _vault_mod.VaultError) as e:
        _err(e)
        raise SystemExit(1)
    if item is None:
        _err(f"Path not found: {path}")
        raise SystemExit(1)
    # Allow cd into any item — items created via setUploadFile3 may have
    # Category=0 but can still act as parent directories.
    if item.get("URL"):
        # Items with a download URL are real files, not directories.
        _err(f"Not a directory: {path}")
        raise SystemExit(1)

    # Normalise the stored path (logical path inside vaults)
    _save_cwd(norm)
    console.print(f"[green]✓[/green] Now at  {norm}")


# ── Listing ───────────────────────────────────────────────────────────────────
@main.command(name="ls")
@click.argument("path", default=None, required=False)
@click.option("-l", "--long", is_flag=True, help="Show detailed listing")
@click.option("-S", "sort_by", flag_value="size", help="Sort by size (largest first)")
@click.option("-t", "sort_by", flag_value="time", help="Sort by modification time (newest first)")
@click.option("-r", "--reverse", is_flag=True, help="Reverse sort order")
@click.option("-R", "--recursive", is_flag=True, help="List subdirectories recursively (same as -d 99)")
@click.option(
    "-d",
    "--depth",
    default=0,
    help="Show subtree up to this many levels deep (0 = flat list)",
)
@click.option("-n", "--limit", default=100, help="Max items per directory")
@_OUTPUT_OPTION
def ls(
    path: Optional[str],
    long: bool,
    sort_by: Optional[str],
    reverse: bool,
    recursive: bool,
    depth: int,
    limit: int,
    output_format: Optional[str],
):
    """List files and folders.

    If PATH is omitted the current working directory is used (see 'cligoo cd').

    \b
    Sort options:
      -S          sort by size (largest first)
      -t          sort by modification time (newest first)
      -r          reverse the sort order

    \b
    Recursion:
      -R          list all subdirectories recursively (equivalent to -d 99)
      -d N        show subtree N levels deep

    \b
    Examples:
      cligoo ls                  # list cwd
      cligoo ls /iPhone
      cligoo ls -l               # long listing with IDs, sizes, dates
      cligoo ls -lS              # long + sort by size
      cligoo ls -lt              # long + sort by newest first
      cligoo ls -R               # recursive tree
      cligoo ls -d 2             # show 2 levels of subtree
      cligoo ls /iPhone -d 3 -l  # long + subtree
    """
    from . import vault as _vault_mod
    from .vault import decorate_child, present_name

    client = _client()
    registry = _vault_registry()

    # Use cwd if no path given
    if path is None:
        path = _load_cwd()

    # Resolve path to ID
    vault_here: Optional["Vault"] = None
    if path == "/" or path == "0":
        parent_id = "0"
        display_path = "/"
    else:
        abs_path = _to_absolute(path)
        match = registry.find(abs_path) if registry else None
        if match is not None:
            vault, rel = match
            try:
                item = _vault_mod.resolve_logical(client, registry, abs_path)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
            if item is None:
                _err(f"Path not found: {path}")
                raise SystemExit(1)
            display_path = vault.remote + "".join("/" + c for c in rel)
            if rel:
                item = _vault_mod.decorate_item(item, vault, rel[-1], display_path)
            vault_here = vault
        else:
            item = client.resolve_path(abs_path)
            if item is None:
                _err(f"Path not found: {path}")
                raise SystemExit(1)
            display_path = "/" + abs_path.strip("/")
        if item.get("URL"):
            # Item has a download URL — it's a real file, not a directory.
            if _want_json(output_format):
                console.print(_json_output(_item_json(item)))
                return
            _print_item_detail(item)
            return
        parent_id = str(item["ID"])

    # ── Effective depth (--recursive overrides depth default of 0) ───────────
    effective_depth = 99 if (recursive and depth == 0) else depth
    # Root transitions let ancestor-started walks enter vaults below them.
    root_ids = _vault_root_ids_safe(client, registry) if registry and effective_depth > 0 else {}

    # JSON + recursive: walk the tree directly; skip the flat list_dir call
    if _want_json(output_format) and effective_depth > 0:
        all_items, incomplete = _collect_tree_flat(
            client,
            parent_id,
            display_path,
            effective_depth,
            0,
            limit,
            _vault=vault_here,
            _registry=registry,
            _root_ids=root_ids,
        )
        console.print(
            _json_output({"path": display_path, "items": all_items, "count": len(all_items), "incomplete": incomplete})
        )
        return

    try:
        raw_items = client.list_dir(parent_id, limit=limit)
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    if vault_here is not None:
        items = [decorate_child(registry, vault_here, it, display_path)[0] for it in raw_items]
    else:
        items = raw_items

    # ── Sorting ──────────────────────────────────────────────────────────────
    if sort_by == "size":
        items.sort(key=lambda x: int(x.get("Size") or 0), reverse=not reverse)
    elif sort_by == "time":
        items.sort(key=lambda x: x.get("LastModificationTime") or "", reverse=not reverse)
    else:
        # Default: alphabetical by name
        items.sort(key=lambda x: (x.get("Name") or "").lower(), reverse=reverse)

    if _want_json(output_format):
        # flat JSON (no depth): use sorted items
        flat = [_item_json(it) for it in items]
        console.print(
            _json_output(
                {
                    "path": display_path,
                    "items": flat,
                    "count": len(flat),
                    # Heuristic: if we got exactly `limit` items the listing
                    # may be truncated (use --limit N to raise the cap).
                    "incomplete": len(items) >= limit,
                }
            )
        )
        return

    console.print(f"[dim]{_esc(display_path)}[/dim]")

    if not items:
        console.print("[dim]  (empty)[/dim]")
        return

    if effective_depth > 0:
        # Tree mode integrated into ls
        tree = RichTree(f"📁 [bold]{_esc(display_path)}[/bold]")
        _build_tree(
            client,
            tree,
            parent_id,
            effective_depth,
            current_depth=0,
            long=long,
            limit=limit,
            _vault=vault_here,
            _rel_path=display_path,
            _registry=registry,
            _root_ids=root_ids,
        )
        console.print(tree)
    elif long:
        table = Table(box=box.SIMPLE_HEAVY)
        table.add_column("ID", style="dim")
        table.add_column("Type", justify="center")
        table.add_column("Name")
        table.add_column("Size", justify="right")
        table.add_column("Modified")
        table.add_column("Category")

        for it in items:
            cat = it.get("Category", 0)
            icon = _category_icon(cat)
            name_style = "bold cyan" if cat in FOLDER_CATEGORIES else ""
            raw_name = present_name(it) if vault_here is not None else it.get("Name", "?")
            shown = _esc(raw_name) if vault_here is not None else raw_name
            table.add_row(
                str(it.get("ID", "")),
                icon,
                f"[{name_style}]{shown}[/{name_style}]" if name_style else shown,
                _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else "—",
                _format_time(it.get("LastModificationTime")),
                CATEGORY_NAMES.get(cat, str(cat)),
            )
        console.print(table)
    else:
        for it in items:
            cat = it.get("Category", 0)
            icon = _category_icon(cat)
            raw_name = present_name(it) if vault_here is not None else it.get("Name", "?")
            name = _esc(raw_name) if vault_here is not None else raw_name
            if cat in FOLDER_CATEGORIES:
                console.print(f"  {icon} [bold cyan]{name}/[/bold cyan]")
            else:
                console.print(f"  {icon} {name}")

    if effective_depth == 0:
        console.print(f"\n[dim]  {len(items)} item(s)[/dim]")


@main.command()
@click.argument("path", default=None, required=False)
@click.option("-d", "--depth", default=2, help="Max depth to traverse")
@click.option("-n", "--limit", default=200, help="Max items per directory")
@_OUTPUT_OPTION
def tree(path: Optional[str], depth: int, limit: int, output_format: Optional[str]):
    """Show a recursive tree view of files and folders.

    If PATH is omitted the current working directory is used.
    """
    from . import vault as _vault_mod

    client = _client()
    registry = _vault_registry()

    if path is None:
        path = _load_cwd()

    vault_here: Optional["Vault"] = None
    if path == "/" or path == "0":
        parent_id = "0"
        root_name = "/"
        root_path = "/"
    else:
        abs_path = _to_absolute(path)
        match = registry.find(abs_path) if registry else None
        if match is not None:
            vault, rel = match
            try:
                item = _vault_mod.resolve_logical(client, registry, abs_path)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
            if item is None:
                _err(f"Path not found: {path}")
                raise SystemExit(1)
            parent_id = str(item["ID"])
            root_path = vault.remote + "".join("/" + c for c in rel)
            root_name = rel[-1] if rel else vault.remote
            vault_here = vault
        else:
            item = client.resolve_path(abs_path)
            if item is None:
                _err(f"Path not found: {path}")
                raise SystemExit(1)
            parent_id = str(item["ID"])
            root_name = item.get("Name", path)
            # Use the full requested path as prefix so item paths are absolute
            # (e.g. /Web/Photos/img.jpg not /Photos/img.jpg).
            root_path = "/" + abs_path.strip("/")

    root_ids = _vault_root_ids_safe(client, registry) if registry else {}

    if _want_json(output_format):
        items_flat, incomplete = _collect_tree_flat(
            client,
            parent_id,
            root_path,
            depth,
            0,
            limit,
            _vault=vault_here,
            _registry=registry,
            _root_ids=root_ids,
        )
        console.print(
            _json_output({"root": root_name, "items": items_flat, "count": len(items_flat), "incomplete": incomplete})
        )
        return

    rich_tree = RichTree(f"📁 [bold]{_esc(root_name) if vault_here else root_name}[/bold]")
    _build_tree(
        client,
        rich_tree,
        parent_id,
        depth,
        current_depth=0,
        long=False,
        limit=limit,
        _vault=vault_here,
        _rel_path=root_path,
        _registry=registry,
        _root_ids=root_ids,
    )
    console.print(rich_tree)


def _build_tree(
    client: DegooClient,
    node: RichTree,
    parent_id: str,
    max_depth: int,
    current_depth: int,
    long: bool = False,
    limit: int = 200,
    _vault: Optional["Vault"] = None,
    _rel_path: str = "",
    _registry: Optional["VaultRegistry"] = None,
    _root_ids: Optional[dict[str, "Vault"]] = None,
):
    if current_depth >= max_depth:
        return
    try:
        items = client.list_dir(parent_id, limit=limit)
    except DegooAPIError:
        return

    from .vault import decorate_child, present_name

    for it in items:
        child_vault = None
        if _vault is not None:
            it, status = decorate_child(
                _registry if _registry is not None else _vault_registry(), _vault, it, _rel_path
            )
            child_vault = _vault if status == "ok" else None
        elif _registry is not None and str(it.get("ID", "")) in (_root_ids or {}):
            child_vault = (_root_ids or {})[str(it["ID"])]
        cat = it.get("Category", 0)
        icon = _category_icon(cat)
        # Vault markers contain brackets ("[foreign]") — escape so Rich never
        # parses them as markup.  Non-vault names keep legacy rendering.
        name = _esc(present_name(it)) if _vault is not None else it.get("Name", "?")
        item_id = str(it.get("ID", ""))

        if long:
            size_str = _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else ""
            mtime = _format_time(it.get("LastModificationTime"))
            id_hint = f"[dim]{item_id}[/dim]  "
        else:
            size_str = _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else ""
            id_hint = ""

        if cat in FOLDER_CATEGORIES:
            label = f"{icon} [bold cyan]{name}/[/bold cyan]"
            if long:
                label = f"{id_hint}{label}  [dim]{mtime}[/dim]"
        else:
            label = f"{icon} {name}"
            if long:
                label = f"{id_hint}{label}  [dim]{size_str}  {mtime}[/dim]"
            elif size_str:
                label = f"{label}  [dim]{size_str}[/dim]"

        child = node.add(label)

        if cat in FOLDER_CATEGORIES:
            if child_vault is not None and _vault is None:
                # Root transition from above: the vault remote is the logical parent.
                next_rel = child_vault.remote
            elif _vault is not None:
                next_rel = _rel_path.rstrip("/") + "/" + it.get("Name", "")
            else:
                next_rel = ""
            _build_tree(
                client,
                child,
                item_id,
                max_depth,
                current_depth + 1,
                long=long,
                limit=limit,
                _vault=child_vault,
                _rel_path=next_rel,
                _registry=_registry,
                _root_ids=_root_ids,
            )


# ── Info ──────────────────────────────────────────────────────────────────────


def _compute_folder_size(client: "DegooClient", folder_id: str) -> tuple[int, int, int, bool]:
    """Recursively walk *folder_id* and return ``(total_bytes, file_count, folder_count, has_errors)``.

    Uses BFS + ``iter_dir`` so only one API page is live in memory at a time.
    A visited-ID set guards against cycles in the folder graph.
    ``has_errors`` is True when at least one folder could not be listed — the
    numeric totals are a lower bound, not an exact count.
    """
    total_bytes = 0
    file_count = 0
    folder_count = 0
    has_errors = False
    visited: set[str] = {folder_id}
    queue = [folder_id]
    while queue:
        current_id = queue.pop()
        try:
            for child in client.iter_dir(current_id):
                child_id = child.get("ID", "")
                if child.get("Category", 0) in FOLDER_CATEGORIES:
                    folder_count += 1
                    if child_id and child_id not in visited:
                        visited.add(child_id)
                        queue.append(child_id)
                else:
                    file_count += 1
                    total_bytes += _safe_int(child.get("Size"))
        except DegooAPIError:
            has_errors = True
            continue
    return total_bytes, file_count, folder_count, has_errors


@main.command()
@click.argument("item_path")
@click.option(
    "--no-size",
    is_flag=True,
    default=False,
    help="Skip recursive content-size calculation for folders (fast for large trees).",
)
@_OUTPUT_OPTION
def info(item_path: str, no_size: bool, output_format: Optional[str]):
    """Show detailed metadata for an item (path or numeric ID).

    \b
    For folders the total content size is calculated by walking the full tree.
    Use --no-size to skip this for very large folders.
    """
    client = _client()
    try:
        _item_id, item = _resolve_item(client, item_path)
    except SystemExit:
        raise
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    # For folders compute recursive content stats unless the user opts out.
    folder_stats: Optional[tuple[int, int, int, bool]] = None
    if item.get("Category", 0) in FOLDER_CATEGORIES and not no_size:
        with console.status("[dim]Calculating folder size…[/dim]", spinner="dots"):
            try:
                folder_stats = _compute_folder_size(client, item["ID"])
            except DegooAPIError as exc:
                _err(f"Could not calculate folder size: {exc}")
            except Exception as exc:
                _err(f"Unexpected error calculating folder size: {exc}")

    if _want_json(output_format):
        data = _item_json(item)
        if folder_stats is not None:
            total_bytes, file_count, folder_count, incomplete = folder_stats
            data["folder_stats"] = {
                "total_bytes": total_bytes,
                "files": file_count,
                "subfolders": folder_count,
                "incomplete": incomplete,
            }
        elif no_size and item.get("Category", 0) in FOLDER_CATEGORIES:
            data["folder_stats"] = None  # explicitly skipped
        console.print(_json_output(data))
        return

    _print_item_detail(item, folder_stats=folder_stats, size_skipped=no_size)


def _print_item_detail(
    item: dict,
    *,
    folder_stats: Optional[tuple[int, int, int, bool]] = None,
    size_skipped: bool = False,
):
    table = Table(title=item.get("Name", "Item"), box=box.ROUNDED)
    table.add_column("Field", style="cyan")
    table.add_column("Value")

    is_folder = item.get("Category", 0) in FOLDER_CATEGORIES

    fields = [
        ("ID", "ID"),
        ("Name", "Name"),
        ("Category", None),
        ("Size", None),
        ("Parent ID", "ParentID"),
        ("File Path", "FilePath"),
        ("Created", "CreationTime"),
        ("Modified", "LastModificationTime"),
        ("Uploaded", "LastUploadTime"),
        ("In Recycle Bin", "IsInRecycleBin"),
        ("Description", "Description"),
        ("URL", "URL"),
        ("Thumbnail", "ThumbnailURL"),
    ]
    for label, key in fields:
        if key is None:
            if label == "Category":
                cat = item.get("Category", 0)
                table.add_row(label, f"{_category_icon(cat)} {CATEGORY_NAMES.get(cat, str(cat))}")
            elif label == "Size":
                if not is_folder:
                    size_txt = _humanize_size(item.get("Size"))
                    if "_StoredName" in item:
                        size_txt += " [dim](encrypted bytes)[/dim]"
                    table.add_row(label, size_txt)
        else:
            val = item.get(key)
            if val is not None:
                if "Time" in key:
                    table.add_row(label, _format_time(val))
                elif key in ("URL", "ThumbnailURL") and val:
                    table.add_row(label, f"[link={val}]{val}[/link]")
                else:
                    table.add_row(label, str(val))

    if "_StoredName" in item:
        status = item.get("_VaultStatus")
        table.add_row("Vault Root", str(item.get("_VaultRoot", "?")))
        table.add_row("Stored Name", str(item.get("_StoredName", "")))
        if item.get("_LogicalPath"):
            table.add_row("Logical Path", str(item["_LogicalPath"]))
        if status in ("foreign", "corrupt"):
            table.add_row("Vault Status", f"[yellow]{status}[/yellow] (not decrypted — left untouched)")

    # Folder-specific content stats
    if is_folder:
        if size_skipped:
            table.add_row("Content Size", "[dim]skipped (--no-size)[/dim]")
        elif folder_stats is not None:
            total_bytes, file_count, folder_count, incomplete = folder_stats
            size_label = _humanize_size(total_bytes)
            if incomplete:
                size_label += " [dim](incomplete — some folders could not be listed)[/dim]"
            table.add_row("Content Size", size_label)
            table.add_row("Files", str(file_count))
            table.add_row("Sub-folders", str(folder_count))
        else:
            table.add_row("Content Size", "[dim]unavailable[/dim]")

    console.print(table)


# ── Search ────────────────────────────────────────────────────────────────────
def _vault_scan_names(
    client: "DegooClient",
    registry: "VaultRegistry",
    abs_root: str,
    term: str,
    limit: int,
) -> tuple[list[dict], bool]:
    """Client-side recursive logical-name scan under *abs_root*.

    Returns ``(matches, incomplete)``.  Each match is a vault-decorated item
    dict with ``_LogicalPath`` set.  Foreign/corrupt entries never match.
    """
    from . import vault as _vault_mod

    match = registry.find(abs_root)
    if match is None:
        _err(f"--vault-scan path is outside every vault: {abs_root}")
        raise SystemExit(1)
    vault, rel = match
    try:
        root_item = _vault_mod.resolve_logical(client, registry, abs_root)
    except _vault_mod.VaultError as e:
        _err(e)
        raise SystemExit(1)
    if root_item is None:
        _err(f"Path not found: {abs_root}")
        raise SystemExit(1)
    _root_cache = {vault.remote: str(root_item["ID"])} if not rel else None
    needle = term.lower()
    matches: list[dict] = []
    incomplete = False
    # Stack of (stored_id, logical_path, rel-comps).
    base_path = vault.remote + "".join("/" + c for c in rel)
    stack = [(str(root_item["ID"]), base_path)]
    while stack and len(matches) < limit:
        current_id, logical_parent = stack.pop()
        try:
            children = client.list_dir(current_id, limit=None)
        except DegooAPIError:
            incomplete = True
            continue
        for child in children:
            decorated, status = _vault_mod.decorate_child(registry, vault, child, logical_parent)
            if status != "ok":
                continue
            logical_path = decorated["_LogicalPath"]
            if needle in decorated.get("Name", "").lower():
                matches.append(decorated)
                if len(matches) >= limit:
                    break
            if decorated.get("Category", 0) in FOLDER_CATEGORIES:
                stack.append((str(decorated["ID"]), logical_path))
    return matches, incomplete


@main.command()
@click.argument("term")
@click.option("-n", "--limit", default=50, help="Max results")
@click.option(
    "--vault-scan",
    "vault_scan",
    default=None,
    metavar="PATH",
    help="Also scan logical (decrypted) names under vault PATH client-side.",
)
@click.option(
    "--no-server",
    is_flag=True,
    help="Skip the server search (local-only scan; avoids sending the term to Degoo).",
)
@_OUTPUT_OPTION
def search(term: str, limit: int, vault_scan: Optional[str], no_server: bool, output_format: Optional[str]):
    """Search for files by name or content.

    Server-side search cannot match encrypted (vault) names.  When vaults are
    configured a notice is shown; use --vault-scan PATH to scan decrypted
    names under a vault path instead.  Combine with --no-server for a
    local-only scan that never sends the term to Degoo.
    """
    client = _client()
    registry = _vault_registry()
    if no_server and vault_scan is None:
        _err("--no-server requires --vault-scan PATH")
        raise SystemExit(1)
    items: list[dict] = []
    if not no_server:
        try:
            items = client.search(term, limit=limit)
        except DegooAPIError as e:
            _err(e)
            raise SystemExit(1)
    items = [_decorate_any(registry, it) for it in items]

    from .vault import present_name

    vault_items: list[dict] = []
    vault_incomplete = False
    if vault_scan is not None:
        if not registry:
            _err("--vault-scan requires a configured [[vault]]")
            raise SystemExit(1)
        vault_items, vault_incomplete = _vault_scan_names(client, registry, _to_absolute(vault_scan), term, limit)

    if not items and not vault_items:
        if _want_json(output_format):
            payload: dict = {"term": term, "items": [], "count": 0}
            if registry or vault_scan is not None:
                payload["vault_items"] = []
                payload["vault_incomplete"] = vault_incomplete
            console.print(_json_output(payload))
            return
        console.print("[dim]  No results found.[/dim]")
        if vault_incomplete:
            console.print("[dim]  vault scan incomplete — some folders could not be listed.[/dim]")
        if registry:
            console.print(
                "[dim]  Note: server search cannot match encrypted names — "
                "use --vault-scan PATH to scan decrypted names.[/dim]"
            )
        return

    if _want_json(output_format):
        payload = {"term": term, "items": [_item_json(it) for it in items], "count": len(items)}
        if registry or vault_scan is not None:
            payload["vault_items"] = [_item_json(it) for it in vault_items]
            payload["vault_incomplete"] = vault_incomplete
        console.print(_json_output(payload))
        return

    table = Table(title=f"Search: {term}", box=box.SIMPLE_HEAVY)
    table.add_column("ID", style="dim")
    table.add_column("Type", justify="center")
    table.add_column("Name")
    table.add_column("Size", justify="right")
    table.add_column("Path")

    for it in items:
        cat = it.get("Category", 0)
        table.add_row(
            str(it.get("ID", "")),
            _category_icon(cat),
            _esc(present_name(it)) if "_StoredName" in it else it.get("Name", "?"),
            _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else "—",
            it.get("_LogicalPath") or it.get("FilePath", "—"),
        )
    for it in vault_items:
        cat = it.get("Category", 0)
        table.add_row(
            str(it.get("ID", "")),
            _category_icon(cat),
            f"[dim](vault)[/dim] {_esc(present_name(it))}",
            _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else "—",
            it.get("_LogicalPath", "—"),
        )
    console.print(table)
    console.print(f"\n[dim]  {len(items) + len(vault_items)} result(s)[/dim]")
    if registry and vault_scan is None:
        console.print(
            "[dim]  Note: server search cannot match encrypted names "
            f"({len(registry)} vault(s) configured) — use --vault-scan PATH.[/dim]"
        )
    elif vault_incomplete:
        console.print("[dim]  vault scan incomplete — some folders could not be listed.[/dim]")


# ── Create folder ─────────────────────────────────────────────────────────────
@main.command()
@click.argument("path")
@_OUTPUT_OPTION
def mkdir(path: str, output_format: Optional[str]):
    """Create a new folder.

    PATH can be an absolute path (/Device/NewFolder) or just a name,
    in which case the folder is created inside the current working directory.
    """
    from . import vault as _vault_mod

    client = _client()
    registry = _vault_registry()

    # If the path has no slashes, treat it as a bare name relative to CWD.
    is_bare_name = "/" not in path
    if is_bare_name:
        cwd = _load_cwd()
        if cwd and cwd != "/":
            path = cwd.rstrip("/") + "/" + path
        else:
            _err("Cannot create a folder at the root — specify a full path like /Device/FolderName")
            raise SystemExit(1)

    parts = [p for p in path.strip("/").split("/") if p]
    if not parts:
        _err("Invalid path")
        raise SystemExit(1)

    abs_path = "/" + "/".join(parts)
    vault_here: Optional["Vault"] = None
    match = registry.find(abs_path) if registry else None
    if match is not None:
        vault_here, rel = match
        if not rel:
            # Creating the vault root itself: plaintext, like any normal folder.
            vault_here = None
            parent_id = "0"
            if len(parts) > 1:
                parent_path = "/".join(parts[:-1])
                parent = client.resolve_path(parent_path)
                if parent is None:
                    _err(f"Parent path not found: {parent_path}")
                    raise SystemExit(1)
                parent_id = str(parent["ID"])
        else:
            abs_parent = vault_here.remote + "".join("/" + c for c in rel[:-1])
            try:
                _vault_mod.encrypt_name(vault_here, rel[-1])  # validate the logical name first
                parent_id = _vault_mod.resolve_parent_id_logical(client, registry, abs_parent)
                if _vault_mod.find_all_by_logical(client, parent_id, vault_here, rel[-1]):
                    _err(
                        f"Refusing to mkdir {abs_path}: {rel[-1]!r} already exists "
                        "(logical name). Remove or rename it first."
                    )
                    raise SystemExit(1)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
    else:
        # Resolve parent
        parent_id = "0"
        if len(parts) > 1:
            parent_path = "/".join(parts[:-1])
            parent = client.resolve_path(parent_path)
            if parent is None:
                _err(f"Parent path not found: {parent_path}")
                raise SystemExit(1)
            parent_id = str(parent["ID"])

    folder_name = parts[-1]
    stored_name = _vault_mod.encrypt_name(vault_here, folder_name) if vault_here else folder_name
    try:
        client.mkdir(stored_name, parent_id)
        if _want_json(output_format):
            payload = {"ok": True, "name": folder_name, "path": abs_path}
            if vault_here:
                payload["stored_name"] = stored_name
                payload["vault"] = {"root": vault_here.remote}
            console.print(_json_output(payload))
        else:
            console.print(f"[green]✓[/green] Created folder: {folder_name}")
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


# ── Transfer helpers ──────────────────────────────────────────────────────────


def _resolve_parent_id(
    client: "DegooClient", parent_path: Optional[str], registry: Optional["VaultRegistry"] = None
) -> str:
    """Return the Degoo folder ID for *parent_path* (or the saved cwd).

    *registry* is the command's single config snapshot; when omitted it is
    loaded fresh.  Classification and resolution always use the same absolute
    path — a relative argument is never classified in one place and resolved
    from the remote root in another.
    """
    from . import vault as _vault_mod

    if parent_path is None:
        parent_path = _load_cwd()
    if parent_path == "/" or parent_path == "0":
        return "0"
    if registry is None:
        registry = _vault_registry()
    abs_parent = parent_path if parent_path.startswith("/") else _to_absolute(parent_path)
    if registry and registry.find(abs_parent) is not None:
        try:
            return _vault_mod.resolve_parent_id_logical(client, registry, abs_parent)
        except _vault_mod.VaultError as e:
            _err(e)
            raise SystemExit(1)
    parent = client.resolve_path(abs_parent)
    if parent is None:
        _err(f"Parent path not found: {parent_path}")
        raise SystemExit(1)
    return str(parent["ID"])


def _get_workers(override: Optional[int]) -> int:
    """Return the worker count: command option → config file → built-in default (20)."""
    if override is not None:
        return max(1, override)
    return get_transfer_workers()


def _transfer_summary(ok: int, skipped: int = 0, failed: int = 0, action: str = "uploaded") -> str:
    """Build a human-readable transfer summary string, e.g. '5 uploaded, 2 skipped'."""
    parts = []
    if ok:
        parts.append(f"{ok} {action}")
    if skipped:
        parts.append(f"{skipped} skipped")
    if failed:
        parts.append(f"{failed} failed")
    return ", ".join(parts) if parts else f"0 {action}"


def _make_progress(progress_console: Any = None) -> Any:
    """Create a shared Rich Progress display for file transfers.

    Pass *progress_console* = ``err_console`` when JSON output is active so
    the progress bar is written to stderr and stdout stays clean JSON.
    """
    from rich.progress import (
        BarColumn,
        DownloadColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
        TimeRemainingColumn,
        TransferSpeedColumn,
    )

    return Progress(
        SpinnerColumn(),
        TextColumn("[bold]{task.description}"),
        BarColumn(bar_width=None),
        TaskProgressColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        TimeRemainingColumn(),
        console=progress_console,
    )


# ── Upload ────────────────────────────────────────────────────────────────────


def _upload_one(
    client: "DegooClient",
    filepath: Path,
    parent_id: str,
    name: Optional[str],
    progress: Any,
    overall_advance: Optional[Any] = None,
    display_name: Optional[str] = None,
) -> str:
    """Upload one local file, adding its row to the shared *progress* display.

    ``overall_advance(delta_bytes)`` is called on each progress tick so the
    caller can keep a byte-accurate overall progress bar.  Returns the upload
    result (file ID or ``"OK"``) so callers can verify the registration.

    Raises ``RuntimeError`` on failure (so the ThreadPoolExecutor caller can
    catch it without the thread swallowing a ``SystemExit``).  Storage policy
    rejections (HTTP 4xx) are failures, never skips: only a confirmed
    ``DegooAlreadyExistsError`` dedup counts as skipped.
    """
    file_size = filepath.stat().st_size
    display = display_name or name or filepath.name
    task_id = progress.add_task(f"↑ {display}", total=file_size)
    last: list[int] = [0]

    def cb(uploaded: int, _total: int) -> None:
        progress.update(task_id, completed=uploaded)
        if overall_advance is not None:
            delta = uploaded - last[0]
            if delta > 0:
                overall_advance(delta)
                last[0] = uploaded

    try:
        result = client.upload(
            filepath, parent_id, name=name, progress_callback=cb, upload_retries=get_upload_retries()
        )
        # Ensure per-file bar and overall both reach 100 %
        remaining = file_size - last[0]
        progress.update(task_id, completed=file_size)
        if overall_advance is not None and remaining > 0:
            overall_advance(remaining)
        progress.remove_task(task_id)
        return result
    except DegooAlreadyExistsError:
        # File is already present in the target folder (dedup check in api.py).
        if overall_advance is not None:
            overall_advance(file_size - last[0])
        progress.remove_task(task_id)
        raise  # re-raise so caller counts it as skipped
    except DegooAPIError as e:
        progress.remove_task(task_id)
        raise RuntimeError(str(e)) from e


def _is_reusable_remote_folder(client: "DegooClient", item: dict) -> bool:
    """Tell a Degoo folder placeholder from a real file of the same logical name.

    Freshly created folders live as Category 0/6 ghosts (Size 0, no URL) until
    the first child is written, and empty folders may stay ghosts indefinitely.
    A listing entry with a URL or a nonzero size is a real file and blocks
    reuse; a URL-less zero-size entry is confirmed through the overlay (ghosts
    have no download URL there either).  Overlay failures fail closed.
    """
    if client.is_folder(item):
        return True
    if item.get("URL") or str(item.get("Size") or "0") != "0":
        return False
    try:
        overlay = client.get_item(str(item.get("ID", "")))
    except DegooAPIError:
        return False
    return not overlay.get("URL")


def _refuse_upload_crossing(
    local_roots: list[Path],
    abs_dest: str,
    registry: "VaultRegistry",
) -> None:
    """Preflight: refuse a recursive upload whose tree would enter a vault.

    Runs before any remote mkdir, so a destination outside a vault can never
    grow an encrypted subtree by accident.  The per-level check inside
    :func:`_collect_upload_tasks` remains as defense in depth.
    """
    from . import vault as _vault_mod

    for root in local_roots:
        if not root.is_dir():
            continue
        # The local root itself maps to abs_dest/<root.name> (it is created there).
        base = abs_dest.rstrip("/") + "/" + root.name
        for dirpath, _dirnames, _filenames in os.walk(root, followlinks=False):
            rel = Path(dirpath).relative_to(root).as_posix()
            logical = base if rel == "." else base + "/" + rel
            match = registry.find(logical)
            # The root itself is included: growing or shadowing it from an
            # outside-tree upload is refused like any deeper crossing.
            if match is not None:
                raise _vault_mod.VaultBoundaryError(
                    f"Refusing to upload {dirpath} to {logical}: it is inside vault "
                    f"{match[0].remote} but the upload destination is outside it. Target the "
                    "vault path directly (e.g. -t with the vault remote) instead."
                )


def _enforce_vault_size_cap(
    client: "DegooClient",
    vault: "Vault",
    all_tasks: list[tuple[Path, str, Optional[str]]],
) -> None:
    """Fail fast when a ciphertext would exceed the account's FileSizeLimit.

    The staged ciphertext is exactly 32 bytes larger than the plaintext; the
    check runs before any temp file is written or any byte is uploaded.
    """
    from .vault import CONTENT_OVERHEAD

    try:
        limit = int(client.get_user_info().get("FileSizeLimit") or 0)
    except Exception:  # noqa: BLE001
        err_console.print("[yellow]⚠[/yellow] Could not read FileSizeLimit; skipping upload size check.")
        return
    if limit <= 0:
        return
    for fp, _, _ in all_tasks:
        if fp.stat().st_size + CONTENT_OVERHEAD > limit:
            _err(
                f"Refusing to upload {fp.name}: encrypted size "
                f"({fp.stat().st_size + CONTENT_OVERHEAD} bytes) exceeds the account "
                f"FileSizeLimit ({limit} bytes)."
            )
            raise SystemExit(1)


def _verify_stored_registration(
    client: "DegooClient",
    parent_id: str,
    stored_name: str,
    expected_size: int,
    upload_result: object,
    *,
    attempts: int = 24,
    delay: float = 5.0,
    url_attempts: int = 12,
    url_delay: float = 5.0,
) -> bool:
    """Confirm the ciphertext is *registered*; report whether it is retrievable yet.

    Receipt of the bytes is already established when the signed-URL POST to
    the storage backend succeeded and ``setUploadFile3`` accepted the
    registration.  What the API can still lag on is the *publication* of the
    download URL for the freshly registered entry, so the two concerns are
    separated here:

    - **Registration** (hard requirement): an entry exists under the target
      parent with the exact stored name, the exact ciphertext size and a
      non-folder type.  A mismatch is a failure — the upload did not land
      where it was supposed to.
    - **Retrievability** (soft): the download URL is exposed by the overlay
      once the object is published.  The URL is polled for a bounded time and
      a still-pending URL is *not* an error: the data is stored and a later
      download converges.  The caller is told via the return value.

    Two details of the Degoo API make this non-trivial:

    - ``setUploadFile3`` answers with a boolean ``True``, not a file ID, so
      the ID has to be recovered from the parent listing.
    - The parent *listing* never carries a download URL (``URL`` is always
      empty there), so the URL check must use the overlay of the resolved
      entry's own ID.

    Returns ``True`` when the entry is already retrievable, ``False`` when it
    is registered but its URL has not propagated yet.
    """
    file_id: Optional[str] = None
    if isinstance(upload_result, str) and upload_result not in ("OK", "True"):
        file_id = upload_result
    last_detail = f"returned {upload_result!r}"

    # ── Phase 1: the registration itself ───────────────────────────────────
    # Two distinct outcomes:
    # - the entry is *absent*: registration may still be propagating → poll
    # - the entry is *present but wrong* (name/parent/size/type): a decisive
    #   contradiction that polling cannot fix → fail immediately
    entry: Optional[dict] = None
    mismatch: Optional[str] = None
    for attempt in range(max(1, attempts)):
        entry = None
        if file_id is not None:
            try:
                entry = client.get_item(file_id)
            except DegooAPIError as e:
                last_detail = f"overlay lookup failed: {e}"
                entry = None
        if entry is None:
            # Not resolvable by ID (yet): find the entry by its stored name.
            try:
                entry = client.resolve_path_under(str(parent_id), stored_name)
            except DegooAPIError as e:
                last_detail = f"listing lookup failed: {e}"
                entry = None
        if entry is not None:
            problems: list[str] = []
            if str(entry.get("Name", "")) != stored_name:
                problems.append(f"name is {entry.get('Name')!r}")
            if str(entry.get("ParentID", "")) != str(parent_id):
                problems.append(f"parent is {entry.get('ParentID')!r}")
            if entry.get("Category", 0) in FOLDER_CATEGORIES:
                problems.append("entry is a folder, not the uploaded file")
            try:
                actual_size = int(entry.get("Size", entry.get("DataSize")))  # type: ignore[arg-type]
            except (TypeError, ValueError):
                problems.append("entry has no readable size")
            else:
                if actual_size != expected_size:
                    problems.append(f"size is {actual_size}, expected {expected_size}")
            if not problems:
                break
            # The entry exists but does not match what was uploaded: waiting
            # cannot change that, so fail now instead of polling for minutes.
            mismatch = "; ".join(problems)
            last_detail = mismatch
            break
        if attempt < max(1, attempts) - 1:
            time.sleep(delay)

    if entry is None:
        raise RuntimeError(
            f"Upload of {stored_name} was not registered ({last_detail}). "
            "The entry was not found under the target folder — remove any stale "
            "copy and re-upload."
        )
    if mismatch:
        raise RuntimeError(
            f"Upload of {stored_name} was not registered ({mismatch}). "
            "A different entry occupies the target name — remove it and re-upload."
        )

    # ── Phase 2: retrievability (soft) ─────────────────────────────────────
    # The listing never exposes the download URL — the overlay of the entry's
    # own ID is the only place that has it.
    entry_id = entry.get("ID")
    for attempt in range(max(1, url_attempts)):
        if entry.get("URL"):
            return True
        if not entry_id:
            break
        try:
            overlay = client.get_item(str(entry_id))
        except DegooAPIError:
            overlay = None
        if overlay is not None:
            entry = overlay
            if overlay.get("URL"):
                return True
        if attempt < max(1, url_attempts) - 1:
            time.sleep(url_delay)
    return False


def _upload_one_vault(
    client: "DegooClient",
    vault: "Vault",
    filepath: Path,
    parent_id: str,
    stored_name: str,
    progress: Any,
    staging: Path,
    overall_advance: Optional[Any] = None,
) -> Optional[str]:
    """Encrypt *filepath* to staging and upload the ciphertext as *stored_name*.

    The plaintext name is shown in progress; only encrypted bytes and the
    stored name go over the wire (checksum/size/MIME all describe the
    ciphertext).  The staging file is always removed.  The registered entry
    is verified at the exact ciphertext size before success.

    Returns ``None`` on success, or a warning string when the entry is
    registered but its download URL has not propagated yet (the data is
    stored; a later download converges).
    """
    import secrets as _secrets

    from .vault import encrypt_file

    tmp = staging / f"up-{_secrets.token_hex(8)}.bin"
    try:
        encrypt_file(vault, filepath, tmp)
        try:
            result = _upload_one(
                client,
                tmp,
                parent_id,
                stored_name,
                progress,
                overall_advance=overall_advance,
                display_name=filepath.name,
            )
        except DegooAlreadyExistsError:
            # A confirmed duplicate still has to be the *same* object: verify
            # the existing entry before counting the skip.  There is no fresh
            # upload result here, so the existing entry is resolved by stored
            # name (a short bounded check — the object pre-existed, but its
            # URL may still be propagating).
            _verify_stored_registration(
                client,
                parent_id,
                stored_name,
                tmp.stat().st_size,
                None,
                attempts=3,
                delay=2.0,
                url_attempts=3,
                url_delay=2.0,
            )
            raise
        retrievable = _verify_stored_registration(client, parent_id, stored_name, tmp.stat().st_size, result)
        if not retrievable:
            return (
                f"{filepath.name}: uploaded and registered, but the download URL is still "
                "propagating — the file is stored and downloadable in a few minutes."
            )
        return None
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _collect_upload_tasks(
    client: "DegooClient",
    local_dir: Path,
    parent_id: str,
    exclude: tuple[str, ...] = (),
    *,
    _cat2_resolver: "Optional[Any]" = None,
    _log_console: "Any" = None,
    _vault: Optional["Vault"] = None,
    _registry: Optional["VaultRegistry"] = None,
    _logical_parent: Optional[str] = None,
) -> tuple[list[tuple[Path, str]], list[str]]:
    """Recursively create remote dirs and return ``(tasks, skipped)``.

    ``tasks`` is ``[(local_file, remote_parent_id)]``; ``skipped`` holds
    logical names already present remotely (vault only: re-uploads reuse
    existing logical folders and skip existing logical files instead of
    creating unresolvable duplicates).

    Degoo's setUploadFile3 with Size=0/Checksum="" creates a Category=6 ghost
    item immediately.  A proper Category=2 Folder only appears in the *grandparent*
    listing after the first child is written inside the ghost.  list_dir() on a
    Category=6 ghost always returns empty, so resolve_path_under() cannot find
    children there.

    We handle this with a lazy resolver: ``_cat2_resolver`` is a zero-argument
    callable that returns the real (Category=2) ID of the *current* folder by
    querying the grandparent listing.  It is supplied by the caller when the
    caller's folder is itself a ghost.  At the top level (parent is a real
    Category=2 folder) no resolver is needed.

    Directory creation is intentionally sequential; file uploads are deferred
    and run in parallel by the caller.

    When *_vault* is set, remote folders are created with encrypted names.
    ``_logical_parent`` is the logical absolute path of the destination folder
    (required with ``_registry``); every level re-classifies its own logical
    path so a recursive upload starting outside a vault can never cross into
    one unencrypted — that transition is refused before any write.
    """

    import fnmatch
    import os as _os

    from . import vault as _vault_mod

    logical_here: Optional[str] = None
    if _registry is not None:
        if _logical_parent is None:
            raise _vault_mod.VaultError("Internal error: vault upload without a logical destination path")
        logical_here = _logical_parent.rstrip("/") + "/" + local_dir.name
        match = _registry.find(logical_here)
        if match is not None and _vault is None:
            # Even creating the vault root itself is refused here: the root is
            # a plaintext entry point (`mkdir` it first), and silently growing
            # or shadowing it from an outside-tree upload hides user intent.
            raise _vault_mod.VaultBoundaryError(
                f"Refusing to upload {local_dir} to {logical_here}: it is the vault root or "
                f"inside vault {match[0].remote} but the upload destination is outside it. "
                "Create the root with `mkdir` if needed, then target the vault path "
                "directly (e.g. -t with the vault remote)."
            )
        if _vault is not None and (match is None or match[0].remote != _vault.remote):
            raise _vault_mod.VaultBoundaryError(
                f"Refusing to upload {local_dir}: vault destination changed mid-tree at {logical_here}."
            )

    remote_dir_name = _vault_mod.encrypt_name(_vault, local_dir.name) if _vault else local_dir.name

    # Vault idempotency: a logical folder that already exists is reused, and a
    # logical file that already exists is skipped by the caller — random stored
    # names could otherwise never be resolved back to the same logical entry.
    reuse_id: Optional[str] = None
    if _vault is not None:
        pre_existing = _vault_mod.find_all_by_logical(client, parent_id, _vault, local_dir.name)
        pre_folders = [m for m in pre_existing if _is_reusable_remote_folder(client, m)]
        if pre_folders:
            reuse_id = str(pre_folders[0]["ID"])
            (_log_console or console).print(f"  [dim]mkdir[/dim] {local_dir.name} [dim](already exists, reusing)[/dim]")
        elif pre_existing:
            raise _vault_mod.VaultError(
                f"Refusing to upload {local_dir}: {local_dir.name!r} already exists remotely "
                "as a file (logical name). Remove or rename it first."
            )

    # If the folder already exists Degoo returns "Invalid input!" from mkdir.
    # In that case resolve the existing folder and reuse its ID.
    folder_existed = False
    mkdir_result: str = "OK"
    if reuse_id is not None:
        folder_existed = True
        mkdir_result = reuse_id
    else:
        try:
            mkdir_result = client.mkdir(remote_dir_name, parent_id)
            (_log_console or console).print(f"  [blue]mkdir[/blue] {local_dir.name}")
        except DegooAPIError as e:
            msg = str(e).lower()
            if "invalid input" in msg or "already exist" in msg:
                folder_existed = True
                (_log_console or console).print(f"  [dim]mkdir[/dim] {local_dir.name} [dim](already exists)[/dim]")
            else:
                raise RuntimeError(f"mkdir {local_dir.name}: {e}") from e

    # Resolve the newly created (or pre-existing) folder.
    #
    # Degoo's setUploadFile3 returns the new ghost folder's ID when a folder is
    # freshly created.  We prefer that direct ID over resolve_path_under because
    # list_dir() on a Cat=6 ghost always returns empty — so resolve_path_under
    # would fail at any nesting depth where the parent is still a ghost
    # (e.g. GoPro/HERO11 Black/100GOPRO before any file has been uploaded).
    #
    # When the folder pre-existed (folder_existed=True) mkdir raised before we
    # got a result, so we must use resolve_path_under to find the existing entry.
    actual_parent_id = parent_id

    new_folder = None
    if reuse_id is not None:
        # Logical folder reuse: resolve the pre-existing entry directly (the
        # fresh stored name above was never created on the server).
        try:
            new_folder = client.get_item(reuse_id)
        except Exception:  # noqa: BLE001
            new_folder = None
    # Try direct ID lookup first (works even when parent is a ghost)
    _mkdir_str = str(mkdir_result) if mkdir_result is not None else ""
    # A freshly created folder may take a moment to appear in the parent
    # listing (or in overlay lookups): poll with a bound before failing.
    # Live transfers hit this, with nested ghosts taking well over half a
    # minute before the Cat-2 promotion is listable; see the "delayed
    # visibility" recovery tests.
    # The Cat-2 promotion of the parent is re-resolved every round: polling a
    # ghost parent's listing can never succeed (ghost listings are always
    # empty), so the wait must observe the promotion, not just the clock.
    # (When reusing a logical folder there is nothing new to wait for: the
    # existing entry was already resolved above, so no resolve fallback runs
    # with the fresh — never created — stored name.)
    _mkdir_rounds = 20 if reuse_id is None else 1
    for _attempt in range(_mkdir_rounds):
        if new_folder is None and not folder_existed and _mkdir_str.strip().isdigit():
            try:
                new_folder = client.get_item(_mkdir_str.strip())
            except Exception:  # noqa: BLE001
                new_folder = None  # fall through to resolve_path_under

        # Fall back to listing the parent (works when parent is a real Cat=2 folder).
        # Inside a vault this matches on the *stored* name so re-uploads resolve
        # the same encrypted folder.
        if new_folder is None and reuse_id is None:
            try:
                if _cat2_resolver is not None:
                    actual_parent_id = _cat2_resolver()
                new_folder = client.resolve_path_under(actual_parent_id, remote_dir_name)
            except DegooAPIError:
                new_folder = None
        if new_folder is not None:
            break
        if _attempt < _mkdir_rounds - 1:
            time.sleep(5)

    if new_folder is None:
        if folder_existed:
            raise RuntimeError(
                f"Folder '{local_dir.name}' already exists in Degoo but could not be resolved. "
                "Try listing the destination to confirm it is there."
            )
        raise RuntimeError(f"Could not resolve newly created folder: {local_dir.name}")
    new_id = str(new_folder["ID"])

    # Build a resolver for our children: after a child mkdir inside new_id
    # (which may be a Cat=6 ghost), Degoo creates a Cat=2 version of new_id
    # visible inside actual_parent_id.  The resolver captures both.
    _folder_name = remote_dir_name

    def _child_resolver() -> str:
        refreshed = client.resolve_path_under(actual_parent_id, _folder_name)
        if refreshed is not None and client.is_folder(refreshed):
            return str(refreshed["ID"])
        return new_id

    tasks: list[tuple[Path, str]] = []
    skipped: list[str] = []
    for entry in sorted(_os.scandir(local_dir), key=lambda e: (e.is_dir(), e.name)):
        if exclude and any(fnmatch.fnmatch(entry.name, pat) for pat in exclude):
            (_log_console or console).print(f"  [dim]skip[/dim] {entry.name}")
            continue
        if entry.is_dir(follow_symlinks=False):
            sub, sub_skipped = _collect_upload_tasks(
                client,
                Path(entry.path),
                new_id,
                exclude,
                _cat2_resolver=_child_resolver,
                _log_console=_log_console,
                _vault=_vault,
                _registry=_registry,
                _logical_parent=(logical_here if _registry is not None else None),
            )
            tasks.extend(sub)
            skipped.extend(sub_skipped)
            # After the child mkdir triggered Cat=2 creation, refresh new_id
            # so any subsequent files in this folder use the real Cat=2 ID.
            refreshed = client.resolve_path_under(actual_parent_id, _folder_name)
            if refreshed is not None and client.is_folder(refreshed):
                new_id = str(refreshed["ID"])
        elif entry.is_file(follow_symlinks=False):
            if _vault is not None and _vault_mod.find_all_by_logical(client, new_id, _vault, entry.name):
                (_log_console or console).print(f"  [dim]skip[/dim] {entry.name} (already exists remotely)")
                skipped.append(entry.name)
                continue
            tasks.append((Path(entry.path), new_id))
    return tasks, skipped


@main.command()
@click.argument("files", nargs=-1, required=True)
@click.option("--dest", "-t", default=None, help="Remote destination folder (default: default_upload_dir or /Web).")
@click.option("--name", help="Override the uploaded filename (single file only)")
@click.option("-r", "--recursive", is_flag=True, help="Upload directories recursively")
@click.option(
    "--exclude",
    multiple=True,
    metavar="PATTERN",
    help="Exclude files matching PATTERN, e.g. '*.tmp' (repeatable)",
)
@click.option("--workers", default=None, type=int, help="Concurrent workers (overrides config)")
@_OUTPUT_OPTION
def upload(
    files: tuple[str, ...],
    dest: Optional[str],
    name: Optional[str],
    recursive: bool,
    exclude: tuple[str, ...],
    workers: Optional[int],
    output_format: Optional[str],
) -> None:
    """Upload one or more local files (or directories with -r) to Degoo.

    \b
    Destination is set with --dest / -t.  When omitted, the value of
    default_upload_dir from the config file is used (factory default: /Web).
    Multiple sources may be given in one command.

    \b
    Examples:
      cligoo upload report.pdf
      cligoo upload report.pdf -t /Work/Reports
      cligoo upload report.pdf -t /Work/Reports --name final.pdf
      cligoo upload a.jpg b.jpg c.jpg -t /Web/Photos
      cligoo upload ~/Pictures/holiday -t /Web/Photos -r
      cligoo upload ~/Pictures/holiday -t /Web/Photos -r --exclude '*.tmp' --exclude '.DS_Store'
    """
    if name and len(files) > 1:
        _err("--name can only be used when uploading a single file")
        raise SystemExit(1)

    from . import vault as _vault_mod

    client = _client()
    effective_dest = dest if dest is not None else get_default_upload_dir()
    num_workers = _get_workers(workers)

    # Single snapshot: one registry, one resolved parent, one ownership
    # decision for the whole command.  The vault decision is verified against
    # the resolved parent's ID ancestry — never trusted from the lexical path
    # alone — so a config change or a classification/resolution mismatch
    # cannot silently switch a vault upload to the plaintext worker.
    registry = _vault_registry()
    parent_id = _resolve_parent_id(client, effective_dest, registry)
    vault_dest: Optional["Vault"] = None
    abs_dest_logical: Optional[str] = None
    if registry:
        abs_dest = effective_dest if effective_dest.startswith("/") else _to_absolute(effective_dest)
        abs_dest_logical = abs_dest
        match = registry.find(abs_dest)
        if match is not None:
            vault_dest = match[0]
            try:
                parent_id = _vault_mod.resolve_parent_id_logical(client, registry, abs_dest)
                owner = _vault_mod.vault_contains_id(client, registry, parent_id)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
            except DegooAPIError as e:
                _err(f"Cannot verify upload destination {abs_dest}: {e}")
                raise SystemExit(1)
            if owner is None or owner.remote != vault_dest.remote:
                _err(
                    f"Refusing to upload to {abs_dest}: the resolved destination "
                    f"(ID {parent_id}) is not inside vault {vault_dest.remote}. "
                    "The configuration or destination changed during resolution."
                )
                raise SystemExit(1)
        elif parent_id not in ("0",):
            try:
                owner = _vault_mod.vault_contains_id(client, registry, parent_id)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
            except DegooAPIError as e:
                _err(f"Cannot verify upload destination {abs_dest}: {e}")
                raise SystemExit(1)
            if owner is not None:
                _err(
                    f"Refusing to upload to {abs_dest}: the resolved destination "
                    f"(ID {parent_id}) is inside vault {owner.remote}. Target the "
                    "vault path directly (e.g. -t with the vault remote) instead."
                )
                raise SystemExit(1)

    # Preflight: an outside-vault recursive upload must never grow an
    # encrypted subtree by accident — refuse before any remote mkdir.
    if registry and vault_dest is None and abs_dest_logical is not None and recursive:
        try:
            _refuse_upload_crossing([Path(f) for f in files], abs_dest_logical, registry)
        except _vault_mod.VaultError as e:
            _err(e)
            raise SystemExit(1)

    # ── Collect all file tasks (dir creation happens here, sequentially) ──────
    all_tasks: list[tuple[Path, str, Optional[str]]] = []
    vault_names: dict[int, str] = {}  # id(task) -> stored remote name (vault only)
    pre_skipped = 0
    for file_arg in files:
        p = Path(file_arg)
        if not p.exists():
            _err(f"Not found: {p}")
            raise SystemExit(1)
        if p.is_dir():
            if not recursive:
                _err(f"{p} is a directory — use -r / --recursive to upload it")
                raise SystemExit(1)
            try:
                sub, sub_skipped = _collect_upload_tasks(
                    client,
                    p,
                    parent_id,
                    exclude,
                    _log_console=err_console if _want_json(output_format) else None,
                    _vault=vault_dest,
                    _registry=registry if abs_dest_logical is not None else None,
                    _logical_parent=abs_dest_logical,
                )
            except (RuntimeError, _vault_mod.VaultError) as e:
                _err(str(e))
                raise SystemExit(1)
            all_tasks.extend((fp, pid, None) for fp, pid in sub)
            pre_skipped += len(sub_skipped)
        else:
            if vault_dest is not None:
                # Refuse logical duplicates outright: random stored names could
                # never be told apart from the existing entry afterwards.
                logical = (name or p.name) if len(files) == 1 else p.name
                try:
                    if _vault_mod.find_all_by_logical(client, parent_id, vault_dest, logical):
                        _err(
                            f"Refusing to upload {p}: {logical!r} already exists remotely "
                            "(logical name). Remove or rename it first."
                        )
                        raise SystemExit(1)
                except _vault_mod.VaultError as e:
                    _err(e)
                    raise SystemExit(1)
            all_tasks.append((p, parent_id, name if len(files) == 1 else None))

    if vault_dest is not None:
        try:
            for task in all_tasks:
                _fp, _pid, fname = task
                vault_names[id(task)] = _vault_mod.encrypt_name(vault_dest, fname or _fp.name)
            # Reserve logical targets across the whole batch: two inputs (or a
            # recursive pair) claiming one parent + logical name would otherwise
            # be encrypted under distinct stored names no later lookup can tell
            # apart.  The check runs before any worker starts.
            seen_targets: dict[tuple[str, str], Path] = {}
            for task in all_tasks:
                _fp, _pid, fname = task
                key = (str(_pid), fname or _fp.name)
                if key in seen_targets:
                    _err(
                        f"Refusing to upload {task[0]}: {key[1]!r} is already targeted "
                        f"by {seen_targets[key]} in this batch (logical name)."
                    )
                    raise SystemExit(1)
                seen_targets[key] = _fp
        except _vault_mod.VaultError as e:
            _err(e)
            raise SystemExit(1)

    if not all_tasks:
        if _want_json(output_format):
            console.print(_json_output({"uploaded": 0, "skipped": pre_skipped, "failed": 0, "errors": []}))
        elif pre_skipped:
            console.print(f"[green]✓[/green]  {_transfer_summary(0, skipped=pre_skipped, action='uploaded')}")
        else:
            console.print("[yellow]⚠[/yellow]  No files to upload.")
        return

    ok = failed = 0
    skipped = pre_skipped
    errors: list[str] = []
    warnings: list[str] = []

    if vault_dest is not None:
        _enforce_vault_size_cap(client, vault_dest, all_tasks)

    total_bytes = sum(fp.stat().st_size for fp, _, _ in all_tasks)

    staging = _vault_mod.vault_tempdir() if vault_dest is not None else None
    try:
        with _make_progress(progress_console=err_console if _want_json(output_format) else None) as progress:
            overall = progress.add_task(
                f"[bold]Total ({len(all_tasks)} file(s))[/bold]",
                total=total_bytes,
            )

            def _advance_overall(delta: int) -> None:
                progress.advance(overall, delta)

            def _do_upload(args: tuple[Path, str, Optional[str]]) -> Optional[str]:
                fp, pid, fname = args
                if vault_dest is not None:
                    assert staging is not None
                    return _upload_one_vault(
                        client,
                        vault_dest,
                        fp,
                        pid,
                        vault_names[id(args)],
                        progress,
                        Path(staging.name),
                        overall_advance=_advance_overall,
                    )
                _upload_one(client, fp, pid, fname, progress, overall_advance=_advance_overall)
                return None

            with ThreadPoolExecutor(max_workers=num_workers) as executor:
                futures = {executor.submit(_do_upload, task): task for task in all_tasks}
                for fut in as_completed(futures):
                    try:
                        warning = fut.result()
                        ok += 1
                        if warning:
                            warnings.append(warning)
                    except DegooAlreadyExistsError:
                        skipped += 1
                    except Exception as exc:
                        failed += 1
                        fp, _pid, _fname = futures[fut]
                        errors.append(f"{fp.name}: {exc}")
    finally:
        if staging is not None:
            staging.cleanup()

    if errors:
        for msg in errors:
            err_console.print(f"  [red]✗[/red] {_esc(msg)}")
    if warnings:
        for msg in warnings:
            err_console.print(f"  [yellow]⚠[/yellow]  {_esc(msg)}")

    if _want_json(output_format):
        console.print(
            _json_output(
                {
                    "uploaded": ok,
                    "skipped": skipped,
                    "failed": failed,
                    "errors": errors,
                    "warnings": warnings,
                }
            )
        )
        if failed:
            raise SystemExit(1)
        return

    summary = _transfer_summary(ok, skipped, failed)

    if failed:
        console.print(f"[yellow]⚠[/yellow]  {summary}")
        raise SystemExit(1)
    elif skipped and not ok:
        console.print(f"[yellow]⚠[/yellow]  {summary}")
    else:
        console.print(f"[green]✓[/green]  {summary}")


# ── Download ──────────────────────────────────────────────────────────────────


def _download_one(
    client: "DegooClient",
    item_id: str,
    item_name: str,
    local_dest: Path,
    progress: Any,
    *,
    name_override: Optional[str] = None,
    overall_advance: Optional[Any] = None,
    overwrite: bool = False,
) -> Path:
    """Download one Degoo file, adding its row to the shared *progress* display.

    ``overall_advance(delta_bytes)`` is called on each progress tick so the
    caller can keep a byte-accurate overall progress bar.

    Raises ``RuntimeError`` on failure so the ThreadPoolExecutor caller can
    collect errors without the thread swallowing a ``SystemExit``.
    """
    display = name_override or item_name
    task_id = progress.add_task(f"↓ {display}", total=None)
    last: list[int] = [0]
    total_seen: list[int] = [0]  # track content-length reported by server

    def cb(downloaded: int, total: int) -> None:
        if total:
            progress.update(task_id, total=total, completed=downloaded)
            total_seen[0] = total
        if overall_advance is not None:
            delta = downloaded - last[0]
            if delta > 0:
                overall_advance(delta)
                last[0] = downloaded

    try:
        out = client.download(item_id, local_dest, name=name_override, progress_callback=cb, overwrite=overwrite)
        # Mark per-file bar complete; total may still be None if no Content-Length
        if total_seen[0]:
            remaining = total_seen[0] - last[0]
            progress.update(task_id, completed=total_seen[0])
            if overall_advance is not None and remaining > 0:
                overall_advance(remaining)
        progress.remove_task(task_id)
        return out
    except (DegooAPIError, FileNotFoundError) as e:
        progress.remove_task(task_id)
        raise RuntimeError(str(e)) from e


_RESTORE_RESERVE_LOCK = threading.Lock()
_RESTORE_CLAIMED: set[Path] = set()


def _reserve_restore_path(dest: Path, *, overwrite: bool) -> Path:
    """Atomically claim a restore target without creating any file.

    The claim lives in a process-wide set under a lock, so concurrent workers
    pick distinct numbered copies and an interrupted run leaves no empty
    placeholder that a later ``--skip-existing`` could mistake for a real
    restore.  Only the verified publish step creates the file (atomically).

    The in-memory claim covers one process; cross-process races are closed by
    the publisher, which hard-links (not replaces) the verified file and
    retries with the next numbered copy when another process won the same
    name.  Documented scope: two processes restoring with ``--overwrite``
    keep last-wins semantics.
    """
    with _RESTORE_RESERVE_LOCK:
        if overwrite:
            return dest
        # Browser-style numbering, skipping both on-disk files and live claims.
        n = 0
        while True:
            candidate = dest if n == 0 else dest.parent / f"{dest.stem} ({n}){dest.suffix}"
            if candidate not in _RESTORE_CLAIMED and not candidate.exists():
                _RESTORE_CLAIMED.add(candidate)
                return candidate
            n += 1


def _release_restore_path(dest: Path) -> None:
    """Release a claim made by :func:`_reserve_restore_path`."""
    with _RESTORE_RESERVE_LOCK:
        _RESTORE_CLAIMED.discard(dest)


def _download_one_vault(
    client: "DegooClient",
    vault: "Vault",
    item_id: str,
    logical_name: str,
    local_dest: Path,
    progress: Any,
    *,
    name_override: Optional[str] = None,
    overall_advance: Optional[Any] = None,
    overwrite: bool = False,
) -> Path:
    """Download an encrypted file, verify it, then restore the logical file.

    Staging lives on the destination filesystem so the final publish is an
    atomic rename on one filesystem.  The ciphertext is decrypted to a temp
    file whose GCM tag is verified before that rename — a corrupt download
    (even with ``--overwrite``) never touches the existing file.
    """
    import secrets as _secrets

    from . import vault as _vault_mod

    final_name = name_override or logical_name
    _vault_mod._check_logical_component(final_name)
    dest = Path(local_dest)
    if dest.is_dir():
        dest = dest / final_name
    # Refuse symlink escapes: the final file must stay inside the real dest dir.
    anchor = (dest if dest.is_dir() else dest.parent).resolve()
    if not dest.parent.exists():
        raise RuntimeError(f"Destination directory does not exist: {dest.parent}")
    # Claim the target before any byte is written; no file is created until
    # the verified publish step, so interruption leaves no placeholder that a
    # later --skip-existing could mistake for a completed restore.
    base_dest = _reserve_restore_path(dest, overwrite=overwrite)
    try:
        if base_dest.resolve().parent != anchor and anchor not in base_dest.resolve().parents:
            raise RuntimeError(f"Refusing to restore outside the destination tree: {base_dest}")
    except Exception:
        _release_restore_path(base_dest)
        raise
    dest = base_dest

    display = name_override or logical_name
    task_id = progress.add_task(f"↓ {display}", total=None)
    last: list[int] = [0]

    def cb(downloaded: int, total: int) -> None:
        if total:
            progress.update(task_id, total=total, completed=downloaded)
        if overall_advance is not None:
            delta = downloaded - last[0]
            if delta > 0:
                overall_advance(delta)
                last[0] = downloaded

    try:
        with _vault_mod.vault_tempdir(dir=str(anchor)) as staging:
            stored_tmp = Path(staging) / f"dl-{_secrets.token_hex(8)}.bin"
            plain_tmp = Path(staging) / f"pt-{_secrets.token_hex(8)}.bin"
            client.download(item_id, stored_tmp.parent, name=stored_tmp.name, progress_callback=cb, overwrite=True)
            try:
                _vault_mod.decrypt_file(vault, stored_tmp, plain_tmp)
            except _vault_mod.VaultError as e:
                raise RuntimeError(str(e)) from e
            _publish_restored_file(plain_tmp, dest, overwrite=overwrite)
        progress.remove_task(task_id)
        return dest
    except (DegooAPIError, FileNotFoundError, OSError, RuntimeError) as e:
        progress.remove_task(task_id)
        raise RuntimeError(str(e)) from e
    finally:
        _release_restore_path(dest)


def _publish_restored_file(plain_tmp: Path, dest: Path, *, overwrite: bool) -> None:
    """Publish verified plaintext at *dest* without leaving partial files.

    Without ``--overwrite`` the publish is a hard link, which the filesystem
    creates atomically and refuses when the target already exists.  That makes
    the in-memory reservation race-free across processes too: if another
    process published the same numbered copy first, the link fails and the
    caller picks the next name.  ``--overwrite`` keeps last-wins ``os.replace``
    semantics.  Either way a failed or interrupted run leaves no placeholder
    or partial file behind.
    """
    import os as _os

    if overwrite:
        _os.replace(plain_tmp, dest)
        return
    for _ in range(100):
        try:
            _os.link(plain_tmp, dest)
            return
        except FileExistsError:
            # Another process published this numbered copy first: release the
            # stale claim and pick the next free name (the exists() check in
            # _reserve_restore_path now skips the taken one).
            _release_restore_path(dest)
            dest = _reserve_restore_path(dest, overwrite=False)
    raise RuntimeError(f"Could not publish restored file {dest}: target keeps changing under us")


def _collect_download_tasks(
    client: "DegooClient",
    folder_id: str,
    folder_name: str,
    local_dest: Path,
    skip_existing: bool = False,
    _log_console: "Any" = None,
    _vault: Optional["Vault"] = None,
    _logical_parent: str = "",
    _registry: Optional["VaultRegistry"] = None,
    _root_ids: Optional[dict[str, "Vault"]] = None,
    _local_root: Optional[Path] = None,
) -> tuple[list[tuple[str, str, Path, int, Optional["Vault"]]], bool, list[str], list[str]]:
    """Recursively collect tasks; returns ``(tasks, incomplete, corrupt, foreign)``.

    Each task is ``(item_id, item_name, local_dest_dir, size, vault|None)``
    where *vault* is the vault that file must be decrypted with (``None`` for
    raw downloads).  *incomplete* is True when a listing failed partway;
    *corrupt* holds logical paths of entries whose names fail authentication
    (never published — the caller must fail the restore); *foreign* holds
    logical paths of non-vault entries downloaded byte-identical under their
    raw stored names.  Callers report all three instead of silent success.

    If *skip_existing* is True, files already present on disk are omitted.
    Pass *_log_console* = ``err_console`` to keep mkdir/skip logs off stdout in
    JSON mode.

    ``_root_ids`` maps known vault-root IDs to their vault so a walk that
    starts *above* a vault enters vault context at the root transition instead
    of saving ciphertext under stored names.  Folder-vs-file for URL-less
    non-folder listings is decided by overlay lookup (Degoo ghost folders
    share Category 6 with real files); undecidable entries mark the walk
    incomplete instead of guessing.  Local directories that escape the
    destination tree through a symlink raise :class:`RuntimeError` — the
    containment of the *planned* path is checked before ``mkdir``, and the
    created directory is verified afterwards.
    """
    from .vault import decorate_child

    planned_folder = local_dest / folder_name
    root_real = _local_root or local_dest.resolve()
    planned_real = planned_folder.resolve()
    if planned_real != root_real and root_real not in planned_real.parents:
        raise RuntimeError(f"Refusing to restore outside the destination tree: {planned_folder}")
    local_folder = planned_folder
    local_folder.mkdir(parents=True, exist_ok=True)
    if local_folder.is_symlink() or local_folder.resolve() != planned_real:
        try:
            local_folder.rmdir()
        except OSError:
            pass
        raise RuntimeError(f"Refusing to restore through a symlink: {local_folder}")
    (_log_console or console).print(f"  [blue]mkdir[/blue] {local_folder}")

    tasks: list[tuple[str, str, Path, int, Optional["Vault"]]] = []
    incomplete = False
    corrupt: list[str] = []
    foreign: list[str] = []
    try:
        # limit=None fetches every page: a capped listing would silently drop files.
        children = client.list_dir(folder_id, limit=None)
    except DegooAPIError as e:
        _err(f"Could not list {folder_name}: {e}")
        return tasks, True, corrupt, foreign

    registry = _registry if _registry is not None else _vault_registry()
    for item in children:
        child_vault = _vault
        child_status = "ok"
        if _vault is not None:
            item, child_status = decorate_child(registry, _vault, item, _logical_parent)
            child_vault = _vault if child_status == "ok" else None
            logical_parent = item.get("_LogicalPath", _logical_parent)
        elif registry is not None and str(item.get("ID", "")) in (_root_ids or {}):
            # Transition into a vault root reached from above.
            child_vault = (_root_ids or {})[str(item["ID"])]
            item = dict(item)
            item["_VaultRoot"] = child_vault.remote
            item["_IsVaultRoot"] = True
            item["_LogicalPath"] = child_vault.remote
            logical_parent = child_vault.remote
        else:
            child_vault = None
            logical_parent = ""
        logical_name = item["Name"]
        if child_status == "corrupt":
            corrupt.append(logical_parent.rstrip("/") + "/" + logical_name)
            continue
        if child_status == "foreign":
            foreign.append(logical_parent.rstrip("/") + "/" + logical_name)
        is_folder, undecided = _classify_walk_child(client, item)
        if undecided:
            (_log_console or console).print(f"  [dim]skip[/dim] {logical_name} (kind undecidable)")
            incomplete = True
            continue
        if is_folder:
            # A vault root reached from above keeps its plaintext entry name
            # locally; anything below it uses logical names.
            sub, sub_incomplete, sub_corrupt, sub_foreign = _collect_download_tasks(
                client,
                str(item["ID"]),
                logical_name,
                local_folder,
                skip_existing,
                _log_console=_log_console,
                _vault=child_vault,
                _logical_parent=logical_parent,
                _registry=registry,
                _root_ids=_root_ids,
                _local_root=root_real,
            )
            tasks.extend(sub)
            incomplete = incomplete or sub_incomplete
            corrupt.extend(sub_corrupt)
            foreign.extend(sub_foreign)
        else:
            if skip_existing and (local_folder / logical_name).exists():
                (_log_console or console).print(f"  [dim]skip[/dim] {logical_name} (already exists)")
                continue
            size = int(item.get("Size") or 0)
            tasks.append((str(item["ID"]), logical_name, local_folder, size, child_vault))
    return tasks, incomplete, corrupt, foreign


def _classify_walk_child(client: "DegooClient", item: dict) -> tuple[bool, bool]:
    """Decide folder-vs-file for one listed child; returns ``(is_folder, undecided)``.

    Listing categories alone cannot tell a Degoo folder placeholder (Category 6,
    no URL) from a real file whose listing URL is absent, so URL-less
    non-folder entries are disambiguated with an overlay lookup.  When even the
    overlay fails, the entry is *undecided*: the caller marks the walk
    incomplete instead of guessing.
    """
    if client.is_folder(item):
        return True, False
    if item.get("URL"):
        return False, False
    try:
        overlay = client.get_item(str(item.get("ID", "")))
    except DegooAPIError:
        return True, True
    return (False, False) if overlay.get("URL") else (True, False)


@main.command()
@click.argument("items", nargs=-1, required=True)
@click.option("--dest", "-t", default=".", type=click.Path(), help="Local destination directory (default: .)")
@click.option("--name", help="Override the downloaded filename (single file only)")
@click.option("-r", "--recursive", is_flag=True, help="Download a folder recursively")
@click.option("--skip-existing", is_flag=True, help="Skip files already present locally")
@click.option("--overwrite", is_flag=True, help="Overwrite existing local files (default: save as numbered copy)")
@click.option("--workers", default=None, type=int, help="Concurrent workers (overrides config)")
@_OUTPUT_OPTION
def download(
    items: tuple[str, ...],
    dest: str,
    name: Optional[str],
    recursive: bool,
    skip_existing: bool,
    overwrite: bool,
    workers: Optional[int],
    output_format: Optional[str],
) -> None:
    """Download one or more files or folders from Degoo (path or numeric ID).

    \b
    Destination is set with --dest / -t (defaults to the current local
    directory).  Multiple items may be downloaded in one command.

    \b
    By default, if the destination file already exists it is saved as a
    numbered copy (report (1).pdf) instead of overwriting.  Use --overwrite
    to replace existing files, or --skip-existing to skip them entirely.

    \b
    Examples:
      cligoo download /Web/report.pdf
      cligoo download /Web/report.pdf -t ~/Downloads
      cligoo download /Web/Photos/2024 -t ~/Pictures -r
      cligoo download 123456789 -t .
      cligoo download /Web/a.jpg /Web/b.jpg -t ~/Downloads
      cligoo download /Web/Photos -t ~/Pictures -r --skip-existing
    """
    if name and len(items) > 1:
        _err("--name can only be used when downloading a single item")
        raise SystemExit(1)

    from . import vault as _vault_mod

    client = _client()
    dest_path = Path(dest)
    num_workers = _get_workers(workers)

    # ── Collect all file tasks (folder walk + local mkdir happens here) ────────
    # all_tasks: (item_id, item_name, local_dest_dir, name_override, size, vault|None)
    registry = _vault_registry()
    try:
        root_ids = _vault_mod.vault_root_ids(client, registry) if registry else {}
    except _vault_mod.VaultError as e:
        _err(e)
        raise SystemExit(1)
    all_tasks: list[tuple[str, str, Path, Optional[str], int, Optional["Vault"]]] = []
    incomplete_walk = False
    corrupt_names: list[str] = []
    foreign_names: list[str] = []
    for item_arg in items:
        item_id, item = _resolve_item(client, item_arg)
        item_vault = _vault_for_root(registry, item.get("_VaultRoot"))
        # Treat as folder if: Category is a folder type, OR a fresh overlay
        # lookup still shows no download URL (listing URLs are often absent;
        # the raw downloader obtains them from GetOverlay4).
        # A freshly uploaded file whose download URL has not propagated yet
        # must not be mistaken for a folder: a real file is a non-folder
        # category with a non-zero size, whatever its URL state is.
        if client.is_folder(item):
            looks_like_folder = True
        elif item.get("URL"):
            looks_like_folder = False
        else:
            try:
                size = int(item.get("Size") or 0)
            except (TypeError, ValueError):
                size = 0
            if size > 0:
                looks_like_folder = False
            else:
                try:
                    looks_like_folder = not client.get_item(item_id).get("URL")
                except DegooAPIError:
                    looks_like_folder = True
        if looks_like_folder:
            if not recursive:
                _err(f"{item_arg} is a folder — use -r / --recursive to download it")
                raise SystemExit(1)
            try:
                sub, sub_incomplete, sub_corrupt, sub_foreign = _collect_download_tasks(
                    client,
                    item_id,
                    item["Name"],
                    dest_path,
                    skip_existing,
                    _log_console=err_console if _want_json(output_format) else None,
                    _vault=item_vault,
                    _logical_parent=item.get("_LogicalPath", ""),
                    _registry=registry,
                    _root_ids=root_ids,
                )
            except (RuntimeError, _vault_mod.VaultError) as e:
                _err(e)
                raise SystemExit(1)
            incomplete_walk = incomplete_walk or sub_incomplete
            corrupt_names.extend(sub_corrupt)
            foreign_names.extend(sub_foreign)
            all_tasks.extend((iid, iname, idest, None, sz, vv) for iid, iname, idest, sz, vv in sub)
        else:
            if item_vault is not None and name is not None and len(items) == 1:
                try:
                    _vault_mod._check_logical_component(name)
                except _vault_mod.VaultError as e:
                    _err(e)
                    raise SystemExit(1)
            fname = name if len(items) == 1 else None
            if skip_existing and not overwrite:
                # Single-file --skip-existing (the recursive collector only
                # covers -r): resolve the final logical path first.
                final = dest_path if not dest_path.is_dir() else dest_path / (fname or item["Name"])
                if final.exists():
                    (err_console if _want_json(output_format) else console).print(
                        f"  [dim]skip[/dim] {final} (already exists)"
                    )
                    continue
            size = int(item.get("Size") or 0)
            all_tasks.append((item_id, item["Name"], dest_path, fname, size, item_vault))

    if incomplete_walk or corrupt_names:
        errors = []
        if incomplete_walk:
            errors.append("Restore incomplete: some folders could not be listed; retry or narrow the scope.")
        for bad in corrupt_names:
            errors.append(
                f"Refusing to publish {bad}: name authentication failed (wrong key or corrupt data) — not restored."
            )
        if _want_json(output_format):
            console.print(_json_output({"downloaded": 0, "failed": 0, "errors": errors}))
        else:
            for msg in errors:
                err_console.print(f"  [red]✗[/red] {_esc(msg)}")
        raise SystemExit(1)

    if not all_tasks:
        if _want_json(output_format):
            console.print(_json_output({"downloaded": 0, "failed": 0, "errors": []}))
        else:
            console.print("[yellow]⚠[/yellow]  No files to download.")
        return

    ok = failed = 0
    errors: list[str] = []

    total_bytes = sum(sz for _, _, _, _, sz, _ in all_tasks)

    with _make_progress(progress_console=err_console if _want_json(output_format) else None) as progress:
        overall = progress.add_task(
            f"[bold]Total ({len(all_tasks)} file(s))[/bold]",
            total=total_bytes or len(all_tasks),
        )

        def _advance_overall(delta: int) -> None:
            progress.advance(overall, delta)

        def _do_download(args: tuple[str, str, Path, Optional[str], int, Optional["Vault"]]) -> None:
            iid, iname, idest, fname, _sz, vvault = args
            if vvault is not None:
                _download_one_vault(
                    client,
                    vvault,
                    iid,
                    iname,
                    idest,
                    progress,
                    name_override=fname,
                    overall_advance=_advance_overall,
                    overwrite=overwrite,
                )
            else:
                # Pass the collected name explicitly: the raw API would
                # otherwise re-derive it from the overlay, bypassing the
                # resolved and validated task name.
                _download_one(
                    client,
                    iid,
                    iname,
                    idest,
                    progress,
                    name_override=fname or iname,
                    overall_advance=_advance_overall,
                    overwrite=overwrite,
                )

        with ThreadPoolExecutor(max_workers=num_workers) as executor:
            futures = {executor.submit(_do_download, task): task for task in all_tasks}
            for fut in as_completed(futures):
                try:
                    fut.result()
                    ok += 1
                except Exception as exc:
                    failed += 1
                    _iid, iname, _idest, _fname, _sz, _vv = futures[fut]
                    errors.append(f"{iname}: {exc}")

    if errors:
        for msg in errors:
            err_console.print(f"  [red]✗[/red] {_esc(msg)}")

    payload: dict = {"downloaded": ok, "failed": failed, "errors": errors}
    if foreign_names:
        # Explicit policy: foreign entries are restored byte-identical under
        # their raw stored names, never decrypted or renamed.
        payload["foreign_raw"] = sorted(set(foreign_names))
    if _want_json(output_format):
        console.print(_json_output(payload))
        if failed:
            raise SystemExit(1)
        return

    if failed:
        console.print(f"[yellow]⚠[/yellow]  {_transfer_summary(ok, failed=failed, action='downloaded')}")
        raise SystemExit(1)
    console.print(f"[green]✓[/green] {_transfer_summary(ok, action='downloaded')}")
    if foreign_names:
        console.print(
            f"[yellow]⚠[/yellow]  {len(set(foreign_names))} foreign item(s) restored raw (not decrypted, not renamed)."
        )


# ── Vault (transparent per-folder encryption) ─────────────────────────────────
def _vault_registry() -> Optional["VaultRegistry"]:
    """Load the configured vaults, or ``None`` when no ``[[vault]]`` is set.

    Invalid or unreadable vault configuration is fatal: refusing to run is
    safer than silently treating encrypted paths as plaintext.
    """
    from .config import ConfigError, get_vault_entries
    from .vault import VaultError, VaultRegistry

    try:
        entries = get_vault_entries()
    except (VaultError, ConfigError) as e:
        _err(f"Invalid [[vault]] configuration: {e}")
        raise SystemExit(1)
    if not entries:
        return None
    try:
        registry = VaultRegistry.from_entries(entries)
    except (VaultError, ConfigError) as e:
        _err(f"Invalid [[vault]] configuration: {e}")
        raise SystemExit(1)
    for vault in registry.vaults:
        _warn_world_readable_key(vault)
    return registry


_WARNED_KEYS: set[str] = set()


def _warn_world_readable_key(vault: "Vault") -> None:
    """Warn once per process when the vault key file is readable beyond its owner."""
    import os
    import stat as _stat

    if vault.source in _WARNED_KEYS:
        return
    _WARNED_KEYS.add(vault.source)
    try:
        mode = _stat.S_IMODE(os.stat(os.path.expandvars(os.path.expanduser(vault.source))).st_mode)
    except OSError:
        return
    if mode & 0o077:
        err_console.print(
            f"[yellow]⚠[/yellow] Vault key file {vault.source} is readable beyond its owner "
            f"(mode {mode:04o}); run: chmod 600 {vault.source}"
        )


def _vault_for_root(registry: Optional["VaultRegistry"], root: Optional[str]) -> Optional["Vault"]:
    """Return the vault with remote *root* from *registry* (None if absent)."""
    if not registry or not root:
        return None
    for vault in registry.vaults:
        if vault.remote == root:
            return vault
    return None


def _vault_root_ids_safe(client: "DegooClient", registry: Optional["VaultRegistry"]) -> dict[str, "Vault"]:
    """Map vault-root IDs to vaults, tolerating unresolvable roots; fatal on vault errors."""
    from . import vault as _vault_mod

    if not registry:
        return {}
    try:
        return _vault_mod.vault_root_ids(client, registry)
    except _vault_mod.VaultError as e:
        _err(e)
        raise SystemExit(1)


def _refuse_vault_structure_source(
    client: "DegooClient",
    registry: Optional["VaultRegistry"],
    src_arg: str,
    src_id: str,
    src_item: dict,
    *,
    op: str,
) -> None:
    """Refuse mutation sources that are a vault root or an ancestor of one.

    Moving, renaming or deleting such an object would detach configured vault
    data from its remote (or destroy it) without ever decrypting it.
    Unknown-ancestry items (some vault roots unresolvable) are refused too:
    they must never be treated as plaintext.
    """
    from . import vault as _vault_mod

    if src_item.get("_VaultUnknown"):
        _err(
            f"Refusing to {op} {src_arg}: vault ancestry cannot be decided "
            f"(unresolvable roots: {', '.join(getattr(registry, 'unresolved_roots', []) or ['?'])}). "
            "Resolve the configuration first; refusing is safer than treating it as plaintext."
        )
        raise SystemExit(1)
    if src_item.get("_IsVaultRoot"):
        _err(
            f"Refusing to {op} {src_arg}: it is the vault root "
            f"({src_item.get('_VaultRoot')}); remove the [[vault]] section first "
            "if you really mean to restructure it."
        )
        raise SystemExit(1)
    if not registry:
        return
    try:
        if src_arg.lstrip("-").isdigit():
            owner = _vault_mod.is_ancestor_of_vault(client, registry, src_id)
        else:
            owner = registry.vault_below(_to_absolute(src_arg))
    except _vault_mod.VaultError as e:
        _err(e)
        raise SystemExit(1)
    if owner is not None:
        _err(
            f"Refusing to {op} {src_arg}: vault {owner.remote} lives below it — "
            f"{op} would detach encrypted data from its configured remote."
        )
        raise SystemExit(1)


def _require_usable_vault_folder(item: dict, arg: str, *, op: str) -> None:
    """Refuse a vault destination whose own name does not decrypt.

    A foreign/corrupt folder below a vault has known ownership but no logical
    identity: placing items inside it would strand them under an
    unaddressable stored name.  Unknown-ancestry items are refused as well.
    """
    status = item.get("_VaultStatus")
    if item.get("_VaultUnknown"):
        _err(f"Refusing to {op} into {arg}: vault ancestry cannot be decided. Resolve the configuration first.")
        raise SystemExit(1)
    if status in ("foreign", "corrupt"):
        _err(
            f"Refusing to {op} into {arg}: it is a {status} entry inside vault "
            f"{item.get('_VaultRoot')} and has no usable logical name."
        )
        raise SystemExit(1)


def _decorate_any(registry: Optional["VaultRegistry"], item: dict, _owner: Optional["Vault"] = None) -> dict:
    """Best-effort vault decoration for context-free listings (search/feed/…).

    Items whose names decrypt under a configured vault are shown with their
    logical name (marked); foreign names stay untouched.

    When the caller already knows the owning vault by ID ancestry (*_owner*),
    a non-decrypting name is marked ``foreign`` *with* that ownership instead
    of being returned as plaintext.  Without ancestry context the ownership
    is only a decryption guess (documented limitation of context-free
    listings: a shared key can decrypt a name from another root using it).
    """
    if not registry:
        return item
    from .vault import VaultAuthError, decrypt_name_any

    try:
        found = decrypt_name_any(registry, item.get("Name", ""))
    except VaultAuthError:
        copy = dict(item)
        copy["_StoredName"] = item.get("Name", "")
        copy["_VaultStatus"] = "corrupt"
        if _owner is not None:
            copy["_VaultRoot"] = _owner.remote
        return copy
    if found is None:
        if _owner is not None:
            copy = dict(item)
            copy["_StoredName"] = item.get("Name", "")
            copy["_VaultRoot"] = _owner.remote
            copy["_VaultStatus"] = "foreign"
            return copy
        return item
    vault, logical = found
    copy = dict(item)
    copy["_StoredName"] = item.get("Name", "")
    copy["_VaultRoot"] = vault.remote
    copy["Name"] = logical
    return copy


# ── Move / Copy ───────────────────────────────────────────────────────────────
def _resolve_item(client: "DegooClient", path_or_id: str) -> tuple[str, dict]:
    """Resolve a path (e.g. /Web/foo) or bare numeric ID to (id_str, item_dict).

    When the argument is already a numeric ID we call get_item() so the caller
    always gets the full metadata dict.

    Bare names without a leading ``/`` (e.g. ``photo.jpg`` or ``2024``) are
    treated as relative to the stored CWD, just like a real shell would.
    Raises SystemExit(1) if not found.

    Inside a configured vault the returned item carries the *logical* name in
    ``Name`` (plus ``_StoredName`` / ``_VaultRoot`` / ``_LogicalPath``).  The
    vault root itself is decorated with ``_IsVaultRoot`` so mutation commands
    can protect it.  Genuinely ambiguous logical names (distinct stored items
    decrypting to one name) are refused on the path branch instead of
    resolving to an arbitrary match; explicit numeric IDs stay usable so a
    reported duplicate can still be repaired by ID.
    """
    from . import vault as _vault_mod

    registry = _vault_registry()
    if path_or_id.lstrip("-").isdigit():
        item = client.get_item(path_or_id)
        if item is None:
            _err(f"Not found: {path_or_id}")
            raise SystemExit(1)
        if registry:
            try:
                owner, logical_path, unknown = _vault_mod.classify_id(client, registry, path_or_id)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
            except DegooAPIError as e:
                # Ancestry lookups that fail are undecidable, not plaintext.
                _err(f"Cannot verify vault ancestry for {path_or_id}: {e}")
                raise SystemExit(1)
            if unknown:
                # Ancestry cannot be decided (some roots unresolvable): never
                # present as plaintext; mutations must refuse, reads proceed.
                copy = dict(item)
                copy["_VaultUnknown"] = True
                copy["_VaultRoot"] = None
                return str(item["ID"]), copy
            if owner is not None:
                if logical_path == owner.remote:
                    return str(item["ID"]), _vault_mod.decorate_root(item, owner)
                if logical_path is not None:
                    leaf = logical_path.rsplit("/", 1)[-1]
                    return str(item["ID"]), _vault_mod.decorate_item(item, owner, leaf, logical_path)
                # Inside a vault but not decryptable: surface the ownership,
                # never as plaintext, so mutations cannot take that branch.
                return str(item["ID"]), _decorate_any(registry, item, _owner=owner)
        return path_or_id, item
    # Relative paths → prefix with CWD so resolve_path always gets an absolute path
    abs_path = _to_absolute(path_or_id)
    if registry:
        match = registry.find(abs_path)
        if match is not None:
            vault, rel = match
            try:
                item = _vault_mod.resolve_logical(client, registry, abs_path)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
            if item is None:
                _err(f"Not found: {path_or_id}")
                raise SystemExit(1)
            if not rel:
                return str(item["ID"]), _vault_mod.decorate_root(item, vault)
            logical_path = vault.remote + "".join("/" + c for c in rel)
            decorated = _vault_mod.decorate_item(item, vault, rel[-1], logical_path)
            _ensure_unambiguous(client, vault, decorated)
            return str(item["ID"]), decorated
    item = client.resolve_path(abs_path)
    if item is None:
        _err(f"Not found: {path_or_id}")
        raise SystemExit(1)
    return str(item["ID"]), item


def _ensure_unambiguous(client: "DegooClient", vault: "Vault", item: dict) -> None:
    """Refuse when several distinct stored items share one logical name.

    The Degoo folder/ghost pair (same stored name, two categories) is benign
    and counted once.  Anything else would make path addressing arbitrary.
    """
    from . import vault as _vault_mod

    if item.get("_IsVaultRoot"):
        return
    logical_path = item.get("_LogicalPath", "")
    parent_id = str(item.get("ParentID", ""))
    leaf = logical_path.rsplit("/", 1)[-1] if logical_path else item.get("Name", "")
    try:
        matches = _vault_mod.find_all_by_logical(client, parent_id, vault, leaf)
    except _vault_mod.VaultError as e:
        _err(e)
        raise SystemExit(1)
    if len(matches) > 1:
        ids = ", ".join(str(m.get("ID")) for m in matches)
        _err(
            f"Ambiguous logical name {leaf!r}: {len(matches)} distinct stored items "
            f"(IDs: {ids}) decrypt to it. Remove or rename all but one first."
        )
        raise SystemExit(1)


def _resolve_id(client: "DegooClient", path_or_id: str) -> str:
    """Resolve a path or numeric ID to a numeric ID string. SystemExit(1) on miss."""
    return _resolve_item(client, path_or_id)[0]


@main.command()
@click.argument("src")
@click.argument("dest")
@_OUTPUT_OPTION
def mv(src: str, dest: str, output_format: Optional[str]) -> None:
    """Move or rename SRC to DEST.

    \b
    DEST ends with '/'      → move SRC inside that folder (must already exist).
    DEST does not exist     → rename/move SRC to DEST (parent must exist).
    DEST already exists     → error; append '/' to explicitly move inside it.

    \b
    Examples:
      cligoo mv /Web/OldProject /Web/Archive/
          → /Web/Archive must exist; result: /Web/Archive/OldProject/

      cligoo mv /Web/OldProject /Web/NewProject
          → /Web/NewProject must NOT exist; result: rename to NewProject

      cligoo mv /Web/OldProject /Web/Archive/NewProject
          → /Web/Archive must exist, NewProject must not; result: move + rename
    """
    from . import vault as _vault_mod

    client = _client()
    registry = _vault_registry()
    dest_is_id = dest.lstrip("-").rstrip("/").isdigit()
    force_inside = dest_is_id or dest.endswith("/")
    dest_stripped = dest.rstrip("/")

    try:
        src_id, src_item = _resolve_item(client, src)
        src_vault = _vault_for_root(registry, src_item.get("_VaultRoot"))
        _refuse_vault_structure_source(client, registry, src, src_id, src_item, op="move")

        # Resolve dest: numeric IDs use get_item, paths use resolve_path.
        # Ownership comes from classify_id (pure ID ancestry) so it survives
        # undecryptable names; unknown ancestry fails closed below.
        dest_unknown = False
        if dest_is_id:
            dest_item = client.get_item(dest_stripped)
            if dest_item is None:
                _err(f"Not found: {dest}")
                raise SystemExit(1)
            if registry:
                try:
                    owner, logical_path, unknown = _vault_mod.classify_id(client, registry, dest_stripped)
                except _vault_mod.VaultError as e:
                    _err(e)
                    raise SystemExit(1)
                if unknown:
                    dest_unknown = True
                    dest_item = dict(dest_item)
                    dest_item["_VaultUnknown"] = True
                    dest_vault = None
                elif owner is not None:
                    dest_vault = owner
                    if logical_path == owner.remote:
                        dest_item = _vault_mod.decorate_root(dest_item, owner)
                    elif logical_path is not None:
                        dest_item = _vault_mod.decorate_item(
                            dest_item, owner, logical_path.rsplit("/", 1)[-1], logical_path
                        )
                    else:
                        dest_item = _decorate_any(registry, dest_item, _owner=owner)
                else:
                    dest_vault = None
            else:
                dest_vault = None
        else:
            abs_dest_existing = _to_absolute(dest_stripped)
            dest_match = registry.find(abs_dest_existing) if registry else None
            if dest_match is not None:
                dest_vault, _rel = dest_match
                try:
                    dest_item = _vault_mod.resolve_logical(client, registry, abs_dest_existing)
                except _vault_mod.VaultError as e:
                    _err(e)
                    raise SystemExit(1)
            else:
                dest_vault = None
                dest_item = client.resolve_path(abs_dest_existing)

        if dest_item is not None:
            # Destination already exists
            if force_inside:
                if dest_unknown or dest_item.get("_VaultUnknown"):
                    _err(f"Refusing to move into {dest_stripped}: vault ancestry cannot be decided.")
                    raise SystemExit(1)
                if not client.is_folder(dest_item):
                    _err(f"{dest_stripped} is not a folder")
                    raise SystemExit(1)
                _require_usable_vault_folder(dest_item, dest_stripped, op="move")
                try:
                    _vault_mod.check_same_vault(src_vault, dest_vault, op="move")
                except _vault_mod.VaultBoundaryError as e:
                    _err(e)
                    raise SystemExit(1)
                if dest_vault is not None:
                    # Refuse a colliding incoming logical name inside a vault.
                    try:
                        if _vault_mod.find_all_by_logical(client, str(dest_item["ID"]), dest_vault, src_item["Name"]):
                            _err(
                                f"Destination already holds {src_item['Name']!r} (logical name) — "
                                "remove or rename it first."
                            )
                            raise SystemExit(1)
                    except _vault_mod.VaultError as e:
                        _err(e)
                        raise SystemExit(1)
                client.move([src_id], str(dest_item["ID"]))
                if _want_json(output_format):
                    console.print(_json_output({"ok": True, "src": src, "dest": dest_stripped}))
                else:
                    console.print(f"[green]✓[/green] Moved {src} → {dest_stripped}/{src_item['Name']}")
            else:
                _err(f"{dest_stripped} already exists — append '/' to move inside it, or choose a different name")
                raise SystemExit(1)
            return

        # Destination does not exist
        if force_inside:
            _err(f"Not found: {dest_stripped}")
            raise SystemExit(1)

        abs_dest = _to_absolute(dest_stripped)
        dest_parts = [p for p in abs_dest.strip("/").split("/") if p]
        if not dest_parts:
            _err(f"Invalid destination: {dest}")
            raise SystemExit(1)

        new_name = dest_parts[-1]
        dest_parent_path = "/" + "/".join(dest_parts[:-1]) if len(dest_parts) > 1 else "/"

        dest_parent_match = registry.find(dest_parent_path) if registry else None
        if dest_parent_match is not None:
            dest_parent_vault = dest_parent_match[0]
            try:
                dest_parent = _vault_mod.resolve_logical(client, registry, dest_parent_path)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
        else:
            dest_parent_vault = None
            dest_parent = client.resolve_path(dest_parent_path)
        if dest_parent is None:
            _err(f"Parent not found: {dest_parent_path}")
            raise SystemExit(1)
        if dest_parent_vault is None and registry and registry.find(abs_dest) is not None:
            # The final placement itself is a reserved vault path populated
            # from outside (e.g. moving plaintext onto an absent vault root).
            _err(
                f"Refusing to move onto {abs_dest}: it is the vault root or inside "
                f"vault {registry.find(abs_dest)[0].remote}. Target the vault path "
                "from inside (or create its root with `mkdir`) instead."
            )
            raise SystemExit(1)

        try:
            _vault_mod.check_same_vault(src_vault, dest_parent_vault, op="move")
        except _vault_mod.VaultBoundaryError as e:
            _err(e)
            raise SystemExit(1)

        dest_parent_id = str(dest_parent["ID"])
        src_parent_id = str(src_item.get("ParentID", ""))

        # Validate and encrypt the new name *before* the first write, and
        # refuse a colliding logical name: a failed rename after a move would
        # otherwise leave the item behind at an unreported location.
        if dest_parent_vault is not None:
            if "/" in new_name:
                _err("Destination name must be a single name, not a path")
                raise SystemExit(1)
            try:
                stored_new = _vault_mod.encrypt_name(dest_parent_vault, new_name)
                if _vault_mod.find_all_by_logical(client, dest_parent_id, dest_parent_vault, new_name):
                    _err(f"Destination already exists (logical name): {dest_stripped}")
                    raise SystemExit(1)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
        else:
            stored_new = new_name

        moved = False
        if dest_parent_id != src_parent_id:
            client.move([src_id], dest_parent_id)
            moved = True
        try:
            client.rename(src_id, stored_new)
        except DegooAPIError as e:
            if moved:
                _err(f"Moved {src} to {dest_parent_path} but rename to {new_name!r} failed: {e}")
            else:
                _err(e)
            raise SystemExit(1)
        if _want_json(output_format):
            console.print(_json_output({"ok": True, "src": src, "dest": dest_stripped}))
        else:
            console.print(f"[green]✓[/green] Moved {src} → {dest_stripped}")

    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


@main.command()
@click.argument("src")
@click.argument("dest_folder")
@_OUTPUT_OPTION
def cp(src: str, dest_folder: str, output_format: Optional[str]):
    """Copy SRC into DEST_FOLDER (DEST_FOLDER must already exist).

    Same placement semantics as mv — SRC is placed inside DEST_FOLDER.
    Copies across vault boundaries are refused (re-encrypt via download).
    """
    from . import vault as _vault_mod

    client = _client()
    registry = _vault_registry()
    try:
        src_id, src_item = _resolve_item(client, src)
        dest_id, dest_item = _resolve_item(client, dest_folder)
        _refuse_vault_structure_source(client, registry, src, src_id, src_item, op="copy")
        _require_usable_vault_folder(dest_item, dest_folder, op="copy")
        dest_vault = _vault_for_root(registry, dest_item.get("_VaultRoot"))
        try:
            _vault_mod.check_same_vault(
                _vault_for_root(registry, src_item.get("_VaultRoot")),
                dest_vault,
                op="copy",
            )
        except _vault_mod.VaultBoundaryError as e:
            _err(e)
            raise SystemExit(1)
        if dest_vault is not None:
            try:
                if _vault_mod.find_all_by_logical(client, dest_id, dest_vault, src_item["Name"]):
                    _err(f"Destination already holds {src_item['Name']!r} (logical name) — remove or rename it first.")
                    raise SystemExit(1)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
        client.move([src_id], dest_id, copy=True)
        if _want_json(output_format):
            console.print(_json_output({"ok": True, "src": src, "dest": dest_folder}))
        else:
            console.print(f"[green]✓[/green] Copied {src} → {dest_folder}")
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


# ── Rename ────────────────────────────────────────────────────────────────────
@main.command()
@click.argument("src")
@click.argument("new_name")
@_OUTPUT_OPTION
def rename(src: str, new_name: str, output_format: Optional[str]):
    """Rename SRC to NEW_NAME (path or numeric ID)."""
    from . import vault as _vault_mod

    client = _client()
    registry = _vault_registry()
    try:
        src_id, src_item = _resolve_item(client, src)
        _refuse_vault_structure_source(client, registry, src, src_id, src_item, op="rename")
        src_vault = _vault_for_root(registry, src_item.get("_VaultRoot"))
        stored_new = new_name
        if src_vault is not None:
            if "/" in new_name:
                _err("NEW_NAME must be a single name, not a path")
                raise SystemExit(1)
            try:
                stored_new = _vault_mod.encrypt_name(src_vault, new_name)
                if _vault_mod.find_all_by_logical(client, str(src_item.get("ParentID", "")), src_vault, new_name):
                    _err(f"A file named {new_name!r} already exists here (logical name)")
                    raise SystemExit(1)
            except _vault_mod.VaultError as e:
                _err(e)
                raise SystemExit(1)
        client.rename(src_id, stored_new)
        if _want_json(output_format):
            console.print(_json_output({"ok": True, "src": src, "new_name": new_name}))
        else:
            console.print(f"[green]✓[/green] Renamed {src} → {new_name}")
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


# ── Delete ────────────────────────────────────────────────────────────────────
@main.command()
@click.argument("items", nargs=-1, required=True)
@click.option("--permanent", is_flag=True, help="Permanently delete (skip recycle bin)")
@click.option("-r", "--recursive", is_flag=True, help="Allow deleting directories and their contents")
@_OUTPUT_OPTION
def rm(items: tuple[str, ...], permanent: bool, recursive: bool, output_format: Optional[str]):
    """Delete items — moves to recycle bin by default.

    ITEMS can be paths (/Web/foo) or numeric IDs.

    Directories require -r.  The entire folder tree is deleted in one
    server-side call; there is no partial deletion.
    """
    client = _client()
    registry = _vault_registry()
    ids: list[str] = []
    try:
        for p in items:
            iid, meta = _resolve_item(client, p)
            _refuse_vault_structure_source(client, registry, p, iid, meta, op="delete")
            cat = meta.get("Category", 0)
            if cat in FOLDER_CATEGORIES and not recursive:
                _err(f"{p}: is a directory — use -r to delete directories")
                raise SystemExit(1)
            ids.append(iid)
    except SystemExit:
        raise
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)
    try:
        client.delete(ids, permanent=permanent)
        if _want_json(output_format):
            console.print(_json_output({"ok": True, "deleted": list(items), "permanent": permanent}))
        else:
            action = "Permanently deleted" if permanent else "Moved to recycle bin"
            console.print(f"[green]✓[/green] {action}: {', '.join(items)}")
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


# ── Trash ─────────────────────────────────────────────────────────────────────
@main.command()
@click.option("-n", "--limit", default=50, help="Max items")
@_OUTPUT_OPTION
def trash(limit: int, output_format: Optional[str]):
    """List items in the recycle bin."""
    client = _client()
    try:
        items = client.list_trash(limit=limit)
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    if not items:
        if _want_json(output_format):
            console.print(_json_output({"items": [], "count": 0, "total_bytes": 0}))
            return
        console.print("[dim]  Recycle bin is empty.[/dim]")
        return

    from .vault import present_name

    _feed_registry = _vault_registry()
    items = [_decorate_any(_feed_registry, it) for it in items]
    total_bytes = sum(int(it.get("Size") or 0) for it in items)

    if _want_json(output_format):
        console.print(
            _json_output(
                {
                    "items": [_item_json(it) for it in items],
                    "count": len(items),
                    "total_bytes": total_bytes,
                }
            )
        )
        return

    table = Table(title="🗑️  Recycle Bin", box=box.SIMPLE_HEAVY)
    table.add_column("ID", style="dim")
    table.add_column("Type", justify="center")
    table.add_column("Name")
    table.add_column("Size", justify="right")

    for it in items:
        cat = it.get("Category", 0)
        shown = _esc(present_name(it)) if "_StoredName" in it else it.get("Name", "?")
        table.add_row(
            str(it.get("ID", "")),
            _category_icon(cat),
            shown,
            _humanize_size(it.get("Size")),
        )
    console.print(table)
    total_human = _humanize_size(str(total_bytes)) if total_bytes else "unknown size"
    console.print(f"  [dim]{len(items)} item{'s' if len(items) != 1 else ''} · {total_human} total[/dim]")


@main.command("empty-trash")
@click.option("--yes", is_flag=True, default=False, help="Skip interactive confirmation (for scripts)")
def empty_trash(yes: bool) -> None:
    """Permanently delete every item in the recycle bin.

    \b
    You will be asked to confirm TWICE before anything is deleted.
    Pass --yes only in non-interactive scripts where you are certain.
    This action is irreversible — items cannot be recovered afterwards.
    """
    client = _client()
    try:
        items = client.list_trash(limit=10_000)
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    if not items:
        console.print("[dim]  Recycle bin is already empty.[/dim]")
        return

    count = len(items)
    total_bytes = sum(int(it.get("Size") or 0) for it in items)
    total_human = _humanize_size(str(total_bytes)) if total_bytes else "unknown size"

    # ── First confirmation ─────────────────────────────────────────────────
    console.print()
    console.print(
        f"[bold yellow]⚠️  WARNING[/bold yellow]  You are about to "
        f"[bold red]permanently delete[/bold red] "
        f"[bold]{count} item{'s' if count != 1 else ''}[/bold] "
        f"({total_human}) from the recycle bin."
    )
    console.print("[red]  This action is irreversible. Items cannot be recovered.[/red]")
    console.print()

    if not yes:
        first = console.input("  Type [bold yellow]YES[/bold yellow] to continue: ", markup=True)
        if first.strip() != "YES":
            console.print("[dim]  Aborted.[/dim]")
            return

        # ── Second confirmation ────────────────────────────────────────────
        console.print()
        console.print(
            f"[bold red]⛔  FINAL WARNING[/bold red]  "
            f"[bold]{count} item{'s' if count != 1 else ''}[/bold] will be gone forever."
        )
        second = console.input(
            "  Type [bold red]EMPTY TRASH[/bold red] to permanently delete everything: ",
            markup=True,
        )
        if second.strip() != "EMPTY TRASH":
            console.print("[dim]  Aborted.[/dim]")
            return

    # ── Delete all items ───────────────────────────────────────────────────
    ids = [str(it["ID"]) for it in items]
    try:
        client.delete(ids, permanent=True)
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    console.print()
    console.print(
        f"[green]✓[/green] Permanently deleted "
        f"[bold]{count} item{'s' if count != 1 else ''}[/bold] "
        f"({total_human}). Recycle bin is now empty."
    )


# ── Sharing ───────────────────────────────────────────────────────────────────
@main.command()
@click.option("-n", "--limit", default=50, help="Max items")
@click.option("-l", "--long", is_flag=True, help="Show who each item is shared with")
@_OUTPUT_OPTION
def shared(limit: int, long: bool, output_format: Optional[str]):
    """List shared items.

    Without -l shows a compact table.  With -l an extra 'Shared with' column
    is fetched from the permissions API (one extra request per item).
    """
    client = _client()
    try:
        items = client.list_shared(limit=limit)
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)

    if not items:
        if _want_json(output_format):
            console.print(_json_output({"items": [], "count": 0}))
        else:
            console.print("[dim]  No shared items.[/dim]")
        return

    from .vault import present_name

    _feed_registry = _vault_registry()
    items = [_decorate_any(_feed_registry, it) for it in items]

    if _want_json(output_format):
        result_items = []
        for it in items:
            entry = _item_json(it)
            if long:
                try:
                    perms = client.get_permissions(str(it["ID"]))
                    users = perms.get("Users") or []
                    entry["shared_with"] = [u.get("Email") or u.get("Name", "?") for u in users]
                except DegooAPIError:
                    entry["shared_with"] = None  # API error — permissions unavailable
                    entry["shared_with_error"] = True
            result_items.append(entry)
        console.print(_json_output({"items": result_items, "count": len(result_items)}))
        return

    table = Table(title="Shared Items", box=box.SIMPLE_HEAVY)
    table.add_column("ID", style="dim")
    table.add_column("Type", justify="center")
    table.add_column("Name")
    table.add_column("Size", justify="right")
    if long:
        table.add_column("Shared with")

    for it in items:
        cat = it.get("Category", 0)
        row = [
            str(it.get("ID", "")),
            _category_icon(cat),
            _esc(present_name(it)) if "_StoredName" in it else it.get("Name", "?"),
            _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else "—",
        ]
        if long:
            try:
                perms = client.get_permissions(str(it["ID"]))
                users = perms.get("Users") or []
                shared_with = ", ".join(u.get("Email") or u.get("Name", "?") for u in users) or "—"
            except DegooAPIError:
                shared_with = "?"
            row.append(shared_with)
        table.add_row(*row)
    console.print(table)


@main.command()
@click.argument("item_id")
@click.argument("usernames", nargs=-1)
@click.option(
    "--allow-vault",
    is_flag=True,
    help="Confirm sharing a vault item (recipients get ciphertext, not plaintext).",
)
@_OUTPUT_OPTION
def share(item_id: str, usernames: tuple[str, ...], allow_vault: bool, output_format: Optional[str]):
    """Share an item (optionally with specific users).

    Sharing a vault item only grants access to the encrypted bytes — recipients
    without the vault key cannot read it.  Refused without --allow-vault.
    Revoking via ``unshare`` is always allowed.
    """
    from . import vault as _vault_mod

    client = _client()
    registry = _vault_registry()
    # Resolve paths to the numeric ID the API actually acts on: sending the
    # raw path string would share/revoke the wrong (or no) object.
    # Undecidable ancestry refuses (never treated as plaintext).
    target_id = item_id
    if registry:
        try:
            if item_id.lstrip("-").isdigit():
                owner, _logical, unknown = _vault_mod.classify_id(client, registry, item_id)
                if unknown:
                    _err(f"Refusing to share {item_id}: vault ancestry cannot be decided.")
                    raise SystemExit(1)
            else:
                _id, _item = _resolve_item(client, item_id)
                target_id = _id
                owner = _vault_for_root(registry, _item.get("_VaultRoot"))
        except SystemExit:
            raise
        except _vault_mod.VaultError as e:
            _err(e)
            raise SystemExit(1)
        except DegooAPIError as e:
            _err(f"Cannot verify vault ancestry for {item_id}: {e}")
            raise SystemExit(1)
        if owner is not None and not allow_vault:
            _err(
                f"Refusing to share vault item {item_id} (vault {owner.remote}): recipients would "
                "receive ciphertext, not readable files. Pass --allow-vault to confirm ciphertext "
                "sharing, or download + re-upload outside the vault and share that copy. "
                "Revoking with `unshare` is unaffected."
            )
            raise SystemExit(1)
    try:
        client.share(target_id, list(usernames) if usernames else None)
        if _want_json(output_format):
            console.print(_json_output({"ok": True, "item_id": target_id}))
        else:
            console.print(f"[green]✓[/green] Shared item {target_id}")
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


@main.command()
@click.argument("item_id")
@_OUTPUT_OPTION
def unshare(item_id: str, output_format: Optional[str]):
    """Remove sharing from an item (path or numeric ID)."""
    client = _client()
    registry = _vault_registry()
    target_id = item_id
    if registry and not item_id.lstrip("-").isdigit():
        try:
            target_id, _item = _resolve_item(client, item_id)
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001
            _err(f"Not found: {item_id} ({e})")
            raise SystemExit(1)
    try:
        client.unshare(target_id)
        if _want_json(output_format):
            console.print(_json_output({"ok": True, "item_id": target_id}))
        else:
            console.print(f"[green]✓[/green] Unshared item {target_id}")
    except DegooAPIError as e:
        _err(e)
        raise SystemExit(1)


# ── Feed ──────────────────────────────────────────────────────────────────────
_PLATFORM_LABELS: dict[int, str] = {
    1: "iOS",
    2: "Android",
    3: "Web",
    4: "Windows",
    5: "macOS",
    6: "Linux",
}


def _platform_label(val: Any) -> str:
    try:
        return _PLATFORM_LABELS.get(int(val), str(val)) if val is not None else "—"
    except (TypeError, ValueError):
        return str(val)


def _item_upload_ts(it: dict) -> float:
    """Return the upload timestamp of an item as a float (0 if missing/unparseable)."""
    raw = it.get("LastUploadTime") or it.get("CreationTime")
    if not raw:
        return 0.0
    try:
        # Degoo timestamps are ISO-8601 strings or epoch ints
        if isinstance(raw, (int, float)):
            return float(raw)
        import datetime

        return datetime.datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _make_feed_table(title: str = "📸 Feed / Moments") -> Table:
    table = Table(title=title, box=box.SIMPLE_HEAVY)
    table.add_column("ID", style="dim")
    table.add_column("Type", justify="center")
    table.add_column("Name")
    table.add_column("Size", justify="right")
    # FilePath is the local device path at upload time, not the Degoo cloud path
    table.add_column("Source path", style="dim")
    table.add_column("Platform", justify="center")
    # LastUploadTime is often absent for legacy mobile uploads; CreationTime
    # (original file/photo date) is used as a fallback — hence "Date" not "Uploaded"
    table.add_column("Date")
    return table


def _feed_date(it: dict) -> str:
    """Return the best available date for a feed item.

    ``LastUploadTime`` is the actual Degoo upload timestamp when present.
    For legacy iOS/Android uploads it is often absent or zero, in which case
    ``CreationTime`` (original photo/file capture date) is used as a fallback.
    The column is labelled "Date" rather than "Uploaded" to reflect this.
    """
    upload_ts = it.get("LastUploadTime")
    # Treat zero / empty string as absent
    if upload_ts and str(upload_ts) not in ("0", ""):
        return _format_time(upload_ts)
    return _format_time(it.get("CreationTime"))


def _add_feed_row(table: Table, it: dict, registry: Optional["VaultRegistry"] = None) -> None:
    from .vault import present_name

    cat = it.get("Category", 0)
    shown = _esc(present_name(it)) if "_StoredName" in it else it.get("Name", "?")
    table.add_row(
        str(it.get("ID", "")),
        _category_icon(cat),
        shown,
        _humanize_size(it.get("Size")) if cat not in FOLDER_CATEGORIES else "—",
        it.get("_LogicalPath") or it.get("FilePath") or "—",
        _platform_label(it.get("Platform")),
        _feed_date(it),
    )


@main.command()
@click.option("-n", "--limit", default=30, help="Max items to fetch per poll")
@click.option(
    "-w",
    "--watch",
    is_flag=True,
    default=False,
    help="Poll continuously and print new items as they appear (Ctrl-C to stop)",
)
@click.option(
    "-i",
    "--interval",
    default=30,
    show_default=True,
    help="Seconds between polls in --watch mode",
)
@_OUTPUT_OPTION
def feed(limit: int, watch: bool, interval: int, output_format: Optional[str]):
    """Show the moments/feed timeline.

    With --watch, polls Degoo every INTERVAL seconds and prints only newly
    uploaded items as they appear — from any client (iOS, web, cligoo, etc.).
    Press Ctrl-C to stop.
    """
    client = _client()
    want_json = _want_json(output_format)
    feed_registry = _vault_registry()

    def _fetch() -> list[dict]:
        try:
            return [_decorate_any(feed_registry, it) for it in client.get_feed(limit=limit)]
        except DegooAPIError as e:
            _err(e)
            raise SystemExit(1)

    if not watch:
        items = _fetch()
        if not items:
            if want_json:
                console.print(_json_output({"items": [], "count": 0}))
            else:
                console.print("[dim]  Feed is empty.[/dim]")
            return
        if want_json:
            console.print(_json_output({"items": [_item_json(it) for it in items], "count": len(items)}))
            return
        table = _make_feed_table()
        for it in items:
            _add_feed_row(table, it)
        console.print(table)
        return

    # ── Watch mode ────────────────────────────────────────────────────────────
    err_console.print(f"[dim]Watching feed (polling every {interval}s) — Ctrl-C to stop[/dim]")
    seen_ids: set[str] = set()
    first_poll = True
    try:
        while True:
            items = _fetch()
            new_items = [it for it in items if str(it.get("ID", "")) not in seen_ids]
            for it in items:
                seen_ids.add(str(it.get("ID", "")))

            if first_poll:
                # On the first poll, show existing items so the user has context,
                # then tail only new arrivals from this point forward.
                if want_json:
                    snapshot = {"event": "snapshot", "items": [_item_json(it) for it in items], "count": len(items)}
                    err_console.print(_json_output(snapshot))
                else:
                    if items:
                        table = _make_feed_table("📸 Feed snapshot")
                        for it in items:
                            _add_feed_row(table, it)
                        console.print(table)
                    else:
                        console.print("[dim]  Feed is empty — waiting for new uploads…[/dim]")
                first_poll = False
            elif new_items:
                if want_json:
                    for it in new_items:
                        console.print(_json_output({"event": "new", "item": _item_json(it)}))
                else:
                    table = _make_feed_table("📸 New upload(s)")
                    for it in new_items:
                        _add_feed_row(table, it)
                    console.print(table)

            time.sleep(interval)
    except KeyboardInterrupt:
        err_console.print("[dim]Stopped.[/dim]")


# ── Interactive shell ─────────────────────────────────────────────────────────
@main.command(name="shell")
def shell_cmd() -> None:
    """Start an interactive Degoo filesystem shell.

    \b
    Inside the shell:
      ls / ll / cd / pwd / tree   — navigate the Degoo filesystem
      upload <local_path>         — upload to the current Degoo directory
      download <degoo_path> [dest]— download to a local path (default: ./)
      lcd / lpwd / lls            — manage your local working directory
      <anything else>             — forwarded to your system shell
      exit / quit / Ctrl-D        — leave the shell

    \b
    The shell starts in the Degoo directory saved by 'cligoo cd'.
    Your local working directory defaults to wherever you launched the shell.

    \b
    Example session:
      cligoo:/Web ❯ cd Photos
      cligoo:/Web/Photos ❯ ls
      cligoo:/Web/Photos ❯ upload ~/Desktop/holiday.jpg
      cligoo:/Web/Photos ❯ lcd ~/Downloads
      cligoo:/Web/Photos ❯ download holiday.jpg ./
    """
    from .shell import DegooShell

    client = _client()
    DegooShell(client, start_path="/").cmdloop()


# ── Vault key management ──────────────────────────────────────────────────────
@main.command("vault-keygen")
@click.option(
    "--out",
    "out_path",
    default="~/.config/cligoo/keys/vault.key",
    show_default=True,
    help="Where to write the new 32-byte master key.",
)
@click.option("--force", is_flag=True, help="Overwrite an existing key file (the old key is lost).")
@_OUTPUT_OPTION
def vault_keygen(out_path: str, force: bool, output_format: Optional[str]) -> None:
    """Generate a master key file for a transparent-encryption vault.

    \b
    The key file holds 32 random bytes (written with mode 0600).  Reference it
    from config.toml:

      [[vault]]
      remote = "/Web/Backups/private"
      key_file = "~/.config/cligoo/keys/vault.key"

    Back the key file up separately — losing it makes the vault unrecoverable
    by design, and it is never uploaded to Degoo.
    """
    import os
    import secrets

    from .vault import key_fingerprint

    path = Path(os.path.expanduser(os.path.expandvars(out_path)))
    if path.is_symlink():
        # Never write through a symlink: it could redirect the key elsewhere.
        _err(f"Refusing to write key through symlink: {path}")
        raise SystemExit(1)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not force:
        # Exclusive creation: concurrent keygen runs cannot silently replace
        # each other's key without --force.
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            _err(f"Key file already exists: {path} (use --force to overwrite)")
            raise SystemExit(1)
        except OSError as e:
            _err(f"Cannot write key file {path}: {e}")
            raise SystemExit(1)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(secrets.token_bytes(32))
        except Exception:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise
    else:
        # Forced replacement goes through a fully-written private temp file so
        # a failure never truncates the existing key into a partial one.
        import tempfile as _tempfile

        try:
            fd, tmp_name = _tempfile.mkstemp(dir=str(path.parent), prefix=".keygen-", suffix=".tmp")
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(secrets.token_bytes(32))
                os.replace(tmp_name, path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError as e:
            _err(f"Cannot write key file {path}: {e}")
            raise SystemExit(1)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    fingerprint = key_fingerprint(path.read_bytes())
    if _want_json(output_format):
        console.print(_json_output({"ok": True, "key_file": str(path), "fingerprint": fingerprint}))
    else:
        console.print(f"[green]✓[/green] Wrote new vault key: {path} (mode 0600)")
        console.print(f"  fingerprint: {fingerprint}")
        console.print("  Next: add a [[vault]] section to ~/.config/cligoo/config.toml (see docs/VAULT_DESIGN.md).")


if __name__ == "__main__":
    main()
