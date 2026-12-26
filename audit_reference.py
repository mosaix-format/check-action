#!/usr/bin/env python3
"""
audit_reference.py — reference conformance checker for Mosaix Format v2.0 (§10), with a 1.x mode.

Standard library only. Read-only, except that --changed keeps a cache in <vault>/.mosaix/ (below).

Exit codes:
    0 — fully clean: zero errors AND zero warnings
    1 — broken: at least one error E
    2 — acceptable with warnings: zero errors, at least one warning W

CI can distinguish "clean" (0) from "acceptable but noisy" (2) from "broken" (1).
INFO messages are shown with --verbose and do not affect the exit code.

Usage:
    python audit_reference.py <vault_dir> [--json] [--check-rev] [--verbose] [--exclude=path1,path2] [--target=1.3|2.0]
                              [--level=full|lite] [--changed [path ...]]

Target version (§11, GOVERNANCE §5): the checker validates against the version the vault declares
in its meta note (`mosaix: "1.3"`). A vault declaring 1.x is checked with the 1.x rules and keeps
its 1.x verdict and exit code; findings that would be errors or warnings under 2.x are listed as
info I004, and those that would be errors are counted in `would_fail_2_0`. A vault declaring 2.x, or nothing, is checked as 2.0.
--target= overrides the declaration.

--check-rev   also compare `rev` with the hash of the body as §3.1 defines it (body_rev):
              a mismatch is a warning (W008), never an error.
--level=lite  the Lite level (§10.2, 2.2), for a vault on its way to conformance: errors only for
              a note without frontmatter, a missing, invalid or duplicate `id`, unresolved links and
              a missing meta note (E001, E006, E008, E009, E011, E013, E018–E020; the list is read
              from spec.yaml, conformance.levels.lite.errors); `title` comes from the file name when
              absent. Every other error is reported as a warning with its code; the result says
              `profile: lite` and counts them in `demoted`. A vault that declares
              `mosaix_level: lite` in its meta note and targets 2.x is checked at this level without
              the option; `--level=full` checks it at the full level. `--profile=` is a permanent
              alias of `--level=`. The result names the level (`level`) and where it comes from
              (`level_from`: flag, declared or default). A `mosaix_level` that is not applied
              (another value, a 1.x vault, a meta note without `mosaix:`) is notice I010. Full
              conformance stays the target.
Areas and pins (§4.2, §4.3, §5.4, 2.2): when the meta note declares `areas`, every finding in
`findings` carries `areas` (the areas of its note; `root` for the vault and the meta note), the
result gives `note_areas` (path -> areas), and links between areas report notices I007 and I008.
`pins` (<id>@<body hash>) are compared with the recomputed body of the pinned note (W015, W016).
The checker reads files in file-system order, as in 2.1.
--changed     an incremental check (§10.1, 2.2): re-read only the files that changed since the last
              --changed run and reuse, for the others, what that run kept in
              <vault>/.mosaix/check-cache.json (one extract per file: its parsed frontmatter, outgoing
              references, tags, reliability marker, contested-values findings and body hash, keyed
              by the hash of its content). The paths after the option (vault-relative, or under the
              vault, case ignored) are re-read whatever the cache says; a file that is not listed
              is re-read when its size or modification time differ from the cached ones, or when it
              had been modified within 3 seconds of the run that cached it (a write during the read,
              or in the same tick of a coarse file-system clock). Every cross-file finding
              (links, orphans, ids, pins, areas, dossiers) and every vault finding is recomputed
              from all the extracts on every run, in the same file order, so the result is the one
              a full check gives. A changed meta note, another checker version, or a missing or
              unreadable cache runs a full check, which fills the cache. The result gains `cache`
              (mode, reason, files read and reused). `.mosaix/` holds tool state, is never checked
              and gets a `.gitignore` that keeps it out of git. Without --changed the checker
              writes nothing.
--exclude=    comma-separated relative path prefixes to skip (e.g. content exports that are
              payload for a platform, not notes). Excluded files still resolve links.

Conformance messages are loaded from spec.yaml (same directory as this script) when
available; if spec.yaml is missing the checker falls back to built-in messages.

Canonical vocabulary is English (§3.1). Italian names used by pre-1.1 vaults are accepted
as default aliases (KEY_ALIASES, ITEM_ALIASES, VALUE_ALIASES) and reported by their
canonical name.

`id` (10th CORE key): required and unique from v2.0 (E018, E019, E020). In 1.x mode a missing or
invalid ULID is a warning (W003, W004), as in 1.x.
`links` entries that are valid ULIDs are resolved id-first (against other notes' `id` fields);
plain strings fall back to filename resolution as before.

© 2026 Andrea Fiorino — CC BY-SA 4.0 (same licence as the specification).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

CORE_KEYS = ("title", "updated", "tags", "summary", "keywords", "rev")
ENTITY_TYPES = {"person", "company", "product", "project", "tool", "place", "document", "event"}

# ULID: 26 chars, Crockford Base32, first char 0–7 (48-bit timestamp, no overflow).
# Required on every note (§3.1, 10th CORE key); missing/invalid = warning until v2.0.
ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# §3.4.2 (2.2): `superseded_at` is a date or an ISO 8601 date-time, YYYY-MM-DDTHH:MM[:SS[.fff]][Z or ±HH:MM]
# `T` or a space (the YAML timestamp form) between date and time; T and Z in either case (RFC 3339)
DATE_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})?$")
NOTE_ORIGINS = {"human", "distilled", "observed"}
NOTE_ORIGIN_ALIASES = {"umano": "human", "persona": "human", "distillato": "distilled", "osservato": "observed"}

# Default aliases (§3.1, §3.2, §3.5, §6, §6.1). A vault may declare more in its meta note.
KEY_ALIASES = {
    "titolo": "title", "aggiornato": "updated", "riassunto": "summary", "parole_chiave": "keywords",
    "mcp_entita": "entities", "mcp_relazioni": "relations", "mcp_collegamenti": "links", "mcp_rev": "rev",
    "mcp_frammenti": "fragments", "mcp_pool": "pool", "mcp_layout": "layout",
    "tipo": "type", "stato": "status",
    # optional CORE keys (§3.1, 1.2): listed as default aliases in the spec since 1.2, added here in 1.3.1
    "domanda": "question", "origine": "origin", "data_fatto": "as_of",
    # §6.1 dossiers, top level
    "membri": "members", "aggiunte": "added", "esclusioni": "excluded", "link_esterni": "external_links",
}
# §6.1 dossiers: keys inside the `dossier` map, its `criterion` and its `filters`; values of `origin`
DOSSIER_ALIASES = {"tipo": "kind", "criterio": "criterion", "descrizione": "description", "filtri": "filters",
                   "origine": "basis", "origin": "basis", "base": "basis", "cartelle": "folders", "tipi": "types", "entita": "entities",
                   "documenti": "documents"}
DOSSIER_BASES = {"document", "model", "owner"}
DOSSIER_DEPRECATED = {"origin", "origine"}   # 2.0: renamed `basis` (W012)
DOSSIER_BASIS_ALIASES = {"documento": "document", "catalogo": "document", "modello": "model",
                          "proprietario": "owner", "titolare": "owner"}
ITEM_ALIASES = {"nome": "name", "tipo": "type", "da": "from", "a": "to"}
VALUE_ALIASES = {
    # entity types
    "persona": "person", "azienda": "company", "prodotto": "product", "progetto": "project",
    "strumento": "tool", "luogo": "place", "documento": "document", "evento": "event",
    # note types
    "sintesi": "synthesis",
    # status
    "ok": "sourced", "confermare": "to-confirm", "superato": "superseded",
}

EXCLUDED_DIRS = {".mosaix", "_inbox", "_private", ".obsidian", ".git", "node_modules", ".trash", "__pycache__", ".vault-ingest"}
# Tool state (the query index, the server's journal, the check cache): never a note, never a link target.
STATE_DIR = ".mosaix"
CHECK_CACHE = "check-cache.json"
META_NAMES = {"conventions", "metodo e convenzioni", "claude", "readme", "taxonomy", "tag index", "tassonomia", "indice tag"}
META_DIRS = {"_meta", "99-meta", "meta"}
LEDGER_NAMES = {"open questions", "assunzioni da confermare", "domande aperte"}
MOC_NAMES = {"home", "00-index", "index", "00-indice", "indice"}
RELIABILITY_MARKERS = ("✅", "⚠️", "🟢", "🟡", "❌", "status:", "sourced", "to-confirm", "da fonte", "da confermare", "affidabilita", "affidabilità")

# R7, §3.4.2. A note is superseded when its status says so (`superseded`, or the alias `superato`), or
# when its name is that of the copy a writer keeps of the previous version: `<stem>_superseded`, then
# `<stem>_superseded_1`, `<stem>_superseded_2`… (a marker in the text since 2.2). Such a copy needs no
# incoming link and is left out of queries; the id uniqueness check (E020) looks at the status only.
# One definition of each: the library, the query engine and the MCP server import them.
SUPERSEDED_NAME = re.compile(r"_superseded(?:_(\d+))?$", re.IGNORECASE)


def superseded_by_status(fm: dict | None) -> bool:
    """True when the status says the note is superseded (R7), aliases included."""
    status = str((fm or {}).get("status", "") or "").strip().lower()
    return VALUE_ALIASES.get(status, status) == "superseded"


def is_superseded(stem: str, fm: dict | None) -> bool:
    """True when the note is a superseded version (R7): by status, or by the name of a writer's copy."""
    return superseded_by_status(fm) or SUPERSEDED_NAME.search(stem) is not None


def body_rev(body: str) -> str:
    """The `rev` of a body (§3.1): line endings made LF (CRLF and CR become LF), leading and trailing
    whitespace removed, encoded as UTF-8; the first 12 hex characters of its SHA-256. The body is
    everything after the line that closes the frontmatter. Reading a file in text mode already makes
    the line endings LF; a body passed as a string may still carry CR."""
    text = body.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:12]


def superseded_seq(stem: str) -> int | None:
    """The position of a writer's copy in its chain: `_superseded` is 1, `_superseded_N` is N+1.
    None for a name that is not a copy (the current version, or a note superseded by status only)."""
    m = SUPERSEDED_NAME.search(stem)
    if m is None:
        return None
    return int(m.group(1)) + 1 if m.group(1) else 1


WIKILINK = re.compile(r"(?<!!)\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]")
EMBED = re.compile(r"!\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]")
BODY_TAG = re.compile(r"(?<![\w/&])#((?![0-9A-Fa-f]{3,8}\b)[A-Za-z][A-Za-z0-9_/\-]*)")


# ---------- conformance messages ----------
# Hardcoded fallback messages (used when spec.yaml is missing or unreadable).
# Templates use {placeholder} syntax compatible with str.format().

_FALLBACK_E: dict[str, str] = {
    "E001": "{rel}: no frontmatter",
    "E002": "{rel}: missing `{key}`",
    "E003": "{rel}: summary length {len} (120–240)",
    "E004": "{rel}: keywords count {count} (6–8)",
    "E005": "{rel}: entity type `{type}` not allowed",
    "E006": "{rel}: broken link [[{target}]]",
    "E007": "{rel}: orphan (no incoming link)",
    "E008": "{rel}: links id `{ulid}` does not resolve to any note",
    "E009": "{rel}: links target `{target}` does not exist",
    "E010": "{rel}: document with {count} fragments (≥2)",
    "E011": "{rel}: fragment `{fragment}` does not exist",
    "E012": "vault: no MOC note (type: moc, or Home/00-Index)",
    "E013": "vault: no meta note (§5.4)",
    "E014": "vault: no open-questions ledger (§5.3)",
    "E015": "vault: entities coverage {n}/{total} = {pct} (<80%)",
    "E016": "{rel}: dossier without `{key}` (§6.1)",
    "E017": "{rel}: dossier lists excluded note `{note}` in fragments or links (§6.1)",
    "E018": "{rel}: missing `id` (required in 2.0; generate a ULID)",
    "E019": "{rel}: invalid `id` `{value}` (not a ULID)",
    "E020": "{rel}: duplicate `id` {value}, also on {other}",
    "E021": "{rel}: question does not end with `?`",
    "E022": "{rel}: origin `{value}` not one of human, distilled, observed",
    "E023": "{rel}: as_of `{value}` is not a date YYYY-MM-DD",
    "E024": "{rel}: relation type `{type}` not in the declared vocabulary",
}

_FALLBACK_W: dict[str, str] = {
    "W002": "{rel}: relation type `{type}` not in relation_types",
    "W003": "{rel}: missing `id` (required from v2.0; generate a ULID)",
    "W004": "{rel}: `id` is not a valid ULID: `{value}`",
    "W006": "meta note declares no tags: taxonomy check skipped",
    "W008": "{rel}: rev may be stale (hint only)",
    "W009": "{rel}: entity type `{type}` not in base set nor declared in meta note",
    "W010": "{rel}: dossier fragments differ from members + added - excluded (stale dossier)",
    "W011": "{rel}: dossier basis `{value}` not one of document, model, owner",
    "W012": "{rel}: dossier key `origin` is deprecated, write `basis`",
    "W013": "{rel}: values_by_source is not a map of attribute to two or more {{source: value}} (§3.4.1)",
    "W014": "{rel}: updated `{value}` is not a date YYYY-MM-DD",
    "W015": "{rel}: pin {pin} is stale: the pinned note changed (body now {current})",
    "W016": "{rel}: pin `{pin}` is not <ULID>@<12 hex> or resolves to no note",
    "W017": "meta note: area `{area}` cannot be used: {problem}",
    "W018": "{rel}: {key} `{value}` does not resolve to another note (§3.4.2)",
    "W019": "{rel}: superseded_at `{value}` is not a date or a date-time (§3.4.2)",
}

_FALLBACK_I: dict[str, str] = {
    "I001": "{rel}: {count} entities (>12); is this one question? (R1)",
    "I002": "{rel}: no reliability marker",
    "I003": "{rel}: tag #{tag} not declared in meta note",
    "I004": "{rel}: {new} under 2.x — {detail}",
    "I005": "{rel}: values_by_source attribute `{attr}` not shown as differs in the values section (§3.4.1)",
    "I006": "{rel}: values section comes after other content; a reader that cuts the note can miss it (§3.4.1)",
    "I007": "{rel}: links {target} in another area, which is superseded{by}",
    "I008": "{rel}: sourced note links {target} in another area, which is to-confirm",
    "I009": "meta note: maintainers entry {name} names area `{area}`, not declared in areas",
    "I010": "vault: mosaix_level `{value}` not applied ({reason}); checked at the {level} level",
}


def _parse_conformance(path: Path) -> tuple[dict[str, dict], dict[str, dict], dict[str, dict]]:
    """
    Parse conformance.errors, conformance.warnings and conformance.info from spec.yaml.

    Stdlib-only parser: handles the flat-list structure (list of dicts with scalar
    fields) without any external YAML library. Returns (errors_dict, warnings_dict, info_dict)
    each keyed by id (e.g. "E001", "W002", "I001"). Only extracts id, slug, message, severity, rule;
    skips multi-line block scalars (description:, etc.) and all other fields.
    """
    errors_out: dict[str, dict] = {}
    warnings_out: dict[str, dict] = {}
    info_out: dict[str, dict] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}, {}, {}

    in_conformance = False
    current_section: str | None = None  # "errors" or "warnings"
    current_item: dict | None = None
    in_block_scalar = False
    block_scalar_indent = 0
    _WANTED = frozenset(("id", "slug", "message", "severity", "rule"))

    for raw_line in text.splitlines():
        indent = len(raw_line) - len(raw_line.lstrip())
        stripped = raw_line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        if not in_conformance:
            if stripped == "conformance:":
                in_conformance = True
            continue

        # A top-level (indent=0) key means we've left the conformance section.
        if indent == 0:
            break

        if in_block_scalar:
            # Block scalar content is indented deeper than its key.
            # When we find a line at the same or lower indent, the scalar ended.
            if indent <= block_scalar_indent:
                in_block_scalar = False
                # Fall through to process this line as a regular field.
            else:
                continue

        # Sub-section headers: "  errors:" or "  warnings:" or "  info:" at indent 2
        if indent == 2 and stripped in ("errors:", "warnings:", "info:"):
            current_section = stripped[:-1]  # "errors" → "errors", "warnings" → "warnings", "info" → "info"
            current_item = None
            continue
        if indent == 2:  # another block of conformance (levels:): not a list of codes
            current_section = None
            current_item = None
            continue

        if current_section is None:
            continue

        # New list item: "    - id: Exxx" at indent 4
        if indent == 4 and stripped.startswith("- id:"):
            item_id = stripped[5:].strip()
            current_item = {"id": item_id}
            if current_section == "errors":
                target = errors_out
            elif current_section == "warnings":
                target = warnings_out
            else:
                target = info_out
            target[item_id] = current_item
            continue

        if current_item is None:
            continue

        # Item fields at indent 6: "      key: value"
        if indent == 6 and ":" in stripped:
            k, _, v = stripped.partition(":")
            k = k.strip()
            v = v.strip()
            if v in (">", "|"):
                # Block scalar — skip content lines until indent returns to 6 or less.
                in_block_scalar = True
                block_scalar_indent = indent
                continue
            if not v:
                continue
            # Strip surrounding double or single quotes from YAML quoted scalars.
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            if k in _WANTED:
                current_item[k] = v

    return errors_out, warnings_out, info_out


def _load_messages() -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """
    Load message templates from spec.yaml if available.
    Returns (errors_dict, warnings_dict, info_dict) keyed by id, values are format strings.
    Falls back to _FALLBACK_E / _FALLBACK_W / _FALLBACK_I with a stderr notice when spec.yaml
    is missing, so the checker works standalone without spec.yaml.
    """
    spec_path = Path(__file__).parent / "spec.yaml"
    if spec_path.exists():
        try:
            raw_e, raw_w, raw_i = _parse_conformance(spec_path)
            if raw_e and raw_w:
                return (
                    {eid: d["message"] for eid, d in raw_e.items() if "message" in d},
                    {wid: d["message"] for wid, d in raw_w.items() if "message" in d},
                    {iid: d["message"] for iid, d in raw_i.items() if "message" in d},
                )
        except Exception:
            pass
    if __name__ == "__main__":
        print("audit_reference: spec.yaml not found or unreadable; using built-in messages", file=sys.stderr)
    return dict(_FALLBACK_E), dict(_FALLBACK_W), dict(_FALLBACK_I)


_SPEC_E, _SPEC_W, _SPEC_I = _load_messages()


class Finding(str):
    """A report line that also knows its code (`.code`) and the note it is about (`.rel`, None for the vault).
    It is a str, so the text report and the JSON lists are unchanged; `findings` in the result carries the codes.
    `.areas` lists the areas of the note (§5.4, 2.2) when the meta note declares `areas`, else None."""
    code: str = ""
    rel: str | None = None
    areas: list | None = None


def _fmt(table: dict, fallback: dict, code: str, kw: dict) -> Finding:
    tpl = table.get(code) or fallback.get(code, code)
    try:
        text = tpl.format(**kw)
    except (KeyError, IndexError):
        text = tpl
    f = Finding(text)
    f.code = code
    f.rel = str(kw["rel"]) if "rel" in kw else None
    return f


def _e(code: str, **kw: object) -> Finding:
    """Format an error message template by code, falling back to the hardcoded string."""
    return _fmt(_SPEC_E, _FALLBACK_E, code, kw)


def _w(code: str, **kw: object) -> Finding:
    """Format a warning message template by code, falling back to the hardcoded string."""
    return _fmt(_SPEC_W, _FALLBACK_W, code, kw)


def _i(code: str, **kw: object) -> Finding:
    """Format an info message template by code, falling back to the hardcoded string."""
    return _fmt(_SPEC_I, _FALLBACK_I, code, kw)


# ---------- minimal YAML subset (enough for the CORE keys) ----------

def _split_flow(inner: str) -> list[str]:
    """Split the inside of a flow list or map on the commas at depth 0, outside quotes."""
    parts, depth, cur, quote = [], 0, "", ""
    for ch in inner:
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'" and (not cur.strip() or cur.rstrip().endswith((":", "[", "{", ","))):
            quote = ch
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
        if ch == "," and depth == 0 and not quote:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


def _scalar(s: str):
    s = s.strip()
    if not s:
        return ""
    if (s[0] == s[-1]) and s[0] in "\"'" and len(s) > 1:
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_scalar(x) for x in _split_flow(inner)]
    if s.startswith("{") and s.endswith("}"):
        d = {}
        for part in _split_flow(s[1:-1]):
            if ":" in part:
                k, v = _key_value(part)
                d[k] = _scalar(v)
        return d
    return s


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _key_value(s: str) -> tuple[str, str]:
    """Split `key: value` of a block mapping line. A quoted key loses its quotes and may hold a colon
    (`"Price (EUR)": ...` gives the key `Price (EUR)`)."""
    s = s.strip()
    if s[:1] in "\"'":
        end = s.find(s[0], 1)
        if end > 0 and s[end + 1:].lstrip().startswith(":"):
            return s[1:end], s[end + 1:].lstrip()[1:].strip()
    k, _, v = s.partition(":")
    return k.strip(), v.strip()


def _flow_depth(s: str) -> int:
    """The bracket depth left open at the end of a flow value (`{` and `[` open, `}` and `]` close),
    outside quotes. 0 when the value is complete."""
    depth, quote, cur = 0, "", ""
    for ch in s:
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'" and (not cur.strip() or cur.rstrip().endswith((":", "[", "{", ","))):
            quote = ch  # a quote opens a scalar only at its start, as in _split_flow (O'Brien is no quote)
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
        cur += ch
    return depth


def _block_map(lines: list[str], i: int, indent: int) -> tuple[dict, int]:
    """A nested block mapping (§6.1 `dossier:` written in block style): the lines indented by `indent` or
    more, from line `i`. Returns the map and the index of the first line after it. A flow value that
    goes on over the next lines (`ops: {folders: [a/],` then `custodians: [...]}`) is joined first."""
    d: dict = {}
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if _indent(line) < indent or ":" not in line or line.lstrip().startswith("- "):
            break
        k, v = _key_value(line)
        if v[:1] in "{[" and _flow_depth(v) > 0:
            j = i + 1
            while j < len(lines) and _flow_depth(v) > 0 and _indent(lines[j]) > _indent(line):
                v += " " + lines[j].strip()
                j += 1
            if _flow_depth(v) == 0:
                d[k] = _scalar(v)
                i = j
                continue
            v = _key_value(line)[1]
        nxt = i + 1
        while nxt < len(lines) and not lines[nxt].strip():
            nxt += 1
        if v == "" and nxt < len(lines) and _indent(lines[nxt]) > _indent(line):
            if lines[nxt].lstrip().startswith("- "):
                items = []
                j = nxt
                while j < len(lines) and lines[j].lstrip().startswith("- ") and _indent(lines[j]) > _indent(line):
                    items.append(_scalar(lines[j].lstrip()[2:]))
                    j += 1
                d[k] = items
                i = j
            else:
                d[k], i = _block_map(lines, nxt, _indent(lines[nxt]))
            continue
        d[k] = _scalar(v)
        i += 1
    return d, i


def parse_frontmatter(text: str):
    """Returns (frontmatter dict or None, body str)."""
    if not text.startswith("---"):
        return None, text
    end = text.find("\n---", 3)
    if end < 0:
        return None, text
    block = text[3:end].strip("\n")
    body = text[end + 4:]
    fm: dict = {}
    key = None
    lines = block.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if not line.startswith((" ", "\t")) and ":" in line:
            key, _, val = line.partition(":")
            key = key.strip()
            val = val.strip()
            nxt = i + 1
            while nxt < len(lines) and not lines[nxt].strip():
                nxt += 1
            if (val == "" and nxt < len(lines) and lines[nxt].startswith((" ", "\t"))
                    and not lines[nxt].lstrip().startswith("- ") and ":" in lines[nxt]):
                fm[key], i = _block_map(lines, nxt, _indent(lines[nxt]))
                continue
            if val == "" or val in ("|", ">"):
                fm[key] = [] if val == "" else ""
            else:
                fm[key] = _scalar(val)
        elif key is not None and line.lstrip().startswith("- "):
            item = line.lstrip()[2:].strip()
            if not isinstance(fm.get(key), list):
                fm[key] = []
            if item.startswith("{"):
                fm[key].append(_scalar(item))
            elif ":" in item and not item.startswith(("\"", "'", "[")):
                # block mapping item: "- name: X" followed by indented "  type: Y"
                d = {}
                k, _, v = item.partition(":")
                d[k.strip()] = _scalar(v)
                j = i + 1
                while j < len(lines) and lines[j].startswith((" ", "\t")) and not lines[j].lstrip().startswith("- ") and ":" in lines[j]:
                    k2, _, v2 = lines[j].strip().partition(":")
                    d[k2.strip()] = _scalar(v2)
                    j += 1
                fm[key].append(d)
                i = j
                continue
            else:
                fm[key].append(_scalar(item))
        elif key is not None and isinstance(fm.get(key), str):
            fm[key] = (fm[key] + " " + line.strip()).strip()
        i += 1
    return fm, body


# ---------- normalisation (aliases → canonical) ----------

def _canon_items(items):
    out = []
    for it in items or []:
        if isinstance(it, dict):
            d = {ITEM_ALIASES.get(k, k): v for k, v in it.items()}
            if "type" in d:
                t = str(d["type"]).lower()
                d["type"] = VALUE_ALIASES.get(t, t)
            out.append(d)
        else:
            out.append(it)
    return out


def normalise(fm: dict, extra_key_aliases: dict | None = None) -> dict:
    """Map aliased keys and values to the canonical vocabulary. Canonical wins if both present."""
    aliases = dict(KEY_ALIASES)
    if extra_key_aliases:
        aliases.update(extra_key_aliases)
    out = {}
    for k, v in fm.items():
        canon = aliases.get(k, k)
        if canon in out and canon != k:
            continue
        out[canon] = v
    for k in ("entities", "relations"):
        if isinstance(out.get(k), list):
            out[k] = _canon_items(out[k])
    for k in ("type", "status"):
        if k in out and isinstance(out[k], str):
            v = out[k].lower()
            out[k] = VALUE_ALIASES.get(v, v)
    if isinstance(out.get("dossier"), dict):
        out["dossier"] = _canon_dossier(out["dossier"])
    return out


def _canon_dossier(d: dict) -> dict:
    """The `dossier` map (§6.1) with its aliased keys and values made canonical, at every level."""
    out = {}
    deprecated = False
    for k, v in d.items():
        canon = DOSSIER_ALIASES.get(k, k)
        if k in DOSSIER_DEPRECATED:
            deprecated = True
        if canon in out and canon != k:
            continue
        out[canon] = _canon_dossier(v) if isinstance(v, dict) else v
    if isinstance(out.get("basis"), str):
        o = out["basis"].lower()
        out["basis"] = DOSSIER_BASIS_ALIASES.get(o, o)
    if deprecated and "basis" in out:
        out["_deprecated_origin"] = True
    return out


# ---------- audit ----------

def target_of(declared) -> str:
    """'1' for a vault declaring any 1.x version, '2' otherwise (2.x or nothing declared)."""
    v = str(declared or "").strip().strip("\"'")
    return "1" if v.startswith("1") else "2"


# §3.4.2 (2.2): the keys that link a superseded note to the note that replaced it and to the version it replaced.
SUPERSEDE_REF_KEYS = ("superseded_by", "supersedes")


def level_value(value) -> str | None:
    """The value of `mosaix_level` (§10.2), trimmed and in lower case; None when absent or empty."""
    if value is None or isinstance(value, (dict, list)):
        return None if not value else str(value)
    s = str(value).strip().lower()
    return s or None


def supersede_ref(value) -> str | None:
    """The reference a `superseded_by` or `supersedes` value holds (§3.4.2), as a string; None when the
    value has no form §3.4.2 allows (a list of names, a map, a number). An unquoted wikilink
    `[[Title]]` is a list holding a list holding the name in YAML: it is read as the same wikilink."""
    if (isinstance(value, list) and len(value) == 1 and isinstance(value[0], list) and len(value[0]) == 1
            and isinstance(value[0][0], str)):
        return "[[" + value[0][0].strip() + "]]"
    if isinstance(value, str):
        return value.strip()
    return None


def resolve_supersede_ref(value, self_stem: str, self_rel: str, all_md: dict, all_rel: set,
                          id_carriers: dict) -> bool:
    """True when a `superseded_by` or `supersedes` value names a note other than the one carrying it
    (§3.4.2). The forms, in order: a wikilink (quoted, or the YAML list form), resolved by file name
    as in §2; a ULID, resolved to another note that carries the `id`; a path from the vault root (a
    value with `/` or ending in `.md`); a file name without extension. The note itself never counts."""
    ref = supersede_ref(value)
    if not ref:
        return False
    if ref.startswith("[[") and ref.endswith("]]"):
        name = ref[2:-2].split("|", 1)[0].split("#", 1)[0].strip().split("/")[-1]
        return name in all_md and name != self_stem
    if ULID_RE.match(ref):
        return any(stem != self_stem for stem in id_carriers.get(ref, ()))
    if "/" in ref or ref.endswith(".md"):
        path = ref[2:] if ref.startswith("./") else ref.lstrip("/")
        path = path if path.endswith(".md") else path + ".md"
        return path in all_rel and path != self_rel
    return ref in all_md and ref != self_stem


def is_date_or_date_time(value) -> bool:
    """`superseded_at` (§3.4.2): a date YYYY-MM-DD or an ISO 8601 date-time. A value a YAML parser
    already read as a date or a timestamp is accepted."""
    if isinstance(value, (_dt.date, _dt.datetime)):
        return True
    v = str(value).strip()
    return bool(DATE_RE.match(v) or DATE_TIME_RE.match(v))


# §3.4.1 (2.2): contested values. `values_by_source` maps an attribute to {source: value}; the body shows the
# same attributes in a level-2 values section. The default names of the section and of its status words are
# kept apart from KEY_ALIASES: they apply to the heading and the status cell only, never to frontmatter keys.
# Aliases a vault declares in the `aliases` map of its meta note apply here too, when they name `Values` or a
# status word.
VALUES_SECTION = "values"
VALUES_SECTION_ALIASES = {"valori": "values", "valori per fonte": "values"}
VALUES_STATUS_WORDS = ("differs", "decided", "agreed", "one source", "same once rounded", "same once normalised")
VALUES_STATUS_ALIASES = {"differiscono": "differs", "deciso": "decided", "concordano": "agreed"}
_H2 = re.compile(r"^##[ \t]+(.*?)[ \t#]*$")
_TABLE_SEP = re.compile(r"^\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$")
_LIST_START = re.compile(r"^(\d+[.)]\s|[-*+>#|]|```|~~~)")


def values_aliases(declared: dict | None) -> tuple[set[str], dict[str, str]]:
    """The names of the values section and the status aliases (§3.4.1), lower case: the defaults, plus the
    aliases the meta note declares whose canonical name is `Values` or a status word."""
    names = {VALUES_SECTION} | set(VALUES_SECTION_ALIASES)
    status = dict(VALUES_STATUS_ALIASES)
    for k, v in (declared or {}).items():
        a, c = str(k).strip().lower(), str(v).strip().lower()
        if c == VALUES_SECTION:
            names.add(a)
        elif c in VALUES_STATUS_WORDS:
            status[a] = c
    return names, status


def values_by_source_ok(value) -> bool:
    """W013 (§3.4.1): a map of attribute → map of two or more sources, each value a string or a number."""
    if not isinstance(value, dict):
        return False
    for by in value.values():
        if not isinstance(by, dict) or len(by) < 2:
            return False
        if any(isinstance(v, (dict, list, tuple, set)) or v is None or isinstance(v, bool) for v in by.values()):
            return False
    return True


def _body_lines(body: str) -> list[tuple[str, bool]]:
    """The lines of a body, each with whether it is inside a fenced code block."""
    out, fence = [], ""
    for line in body.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        st = line.lstrip()
        if fence:
            out.append((line, True))
            if st.startswith(fence):
                fence = ""
            continue
        if st.startswith(("```", "~~~")):
            fence = st[:3]
            out.append((line, True))
            continue
        out.append((line, False))
    return out


def values_section(body: str, names: set[str]) -> tuple[list[str], list[str]] | None:
    """The values section of a body (§3.4.1): the first level-2 heading whose text, trimmed and without
    case, is a name of the section, up to the next level-2 heading. Returns (lines before the heading,
    lines of the section), or None when the body has no values section."""
    lines = _body_lines(body)
    start = None
    for i, (line, fenced) in enumerate(lines):
        m = None if fenced else _H2.match(line)
        if m and m.group(1).strip().lower() in names:
            start = i
            break
    if start is None:
        return None
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if not lines[j][1] and _H2.match(lines[j][0]):
            end = j
            break
    return [x for x, _ in lines[:start]], [x for x, _ in lines[start + 1:end]]


def values_rows(section: list[str]) -> list[list[str]]:
    """The rows of the tables of a values section, as cells: every table line but headers and separators."""
    rows: list[list[str]] = []
    table = [line.strip() for line in section]
    for i, line in enumerate(table):
        if not line.startswith("|") or _TABLE_SEP.match(line):
            continue
        if i + 1 < len(table) and _TABLE_SEP.match(table[i + 1]) and table[i + 1].startswith("|"):
            continue  # header
        inner = line[1:-1] if line.endswith("|") and len(line) > 1 else line[1:]
        rows.append([c.strip() for c in inner.split("|")])
    return rows


def values_status(cell: str, status_aliases: dict[str, str]) -> str:
    """A status cell (§3.4.1) in canonical form: emphasis removed, lower case, aliases resolved."""
    s = cell.replace("**", "").replace("__", "").strip().lower()
    if s in status_aliases:
        return status_aliases[s]
    head, sep, rest = s.partition(":")
    if sep:
        h = head.strip()
        return status_aliases.get(h, h) + ": " + rest.strip()
    return s


def values_section_early(before: list[str]) -> bool:
    """False for I006 (§3.4.1): before the values section the body holds more than one `# ` title line,
    one paragraph (the lead) and one table (the note's fields)."""
    blocks, cur = [], []
    for line in before + [""]:
        if line.strip():
            cur.append(line.strip())
        elif cur:
            blocks.append(cur)
            cur = []
    seen: set[str] = set()
    for b in blocks:
        if len(b) == 1 and b[0].startswith("# "):
            kind = "title"
        elif all(x.startswith("|") for x in b):
            kind = "table"
        elif not any(_LIST_START.match(x) for x in b):
            kind = "lead"
        else:
            return False
        if kind in seen:
            return False
        seen.add(kind)
    return True


def contested_findings(vbs, body: str, names: set[str], status_aliases: dict[str, str]) -> list[tuple[str, dict]]:
    """The §3.4.1 findings of a note that carries `values_by_source`: [("W013", {})] for a malformed key,
    otherwise one ("I005", {"attr": …}) per attribute the values section does not show as `differs`, and
    ("I006", {}) when the values section comes after other content."""
    if not values_by_source_ok(vbs):
        return [("W013", {})]
    out: list[tuple[str, dict]] = []
    sec = values_section(body, names)
    rows = values_rows(sec[1]) if sec else []
    for attr in vbs:
        a = str(attr).strip().lower()
        if not any(r and r[0].replace("**", "").strip().lower() == a and len(r) > 1
                   and values_status(r[-1], status_aliases) == "differs" for r in rows):
            out.append(("I005", {"attr": attr}))
    if sec and not values_section_early(sec[0]):
        out.append(("I006", {}))
    return out


# §4.2 (2.2): pinned references. `pins` lists citations `<id>@<hash>` (§7.2): the ULID of the pinned note and
# the hash of its body when the pin was written, computed as `rev` is (body_rev). A pin is not a link.
PIN_RE = re.compile(r"^([0-7][0-9A-HJKMNP-TV-Z]{25})@([0-9a-f]{12})$")


def pin_list(value) -> list[str]:
    """The entries of `pins` as strings: a list, or one string. Empty entries are left out."""
    items = value if isinstance(value, list) else [value]
    return [x if isinstance(x, str) else json.dumps(x, ensure_ascii=False) if isinstance(x, (dict, list)) else str(x)
            for x in items if x not in (None, "", [], {})]


def pin_findings(pins, id_to_stem: dict, body_of=None, rev_of=None) -> list[tuple[str, dict]]:
    """The §4.2 findings of a note's `pins`: ("W016", {"pin"}) for a pin that is not <ULID>@<12 hex> or whose
    id resolves to no note; ("W015", {"pin", "current"}) when the hash differs from the hash of the body of the
    note the id resolves to (the version that is not superseded), recomputed from the body, never the stored rev.
    `body_of(stem)` gives the body of a note; `rev_of(stem)`, its body hash already computed (body_rev)."""
    out: list[tuple[str, dict]] = []
    for pin in pin_list(pins):
        p = pin.strip()
        m = PIN_RE.match(p)
        if not m or m.group(1) not in id_to_stem:
            out.append(("W016", {"pin": p}))
            continue
        stem = id_to_stem[m.group(1)]
        current = rev_of(stem) if rev_of is not None else body_rev(body_of(stem))
        if current != m.group(2):
            out.append(("W015", {"pin": p, "current": current}))
    return out


# §5.4 (2.2): areas and custodians. `areas` maps an area name to {folders, dossiers, custodians}; `root` is
# reserved and covers every note that no other area covers. A vault that declares no `areas` has one area.
ROOT_AREA = "root"
CUSTODIAN_KINDS = ("person", "agent")


def _as_list(value) -> list:
    if value in (None, "", [], {}):
        return []
    return value if isinstance(value, list) else [value]


def area_folder(value) -> str | None:
    """A folder of an area, relative to the vault root, as a path prefix ending in `/`; None when empty."""
    f = str(value).strip().replace("\\", "/")
    while f.startswith("./"):
        f = f[2:]
    f = f.strip("/")
    return f + "/" if f else None


def read_areas(meta_decl: dict, resolve_dossier) -> tuple[dict | None, list[dict], list[dict]]:
    """The areas the meta note declares (§5.4): (areas, problems, unknown_maintainers), or (None, [], []) when it
    declares none. `areas` maps each usable area to {"folders": [...], "dossiers": [stems], "custodians": [...]};
    the root area is always present. `resolve_dossier(ref)` gives (stem, is_dossier) or (None, False).
    `problems` are W017 ({"area", "problem"}); `unknown_maintainers` are I009 ({"name", "area"})."""
    decl = meta_decl.get("areas")
    if decl in (None, "", [], {}):
        return None, [], []
    problems: list[dict] = []
    areas: dict[str, dict] = {}
    if not isinstance(decl, dict):
        return ({ROOT_AREA: {"folders": [], "dossiers": [], "custodians": []}},
                [{"area": "areas", "problem": "not a map from area name to area"}], [])
    for name, spec in decl.items():
        name = str(name).strip()
        spec = spec if isinstance(spec, dict) else {}
        raw_folders, raw_dossiers = _as_list(spec.get("folders")), _as_list(spec.get("dossiers"))
        area = {"folders": [], "dossiers": [], "custodians": []}
        usable = True
        if name == ROOT_AREA:
            if raw_folders or raw_dossiers:
                problems.append({"area": name, "problem": "root takes no folders or dossiers"})
        else:
            area["folders"] = [f for f in (area_folder(x) for x in raw_folders) if f]
            for ref in raw_dossiers:
                r = str(ref).strip()
                stem, ok = resolve_dossier(r)
                if ok:
                    area["dossiers"].append(stem)
                else:
                    problems.append({"area": name, "problem": f"dossier {r} is not a dossier note"})
            if not raw_folders and not raw_dossiers:
                problems.append({"area": name, "problem": "declares neither folders nor dossiers"})
                usable = False
        for c in _as_list(spec.get("custodians")):
            if not isinstance(c, dict):
                problems.append({"area": name, "problem": f"custodian {c} is not a map {{name, kind}}"})
                continue
            if not str(c.get("name") or "").strip():
                problems.append({"area": name, "problem": "custodian without name"})
                continue
            kind = str(c.get("kind") or "person").strip().lower()
            if kind not in CUSTODIAN_KINDS:
                problems.append({"area": name, "problem": f"kind {c.get('kind')} is not person or agent"})
                continue
            area["custodians"].append({"name": str(c["name"]).strip(), "kind": kind,
                                       "escalate_to": str(c.get("escalate_to") or "").strip() or None})
        if usable:
            areas[name] = area
    areas.setdefault(ROOT_AREA, {"folders": [], "dossiers": [], "custodians": []})
    unknown: list[dict] = []
    for m in _as_list(meta_decl.get("maintainers")):
        if not isinstance(m, dict) or not str(m.get("area") or "").strip():
            continue
        a, who = str(m["area"]).strip(), str(m.get("name") or "").strip()
        if a in areas:
            if who and all(c["name"] != who for c in areas[a]["custodians"]):
                areas[a]["custodians"].append({"name": who, "kind": "person", "escalate_to": None})
        elif a not in decl:  # an area that is declared but cannot be used already has its W017
            unknown.append({"name": who or "(no name)", "area": a})
    return areas, problems, unknown


def note_areas(rel: str, stem: str, areas: dict, dossier_cover: dict[str, set[str]]) -> list[str]:
    """The areas that cover a note (§5.4): the folder areas with the longest folder that starts its path, plus
    every dossier area whose dossier note or `fragments` name it; the root area when no other area covers it."""
    best, folder_areas = 0, []
    for name, a in areas.items():
        for f in a["folders"]:
            if rel.startswith(f):
                if len(f) > best:
                    best, folder_areas = len(f), [name]
                elif len(f) == best and name not in folder_areas:
                    folder_areas.append(name)
    out = list(folder_areas)
    for name, a in areas.items():
        if name not in out and any(stem in dossier_cover.get(d, ()) for d in a["dossiers"]):
            out.append(name)
    return out or [ROOT_AREA]


def reliability_key(meta_decl: dict, key_aliases: dict) -> str | None:
    """The frontmatter key of the reliability convention (§3.2): `reliability.key`, by default `status`, as
    canonical key; None when the meta note declares a convention by tags or inline symbols, which the
    reference checker does not map (§4.3: no trust notice)."""
    decl = meta_decl.get("reliability")
    if isinstance(decl, str) and decl.strip():
        return None if decl.strip().lower() in ("tags", "tag", "symbols", "inline", "inline symbols") else "status"
    if isinstance(decl, dict):
        if str(decl.get("key") or "").strip():
            k = str(decl["key"]).strip()
            return key_aliases.get(k, KEY_ALIASES.get(k, k))
        conv = str(decl.get("convention") or "").strip().lower()
        if conv in ("tags", "tag", "symbols", "inline", "inline symbols") or "tags" in decl or "symbols" in decl:
            return None
    return "status"


def reliability_of(fm: dict | None, key: str | None) -> str:
    """The Axis A value of a note under the vault's key convention, canonical (§3.2 aliases); '' when absent."""
    if not fm or not key:
        return ""
    v = fm.get(key)
    if not isinstance(v, str):
        return ""
    v = v.strip().lower()
    return VALUE_ALIASES.get(v, v)


# The Lite level (§10.2; --level=lite, shipped in 2.1.x as --profile=lite under #33): the errors that stay
# errors; every other error becomes a warning. spec.yaml holds the list (conformance.levels.lite.errors);
# the built-in set is the fallback.
PROFILES = ("full", "lite")
_LITE_ERRORS_FALLBACK = frozenset({"E001", "E006", "E008", "E009", "E011", "E013", "E018", "E019", "E020"})


def _load_lite_errors() -> frozenset:
    """conformance.levels.lite.errors from spec.yaml (a flow list of E codes), else the built-in set."""
    try:
        lines = (Path(__file__).parent / "spec.yaml").read_text(encoding="utf-8").splitlines()
    except OSError:
        return _LITE_ERRORS_FALLBACK
    path: list[tuple[int, str]] = []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"([A-Za-z_][\w-]*):\s*(.*)$", s)
        if not m:
            continue
        ind = len(raw) - len(raw.lstrip())
        while path and path[-1][0] >= ind:
            path.pop()
        path.append((ind, m.group(1)))
        if [k for _, k in path] == ["conformance", "levels", "lite", "errors"]:
            v = m.group(2).split("#")[0].strip()
            if v.startswith("[") and v.endswith("]"):
                codes = frozenset(x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip())
                if codes and all(re.fullmatch(r"E\d{3}", c) for c in codes):
                    return codes
            break
    return _LITE_ERRORS_FALLBACK


LITE_ERRORS = _load_lite_errors()


def _lite_keeps(f) -> bool:
    return getattr(f, "code", "") in LITE_ERRORS


def apply_profile(r: dict, profile: str = "full") -> dict:
    """The audit result under a checker profile. `full` changes nothing; `lite` moves the errors
    it does not keep to the warnings, with their codes, and lists them in `demoted`."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}: use one of {', '.join(PROFILES)}")
    if profile == "full":
        return r
    kept = [e for e in r["errors"] if _lite_keeps(e)]
    demoted = [e for e in r["errors"] if not _lite_keeps(e)]
    out = dict(r)
    out.update({"profile": profile, "errors": kept, "warnings": demoted + r["warnings"],
                "demoted": len(demoted), "conformant": not kept})
    out["findings"] = _findings(out["errors"], out["warnings"], out["info"])
    return out


def _finding(m, sev: str) -> dict:
    d = {"code": getattr(m, "code", "") or None, "severity": sev, "path": getattr(m, "rel", None), "message": str(m)}
    if getattr(m, "areas", None) is not None:  # only when the meta note declares areas (§5.4, 2.2)
        d["areas"] = list(m.areas)
    return d


def _findings(errors: list, warnings: list, info: list) -> list[dict]:
    return [_finding(m, sev) for sev, lst in (("error", errors), ("warning", warnings), ("info", info)) for m in lst]


def declared_entity_types(meta_decl: dict) -> set[str]:
    """The entity types a vault accepts, lower case: the base set, `entity_types` and
    `entity_registry` (names and aliases) of its meta note (§5.4)."""
    types = set(ENTITY_TYPES) | {str(t).lower() for t in (meta_decl.get("entity_types") or [])}
    registry = meta_decl.get("entity_registry")
    if isinstance(registry, dict):
        for canonical, cfg in registry.items():
            types.add(str(canonical).lower())
            if isinstance(cfg, dict):
                types |= {str(a).lower() for a in (cfg.get("aliases") or [])}
    return types


def resolve_level(r: dict, level: str | None) -> tuple[str, str, Finding | None]:
    """The level a vault is checked at (§10.2): (level, level_from, notice I010 or None). `level` is the
    option (--level=, alias --profile=), None when not given. Order: the option, the declaration
    (`mosaix_level: lite` in the meta note that carries `mosaix:`, in 2.x mode only), `full`."""
    value = r.get("mosaix_level")
    reason = None
    if value is None:
        pass
    elif r.get("mosaix_level_without_version"):
        reason = "the meta note that carries it has no `mosaix:`"
    elif value != "lite":
        reason = "`lite` is the only level a vault can declare"
    elif r.get("target") != "2.0":
        reason = (f"the vault declares mosaix {r.get('mosaix')}: a declared level applies only to a vault "
                  "that declares 2.x")
    # a declaration that cannot apply is reported even when the option sets the level (§10.2)
    if level is not None:
        chosen, source = level, "flag"
    elif value is not None and reason is None:
        return "lite", "declared", None
    else:
        chosen, source = "full", "default"
    if reason is None:
        return chosen, source, None
    # where the level used comes from, so the notice reads right when --level sets it
    # added here, not in the template, so a checker and a spec.yaml of different versions still agree
    f = _i("I010", value=value, reason=reason, level=chosen)
    out = Finding(f + (" set by --level" if source == "flag" else ", the default"))
    out.code, out.rel = f.code, f.rel
    return chosen, source, out


def audit(vault: Path, check_rev: bool = False, exclude: tuple[str, ...] = (), target: str | None = None,
          profile: str | None = None, changed=None):
    """The audit result at a level (§10.2). `profile` ("full", "lite") is the level asked for, as
    --level= (alias --profile=) on the command line; None checks the vault at the level it declares.
    `changed` (a list of paths, possibly empty) makes the check incremental (§10.1), as --changed:
    the findings are those of a full check, and the result gains `cache`. None: a full check that
    writes nothing."""
    if profile is not None and profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}: use one of {', '.join(PROFILES)}")
    r = _audit(vault, check_rev=check_rev, exclude=exclude, target=target, changed=changed)
    level, level_from, notice = resolve_level(r, profile)
    if notice is not None:
        if r.get("note_areas") is not None:
            notice.areas = [ROOT_AREA]  # a finding about the vault belongs to the root area (§5.4)
        r["info"].append(notice)
        r["findings"] = _findings(r["errors"], r["warnings"], r["info"])
    full_errors = len(r["errors"])
    out = dict(apply_profile(r, level))
    out.pop("mosaix_level_without_version", None)
    out.update({"level": level, "level_from": level_from, "errors_at_full_level": full_errors})
    if "cache" in out:  # last, after the fields of a full check
        out["cache"] = out.pop("cache")
    return out


# ---------- incremental check (§10.1, 2.2): --changed and <vault>/.mosaix/check-cache.json ----------

_CACHE_FORMAT = 1
# A file modified this close to the moment it was read (ns) is read again on the next run, whatever
# its size and time say: on a file system with coarse timestamps (FAT/exFAT 2 s, some network
# shares) an edit in the same tick keeps both, so its cached stat cannot vouch for its content.
_RACY_NS = 3_000_000_000
_CHECKER_VERSION: list[str] = []


def checker_version() -> str:
    """The hash of this checker's source: a cache written by another version is not reused."""
    if not _CHECKER_VERSION:
        try:
            _CHECKER_VERSION.append(hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:16])
        except OSError:
            _CHECKER_VERSION.append("unknown")
    return _CHECKER_VERSION[0]


def changed_rels(vault: Path, paths) -> set[str]:
    """The vault-relative paths (with /, case-folded) of the files given to --changed: a path under
    the vault, absolute or relative to the working folder, or a path relative to the vault root.
    A relative path is taken both ways: listing a file that did not change only re-reads it, so every
    reading is kept, and case is ignored (a case-insensitive file system names the file either way)."""
    root = vault.resolve()
    out: set[str] = set()
    for raw in paths or ():
        s = str(raw).strip()
        if not s:
            continue
        p = Path(s)
        for cand in ((p,) if p.is_absolute() else (Path.cwd() / p, root / p)):
            try:
                out.add(cand.resolve().relative_to(root).as_posix().casefold())
            except (ValueError, OSError):
                pass
        s = s.replace("\\", "/")
        while s.startswith("./"):
            s = s[2:]
        out.add(s.casefold())
    return out


def note_extract(text: str, stem: str, rel_parts: tuple, extra_aliases: dict, values_names: set[str],
                 values_status_aliases: dict[str, str]) -> dict:
    """What the check reads from one file (§10.1): every finding of the vault is computed from these
    extracts, so a cached extract gives the findings a re-read gives. It depends only on the file's
    text and on the meta note (its aliases), which key the cache."""
    fm, body = parse_frontmatter(text)
    if fm is not None:
        fm = normalise(fm, extra_aliases)
    is_meta = stem.lower() in META_NAMES or any(part.lower() in META_DIRS for part in rel_parts[:-1])
    x: dict = {"fm": fm, "is_meta": is_meta, "wikilinks": WIKILINK.findall(body),
               "embeds": EMBED.findall(body), "body_rev": body_rev(body)}
    if is_meta:  # the meta note declares tags and keys in its body too (§5.4)
        x["meta_tags"] = sorted(set(BODY_TAG.findall(body)) | set(re.findall(r"`#([A-Za-z0-9_/\-]+)`", body)))
        x["meta_keys"] = sorted(set(re.findall(r"`([a-z_]+)`", body)))
    if fm is not None:
        low = stem.lower()
        x["body_tags"] = sorted(set(BODY_TAG.findall(body)))
        x["marker"] = any(m in text_for_markers(fm, body) for m in RELIABILITY_MARKERS)
        vbs = fm.get("values_by_source")
        x["contested"] = ([list(f) for f in contested_findings(vbs, body, values_names, values_status_aliases)]
                          if (vbs not in (None, "", [], {}) and not is_meta and low not in LEDGER_NAMES
                              and not is_superseded(stem, fm)) else [])
    return x


class CheckCache:
    """The per-file extracts an incremental check reuses (§10.1), in <vault>/.mosaix/check-cache.json,
    keyed by the checker version and the meta note; each entry by the hash of the file's content."""

    def __init__(self, vault: Path, meta_key: str, changed: set[str]) -> None:
        self.path = vault / STATE_DIR / CHECK_CACHE
        self.changed = changed
        self.meta_key = meta_key
        self.old: dict = {}
        self.new: dict = {}
        self.read = self.reused = 0
        self.reason: str | None = None
        self.started_ns = time.time_ns()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.reason = "no cache yet"
        except (OSError, ValueError):
            self.reason = "the cache cannot be read"
        else:
            if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
                self.reason = "the cache cannot be read"
            elif (data.get("format") != _CACHE_FORMAT or data.get("checker") != checker_version()
                  or checker_version() == "unknown"):
                self.reason = "another checker version wrote the cache"
            elif data.get("meta") != meta_key:
                self.reason = "the meta note changed"
            else:
                self.old = data["files"]

    @staticmethod
    def stat(p: Path) -> list[int]:
        st = p.stat()
        return [st.st_size, st.st_mtime_ns]

    def reuse(self, p: Path, rel: str) -> dict | None:
        """The cached extract of a file not listed in --changed whose size and modification time are
        the cached ones; None when the file must be read. An entry without a stat (a file modified
        while or just before it was read) is never reused this way."""
        e = self.old.get(rel)
        if (not isinstance(e, dict) or rel.casefold() in self.changed or e.get("stat") is None
                or e.get("stat") != self.stat(p)):
            return None
        self.new[rel] = e
        self.reused += 1
        return e.get("x")

    def extract(self, p: Path, rel: str, text: str, make, before: list[int] | None) -> dict:
        """The extract of a file just read: the cached one when its content hash is unchanged, else `make()`.
        A new extract goes through JSON, so it is read exactly as a cached one is. `before` is the
        file's stat taken before it was read: the entry keeps it only when the file has the same
        stat after the read and was not modified within _RACY_NS of it, so a write during or just
        after the read is seen by the next run."""
        sha = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
        self.read += 1
        e = self.old.get(rel)
        x = e.get("x") if isinstance(e, dict) and e.get("sha") == sha else None
        if x is None:
            x = json.loads(json.dumps(make(), ensure_ascii=False))
        try:
            after = self.stat(p)
        except OSError:
            after = None
        keep = (before is not None and after == before
                and before[1] < self.started_ns - _RACY_NS)
        self.new[rel] = {"stat": before if keep else None, "sha": sha, "x": x}
        return x

    def save(self) -> bool:
        """Write the cache, with a .gitignore that keeps .mosaix/ out of git. False when it cannot be written."""
        try:
            d = self.path.parent
            d.mkdir(parents=True, exist_ok=True)
            gi = d / ".gitignore"
            if not gi.exists():
                gi.write_text("# Mosaix tool state and caches (index, journal, check cache)\n*\n", encoding="utf-8")
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps({"format": _CACHE_FORMAT, "checker": checker_version(), "meta": self.meta_key,
                                       "files": self.new}, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.path)
            return True
        except OSError:
            return False

    def report(self, written: bool) -> dict:
        return {"file": f"{STATE_DIR}/{CHECK_CACHE}", "mode": "full" if self.reason else "incremental",
                "reason": self.reason, "read": self.read, "reused": self.reused, "written": written}


def _audit(vault: Path, check_rev: bool = False, exclude: tuple[str, ...] = (), target: str | None = None,
           changed=None):
    errors: list[str] = []
    warnings: list[str] = []
    info: list[str] = []
    would_fail = 0  # 1.x mode: findings that are errors under 2.0
    notes: dict[str, dict] = {}       # basename -> info
    all_md: dict[str, Path] = {}      # basename -> path (includes excluded dirs, for link resolution)
    all_rel: set[str] = set()         # vault-relative paths of every .md file (§3.4.2 path references)

    files = []
    for p in vault.rglob("*.md"):
        rel_parts = p.relative_to(vault).parts
        rel = "/".join(rel_parts)
        if STATE_DIR in rel_parts[:-1]:  # tool state, never a note nor a link target
            continue
        all_md.setdefault(p.stem, p)
        all_rel.add(rel)
        if any(part in EXCLUDED_DIRS for part in rel_parts[:-1]):
            continue
        if any(rel.startswith(x) for x in exclude):
            continue
        files.append((p, rel_parts, rel))

    # first pass: find the meta note and read its declarations (§5.4)
    meta_decl: dict = {}
    meta_rel = "meta note"  # the path of the meta note that carries `mosaix:` (the subject of W017, I009)
    meta_key = "none"   # the meta note, for the cache of --changed: a change to it runs a full check (§10.1)
    stray_level = None  # a mosaix_level in a meta note without `mosaix:` (§10.2: I010, not applied)
    for p, rel_parts, rel in files:
        is_meta = p.stem.lower() in META_NAMES or any(part.lower() in META_DIRS for part in rel_parts[:-1])
        if not is_meta:
            continue
        meta_text = p.read_text(encoding="utf-8", errors="replace")
        fm, _ = parse_frontmatter(meta_text)
        if fm and "mosaix" in fm:
            meta_decl, meta_rel = fm, rel
            meta_key = hashlib.sha256((rel + "\n" + meta_text).encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
            break
        if fm and stray_level is None and level_value(fm.get("mosaix_level")) is not None:
            stray_level = level_value(fm.get("mosaix_level"))
    declared = str(meta_decl.get("mosaix", "")).strip() or None
    declared_level = level_value(meta_decl.get("mosaix_level"))
    if declared_level is None and stray_level is not None:
        declared_level, level_without_version = stray_level, True
    else:
        level_without_version = False
    mode = target_of(target if target else declared)
    v2 = mode == "2"

    def new_in_2(code: str, rel: str, detail: str, is_error: bool = True) -> None:
        """A check that 2.x added: reported as-is in 2.x mode, as info I004 in 1.x mode."""
        nonlocal would_fail
        msg = _e(code, rel=rel, **kw_of[code]) if code.startswith("E") else _w(code, rel=rel, **kw_of[code])
        if v2:
            (errors if code.startswith("E") else warnings).append(msg)
        else:
            info.append(_i("I004", rel=rel, new=code, detail=msg.split(": ", 1)[-1]))
            if is_error:
                would_fail += 1

    kw_of: dict[str, dict] = {}
    extra_aliases = meta_decl.get("aliases") if isinstance(meta_decl.get("aliases"), dict) else {}
    values_names, values_status_aliases = values_aliases(extra_aliases)
    entity_types = declared_entity_types(meta_decl)
    payload = tuple(str(x) for x in (meta_decl.get("payload") or []))
    relation_types = {str(t).lower() for t in (meta_decl.get("relation_types") or [])}
    # relation_vocabulary: dict[name → {...}] — §5.4; takes priority over relation_types
    relation_vocabulary = meta_decl.get("relation_vocabulary")
    if isinstance(relation_vocabulary, dict):
        relation_types = {str(k).lower() for k in relation_vocabulary}

    # one extract per file (§10.1): read here, or reused from the cache of an earlier --changed run
    store = CheckCache(vault, meta_key, changed_rels(vault, changed)) if changed is not None else None
    for p, rel_parts, rel in files:
        if any(rel.startswith(x) for x in payload):
            continue
        x = store.reuse(p, rel) if store is not None else None
        if x is None:
            try:
                before = store.stat(p) if store is not None else None
            except OSError:
                before = None
            text = p.read_text(encoding="utf-8", errors="replace")

            def make(text=text, p=p, rel_parts=rel_parts):
                return note_extract(text, p.stem, rel_parts, extra_aliases, values_names, values_status_aliases)
            x = store.extract(p, rel, text, make, before) if store is not None else make()
        notes[p.stem] = {"path": p, "fm": x["fm"], "x": x, "rel": rel, "is_meta": x["is_meta"]}

    # id → stem index for id-first link resolution (§3.1 reference resolution rule)
    # An id names a note across its versions: a superseded copy (R7) keeps the id of the note
    # that replaced it, so uniqueness (E020) counts only notes that are not superseded, and an
    # id reference resolves to the current version.
    id_to_stem: dict[str, str] = {}
    duplicate_of: dict[str, str] = {}   # stem -> stem of the current note already carrying the id
    # E020 follows R7: a note is out of the uniqueness check only when its status says superseded.
    def _superseded(name, n) -> bool:
        return superseded_by_status(n["fm"])
    for name, n in sorted(notes.items(), key=lambda kv: _superseded(*kv)):
        if n["fm"] and isinstance(n["fm"].get("id"), str) and n["fm"]["id"]:
            nid = n["fm"]["id"]
            if nid not in id_to_stem:
                id_to_stem[nid] = name
            elif not _superseded(name, n):
                duplicate_of[name] = id_to_stem[nid]

    id_carriers: dict[str, set[str]] = defaultdict(set)   # id -> stems of every note carrying it (§3.4.2)
    for name, n in notes.items():
        if n["fm"] and isinstance(n["fm"].get("id"), str) and n["fm"]["id"]:
            id_carriers[n["fm"]["id"]].add(name)

    # areas and custodians (§5.4, 2.2): computed only when the meta note declares `areas`
    def _resolve_dossier(ref: str) -> tuple[str | None, bool]:
        stem = id_to_stem.get(ref) if ULID_RE.match(ref) else (ref if ref in notes else None)
        if stem is None and ref.endswith(".md") and ref[:-3].split("/")[-1] in notes:
            stem = ref[:-3].split("/")[-1]
        fm_d = notes[stem]["fm"] if stem else None
        return stem, bool(fm_d and isinstance(fm_d.get("dossier"), dict))
    areas, area_problems, unknown_maintainers = read_areas(meta_decl, _resolve_dossier)
    areas_of: dict[str, list[str]] = {}   # stem -> areas, when areas are declared
    if areas is not None:
        dossier_cover: dict[str, set[str]] = {}
        for a in areas.values():
            for d in a["dossiers"]:
                frags = _as_list(notes[d]["fm"].get("fragments"))
                dossier_cover[d] = {d} | {str(x).strip() for x in frags if str(x).strip() in notes}
        for name, n in notes.items():
            areas_of[name] = [ROOT_AREA] if n["is_meta"] else note_areas(n["rel"], name, areas, dossier_cover)
    trust_key = reliability_key(meta_decl, {**KEY_ALIASES, **extra_aliases}) if areas is not None else None
    out_refs: dict[str, list[str]] = {}   # stem -> stems it links (wikilinks, embeds, links, fragments), §4.3

    incoming: dict[str, int] = defaultdict(int)
    declared_tags: set[str] = {str(t) for t in (meta_decl.get("tags") or [])}
    declared_keys: set[str] = set(meta_decl.get("domain_keys") or {}) if isinstance(meta_decl.get("domain_keys"), dict) else set()
    has_moc = has_meta = has_ledger = False
    entity_count = 0
    reliability_missing: list[str] = []

    for name, n in notes.items():
        fm, ext, rel = n["fm"], n["x"], n["rel"]
        low = name.lower()
        if n["is_meta"]:
            has_meta = True
            declared_tags |= set(ext["meta_tags"])
            declared_keys |= set(ext["meta_keys"])
        if low in LEDGER_NAMES:
            has_ledger = True

        # links (each target once, in the order of the body)
        refs = out_refs.setdefault(name, [])
        for target in dict.fromkeys(ext["wikilinks"] + ext["embeds"]):
            t = target.strip().split("/")[-1]
            if t in all_md:
                incoming[t] += 1
            elif "." not in t:  # non-.md assets are not checked
                errors.append(_e("E006", rel=rel, target=target))
        if areas is not None:  # in the order of the body, for a stable report (§4.3)
            refs.extend(t.strip().split("/")[-1] for t in ext["wikilinks"] + ext["embeds"])

        if fm is None:
            errors.append(_e("E001", rel=rel))
            continue

        ntype = str(fm.get("type", "")).lower()
        if ntype == "moc" or "moc" in low or low in MOC_NAMES:
            has_moc = True

        for k in CORE_KEYS:
            if k not in fm or fm[k] in ("", [], None):
                if k == "title":
                    continue  # derivable from filename
                errors.append(_e("E002", rel=rel, key=k))

        s = str(fm.get("summary", ""))
        if s and not (120 <= len(s) <= 240):
            errors.append(_e("E003", rel=rel, len=len(s)))
        kw = fm.get("keywords", [])
        if isinstance(kw, list) and kw and not (6 <= len(kw) <= 8):
            errors.append(_e("E004", rel=rel, count=len(kw)))

        ents = fm.get("entities", [])
        if isinstance(ents, list) and ents:
            entity_count += 1
            if len(ents) > 12 and ntype != "moc" and not n["is_meta"]:
                info.append(_i("I001", rel=rel, count=len(ents)))
            for e in ents:
                if isinstance(e, dict):
                    etype = e.get("type", "")
                    if not etype or not isinstance(etype, str):
                        # Empty or non-string type is an error
                        errors.append(_e("E005", rel=rel, type=etype))
                    elif str(etype).lower() not in entity_types:
                        # Type not in base set nor declared in meta note is a warning
                        warnings.append(_w("W009", rel=rel, type=etype))

        if relation_types:
            for r in fm.get("relations", []) or []:
                if isinstance(r, dict) and str(r.get("type", "")).lower() not in relation_types:
                    if v2:
                        errors.append(_e("E024", rel=rel, type=r.get("type")))
                    else:
                        warnings.append(_w("W002", rel=rel, type=r.get("type")))
                        would_fail += 1

        # id: required, valid and unique in 2.0 (§3.1); warnings in 1.x mode
        note_id = fm.get("id")
        if not note_id:
            if v2:
                errors.append(_e("E018", rel=rel))
            else:
                warnings.append(_w("W003", rel=rel))
                would_fail += 1
        elif not ULID_RE.match(str(note_id)):
            if v2:
                errors.append(_e("E019", rel=rel, value=note_id))
            else:
                warnings.append(_w("W004", rel=rel, value=note_id))
                would_fail += 1
        if name in duplicate_of:
            kw_of["E020"] = {"value": note_id, "other": notes[duplicate_of[name]]["rel"]}
            new_in_2("E020", rel, "")

        # optional CORE keys, validated when present (§3.1, 2.0)
        q = fm.get("question")
        if isinstance(q, str) and q.strip() and not q.strip().endswith("?"):
            kw_of["E021"] = {}
            new_in_2("E021", rel, "")
        o = fm.get("origin")
        if isinstance(o, str) and o.strip():
            ov = NOTE_ORIGIN_ALIASES.get(o.strip().lower(), o.strip().lower())
            if ov not in NOTE_ORIGINS:
                kw_of["E022"] = {"value": o}
                new_in_2("E022", rel, "")
        a = fm.get("as_of")
        if a not in (None, "", []) and not DATE_RE.match(str(a).strip()):
            kw_of["E023"] = {"value": a}
            new_in_2("E023", rel, "")
        u = fm.get("updated")
        if u not in (None, "", []) and not DATE_RE.match(str(u).strip()):
            kw_of["W014"] = {"value": u}
            new_in_2("W014", rel, "", is_error=False)

        # superseded notes and their keys (§3.4.2, 2.2): warnings only, I004 in 1.x mode
        for key in SUPERSEDE_REF_KEYS:
            ref = fm.get(key)
            if ref in (None, "", []):
                continue
            if not resolve_supersede_ref(ref, name, rel, all_md, all_rel, id_carriers):
                kw_of["W018"] = {"key": key, "value": supersede_ref(ref) or ref}
                new_in_2("W018", rel, "", is_error=False)
        sat = fm.get("superseded_at")
        if sat not in (None, "", []) and not is_date_or_date_time(sat):
            kw_of["W019"] = {"value": sat}
            new_in_2("W019", rel, "", is_error=False)

        # contested values (§3.4.1, 2.2): W013 (I004 in 1.x mode), then notices I005 and I006.
        # Superseded notes are history (R7) and keep the attributes open when they were copied.
        for code, kwv in ext["contested"]:
            if code == "W013":
                kw_of["W013"] = {}
                new_in_2("W013", rel, "", is_error=False)
            else:
                info.append(_i(code, rel=rel, **kwv))

        # pinned references (§4.2, 2.2): warnings only, I004 in 1.x mode; a pin is not a link
        for code, kwp in pin_findings(fm.get("pins"), id_to_stem, rev_of=lambda stem: notes[stem]["x"]["body_rev"]):
            kw_of[code] = kwp
            new_in_2(code, rel, "", is_error=False)

        for target in fm.get("links", []) or []:
            t = str(target).strip()
            # id-first resolution: ULID reference → match by id, then filename as fallback
            if ULID_RE.match(t):
                if t in id_to_stem:
                    incoming[id_to_stem[t]] += 1
                    refs.append(id_to_stem[t])
                else:
                    errors.append(_e("E008", rel=rel, ulid=t))
            elif t in all_md:
                incoming[t] += 1
                refs.append(t)
            else:
                errors.append(_e("E009", rel=rel, target=t))
        if ntype == "document" or isinstance(fm.get("dossier"), dict):
            refs.extend(str(f).strip() for f in _as_list(fm.get("fragments")))

        if ntype == "document":
            frags = fm.get("fragments", []) or []
            if len(frags) < 2:
                errors.append(_e("E010", rel=rel, count=len(frags)))
            for f in frags:
                if str(f) not in all_md:
                    errors.append(_e("E011", rel=rel, fragment=f))

        if isinstance(fm.get("dossier"), dict):
            dos = fm["dossier"]
            crit = dos.get("criterion") if isinstance(dos.get("criterion"), dict) else {}
            if not str(dos.get("kind") or "").strip():
                errors.append(_e("E016", rel=rel, key="dossier.kind"))
            if not str(crit.get("description") or "").strip():
                errors.append(_e("E016", rel=rel, key="dossier.criterion.description"))
            basis = str(dos.get("basis") or "").strip()
            if basis and basis not in DOSSIER_BASES:
                warnings.append(_w("W011", rel=rel, value=basis))
            if dos.get("_deprecated_origin"):
                kw_of["W012"] = {}
                new_in_2("W012", rel, "", is_error=False)

            def names(k):
                v = fm.get(k) or []
                return [str(x).strip() for x in (v if isinstance(v, list) else [v]) if str(x).strip()]
            excluded = set(names("excluded"))
            frags, links = names("fragments"), names("links")
            for x in sorted(excluded & (set(frags) | set(links))):
                errors.append(_e("E017", rel=rel, note=x))
            if "members" in fm:
                expected = {x for x in dict.fromkeys(names("members") + names("added"))
                            if x not in excluded and x in all_md}
                if set(frags) != expected:
                    warnings.append(_w("W010", rel=rel))

        if n["is_meta"]:
            declared_tags |= {str(t) for t in (fm.get("tags", []) or [])}
        n["tags"] = sorted(set(ext["body_tags"]) | {str(t) for t in (fm.get("tags", []) or [])})

        if not ext["marker"]:
            reliability_missing.append(rel)

        if check_rev and fm.get("rev"):
            if ext["body_rev"] != str(fm["rev"]):
                warnings.append(_w("W008", rel=rel))

    # areas (§5.4) and links between areas (§4.3, 2.2): W017 (I004 in 1.x mode), notices I009, I007, I008
    if areas is not None:
        for prob in area_problems:
            kw_of["W017"] = prob
            new_in_2("W017", meta_rel, "", is_error=False)
        for m in unknown_maintainers:
            info.append(_i("I009", rel=meta_rel, **m))
        for name, n in notes.items():
            if n["fm"] is None or is_superseded(name, n["fm"]):
                continue
            src = set(areas_of[name])
            a_sourced = reliability_of(n["fm"], trust_key) == "sourced"
            for b in dict.fromkeys(out_refs.get(name, ())):
                if b == name or b not in notes or src & set(areas_of[b]):
                    continue
                bfm = notes[b]["fm"]
                if is_superseded(b, bfm):
                    by = supersede_ref((bfm or {}).get("superseded_by"))
                    info.append(_i("I007", rel=n["rel"], target=b, by=f", replaced by {by}" if by else ""))
                elif a_sourced and reliability_of(bfm, trust_key) == "to-confirm":
                    info.append(_i("I008", rel=n["rel"], target=b))

    # orphans (a MOC / meta / ledger may legitimately have no incoming link, and so may a superseded
    # version: R7 keeps it in place, and the copy a tool makes when it replaces a note has no link by construction)
    for name, n in notes.items():
        low = name.lower()
        superseded = is_superseded(name, n["fm"])
        if (incoming.get(name, 0) == 0 and not n["is_meta"] and low not in LEDGER_NAMES and "moc" not in low
                and low not in MOC_NAMES and not superseded):
            errors.append(_e("E007", rel=n["rel"]))

    # taxonomy warnings/info
    if declared_tags:
        for name, n in notes.items():
            for t in n.get("tags", ()):
                if t not in declared_tags and not t.startswith(("type/", "status/", "tipo/", "stato/")):
                    info.append(_i("I003", rel=n["rel"], tag=t))
    else:
        warnings.append(_w("W006"))

    if not has_moc:
        errors.append(_e("E012"))
    if not has_meta:
        errors.append(_e("E013"))
    if not has_ledger:
        errors.append(_e("E014"))
    if notes and entity_count / len(notes) < 0.80:
        errors.append(_e("E015", n=entity_count, total=len(notes), pct=f"{entity_count/len(notes):.0%}"))
    for rel in reliability_missing:
        info.append(_i("I002", rel=rel))

    if not v2 and would_fail:
        f = Finding(f"vault: declares mosaix {declared}; {would_fail} finding(s) would be errors under 2.0")
        f.code = "I004"
        info.append(f)
    rel_areas: dict[str, list[str]] | None = None
    if areas is not None:  # every finding names the areas of its note; a vault finding belongs to the root area
        rel_areas = {notes[stem]["rel"]: a for stem, a in areas_of.items()}
        for f in errors + warnings + info:
            if isinstance(f, Finding):
                f.areas = rel_areas.get(f.rel, [ROOT_AREA]) if f.rel else [ROOT_AREA]
    findings = _findings(errors, warnings, info)
    return {
        "vault": str(vault),
        "mosaix": declared,
        "target": "2.0" if v2 else "1.x",
        "would_fail_2_0": would_fail if not v2 else None,
        "notes": len(notes),
        "errors": errors,
        "warnings": warnings,
        "info": info,
        "conformant": not errors,
        "findings": findings,
        "mosaix_level": declared_level,
        "mosaix_level_without_version": level_without_version,
        **({"note_areas": rel_areas} if rel_areas is not None else {}),
        **({"cache": store.report(store.save())} if store is not None else {}),
    }


def text_for_markers(fm: dict, body: str) -> str:
    return body + " " + " ".join(f"{k}:{v}" for k, v in fm.items())


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    vault = Path(argv[1]).resolve()
    as_json = "--json" in argv
    check_rev = "--check-rev" in argv
    verbose = "--verbose" in argv
    exclude: tuple[str, ...] = ()
    target = None
    profile = None  # --level= (alias --profile=); None: the level the vault declares (§10.2)
    changed = None  # --changed [path ...]: an incremental check (§10.1)
    for i, a in enumerate(argv):
        if a == "--changed" or a.startswith("--changed="):
            changed = [] if changed is None else changed
            if a.startswith("--changed="):
                v = a[len("--changed="):]
                # comma-separated; the whole value is listed too, for a file name with a comma
                # (a listed file that did not change is only re-read)
                changed += [x for x in [v, *v.split(",")] if x.strip()]
            j = i + 1
            while j < len(argv) and not argv[j].startswith("--"):
                changed.append(argv[j])
                j += 1
        for opt in ("--level", "--profile"):
            if a.startswith(opt + "="):
                profile = a[len(opt) + 1:].strip().lower()
            elif a == opt and i + 1 < len(argv):
                profile = argv[i + 1].strip().lower()
        if a.startswith("--exclude="):
            exclude = tuple(x.strip() for x in a[len("--exclude="):].split(",") if x.strip())
        if a.startswith("--target="):
            target = a[len("--target="):].strip()
    if profile is not None and profile not in PROFILES:
        print(f"unknown level {profile!r}: use one of {', '.join(PROFILES)}", file=sys.stderr)
        return 2
    r = audit(vault, check_rev=check_rev, exclude=exclude, target=target, profile=profile, changed=changed)
    if as_json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        lite = r["level"] == "lite"
        head = [f"declares {r['mosaix']}"] if r["mosaix"] else []
        if lite or r.get("mosaix_level") is not None:  # under the full level of an undeclared vault: unchanged
            head.append(f"level {r['level']}" + (" from --level" if r["level_from"] == "flag" else ""))
        print(f"Mosaix {r['target']} audit — {r['vault']}" + (f" ({', '.join(head)})" if head else ""))
        print(f"notes: {r['notes']}  errors: {len(r['errors'])}  warnings: {len(r['warnings'])}  info: {len(r['info'])}")
        c = r.get("cache")
        if c:
            how = (f"incremental check: {c['read']} file(s) read, {c['reused']} reused from {c['file']}"
                   if c["mode"] == "incremental" else f"full check ({c['reason']}): {c['read']} file(s) read")
            print(how + ("" if c["written"] else f"; {c['file']} could not be written"))
        if lite:
            print(("LITE CONFORMANT" if r["conformant"] else "NOT LITE CONFORMANT")
                  + f" ({r['demoted']} error(s) reported as warnings; full conformance is the target)")
            if r["level_from"] == "declared" and not r["errors_at_full_level"]:
                print("meets the full level: remove mosaix_level to claim Mosaix 2.2 conformant")
        else:
            print("CONFORMANT" if r["conformant"] else "NOT CONFORMANT")
        if r.get("would_fail_2_0"):
            print(f"under 2.0: {r['would_fail_2_0']} finding(s) would be errors (see info I004, or run with --target=2.0)")
        shown = r["errors"] + r["warnings"] if verbose else r["errors"]
        if verbose:
            shown += r["info"]
        for line in shown[:200]:
            print("  " + line)
        if len(shown) > 200:
            print(f"  … {len(shown) - 200} more")
    if r["errors"]:
        return 1
    if r["warnings"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
