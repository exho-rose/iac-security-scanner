"""HCL parsing for Terraform files.

Attribute values (booleans, scalars, cidr lists, etc.) are pulled out via
`python-hcl2`, which gives us a reliable structured dict for straightforward
blocks. However `python-hcl2` does not resolve `jsonencode(...)` calls or
heredoc JSON strings into nested dicts -- they come back as opaque
interpolation strings -- and it does not report source line numbers for
individual attributes. Both of those things matter for this tool (IAM policy
documents are almost always built with `jsonencode`, and findings need a
line number to be useful), so this module also keeps the raw source text of
each top-level block, sliced out with a brace-matching scan of the file. The
regex-based checks (IAM wildcards, hardcoded secrets) work directly against
that raw text; the structural checks (S3 ACLs, security groups, encryption
flags) use the parsed dict.

This is a deliberate hybrid: reach for the real parser when the shape is
simple and well-defined, fall back to targeted regex when the input is
free-form (arbitrary JSON-ish expressions), same as most HCL-based scanners
do in practice.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import hcl2
from hcl2.utils import SerializationOptions

_SERIALIZATION_OPTIONS = SerializationOptions(
    strip_string_quotes=True,
    explicit_blocks=False,
    with_comments=False,
)

import re

_BLOCK_HEADER_RE = re.compile(
    r'^[ \t]*(resource|data)\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_\-]+)"\s*\{',
    re.MULTILINE,
)


@dataclass
class ResourceBlock:
    """One `resource "type" "name" { ... }` or `data "type" "name" { ... }` block."""

    kind: str  # "resource" or "data"
    resource_type: str
    resource_name: str
    config: Dict[str, Any]
    file_path: str
    line: int
    end_line: int
    raw_text: str

    @property
    def address(self) -> str:
        prefix = "" if self.kind == "resource" else "data."
        return f"{prefix}{self.resource_type}.{self.resource_name}"

    def attr(self, name: str, default: Any = None) -> Any:
        """Fetch a top-level attribute, returning `default` if absent."""
        return self.config.get(name, default) if isinstance(self.config, dict) else default

    def blocks(self, name: str) -> List[Dict[str, Any]]:
        """Fetch a repeatable nested block (e.g. `ingress`) as a list of dicts.

        python-hcl2 always represents repeatable nested blocks as a list,
        even when there's exactly one -- this just normalizes missing/odd
        shapes to an empty list instead of raising.
        """
        value = self.attr(name)
        if value is None:
            return []
        if isinstance(value, list):
            return [v for v in value if isinstance(v, dict)]
        if isinstance(value, dict):
            return [value]
        return []


@dataclass
class ScanContext:
    """Everything a check needs for a single file."""

    file_path: str
    raw_text: str
    blocks: List[ResourceBlock]
    parse_error: Optional[str] = None

    def resources_of_type(self, *types: str) -> List[ResourceBlock]:
        return [b for b in self.blocks if b.kind == "resource" and b.resource_type in types]

    def data_of_type(self, *types: str) -> List[ResourceBlock]:
        return [b for b in self.blocks if b.kind == "data" and b.resource_type in types]

    def find_enclosing(self, line: int) -> Optional[ResourceBlock]:
        for b in self.blocks:
            if b.line <= line <= b.end_line:
                return b
        return None


def find_matching_brace(text: str, open_brace_idx: int) -> int:
    """Given the index of an opening `{`, return the index just past its match.

    String-aware (quoted braces don't count) so it copes with real Terraform;
    not a full HCL tokenizer, but sufficient for well-formed .tf files
    regardless of indentation style.
    """
    depth = 0
    in_string = False
    escape = False
    i = open_brace_idx
    while i < len(text):
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return len(text)


def _find_block_spans(text: str) -> List[Tuple[str, str, str, int, int, str]]:
    """Locate each top-level resource/data block via brace matching.

    Returns tuples of (kind, type, name, start_line, end_line, raw_text).
    """
    spans = []
    for m in _BLOCK_HEADER_RE.finditer(text):
        kind, rtype, rname = m.group(1), m.group(2), m.group(3)
        open_brace_idx = m.end() - 1
        end_idx = find_matching_brace(text, open_brace_idx)
        start_line = text.count("\n", 0, m.start()) + 1
        raw_text = text[m.start():end_idx]
        end_line = start_line + raw_text.count("\n")
        spans.append((kind, rtype, rname, start_line, end_line, raw_text))
    return spans


_SINGLE_LABEL_BLOCK_RE = re.compile(
    r'^[ \t]*(variable|output)\s+"([A-Za-z0-9_\-]+)"\s*\{',
    re.MULTILINE,
)


def find_single_label_blocks(text: str, kind: str) -> List[Tuple[str, int, str]]:
    """Locate `kind "name" { ... }` blocks (single-label: variable, output).

    Returns tuples of (name, start_line, raw_text).
    """
    results = []
    for m in _SINGLE_LABEL_BLOCK_RE.finditer(text):
        if m.group(1) != kind:
            continue
        name = m.group(2)
        open_brace_idx = m.end() - 1
        end_idx = find_matching_brace(text, open_brace_idx)
        start_line = text.count("\n", 0, m.start()) + 1
        raw_text = text[m.start():end_idx]
        results.append((name, start_line, raw_text))
    return results


def _parsed_lookup(text: str) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Best-effort structured parse of the whole file via python-hcl2.

    Returns a dict keyed by (kind, type, name) -> attribute dict. If the
    file doesn't parse cleanly (syntax error, unsupported construct), we
    return an empty mapping and let callers fall back to raw-text/regex
    checks only -- a parse failure in one file shouldn't crash the scan.
    """
    lookup: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    try:
        data = hcl2.loads(text, serialization_options=_SERIALIZATION_OPTIONS)
    except Exception:
        return lookup

    for kind in ("resource", "data"):
        for entry in data.get(kind, []) or []:
            for rtype, names in entry.items():
                if not isinstance(names, dict):
                    continue
                for rname, cfg in names.items():
                    if isinstance(cfg, dict):
                        lookup[(kind, rtype, rname)] = cfg
    return lookup


def parse_text(text: str, file_path: str = "<memory>") -> ScanContext:
    """Parse HCL source text (already read into memory) into a ScanContext."""
    spans = _find_block_spans(text)
    lookup = _parsed_lookup(text)

    blocks: List[ResourceBlock] = []
    for kind, rtype, rname, start_line, end_line, raw_text in spans:
        cfg = lookup.get((kind, rtype, rname), {})
        blocks.append(
            ResourceBlock(
                kind=kind,
                resource_type=rtype,
                resource_name=rname,
                config=cfg,
                file_path=file_path,
                line=start_line,
                end_line=end_line,
                raw_text=raw_text,
            )
        )
    return ScanContext(file_path=file_path, raw_text=text, blocks=blocks)


def parse_file(file_path: str) -> ScanContext:
    with open(file_path, "r", encoding="utf-8") as f:
        text = f.read()
    return parse_text(text, file_path=file_path)


def discover_tf_files(path: str) -> List[str]:
    """Return a sorted list of .tf files under `path` (or `[path]` if it's a file).

    Skips `.terraform` module cache directories, same as other TF tooling.
    """
    if os.path.isfile(path):
        return [path]

    found = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d != ".terraform"]
        for fname in files:
            if fname.endswith(".tf"):
                found.append(os.path.join(root, fname))
    return sorted(found)
