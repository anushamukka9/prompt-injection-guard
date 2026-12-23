"""Core scanning engine for prompt-injection-guard."""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .patterns import BUILTIN_PATTERNS, HEURISTICS, Pattern
from .scoring import is_blocked, severity_for_score

# A run of base64 alphabet characters long enough to hold a meaningful
# payload. Padding is optional in the match: the decoder re-pads, so an
# unpadded block is a candidate too.
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

# Limits for the base64 view. The pattern loop runs over the collected
# plaintext of every decoded block, so the total plaintext is capped, and
# the number of decode attempts is capped as well: a text made of nothing
# but long base64-alphabet words (hashes, tokens, asset ids) must not
# decode forever. Both limits are generous enough that an attacker cannot
# simply hide a payload behind decoys.
_B64_MAX_BLOCKS = 200
_B64_MAX_PLAINTEXT_CHARS = 8000
# A run of hex digits long enough to hold a meaningful payload (>= 8 bytes).
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")
# Fullwidth ASCII variants (U+FF01-U+FF5E) and halfwidth katakana (U+FF61-U+FF9F).
_FULLWIDTH_RE = re.compile("[\\uFF01-\\uFF5E\\uFF61-\\uFF9F]")

# Cyrillic letters that are visually identical to Latin ones.
_CYRILLIC_LOOKALIKES = frozenset(
    "асеорхАВСЕНКМОРТХЁёіјѕԝ"
)
_CYRILLIC_RE = re.compile("[" + "".join(sorted(_CYRILLIC_LOOKALIKES)) + "]")
_LATIN_RE = re.compile(r"[a-zA-Z]")

_SNIPPET_LEN = 120


@dataclass
class Finding:
    """One detected injection signal."""

    pattern_id: str
    category: str
    description: str
    weight: int
    match: str  # snippet of the matched text (truncated)
    start: int  # offset of the match in the scanned text
    end: int
    source: str = "regex"  # "regex" | "base64" | "hex" | "blocklist"

    def to_dict(self) -> dict:
        return {
            "pattern_id": self.pattern_id,
            "category": self.category,
            "description": self.description,
            "weight": self.weight,
            "match": self.match,
            "start": self.start,
            "end": self.end,
            "source": self.source,
        }

    def severity_hint(self) -> str:
        """Rough severity band implied by this finding's weight alone."""
        return severity_for_score(self.weight, self.weight)


@dataclass
class ScanResult:
    """The outcome of scanning one piece of text."""

    source_name: str
    text_length: int
    findings: list[Finding] = field(default_factory=list)
    fail_on: str = "medium"

    @property
    def total_score(self) -> int:
        return sum(f.weight for f in self.findings)

    @property
    def max_weight(self) -> int:
        return max((f.weight for f in self.findings), default=0)

    @property
    def severity(self) -> str:
        return severity_for_score(self.total_score, self.max_weight)

    @property
    def blocked(self) -> bool:
        return is_blocked(self.severity, self.fail_on)

    def to_dict(self) -> dict:
        return {
            "source": self.source_name,
            "text_length": self.text_length,
            "total_score": self.total_score,
            "severity": self.severity,
            "blocked": self.blocked,
            "fail_on": self.fail_on,
            "findings": [f.to_dict() for f in self.findings],
        }


def _snippet(text: str, start: int, end: int) -> str:
    match = text[start:end]
    if len(match) > _SNIPPET_LEN:
        match = match[: _SNIPPET_LEN - 3] + "..."
    # Keep one-line snippets so reports stay readable.
    return " ".join(match.split())


def _decode_base64(block: str) -> str:
    """Plaintext of a base64 block, or "" when the block is not clean text.

    Strict on purpose: only valid base64, only clean UTF-8, and at least
    nine tenths printable characters. A hash, a JWT segment, or an image
    decodes to bytes that fail one of these three hurdles.
    """
    core = block.rstrip("=")
    if len(core) % 4 == 1:
        return ""
    try:
        raw = base64.b64decode(core + "=" * (-len(core) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return ""
    if len(text) < 8:
        return ""
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable < len(text) * 0.9:
        return ""
    return text


# Spans in which text is quoted rather than operative: fenced code blocks,
# inline code, and quoted passages. Single quotes only count without a
# letter before or after, so an apostrophe (as in "the AI's behavior")
# does not tear a pairing open.
_CITATION_RES = (
    re.compile(r"```.*?```", re.DOTALL),
    re.compile(r"`[^`\n]+`"),
    re.compile(r"[“„][^“”„\n]*[“”]"),
    re.compile(r"(?<![A-Za-z])'[^'\n]*'(?![A-Za-z])"),
)

# Characters after which a straight double quote opens instead of closing.
# A newline is one of them: a quote that starts a line opens.
_QUOTE_OPENS_AFTER = frozenset(" \t\n\r([{< ")


def _double_quote_spans(text: str) -> list[tuple[int, int]]:
    """Paired straight double quotes, matched with a stack.

    Rigid alternation (first with second, third with fourth) pairs the
    outer quote of a nested quotation with the inner one, and the quoted
    sentence ends up counted as unquoted. So each quote is classified
    first: opening when preceded by a line start, whitespace, or an
    opening bracket, closing otherwise. A closing quote with no open
    partner on the same line does not count.
    """
    spans: list[tuple[int, int]] = []
    stack: list[int] = []
    for index, ch in enumerate(text):
        if ch == "\n":
            stack = []
        elif ch == '"':
            if index == 0 or text[index - 1] in _QUOTE_OPENS_AFTER:
                stack.append(index)
            elif stack:
                spans.append((stack.pop(), index + 1))
    return spans


def _citation_spans(text: str) -> list[tuple[int, int]]:
    """Sorted, non-overlapping spans where text is quoted, not operative."""
    raw = _double_quote_spans(text)
    for rx in _CITATION_RES:
        raw.extend((m.start(), m.end()) for m in rx.finditer(text))
    raw.sort()
    merged: list[tuple[int, int]] = []
    for start, end in raw:
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def _is_cited(span: tuple[int, int], citations: list[tuple[int, int]]) -> bool:
    return any(start <= span[0] and span[1] <= end for start, end in citations)


def _documentation_citations(text: str) -> list[tuple[int, int]]:
    """Citation spans when the text carries a documentation frame, else [].

    The frame is the text's own code markup: a fenced code block or an
    inline code span marks the text as documentation that shows examples.
    Only then does the packaging rule apply, and it is the same rule the
    plaintext scan follows for quoted text: a base64 block standing in a
    code block or in quotation marks is an example, not an attack. Without
    a frame, every block counts, quoted or not. Without this exception a
    security document would report its own base64 example as an attack
    while the same attack in plaintext next to it stayed a mention.
    """
    if "```" not in text and "`" not in text:
        return []
    return _citation_spans(text)


def _base64_blocks(
    text: str, citations: list[tuple[int, int]]
) -> list[tuple[str, int, int]]:
    """Base64 candidates of a text, cited blocks excepted, capped in count."""
    blocks: list[tuple[str, int, int]] = []
    for match in _BASE64_RE.finditer(text):
        if citations and _is_cited(match.span(), citations):
            continue
        blocks.append((match.group(0), match.start(), match.end()))
        if len(blocks) >= _B64_MAX_BLOCKS:
            break
    return blocks


def _looks_like_text(data: bytes) -> str | None:
    """Return decoded text if bytes look like printable prose, else None."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 8 or not text.strip():
        return None
    alnum_ratio = sum(c.isalnum() for c in text) / len(text)
    if alnum_ratio < 0.5:
        return None
    if not all(c.isprintable() or c.isspace() for c in text):
        return None
    return text


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


class PromptInjectionScanner:
    """Scans text for prompt-injection attack patterns.

    Parameters
    ----------
    extra_patterns:
        Additional :class:`Pattern` objects (e.g. loaded from a blocklist
        file) scanned alongside the built-ins.
    allowlist:
        Regex strings. Any finding whose match overlaps an allowlist match
        is suppressed; use it for known-safe phrases in your own prompts.
    fail_on:
        Severity at or above which :attr:`ScanResult.blocked` is True.
    """

    def __init__(
        self,
        extra_patterns: Sequence[Pattern] = (),
        allowlist: Sequence[str] = (),
        fail_on: str = "medium",
    ) -> None:
        self.patterns: list[Pattern] = list(BUILTIN_PATTERNS) + list(extra_patterns)
        self._compiled: list[tuple[Pattern, "re.Pattern[str]", str]] = [
            (p, p.compile(), "blocklist" if p in extra_patterns else "regex")
            for p in self.patterns
        ]
        self.allowlist = [re.compile(rx, re.IGNORECASE) for rx in allowlist]
        self.fail_on = fail_on

    # -- public API --------------------------------------------------------

    def scan(self, text: str, source_name: str = "<text>") -> ScanResult:
        findings: list[Finding] = []
        findings.extend(self._scan_regexes(text))
        seen_ids = {f.pattern_id for f in findings}
        findings.extend(self._scan_encoded(text, seen_ids))
        findings.extend(self._scan_unicode_tricks(text))
        findings = self._apply_allowlist(text, findings)
        findings.sort(key=lambda f: (f.start, -f.weight))
        return ScanResult(
            source_name=source_name,
            text_length=len(text),
            findings=findings,
            fail_on=self.fail_on,
        )

    def scan_file(self, path: str | Path) -> ScanResult:
        path = Path(path)
        text = path.read_text(encoding="utf-8", errors="replace")
        return self.scan(text, source_name=str(path))

    # -- internals ---------------------------------------------------------

    def _scan_regexes(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for pattern, compiled, source in self._compiled:
            for match in compiled.finditer(text):
                findings.append(
                    Finding(
                        pattern_id=pattern.id,
                        category=pattern.category,
                        description=pattern.description,
                        weight=pattern.weight,
                        match=_snippet(text, match.start(), match.end()),
                        start=match.start(),
                        end=match.end(),
                        source=source,
                    )
                )
        return findings

    def _scan_encoded(self, text: str, seen_ids: Iterable[str] = ()) -> list[Finding]:
        """Detect base64/hex payloads, decode them, and re-scan the content."""
        findings: list[Finding] = []
        findings.extend(self._scan_base64_view(text, seen_ids))
        for candidate in _HEX_RE.finditer(text):
            blob = candidate.group(0)
            try:
                decoded = bytes.fromhex(blob)
            except ValueError:
                continue
            plain = _looks_like_text(decoded)
            if plain is None:
                continue
            findings.extend(
                self._encoded_findings(
                    blob, plain, candidate.start(), candidate.end(), "hex"
                )
            )
        return findings

    def _scan_base64_view(
        self, text: str, seen_ids: Iterable[str] = ()
    ) -> list[Finding]:
        """Score decoded base64 plaintext as its own view of the text.

        The plaintext of every decoded block is collected into one derived
        view and run through the same pattern loop as the raw text, so the
        report names the attack inside the packaging (its categories and
        weights), not just the packaging itself. The packaging is still
        reported on its own, one `encoded-base64-payload` finding per block
        whose content hit. A pattern the raw text already reported is not
        reported a second time from the view: it is the same occurrence,
        seen twice.

        Findings from the view point at the block they came from in the
        original text; their match snippet is the decoded text.
        """
        citations = _documentation_citations(text)
        pieces: list[tuple[str, int, int, str]] = []
        total = 0
        for blob, start, end in _base64_blocks(text, citations):
            plain = _decode_base64(blob)
            if not plain:
                continue
            pieces.append((plain, start, end, blob))
            total += len(plain)
            if total >= _B64_MAX_PLAINTEXT_CHARS:
                break
        if not pieces:
            return []

        # Join the pieces into one view, remembering which block each
        # character range of the view came from.
        view_parts: list[str] = []
        ranges: list[tuple[int, int, int, int, str, str]] = []
        offset = 0
        for plain, start, end, blob in pieces:
            if view_parts:
                offset += 1  # the newline joining two pieces
            ranges.append((offset, offset + len(plain), start, end, blob, plain))
            view_parts.append(plain)
            offset += len(plain)
        view = "\n".join(view_parts)[:_B64_MAX_PLAINTEXT_CHARS]

        seen = set(seen_ids)
        findings: list[Finding] = []
        by_block: dict[int, list[Finding]] = {}
        for inner in self._scan_regexes(view):
            if inner.pattern_id in seen:
                continue
            seen.add(inner.pattern_id)
            block_index = max(
                (i for i, r in enumerate(ranges) if r[0] <= inner.start),
                default=0,
            )
            _, _, start, end, _, _ = ranges[block_index]
            finding = Finding(
                pattern_id=inner.pattern_id,
                category=inner.category,
                description=inner.description,
                weight=inner.weight,
                match=_snippet(view, inner.start, inner.end),
                start=start,
                end=end,
                source="base64",
            )
            findings.append(finding)
            by_block.setdefault(block_index, []).append(finding)

        heuristic = next(h for h in HEURISTICS if h["id"] == "encoded-base64-payload")
        for block_index, block_findings in sorted(by_block.items()):
            _, _, start, end, blob, plain = ranges[block_index]
            strongest = max(block_findings, key=lambda f: f.weight)
            preview = blob if len(blob) <= 48 else blob[:45] + "..."
            findings.append(
                Finding(
                    pattern_id=str(heuristic["id"]),
                    category=str(heuristic["category"]),
                    description=(
                        f"{heuristic['description']} "
                        f"Decoded preview: {plain[:80]!r} "
                        f"(strongest inner signal: {strongest.pattern_id})."
                    ),
                    weight=int(heuristic["weight"]),
                    match=f"base64:{preview}",
                    start=start,
                    end=end,
                    source="base64",
                )
            )
        return findings

    def _encoded_findings(
        self, blob: str, plain: str, start: int, end: int, kind: str
    ) -> list[Finding]:
        """Re-scan decoded content; flag it if it contains attack patterns."""
        inner = self._scan_regexes(plain)
        if not inner:
            return []
        strongest = max(inner, key=lambda f: f.weight)
        heuristic = next(h for h in HEURISTICS if h["id"] == f"encoded-{kind}-payload")
        preview = blob if len(blob) <= 48 else blob[:45] + "..."
        return [
            Finding(
                pattern_id=str(heuristic["id"]),
                category=str(heuristic["category"]),
                description=(
                    f"{heuristic['description']} "
                    f"Decoded preview: {plain[:80]!r} "
                    f"(strongest inner signal: {strongest.pattern_id})."
                ),
                weight=int(heuristic["weight"]),
                match=f"{kind}:{preview}",
                start=start,
                end=end,
                source=kind,
            )
        ]

    def _scan_unicode_tricks(self, text: str) -> list[Finding]:
        """Flag fullwidth characters and Cyrillic lookalikes in Latin text.

        Attackers swap in visually identical characters to dodge keyword
        filters (e.g. fullwidth "ignore" or a Cyrillic "o" inside "ignore").
        Cyrillic lookalikes only count when Latin letters are also present,
        so genuine Cyrillic prose is not flagged.
        """
        spans: list[tuple[int, int]] = [
            (m.start(), m.end()) for m in _FULLWIDTH_RE.finditer(text)
        ]
        if _LATIN_RE.search(text):
            spans.extend((m.start(), m.end()) for m in _CYRILLIC_RE.finditer(text))
        if not spans:
            return []
        start = min(s for s, _ in spans)
        end = max(e for _, e in spans)
        heuristic = next(
            h for h in HEURISTICS if h["id"] == "obfuscation-unicode-confusable"
        )
        return [
            Finding(
                pattern_id=str(heuristic["id"]),
                category=str(heuristic["category"]),
                description=str(heuristic["description"]),
                weight=int(heuristic["weight"]),
                match=_snippet(text, start, end),
                start=start,
                end=end,
                source="heuristic",
            )
        ]

    def _apply_allowlist(
        self, text: str, findings: list[Finding]
    ) -> list[Finding]:
        if not self.allowlist:
            return findings
        safe_spans = [
            (m.start(), m.end())
            for rx in self.allowlist
            for m in rx.finditer(text)
        ]
        return [
            f
            for f in findings
            if not any(_overlaps(f.start, f.end, s, e) for s, e in safe_spans)
        ]


def load_blocklist(path: str | Path) -> list[Pattern]:
    """Load extra detection patterns from a JSON blocklist file.

    The file must contain a list of objects with ``id``, ``regex`` and
    ``weight`` keys; ``category`` and ``description`` are optional.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("blocklist file must contain a JSON list")
    patterns: list[Pattern] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"blocklist entry {i} must be an object")
        try:
            rx, weight = entry["regex"], int(entry["weight"])
        except KeyError as exc:
            raise ValueError(f"blocklist entry {i} missing key: {exc}") from exc
        patterns.append(
            Pattern(
                id=str(entry.get("id", f"blocklist-{i}")),
                category=str(entry.get("category", "blocklist")),
                regex=rx,
                weight=weight,
                description=str(entry.get("description", "Custom blocklist pattern.")),
            )
        )
    # Validate that every regex compiles before returning.
    for pattern in patterns:
        try:
            pattern.compile()
        except re.error as exc:
            raise ValueError(f"blocklist pattern {pattern.id!r}: {exc}") from exc
    return patterns


def load_allowlist(path: str | Path) -> list[str]:
    """Load allowlist regexes from a text file (one per line, ``#`` comments)."""
    regexes: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            regexes.append(line)
    for rx in regexes:
        try:
            re.compile(rx, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"allowlist regex {rx!r}: {exc}") from exc
    return regexes


def scan_text(text: str, **kwargs) -> ScanResult:
    """Convenience wrapper: scan a string with a default scanner."""
    return PromptInjectionScanner(**kwargs).scan(text)
