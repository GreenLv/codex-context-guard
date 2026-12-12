"""Pure statement recognizer retained for compatibility with older clients.

No Hook calls this parser. Its output describes historical statement hints
and cannot establish a release ticket, a grant or an execution result.
"""
from __future__ import annotations

import re
from typing import Any, Callable

AUTH_CLAUSE_SPLIT_RE = re.compile(r"[。！？；;\n]|,|，|\.(?=\s|$)")
_AUTH_COMMIT_SHA_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", re.I)
_AUTH_REMOTE_URL_RE = re.compile(r"(?:https?://|git@)[^\s，。；;]+", re.I)
_AUTH_REF_TOKEN = r"[^\s，。；;,]+"
_AUTH_REF_TARGET_RULES = (
    (
        "refspec",
        re.compile(rf"refs/heads/(?P<ref>{_AUTH_REF_TOKEN})", re.I),
    ),
    (
        "named_prefix",
        re.compile(
            rf"\b(?P<remote>origin|upstream)\b(?:\s*的\s*|\s+)"
            rf"branch(?:es)?\s+(?P<ref>{_AUTH_REF_TOKEN})",
            re.I,
        ),
    ),
    (
        "named_postfix",
        re.compile(
            rf"\b(?P<remote>origin|upstream)\b(?:\s*的\s*|\s+)"
            rf"(?P<ref>{_AUTH_REF_TOKEN})\s+branch(?:es)?\b",
            re.I,
        ),
    ),
    (
        "reverse_prefix",
        re.compile(
            rf"\bbranch(?:es)?\s+(?P<ref>{_AUTH_REF_TOKEN})\s+to\s+"
            rf"\b(?P<remote>origin|upstream)\b",
            re.I,
        ),
    ),
    (
        "reverse_postfix",
        re.compile(
            rf"(?P<ref>{_AUTH_REF_TOKEN})\s+branch(?:es)?\s+to\s+"
            rf"\b(?P<remote>origin|upstream)\b",
            re.I,
        ),
    ),
    (
        "named_cn_prefix",
        re.compile(
            rf"\b(?P<remote>origin|upstream)\b\s*(?:的\s*)?"
            rf"分支\s*(?P<ref>{_AUTH_REF_TOKEN})",
            re.I,
        ),
    ),
    (
        "named_cn_postfix",
        re.compile(
            rf"\b(?P<remote>origin|upstream)\b\s*(?:的\s*)?"
            rf"(?P<ref>{_AUTH_REF_TOKEN})\s*(?:远程)?分支",
            re.I,
        ),
    ),
    (
        "reverse_cn_prefix",
        re.compile(
            rf"分支\s*(?P<ref>{_AUTH_REF_TOKEN})\s*(?:到|至)\s*"
            rf"\b(?P<remote>origin|upstream)\b",
            re.I,
        ),
    ),
    (
        "reverse_cn_postfix",
        re.compile(
            rf"(?P<ref>{_AUTH_REF_TOKEN})\s*(?:远程)?分支\s*(?:到|至)\s*"
            rf"\b(?P<remote>origin|upstream)\b",
            re.I,
        ),
    ),
    (
        "branch_prefix",
        re.compile(
            rf"\bbranch(?:es)?\s+(?P<ref>{_AUTH_REF_TOKEN})",
            re.I,
        ),
    ),
    (
        "branch_cn_prefix",
        re.compile(rf"分支\s*(?P<ref>{_AUTH_REF_TOKEN})", re.I),
    ),
    (
        "connector_postfix",
        re.compile(
            rf"\b(?:and|or)\s+(?P<ref>{_AUTH_REF_TOKEN})"
            rf"\s+branch(?:es)?\b",
            re.I,
        ),
    ),
    (
        "connector_cn_postfix",
        re.compile(
            rf"(?:和|或)\s*(?P<ref>{_AUTH_REF_TOKEN})\s*(?:远程)?分支",
            re.I,
        ),
    ),
    (
        "branch_prefix",
        re.compile(
            rf"\bbranch(?:es)?\s+(?P<ref>{_AUTH_REF_TOKEN})",
            re.I,
        ),
    ),
    (
        "branch_cn_prefix",
        re.compile(rf"分支\s*(?P<ref>{_AUTH_REF_TOKEN})", re.I),
    ),
    (
        "connector_postfix",
        re.compile(
            rf"\b(?:and|or)\s+(?P<ref>{_AUTH_REF_TOKEN})"
            rf"\s+branch(?:es)?\b",
            re.I,
        ),
    ),
    (
        "connector_cn_postfix",
        re.compile(
            rf"(?:和|或)\s*(?P<ref>{_AUTH_REF_TOKEN})\s*(?:远程)?分支",
            re.I,
        ),
    ),
    (
        "bare_named",
        re.compile(
            rf"\b(?P<remote>origin|upstream)\b(?:\s*的\s*|\s+)"
            rf"(?P<ref>{_AUTH_REF_TOKEN})",
            re.I,
        ),
    ),
    (
        "bare_reverse",
        re.compile(
            rf"(?P<ref>{_AUTH_REF_TOKEN})\s+to\s+"
            rf"\b(?P<remote>origin|upstream)\b",
            re.I,
        ),
    ),
    (
        "bare_reverse",
        re.compile(
            rf"(?P<ref>{_AUTH_REF_TOKEN})\s*(?:到|至)\s*"
            rf"\b(?P<remote>origin|upstream)\b",
            re.I,
        ),
    ),
)
_AUTH_NAMED_REMOTE_RE = re.compile(r"\b(origin|upstream)\b", re.I)
_AUTH_REF_SYNTAX_RE = re.compile(r"\bbranch(?:es)?\b|分支", re.I)
_AUTH_REF_STOPWORDS = frozenset(
    {
        "after",
        "and",
        "before",
        "but",
        "for",
        "or",
        "then",
        "to",
        "with",
        "分支",
        "并",
        "和",
        "或",
        "然后",
        "的",
    }
)

# Bare negation prefixes immediately before an action phrase ("不创建 tag",
# "never push") mark that match as a prohibition; the shared schema-8
# clause-negation regex does not cover them.
_AUTH_LOCAL_NEGATION_RE = re.compile(r"(?:不要|不|没|别|勿|禁|never|not)\s*$", re.I)
# FAM-AUTH-STATEMENT-TARGET-HINTS: deletion semantics anywhere in a clause
# govern a bare "tag <version>" reference — it names an existing tag to
# remove, never a creation authorization. Position-independent: the deletion
# verb may sit before or after the target, with qualifiers in between.
_AUTH_DELETE_SEMANTICS_RE = re.compile(r"删除|移除|删掉|\b(?:delet|remov|drop)\w*", re.I)
# Canonical intent/target projection: a "tag <version>" reference is
# attributed to the NEAREST preceding intent token (creation or deletion);
# with no preceding intent, a clause carrying deletion semantics is deletion
# context (fail closed), and otherwise the bare reference is an imperative
# creation ("git tag v9.9.9", "tag v1.2.3 on this repo").
_AUTH_CREATE_VERB_RE = re.compile(r"创建|打|\b(?:create|make|add)\b", re.I)
_AUTH_TOOL_RE = re.compile(r"\b(npm|cargo|gem|twine|docker|pypi)\b", re.I)
# A publish source/path hint: a relative path with a separator, or a
# tarball filename. URLs are remotes, never sources.
_AUTH_SOURCE_HINT_RE = re.compile(
    r"(?:\.{1,2}/|(?=[\w.-]*/))[\w@./-]*[\w-]|"
    r"[\w.-]+\.(?:tgz|tar\.gz)",
    re.I,
)


def _auth_hint_add(hints: dict[str, list[str]], key: str, value: str) -> None:
    """Append one ordered statement hint, deduplicated and bounded; the
    snapshot builders slice their candidate dimensions from these lists."""
    values = hints.setdefault(key, [])
    if value and value not in values and len(values) < 4:
        values.append(value)


def _auth_source_hints(clause: str) -> list[str]:
    """Ordered publish-source hints from one clause: relative paths with a
    separator and distribution filenames. URLs (http/https/git@) are
    remotes, never sources."""
    found: list[str] = []
    for match in _AUTH_SOURCE_HINT_RE.finditer(clause):
        token = match.group(0)
        if "://" in token:
            continue
        prefix = clause[: match.start()]
        if prefix.endswith("://") or prefix.endswith("git@"):
            continue
        if token not in found:
            found.append(token)
    return found[:4]


AUTH_STATEMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "force_push",
        re.compile(r"\bforce(?:[- ]?push)?\b|强制推送", re.I),
    ),
    (
        "tag",
        re.compile(
            r"(?:创建|打).{0,16}tags?\b"
            r"|(?:创建|打).{0,6}标签"
            r"|(?:create|make|add)\s+(?:a\s+|an\s+)?(?:release\s+)?tags?\b",
            re.I,
        ),
    ),
    (
        "tag_push",
        re.compile(
            r"\bpush\b.{0,24}tags?\b|tags?\b.{0,24}\bpush\b"
            r"|推送.{0,12}tags?\b|tags?\b.{0,12}推送",
            re.I,
        ),
    ),
    (
        "push",
        re.compile(r"\bpush\b|推送", re.I),
    ),
    (
        "release",
        re.compile(
            r"创建.{0,12}release|发布.{0,12}release"
            r"|发布.{0,4}v?\d|(?:create|publish|cut)\s+(?:a\s+)?(?:the\s+)?release\b"
            r"|\brelease\s+v?\d",
            re.I,
        ),
    ),
    (
        "release_delete",
        re.compile(r"删除.{0,20}release|delete.{0,20}release", re.I),
    ),
    (
        "unpublish",
        re.compile(r"\bunpublish\b|取消发布|撤销发布|撤回发布", re.I),
    ),
    (
        "yank",
        re.compile(r"\byank\b", re.I),
    ),
    (
        "deprecate",
        re.compile(r"\bdeprecate\b|废弃", re.I),
    ),
    (
        "publish",
        re.compile(
            r"\b(?:npm\s+publish|cargo\s+publish|twine\s+upload|gem\s+push|docker\s+push)\b"
            r"|(?<!撤销)(?<!取消)(?<!撤回)发布[^.。；;，,\n]{0,10}(?:包|package|release)"
            r"|(?<!撤销)(?<!取消)(?<!撤回)发布[^.。；;，,\n]{0,4}v?\d"
            r"|(?<!un)\bpublish.{0,20}package",
            re.I,
        ),
    ),
    (
        "remote_branch_delete",
        re.compile(
            r"删除.{0,24}远程分支|delete.{0,24}remote\s+branch",
            re.I,
        ),
    ),
    (
        "commit",
        re.compile(r"\bcommit\b|提交", re.I),
    ),
)


def _auth_commit_reference_only(clause: str, match: re.Match[str]) -> bool:
    """Return whether ``commit``/``提交`` names the object being pushed.

    A re-authorization such as "push the current commit" or
    "把当前候选提交 <SHA> 推送到 ..." names an existing Git object.  It must
    not create a pending future-commit transition.  Imperatives such as
    "commit owned.txt and push" remain commit actions.
    """
    before = clause[: match.start()]
    after = clause[match.end() :]
    push_before = re.search(r"(?:\bpush\b|推送)[^。；;，,]*$", before, re.I)
    noun_modifier = re.search(
        r"(?:当前|现有|候选|目标|这个|该|上述)(?:的)?(?:候选)?\s*$"
        r"|\b(?:current|existing|candidate|target|this|that|the)\s+"
        r"(?:candidate\s+)?$",
        before,
        re.I,
    )
    sha_then_push = re.match(
        r"\s*(?:sha(?:-?1)?\s*)?[0-9a-f]{40}\b[^。；;，,]*(?:\bpush\b|推送)",
        after,
        re.I,
    )
    return bool(
        push_before
        or (noun_modifier and re.search(r"\bpush\b|推送", clause, re.I))
        or sha_then_push
    )


class StatementParser:
    """Bind the runtime's grammar and ref validation without importing the core."""

    def __init__(
        self, version_pattern: str, negation: re.Pattern[str], normalize_ref: Callable[[str], str],
    ) -> None:
        self.negation = negation
        self.normalize_ref = normalize_ref
        self.version = re.compile(version_pattern)
        self.tag_refs = (
            re.compile(rf"(?:tags?|标签)\s+({version_pattern})", re.I),
            re.compile(rf"({version_pattern})\s+(?:release\s+)?tags?\b", re.I),
        )
        self.release_refs = (
            re.compile(rf"\breleases?\s+({version_pattern})", re.I),
            re.compile(rf"({version_pattern})\s+releases?\b(?!\s+tags?\b)", re.I),
            re.compile(rf"发布\s*({version_pattern})", re.I),
        )
        self.tag_delete_command = re.compile(
            rf"\bgit\s+tags?\s+(?:-[dD]|--delete)\s+({version_pattern})", re.I
        )
        self.package_spec = re.compile(
            r"([A-Za-z0-9@/._-]+)@(" + version_pattern + r")"
        )
        # P1-F: a docker image reference NAME[:TAG] (optional registry host
        # component) names the exact pushed package + version.
        self.image_spec = re.compile(
            r"(?<![\w@./-])([\w][\w./-]*):(" + version_pattern + r")"
        )

    def _ref_hints(
        self, clause: str,
    ) -> tuple[list[str], bool, list[tuple[int, int]]]:
        """Project ref targets by grammar position and return owned ref spans.

        Explicit grammar wins over overlapping bare adjacency. Owned spans let
        named-remote discovery exclude a legal ref whose value is itself origin
        or upstream without banning either branch name.
        """
        matches: list[tuple[int, int, int, str, str, tuple[int, int]]] = []
        for priority, (kind, pattern) in enumerate(_AUTH_REF_TARGET_RULES):
            for match in pattern.finditer(clause):
                matches.append(
                    (
                        priority,
                        match.start(),
                        match.end(),
                        kind,
                        match.group("ref"),
                        match.span("ref"),
                    )
                )
        refs: list[str] = []
        invalid = False
        owned_match_spans: list[tuple[int, int]] = []
        ref_spans: list[tuple[int, int]] = []
        for _priority, start, end, kind, candidate, ref_span in sorted(matches):
            if any(
                start < owned_end and owned_start < end
                for owned_start, owned_end in owned_match_spans
            ):
                continue
            folded = candidate.casefold()
            if kind == "named_prefix" and folded == "to":
                continue
            if kind in {"named_postfix", "named_cn_postfix"} and (
                folded in _AUTH_REF_STOPWORDS
            ):
                continue
            if kind in {"reverse_postfix", "reverse_cn_postfix"} and (
                (folded == "push" and start == 0)
                or (candidate.endswith("推送") and start == 0)
            ):
                invalid = True
                owned_match_spans.append((start, end))
                ref_spans.append(ref_span)
                continue
            if kind == "bare_reverse" and (
                folded == "push" or candidate.endswith("推送")
            ):
                continue
            if kind.startswith("bare") and (
                folded in {"branch", "branches"} or candidate.endswith("分支")
            ):
                invalid = True
                owned_match_spans.append((start, end))
                ref_spans.append(ref_span)
                continue
            if kind.startswith("bare") and folded in _AUTH_REF_STOPWORDS:
                continue
            owned_match_spans.append((start, end))
            ref_spans.append(ref_span)
            normalized = self.normalize_ref(candidate)
            if normalized:
                if normalized not in refs:
                    refs.append(normalized)
                continue
            invalid = True
        if any(
            not any(
                owned_start <= match.start() and match.end() <= owned_end
                for owned_start, owned_end in owned_match_spans
            )
            for match in _AUTH_REF_SYNTAX_RE.finditer(clause)
        ):
            invalid = True
        return refs[:4], invalid, ref_spans

    def _tag_creation_versions(self, clause: str) -> list[str]:
        """Project version spans owned by tag-creation intent in one clause.

        Every version is classified once from structured neighbouring spans.
        Release references and ``git tag -d/--delete`` are typed first, then the
        remaining tag-shaped or continuation versions are assigned to the nearest
        explicit create/delete intent.  Equal-distance conflicting intent is
        unresolved and therefore omitted (fail closed).  With no explicit intent,
        an actual ``tag <version>`` reference is the bare imperative creation form.
        """
        versions = list(self.version.finditer(clause))
        if not versions:
            return []
        tag_refs = [
            match
            for pattern in self.tag_refs
            for match in pattern.finditer(clause)
        ]
        release_refs = [
            match
            for pattern in self.release_refs
            for match in pattern.finditer(clause)
        ]
        delete_commands = list(self.tag_delete_command.finditer(clause))
        intents = [
            (match.start(), match.end(), "delete")
            for match in _AUTH_DELETE_SEMANTICS_RE.finditer(clause)
        ]
        intents.extend(
            (match.start(), match.end(), "delete") for match in delete_commands
        )
        intents.extend(
            (match.start(), match.end(), "create")
            for match in _AUTH_CREATE_VERB_RE.finditer(clause)
        )

        def _contains(matches: list[re.Match[str]], start: int) -> bool:
            return any(match.start() <= start < match.end() for match in matches)

        def _intent_for(start: int, end: int) -> str | None:
            preceding: list[tuple[int, str]] = []
            following: list[tuple[int, str]] = []
            for intent_start, intent_end, kind in intents:
                if intent_end <= start:
                    preceding.append((start - intent_end, kind))
                elif end <= intent_start:
                    following.append((intent_start - end, kind))
                else:
                    preceding.append((0, kind))
            # Natural imperative ownership is left-to-right.  A following intent
            # is consulted only for target-first forms such as "tag v1 删掉".
            ranked = preceding or following
            if not ranked:
                return None
            nearest = min(distance for distance, _ in ranked)
            kinds = {kind for distance, kind in ranked if distance == nearest}
            return kinds.pop() if len(kinds) == 1 else "unresolved"

        projected: list[str] = []
        has_tag_reference = bool(tag_refs)
        has_explicit_tag_creation = any(
            pattern.search(clause) is not None
            for action, pattern in AUTH_STATEMENT_PATTERNS
            if action == "tag"
        )
        for match in versions:
            start, end = match.span()
            value = match.group(0)
            if _contains(delete_commands, start) or _contains(release_refs, start):
                continue
            is_tag_reference = _contains(tag_refs, start)
            # An otherwise untyped version can continue an explicit tag target
            # list ("tag v1.2.3 and v1.2.4").  It must not manufacture a tag
            # action from an unrelated version such as a release candidate.
            if not is_tag_reference and not (has_tag_reference or has_explicit_tag_creation):
                continue
            intent = _intent_for(start, end)
            if intent == "delete" or intent == "unresolved":
                continue
            if intent is None and not is_tag_reference:
                continue
            if value not in projected:
                projected.append(value)
        return projected[:4]

    def parse(self, text: str) -> dict[str, Any] | None:
        """Pure: one requirement text → one structured authorization statement.

        Negated clauses never authorize. The returned record carries the
        semantic actions and the statement's own structured target hints as
        ORDERED LISTS (tags, versions, remotes, refs): a statement naming two
        versions yields two candidates, which is the ask-once path, never a
        silent first-wins bind. Statements are matched per clause so a trailing
        prohibition ("但不要强制推送") cannot poison the authorized clause and
        an authorization cannot leak into a prohibition.
        """
        actions: list[str] = []
        hints: dict[str, list[str]] = {}
        tag_creation_versions_all: list[str] = []
        non_tag_versions_all: list[str] = []
        for clause in AUTH_CLAUSE_SPLIT_RE.split(str(text or "")):
            if not clause.strip() or self.negation.search(clause):
                continue
            versions_in_clause = [m.group(0) for m in self.version.finditer(clause)]
            # FAM-AUTH-STATEMENT-TARGET-HINTS: canonical span projection owns tag
            # targets before the action vocabulary is flattened.  This prevents
            # delete targets and sibling-action versions from entering tag hints.
            clause_tag_versions = self._tag_creation_versions(clause)
            clause_non_tag_versions: list[str] = []
            for action, pattern in AUTH_STATEMENT_PATTERNS:
                matched = pattern.search(clause)
                if matched is None:
                    continue
                if action == "commit" and _auth_commit_reference_only(clause, matched):
                    continue
                matched_prefix = clause[: matched.start()]
                if _AUTH_LOCAL_NEGATION_RE.search(matched_prefix):
                    # The negation directly prefixes this action phrase: the
                    # clause prohibits exactly this action.
                    continue
                if action not in actions:
                    actions.append(action)
                version_relevant = action in {
                    "tag", "tag_push", "release", "release_delete", "publish",
                    "unpublish", "yank", "deprecate",
                }
                if version_relevant:
                    if action in {"tag", "tag_push"}:
                        versions_for_action = clause_tag_versions
                    else:
                        # Versions projected onto a sibling tag intent do not
                        # also become release/package versions merely because
                        # both actions share a clause. If every value is shared,
                        # retain the compatible fallback identity.
                        versions_for_action = [
                            version for version in versions_in_clause
                            if version not in clause_tag_versions
                        ] or versions_in_clause
                    for version in versions_for_action:
                        if action in {"tag", "tag_push"}:
                            _auth_hint_add(hints, "tags", version)
                        elif version not in clause_non_tag_versions:
                            clause_non_tag_versions.append(version)
                ref_hints, invalid_ref, ref_spans = self._ref_hints(clause)
                for ref in ref_hints:
                    _auth_hint_add(hints, "refs", ref)
                if invalid_ref:
                    hints["invalid_refs"] = ["true"]
                remote_url_matches = list(_AUTH_REMOTE_URL_RE.finditer(clause))
                for match in remote_url_matches:
                    _auth_hint_add(hints, "remotes", match.group(0))
                for named in _AUTH_NAMED_REMOTE_RE.finditer(clause):
                    if any(
                        start <= named.start() and named.end() <= end
                        for start, end in ref_spans
                    ):
                        continue
                    if any(
                        match.start() <= named.start()
                        and named.end() <= match.end()
                        for match in remote_url_matches
                    ):
                        continue
                    _auth_hint_add(hints, "remotes", named.group(1).lower())
                named_tools = {
                    match.group(1).lower()
                    for match in _AUTH_TOOL_RE.finditer(clause)
                }
                for tool_name in sorted(named_tools):
                    _auth_hint_add(hints, "tools", tool_name)
                for spec in self.package_spec.finditer(clause):
                    _auth_hint_add(hints, "packages", spec.group(1))
                    _auth_hint_add(hints, "versions", spec.group(2))
                if "docker" in named_tools:
                    # P1-F: a docker image reference names the exact package +
                    # version; a registry host component re-splits in the
                    # target projection.
                    for match in self.image_spec.finditer(clause):
                        _auth_hint_add(hints, "packages", match.group(1))
                        _auth_hint_add(hints, "versions", match.group(2))
                if action == "publish":
                    # P1-E recovery reachability: an explicitly stated
                    # source/path/tarball hint binds at adoption time.
                    for source in _auth_source_hints(clause):
                        _auth_hint_add(hints, "sources", source)
                if action in {"push", "force_push", "tag", "release"}:
                    for commit_sha in _AUTH_COMMIT_SHA_RE.finditer(clause):
                        _auth_hint_add(hints, "commits", commit_sha.group(0).lower())
            for version in clause_tag_versions:
                if version not in tag_creation_versions_all:
                    tag_creation_versions_all.append(version)
            for version in clause_non_tag_versions:
                if version not in non_tag_versions_all:
                    non_tag_versions_all.append(version)
        # FAM-AUTH-STATEMENT-TARGET-HINTS: a bare imperative reference ("git tag
        # v9.9.9", "tag v1.2.3 on this repo") authorizes the tag action even
        # without a creation verb; attributed deletion references never reach
        # this list.
        if tag_creation_versions_all and "tag" not in actions:
            actions.append("tag")
        if "tag" in actions:
            for version in tag_creation_versions_all:
                _auth_hint_add(hints, "tags", version)
        # ``versions`` is the release/package identity dimension.  When a
        # statement contains a sibling version-bearing action, only that action's
        # versions enter it; otherwise the tag version remains the compatible
        # single-action fallback.
        version_sibling_actions = [
            action for action in actions
            if action in {"release", "release_delete", "publish", "unpublish", "yank", "deprecate"}
        ]
        for version in (
            non_tag_versions_all if version_sibling_actions else tag_creation_versions_all
        ):
            _auth_hint_add(hints, "versions", version)
        # FAM-AUTH-STATEMENT-TARGET-HINTS: when the statement recognizes
        # exactly one version-relevant action, versions named in the other
        # non-negated clauses belong to that same authorization statement
        # ("创建这个 tag，目标 v9.9.9"). With several version-relevant
        # actions each clause keeps its own attribution. Negated clauses never
        # contribute (they were skipped above). This runs once after the full
        # clause scan so the action set is complete.
        version_relevant_actions = [a for a in actions if a in {
            "tag", "tag_push", "release", "release_delete", "publish",
            "unpublish", "yank", "deprecate",
        }]
        primary_action = version_relevant_actions[0] if version_relevant_actions else None
        primary_has_target = bool(
            hints.get("tags")
            if primary_action in {"tag", "tag_push"}
            else hints.get("versions")
        )
        if len(version_relevant_actions) == 1 and not primary_has_target:
            primary = version_relevant_actions[0]
            for clause in AUTH_CLAUSE_SPLIT_RE.split(str(text or "")):
                if not clause.strip() or self.negation.search(clause):
                    continue
                if _AUTH_DELETE_SEMANTICS_RE.search(clause):
                    # A deletion-intent clause names a removal subject, never a
                    # second creation candidate ("创建 tag v1.2.3，然后删除旧
                    # tag v0.9" binds exactly v1.2.3).
                    continue
                clause_versions = [m.group(0) for m in self.version.finditer(clause)]
                for version in clause_versions:
                    if primary in {"tag", "tag_push"}:
                        _auth_hint_add(hints, "tags", version)
                    _auth_hint_add(hints, "versions", version)
        if not actions:
            return None
        return {"actions": actions, "hints": hints}
