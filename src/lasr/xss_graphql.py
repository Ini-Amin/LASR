"""GraphQL stored XSS lane for the deterministic XSS scanner.

Standalone module: it imports nothing from ``xss_scan`` so it can be
developed and tested in parallel with the scanner phases. The
coordinator (owner of ``xss_scan.py`` / ``cli.py``) wires it in.

Integration points for the coordinator
--------------------------------------
1. Config: add opt-in flags mirroring the API lane, for example
   ``--graphql-stored``, ``--graphql-endpoint PATH`` (repeatable,
   assisted mode), ``--max-graphql-mutations``. Build a
   :class:`GraphQLLaneConfig` from ``XssScanConfig`` values:
   ``seeds=config.seeds``, ``max_plants`` from the shared stored
   plant cap, ``max_payloads_per_point``, ``browser=config.browser``,
   ``render_urls`` from SPA routes plus seeds, ``config_endpoints``
   and ``config_mutations`` from the operator api-config JSON
   (suggested keys: ``graphql_endpoints``, ``graphql_mutations``,
   ``graphql_extra_variables``), and ``bundle_texts`` /
   ``network_urls`` / ``api_paths`` from SPA discovery state
   (``_api_paths_discovered`` already holds bundle/network paths;
   note the bundle miner in ``xss_scan`` only keeps ``/rest/`` and
   ``/api/`` paths, so pass raw bundle text or widen that miner if
   bare ``/graphql`` bundle strings should be mined).
2. Fetcher: pass the scanner ``HttpFetcher`` unchanged. This module
   calls ``request_json(method, url, payload, identity=label)``,
   which keeps scope, identification header, rate, budget, and the
   identity cookie jars. ``BudgetExhausted`` (matched by class name,
   no import) stops the lane and sets ``stats["budget_exhausted"]``;
   the coordinator should fold that into scanner stats. A plain
   callable ``fetcher(url, payload, identity=..., headers=...)`` or
   an object with ``post_json`` / ``graphql`` also works (tests use
   this). ``headers_provider(label) -> dict`` is only forwarded to
   callable / ``post_json`` fetchers; with ``HttpFetcher`` the
   coordinator seeds identity headers in the ``IdentityJar`` instead
   and this module passes identity labels ``planter`` / ``viewer``.
3. Identity: ``planter`` / ``viewer`` are identity labels (``"A"`` /
   ``"B"`` or ``None`` for anonymous), same convention as the API
   lane. Planting and cleanup run as planter, render checks and
   confirmation as viewer.
4. Render check: optionally pass ``render_checker`` wrapping the
   scanner browser marker probe over SPA routes. Signature:
   ``render_checker(marker, endpoint, field_path, render_urls)``
   returning ``(render_url, render_via)``, a dict with
   ``render_url`` / ``render_via``, a URL string, or ``None``.
   Use ``render_via="spa-route"`` for a browser DOM landing. Without
   a callback the lane falls back to HTTP GET of ``render_urls`` as
   viewer (``render_via="http-render"``), then a GraphQL read-back
   query as viewer (``render_via="graphql-readback"``). Payloads are
   planted only when the marker rendered in a page/DOM surface
   (spa-route, http-render, or operator render routes), never on
   read-back alone, mirroring ``test_api_point``.
5. Confirmation: pass ``confirm_render(render_url, nonce) -> dict``
   wrapping ``XssScanner._confirm_render`` so viewer identity
   switching and scanner stats stay in the coordinator. Or pass
   ``confirmer=BrowserConfirmer(...)`` and the lane calls it with
   ``reset_url`` / ``wait_ms`` / ``advance_clicks`` when supported.
   A finding is ``confirmed`` only when confirmation reports
   ``executed`` and the benign negative control does not, same gate
   as every other lane. With no confirmer the lane plants only the
   marker and reports ``reflected`` findings.
6. Payloads: ``payloads_fn(nonce) -> [{"name", "payload"}]`` lets
   the coordinator reuse ``dom_payloads`` from ``xss_scan``. The
   default ladder here embeds the same ``xss_canary_js`` nonce.
   ``bypass_fn(finding, observations) -> [variant, ...]`` lets the
   coordinator reuse the tier-2 bypass machinery; variants carry
   ``name`` / ``payload`` / ``nonce`` / ``technique``.
7. Plants and stats: ``plant_registry(plant_dict)`` is called for
   every plant (marker, payload, negative control) with the same
   dict shape the API lane appends to ``scanner.plants``, plus
   ``graphql=True``, ``api=False``, ``mutation`` and ``field_path``.
   Do not run ``_cleanup_api_plants`` on these plants; this lane
   cleans up its own plants through the matching delete mutation
   (own plant ids only) and updates ``cleanup_status`` in place.
   ``can_plant() -> bool`` enforces the shared stored plant cap.
   ``bump(key)`` receives stat keys; the lane also keeps its own
   ``stats`` / ``discovery`` dicts for the coordinator to merge
   (suggested report keys: ``graphql_endpoints``,
   ``graphql_introspection``, ``graphql_mutations``).
8. Findings: dict shape matches the stored-api finding (``type``,
   ``url``, ``method``, ``source``, ``render_url``, ``render_via``,
   ``parameter``, ``location``, ``contexts``, ``chars``,
   ``occurrences``, ``status``, ``payload``, ``payload_name``,
   ``nonce``, ``signals``, ``screenshot``, ``negative_control``,
   ``planter_identity``, ``viewer_identity``, ``marker``,
   ``cleanup_status``, ``timestamp``) with
   ``type="stored-graphql"``, ``location="stored-graphql"``,
   ``parameter="createPost.input.body"`` style dotted field path,
   and a ``graphql`` sub-dict (endpoint, mutation, field path,
   introspection state, cleanup mutation, plant id). The
   coordinator should add ``stored-graphql`` to the report renderer
   branches that currently list ``stored`` / ``stored-api`` and to
   the run() dedup key handling (the existing key already works).
9. Assisted mode: when introspection is disabled (recorded, never
   bypassed), operator-supplied ``config_mutations`` still run:
   ``{"mutation": "createPost", "field": "input.body",
   "input_type": "CreatePostInput"}`` or
   ``{"mutation": "createPost", "field": "body"}`` for a direct
   String argument. Without introspection or assisted config the
   lane plants nothing on that endpoint. Mutation names are never
   guessed.

Safety rails: sensitive mutations (admin, payment, order, wallet,
password, auth, token, transfer, and friends) are never planted.
Delete/remove mutations are classified ``cleanup`` and are invoked
only with ids of plants this lane created, as the planter identity.
"""

from __future__ import annotations

import inspect
import json
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

DEFAULT_GRAPHQL_PATHS = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/api/v1/graphql",
    "/v2/graphql",
    "/graphql/v1",
    "/gql",
    "/api/gql",
    "/query",
    "/api/query",
)

PROBE_CHARS = "\"'<>`"

# Words that make a mutation sensitive. Sensitive wins over content,
# same rule as the API lane classifier.
_SENSITIVE_WORDS = frozenset({
    "admin", "payment", "pay", "checkout", "order", "orders", "wallet",
    "transfer", "password", "passwd", "reset", "token", "auth", "login",
    "logout", "register", "signup", "signin", "session", "totp",
    "coupon", "voucher", "card", "bank", "invoice", "refund", "balance",
    "withdraw", "deposit", "role", "roles", "permission", "permissions",
    "grant", "ban", "basket", "cart", "price", "quantity", "deluxe",
    "captcha", "oauth", "account", "user", "users", "credential",
    "credentials", "secret", "key", "keys", "billing", "subscription",
    "purchase", "buy", "sell", "trade", "payout", "kyc", "verify",
    "verification", "otp", "mfa", "twofactor",
})

_CONTENT_NOUNS = (
    "feedback", "comment", "review", "complaint", "message", "profile",
    "post", "note", "description", "bio", "about", "contact", "support",
    "ticket", "forum", "blog", "article", "guestbook", "wall", "chat",
    "username", "displayname", "nickname", "story", "page", "thread",
    "reply", "announcement", "listing", "event",
)
_CREATE_VERBS = frozenset({
    "create", "add", "post", "publish", "submit", "send", "write",
    "new", "insert", "compose", "share",
})
_UPDATE_VERBS = frozenset({
    "update", "edit", "upsert", "set", "change", "modify", "save",
})
_DELETE_VERBS = frozenset({"delete", "remove", "destroy", "erase", "purge"})

# Injectable leaf field names, in preference order.
_FIELD_HINTS = (
    "body", "content", "message", "comment", "text", "description",
    "feedback", "review", "complaint", "caption", "summary", "note",
    "bio", "about", "title", "headline", "subject", "name",
    "displayname", "username", "nickname",
)
_FIELD_SKIP = frozenset({
    "id", "userid", "authorid", "ownerid", "password", "email", "token",
    "rating", "captcha", "file", "image", "url", "link", "price",
    "quantity", "slug", "cursor", "search", "query", "filter", "sort",
    "role", "isadmin", "createdat", "updatedat", "secret", "key",
})

_SCALAR_TYPES = frozenset({
    "String", "ID", "Int", "Float", "Boolean", "DateTime", "Date",
    "Time", "UUID", "JSON", "BigInt", "Decimal", "URL", "Email",
})

_INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      fields(includeDeprecated: true) {
        name
        args { name type { ...TypeRef } defaultValue }
        type { ...TypeRef }
      }
      inputFields { name type { ...TypeRef } defaultValue }
      enumValues(includeDeprecated: true) { name }
      possibleTypes { name }
    }
  }
}
fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType { kind name ofType { kind name } }
          }
        }
      }
    }
  }
}
""".strip()


def split_words(name: str) -> list[str]:
    """Split a camelCase / snake_case GraphQL name into lower words."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name or ""))
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
    return [w.lower() for w in re.split(r"[^A-Za-z0-9]+", spaced) if w]


def _flat(name: str) -> str:
    return "".join(split_words(name))


# ---------------------------------------------------------------------------
# Endpoint discovery (pure)
# ---------------------------------------------------------------------------

@dataclass
class GraphQLEndpoint:
    url: str
    source: str  # config | network | bundle | seed | api-path | default
    render_routes: tuple[str, ...] = ()

    def public(self) -> dict[str, Any]:
        return {"url": self.url, "source": self.source,
                "render_routes": list(self.render_routes)}


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def _is_graphql_path(path: str) -> bool:
    segments = [seg.lower() for seg in path.split("/") if seg]
    return any(seg in ("graphql", "gql") or seg.startswith("graphql")
               for seg in segments)


_BUNDLE_GQL_RE = re.compile(
    r"""[`'"]([^`'"\s]{1,200}?graphql[^`'"\s]{0,80})[`'"]""",
    re.IGNORECASE)
_BUNDLE_GQL_SEG_RE = re.compile(
    r"""[`'"](/[^`'"\s]{0,120}?/gql(?:/[^`'"\s]{0,60})?)[`'"]""",
    re.IGNORECASE)


def mine_graphql_paths(text: str) -> list[str]:
    """GraphQL endpoint paths/URLs quoted in JS bundle text."""
    found: list[str] = []
    for pattern in (_BUNDLE_GQL_RE, _BUNDLE_GQL_SEG_RE):
        for match in pattern.finditer(text or ""):
            raw = match.group(1).strip().rstrip(".,;)")
            if not (raw.startswith("/") or raw.startswith("http")):
                # Bare "graphql" strings are usually operation names
                # or library internals, not endpoint paths.
                continue
            if "${" in raw or "{" in raw:
                continue
            parts = urlsplit(raw)
            path = parts.path
            if not _is_graphql_path(path):
                continue
            if path.lower().endswith((".js", ".css", ".map", ".json")):
                continue
            candidate = raw.split("?")[0].split("#")[0]
            if candidate not in found:
                found.append(candidate)
    return found


def discover_graphql_endpoints(
        seeds: list[str],
        bundle_texts: Any = (),
        network_urls: Any = (),
        config_endpoints: Any = (),
        api_paths: Any = (),
        include_defaults: bool = True,
        max_candidates: int = 24) -> list[GraphQLEndpoint]:
    """Candidate GraphQL endpoints, best evidence first.

    Order: operator config, observed network URLs, bundle-mined
    paths, a seed that is itself a GraphQL path, scanner api paths,
    then common default paths on each seed origin. Absolute URLs on
    hosts other than a seed host are dropped; the fetcher scope
    check remains the hard rail at request time.
    """
    seeds = [s for s in (seeds or []) if s]
    base = _origin(seeds[0]) if seeds else ""
    seed_hosts = {(urlsplit(s).hostname or "").lower() for s in seeds}
    found: dict[str, GraphQLEndpoint] = {}

    def add(raw: str, source: str,
            render_routes: tuple[str, ...] = ()) -> None:
        raw = str(raw or "").strip()
        if not raw:
            return
        if raw.startswith("http://") or raw.startswith("https://"):
            host = (urlsplit(raw).hostname or "").lower()
            if seed_hosts and host not in seed_hosts:
                return
            url = urlunsplit((*urlsplit(raw)[:3], "", ""))
        elif base:
            url = urljoin(base, "/" + raw.lstrip("/"))
            url = urlunsplit((*urlsplit(url)[:3], "", ""))
        else:
            return
        existing = found.get(url)
        if existing is None:
            found[url] = GraphQLEndpoint(url=url, source=source,
                                         render_routes=render_routes)
        elif render_routes and not existing.render_routes:
            existing.render_routes = render_routes

    for item in config_endpoints or ():
        if isinstance(item, dict):
            add(str(item.get("url") or item.get("path") or ""), "config",
                tuple(str(r) for r in item.get("render_routes") or ()))
        else:
            add(str(item), "config")
    for raw_url in network_urls or ():
        path = urlsplit(str(raw_url)).path
        segments = [seg.lower() for seg in path.split("/") if seg]
        if _is_graphql_path(path) or (segments and segments[-1] == "query"):
            add(str(raw_url), "network")
    texts = [bundle_texts] if isinstance(bundle_texts, str) \
        else list(bundle_texts or ())
    for text in texts:
        for candidate in mine_graphql_paths(str(text)):
            add(candidate, "bundle")
    for seed in seeds:
        if _is_graphql_path(urlsplit(seed).path):
            add(seed, "seed")
    for raw_path in api_paths or ():
        if _is_graphql_path(urlsplit(str(raw_path)).path):
            add(str(raw_path), "api-path")
    if include_defaults:
        origins: list[str] = []
        for seed in seeds:
            origin = _origin(seed)
            if origin not in origins:
                origins.append(origin)
        for origin in origins:
            for path in DEFAULT_GRAPHQL_PATHS:
                add(urljoin(origin, path), "default")
    return list(found.values())[:max(0, int(max_candidates))]


# ---------------------------------------------------------------------------
# Introspection parsing (pure)
# ---------------------------------------------------------------------------

@dataclass
class TypeRef:
    kind: str  # NON_NULL | LIST | SCALAR | OBJECT | INPUT_OBJECT | ENUM...
    name: str | None = None
    of_type: "TypeRef | None" = None

    def named_type(self) -> str:
        node: TypeRef | None = self
        while node is not None and node.of_type is not None:
            node = node.of_type
        return (node.name if node else "") or ""

    def named_kind(self) -> str:
        node: TypeRef | None = self
        while node is not None and node.of_type is not None:
            node = node.of_type
        return (node.kind if node else "") or ""

    def is_required(self) -> bool:
        return self.kind == "NON_NULL"

    def is_list(self) -> bool:
        node: TypeRef = self
        if node.kind == "NON_NULL" and node.of_type is not None:
            node = node.of_type
        return node.kind == "LIST"

    def __str__(self) -> str:
        if self.kind == "NON_NULL" and self.of_type is not None:
            return f"{self.of_type}!"
        if self.kind == "LIST" and self.of_type is not None:
            return f"[{self.of_type}]"
        return self.name or "String"


def parse_type_ref(node: Any, depth: int = 0) -> TypeRef:
    if not isinstance(node, dict) or depth > 16:
        return TypeRef(kind="SCALAR", name="String")
    of_type = node.get("ofType")
    return TypeRef(
        kind=str(node.get("kind") or "SCALAR"),
        name=node.get("name"),
        of_type=parse_type_ref(of_type, depth + 1)
        if isinstance(of_type, dict) else None)


@dataclass
class GraphQLArg:
    name: str
    type_ref: TypeRef
    default_value: Any = None

    @property
    def required(self) -> bool:
        return self.type_ref.is_required() and self.default_value is None


@dataclass
class GraphQLField:
    name: str
    type_ref: TypeRef
    args: list[GraphQLArg] = field(default_factory=list)

    def arg(self, name: str) -> GraphQLArg | None:
        for arg in self.args:
            if arg.name == name:
                return arg
        return None


@dataclass
class GraphQLType:
    name: str
    kind: str
    fields: list[GraphQLField] = field(default_factory=list)
    input_fields: list[GraphQLArg] = field(default_factory=list)
    enum_values: list[str] = field(default_factory=list)

    def field_named(self, name: str) -> GraphQLField | None:
        for fld in self.fields:
            if fld.name == name:
                return fld
        return None


@dataclass
class GraphQLSchema:
    enabled: bool
    reason: str = ""  # disabled | not_graphql | graphql_error | http_<n>
    query_type: str = "Query"
    mutation_type: str | None = None
    types: dict[str, GraphQLType] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def mutation_fields(self) -> list[GraphQLField]:
        root = self.types.get(self.mutation_type or "")
        return list(root.fields) if root else []

    def query_fields(self) -> list[GraphQLField]:
        root = self.types.get(self.query_type or "")
        return list(root.fields) if root else []

    def type_named(self, name: str) -> GraphQLType | None:
        return self.types.get(name)

    def string_input_fields(self, type_name: str) -> list[str]:
        """Direct String fields of an input object type."""
        gql_type = self.types.get(type_name)
        if gql_type is None:
            return []
        return [f.name for f in gql_type.input_fields
                if f.type_ref.named_type() == "String"]

    def public(self) -> dict[str, Any]:
        return {
            "introspection": "enabled" if self.enabled else self.reason,
            "query_type": self.query_type,
            "mutation_type": self.mutation_type,
            "types": len(self.types),
            "mutations": [f.name for f in self.mutation_fields()],
            "errors": list(self.errors),
        }


def graphql_errors(payload: Any) -> list[str]:
    if not isinstance(payload, dict):
        return []
    errors = payload.get("errors")
    if not isinstance(errors, list):
        return []
    out: list[str] = []
    for error in errors:
        if isinstance(error, dict):
            out.append(str(error.get("message") or error)[:300])
        else:
            out.append(str(error)[:300])
    return out


def parse_introspection(payload: Any, status: int = 200) -> GraphQLSchema:
    """Parse an introspection response; record disabled endpoints.

    A disabled introspection endpoint is a recorded outcome, never
    something this module tries to bypass.
    """
    errors = graphql_errors(payload)
    data = payload.get("data") if isinstance(payload, dict) else None
    schema_node = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema_node, dict):
        joined = " ".join(errors).lower()
        if "introspection" in joined:
            return GraphQLSchema(enabled=False, reason="disabled",
                                 errors=errors)
        if errors:
            return GraphQLSchema(enabled=False, reason="graphql_error",
                                 errors=errors)
        if status and status != 200:
            return GraphQLSchema(enabled=False, reason=f"http_{status}",
                                 errors=errors)
        return GraphQLSchema(enabled=False, reason="not_graphql",
                             errors=errors)
    types: dict[str, GraphQLType] = {}
    for raw_type in schema_node.get("types") or []:
        if not isinstance(raw_type, dict) or not raw_type.get("name"):
            continue
        fields: list[GraphQLField] = []
        for raw_field in raw_type.get("fields") or []:
            if not isinstance(raw_field, dict) or not raw_field.get("name"):
                continue
            args = [
                GraphQLArg(
                    name=str(a.get("name")),
                    type_ref=parse_type_ref(a.get("type")),
                    default_value=a.get("defaultValue"))
                for a in raw_field.get("args") or []
                if isinstance(a, dict) and a.get("name")]
            fields.append(GraphQLField(
                name=str(raw_field["name"]),
                type_ref=parse_type_ref(raw_field.get("type")),
                args=args))
        input_fields = [
            GraphQLArg(name=str(f.get("name")),
                       type_ref=parse_type_ref(f.get("type")),
                       default_value=f.get("defaultValue"))
            for f in raw_type.get("inputFields") or []
            if isinstance(f, dict) and f.get("name")]
        enum_values = [
            str(v.get("name")) for v in raw_type.get("enumValues") or []
            if isinstance(v, dict) and v.get("name")]
        types[str(raw_type["name"])] = GraphQLType(
            name=str(raw_type["name"]),
            kind=str(raw_type.get("kind") or ""),
            fields=fields, input_fields=input_fields,
            enum_values=enum_values)
    query_type = (schema_node.get("queryType") or {}).get("name") or "Query"
    mutation_node = schema_node.get("mutationType") or {}
    return GraphQLSchema(
        enabled=True, query_type=str(query_type),
        mutation_type=mutation_node.get("name"), types=types,
        errors=errors)


# ---------------------------------------------------------------------------
# Mutation classification and field paths (pure)
# ---------------------------------------------------------------------------

@dataclass
class GraphQLFieldPath:
    """One injectable String leaf under a mutation argument.

    ``arg_path`` is the path from the mutation field, for example
    ``("input", "body")`` or ``("body",)`` for a direct argument.
    """
    mutation: str
    arg_path: tuple[str, ...]
    leaf_type: str = "String"
    arg_type: str = ""  # declared type of the top-level argument
    assisted: bool = False
    selection: str | None = None  # operator override, assisted mode
    cleanup_mutation: str | None = None  # assisted delete-by-id name
    cleanup_arg: str = "id"

    @property
    def leaf(self) -> str:
        return self.arg_path[-1] if self.arg_path else ""

    @property
    def parameter(self) -> str:
        return ".".join((self.mutation, *self.arg_path))

    def public(self) -> dict[str, Any]:
        return {"mutation": self.mutation,
                "field_path": list(self.arg_path),
                "parameter": self.parameter,
                "leaf_type": self.leaf_type,
                "assisted": self.assisted}


def _field_injectable(name: str) -> bool:
    flat = _flat(name)
    if flat in _FIELD_SKIP:
        return False
    return any(hint in flat for hint in _FIELD_HINTS)


def _field_rank(name: str) -> int:
    flat = _flat(name)
    for rank, hint in enumerate(_FIELD_HINTS):
        if hint in flat:
            return rank
    return len(_FIELD_HINTS)


def field_paths_for_mutation(schema: GraphQLSchema,
                             mutation: GraphQLField,
                             max_depth: int = 3) -> list[GraphQLFieldPath]:
    """Injectable String leaves reachable from mutation arguments.

    Walks direct String arguments and nested input objects (depth
    capped, cycle safe). Ordered by leaf preference, body-like
    fields before title/name.
    """
    paths: list[GraphQLFieldPath] = []

    def walk(type_ref: TypeRef, prefix: tuple[str, ...],
             top_arg_type: str, seen: frozenset[str]) -> None:
        named = type_ref.named_type()
        if named == "String":
            if prefix and _field_injectable(prefix[-1]):
                paths.append(GraphQLFieldPath(
                    mutation=mutation.name, arg_path=prefix,
                    arg_type=top_arg_type))
            return
        gql_type = schema.type_named(named)
        if gql_type is None or gql_type.kind != "INPUT_OBJECT":
            return
        if named in seen or len(prefix) > max_depth:
            return
        for input_field in gql_type.input_fields:
            walk(input_field.type_ref, (*prefix, input_field.name),
                 top_arg_type, seen | {named})

    for arg in mutation.args:
        walk(arg.type_ref, (arg.name,), str(arg.type_ref), frozenset())
    paths.sort(key=lambda p: (_field_rank(p.leaf), len(p.arg_path),
                              p.parameter))
    return paths


@dataclass
class MutationClassification:
    mutation: str
    kind: str  # content | cleanup | skip
    reason: str
    field_paths: list[GraphQLFieldPath] = field(default_factory=list)
    priority: int = 99

    def public(self) -> dict[str, Any]:
        return {"mutation": self.mutation, "kind": self.kind,
                "reason": self.reason, "priority": self.priority,
                "field_paths": [p.parameter for p in self.field_paths]}


def classify_mutation(schema: GraphQLSchema,
                      mutation: GraphQLField) -> MutationClassification:
    """Classify one mutation: content, cleanup, or skip.

    Delete/remove of a content noun is ``cleanup`` and is only ever
    invoked with this lane's own plant ids. Delete of a sensitive
    noun (account, order, wallet) is ``skip`` like every other
    sensitive mutation. Content requires a create/update-style verb
    or a content noun, plus at least one injectable String field.
    """
    words = split_words(mutation.name)
    word_set = set(words)
    verb = words[0] if words else ""
    noun_words = words[1:] if verb in (
        _CREATE_VERBS | _UPDATE_VERBS | _DELETE_VERBS) else words
    sensitive = sorted(word_set & _SENSITIVE_WORDS)
    if verb in _DELETE_VERBS:
        noun_sensitive = sorted(set(noun_words) & _SENSITIVE_WORDS)
        if noun_sensitive:
            return MutationClassification(
                mutation.name, "skip",
                f"sensitive delete: {','.join(noun_sensitive)}")
        return MutationClassification(
            mutation.name, "cleanup", "delete own plants only")
    if sensitive:
        return MutationClassification(
            mutation.name, "skip", f"sensitive: {','.join(sensitive)}")
    paths = field_paths_for_mutation(schema, mutation)
    if not paths:
        return MutationClassification(
            mutation.name, "skip", "no injectable string field")
    noun_rank = next(
        (rank for rank, hint in enumerate(_CONTENT_NOUNS)
         if any(hint in _flat(w) or _flat(w) in hint
                for w in noun_words)),
        None)
    if verb in _CREATE_VERBS:
        priority = noun_rank if noun_rank is not None else 40
        return MutationClassification(
            mutation.name, "content", "create-style mutation",
            paths, priority)
    if verb in _UPDATE_VERBS:
        priority = 50 + (noun_rank if noun_rank is not None else 40)
        return MutationClassification(
            mutation.name, "content", "update-style mutation",
            paths, priority)
    if noun_rank is not None:
        return MutationClassification(
            mutation.name, "content", "content noun mutation",
            paths, 60 + noun_rank)
    return MutationClassification(
        mutation.name, "skip", "no content verb or noun")


def classify_mutations(schema: GraphQLSchema
                       ) -> list[MutationClassification]:
    """All mutation classifications, content first by priority."""
    classified = [classify_mutation(schema, mutation)
                  for mutation in schema.mutation_fields()]
    order = {"content": 0, "cleanup": 1, "skip": 2}
    classified.sort(key=lambda c: (order.get(c.kind, 3), c.priority,
                                   c.mutation))
    return classified


def cleanup_mutation_for(schema: GraphQLSchema,
                         mutation_name: str) -> GraphQLField | None:
    """Delete/remove mutation matching a content mutation's noun."""
    words = split_words(mutation_name)
    verb = words[0] if words else ""
    noun = words[1:] if verb in (_CREATE_VERBS | _UPDATE_VERBS) else words
    if not noun:
        return None
    for candidate in schema.mutation_fields():
        cand_words = split_words(candidate.name)
        if not cand_words or cand_words[0] not in _DELETE_VERBS:
            continue
        if cand_words[1:] == noun:
            if classify_mutation(schema, candidate).kind == "cleanup":
                return candidate
    return None


# ---------------------------------------------------------------------------
# Operation building (pure)
# ---------------------------------------------------------------------------

_OMIT = object()


def _string_filler(name: str) -> str:
    flat = _flat(name)
    if "email" in flat:
        return "lasr-test@example.com"
    if "url" in flat or "link" in flat or "website" in flat:
        return "https://example.com/"
    if "slug" in flat:
        return "lasr-test"
    return "lasrtest"


def filler_for_type(schema: GraphQLSchema | None, type_ref: TypeRef,
                    name: str, depth: int = 0) -> Any:
    """Benign filler value for a required argument or input field."""
    if type_ref.kind == "NON_NULL" and type_ref.of_type is not None:
        return filler_for_type(schema, type_ref.of_type, name, depth)
    if type_ref.kind == "LIST" and type_ref.of_type is not None:
        return [filler_for_type(schema, type_ref.of_type, name, depth)]
    named = type_ref.named_type()
    gql_type = schema.type_named(named) if schema else None
    if gql_type is not None and gql_type.kind == "ENUM":
        return gql_type.enum_values[0] if gql_type.enum_values else "lasrtest"
    if gql_type is not None and gql_type.kind == "INPUT_OBJECT":
        if depth > 3:
            return {}
        out: dict[str, Any] = {}
        for input_field in gql_type.input_fields:
            if input_field.required:
                out[input_field.name] = filler_for_type(
                    schema, input_field.type_ref, input_field.name,
                    depth + 1)
        return out
    flat = _flat(name)
    if named == "Int":
        return 5 if flat in ("rating", "stars", "score") else 1
    if named == "Float":
        return 5.0 if flat in ("rating", "stars", "score") else 1.0
    if named == "Boolean":
        return True
    if named == "ID":
        return "1"
    if named == "DateTime":
        return "2026-01-01T00:00:00Z"
    if named == "Date":
        return "2026-01-01"
    if named == "UUID":
        return "00000000-0000-4000-8000-000000000001"
    if named == "JSON":
        return {}
    if named == "BigInt":
        return "1"
    return _string_filler(name)


def _build_value(schema: GraphQLSchema, type_ref: TypeRef,
                 remaining: tuple[str, ...], target_value: str,
                 name: str, overrides: dict[str, Any],
                 prefix: tuple[str, ...], depth: int = 0) -> Any:
    """Value for one argument/input field, or _OMIT if optional."""
    dotted = ".".join(prefix)
    if dotted in overrides:
        return overrides[dotted]
    if type_ref.kind == "NON_NULL" and type_ref.of_type is not None:
        return _build_value(schema, type_ref.of_type, remaining,
                            target_value, name, overrides, prefix, depth)
    if type_ref.kind == "LIST" and type_ref.of_type is not None:
        inner = _build_value(schema, type_ref.of_type, remaining,
                             target_value, name, overrides, prefix, depth)
        return _OMIT if inner is _OMIT else [inner]
    named = type_ref.named_type()
    gql_type = schema.type_named(named)
    if gql_type is not None and gql_type.kind == "INPUT_OBJECT":
        if depth > 4:
            return {}
        out: dict[str, Any] = {}
        for input_field in gql_type.input_fields:
            child_remaining = remaining[1:] if remaining and \
                remaining[0] == input_field.name else ()
            on_target = bool(remaining) and \
                remaining[0] == input_field.name
            if not (input_field.required or on_target
                    or ".".join((*prefix, input_field.name)) in overrides):
                continue
            value = _build_value(
                schema, input_field.type_ref,
                child_remaining if on_target else (),
                target_value, input_field.name, overrides,
                (*prefix, input_field.name), depth + 1)
            if value is not _OMIT:
                out[input_field.name] = value
        return out
    if not remaining:
        # Leaf of the target path, or a plain required filler. The
        # caller decides omission for optional non-target fields.
        return target_value if prefix and _is_target_leaf(
            prefix, overrides) else filler_for_type(
                schema, type_ref, name, depth)
    return filler_for_type(schema, type_ref, name, depth)


def _is_target_leaf(prefix: tuple[str, ...],
                    overrides: dict[str, Any]) -> bool:
    return overrides.get("__target_path__") == prefix


def build_variables(schema: GraphQLSchema, mutation: GraphQLField,
                    field_path: GraphQLFieldPath, value: str,
                    extra_variables: dict[str, Any] | None = None
                    ) -> dict[str, Any]:
    """Variables dict planting ``value`` at ``field_path``.

    Required arguments and required input fields get benign
    fillers; optional non-target fields are omitted.
    ``extra_variables`` keys are top-level argument names or dotted
    argument paths (``input.authorId``) and win over fillers. Use
    it for foreign keys a filler ``"1"`` cannot satisfy.
    """
    overrides = dict(extra_variables or {})
    overrides["__target_path__"] = field_path.arg_path
    variables: dict[str, Any] = {}
    for arg in mutation.args:
        on_target = bool(field_path.arg_path) and \
            field_path.arg_path[0] == arg.name
        if not (arg.required or on_target or arg.name in overrides):
            continue
        remaining = field_path.arg_path[1:] if on_target else ()
        if on_target and not remaining:
            variables[arg.name] = overrides.get(arg.name, value)
            continue
        built = _build_value(schema, arg.type_ref, remaining, value,
                             arg.name, overrides, (arg.name,))
        if built is not _OMIT:
            variables[arg.name] = built
    return variables


def selection_for(schema: GraphQLSchema | None,
                  type_ref: TypeRef) -> str:
    """Selection set for a mutation/query return type (may be '')."""
    named = type_ref.named_type()
    if named in _SCALAR_TYPES:
        return ""
    gql_type = schema.type_named(named) if schema else None
    if gql_type is None:
        return " { id }"
    if gql_type.kind in ("SCALAR", "ENUM"):
        return ""
    if gql_type.kind == "UNION":
        return " { __typename }"
    fields = gql_type.fields
    for wanted in ("id", "_id"):
        if gql_type.field_named(wanted) is not None:
            return f" {{ {wanted} }}"
    scalar_fields = [
        f.name for f in fields
        if f.type_ref.named_type() in _SCALAR_TYPES
        and not any(a.required for a in f.args)]
    preferred = [n for n in ("success", "ok", "message", "status")
                 if n in scalar_fields]
    chosen = (preferred + [n for n in scalar_fields
                           if n not in preferred])[:3]
    if chosen:
        return " { " + " ".join(chosen) + " }"
    # Payload wrapper: { post { id } } one level deep.
    for fld in fields:
        inner = schema.type_named(fld.type_ref.named_type()) \
            if schema else None
        if inner is not None and inner.field_named("id") is not None \
                and not any(a.required for a in fld.args):
            return f" {{ {fld.name} {{ id }} }}"
    return " { __typename }"


def build_operation_document(operation: str, field: GraphQLField,
                             variables: dict[str, Any],
                             selection: str,
                             operation_name: str = "LasrPlant") -> str:
    """GraphQL document with one variable per supplied argument."""
    declarations: list[str] = []
    assignments: list[str] = []
    for arg in field.args:
        if arg.name not in variables:
            continue
        declarations.append(f"${arg.name}: {arg.type_ref}")
        assignments.append(f"{arg.name}: ${arg.name}")
    decl = f"({', '.join(declarations)})" if declarations else ""
    call = f"({', '.join(assignments)})" if assignments else ""
    return (f"{operation} {operation_name}{decl} "
            f"{{ {field.name}{call}{selection} }}")


def build_mutation(schema: GraphQLSchema, mutation: GraphQLField,
                   field_path: GraphQLFieldPath, value: str,
                   extra_variables: dict[str, Any] | None = None,
                   selection: str | None = None
                   ) -> tuple[str, dict[str, Any]]:
    """(document, variables) planting ``value`` at ``field_path``."""
    variables = build_variables(schema, mutation, field_path, value,
                                extra_variables)
    if selection is None:
        selection = selection_for(schema, mutation.type_ref)
    document = build_operation_document(
        "mutation", mutation, variables, selection)
    return document, variables


def build_assisted_mutation(field_path: GraphQLFieldPath, value: str,
                            extra_variables: dict[str, Any] | None = None
                            ) -> tuple[str, dict[str, Any]]:
    """(document, variables) for an operator-configured mutation.

    Used when introspection is disabled. The top-level argument
    type comes from the config spec (``input_type``) or defaults
    to ``String!`` for a direct argument.
    """
    overrides = dict(extra_variables or {})
    top = field_path.arg_path[0]
    nested: Any = value
    for part in reversed(field_path.arg_path[1:]):
        nested = {part: nested}
    variables: dict[str, Any] = {top: overrides.pop(top, nested)}
    for key, val in overrides.items():
        if "." in key:
            parts = key.split(".")
            node = variables.setdefault(parts[0], {})
            if isinstance(node, dict):
                for part in parts[1:-1]:
                    node = node.setdefault(part, {})
                node[parts[-1]] = val
        else:
            variables[key] = val
    arg_type = field_path.arg_type or "String!"
    declarations = [f"${top}: {arg_type}"]
    assignments = [f"{top}: ${top}"]
    for key in variables:
        if key == top:
            continue
        declarations.append(f"${key}: String")
        assignments.append(f"{key}: ${key}")
    selection = field_path.selection
    if selection is None:
        selection = " { id }"
    document = (
        f"mutation LasrPlant({', '.join(declarations)}) "
        f"{{ {field_path.mutation}({', '.join(assignments)})"
        f"{selection} }}")
    return document, variables


def assisted_field_path(spec: dict[str, Any]) -> GraphQLFieldPath | None:
    """Field path from an operator config mutation spec, or None.

    Spec: ``{"mutation": "createPost", "field": "input.body",
    "input_type": "CreatePostInput", "selection": " { id }"}``.
    ``field`` may also be a list. Sensitive mutation names are
    rejected even in assisted mode.
    """
    mutation = str(spec.get("mutation") or spec.get("name") or "")
    raw_field = spec.get("field") or spec.get("field_path") or ""
    if isinstance(raw_field, (list, tuple)):
        arg_path = tuple(str(p) for p in raw_field if str(p))
    else:
        arg_path = tuple(p for p in str(raw_field).split(".") if p)
    if not mutation or not arg_path:
        return None
    words = split_words(mutation)
    if words and words[0] in _DELETE_VERBS:
        return None
    if set(words) & _SENSITIVE_WORDS:
        return None
    if not _field_injectable(arg_path[-1]):
        return None
    input_type = str(spec.get("input_type") or "")
    arg_type = str(spec.get("arg_type") or "")
    if not arg_type and input_type and len(arg_path) > 1:
        arg_type = input_type if input_type.endswith("!") \
            else input_type + "!"
    cleanup = str(spec.get("cleanup_mutation") or "") or None
    if cleanup and set(split_words(cleanup)) & _SENSITIVE_WORDS:
        cleanup = None
    return GraphQLFieldPath(
        mutation=mutation, arg_path=arg_path, arg_type=arg_type,
        assisted=True, selection=spec.get("selection"),
        cleanup_mutation=cleanup,
        cleanup_arg=str(spec.get("cleanup_arg") or "id"))


def build_cleanup_mutation(schema: GraphQLSchema,
                           cleanup: GraphQLField, plant_id: Any,
                           extra_variables: dict[str, Any] | None = None
                           ) -> tuple[str, dict[str, Any]] | None:
    """(document, variables) deleting one own plant by id, or None.

    Handles ``deletePost(id: ID!)`` and
    ``deletePost(input: DeletePostInput!)`` with an id input field.
    """
    overrides = dict(extra_variables or {})
    variables: dict[str, Any] = {}
    placed = False
    for arg in cleanup.args:
        named = arg.type_ref.named_type()
        gql_type = schema.type_named(named)
        if named in ("ID", "String", "Int") and not placed and (
                "id" in _flat(arg.name) or len(cleanup.args) == 1):
            variables[arg.name] = plant_id
            placed = True
        elif gql_type is not None and gql_type.kind == "INPUT_OBJECT" \
                and not placed:
            inner: dict[str, Any] = {}
            for input_field in gql_type.input_fields:
                if "id" in _flat(input_field.name) and not placed:
                    inner[input_field.name] = plant_id
                    placed = True
                elif input_field.required:
                    inner[input_field.name] = filler_for_type(
                        schema, input_field.type_ref, input_field.name)
            if inner:
                variables[arg.name] = inner
        elif arg.required:
            variables[arg.name] = filler_for_type(
                schema, arg.type_ref, arg.name)
    if not placed:
        return None
    for key, val in overrides.items():
        if "." not in key:
            variables.setdefault(key, val)
    document = build_operation_document(
        "mutation", cleanup, variables,
        selection_for(schema, cleanup.type_ref),
        operation_name="LasrCleanup")
    return document, variables


def find_readback_query(schema: GraphQLSchema,
                        field_path: GraphQLFieldPath
                        ) -> GraphQLField | None:
    """Query field likely to list the planted content, or None.

    Prefers list queries whose item type carries the leaf field and
    whose name matches the mutation noun, with no required ID
    argument (a single-item query cannot prove storage of a new
    plant without knowing its id).
    """
    words = split_words(field_path.mutation)
    verb = words[0] if words else ""
    noun = words[1:] if verb in (_CREATE_VERBS | _UPDATE_VERBS) else words
    best: tuple[int, GraphQLField] | None = None
    for query in schema.query_fields():
        if any(arg.required and arg.type_ref.named_type() == "ID"
               for arg in query.args):
            continue
        item_type = schema.type_named(query.type_ref.named_type())
        if item_type is None or \
                item_type.field_named(field_path.leaf) is None:
            continue
        query_words = split_words(query.name)
        score = 10
        if noun and any(w in query_words or w + "s" in query_words
                        or w.rstrip("s") in query_words for w in noun):
            score -= 5
        if query.type_ref.is_list():
            score -= 3
        if not any(arg.required for arg in query.args):
            score -= 2
        if best is None or score < best[0]:
            best = (score, query)
    return best[1] if best else None


def build_readback_query(schema: GraphQLSchema, query: GraphQLField,
                         leaf: str) -> tuple[str, dict[str, Any]]:
    """(document, variables) reading planted content back."""
    item_type = schema.type_named(query.type_ref.named_type())
    selected = ["id"] if item_type and \
        item_type.field_named("id") is not None else []
    if leaf not in selected:
        selected.append(leaf)
    for extra in ("title", "name"):
        if item_type and item_type.field_named(extra) is not None \
                and extra not in selected:
            selected.append(extra)
    variables: dict[str, Any] = {}
    for arg in query.args:
        if arg.required:
            variables[arg.name] = filler_for_type(
                schema, arg.type_ref, arg.name)
    document = build_operation_document(
        "query", query, variables,
        " { " + " ".join(selected) + " }",
        operation_name="LasrReadback")
    return document, variables


def extract_plant_id(payload: Any, mutation_name: str) -> Any:
    """Id of a created plant from a mutation response, or None."""
    data = payload.get("data") if isinstance(payload, dict) else None
    node = data.get(mutation_name) if isinstance(data, dict) else None
    return _find_id(node)


def _find_id(node: Any, depth: int = 0) -> Any:
    if depth > 4:
        return None
    if isinstance(node, dict):
        for key in ("id", "_id", "postId", "commentId"):
            value = node.get(key)
            if isinstance(value, (int, str)) and str(value):
                return value
        for value in node.values():
            found = _find_id(value, depth + 1)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _find_id(item, depth + 1)
            if found is not None:
                return found
    return None


def default_payloads(nonce: str) -> list[dict[str, str]]:
    """Stored-content payload ladder embedding the canary nonce.

    Same shapes as the scanner DOM ladder; the coordinator may
    inject ``dom_payloads`` instead via ``payloads_fn``.
    """
    from .browser import xss_canary_js

    js = xss_canary_js(nonce)
    entries = [
        ("graphql-img-onerror", f'<img src=x onerror="{js}">'),
        ("graphql-svg-onload", f'<svg onload="{js}">'),
        ("graphql-iframe-javascript",
         f'<iframe src="javascript:{js}"></iframe>'),
        ("graphql-details-ontoggle",
         f'<details open ontoggle="{js}">x</details>'),
        ("graphql-autofocus-onfocus",
         f'<input autofocus onfocus="{js}">'),
        ("graphql-math-annotation",
         f'<math><annotation-xml encoding="text/html">'
         f'<img src=x onerror="{js}"></annotation-xml></math>'),
        ("graphql-video-source-onerror",
         f'<video><source onerror="{js}"></video>'),
        ("graphql-body-onload", f'<body onload="{js}">'),
    ]
    return [{"name": name, "payload": payload}
            for name, payload in entries]


# ---------------------------------------------------------------------------
# Lane runner (dependencies injected by the coordinator)
# ---------------------------------------------------------------------------

@dataclass
class GraphQLLaneConfig:
    seeds: list[str]
    bundle_texts: Any = ()
    network_urls: Any = ()
    api_paths: Any = ()
    config_endpoints: Any = ()
    # Assisted mutations for introspection-disabled endpoints:
    # [{"mutation": "createPost", "field": "input.body",
    #   "input_type": "CreatePostInput"}]
    config_mutations: Any = ()
    extra_variables: dict[str, Any] = field(default_factory=dict)
    render_urls: Any = ()  # list[str] or callable(endpoint, path)->list
    max_endpoint_probes: int = 12
    max_endpoints: int = 2
    max_mutations: int = 12
    max_field_paths_per_mutation: int = 2
    max_plants: int = 20
    max_payloads_per_point: int = 8
    max_bypass_attempts: int = 24
    browser: bool = True
    dom_wait_ms: int = 2500
    advance_clicks: int = 30
    include_default_paths: bool = True


@dataclass
class GraphQLResponse:
    status: int
    parsed: Any = None
    body: str = ""
    error: str = ""

    @property
    def errors(self) -> list[str]:
        return graphql_errors(self.parsed)

    def field_data(self, name: str) -> Any:
        data = self.parsed.get("data") \
            if isinstance(self.parsed, dict) else None
        return data.get(name) if isinstance(data, dict) else None


class _BudgetStop(Exception):
    pass


def _call_supported(fn: Callable[..., Any], args: tuple,
                    kwargs: dict[str, Any]) -> Any:
    """Call fn with only the kwargs its signature accepts."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    if not any(p.kind == inspect.Parameter.VAR_POSITIONAL
               for p in params.values()):
        positional = [p for p in params.values() if p.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD)]
        args = args[:len(positional)]
    if any(p.kind == inspect.Parameter.VAR_KEYWORD
           for p in params.values()):
        return fn(*args, **kwargs)
    supported = {k: v for k, v in kwargs.items() if k in params}
    return fn(*args, **supported)


class GraphQLXssLane:
    """Plant markers/payloads through GraphQL mutations, confirm render.

    Dependencies are injected; see the module docstring for the
    coordinator wiring. ``fetcher`` is required. Everything else
    has a safe default: no confirmer means marker-only reflected
    findings, no render checker means HTTP/read-back render checks.
    """

    def __init__(self, config: GraphQLLaneConfig, *, fetcher: Any,
                 confirmer: Any = None,
                 confirm_render: Callable[..., Any] | None = None,
                 render_checker: Callable[..., Any] | None = None,
                 payloads_fn: Callable[[str], list[dict[str, str]]]
                 | None = None,
                 bypass_fn: Callable[..., Any] | None = None,
                 plant_registry: Callable[[dict[str, Any]], None]
                 | None = None,
                 can_plant: Callable[[], bool] | None = None,
                 bump: Callable[[str], None] | None = None,
                 headers_provider: Callable[[str | None],
                                            dict[str, str]] | None = None,
                 planter: str | None = "A",
                 viewer: str | None = "B"):
        self.config = config
        self.fetcher = fetcher
        self.confirmer = confirmer
        self.confirm_render = confirm_render
        self.render_checker = render_checker
        self.payloads_fn = payloads_fn or default_payloads
        self.bypass_fn = bypass_fn
        self.plant_registry = plant_registry
        self.can_plant = can_plant
        self._bump_callback = bump
        self.headers_provider = headers_provider
        self.planter = planter
        self.viewer = viewer
        self.plants: list[dict[str, Any]] = []
        self.stats: dict[str, Any] = {
            "graphql_enabled": True,
            "graphql_endpoints_probed": 0,
            "graphql_endpoints_found": 0,
            "graphql_introspection_enabled": 0,
            "graphql_introspection_disabled": 0,
            "graphql_mutations_content": 0,
            "graphql_mutations_skipped": 0,
            "graphql_mutations_cleanup": 0,
            "graphql_plants": 0,
            "graphql_rendered": 0,
            "graphql_confirmed": 0,
            "graphql_browser_confirms": 0,
            "graphql_fetch_errors": 0,
            "budget_exhausted": False,
        }
        self.discovery: dict[str, Any] = {
            "graphql_endpoints": [],
            "graphql_schemas": {},
            "graphql_mutations": [],
        }
        self._schemas: dict[str, GraphQLSchema] = {}
        self._plant_count = 0

    # -- plumbing ------------------------------------------------------

    def _bump(self, key: str) -> None:
        self.stats[key] = self.stats.get(key, 0) + 1
        if self._bump_callback is not None:
            try:
                self._bump_callback(key)
            except Exception:
                pass

    def _headers(self, identity: str | None) -> dict[str, str]:
        if self.headers_provider is None:
            return {}
        try:
            return dict(self.headers_provider(identity) or {})
        except Exception:
            return {}

    def _normalize(self, result: Any) -> GraphQLResponse:
        if isinstance(result, GraphQLResponse):
            return result
        if isinstance(result, tuple):
            status = int(result[0]) if result else 0
            parsed = result[1] if len(result) > 1 else None
            body = str(result[2]) if len(result) > 2 else ""
            if isinstance(parsed, str) and not body:
                body, parsed = parsed, None
            if parsed is None and body:
                try:
                    parsed = json.loads(body)
                except ValueError:
                    parsed = None
            return GraphQLResponse(status=status, parsed=parsed, body=body)
        if isinstance(result, dict):
            if "status" in result or "body" in result:
                body = str(result.get("body") or "")
                parsed = result.get("parsed")
                if parsed is None and body:
                    try:
                        parsed = json.loads(body)
                    except ValueError:
                        parsed = None
                return GraphQLResponse(
                    status=int(result.get("status") or 0),
                    parsed=parsed, body=body)
            return GraphQLResponse(status=200, parsed=result,
                                   body=json.dumps(result))
        status = int(getattr(result, "status", 0) or 0)
        body = str(getattr(result, "body", "") or "")
        parsed = None
        if body:
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
        return GraphQLResponse(status=status, parsed=parsed, body=body)

    def _graphql(self, url: str, document: str,
                 variables: dict[str, Any], identity: str | None,
                 operation_name: str | None = None) -> GraphQLResponse:
        payload: dict[str, Any] = {"query": document,
                                   "variables": variables}
        if operation_name:
            payload["operationName"] = operation_name
        headers = self._headers(identity)
        fetcher = self.fetcher
        try:
            post_json = getattr(fetcher, "post_json", None)
            graphql_fn = getattr(fetcher, "graphql", None)
            request_json = getattr(fetcher, "request_json", None)
            if headers and (post_json is not None
                            or graphql_fn is not None):
                fn = post_json if post_json is not None else graphql_fn
                assert fn is not None
                result = _call_supported(
                    fn, (url, payload),
                    {"identity": identity, "headers": headers})
            elif request_json is not None:
                result = _call_supported(
                    request_json, ("POST", url, payload),
                    {"identity": identity})
            elif post_json is not None:
                result = _call_supported(
                    post_json, (url, payload),
                    {"identity": identity, "headers": headers})
            elif graphql_fn is not None:
                result = _call_supported(
                    graphql_fn, (url, payload),
                    {"identity": identity, "headers": headers})
            elif callable(fetcher):
                result = _call_supported(
                    fetcher, (url, payload),
                    {"identity": identity, "headers": headers})
            else:
                return GraphQLResponse(
                    status=0, error="fetcher has no JSON POST protocol")
        except Exception as exc:
            if type(exc).__name__ == "BudgetExhausted":
                self.stats["budget_exhausted"] = True
                raise _BudgetStop(str(exc)) from exc
            self._bump("graphql_fetch_errors")
            return GraphQLResponse(
                status=0, error=f"{type(exc).__name__}: {exc}")
        return self._normalize(result)

    def _fetch_page(self, url: str,
                    identity: str | None) -> GraphQLResponse | None:
        fetch = getattr(self.fetcher, "fetch", None)
        if fetch is None:
            return None
        try:
            result = _call_supported(fetch, (url,),
                                     {"identity": identity})
        except Exception as exc:
            if type(exc).__name__ == "BudgetExhausted":
                self.stats["budget_exhausted"] = True
                raise _BudgetStop(str(exc)) from exc
            self._bump("graphql_fetch_errors")
            return GraphQLResponse(
                status=0, error=f"{type(exc).__name__}: {exc}")
        return self._normalize(result)

    # -- discovery and introspection -----------------------------------

    def discover(self) -> list[GraphQLEndpoint]:
        endpoints = discover_graphql_endpoints(
            self.config.seeds,
            bundle_texts=self.config.bundle_texts,
            network_urls=self.config.network_urls,
            config_endpoints=self.config.config_endpoints,
            api_paths=self.config.api_paths,
            include_defaults=self.config.include_default_paths)
        self.discovery["graphql_endpoints"] = [
            e.public() for e in endpoints]
        return endpoints

    def probe_endpoint(self, endpoint: GraphQLEndpoint) -> GraphQLSchema:
        """Introspect one endpoint; record enabled/disabled outcome."""
        self._bump("graphql_endpoints_probed")
        response = self._graphql(
            endpoint.url, _INTROSPECTION_QUERY, {}, self.planter,
            operation_name="IntrospectionQuery")
        if response.status in (401, 403) and self.planter is not None:
            retry = self._graphql(
                endpoint.url, _INTROSPECTION_QUERY, {}, None,
                operation_name="IntrospectionQuery")
            if retry.status not in (401, 403):
                response = retry
        schema = parse_introspection(response.parsed, response.status)
        if response.error and not schema.enabled:
            schema.reason = "fetch_error"
            schema.errors = [response.error]
        self._schemas[endpoint.url] = schema
        self.discovery["graphql_schemas"][endpoint.url] = schema.public()
        if schema.enabled:
            self._bump("graphql_introspection_enabled")
        elif schema.reason == "disabled":
            self._bump("graphql_introspection_disabled")
        return schema

    @staticmethod
    def _is_graphql_response(schema: GraphQLSchema) -> bool:
        return schema.enabled or schema.reason in (
            "disabled", "graphql_error")

    # -- planting --------------------------------------------------------

    def _plant_allowed(self) -> bool:
        if self._plant_count >= self.config.max_plants:
            return False
        if self.can_plant is not None:
            try:
                return bool(self.can_plant())
            except Exception:
                return False
        return True

    def _plant(self, endpoint: GraphQLEndpoint,
               schema: GraphQLSchema | None,
               field_path: GraphQLFieldPath, value: str, kind: str,
               token: str | None = None
               ) -> tuple[GraphQLResponse, dict[str, Any]] | None:
        if not self._plant_allowed():
            return None
        mutation = None
        if schema is not None and schema.enabled:
            root = schema.types.get(schema.mutation_type or "")
            mutation = root.field_named(field_path.mutation) \
                if root else None
        if mutation is not None and schema is not None:
            document, variables = build_mutation(
                schema, mutation, field_path, value,
                self.config.extra_variables)
        elif field_path.assisted:
            document, variables = build_assisted_mutation(
                field_path, value, self.config.extra_variables)
        else:
            return None
        response = self._graphql(endpoint.url, document, variables,
                                 self.planter,
                                 operation_name="LasrPlant")
        plant: dict[str, Any] = {
            "kind": kind,
            "token": token or value,
            "endpoint": endpoint.url,
            "page_url": None,
            "field": field_path.parameter,
            "status_code": response.status,
            "planter_identity": self.planter or "anonymous",
            "render_url": None,
            "cleanup_status": "pending",
            "api": False,
            "graphql": True,
            "method": "POST",
            "mutation": field_path.mutation,
            "field_path": list(field_path.arg_path),
            "cleanup_mutation": field_path.cleanup_mutation,
            "cleanup_arg": field_path.cleanup_arg,
            "plant_id": extract_plant_id(response.parsed,
                                         field_path.mutation),
            "plant_succeeded": None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.plants.append(plant)
        self._plant_count += 1
        self._bump("graphql_plants")
        if self.plant_registry is not None:
            try:
                self.plant_registry(plant)
            except Exception:
                pass
        return response, plant

    @staticmethod
    def _plant_succeeded(response: GraphQLResponse,
                         field_path: GraphQLFieldPath,
                         marker: str = "") -> bool:
        if response.status not in (200, 201, 202):
            return False
        if response.field_data(field_path.mutation) is not None:
            return True
        if marker and marker in response.body and not response.errors:
            return True
        return not response.errors and response.parsed is not None

    # -- render check ----------------------------------------------------

    def _render_candidates(self, endpoint: GraphQLEndpoint,
                           field_path: GraphQLFieldPath) -> list[str]:
        raw = self.config.render_urls
        urls: list[str] = []
        if callable(raw):
            try:
                urls = [str(u) for u in raw(endpoint, field_path) or ()]
            except Exception:
                urls = []
        else:
            urls = [str(u) for u in raw or ()]
        base = _origin(self.config.seeds[0]) if self.config.seeds \
            else endpoint.url
        for route in endpoint.render_routes:
            urls.append(route if route.startswith("http")
                        else urljoin(base, "/" + route.lstrip("/")))
        for seed in self.config.seeds[:2]:
            if seed not in urls:
                urls.append(seed)
        out: list[str] = []
        for url in urls:
            if url and url != endpoint.url and url not in out:
                out.append(url)
        return out

    def _readback(self, endpoint: GraphQLEndpoint,
                  schema: GraphQLSchema | None,
                  field_path: GraphQLFieldPath,
                  identity: str | None) -> GraphQLResponse | None:
        if schema is None or not schema.enabled:
            return None
        query = find_readback_query(schema, field_path)
        if query is None:
            return None
        document, variables = build_readback_query(
            schema, query, field_path.leaf)
        return self._graphql(endpoint.url, document, variables,
                             identity, operation_name="LasrReadback")

    def _find_render(self, endpoint: GraphQLEndpoint,
                     schema: GraphQLSchema | None,
                     field_path: GraphQLFieldPath, marker: str
                     ) -> tuple[str, str, str] | None:
        """(render_url, render_via, http_body) or None, as viewer."""
        candidates = self._render_candidates(endpoint, field_path)
        if self.render_checker is not None:
            try:
                result = _call_supported(
                    self.render_checker,
                    (marker, endpoint, field_path, candidates), {})
            except _BudgetStop:
                raise
            except Exception:
                result = None
            normalized = self._normalize_render(result, candidates)
            if normalized is not None:
                return normalized
        for url in candidates:
            response = self._fetch_page(url, self.viewer)
            if response is not None and response.status == 200 \
                    and marker in response.body:
                return url, "http-render", response.body
        readback = self._readback(endpoint, schema, field_path,
                                  self.viewer)
        if readback is not None and readback.status == 200 \
                and marker in readback.body:
            render_url = candidates[0] if candidates else endpoint.url
            return render_url, "graphql-readback", ""
        return None

    @staticmethod
    def _normalize_render(result: Any,
                          candidates: list[str]
                          ) -> tuple[str, str, str] | None:
        if not result:
            return None
        if isinstance(result, str):
            return result, "spa-route", ""
        if isinstance(result, (tuple, list)) and result:
            url = str(result[0])
            via = str(result[1]) if len(result) > 1 else "spa-route"
            return url, via, ""
        if isinstance(result, dict):
            if result.get("landed") is False:
                return None
            found_url = result.get("render_url") or result.get("url")
            if not found_url and candidates:
                found_url = candidates[0]
            if not found_url:
                return None
            via = result.get("render_via") or result.get("via") \
                or "spa-route"
            return str(found_url), str(via), str(result.get("body") or "")
        return None

    # -- confirmation ------------------------------------------------------

    def _confirm(self, render_url: str, nonce: str) -> dict[str, Any]:
        self._bump("graphql_browser_confirms")
        if self.confirm_render is not None:
            result = _call_supported(
                self.confirm_render, (render_url, nonce), {})
            return dict(result or {})
        if self.confirmer is None:
            return {"executed": False, "error": "no_confirmer"}
        result = _call_supported(
            self.confirmer, (render_url, nonce),
            {"reset_url": render_url, "wait_ms": self.config.dom_wait_ms,
             "advance_clicks": self.config.advance_clicks})
        return dict(result or {})

    def _has_confirmer(self) -> bool:
        return self.config.browser and (
            self.confirm_render is not None or self.confirmer is not None)

    # -- cleanup -----------------------------------------------------------

    def cleanup_plants(self, endpoint: GraphQLEndpoint,
                       schema: GraphQLSchema | None,
                       field_path: GraphQLFieldPath) -> str:
        """Delete this lane's pending plants for one field path.

        Only ids returned by this lane's own plant mutations are
        deleted, as the planter identity. Status vocabulary matches
        the API lane: cleaned, not_cleaned, no_delete_path,
        not_present, plus attempted_unverified when no read-back
        query exists to verify removal.
        """
        mine = [p for p in self.plants
                if p.get("graphql") and p["field"] == field_path.parameter
                and p["endpoint"] == endpoint.url
                and p["cleanup_status"] == "pending"]
        if not mine:
            return "cleaned"
        cleanup = cleanup_mutation_for(schema, field_path.mutation) \
            if schema is not None and schema.enabled else None
        attempted = False
        delete_ok = False
        if cleanup is None and field_path.cleanup_mutation:
            for plant in mine:
                if plant.get("plant_id") is None:
                    continue
                arg = field_path.cleanup_arg
                document = (
                    f"mutation LasrCleanup(${arg}: ID!) "
                    f"{{ {field_path.cleanup_mutation}"
                    f"({arg}: ${arg}) }}")
                response = self._graphql(
                    endpoint.url, document, {arg: plant["plant_id"]},
                    self.planter, operation_name="LasrCleanup")
                attempted = True
                if response.status in (200, 201, 202) \
                        and not response.errors:
                    delete_ok = True
        if cleanup is not None and schema is not None:
            for plant in mine:
                if plant.get("plant_id") is None:
                    continue
                built = build_cleanup_mutation(
                    schema, cleanup, plant["plant_id"],
                    self.config.extra_variables)
                if built is None:
                    continue
                document, variables = built
                response = self._graphql(
                    endpoint.url, document, variables, self.planter,
                    operation_name="LasrCleanup")
                attempted = True
                if response.status in (200, 201, 202) \
                        and not response.errors:
                    delete_ok = True
        if not attempted:
            # A plant the server rejected stored nothing; a plant
            # that succeeded without returning an id may still be
            # stored and honestly has no delete path here.
            status = "not_present" if all(
                p.get("plant_succeeded") is False for p in mine) \
                else "no_delete_path"
        else:
            readback = self._readback(endpoint, schema, field_path,
                                      self.viewer)
            tokens = [str(p["token"]) for p in mine if p.get("token")]
            if readback is not None and readback.status == 200 \
                    and readback.body:
                status = "cleaned" if not any(
                    token in readback.body for token in tokens) \
                    else "not_cleaned"
            elif delete_ok:
                status = "attempted_unverified"
            else:
                status = "not_cleaned"
        for plant in mine:
            plant["cleanup_status"] = status
        return status

    def cleanup_all(self) -> None:
        """Best effort cleanup of every pending plant in this lane."""
        seen: set[tuple[str, str]] = set()
        for plant in list(self.plants):
            if plant["cleanup_status"] != "pending":
                continue
            key = (plant["endpoint"], plant["field"])
            if key in seen:
                continue
            seen.add(key)
            endpoint = GraphQLEndpoint(url=plant["endpoint"],
                                       source="cleanup")
            field_path = GraphQLFieldPath(
                mutation=plant["mutation"],
                arg_path=tuple(plant["field_path"]),
                cleanup_mutation=plant.get("cleanup_mutation"),
                cleanup_arg=plant.get("cleanup_arg") or "id")
            try:
                self.cleanup_plants(
                    endpoint, self._schemas.get(plant["endpoint"]),
                    field_path)
            except _BudgetStop:
                return

    # -- one field path ----------------------------------------------------

    def test_field_path(self, endpoint: GraphQLEndpoint,
                        schema: GraphQLSchema | None,
                        field_path: GraphQLFieldPath,
                        source: str | None = None
                        ) -> dict[str, Any] | None:
        """Plant marker, find render, plant payloads, confirm, clean up."""
        marker = "lasrgql" + secrets.token_hex(4)
        planted = self._plant(
            endpoint, schema, field_path,
            marker + PROBE_CHARS + marker, "marker", token=marker)
        if planted is None:
            return None
        response, _plant = planted
        _plant["plant_succeeded"] = self._plant_succeeded(
            response, field_path, marker)
        if not _plant["plant_succeeded"]:
            self.cleanup_plants(endpoint, schema, field_path)
            return None
        found = self._find_render(endpoint, schema, field_path, marker)
        if found is None:
            self.cleanup_plants(endpoint, schema, field_path)
            return None
        render_url, render_via, http_body = found
        self._bump("graphql_rendered")
        for plant in self.plants:
            if plant.get("graphql") \
                    and plant["field"] == field_path.parameter \
                    and plant["endpoint"] == endpoint.url:
                plant["render_url"] = render_url
        cleanup = cleanup_mutation_for(schema, field_path.mutation) \
            if schema is not None and schema.enabled else None
        finding: dict[str, Any] = {
            "type": "stored-graphql",
            "url": endpoint.url,
            "method": "POST",
            "source": source or endpoint.source,
            "render_url": render_url,
            "render_via": render_via,
            "parameter": field_path.parameter,
            "location": "stored-graphql",
            "contexts": ["dom"],
            "chars": _probe_chars(http_body, marker),
            "occurrences": 1,
            "status": "reflected",
            "payload": None,
            "payload_name": None,
            "nonce": None,
            "signals": None,
            "screenshot": None,
            "negative_control": None,
            "planter_identity": self.planter or "anonymous",
            "viewer_identity": self.viewer or "anonymous",
            "marker": marker,
            "tier1_attempts": 0,
            "bypass_attempts": 0,
            "graphql": {
                "endpoint": endpoint.url,
                "mutation": field_path.mutation,
                "field_path": list(field_path.arg_path),
                "leaf_field": field_path.leaf,
                "assisted": field_path.assisted,
                "introspection": "enabled" if schema is not None
                and schema.enabled else "disabled",
                "cleanup_mutation": cleanup.name if cleanup
                else field_path.cleanup_mutation,
                "plant_id": _plant.get("plant_id"),
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        # Payload ladder only on a page/DOM render surface, never
        # on GraphQL read-back alone (storage proof, not a sink).
        page_render = render_via != "graphql-readback" or bool(
            endpoint.render_routes or self.config.render_urls)
        if self._has_confirmer() and page_render:
            self._run_ladder(endpoint, schema, field_path, finding,
                             render_url, marker)
        finding["cleanup_status"] = self.cleanup_plants(
            endpoint, schema, field_path)
        if finding["status"] == "confirmed":
            self._bump("graphql_confirmed")
        return finding

    def _run_ladder(self, endpoint: GraphQLEndpoint,
                    schema: GraphQLSchema | None,
                    field_path: GraphQLFieldPath,
                    finding: dict[str, Any], render_url: str,
                    marker: str) -> None:
        nonce = "lasr" + secrets.token_hex(6)
        entries = [{"name": e["name"], "payload": e["payload"],
                    "nonce": nonce, "tier": 1, "technique": None}
                   for e in self.payloads_fn(nonce)
                   [:self.config.max_payloads_per_point]]
        executed: tuple[dict[str, Any], dict[str, Any]] | None = None
        index = 0
        while index < len(entries):
            entry = entries[index]
            index += 1
            if entry["tier"] == 1:
                finding["tier1_attempts"] += 1
            else:
                finding["bypass_attempts"] += 1
            planted = self._plant(endpoint, schema, field_path,
                                  str(entry["payload"] or ""), "payload",
                                  token=str(entry["nonce"] or ""))
            if planted is None:
                break
            _response, plant = planted
            plant["plant_succeeded"] = self._plant_succeeded(
                _response, field_path)
            plant["nonce"] = entry["nonce"]
            plant["render_url"] = render_url
            if entry["tier"] == 2:
                plant["bypass_technique"] = entry.get("technique")
            verdict = self._confirm(render_url, str(entry["nonce"] or ""))
            if verdict.get("executed"):
                executed = (entry, verdict)
                break
            if index == len(entries) and entry["tier"] == 1 \
                    and self.bypass_fn is not None \
                    and self.config.max_bypass_attempts > 0:
                entries.extend(self._bypass_entries(
                    endpoint, schema, field_path, finding, marker))
        if executed is None:
            return
        entry, verdict = executed
        benign = "lasrbenign" + secrets.token_hex(4)
        planted = self._plant(endpoint, schema, field_path, benign,
                              "negative-control", token=benign)
        if planted is not None:
            planted[1]["render_url"] = render_url
        control_nonce = "lasr" + secrets.token_hex(6)
        control = self._confirm(render_url, control_nonce)
        finding.update({
            "payload": entry["payload"],
            "payload_name": entry["name"],
            "context": "dom",
            "probe_url": render_url,
            "nonce": entry["nonce"],
            "signals": verdict.get("signals"),
            "screenshot": verdict.get("screenshot"),
            "evidence_sha256": verdict.get("evidence_sha256"),
            "negative_control": {
                "executed": bool(control.get("executed")),
                "nonce": control_nonce},
            "status": "suspect" if control.get("executed")
            else "confirmed",
            "payload_tier": entry["tier"],
            "bypass_technique": entry.get("technique"),
        })

    def _bypass_entries(self, endpoint: GraphQLEndpoint,
                        schema: GraphQLSchema | None,
                        field_path: GraphQLFieldPath,
                        finding: dict[str, Any], marker: str
                        ) -> list[dict[str, Any]]:
        readback = self._readback(endpoint, schema, field_path,
                                  self.viewer)
        observations = [{
            "payload": marker,
            "status": readback.status if readback else 0,
            "body": readback.body if readback else "",
            "nonce": marker,
        }]
        if self.bypass_fn is None:
            return []
        try:
            variants = self.bypass_fn(finding, observations) or []
        except Exception:
            return []
        entries: list[dict[str, Any]] = []
        for variant in variants[:self.config.max_bypass_attempts]:
            entries.append({
                "name": variant.get("name"),
                "payload": variant.get("payload"),
                "nonce": variant.get("nonce")
                or "lasr" + secrets.token_hex(6),
                "tier": 2,
                "technique": variant.get("technique"),
            })
        return entries

    # -- lane entry point ----------------------------------------------------

    def run(self) -> list[dict[str, Any]]:
        """Discover, introspect, classify, plant/render/confirm."""
        findings: list[dict[str, Any]] = []
        try:
            candidates = self.discover()
            tested = 0
            probed = 0
            for endpoint in candidates:
                if tested >= self.config.max_endpoints:
                    break
                if probed >= self.config.max_endpoint_probes:
                    break
                probed += 1
                schema = self.probe_endpoint(endpoint)
                if not self._is_graphql_response(schema):
                    continue
                self._bump("graphql_endpoints_found")
                tested += 1
                findings.extend(self._test_endpoint(endpoint, schema))
                # One real GraphQL endpoint is enough unless the
                # operator configured more endpoints explicitly.
                remaining_config = any(
                    e.source == "config"
                    for e in candidates[candidates.index(endpoint) + 1:])
                if not remaining_config:
                    break
        except _BudgetStop:
            pass
        finally:
            self.cleanup_all()
        return findings

    def _test_endpoint(self, endpoint: GraphQLEndpoint,
                       schema: GraphQLSchema) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        work: list[tuple[str, list[GraphQLFieldPath], str]] = []
        if schema.enabled:
            classified = classify_mutations(schema)
            self.discovery["graphql_mutations"].extend(
                c.public() for c in classified)
            for item in classified:
                if item.kind == "content":
                    self._bump("graphql_mutations_content")
                elif item.kind == "cleanup":
                    self._bump("graphql_mutations_cleanup")
                else:
                    self._bump("graphql_mutations_skipped")
            content = [c for c in classified if c.kind == "content"]
            for item in content[:self.config.max_mutations]:
                work.append((item.mutation, item.field_paths,
                             endpoint.source))
        else:
            # Introspection disabled or erroring: assisted config
            # mutations only, never guessed mutation names.
            for spec in self.config.config_mutations or ():
                if not isinstance(spec, dict):
                    continue
                spec_endpoint = str(spec.get("endpoint") or "")
                if spec_endpoint and spec_endpoint not in (
                        endpoint.url, urlsplit(endpoint.url).path):
                    continue
                field_path = assisted_field_path(spec)
                if field_path is not None:
                    work.append((field_path.mutation, [field_path],
                                 "config"))
            # Merge assisted paths for the same mutation.
            merged: dict[str, list[GraphQLFieldPath]] = {}
            for mutation, paths, _source in work:
                merged.setdefault(mutation, []).extend(paths)
            work = [(mutation, paths, "config")
                    for mutation, paths in merged.items()]
            work = work[:self.config.max_mutations]
        for _mutation, paths, source in work:
            for field_path in paths[
                    :self.config.max_field_paths_per_mutation]:
                if not self._plant_allowed():
                    return findings
                finding = self.test_field_path(
                    endpoint, schema, field_path, source=source)
                if finding is None:
                    continue
                findings.append(finding)
                if finding["status"] == "confirmed":
                    break  # one confirmed field per mutation is enough
        return findings


# Short alias for coordinator convenience.
GraphQLLane = GraphQLXssLane


def _probe_chars(body: str, marker: str) -> dict[str, str]:
    """Raw/encoded/stripped probe chars between two markers."""
    if not body or body.count(marker) < 2:
        return {}
    first = body.index(marker) + len(marker)
    second = body.index(marker, first)
    segment = body[first:second]
    lowered = segment.lower()
    encoded_forms = {
        "<": ("&lt;", "&#60;", "&#x3c;"),
        ">": ("&gt;", "&#62;", "&#x3e;"),
        '"': ("&quot;", "&#34;", "&#x22;"),
        "'": ("&#39;", "&apos;", "&#x27;"),
        "`": ("&#96;", "&#x60;"),
    }
    chars: dict[str, str] = {}
    for char in PROBE_CHARS:
        if char in segment:
            chars[char] = "raw"
        elif any(form in lowered for form in encoded_forms[char]):
            chars[char] = "encoded"
        else:
            chars[char] = "stripped"
    return chars


__all__ = [
    "DEFAULT_GRAPHQL_PATHS",
    "GraphQLArg",
    "GraphQLEndpoint",
    "GraphQLField",
    "GraphQLFieldPath",
    "GraphQLLane",
    "GraphQLLaneConfig",
    "GraphQLResponse",
    "GraphQLSchema",
    "GraphQLType",
    "GraphQLXssLane",
    "MutationClassification",
    "TypeRef",
    "assisted_field_path",
    "build_assisted_mutation",
    "build_cleanup_mutation",
    "build_mutation",
    "build_operation_document",
    "build_readback_query",
    "build_variables",
    "classify_mutation",
    "classify_mutations",
    "cleanup_mutation_for",
    "default_payloads",
    "discover_graphql_endpoints",
    "extract_plant_id",
    "field_paths_for_mutation",
    "filler_for_type",
    "find_readback_query",
    "graphql_errors",
    "mine_graphql_paths",
    "parse_introspection",
    "parse_type_ref",
    "selection_for",
    "split_words",
]
