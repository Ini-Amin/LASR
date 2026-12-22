from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol

from .models import ContextItem

_WORDS = re.compile(r"[a-z0-9_]+", re.IGNORECASE)


def _tokens(text: str) -> list[str]:
    return _WORDS.findall(text.lower())


@dataclass(frozen=True)
class RetrievalHit:
    item_id: str
    score: float
    ranks: dict[str, int]


class EmbeddingBackend(Protocol):
    name: str

    def embed(self, texts: Sequence[str]) -> Sequence[Sequence[float]]: ...


class CallableEmbeddingBackend:
    def __init__(self, name: str, embedder: Callable[[Sequence[str]], Sequence[Sequence[float]]]):
        self.name = name
        self._embedder = embedder

    def embed(self, texts: Sequence[str]) -> Sequence[Sequence[float]]:
        vectors = self._embedder(texts)
        if len(vectors) != len(texts):
            raise ValueError("embedding backend returned an unexpected number of vectors")
        return vectors


class SentenceTransformerBackend:
    """Optional local embedding backend; local_files_only prevents model downloads."""

    def __init__(self, model_name: str, *, local_files_only: bool = True, device: str | None = None):
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:
            raise RuntimeError("install LASR with the [embeddings] extra to use Sentence Transformers") from exc
        self._model = SentenceTransformer(model_name, device=device, local_files_only=local_files_only)
        self.name = f"sentence-transformers:{model_name}"

    def embed(self, texts: Sequence[str]) -> Sequence[Sequence[float]]:
        vectors = self._model.encode(list(texts), convert_to_numpy=True, normalize_embeddings=True,
                                     show_progress_bar=False)
        return vectors.tolist()


class LocalHashingEmbeddingBackend:
    """Deterministic CPU-only hashing embedder; no network or API quota."""

    def __init__(self, dim: int = 256):
        if dim < 16:
            raise ValueError("hashing embedding dimension must be at least 16")
        self.dim = int(dim)
        self.name = f"local-hashing-{self.dim}"

    def _embed(self, text: str) -> list[float]:
        vector = [0.0] * self.dim
        features: list[str] = []
        for token in _tokens(text or ""):
            features.append(token)
            padded = f"^{token}$"
            for index in range(max(0, len(padded) - 2)):
                features.append(padded[index:index + 3])
        for feature in features:
            digest = hashlib.blake2b(feature.encode("utf-8"),
                                     digest_size=8).digest()
            # Bucket and sign must come from independent digest bytes: reusing
            # the low bit made bucket parity decide the sign whenever dim was
            # even, so unrelated tokens collapsed onto one signed half-space.
            bucket = int.from_bytes(digest[:4], "big") % self.dim
            sign = 1.0 if digest[4] & 1 else -1.0
            vector[bucket] += sign
        norm = math.sqrt(sum(item * item for item in vector))
        if norm:
            vector = [item / norm for item in vector]
        return vector

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._embed(text) for text in texts]


class BM25Index:
    """Small dependency-free BM25 index for a per-run context corpus."""

    def __init__(self, items: Sequence[ContextItem], *, k1: float = 1.5, b: float = 0.75):
        if k1 <= 0 or not 0 <= b <= 1:
            raise ValueError("BM25 requires k1 > 0 and 0 <= b <= 1")
        if len({item.item_id for item in items}) != len(items):
            raise ValueError("BM25 item IDs must be unique")
        self.items = list(items)
        self.k1, self.b = k1, b
        self.docs = {item.item_id: _tokens(item.summary or item.content) for item in self.items}
        self.lengths = {key: len(value) for key, value in self.docs.items()}
        self.avgdl = sum(self.lengths.values()) / max(1, len(self.lengths))
        self.df: Counter[str] = Counter()
        self.tf: dict[str, Counter[str]] = {}
        for item_id, terms in self.docs.items():
            counts = Counter(terms)
            self.tf[item_id] = counts
            self.df.update(counts.keys())

    def search(self, query: str, *, limit: int | None = None) -> list[tuple[str, float]]:
        terms = _tokens(query)
        if not terms:
            return []
        total = len(self.docs)
        scores: list[tuple[str, float]] = []
        for item_id, counts in self.tf.items():
            dl = self.lengths[item_id]
            score = 0.0
            for term in terms:
                frequency = counts.get(term, 0)
                if not frequency:
                    continue
                df = self.df[term]
                idf = math.log(1.0 + (total - df + 0.5) / (df + 0.5))
                denominator = frequency + self.k1 * (1.0 - self.b + self.b * dl / max(1.0, self.avgdl))
                score += idf * frequency * (self.k1 + 1.0) / denominator
            if score > 0:
                scores.append((item_id, score))
        scores.sort(key=lambda pair: (-pair[1], pair[0]))
        return scores[:limit] if limit is not None else scores


def _cosine(left: Sequence[float], right: Sequence[float]) -> float:
    if len(left) != len(right):
        raise ValueError("embedding dimensions do not match")
    if any(not math.isfinite(float(value)) for value in (*left, *right)):
        raise ValueError("embedding values must be finite")
    dot = sum(a * b for a, b in zip(left, right))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if not left_norm or not right_norm:
        return 0.0
    return dot / (left_norm * right_norm)


class HybridRetriever:
    """Fuse lexical, optional semantic, and optional graph rankings with RRF."""

    def __init__(self, *, embedding_backend: EmbeddingBackend | None = None, rrf_k: int = 60):
        if rrf_k < 1:
            raise ValueError("rrf_k must be positive")
        self.embedding_backend = embedding_backend
        self.rrf_k = rrf_k

    @staticmethod
    def graph_scores(graph, seed_node_ids: Sequence[str], item_node_ids: dict[str, str],
                     *, max_depth: int = 2) -> dict[str, float]:
        distances: dict[str, int] = {}
        for seed in seed_node_ids:
            for node_id, distance in graph.distance_map([seed], max_depth=max_depth).items():
                distances[node_id] = min(distance, distances.get(node_id, distance))
        return {item_id: 1.0 / (1.0 + distances[node_id])
                for item_id, node_id in item_node_ids.items() if node_id in distances}

    def retrieve(self, query: str, items: Sequence[ContextItem], *, limit: int | None = None,
                 graph_scores: dict[str, float] | None = None) -> list[RetrievalHit]:
        if not items:
            return []
        ids = {item.item_id for item in items}
        if len(ids) != len(items):
            raise ValueError("retrieval item IDs must be unique")
        if limit is not None and limit < 1:
            raise ValueError("limit must be positive")
        rankings: dict[str, list[str]] = {}
        lexical = BM25Index(items).search(query)
        if lexical:
            rankings["bm25"] = [item_id for item_id, _ in lexical]
        if self.embedding_backend is not None:
            vectors = self.embedding_backend.embed([query] + [x.summary or x.content for x in items])
            if len(vectors) != len(items) + 1:
                raise ValueError("embedding backend returned an unexpected number of vectors")
            semantic = [(item.item_id, _cosine(vectors[0], vectors[index + 1])) for index, item in enumerate(items)]
            semantic = [pair for pair in semantic if pair[1] > 0.0]
            semantic.sort(key=lambda pair: (-pair[1], pair[0]))
            if semantic:
                rankings["semantic"] = [item_id for item_id, _ in semantic]
        if graph_scores:
            graph_ranked = [(key, float(value)) for key, value in graph_scores.items() if key in ids]
            if any(not math.isfinite(value) for _, value in graph_ranked):
                raise ValueError("graph scores must be finite")
            graph_ranked.sort(key=lambda pair: (-pair[1], pair[0]))
            if graph_ranked:
                rankings["graph"] = [item_id for item_id, _ in graph_ranked]
        fused: defaultdict[str, float] = defaultdict(float)
        item_ranks: defaultdict[str, dict[str, int]] = defaultdict(dict)
        for channel, ranked_ids in rankings.items():
            for rank, item_id in enumerate(ranked_ids, start=1):
                fused[item_id] += 1.0 / (self.rrf_k + rank)
                item_ranks[item_id][channel] = rank
        if not fused:
            return []
        max_score = max(fused.values())
        hits = [RetrievalHit(item_id, score / max_score, item_ranks[item_id]) for item_id, score in fused.items()]
        hits.sort(key=lambda hit: (-hit.score, hit.item_id))
        return hits[:limit] if limit is not None else hits
