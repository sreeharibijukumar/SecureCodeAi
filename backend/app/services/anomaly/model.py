"""Reproducible Isolation Forest anomaly detection model for source code."""

from __future__ import annotations

import logging
import math
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache

# Keep OpenMP/BLAS single-threaded on Windows to avoid DLL thread-pool init contention.
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.services.anomaly.features import FEATURE_NAMES, extract_features, sanitize_feature_vector

logger = logging.getLogger(__name__)

MODEL_VERSION = "iforest-v1.0.0"

# Indices of size/count features that span orders of magnitude and benefit from log1p compression.
_LOG1P_INDICES: tuple[int, ...] = (0, 1, 2, 3, 6, 7, 9, 10)

_BASELINE_BENIGN_SAMPLES: tuple[tuple[str, str], ...] = (
    ("python", "def add(a: int, b: int) -> int:\n    return a + b\n"),
    ("python", "def greet(name: str) -> str:\n    return f'Hello, {name}!'\n"),
    ("python", "def is_even(n: int) -> bool:\n    return n % 2 == 0\n"),
    (
        "python",
        '''def clamp(value: float, low: float, high: float) -> float:
    if value < low:
        return low
    if value > high:
        return high
    return value
''',
    ),
    (
        "python",
        '''from dataclasses import dataclass

@dataclass
class UserProfile:
    username: str
    email: str
    active: bool = True

    def display_name(self) -> str:
        return self.username.strip().title()
''',
    ),
    (
        "python",
        '''from typing import Iterable

def summarize_scores(values: Iterable[float]) -> dict[str, float]:
    items = [float(v) for v in values]
    if not items:
        return {"count": 0.0, "mean": 0.0}
    return {"count": float(len(items)), "mean": sum(items) / len(items)}
''',
    ),
    (
        "python",
        '''def load_config_names(items: list[dict[str, str]]) -> list[str]:
    names: list[str] = []
    for entry in items:
        if "name" in entry and entry["name"]:
            names.append(entry["name"].strip())
    return names
''',
    ),
    (
        "python",
        '''def paginate(items: list[str], page: int = 1, size: int = 20) -> list[str]:
    if page < 1:
        page = 1
    if size < 1:
        size = 20
    start = (page - 1) * size
    return items[start : start + size]
''',
    ),
    (
        "python",
        '''import sqlite3

def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> tuple | None:
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()
''',
    ),
    (
        "python",
        '''class ShoppingCart:
    def __init__(self) -> None:
        self._items: dict[str, int] = {}

    def add_item(self, sku: str, qty: int = 1) -> None:
        if qty <= 0:
            raise ValueError("Quantity must be positive")
        self._items[sku] = self._items.get(sku, 0) + qty

    def total_units(self) -> int:
        return sum(self._items.values())
''',
    ),
    (
        "python",
        '''from datetime import datetime, timezone

def format_utc_date(dt: datetime | None) -> str:
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()
''',
    ),
    (
        "python",
        '''def normalize_tags(raw_tags: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for tag in raw_tags:
        cleaned = tag.strip().lower()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result
''',
    ),
    (
        "python",
        '''import re

EMAIL_RE = re.compile(r"^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")

def is_valid_email(value: str) -> bool:
    if not value or len(value) > 255:
        return False
    return bool(EMAIL_RE.match(value.strip()))
''',
    ),
    (
        "python",
        '''def binary_search(sorted_nums: list[int], target: int) -> int:
    low, high = 0, len(sorted_nums) - 1
    while low <= high:
        mid = (low + high) // 2
        if sorted_nums[mid] == target:
            return mid
        if sorted_nums[mid] < target:
            low = mid + 1
        else:
            high = mid - 1
    return -1
''',
    ),
    (
        "python",
        '''def merge_counts(first: dict[str, int], second: dict[str, int]) -> dict[str, int]:
    combined = dict(first)
    for key, val in second.items():
        combined[key] = combined.get(key, 0) + val
    return combined
''',
    ),
    (
        "python",
        '''class RateLimiterState:
    def __init__(self, max_requests: int) -> None:
        self.max_requests = max_requests
        self.counts: dict[str, int] = {}

    def allow(self, key: str) -> bool:
        current = self.counts.get(key, 0)
        if current >= self.max_requests:
            return False
        self.counts[key] = current + 1
        return True
''',
    ),
    (
        "python",
        '''def build_greeting(name: str, formal: bool = False) -> str:
    cleaned = name.strip() or "Developer"
    if formal:
        return f"Hello, {cleaned}."
    return f"Hi {cleaned}!"
''',
    ),
    (
        "python",
        '''from enum import Enum

class OrderStatus(Enum):
    PENDING = "pending"
    SHIPPED = "shipped"
    DELIVERED = "delivered"

def can_cancel(status: OrderStatus) -> bool:
    return status == OrderStatus.PENDING
''',
    ),
    (
        "python",
        '''def flatten_unique(nested: list[list[str]]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for group in nested:
        for item in group:
            if item not in seen:
                seen.add(item)
                result.append(item)
    return result
''',
    ),
    (
        "python",
        '''def safe_divide(numerator: float, denominator: float) -> float | None:
    if denominator == 0.0:
        return None
    return numerator / denominator
''',
    ),
    (
        "python",
        '''class InventoryService:
    def __init__(self, stock: dict[str, int]) -> None:
        self.stock = dict(stock)

    def available(self, item_id: str) -> int:
        return max(0, self.stock.get(item_id, 0))

    def reserve(self, item_id: str, qty: int) -> bool:
        if qty <= 0 or self.available(item_id) < qty:
            return False
        self.stock[item_id] -= qty
        return True

    def restock(self, item_id: str, qty: int) -> int:
        if qty <= 0:
            raise ValueError("Restock quantity must be positive")
        self.stock[item_id] = self.stock.get(item_id, 0) + qty
        return self.stock[item_id]
''',
    ),
    (
        "javascript",
        "export function doubleValue(x) {\n  return x * 2;\n}\n",
    ),
    (
        "javascript",
        '''export function formatCurrency(amount, currency = "USD") {
  if (typeof amount !== "number" || Number.isNaN(amount)) {
    return "0.00";
  }
  return `${currency} ${amount.toFixed(2)}`;
}
''',
    ),
    (
        "javascript",
        '''export function filterActiveUsers(users) {
  if (!Array.isArray(users)) {
    return [];
  }
  return users.filter((u) => Boolean(u && u.active)).map((u) => u.username);
}
''',
    ),
    (
        "javascript",
        '''class TaskQueue {
  constructor() {
    this.items = [];
  }
  enqueue(task) {
    if (task) {
      this.items.push(task);
    }
  }
  dequeue() {
    return this.items.shift() || null;
  }
}
''',
    ),
    (
        "javascript",
        '''export function groupByCategory(rows) {
  const grouped = {};
  for (const row of rows) {
    const key = row.category || "general";
    if (!grouped[key]) {
      grouped[key] = [];
    }
    grouped[key].push(row);
  }
  return grouped;
}
''',
    ),
    (
        "java",
        '''public class SafeCalculator {
    public int sumPositive(int[] values) {
        int total = 0;
        for (int v : values) {
            if (v > 0) {
                total += v;
            }
        }
        return total;
    }
}
''',
    ),
    (
        "java",
        '''import java.util.ArrayList;
import java.util.List;

public class NameIndex {
    public List<String> cleanNames(List<String> raw) {
        List<String> out = new ArrayList<>();
        for (String item : raw) {
            if (item != null && !item.isBlank()) {
                out.add(item.trim());
            }
        }
        return out;
    }
}
''',
    ),
    (
        "java",
        '''public class BoundedCounter {
    private final int maxValue;
    private int count = 0;

    public BoundedCounter(int maxValue) {
        this.maxValue = Math.max(1, maxValue);
    }

    public boolean increment() {
        if (count >= maxValue) {
            return false;
        }
        count++;
        return true;
    }
}
''',
    ),
    (
        "python",
        '''import json
import logging

logger = logging.getLogger(__name__)

def parse_settings_json(raw: str) -> dict[str, str]:
    if not raw.strip():
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        logger.warning("Expected object JSON")
        return {}
    return {str(k): str(v) for k, v in data.items()}
''',
    ),
)


def _transform_matrix(arr: np.ndarray) -> np.ndarray:
    """Apply log1p damping to heavy-tailed size/count features."""
    out = np.array(arr, dtype=np.float64, copy=True)
    for idx in _LOG1P_INDICES:
        out[:, idx] = np.log1p(np.maximum(out[:, idx], 0.0))
    return out


@dataclass(slots=True)
class AnomalyPrediction:
    """Model inference result for a single feature vector."""

    anomaly_score: float  # normalized [0.0, 1.0], higher = more anomalous
    raw_score: float  # IsolationForest decision_function (< 0 means outlier)
    is_anomalous: bool
    risk_classification: str  # normal | low | medium | high | insufficient_data
    model_version: str = MODEL_VERSION
    status: str = "completed"  # completed | insufficient_training_data


@dataclass(slots=True)
class BaselineStats:
    """Summary statistics from trusted baseline training samples."""

    means: np.ndarray
    stds: np.ndarray
    medians: np.ndarray
    iqrs: np.ndarray
    sample_count: int = 0
    feature_names: tuple[str, ...] = field(default_factory=lambda: FEATURE_NAMES)


class AnomalyDetector:
    """Isolation Forest wrapper with validation, reproducibility, and baseline stats."""

    def __init__(
        self,
        *,
        contamination: float = 0.02,
        random_state: int = 42,
        n_estimators: int = 100,
        min_training_samples: int = 10,
    ) -> None:
        if not (0.0 < contamination <= 0.5):
            raise ValueError("contamination must be in the interval (0.0, 0.5].")
        if n_estimators < 10:
            raise ValueError("n_estimators must be at least 10.")
        if min_training_samples < 5:
            raise ValueError("min_training_samples must be at least 5.")

        self.contamination = float(contamination)
        self.random_state = int(random_state)
        self.n_estimators = int(n_estimators)
        self.min_training_samples = int(min_training_samples)
        self.model_version = MODEL_VERSION

        self._scaler = StandardScaler()
        self._model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=1,
        )
        self.is_fitted = False
        self.fit_status = "uninitialized"
        self.baseline_stats: BaselineStats | None = None

    def fit(
        self,
        samples: Sequence[Sequence[float]] | np.ndarray,
        *,
        validate: bool = True,
        trusted: bool = True,
    ) -> AnomalyDetector:
        """Fit the scaler and Isolation Forest on validated, trusted baseline vectors."""
        if not trusted:
            raise ValueError("Refusing to train anomaly model on untrusted data without validation.")

        arr = np.asarray(samples, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[1] != len(FEATURE_NAMES):
            raise ValueError(
                f"Expected 2D training array with {len(FEATURE_NAMES)} features per row."
            )
        if validate and not np.all(np.isfinite(arr)):
            raise ValueError("Training data contains NaN or infinite values.")

        if arr.shape[0] < self.min_training_samples:
            self.is_fitted = False
            self.fit_status = "insufficient_training_data"
            self.baseline_stats = None
            logger.warning(
                "Anomaly detector received %d training samples (< %d); model left unfitted",
                arr.shape[0],
                self.min_training_samples,
            )
            return self

        transformed = _transform_matrix(arr)
        scaled = self._scaler.fit_transform(transformed)
        self._model.fit(scaled)

        q75 = np.percentile(arr, 75, axis=0)
        q25 = np.percentile(arr, 25, axis=0)
        iqr = np.maximum(q75 - q25, 1e-6)
        stds = np.maximum(np.std(arr, axis=0), 1e-6)

        self.baseline_stats = BaselineStats(
            means=np.mean(arr, axis=0),
            stds=stds,
            medians=np.median(arr, axis=0),
            iqrs=iqr,
            sample_count=int(arr.shape[0]),
        )
        self.is_fitted = True
        self.fit_status = "fitted"
        return self

    def score_vector(self, vector: Sequence[float]) -> AnomalyPrediction:
        """Score a single feature vector deterministically."""
        if not self.is_fitted:
            return AnomalyPrediction(
                anomaly_score=0.0,
                raw_score=0.0,
                is_anomalous=False,
                risk_classification="insufficient_data",
                model_version=self.model_version,
                status="insufficient_training_data",
            )

        clean = sanitize_feature_vector(dict(zip(FEATURE_NAMES, vector)))
        arr = np.asarray([clean], dtype=np.float64)
        scaled = self._scaler.transform(_transform_matrix(arr))

        raw_score = float(self._model.decision_function(scaled)[0])
        pred_label = int(self._model.predict(scaled)[0])

        # Smooth monotonic transform into [0.0, 1.0]: raw_score < 0 -> score > 0.50
        clamped_raw = max(-2.0, min(2.0, raw_score))
        anomaly_score = round(1.0 / (1.0 + math.exp(8.0 * clamped_raw)), 4)
        is_anomalous = pred_label == -1

        if not is_anomalous:
            risk = "normal"
        elif anomaly_score >= 0.72:
            risk = "high"
        elif anomaly_score >= 0.58:
            risk = "medium"
        else:
            risk = "low"

        return AnomalyPrediction(
            anomaly_score=anomaly_score,
            raw_score=round(raw_score, 6),
            is_anomalous=is_anomalous,
            risk_classification=risk,
            model_version=self.model_version,
            status="completed",
        )


@lru_cache(maxsize=1)
def _cached_baseline_matrix() -> tuple[tuple[float, ...], ...]:
    rows: list[tuple[float, ...]] = []
    for idx, (lang, code) in enumerate(_BASELINE_BENIGN_SAMPLES):
        ext = "py" if lang == "python" else ("js" if lang == "javascript" else "java")
        extracted = extract_features(code, file_path=f"baseline_{idx}.{ext}", language=lang)
        rows.append(tuple(extracted.vector))
    return tuple(rows)


@lru_cache(maxsize=4)
def create_default_detector(
    contamination: float = 0.02,
    random_state: int = 42,
) -> AnomalyDetector:
    """Create and fit a reproducible AnomalyDetector on the curated benign baseline."""
    detector = AnomalyDetector(
        contamination=contamination,
        random_state=random_state,
        n_estimators=100,
        min_training_samples=10,
    )
    baseline = np.asarray(_cached_baseline_matrix(), dtype=np.float64)
    detector.fit(baseline, validate=True, trusted=True)
    return detector
