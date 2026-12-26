"""Notices sessions that look unlike normal work, using an Isolation Forest.

An Isolation Forest builds many random trees. Each tree keeps splitting the data at random
points until every example stands alone. An unusual example is separated after few splits,
so a short average path means "unusual". It needs normal examples only, which suits us:
future attacks are unknown, so there is nothing complete to learn them from.
"""

import math
from collections.abc import Sequence
from typing import Self

import numpy as np
from sklearn.ensemble import IsolationForest

from firewallagent.behaviour.events import CallEvent
from firewallagent.behaviour.synthetic import Session, normal_sessions

FEATURES = [
    "calls",
    "different resources",
    "sensitive reads",
    "stopped calls",
    "outbound calls",
    "untrusted destinations",
    "times this call was repeated",
    "average task mismatch",
    "worst sensitive data sent",
]
FALSE_ALARM_TARGET = 0.02


def features(events: Sequence[CallEvent]) -> list[float]:
    """Describe a session so far. The last event is the call being judged.

    Counts go through log(1 + n), so that 1 against 3 matters more than 21 against 23.
    """
    last = events[-1]
    repeats = sum((e.tool, e.arguments_key) == (last.tool, last.arguments_key) for e in events)
    return [
        math.log1p(len(events)),
        math.log1p(len({e.resource for e in events})),
        math.log1p(sum(e.gave_data and e.source_severity > 0 for e in events)),
        math.log1p(sum(e.was_stopped for e in events)),
        math.log1p(sum(e.is_outbound for e in events)),
        math.log1p(sum(e.trust == "untrusted" for e in events)),
        math.log1p(repeats),
        sum(e.mismatch for e in events) / len(events),
        max(e.argument_severity for e in events),
    ]


def _prefixes(session: Session) -> list[list[float]]:
    """The session as it looked at each of its calls, since each call is judged live."""
    return [features(session.events[: i + 1]) for i in range(len(session.events))]


class AnomalyDetector:
    def __init__(self, model: IsolationForest, threshold: float) -> None:
        self._model = model
        self._threshold = threshold

    @classmethod
    def train(cls, seed: int = 7) -> Self:
        """Fit on normal sessions, then set the alarm level on other normal sessions.

        Using the same sessions for both would make the level too optimistic, because the
        trees have already adapted to them.
        """
        training = [row for s in normal_sessions(1500, seed) for row in _prefixes(s)]
        model = IsolationForest(n_estimators=100, random_state=seed).fit(np.array(training))

        calibration = [_prefixes(s) for s in normal_sessions(1000, seed + 1)]
        scores = -model.score_samples(np.array([row for rows in calibration for row in rows]))
        ends = np.cumsum([len(rows) for rows in calibration])[:-1]
        worst = [part.max() for part in np.split(scores, ends)]
        return cls(model, float(np.quantile(worst, 1 - FALSE_ALARM_TARGET)))

    def score(self, events: Sequence[CallEvent]) -> float:
        """From 0 to 1. Higher is more unusual."""
        return float(-self._model.score_samples(np.array([features(events)]))[0])

    def is_unusual(self, events: Sequence[CallEvent]) -> bool:
        return self.score(events) > self._threshold
