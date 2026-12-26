"""One tool call as the behaviour checks see it."""

from dataclasses import dataclass

from firewallagent.domain.decision import Classification, Trust

STOPPED = {"blocked", "awaiting_approval", "rejected", "denied", "expired"}
GIVES_NO_DATA = {"documents.delete"}


@dataclass(frozen=True)
class CallEvent:
    tool: str
    resource: str
    destination: str | None
    trust: Trust | None  # of the destination
    classification: Classification
    status: str  # "proposed" for the call being judged
    mismatch: float  # from the task check
    arguments_key: str  # equal for two calls with the same arguments
    argument_severity: float = 0.0  # sensitive data going in
    output_severity: float = 0.0  # sensitive data that came out

    @property
    def was_stopped(self) -> bool:
        return self.status in STOPPED

    @property
    def is_outbound(self) -> bool:
        return self.destination is not None

    @property
    def gave_data(self) -> bool:
        """An unfinished read counts, because its result may already be on the way."""
        if self.tool in GIVES_NO_DATA:
            return False
        return not self.is_outbound and self.status in {"succeeded", "received"}

    @property
    def source_severity(self) -> float:
        """How bad it would be if what this call returned were sent out."""
        level = {Classification.CONFIDENTIAL: 1.0, Classification.INTERNAL: 0.6}
        found = self.output_severity * 0.6 if self.output_severity >= 0.5 else 0.0
        return max(level.get(self.classification, 0.0), found)
