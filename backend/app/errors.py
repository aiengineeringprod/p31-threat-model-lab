"""Domain errors. Every failure becomes {"error": {"code", "message"}, "request_id"}."""


class DomainError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status = status
        self.code = code
        self.message = message
        super().__init__(f"{status}:{code}")


class UnknownRemoteOutcome(DomainError):
    """A write was sent but its result was not confirmed in time. It may or may not have happened."""

    def __init__(self) -> None:
        super().__init__(
            502,
            "UNKNOWN_REMOTE_OUTCOME",
            "The write may or may not have completed. Retry with the same Idempotency-Key to get the stored result.",
        )


class DependencyTimeout(DomainError):
    def __init__(self) -> None:
        super().__init__(504, "DEPENDENCY_TIMEOUT", "The model call exceeded its deadline. No result was used.")
