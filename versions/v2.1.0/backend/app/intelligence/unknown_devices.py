"""Unknown device detection and investigation registry logic."""

from __future__ import annotations

from backend.app.database.models import Device

INVESTIGATION_STATUSES = (
    "New",
    "Under Investigation",
    "Identified",
    "Authorized",
    "Unauthorized",
    "False Positive",
)


def evaluate_unknown_status(device: Device, is_new_device: bool) -> None:
    """Flag newly discovered or unverified assets without auto-marking as malicious."""
    if is_new_device:
        device.is_unknown = True
        if device.investigation_status not in INVESTIGATION_STATUSES:
            device.investigation_status = "New"
    elif device.investigation_status in ("Authorized", "Identified", "False Positive"):
        device.is_unknown = False


def apply_investigation_decision(
    device: Device,
    investigation_status: str,
    classification: str | None = None,
    owner: str | None = None,
    comments: str | None = None,
) -> Device:
    """Update an unknown device's investigation status and optional metadata."""
    if investigation_status not in INVESTIGATION_STATUSES:
        raise ValueError(f"Invalid investigation status '{investigation_status}'.")

    device.investigation_status = investigation_status
    if investigation_status in ("Authorized", "Identified", "False Positive"):
        device.is_unknown = False
    elif investigation_status in ("New", "Under Investigation", "Unauthorized"):
        device.is_unknown = True

    if classification:
        device.classification = classification
        device.classification_confidence = 1.0
    if owner is not None:
        device.owner = owner
    if comments is not None:
        device.comments = comments
    return device
