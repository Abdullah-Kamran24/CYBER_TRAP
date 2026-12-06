"""
Shared rules for linking SSH and HTTP decoy activity across services.

Sessions are correlated only when they share a source IP address AND their
activity falls within CORRELATION_WINDOW_HOURS of each other.

A shared IP address is NOT proof of the same attacker: several people can sit
behind one address (NAT, a shared lab client, a proxy). Every place that
shows a correlation must present it as a possible link, not as attribution.
"""

from datetime import timedelta

CORRELATION_WINDOW_HOURS = 24
CORRELATION_WINDOW = timedelta(hours=CORRELATION_WINDOW_HOURS)
CORRELATION_BASIS = "source_ip_within_window"
CORRELATION_NOTE = (
    f"Possible correlation only: the sessions share a source IP address and were active within "
    f"{CORRELATION_WINDOW_HOURS} hours of each other. A shared IP address is not proof of the same "
    "attacker (for example NAT, a shared lab client or a proxy)."
)


def correlation_info():
    """Metadata attached to every correlation the API returns."""
    return {
        "basis": CORRELATION_BASIS,
        "window_hours": CORRELATION_WINDOW_HOURS,
        "note": CORRELATION_NOTE,
    }
