from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text

from backend.database import Base


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite has no timezone type); serialized with an explicit +00:00."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


class ScanHistory(Base):
    """One recorded analysis. Unchanged columns keep existing databases compatible."""
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    scan_type = Column(String(20), index=True)  # url, text, deepfake, ransomware, ransomware_file, memory, ioc
    input_data = Column(Text)
    result = Column(Text)  # JSON string
    risk_level = Column(String(20))  # high, medium, low, unknown
    created_at = Column(DateTime, default=utcnow)


class FeedSnapshot(Base):
    """One refresh of a public threat feed (summary only; new table, created automatically)."""
    __tablename__ = "feed_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String(40), nullable=False, index=True)   # dshield, spamhaus_asndrop, cisa_kev
    status = Column(String(20), nullable=False)               # completed, error
    error = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)                     # JSON summary written by threat_feeds
    fetched_at = Column(DateTime, default=utcnow, index=True)


class IntelObservation(Base):
    """A provider-attributed threat-intelligence observation for one indicator lookup.

    New table (created automatically; the existing scan_history table is untouched).
    Rows are only written when a user explicitly runs an IOC lookup and a provider
    returned data. ``country_code`` is only set when the provider itself reported it.
    """
    __tablename__ = "intel_observations"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_history.id", ondelete="CASCADE"), index=True, nullable=True)
    indicator = Column(String(2048), nullable=False)
    indicator_type = Column(String(20), nullable=False, index=True)  # url, domain, ip_address, file_hash
    provider = Column(String(40), nullable=False, index=True)
    lookup_status = Column(String(20), nullable=False)  # completed, not_found, error
    verdict = Column(String(20), nullable=False, default="unknown")  # malicious, suspicious, harmless, unknown
    malicious_count = Column(Integer, nullable=True)
    suspicious_count = Column(Integer, nullable=True)
    country_code = Column(String(2), nullable=True, index=True)  # ISO 3166-1 alpha-2, provider-reported
    summary = Column(Text, nullable=True)  # JSON: provider-specific normalized fields
    created_at = Column(DateTime, default=utcnow, index=True)
