from dataclasses import dataclass
from confluent_kafka.admin import AdminClient, NewTopic

from app.config import get_settings

SECURITY_EVENTS_RAW_TOPIC = "sentinelx.security-events.raw"
SECURITY_EVENTS_NORMALIZED_TOPIC = "sentinelx.security-events.normalized"
SECURITY_EVENTS_DLQ_TOPIC = "sentinelx.security-events.dlq"
SECURITY_ALERTS_TOPIC = "sentinelx.security-alerts"


@dataclass(frozen=True)
class TopicSpec:
    """Kafka topic configuration specification."""

    name: str
    num_partitions: int = 3
    replication_factor: int = 1


DEFAULT_TOPICS: tuple[TopicSpec, ...] = (
    TopicSpec(name=SECURITY_EVENTS_RAW_TOPIC, num_partitions=3, replication_factor=1),
    TopicSpec(name=SECURITY_EVENTS_NORMALIZED_TOPIC, num_partitions=3, replication_factor=1),
    TopicSpec(name=SECURITY_EVENTS_DLQ_TOPIC, num_partitions=1, replication_factor=1),
    TopicSpec(name=SECURITY_ALERTS_TOPIC, num_partitions=3, replication_factor=1),
)


def build_new_topics(topics: tuple[TopicSpec, ...] = DEFAULT_TOPICS) -> list[NewTopic]:
    """Build confluent_kafka NewTopic descriptors from TopicSpec definitions."""
    return [
        NewTopic(
            topic=spec.name,
            num_partitions=spec.num_partitions,
            replication_factor=spec.replication_factor,
        )
        for spec in topics
    ]


def ensure_topics(bootstrap_servers: str | None = None) -> dict[str, str]:
    """Ensure required Kafka event pipeline topics exist."""
    servers = bootstrap_servers or get_settings().kafka_bootstrap_servers
    admin = AdminClient({"bootstrap.servers": servers})
    futures = admin.create_topics(build_new_topics())
    results: dict[str, str] = {}
    for topic_name, future in futures.items():
        try:
            future.result()
            results[topic_name] = "created"
        except Exception as exc:
            # TopicAlreadyExistsError is expected on subsequent runs
            if "TOPIC_ALREADY_EXISTS" in str(exc):
                results[topic_name] = "exists"
            else:
                results[topic_name] = f"error: {type(exc).__name__}"
    return results
