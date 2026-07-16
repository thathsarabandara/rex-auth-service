from sqlalchemy.orm import Session

from app.models.outbox_event import KafkaOutboxEvent


class OutboxService:
    @staticmethod
    def create_event(
        db: Session,
        aggregate_type: str,
        aggregate_id: str,
        topic: str,
        event_key: str,
        payload: dict
    ) -> KafkaOutboxEvent:
        """Create and queue a Kafka event in the database outbox."""
        event = KafkaOutboxEvent(
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            topic=topic,
            event_key=event_key,
            payload=payload,
            status="PENDING"
        )
        db.add(event)
        return event
