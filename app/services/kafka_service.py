import json
import logging

from app.config.kafka import get_kafka_producer

logger = logging.getLogger(__name__)

class KafkaService:
    @staticmethod
    async def publish_event(topic: str, key: str, payload: dict) -> bool:
        """Publish a message payload to a Kafka topic."""
        producer = get_kafka_producer()
        if producer is None:
            logger.info(f"[MOCK KAFKA] Publish to {topic} with key {key}: {payload}")
            return True
        try:
            value_bytes = json.dumps(payload).encode("utf-8")
            key_bytes = key.encode("utf-8")
            await producer.send_and_wait(topic, value=value_bytes, key=key_bytes)
            logger.info(f"Successfully published event to topic {topic}")
            return True
        except Exception as e:
            logger.error(f"Failed to publish event to topic {topic}: {e}")
            return False
