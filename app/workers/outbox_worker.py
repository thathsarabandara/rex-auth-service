import asyncio
import logging

from app.config.database import SessionLocal
from app.models.outbox_event import KafkaOutboxEvent
from app.services.kafka_service import KafkaService
from app.utils.dates import utc_now

logger = logging.getLogger(__name__)

is_running = False
worker_task = None

async def outbox_worker_loop():
    global is_running
    logger.info("Kafka outbox worker background loop starting...")
    
    while is_running:
        db = SessionLocal()
        try:
            # Query pending events ordered by creation date
            events = (
                db.query(KafkaOutboxEvent)
                .filter(KafkaOutboxEvent.status == "PENDING")
                .order_by(KafkaOutboxEvent.created_at.asc())
                .limit(50)
                .all()
            )
            
            if events:
                for event in events:
                    success = await KafkaService.publish_event(
                        topic=event.topic,
                        key=event.event_key,
                        payload=event.payload
                    )
                    
                    if success:
                        event.status = "PUBLISHED"
                        event.published_at = utc_now()
                    else:
                        event.retry_count += 1
                        if event.retry_count >= 5:
                            event.status = "FAILED"
                            logger.error(f"Kafka outbox event {event.id} permanently failed after 5 retries.")
                    db.commit()
        except Exception as e:
            logger.error(f"Exception encountered in outbox worker loop execution: {e}")
        finally:
            db.close()
            
        try:
            # Wait for 3 seconds before next poll, checking run state
            await asyncio.sleep(3)
        except asyncio.CancelledError:
            break

def start_outbox_worker():
    global is_running, worker_task
    if not is_running:
        is_running = True
        worker_task = asyncio.create_task(outbox_worker_loop())
        logger.info("Kafka outbox worker background task launched successfully.")

async def stop_outbox_worker():
    global is_running, worker_task
    if is_running:
        is_running = False
        if worker_task:
            worker_task.cancel()
            try:
                await worker_task
            except asyncio.CancelledError:
                pass
            worker_task = None
        logger.info("Kafka outbox worker background task terminated.")
