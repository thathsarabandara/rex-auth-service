import json
import urllib.request
from flask import current_app

def publish_event(user_id: str, event_type: str, title: str = None, message: str = None, context: dict = None):
    """Publish an authentication or profile related event to the Notification Engine.

    Args:
        user_id (str): Identifier of the user associated with the event.
        event_type (str): Event type identifier (e.g., 'USER_REGISTERED', 'PROFILE_UPDATED').
        title (str, optional): Human‑readable title for the notification. Defaults to a title derived from ``event_type``.
        message (str, optional): Detailed message body. Defaults to ``title`` or ``event_type``.
        context (dict, optional): Additional key‑value data that will be forwarded to the notification engine.
    """
    payload = {
        "userId": user_id,
        "eventType": event_type,
        "title": title or event_type.replace('_', ' ').title(),
        "message": message or title or event_type,
        "context": context or {},
    }
    notification_url = f"{current_app.config['NOTIFICATION_SERVICE_URL']}/api/v1/notifications"
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(
        notification_url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            current_app.logger.info(
                f"[EVENT] Published {event_type} for user {user_id}, status {response.getcode()}"
            )
    except Exception as e:
        current_app.logger.error(
            f"[EVENT] Failed to publish {event_type} for user {user_id}: {type(e).__name__}: {str(e)}"
        )
        current_app.logger.exception("[EVENT] Full traceback:")
