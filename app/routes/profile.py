from flask import Blueprint, jsonify, request
from flask_jwt_extended import get_jwt_identity, jwt_required, decode_token
from app.extensions import db
from app.models.base import utcnow, ensure_aware
from app.models.enums import  PasswordChangeReason
from app.models.user import User
from app.models.session import AuthSession
from app.models.security import LoginAttempt, PasswordChangeHistory
from app.security import verify_password, hash_password

from app.utils.request_handlers import get_request_data
from app.utils.responses import error_response
from app.utils.validators import validate_password_strength
from sqlalchemy import desc
from datetime import datetime

profile_bp = Blueprint("profile", __name__, url_prefix="/api/auth")

@profile_bp.route("/profile", methods=["GET"])
@jwt_required()
def get_profile():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return error_response("User not found", 404)
        
    return jsonify({
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "phone_number": user.phone_number,
        "profile_picture_data": user.profile_picture_data,
        "status": user.status.value,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None
    })

@profile_bp.route("/profile", methods=["PUT"])
@jwt_required()
def update_profile():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return error_response("User not found", 404)
        
    payload = get_request_data()
    
    if "first_name" in payload:
        user.first_name = payload["first_name"]
    if "last_name" in payload:
        user.last_name = payload["last_name"]
    if "phone_number" in payload:
        user.phone_number = payload["phone_number"]
        
    db.session.commit()
    
    return jsonify({"message": "Profile updated successfully"})

@profile_bp.route("/profile/picture", methods=["POST"])
@jwt_required()
def upload_profile_picture():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return error_response("User not found", 404)
        
    payload = get_request_data()
    if "image_data" not in payload:
        return error_response("image_data (base64) is required", 400)
        
    user.profile_picture_data = payload["image_data"]
    db.session.commit()
    
    return jsonify({"message": "Profile picture updated successfully"})

@profile_bp.route("/profile/picture", methods=["DELETE"])
@jwt_required()
def delete_profile_picture():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return error_response("User not found", 404)
        
    user.profile_picture_data = None
    db.session.commit()
    
    return jsonify({"message": "Profile picture removed successfully"})

@profile_bp.route("/password/change", methods=["POST"])
@jwt_required()
def change_password():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return error_response("User not found", 404)
        
    payload = get_request_data()
    current_password = payload.get("current_password")
    new_password = payload.get("new_password")
    
    if not current_password or not new_password:
        return error_response("Missing current or new password", 400)
        
    if not verify_password(current_password, user.password_hash):
        return error_response("Incorrect current password", 401)
        
    if not validate_password_strength(new_password):
        return error_response("New password is too weak", 400)
        
    user.password_hash = hash_password(new_password)
    
    history = PasswordChangeHistory(
        user_id=user.id,
        change_reason=PasswordChangeReason.USER_ACTION
    )
    db.session.add(history)
    db.session.commit()
    
    return jsonify({"message": "Password changed successfully"})

@profile_bp.route("/sessions", methods=["GET"])
@jwt_required()
def get_sessions():
    user_id = get_jwt_identity()
    sessions = AuthSession.query.filter_by(user_id=user_id, revoked=False).order_by(desc(AuthSession.id)).all()
    
    current_access_token = request.cookies.get("access_token") or request.headers.get("Authorization", "").replace("Bearer ", "")
    
    session_list = []
    for s in sessions:
        session_list.append({
            "id": s.id,
            "device_info": s.device_info,
            "ip_address": s.ip_address,
            "created_at": s.created_at.isoformat() if s.created_at else None,
            "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            "is_current": s.access_token == current_access_token
        })
        
    return jsonify({"sessions": session_list})

@profile_bp.route("/sessions/<int:session_id>", methods=["DELETE"])
@jwt_required()
def revoke_session(session_id):
    user_id = get_jwt_identity()
    session = AuthSession.query.filter_by(id=session_id, user_id=user_id).first()
    
    if not session:
        return error_response("Session not found", 404)
        
    session.revoked = True
    db.session.commit()
    
    return jsonify({"message": "Session revoked"})

@profile_bp.route("/sessions", methods=["DELETE"])
@jwt_required()
def revoke_other_sessions():
    user_id = get_jwt_identity()
    current_access_token = request.cookies.get("access_token") or request.headers.get("Authorization", "").replace("Bearer ", "")
    
    sessions = AuthSession.query.filter_by(user_id=user_id, revoked=False).all()
    revoked_count = 0
    
    for session in sessions:
        if session.access_token != current_access_token:
            session.revoked = True
            revoked_count += 1
            
    db.session.commit()
    return jsonify({"message": f"Revoked {revoked_count} other sessions"})

@profile_bp.route("/history", methods=["GET"])
@jwt_required()
def get_history():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    
    successful_sessions = AuthSession.query.filter_by(user_id=user_id).order_by(desc(AuthSession.id)).limit(30).all()
    failed_attempts = LoginAttempt.query.filter_by(email=user.email).all()
    
    history = []
    
    for s in successful_sessions:
        created_at = s.created_at.isoformat() if s.created_at else None
        issued_at = s.created_at.timestamp() if s.created_at else 0
        
        history.append({
            "id": f"s_{s.id}",
            "action": "Login",
            "device": s.device_info or "Unknown Device",
            "ip_address": s.ip_address,
            "time": created_at,
            "timestamp": issued_at,
            "status": "success"
        })
            
    for f in failed_attempts:
        if f.attempt_count > 0:
            history.append({
                "id": f"f_{f.id}",
                "action": "Failed Login",
                "device": "Unknown Device",
                "ip_address": "Unknown",
                "time": f.last_attempt_at.isoformat() if f.last_attempt_at else None,
                "timestamp": f.last_attempt_at.timestamp() if f.last_attempt_at else 0,
                "status": "failed"
            })
            
    history.sort(key=lambda x: x["timestamp"], reverse=True)
    
    return jsonify({"history": history[:50]})
