from enum import Enum

class UserStatus(str, Enum):
    ACTIVE = "ACTIVE"
    TEMP_BANNED = "TEMP_BANNED"
    HARD_BANNED = "HARD_BANNED"

class OtpPurpose(str, Enum):
    REGISTER = "REGISTER"
    PASSWORD_RESET = "PASSWORD_RESET"

class PasswordChangeReason(str, Enum):
    RESET = "RESET"
    USER_ACTION = "USER_ACTION"
    ADMIN = "ADMIN"
