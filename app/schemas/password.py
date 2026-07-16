from typing import Self

from pydantic import BaseModel, field_validator, model_validator

from app.schemas.auth import UserRegisterRequest


class ForgotPasswordRequest(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return v.strip().lower()

class ValidateResetTokenRequest(BaseModel):
    reset_token: str

class ValidateResetTokenResponse(BaseModel):
    valid: bool
    expires_in: int

class ResetPasswordRequest(BaseModel):
    reset_token: str
    new_password: str
    confirm_password: str

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        # Reuse password strength check logic
        return UserRegisterRequest.validate_password(v)

    @model_validator(mode="after")
    def passwords_match(self) -> Self:
        if self.new_password != self.confirm_password:
            raise ValueError("Passwords do not match")
        return self

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str
    confirm_password: str

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        # Reuse password strength check logic
        return UserRegisterRequest.validate_password(v)

    @model_validator(mode="after")
    def passwords_match(self) -> Self:
        if self.new_password != self.confirm_password:
            raise ValueError("Passwords do not match")
        return self
