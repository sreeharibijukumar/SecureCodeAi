"""Admin-editable runtime settings stored in the database."""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.setting import AppSetting

KEY_AI_ALLOW_CLOUD = "ai_allow_cloud"
KEY_AI_PROVIDER_ORDER = "ai_provider_order"


def get_setting(db: Session, key: str, default: Any = None) -> Any:
    row = db.get(AppSetting, key)
    return default if row is None else row.value


def set_setting(db: Session, key: str, value: Any) -> None:
    row = db.get(AppSetting, key)
    if row is None:
        db.add(AppSetting(key=key, value=value))
    else:
        row.value = value
    db.commit()


def effective_ai_allow_cloud(db: Session) -> bool:
    return bool(get_setting(db, KEY_AI_ALLOW_CLOUD, settings.ai_allow_cloud))


def effective_ai_provider_order(db: Session) -> list[str]:
    value = get_setting(db, KEY_AI_PROVIDER_ORDER, None)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return value
    return settings.ai_provider_order_list


def all_settings(db: Session) -> dict[str, Any]:
    return {
        KEY_AI_ALLOW_CLOUD: effective_ai_allow_cloud(db),
        KEY_AI_PROVIDER_ORDER: effective_ai_provider_order(db),
    }