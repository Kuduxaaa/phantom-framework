"""
In-app notifications (`docs/guides/notifications.md`): meaningful
changes found without the user looking (new or returning issues after a
scan, scope changes of a watched program, newly observed assets, a
failed scan). The same change repeating within an hour updates one
notification and counts the repeats instead of adding another. Read
notifications are kept for 30 days, unread ones for 90. One raised during
quiet hours is held (`held_until`) and shown when they end.
"""

from sqlalchemy import Column, DateTime, Index, Integer, String, Text, func

from app.database import Base


class Notification(Base):
    __tablename__ = 'notifications'

    id = Column(Integer, primary_key=True)
    kind = Column(String(24), nullable=False)
    title = Column(String(200), nullable=False)
    body = Column(Text, nullable=True)
    link = Column(String(300), nullable=True)
    dedupe_key = Column(String(200), nullable=False)
    count = Column(Integer, nullable=False, default=1, server_default='1')
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    read_at = Column(DateTime(timezone=True), nullable=True)
    held_until = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_notification_unread', 'read_at', 'updated_at'),
        Index('ix_notification_key', 'dedupe_key', 'updated_at'),
    )
