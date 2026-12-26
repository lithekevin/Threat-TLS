from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Server(Base):
    __tablename__ = 'servers'
    __table_args__ = (UniqueConstraint('ip', 'port'),)

    id = Column(Integer, primary_key=True)
    ip = Column(String(100), nullable=False)
    port = Column(Integer, nullable=False)
    attacks = relationship('AttackResult', back_populates='server', order_by='AttackResult.id')

    @property
    def overall_status(self):
        """Judged by the newest verdict of each tool, so a server that has been fixed becomes secure again.

        "Secure" takes at least one clear "not vulnerable" for every attack that was suspected.
        """
        newest = {(result.attack_name, result.tool): result.vulnerable for result in self.attacks}
        if True in newest.values():
            return 'Vulnerable'
        cleared = {attack for (attack, _), vulnerable in newest.items() if vulnerable is False}
        return 'Secure' if newest and all(attack in cleared for attack, _ in newest) else 'Unclear'


class AttackResult(Base):
    __tablename__ = 'attack_results'

    id = Column(Integer, primary_key=True)
    server_id = Column(Integer, ForeignKey('servers.id'), nullable=False, index=True)
    attack_name = Column(String, nullable=False)
    tool = Column(String, nullable=False)
    vulnerable = Column(Boolean)  # empty when the tool gave no clear answer
    log_content = Column(String)
    timestamp = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    processing_time = Column(Float)  # seconds the tool ran, for all the checks it did in that run

    server = relationship('Server', back_populates='attacks')
