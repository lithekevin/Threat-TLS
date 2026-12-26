import os
import threading

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import AttackResult, Base, Server

engine = create_engine(os.environ.get('THREAT_TLS_DB', 'sqlite:///threat_tls.db'))
Base.metadata.create_all(engine)
SessionLocal = sessionmaker(bind=engine)
one_at_a_time = threading.Lock()  # so that two tests of a new server cannot both add it


def save_result(ip, port, result):
    with one_at_a_time, SessionLocal() as session:
        server = session.query(Server).filter_by(ip=ip, port=port).first() or Server(ip=ip, port=port)
        server.attacks.append(AttackResult(
            attack_name=result.attack, tool=result.tool, vulnerable=result.vulnerable,
            log_content=result.log, processing_time=result.seconds,
        ))
        session.add(server)
        session.commit()
