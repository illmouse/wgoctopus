import asyncio

from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.alerts import AlertDispatcher, NotifyError
from wgoctopus_orch.models import AlertState, Event


def test_suppression_survives_failed_intermediate_alert_and_restart(session):
    session.add(AlertState(key="last_event_id", value="0"))
    session.add_all([Event(kind="node.unreachable", subject="1"),
                     Event(kind="node.blocked", subject="2"),
                     Event(kind="node.recovered", subject="1")])
    session.commit()
    factory = sessionmaker(bind=session.get_bind())

    class Notifier:
        def __init__(self):
            self.messages = []
            self.fail = True

        async def send(self, text):
            if self.fail:
                self.fail = False
                raise NotifyError("failed")
            self.messages.append(text)

    notifier = Notifier()
    asyncio.run(AlertDispatcher(factory, notifier).poll_once())
    asyncio.run(AlertDispatcher(factory, notifier).poll_once())
    assert len(notifier.messages) == 1
    assert "Node blocked" in notifier.messages[0]
    session.expire_all()
    assert session.query(AlertState).filter(AlertState.key.like("suppressed_recovery:%")).count() == 0
    assert int(session.get(AlertState, "last_event_id").value) == 3
