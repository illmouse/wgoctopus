import asyncio
import os
import tempfile
from pathlib import Path

import uvicorn
from cryptography.fernet import Fernet

from wgoctopus_orch import service, webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head


class WaitingReconciler:
    """Inert fixture scheduler; never contacts hosts."""

    def __init__(self):
        self._kick = asyncio.Event()

    def kick(self, *args, **kwargs):
        pass

    def status(self):
        return {}

    def scrapes(self):
        return {}

    async def run(self, stop):
        await stop.wait()


for key in list(os.environ):
    if key.startswith('WGOCTOPUS_'):
        del os.environ[key]
base = Path(tempfile.mkdtemp(prefix='topology-fixture-'))
url = 'sqlite:///' + str(base / 'fixture.db')
os.environ.update(WGOCTOPUS_DATABASE_URL=url, WGOCTOPUS_RECONCILER_ENABLED='false', WGOCTOPUS_WEB_COOKIE_SECURE='false', WGOCTOPUS_ALERTS_ENABLED='false')
upgrade_to_head(url)
engine = make_engine(url)
sessions = make_session_factory(engine)
crypto = Crypto(Fernet.generate_key())
with sessions.begin() as s:
    webauth.create_account(s, 'fixture-admin', 'synthetic-only-password', 'admin')
    webauth.create_account(s, 'fixture-viewer', 'synthetic-only-password', 'viewer')
    nodes = [service.create_node(s, f'Mock AWG {i}', f'192.0.2.{10+i}', 'mock', crypto=crypto) for i in range(3)]
    reserves = [service.create_node(s, f'Mock reserve {i}', f'192.0.2.{30+i}', 'mock', crypto=crypto) for i in range(2)]
    for i, node in enumerate(nodes):
        node.backend_ip = f'198.51.100.{10+i}'
        node.snat_ip = f'203.0.113.{40+i}' if i < 2 else None
    # Independent ingress nodes share a configured demo VIP, not a hop chain.
    hops = [service.create_node(s, f'Mock ingress {i}', f'192.0.2.{20+i}', 'mock', kind='hop', hop_ip='192.0.2.20', wan_interface='eth0', crypto=crypto) for i in range(2)]
    service.create_node(s, 'Unplaced AWG', '192.0.2.90', 'mock', crypto=crypto)
    service.create_node(s, 'Unplaced hop', '192.0.2.91', 'mock', kind='hop', hop_ip='192.0.2.91', wan_interface='eth0', crypto=crypto)
    for i, name in enumerate(('Mock-Atlantic', 'Mock-Boreal', 'Mock-Coastal')):
        instance = service.create_instance(s, f'wg{i}', 12000+i, f'10.10.{i}.1/24', crypto=crypto)
        instance.snat_ip = f'203.0.113.{50+i}' if i < 2 else None
        service.place(s, instance.id, nodes[i].id, crypto=crypto)
        service.place(s, instance.id, reserves[0].id, role='standby', crypto=crypto)
        if i == 0:
            service.place(s, instance.id, reserves[1].id, role='standby', crypto=crypto)
        if i < 2:
            service.place(s, instance.id, nodes[(i+1)%3].id, role='standby', crypto=crypto)
            service.create_hop_link(s, hops[0].id, instance.id, crypto=crypto)
            if i == 0:
                service.create_hop_link(s, hops[1].id, instance.id, crypto=crypto)
            instance.endpoint_host = f'{hops[0].hop_ip}:{instance.listen_port}'
        else:
            instance.endpoint_host = f'{nodes[i].backend_ip}:{instance.listen_port}'
        instance.name = name
app = create_app(session_factory=sessions, crypto=crypto, migrate=False,
                 reconciler=WaitingReconciler(), failover=False)
if __name__ == '__main__':
    uvicorn.run(app, host='127.0.0.1', port=int(os.environ.get('TOPOLOGY_FIXTURE_PORT', '18766')))
