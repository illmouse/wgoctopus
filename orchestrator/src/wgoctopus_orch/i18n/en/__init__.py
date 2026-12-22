"""English catalog: keys are `<area>.<name>`; each module holds one area."""
from . import (
    api_tokens,
    common,
    failover,
    fleet,
    instances,
    people,
    python,
    settings,
    ssh_keys,
    topology,
)

STRINGS = {**api_tokens.S, **common.S, **failover.S, **fleet.S, **instances.S, **people.S, **python.S, **settings.S, **ssh_keys.S, **topology.S}
