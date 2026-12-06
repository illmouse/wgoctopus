"""English catalog: keys are `<area>.<name>`; each module holds one area."""
from . import api_tokens, common, failover, fleet, instances, people, python, ssh_keys

STRINGS = {**api_tokens.S, **common.S, **failover.S, **fleet.S, **instances.S, **people.S, **python.S, **ssh_keys.S}
