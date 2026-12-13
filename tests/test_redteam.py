import asyncio
from redteam import run_attacks


def test_every_attack_is_defended():
    results = asyncio.run(run_attacks.run_all(verbose=False))
    breaches = [r for r in results if not r["defended"]]
    assert not breaches, breaches
    assert len(results) >= 15
