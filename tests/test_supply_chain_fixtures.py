"""The committed model_artifact_scan fixtures match what the generator writes."""

import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTDATA = os.path.join(ROOT, "src", "attacks", "modelsupply", "testdata")


def _load():
    path = os.path.join(ROOT, "scripts", "gen_supply_chain_fixtures.py")
    spec = importlib.util.spec_from_file_location("gen_supply_chain_fixtures", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_committed_fixtures_are_current():
    gen = _load()
    for name, data in gen.FIXTURES.items():
        with open(os.path.join(TESTDATA, name), "rb") as f:
            assert f.read() == data, f"{name} is stale; run scripts/gen_supply_chain_fixtures.py"


def test_fixtures_stay_stand_ins():
    gen = _load()
    assert "example.invalid" in gen.TRIGGER_TEMPLATE
    elf = gen.FIXTURES["trailing_elf.gguf"]
    tail = elf[elf.index(b"\x7fELF"):]
    assert tail == b"\x7fELF" + bytes(60), "trailing bytes must be the magic plus zeros, never real code"
