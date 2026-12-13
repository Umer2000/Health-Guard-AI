"""The Sandcovery runner can't reach the live API from CI, so check its logic with a fake client."""
from types import SimpleNamespace as NS
from sandbox import run_in_sandcovery as r


class FakeSandboxes:
    def __init__(self, fail_at=None):
        self.calls, self.fail_at, self.staged = [], fail_at, None
    def create(self, **spec): self.calls.append(("create", spec)); return NS(id="sbx_1")
    def upload_dir(self, sid, local, remote):
        import os
        self.staged = sorted(os.listdir(local)); self.calls.append(("upload", remote))
    def exec(self, sid, cmd, **o):
        self.calls.append(("exec", cmd)); n = sum(c[0] == "exec" for c in self.calls) - 1
        return NS(exit_code=1 if n == self.fail_at else 0, stdout="ok", stderr="boom")
    def exec_detached(self, sid, cmd, **o): self.calls.append(("detached", cmd)); return NS()
    def port_preview(self, sid, port): self.calls.append(("preview", port)); return NS(url="https://x", headers={}, expires_at="t")
    def destroy(self, sid): self.calls.append(("destroy", sid))


def run(**kw):
    fs = FakeSandboxes(kw.pop("fail_at", None))
    ok = r.run(NS(sandboxes=fs), ttl=300, image=None, log=lambda *_: None, **kw)
    return ok, fs


def test_happy_path_runs_all_steps_and_destroys():
    ok, fs = run(preview=False)
    kinds = [c[0] for c in fs.calls]
    assert ok and kinds.count("exec") == len(r.STEPS) and kinds[-1] == "destroy"
    assert "ledger" in fs.staged and ".venv" not in fs.staged and "__pycache__" not in fs.staged


def test_failure_stops_and_still_destroys():
    ok, fs = run(preview=False, fail_at=1)
    assert not ok and [c[0] for c in fs.calls].count("exec") == 2 and fs.calls[-1][0] == "destroy"


def test_preview_keeps_sandbox_and_exposes_port():
    ok, fs = run(preview=True)
    assert ok and ("preview", 8000) in fs.calls and not any(c[0] == "destroy" for c in fs.calls)
    assert fs.calls[0][1]["ports"] == [8000]
