"""Linux source or extracted package baseline. Run inside a disposable network namespace with lo up."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import tempfile
import time
from urllib.request import urlopen




def sample(pid):
    proc = Path("/proc") / str(pid)
    ticks = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    mem = {line.split(":")[0]: int(line.split()[1])
           for line in (proc / "smaps_rollup").read_text().splitlines()[1:]}
    return (int(ticks[11]) + int(ticks[12]), mem["Rss"],
            mem["Private_Clean"] + mem["Private_Dirty"])


def measure(folder, command, relay):
    start = time.monotonic()
    with subprocess.Popen([*command, "--data", folder,
                           "--native-relay", str(relay)], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as server:
        try:
            while True:
                if server.poll() is not None or time.monotonic() - start > 10:
                    raise RuntimeError("panel did not start")
                try:
                    with urlopen("http://127.0.0.1:9988/api/state", timeout=1) as result:
                        state = json.load(result)
                    break
                except OSError:
                    time.sleep(.005)
            startup = time.monotonic() - start
            if state.get("version") != "0.5.4" or not state.get("setup"):
                raise RuntimeError("unexpected panel")
            time.sleep(1)
            children = Path(f"/proc/{server.pid}/task/{server.pid}/children")
            child, = children.read_text().split()
            if not Path(f"/proc/{child}/exe").samefile(relay):
                raise RuntimeError("unexpected relay")
            pids = [server.pid, child]
            begin = time.monotonic()
            before = sum(sample(pid)[0] for pid in pids)
            time.sleep(10)
            ticks, rss, private = map(sum, zip(*(sample(pid) for pid in pids)))
            duration = time.monotonic() - begin
            return dict(panel_ms=round(startup * 1000, 2), rss_KiB=rss,
                        private_KiB=private, idle_one_core_pct=round(
                            100 * (ticks - before) / duration / os.sysconf("SC_CLK_TCK"), 3))
        finally:
            server.terminate()
            try:
                server.wait(5)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    if [name for _, name in socket.if_nameindex()] != ["lo"] or len(Path("/proc/net/dev").read_text().splitlines()) != 3:
        raise SystemExit("Use unshare -n and only loopback")
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", type=Path, help="Verified extracted 0.5.4 package root")
    package = parser.parse_args().package
    if package:
        node = package / "node/bin/node"
        command = [package / "invid-voice"]
        relay = (package / "app/bin/invid-relay").resolve()
    else:
        node = "node"
        command = [node, "src/main.ts"]
        relay = Path("native/target/release/invid-relay").resolve()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(dict(kernel=platform.release(), node=subprocess.check_output(
            [node, "-v"], text=True).strip(), relay_sha256=hashlib.sha256(relay.read_bytes()).hexdigest(),
            first=measure(folder, command, relay), restarts=[measure(folder, command, relay) for _ in range(3)]), indent=2))
