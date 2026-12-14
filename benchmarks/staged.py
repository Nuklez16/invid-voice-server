"""Debian x64 development measurement. Run from the repository root in
a private network namespace with lo enabled after a locked release build.
The service implements only staged admission. No comparison with the full
production server is meaningful yet.
"""
import hashlib
import json
import os
import platform
import re
import select
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from legacy import sample

binary = Path("native/target/release/invid-control")
fixture = """
import {Store} from "./src/store.ts";
import {makeSelfSigned} from "./src/tls.ts";
import {makeIssuer} from "./test/helpers.ts";
import {writeFileSync,copyFileSync} from "node:fs";
const root = process.env.TMPDIR;
const db = new Store(root+"/fixture.db");
db.close();
const tls = await makeSelfSigned(["127.0.0.1"]);
writeFileSync(root+"/cert",tls.cert);
writeFileSync(root+"/key",tls.key,{mode:0o600});
copyFileSync(makeIssuer().keysFile,root+"/jwks");
"""


def run(root):
    files = [root / name for name in ("fixture.db", "cert", "key", "jwks")]
    start = time.perf_counter()
    with subprocess.Popen([binary, "serve-staged-admission", *files],
                          stdout=subprocess.PIPE) as child:
        try:
            if not select.select([child.stdout], [], [], 10)[0]:
                raise TimeoutError("listener startup")
            address = child.stdout.readline()
            elapsed = time.perf_counter() - start
            if not re.fullmatch(rb"127\.0\.0\.1:\d+\n", address):
                raise RuntimeError("unexpected listener")
            time.sleep(1)
            begin = time.perf_counter()
            ticks = sample(child.pid)[0]
            time.sleep(5)
            end_ticks, rss, private = sample(child.pid)
            return dict(listener_ms=round(elapsed * 1000, 3),
                        idle_s=round(time.perf_counter() - begin, 3),
                        cpu_ticks=end_ticks - ticks, rss_kib=rss, private_kib=private)
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                raise


if __name__ == "__main__":
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("Use a disposable loopback-only network namespace")
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run(["node", "--input-type=module", "-e", fixture],
                       env=dict(os.environ, TMPDIR=folder), check=True)
        print(json.dumps(dict(
            service="serve-staged-admission, no clients, default schema 11 fixture",
            timing="spawn to listener output, no cache flush, idle after one second",
            commit=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
            sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
            kernel=platform.release(), machine=platform.machine(),
            os=platform.freedesktop_os_release()["PRETTY_NAME"],
            cpu=next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo")
                     .read_text().splitlines() if line.startswith("model name")),
            ticks_per_second=os.sysconf("SC_CLK_TCK"),
            runs=[run(Path(folder)) for _ in range(4)]), indent=2))
