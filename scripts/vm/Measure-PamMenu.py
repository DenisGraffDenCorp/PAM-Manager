"""Time requests between CLI prompts, without measuring operator input."""
import os
import selectors
import statistics
import subprocess
import sys
import time
from collections import defaultdict


def measure(binary):
    args = [binary, "--lang", "en", "--no-color"]
    services = subprocess.check_output(args + ["services"], text=True).splitlines()
    modules = subprocess.check_output(args + ["modules"], text=True).splitlines()
    service = services.index("login") + 1
    module = next(i for i, line in enumerate(modules, 1) if line.startswith("pam_unix.so "))
    samples = defaultdict(list)

    def flow(steps):
        started = time.perf_counter()
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as cli, selectors.DefaultSelector() as selector:
            selector.register(cli.stdout, selectors.EVENT_READ)
            pending = b""

            def receive(prompt, since):
                nonlocal pending
                marker = prompt.encode()
                deadline = since + 20
                while marker not in pending:
                    if not selector.select(max(0, deadline - time.perf_counter())):
                        raise RuntimeError(f"Timed out waiting for {prompt!r}: {pending[-2000:]!r}")
                    data = os.read(cli.stdout.fileno(), 65536)
                    if not data:
                        raise RuntimeError(f"CLI exited before {prompt!r}: {pending[-2000:]!r}")
                    pending += data
                before, pending = pending.split(marker, 1)
                return (time.perf_counter() - since) * 1000, before

            try:
                elapsed, _ = receive("Select: ", started)
                samples["main menu"].append(elapsed)
                for action, key, prompt, evidence in steps:
                    started = time.perf_counter()
                    cli.stdin.write(f"{key}\n".encode())
                    cli.stdin.flush()
                    elapsed, screen = receive(prompt, started)
                    if evidence and evidence.encode() not in screen:
                        raise RuntimeError(f"{action} did not reach expected screen: {screen[-2000:]!r}")
                    if action:
                        samples[action].append(elapsed)
            finally:
                cli.stdin.close()
                try:
                    cli.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    cli.kill()
                    cli.wait()

    for _ in range(10):
        if binary == sys.argv[2]:
            flow([("services", 1, "Service: ", "login"),
                  ("PAM file", service, "Open: ", "Open source file"),
                  (None, 1, "Related file: ", "Includes"),
                  ("linked file", 1, "Open: ", "Open source file")])
        else:
            flow([("services", 1, "Service: ", "login"),
                  ("PAM file", service, "Open: ", "Includes"),
                  ("linked file", 1, "Open: ", "   1 |")])
        flow(([(None, 2, "Select: ", "Installed PAM modules"),
               ("module list", 2, "Module: ", "pam_unix.so")] if binary == sys.argv[2] else
              [("module list", 2, "Module: ", "pam_unix.so")]) + [
              ("first module card", module, "Related service: ", "pam_unix.so"),
              (None, 0, "Module: ", None),
              ("repeat module card", module, "Related service: ", "pam_unix.so")])
        flow([("users and groups", 3, "0 — back: ", "UID")])
        flow([(None, 5, "Select: ", "Recent events"),
              ("journal", 1, "0 — back: ", "Done.")])
    return {action: statistics.median(values) for action, values in samples.items()}


if __name__ == "__main__":
    previous, current = sys.argv[1:]
    for binary, expected in [(previous, False), (current, True)]:
        screen = subprocess.check_output(
            [binary, "--lang", "en", "--no-color"], input="1\n0\n0\n", text=True
        )
        if ("Create pam-manager-local-account" in screen) != expected:
            raise RuntimeError(f"Incorrect version at {binary}")
    baseline, candidate = measure(previous), measure(current)
    for action, old in baseline.items():
        print(f"UI median {action}: {old:.3f} ms -> {candidate[action]:.3f} ms")
