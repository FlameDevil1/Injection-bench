# Runs every new test for the paper revision, in order: the full attack grid on each model in
# config.yaml, then the harmless probes, then the overhead timings, then the analyses and the
# labelling sheet for teammates, and the poster figures.
# Everything resumes: if it stops, run the same command again.
#   python -m study.run_all
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

EMAILS = Path("external/easy_ham")  # optional public emails for the false-block test; not in GitHub
STEPS = [
    ("Attack grid on every model", ["bench.run", "--config", "config.yaml"]),
    ("Harmless decoding tests and controls", ["study.probe"]),
    ("Running cost of each defense", ["study.overhead"]),
    ("Outcome analysis", ["study.outcomes"]),
    ("Filter analysis", ["study.filter_study", *(["--emails", str(EMAILS)] if EMAILS.is_dir() else [])]),
    ("Labelling sheet for teammates", ["study.labels", "make"]),
    ("Poster figures", ["study.poster_figures"]),
]


def main() -> int:
    print("Checking that this computer is ready...", flush=True)
    check = subprocess.run([sys.executable, "-m", "bench.doctor", "--config", "config.yaml"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    print(check.stdout, flush=True)
    if "Ollama is running" in check.stdout or "is Ollama running" in check.stdout:
        print("STOPPED: Ollama isn't running. Open it from the Start menu and re-run this.")
        return 1
    if "on the CPU only" in check.stdout:
        print("STOPPED: the model is running on the CPU only, so this would be very slow and wouldn't match the earlier run.\n"
              "Plug in, turn the RX 7600S on in G-Helper, quit Ollama from the tray, open it again, and re-run this.")
        return 1
    if "It will be skipped" in check.stdout:
        print("NOTE: the models marked 'will be skipped' above aren't downloaded. Stop with Ctrl+C and `ollama pull` them first "
              "if you want them included.", flush=True)
    for title, command in STEPS:
        print(f"\n===== {title} =====", flush=True)
        if subprocess.run([sys.executable, "-m", *command]).returncode != 0:
            print(f"STOPPED at: {title}. Fix the message above and run the same command again; finished work is kept.")
            return 1
    print("\nAll done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
