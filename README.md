# blacklight

Most detection rules never get tested. You write one, commit it, and assume it works. blacklight runs real attacks against every rule and checks whether it actually fires.

**Result: 9 out of 24 rules work.** The other 15 don't, and the report says why.

![blacklight design notes: the hand-drawn plan for the validation harness and scoring](docs/hero2.jpg)

## What it does

- Runs real attacks (Atomic Red Team) inside a throwaway Linux container
- Records what the kernel sees with auditd
- Runs 24 Sigma detection rules against those logs
- Also runs them against 150 windows of normal activity to count false alarms
- Gives every rule a grade

## Results

| Grade | Rules | What it means |
|---|---|---|
| validated | 9 | Fires on every attack, 1% false alarms or less |
| noisy | 6 | Fires, but too many false alarms |
| partial | 1 | Fires on some attacks, not all |
| unfirable | 4 | Has all the data it needs, never fires |
| broken | 4 | Needs log fields this lab doesn't have (Windows fields) |

- Median detection time: about 1 ms
- Events dropped by the kernel during the run: 0

Full breakdown in [FINDINGS.md](FINDINGS.md).

## How it works

1. Docker starts two containers: a **target** that runs the attacks and a **sensor** running auditd.
2. Before and after each attack, the target runs a unique marker command. That tells me exactly which logs belong to which attack, without trusting clocks.
3. The logs get cleaned up and loaded into SQLite.
4. pySigma turns each rule into a SQL query, and it runs against the logs.
5. Each rule gets graded and everything goes into an HTML report.

I locked the grading rules in [docs/SPEC.md](docs/SPEC.md) before I saw any results, so I couldn't move the goalposts.

## Run it

Tests and the report work without Docker:

```
python3 -m venv .venv && . .venv/bin/activate
pip install pysigma pysigma-backend-sqlite pyyaml jinja2 pytest
make test
make report
```

A full run needs Docker:

```
make run BENIGN=150 REPS=2
make report
```

## Limitations

- One Linux machine only. No Windows logs and no network traffic between machines.
- I wrote the "normal activity" myself, so it's cleaner than real-world noise.
- Evasion testing is basic (renamed binaries, simple encoding), and it still got past 2 rules.

## Built with

Python, Sigma / pySigma, auditd, Docker, SQLite
