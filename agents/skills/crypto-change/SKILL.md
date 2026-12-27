---
name: crypto-change
description: Prepare one reviewed change that moves one system to its approved target algorithm. Use only when the inventory entry exists, has an owner, and the policy names the target.
---

# Crypto change

One system, one change, one pull request. A person approves it. You never deploy.

## Before you start, all four must be true

1. The finding is in the inventory with a named owner.
2. `policy.json` names the target algorithm for this job. If it does not, stop and ask. Never choose one.
3. A vetted library in the project already provides the target. If not, propose the upgrade as its own change.
4. You know how old data or old clients will be handled. If not, stop and ask.

## The change

1. Write the failing test first: with only the new algorithm offered, the operation must succeed.
2. Make the smallest change that passes. Keep the ability to read the old format.
3. Add the reverse test, marked as expected to fail until the old algorithm is removed.
4. Add the rollback: the exact setting that restores the previous behavior, and what it re-exposes.
5. Run the project's tests, `pqscan.py --gate`, and the official test vectors for the library.

## In the pull request

What changed, in one paragraph. Before and after, as measured. How to roll back. What still uses the old
algorithm. What you were unsure about.

## Never

Never write cryptographic code by hand. Never catch and ignore a verification error. Never remove an old
key. Never touch a production secret. Never weaken a check to make a test pass.
