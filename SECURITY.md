# Security policy

## Reporting a vulnerability

Please do not open a public issue. Report it in private from the
[Security tab](https://github.com/PDasilva22/aisentinel/security/advisories/new) of this
repository. You need a GitHub account.

Include what you can of the following:

- the version (`aisentinel --version`) and your Python version
- what an attacker can do, and what they need for it
- the smallest file or command that shows the problem

Never include real keys or private code. This is a small project maintained in spare time,
so there is no fixed response time. You will be credited in the advisory unless you prefer
otherwise.

## Supported versions

Only the latest release gets fixes.

## What counts

AISentinel reads files that may be hostile, so these are vulnerabilities:

- scanning a file or a project runs code from it
- scanning writes or reads outside the places it should
- a small file makes a scan hang or use up the memory
- the local dashboard can be used from another machine or another website
- a secret found in a scan is printed or saved in full

A problem that a rule misses, or a false alarm, is not a vulnerability. Open a normal
[issue](https://github.com/PDasilva22/aisentinel/issues) for it, with an example. Problems in the
files under `examples/` and `benchmarks/` are there on purpose.
