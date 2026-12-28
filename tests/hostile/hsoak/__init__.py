"""x0x hostile-peer soak harness (tests/hostile).

Starts a private, isolated x0x test network of well-behaved ``x0xd`` daemons
plus fault-injecting peers that break the protocol's rules, keeps it running
for a set time, and writes a pass/fail report.

Stdlib only (``urllib`` / ``http.client``, never curl), like the convergence
and resilience harnesses.
"""

HARNESS_VERSION = "1"
