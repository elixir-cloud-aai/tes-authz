"""Integration tests: the engines, shims and mock OIDC issuer.

Most of them need the Docker Compose services (``make up``, marker
``services``); the in-process tests of the mock issuer need none and run
with ``make unit`` too (see ``docs/testing.md``).
"""
