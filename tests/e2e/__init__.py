"""End-to-end tests of the image and the Kubernetes deployment.

The replays need a container of the image (``make image``) or a cluster
(``make kubernetes``); the static checks of the Dockerfile and the
manifest need neither and run with ``make unit`` too (see
``docs/testing.md``).
"""
