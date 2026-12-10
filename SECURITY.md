# Security policy

Report a vulnerability privately to **security@jjir.org**, or through GitHub's
"Report a vulnerability" (private advisory) on this repository. Please do not
open a public issue for a security problem.

We answer within 3 business days. A fix for a confirmed issue ships as a new
release with a RustSec advisory where one applies.

Supported: the latest released version only. This crate is released every
time a dependency changes or a weakness is found (see README, "Release
policy"); several releases a day is normal. Fixes are not backported, so stay
on the newest `0.1.x` (patch releases never change the API).

This crate has **not** been formally audited (see README, "What this is not").
