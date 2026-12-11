# Security

## Reporting a vulnerability

Please don't report a security problem in a public issue, pull request or
discussion.

Report it privately with GitHub's private vulnerability reporting: on this
repository's **Security** tab, choose **Report a vulnerability**. Say what you
found and how to reproduce it. GitHub shows that button only on public
repositories; if you can't see it, contact the maintainers of this repository
privately instead.

## Supported versions

The SDK is in `v0`. Fixes go into the latest release only.

## What to expect of this repository

- The `auth` package keeps tokens in memory. It writes nothing to disk, logs
  no secret or token, and sends credentials only over `https`.
- The repository holds no credential. Pull request checks run with read-only
  permissions and no secrets.
