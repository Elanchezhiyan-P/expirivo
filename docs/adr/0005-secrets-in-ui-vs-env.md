# 5. Where notification credentials live

Status: accepted

## Context

The brief said both "SMTP and webhook credentials come from environment variables, never the DB" and "secrets saved through the UI are encrypted with AES-256-GCM". These conflict.

## Decision

Following the product owner's answer, credentials entered in the UI are saved in the database **encrypted** with the master key (ADR 2). The master key itself comes only from the environment or a key file. Nothing is stored in plaintext, and saved values are never shown again; editing a channel keeps the stored secret when the field is left blank.

## Consequences

A database backup alone does not reveal credentials; it must be paired with the master key. Environment-only provisioning of channels is not offered in M1.
