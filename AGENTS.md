# Repository Instructions

- Do not preserve backward compatibility unless explicitly requested. (DB migration and protobuf messages included, do not leave/reserve old message indexes/tables/columns)
- `contracts/` holds the production Citrea `Bridge` and `ClementineActors` contracts and the pinned artifacts that generate Clementine's Rust bindings. Treat changes there as production changes. See `contracts/README.md`.

## Security reviews

- Read `THREAT_MODEL.md` before a security review. Use it to decide whether a finding is real and how severe it is.

## Testing

- Start with the narrowest relevant, highest-value check.
- Broaden testing when the change scope, risk, dependencies, or CI requirements justify it. Do not skip required checks solely because of this file.
- Once relevant tests and required checks pass, stop verification unless subsequent changes, failures, or unresolved concerns justify more checks. Report checks that could not complete and why.
- Use command timeouts of at most 5 minutes for a single non-E2E test and 15 minutes for an E2E test. Split longer validation into focused commands when needed.
- When debugging a failing test, inspect the relevant code and likely causes before rerunning it.
- For read-only reviews, do not run expensive tests by default. Run focused tests when they help validate a finding.
