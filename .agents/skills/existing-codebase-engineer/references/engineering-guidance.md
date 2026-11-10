# Engineering Guidance

Read this reference only for architecture, refactoring, abstraction, API/database boundary, or design-review work.

## Pragmatic SOLID

- **Single responsibility:** Give a unit one primary reason to change, but do not fragment simple logic into ceremonial layers.
- **Open/closed:** Add an extension point when multiple implementations exist or concrete variation is expected. Do not create one for an imagined future.
- **Liskov substitution:** Shared implementations must preserve the behavioral contract, including errors, side effects, and null or empty semantics.
- **Interface segregation:** Prefer consumer-focused interfaces when interfaces are already idiomatic in the language and repository.
- **Dependency inversion:** Keep business logic independent of volatile details when established boundaries support it. Do not mechanically wrap every concrete dependency.

## Clean-code heuristics

Prefer clear naming, cohesive functions, explicit data flow, minimal nesting, and unsurprising side effects. Extract code when the extraction names a meaningful concept, isolates change, improves testing, or removes a repeated business rule—not merely to shorten a function.

Avoid magic values, swallowed errors, duplicated business decisions, excessive generic helpers, and premature optimization. Match the repository's approach to exceptions or result values rather than introducing a competing error model.

Eliminate AI slop and false positives across all layers: avoid ceremonial over-abstraction (single-use interfaces, gratuitous factories), paranoia programming (excessive nil guards, redundant double-validations, multi-layer error wrapping), syntax-narrating comments, and duplicate operations (such as multi-layer logging or repeated parsing). Never introduce collateral diffs, change public signatures without cause, or opportunistically rewrite working legacy code.

## Boundary checks

### API changes

Inspect request validation, response shape, status codes, error envelopes, pagination, authorization, and serialization naming. Preserve the existing contract unless a change is explicit. Keep protocol objects out of business logic when the repository already separates them.

### Database changes

Follow migration and repository conventions. Check transaction boundaries, concurrency expectations, indexes, query counts, nullable/default behavior, rollout compatibility, and rollback implications. Keep transactions minimal and never perform external HTTP/RPC requests or slow network operations inside an open database transaction. Do not switch between ORM and raw SQL based on taste.

### Logging and sensitive data

Log at meaningful boundaries and avoid duplicate logs at each layer. Never log secrets, credentials, tokens, or sensitive personal data. Preserve trace or correlation fields used by the project.

### Regression and blast-radius checks

Inspect all consumers before modifying shared types, helper functions, database entities, or configurations. Verify:
- **Contract invariance:** Existing callers receive identical return shapes, default behaviors, and error semantics.
- **State and concurrency:** Shared mutable state, cache invalidation, connection pools, and database transactions must not suffer race conditions, deadlocks, or resource leaks.
- **Test baseline protection:** Existing test suites must remain green without altering their assertions unless the contract change was explicitly mandated.

### Lifecycle, resource, and idempotency checks

- **Resource cleanup:** Ensure every opened file, network response body, and cursor is explicitly closed via language-idiomatic cleanup constructs.
- **Bounded I/O:** Verify that all network, database, and cache operations specify bounded timeouts or context deadlines.
- **Idempotency:** Verify that external webhooks, worker events, and retried requests do not trigger duplicate mutations, balance deductions, or inconsistent state transitions.

## Refactoring threshold

Refactor when it is necessary for correctness, makes the requested change safe, removes meaningful task-related duplication, or resolves a design problem directly blocking the task. Keep the refactor local and behavior-preserving. Propose broad modernization separately instead of smuggling it into a feature or bug fix.

## Example decision

If a payment module consistently uses `handler -> service -> repository`, add a nearby feature through those boundaries. Do not introduce `controller -> use case -> domain service -> adapter` merely because that structure is theoretically attractive. A new architecture is justified only by a concrete requirement the existing pattern cannot safely express.
