# Claude Code Guide

Identity.Auth: the auth service (`auth-service/`, Spring Boot 4, Java, Flyway, MySQL). It owns users, tenants, roles,
permissions, centers and roles held in a center; the business API (Core.Platform) and the frontend
(timesheet-management) read them through its APIs. Vietnamese notes for people: `README.md`.

## Shared rules (same in Core.Platform and timesheet-management)

### No hard-coded business data
- Business lists and settings (centers, roles, categories, ...) are data: stored in the database per tenant, managed on
  screens, read through the API. Never seed them from application code, and never write logic that depends on one of
  their codes or names.
- Hard-code only what services must agree on to work together: permission and module codes of the catalogs (the
  business catalog is synced from Core.Platform's export), API routes and field names, OAuth scopes and token claim
  names, enum values that are part of an API contract or a state machine, and the reserved system role `ADMIN` /
  `SYSTEM_ADMIN` the authorization rules are built on.
- Optional starting data is an idempotent SQL script that an operator may run; the service works without it.

### Texts and messages
- User-facing texts (exception messages returned to clients, e-mail subjects and bodies) are never written inline in
  business classes (services, controllers, entities): they are constants in a messages class next to the feature
  (e.g. `infrastructure/security/authz/CenterMessages.java`), with placeholders filled by `String.format`.
- Technical log templates (English, for developers) may stay where they are logged.
- New and changed code follows this; existing inline texts are moved when their class is touched.

## Working rules
- Persistence uses Hibernate/JPA (repositories, or JPQL through `EntityManager` for set-based queries); no
  `JdbcTemplate` in application code (tests may use it for fixtures). Use plain SQL only where JPQL clearly cannot do
  the job, with a comment saying why.
- Schema changes only through a new Flyway version in `auth-service/src/main/resources/db/migration`; never edit an
  applied one. Keep the JPA entities in step (the H2 test schema is generated from them).
- Run `./mvnw test` in `auth-service/` before finishing.
- Never print secrets, keys or password hashes; never commit real data.
