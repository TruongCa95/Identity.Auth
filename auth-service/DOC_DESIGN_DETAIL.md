# Authentication Service Design Detail

## 1. Overview
This service implements a production-oriented authentication flow using Clean Architecture principles. The design separates domain logic, application use cases, infrastructure adapters, and REST interfaces.

## 2. Architecture Layers

### Domain Layer
Contains core business concepts and rules without framework coupling.

- UserAccount
  - Represents a user identity with username, password hash, role, email, and tenant id.
- Exceptions
  - InvalidCredentialsException
  - DuplicateUsernameException
  - DuplicateEmailException

### Application Layer
Contains use cases that orchestrate domain behavior.

- LoginUseCaseImpl
  - Validates credentials.
  - Checks the user exists.
  - Verifies password hash.
  - Generates an access token.

- RegisterUseCaseImpl
  - Validates unique username.
  - Validates unique email.
  - Encrypts password.
  - Assigns default role USER.
  - Returns standardized API response.

### Infrastructure Layer
Contains technical implementations such as persistence, security, and configuration.

- InMemoryUserCredentialRepository
  - Temporary in-memory repository for user lookup, persistence, and duplicate checks.

- SpringPasswordEncoderAdapter
  - Adapts Spring PasswordEncoder for domain-level password handling.

- JwtTokenGenerator
  - Generates token strings that carry username and tenant id.

- CustomUserDetailsService
  - Loads a user from the repository and converts it into Spring Security user details.

- TenantFilter
  - Reads tenant information from request headers or query parameters.
  - Stores it in a thread-local context for the current request.

### Interface Layer
Contains REST endpoints and REST-specific handling.

- AuthController
  - Exposes login endpoint.

- RegisterController
  - Exposes register endpoint.

- GlobalExceptionHandler
  - Standardizes errors for business failures, security failures, validation failures, 404, and 500.

## 3. Authentication Flow

### Login Flow
1. Client sends username and password to POST /api/auth/login.
2. LoginUseCaseImpl retrieves the user by username.
3. The password is validated against the stored BCrypt hash.
4. If valid, a JWT-style access token is generated.
5. The response returns:
   - accessToken
   - tokenType = Bearer

### Register Flow
1. Client sends username, email, and password to POST /api/auth/register.
2. RegisterUseCaseImpl checks for duplicate username.
3. It checks for duplicate email.
4. It encrypts the password using BCrypt.
5. It assigns the default role USER.
6. It saves the user and returns a standardized success response.

## 4. Security Model

### Password Security
- Passwords are never stored in plain text.
- BCrypt hashing is used.

### RBAC Support
- Users are assigned authorities such as:
  - ROLE_USER
  - ROLE_ADMIN
  - PERMISSION_READ_USERS
- Method-level authorization examples use @PreAuthorize.

### Authority Evaluation
Spring Security evaluates authorities from UserDetails.getAuthorities().

Examples:
- hasAuthority('ROLE_ADMIN')
- hasAuthority('ROLE_USER')
- hasAnyAuthority('ROLE_ADMIN', 'ROLE_MANAGER')

## 5. Multi-Tenant Design

### Shared Database Model
The service uses a shared database model and does not implement database routing.

### Tenant Resolution
Each request can provide tenant information through:
- X-Tenant-ID header
- tenantId query parameter

### TenantContext
A thread-local context stores the current tenant identifier for the duration of the request.

### Tenant Filter
The TenantFilter runs before authentication and makes the tenant available to downstream logic.

## 6. Exception Handling
All errors are handled centrally through @RestControllerAdvice.

### Standard Error Response Shape
- timestamp
- status
- error
- message
- path
- details

### Covered Scenarios
- Duplicate username
- Duplicate email
- Invalid credentials
- Unauthorized
- Forbidden
- Validation failure
- Not Found
- Internal error

## 7. OpenAPI / Swagger Configuration
The service configures OpenAPI documentation with:
- API title and version
- Bearer token security scheme
- JWT authorization support
- Swagger UI endpoint availability

## 8. Notes for Production Evolution
The current implementation uses an in-memory repository for demonstration and development. In production, the repository should be replaced with a real JPA-based persistence layer, and the tenant context should be tied to a durable tenant-aware data model.
