# Roadmap

Planned, in no particular order; nothing is promised for a date. Shipped items move to the [changelog](changelog.md).

- App and sample installation entirely through the API (register, enable, retire), no environment variables, the way an OpenFGA store and model are written
- Service clients created, rotated and revoked through the API, secret returned once, the way Keycloak registers a client
- Login clients per application, created through the API, each with its own redirect and logout addresses and a secret where it needs one; third-party applications offer "Sign in with Kiban" with a client of their own, after the user's consent
- Back-channel logout: an application is told at once when a user is disabled, logged out or has the password reset
- Accounts invited, disabled and re-enabled through the API, with a narrow right for a company administrator or an application
- Decisions resolved from the feature declaration: one string is one feature, the manifest is the only source of truth for what it checks
- Hosting Kiban under a path prefix such as `https://example.com/id`: today `KIBAN_DOMAIN` takes a host name only, the gateway owns `/auth`, `/realms`, `/resources`, `/api` and `/` at the root, and Keycloak's pages link to root paths
- Native (mobile) login guide and a refresh-token policy for mobile sessions
- List the objects a subject may reach through a relation (OpenFGA's ListObjects), for the app's own types: filtered by object type and company, sorted, cursor-paginated, so a large list never comes back whole; and checks about a third subject for an app; and one call for every relation a user holds on objects of one type, with a revision number
- Grants read back through the API, and a change feed that resumes from a cursor, so an application can keep a local copy and repair it
- Apps enabled per company, and self-service app registration for a company administrator
- An application adds an action to its own model without a superadmin registering it again
- Runtime dependency resolution between modules
- One error code across modules when a foundation service is unavailable
- Modulekit passes an upstream `401` through instead of answering `503`
- Audit trail API, naming the person as well as the application that acted for them
- Kubernetes as a supported deployment path
- Passkey challenge at login when the policy requires one, set per application or role as well as per user
- Field- and row-level policy on member data
- An `archived` state in the user lifecycle
- Wider differential harness and the concurrent batch check on the request path
- Later: all-in-one image, admin consoles
