# Test cases

The cases of the integration tests (`tests/integration`, in process) and of the kind tests (`tests/e2e`) are the same
files. A file `<name>.yaml` holds small cases and runs against the policy set `<name>.cedar` beside it, with the schema
`<name>.cedarschema` if that exists beside it and else `localdev/mount/e2e.cedarschema`. The directory is the one
the repository already calls `testfiles` (`src/schema/testfiles`), and the unit test `test_is_authorized` reads
`simple.cedar` and `simple.cedarschema` from it.

A case has an `id`, a `title`, one of two variants, and an `answer`:

- `request`: a real request of `user` (with `groups`), with its real `outcome` (`allowed` or `forbidden`) and optional
  `message_contains` and `expect_items`. Its SubjectAccessReview is derived from the request, so the two cannot drift
  apart. `setup` and `cleanup` are steps of the admin around it (kind only). Selectors are `key=value`.
- `sar`: only a SubjectAccessReview spec, with its own user and groups.
- `answer`: `allow`, `deny` or `no_opinion`, or for `conditional` the exact `conditionsChain` for both response types:
  `{kind: conditional, cel: [...], cedar: [...]}`. `reason_contains` is optional.

The integration tests post the SubjectAccessReview of every case to the webhook, once with the response type `cedar`
and once with `cel`. The kind tests post it to the API server and, for a `request`, send the request too.
The conditions are compared with the conditions sorted by `id` and the uuid in a Cedar condition numbered
(`<uuid1>`), because the server does not fix either. `on_kind` (kind only) is the kind the API server gives where an
authorizer behind the webhook decides. `status: pending` with a `reason` keeps a case out of both suites.
