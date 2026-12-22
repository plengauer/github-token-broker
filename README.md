# github-token-broker

Cloud Run service that exchanges a GitHub Actions OIDC JWT for a 1-hour GitHub App installation token
scoped to exactly the calling repository (`POST /token`). 

The token gets the `permissions:` of the calling job, as declared in the workflow file of that run, and never more than
`MAX_PERMISSIONS` in `main.py` or what the App was granted. `contents: write` includes `workflows: write`, which a
`permissions:` block cannot express. The App needs at least read access to actions and contents. Reusable workflows in
another private repository are not supported. The App private key never leaves Secret Manager.

Env: `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` (from Secret Manager),
optional `BROKER_AUDIENCE` (defaults to `https://` plus the request's `Host` header), and standard `OTEL_*` variables.

## Using it from a workflow

This repository is also a composite action. The job needs `permissions: id-token: write`.

```yaml
- id: broker
  uses: plengauer/github-token-broker@main # pin to a commit SHA in practice
  with:
    url: ${{ vars.TOKEN_BROKER_URL }}
- uses: some/action@v1
  with:
    token: ${{ steps.broker.outputs.token }}
```

To narrow the token, pass `permissions: '{"contents":"read"}'`. A broker older than
this input ignores it and returns a token with its default permissions.
