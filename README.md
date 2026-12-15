# AWS credentials for Agent Substrate actors

`aws-broker` gives an [Agent Substrate](https://github.com/agent-substrate/substrate)
actor temporary AWS credentials without the actor, or the broker, holding any
secret.

1. The actor's AWS SDK runs `credential_process`
   ([`scripts/aws-credential-process`](scripts/aws-credential-process)), which
   calls `GET /v1/aws/<account>` on the broker with a **placeholder**
   `Authorization` header.
2. Substrate's egress gateway replaces the placeholder with a JWT it mints for
   that actor (`sub = actor/<atespace>/<name>`), as the actor's EgressPolicy
   says (`actorJwt` entry).
3. The broker calls `sts:AssumeRoleWithWebIdentity` with that JWT for the
   account's role and returns the credentials in `credential_process` format.
4. STS verifies the JWT against the issuer's public keys
   ([publish the issuer](https://github.com/agent-substrate/substrate/blob/main/docs/guides/actor-jwt-federation.md)),
   and the role's trust policy decides which actors may assume it.

The broker only translates. It does not verify the JWT (STS does) and caches
nothing: a cache keyed on a claim it has not verified would hand one actor's
credentials to another. The AWS SDKs cache the credentials until they expire.

## Configuration

```yaml
accounts:
  client-a-prod:
    roleArn: arn:aws:iam::123456789012:role/AgentRead
    durationSeconds: 900   # optional, 900 (default) to the role's maximum
```

Flags: `--config`, `--listen-address` (`:8080`), `--health-address` (`:9090`,
`/healthz`), `--sts-region` (`eu-west-3`), `--sts-timeout` (5 s).

## Role trust policy

The issuer's IAM OIDC provider, audience `sts.amazonaws.com`, and a `sub`
pattern per atespace:

```json
{
  "Effect": "Allow",
  "Principal": {"Federated": "arn:aws:iam::<account>:oidc-provider/<issuer host>"},
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {"<issuer host>:aud": "sts.amazonaws.com"},
    "StringLike": {"<issuer host>:sub": ["actor/client-a/*"]}
  }
}
```

## Actor side

EgressPolicy rule (the broker's in-cluster name; the actor's DNS relay
resolves names its policy lists):

```yaml
rules:
- http:
    hostnames: ["aws-broker.ate-system.svc.cluster.local"]
    ports: {numbers: [80]}
    effects:
      replaceHeaders:
      - header: Authorization
        prefix: "Bearer "
        actorJwt:
          audiences: ["sts.amazonaws.com"]
          expirationSeconds: 300
```

`~/.aws/config`:

```ini
[profile client-a-prod]
credential_process = /usr/local/bin/aws-credential-process client-a-prod
region = eu-west-3
```

`kubectl` then works through `aws eks get-token` with that profile, given an
EKS access entry for the role.

## Responses

| Case | Status |
|---|---|
| Credentials issued | 200, `credential_process` JSON, `Cache-Control: no-store` |
| Unknown account | 404 |
| No JWT injected (placeholder, missing header) | 401 |
| STS: `InvalidIdentityToken`, expired token | 401 |
| STS: `AccessDenied`, `IDPRejectedClaim` (trust policy) | 403 |
| STS: throttling, `IDPCommunicationError` | 503 |
| STS too slow | 504 |
| Other STS error | 502 |

Logs: one JSON line per request with account, role, session name and, on
success, the subject STS verified and the expiration. Never a token or a key.

## Security notes

- The gateway to broker leg is cleartext HTTP inside the cluster: restrict the
  broker's ingress to the egress gateway (NetworkPolicy).
- Any actor whose policy names the broker can ask for any account: the role
  trust policies are the boundary, so keep their `sub` patterns narrow.
- Never add an `actorJwt` entry for a host that echoes request headers: the
  actor would read its JWT.

## Image

`ghcr.io/kamorionlabs/substrate-aws-broker`, amd64 and arm64, signed keylessly
with cosign on each `v*` tag (see `.github/workflows/release.yaml`).

## License

Apache-2.0.
