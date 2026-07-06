# Ecosystem review and differentiation

Review date: 2026-06-25.

The project team searched the Mooncakes registry before selecting the topic.
The following terms returned no matching authorization foundation package:

- `policy`
- `rbac`
- `abac`
- `rebac`
- `zanzibar`
- `permission`
- `access control`

The `authorization` query returned
[`ryota0624/oauth2`](https://mooncakes.io/docs/ryota0624/oauth2@0.2.2).
That package is an OAuth2 and OpenID Connect client. It handles authentication
protocol flows, tokens, PKCE, and identity claims.

MoonPolicyKit addresses a different layer:

| Concern | OAuth2/OIDC client | MoonPolicyKit |
| --- | --- | --- |
| Main question | Who signed in? | May this principal perform this action? |
| Core data | Tokens and identity claims | Object-subject relationship tuples |
| Resource-level decision | Application-specific | Built into the policy engine |
| Group and parent inheritance | Not its responsibility | Supported |
| Explicit deny precedence | Not its responsibility | Supported |
| Decision explanation | Protocol diagnostics | Authorization proof trace |
| Backend dependency | Protocol and transport integration | Pure in-memory core |

MoonPolicyKit does not replace OAuth2 or OIDC. Applications can use an OAuth2
client to identify a principal and pass that principal to MoonPolicyKit for
resource authorization.

Registry search results can change after this review date. The project will
repeat the search before milestone releases and record newly related packages.
## 策略变更审计

MoonPolicyKit 不只回答单次请求是否允许。`analyze_policy_impact` 使用调用方
提供的确定性请求集比较新旧策略，明确标记新增授权与撤销授权。新增授权代表
潜在权限扩大，应在上线前进行安全评审。该功能不声称穷举无限主体与资源空间，
结论范围严格限定为传入的请求集。
