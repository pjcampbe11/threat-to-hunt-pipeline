### o-unc-103

| Rule | Result | Log source | Needs / reason |
|---|---|---|---|
| `auth0_ounc103_client_credentials_spray.yml` O-UNC-103 Auth0 Client Credentials Exchange | not ported | `*/auth0/auth0` | No log source defined for */auth0/auth0 |
| `auth0_ounc103_disposable_or_probe_signup.yml` O-UNC-103 Auth0 Sign-Up With Disposable or Probe-Style Email | not ported | `*/auth0/auth0` | No log source defined for */auth0/auth0 |
| `auth0_ounc103_management_secret_read.yml` O-UNC-103 Auth0 Management API Read That Returned Secrets | not ported | `*/auth0/auth0` | No log source defined for */auth0/auth0 |
| `auth0_ounc103_management_user_or_mfa_change.yml` O-UNC-103 Auth0 Management API Creates User or Changes Password or MFA | not ported | `*/auth0/auth0` | No log source defined for */auth0/auth0 |
| `okta_ounc103_api_token_created.yml` O-UNC-103 Okta API Token Created | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_disposable_or_probe_signup.yml` O-UNC-103 Okta User Created With Disposable or Probe-Style Email | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_oauth_client_secret_read.yml` O-UNC-103 Okta OAuth Client Secret Read | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_oauth_mismatched_redirect_uri.yml` O-UNC-103 Okta OAuth Token Grant Failed on Mismatched Redirect URI | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_oauth_scope_denied.yml` O-UNC-103 Okta Authorization Request Denied for Scope | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_privileged_reset.yml` O-UNC-103 Okta Password or MFA Factor Reset | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_rapid_sso_many_apps.yml` O-UNC-103 Okta IdP-Initiated SSO Event | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_reported_asn.yml` O-UNC-103 Okta Activity From ASN Named in the Advisory | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_sensitive_app_assignment.yml` O-UNC-103 Okta User Added to VPN or Other Sensitive App | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_service_account_session_no_mfa.yml` O-UNC-103 Okta Interactive Session Start by Service-Style Account | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_session_os_change.yml` O-UNC-103 Okta Event With Session ID (base for OS-change correlation) | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `okta_ounc103_unauthorized_app_access_burst.yml` O-UNC-103 Okta Burst of Unauthorized App Access Attempts | not ported | `*/okta/okta` | Cloud audit log (okta/okta). Lives in the SIEM, not on an endpoint |
| `web_ounc103_jwt_alg_none.yml` O-UNC-103 Unsigned JWT (alg none) in Web Request | ported | `webserver/*/*` | IIS with W3C logging (default fields) |
| `win_ounc103_mailtm_dns_query.yml` O-UNC-103 DNS Lookup of mail.tm Disposable Mail Service | ported | `dns_query/windows/*` | Sysmon |

