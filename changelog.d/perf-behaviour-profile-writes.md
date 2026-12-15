### Performance
- A gateway tool call that repeats an observation the caller's behaviour profile already holds no longer locks and rewrites the whole profile. The stored last seen time advances at most once a minute per observation; new observations and drift alerts are still written before the call is forwarded.

### Fixed
- When the gateway warns about or bypasses an unresolved runtime profile, it now drops the profile's issuer, credential references and blueprint along with its id, so none of them outlives the attribution they belonged to.
