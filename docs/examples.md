# Bundled protocol examples and their assumptions

Tamarium ships three independent synthetic teaching models (`protocols/synthetic/`)
and one realistic OAuth 2.0 Authorization Code + PKCE model (`protocols/examples/`).
They model ideal symbolic operations under a Dolev-Yao network attacker. Private
keys and confidential TLS endpoints remain uncompromised; there are no
computational, side-channel, guessing, or parser guarantees.

| Example (`--example`) | Reference obligation | Deliberate change | Independent audit |
|---|---|---|---|
| `message` | Acceptance requires a prior honest signed message | Omit signature verification | Remove verification action |
| `replay` | Signed reply matches the current fresh challenge | Retain signature verification but omit nonce matching | Remove nonce equality |
| `secrecy` | Encrypt secrets only to the configured recipient | Accept an attacker-selected encryption key | Remove recipient-key equality |
| `pkce` | A code issued for the honest client's challenge cannot be redeemed by the attacker | Omit PKCE hash verification at the Token Endpoint | Remove `Eq(h(verifier), challenge)` |

## Synthetic models

Message authentication does not establish freshness, uniqueness, receiver
identity, or sender intent. The signing service is honest and its private key
is never revealed. The weakened case must falsify authentication while its
acceptance witness remains reachable.

The replay model allows unbounded challenges and an honest signer that signs
any supplied nonce. The reference binds an accepted response to the challenge
being answered. Both profiles verify `response_origin`: the nonce-check mutant
still requires a valid signature. Its freshness and cross-challenge replay
properties fail, separating key possession from response freshness. No claim
of intended peer identity or relay prevention is made.

The secrecy example has unbounded recipients and secret messages. The reference
checks the supplied encryption key against the intended recipient's key. Its
execution witness requires an honest receive. The mutant can still deliver
honestly but also encrypt to an attacker-selected key, breaking recipient binding
and secrecy. This models ideal public-key encryption and a trusted configured
key; it does not model certificate discovery or transport encryption.

## Realistic example: OAuth 2.0 Authorization Code + PKCE (`pkce`)

`protocols/examples/pkce_oauth.spthy` models RFC 7636 Authorization Code + PKCE
for public clients (such as mobile and desktop apps without a client secret):

- The client creates a fresh session `~cid` and secret `~verifier`, deriving
  `code_challenge = h(~verifier)` with an ideal one-way hash `h/1`.
- The authorization request and redirect callback traverse an attacker-observable
  channel (`Out`/`In`), so an attacker can observe `h(~verifier)` and intercept
  the authorization code `~code`.
- The client's token exchange uses a confidential TLS channel to the
  Authorization Server (`ToTokenEndpoint('honest', ...)`), while the attacker
  can call the Token Endpoint directly (`Attacker_Send_Token_Request`).
- In the reference profile, `AS_Redeem_Token` enforces `Eq(h(verifier), challenge)`:
  `token_requires_code_issuance`, `pkce_code_interception`, and
  `token_secrecy_for_honest_session` all verify while `executable` stays reachable.
- Under `OMIT_PKCE_CHECK` (or when the independent mutation audit removes
  `Eq(h(verifier), challenge)` from `AS_Redeem_Token`), `token_requires_code_issuance`
  still holds while `pkce_code_interception` and `token_secrecy_for_honest_session`
  both falsify with concrete code-interception attack traces.

### What the PKCE lemmas do not cover

`pkce_code_interception` and `token_secrecy_for_honest_session` apply only when the
code was issued for the challenge that the honest client created: both require
`ClientStarted(cid, challenge)` and `CodeIssued(cid, code, challenge)` with the same
`challenge`. They say nothing about an attacker that **replaces the challenge**:

1. The attacker observes the honest `cid` in the authorization request.
2. It sends `<cid, h(v)>` to the Authorization Server, with a verifier `v` of its own.
   `AS_Issue_Code` accepts any challenge that arrives from the network.
3. It receives a code issued for `cid` and redeems it with `v`, which passes
   `Eq(h(verifier), challenge)`.

The attacker then holds a token issued for the honest `cid`, and all four lemmas
still hold. This follows from reading the rules. No lemma states it, so no proof run
reports it.

A passing `pkce` example therefore means that PKCE stops the redemption of a code
intercepted from the honest client's own request. It does not mean that an attacker
cannot obtain a token for that client or session. Against a changed authorization
request, a deployment needs integrity protection for the request itself, such as
pushed authorization requests (RFC 9126) or signed request objects (RFC 9101). The
model represents neither, and it does not model user login or consent.

All four mutation experiments start from a proved reference and independently
remove one check from the completed theory. A successful audit requires every
designated property to falsify while the stated execution witness still verifies.
