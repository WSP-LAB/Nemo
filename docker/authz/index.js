'use strict';

/**
 * Authorization Server for the agent mesh: OAuth 2.0 client authentication is
 * bound to the SPIRE-issued SPIFFE identity that Istio's sidecar already
 * proved via mTLS (RFC 8705, SAN URI variant), instead of a shared secret.
 * Delegation between agents happens via RFC 8693 Token Exchange, registered
 * as a custom grant since oidc-provider doesn't implement it natively.
 *
 * The app never touches a certificate. Istio terminates the inbound mTLS
 * connection at this pod's own sidecar and forwards the verified client
 * certificate via the `X-Forwarded-Client-Cert` header -- see getCertificate().
 */

import crypto from 'node:crypto';
import http from 'node:http';
import { Provider, errors } from 'oidc-provider';

const ISSUER = process.env.AUTHZ_ISSUER || 'http://localhost:8080';
const PORT = Number(process.env.PORT || 8080);
const TRUST_DOMAIN = process.env.SPIFFE_TRUST_DOMAIN || 'example.org';
const NAMESPACE = process.env.AGENT_NAMESPACE || 'default';

function spiffeId(serviceAccount) {
  return `spiffe://${TRUST_DOMAIN}/ns/${NAMESPACE}/sa/${serviceAccount}`;
}

// -- Clients --------------------------------------------------------------
// Each agent authenticates to the token endpoint purely via the mTLS
// connection its own sidecar already established -- no client_secret, no
// certificate handled by the app. `tls_client_auth_san_uri` is the identity
// oidc-provider is told to expect; certificateSubjectMatches() below is what
// actually checks it against the forwarded certificate.
const CLIENTS = [
  {
    client_id: 'agent-a',
    token_endpoint_auth_method: 'tls_client_auth',
    tls_client_auth_san_uri: spiffeId('agent-a'),
    grant_types: ['client_credentials', 'urn:ietf:params:oauth:grant-type:token-exchange'],
    response_types: [],
    redirect_uris: [],
    scope: 'tool:ask_fetch_agent tool:ask_db_agent',
  },
  {
    client_id: 'agent-b',
    token_endpoint_auth_method: 'tls_client_auth',
    tls_client_auth_san_uri: spiffeId('agent-b'),
    grant_types: ['client_credentials'],
    response_types: [],
    redirect_uris: [],
    scope: 'tool:fetch_webpage data:web:fetch',
  },
  {
    client_id: 'agent-c',
    token_endpoint_auth_method: 'tls_client_auth',
    tls_client_auth_san_uri: spiffeId('agent-c'),
    grant_types: ['client_credentials'],
    response_types: [],
    redirect_uris: [],
    scope: 'tool:query_database data:employees:read',
  },
];

// Which scopes a client may hold (client_credentials) and, for agent-a, which
// scopes/audiences it may narrow a token down to when exchanging it for a
// call to a peer. Mirrors docker/keycloak/realm-export.json's
// optionalClientScopes, corrected to the tool names as they exist today
// (that file still has the pre-rename ask_search_agent/web_search).
//
// `scope` on each CLIENTS entry above is read by oidc-provider's *built-in*
// client_credentials handler (lib/actions/grants/client_credentials.js:
// `if (client.scope)`) to reject any requested scope the client isn't
// allow-listed for -- enforcement for that grant needs no code here.
//
// Token Exchange has no such built-in, since it's a custom grant: this table
// says which audiences agent-a may narrow a token towards, and with which
// scopes -- enforced explicitly in tokenExchangeHandler() below.
const EXCHANGE_POLICY = {
  'agent-a': {
    'agent-b': ['tool:fetch_webpage', 'data:web:fetch'],
    'agent-c': ['tool:query_database', 'data:employees:read'],
  },
};

// -- mTLS: reading the identity Istio already proved -----------------------

function parseForwardedClientCert(header) {
  if (!header) return undefined;
  // Envoy may report multiple hops comma-separated; we only ever have one.
  const first = header.split(',')[0];
  const fields = {};
  const re = /(\w+)=("([^"]*)"|[^;]*)/g;
  let match = re.exec(first);
  while (match) {
    fields[match[1]] = match[3] !== undefined ? match[3] : match[2];
    match = re.exec(first);
  }
  return fields;
}

function getCertificatePem(ctx) {
  const fields = parseForwardedClientCert(ctx.get('x-forwarded-client-cert'));
  if (!fields || !fields.Cert) return undefined;
  return decodeURIComponent(fields.Cert);
}

// features.mTLS.getCertificate: must return the PEM-formatted client cert.
function getCertificate(ctx) {
  return getCertificatePem(ctx);
}

// features.mTLS.certificateAuthorized: Envoy already validated the chain
// against the SPIRE trust bundle before the mTLS session was established --
// that verification *is* the point of the mesh. Just sanity-check validity.
function certificateAuthorized(ctx) {
  const pem = getCertificatePem(ctx);
  if (!pem) return false;
  try {
    const cert = new crypto.X509Certificate(pem);
    const now = Date.now();
    return now >= Date.parse(cert.validFrom) && now <= Date.parse(cert.validTo);
  } catch {
    return false;
  }
}

// features.mTLS.certificateSubjectMatches: the actual SAN URI check.
function certificateSubjectMatches(ctx, property, expected) {
  if (property !== 'tls_client_auth_san_uri') return false;
  const pem = getCertificatePem(ctx);
  if (!pem) return false;
  let cert;
  try {
    cert = new crypto.X509Certificate(pem);
  } catch {
    return false;
  }
  const sans = (cert.subjectAltName || '').split(',').map((s) => s.trim());
  return sans.includes(`URI:${expected}`);
}

// -- Custom grant: RFC 8693 Token Exchange ---------------------------------

const tokenExchangeHandler = async (ctx, next) => {
  const { client, params, provider } = ctx.oidc;
  const { subject_token: subjectTokenValue, audience, scope: requestedScope } = params;

  if (!subjectTokenValue) {
    throw new errors.InvalidGrant('subject_token is required');
  }
  if (!audience) {
    throw new errors.InvalidTarget('audience is required to narrow a delegated token');
  }

  // A subject_token may be a plain AccessToken (e.g. a prior exchange) or a
  // ClientCredentials token (the initial, un-narrowed token an agent gets
  // for itself) -- these are distinct model kinds with separate storage, so
  // try both rather than assuming which one minted it.
  const subjectToken = (await provider.AccessToken.find(subjectTokenValue))
    || (await provider.ClientCredentials.find(subjectTokenValue));
  if (!subjectToken) {
    throw new errors.InvalidGrant('subject_token is invalid, expired, or unknown to this server');
  }

  const policy = (EXCHANGE_POLICY[client.clientId] || {})[audience];
  if (!policy) {
    throw new errors.InvalidTarget(`${client.clientId} is not permitted to obtain a token for ${audience}`);
  }

  const requested = requestedScope ? requestedScope.split(' ') : policy;
  const allowed = new Set(policy);
  const grantedScope = requested.filter((s) => allowed.has(s));
  if (grantedScope.length === 0) {
    throw new errors.InvalidScope('none of the requested scopes are permitted for this exchange');
  }

  const subject = subjectToken.accountId || subjectToken.clientId;
  const previousActor = subjectToken.extra?.act; // undefined on a first-hop exchange

  const token = new provider.AccessToken({
    // The token is issued *to* the caller (agent-a) -- it's the one that
    // will hold and present it -- not to `audience`, which is who it's *for*.
    client,
    accountId: subject,
    scope: grantedScope.join(' '),
    aud: audience,
    extra: {
      // RFC 8693 delegation chain: who is currently acting, nested back to
      // whoever acted before them (matches nemo/oauth/claims.py's
      // _actor_chain(), which walks payload["act"]["act"]...). Omitted when
      // the caller *is* the subject (nothing being delegated yet).
      ...(client.clientId !== subject
        ? { act: previousActor ? { sub: client.clientId, act: previousActor } : { sub: client.clientId } }
        : {}),
    },
  });

  // Force JWT-format output so any relying party (e.g. nemo/oauth's
  // JwtVerifier) can verify this token locally against our JWKS, without
  // needing the full RFC 8707 resourceIndicators feature -- the JWT format
  // driver only looks at token.resourceServer.accessTokenFormat/.jwt, both
  // of which are fine to just duck-type here.
  token.resourceServer = { accessTokenFormat: 'jwt', audience };

  const value = await token.save();

  ctx.body = {
    access_token: value,
    issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    token_type: token.tokenType,
    expires_in: token.expiration,
    scope: token.scope,
  };

  await next();
};

// -- Provider ---------------------------------------------------------------

const provider = new Provider(ISSUER, {
  clients: CLIENTS,
  clientDefaults: {
    token_endpoint_auth_method: 'tls_client_auth',
  },
  features: {
    mTLS: {
      enabled: true,
      certificateAuthorized,
      certificateSubjectMatches,
      getCertificate,
      tlsClientAuth: true,
    },
    clientCredentials: { enabled: true },
    introspection: { enabled: true },
    revocation: { enabled: true },
  },
  scopes: [
    ...new Set(CLIENTS.flatMap((c) => c.scope.split(' '))),
  ],
  extraClientMetadata: {
    properties: ['tls_client_auth_san_uri'],
  },
  clientAuthMethods: ['tls_client_auth'],
  pkce: { required: () => false },
  ttl: {
    AccessToken: 300,
  },
});

provider.registerGrantType(
  'urn:ietf:params:oauth:grant-type:token-exchange',
  tokenExchangeHandler,
  ['subject_token', 'subject_token_type', 'requested_token_type', 'audience', 'scope'],
);

// eslint-disable-next-line no-console
provider.on('server_error', (ctx, err) => console.error(err));

http.createServer(provider.callback()).listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`nemo-authz listening on :${PORT}, issuer=${ISSUER}`);
});
