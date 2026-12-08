package com.vivek.ztiam.federation;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A tiny OIDC provider for tests: JWKS, token and userinfo endpoints on an ephemeral port. The
 * application is pointed at it with explicit endpoints (no discovery), and the test drives the
 * authorization-code flow by calling the callback directly after reading {@code state}/{@code nonce}
 * from the authorization redirect.
 */
final class MockOidcProvider implements AutoCloseable {

    private final HttpServer server;
    private final RSAKey signingKey;
    private final String issuer;
    private final String clientId;

    private volatile Map<String, Object> claims = Map.of();
    private volatile String nonce = "";

    MockOidcProvider(String clientId) {
        this.clientId = clientId;
        try {
            this.signingKey = new RSAKeyGenerator(2048).keyID("ztiam-test-key").generate();
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not start the mock OIDC provider", ex);
        }
        this.issuer = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/jwks", exchange -> respond(exchange, jwksJson()));
        server.createContext("/token", exchange -> respond(exchange, tokenJson()));
        server.createContext("/userinfo", exchange -> respond(exchange, json(claims)));
        server.start();
    }

    String issuer() {
        return issuer;
    }

    /** Claims (including {@code sub}) returned in the next ID token and userinfo response. */
    void prepare(Map<String, Object> claims, String nonce) {
        this.claims = new LinkedHashMap<>(claims);
        this.nonce = nonce == null ? "" : nonce;
    }

    private String jwksJson() {
        return "{\"keys\":[" + signingKey.toPublicJWK().toJSONString() + "]}";
    }

    private String tokenJson() {
        try {
            JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                    .issuer(issuer)
                    .subject(String.valueOf(claims.get("sub")))
                    .audience(clientId)
                    .issueTime(new Date())
                    .expirationTime(Date.from(Instant.now().plusSeconds(600)))
                    .claim("nonce", nonce);
            claims.forEach((name, value) -> {
                if (!"sub".equals(name)) {
                    builder.claim(name, value);
                }
            });
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(signingKey.getKeyID())
                    .type(JOSEObjectType.JWT)
                    .build(), builder.build());
            jwt.sign(new RSASSASigner(signingKey));

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("access_token", "mock-access-token");
            response.put("token_type", "Bearer");
            response.put("expires_in", 600);
            response.put("scope", "openid email profile");
            response.put("id_token", jwt.serialize());
            return json(response);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not sign the mock ID token", ex);
        }
    }

    private void respond(HttpExchange exchange, String body) throws IOException {
        exchange.getRequestBody().readAllBytes();
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    /** Minimal deterministic JSON writer; the payloads here are flat scalars and string lists. */
    private static String json(Map<String, Object> values) {
        StringBuilder json = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> entry : values.entrySet()) {
            if (!first) {
                json.append(',');
            }
            first = false;
            json.append(quote(entry.getKey())).append(':').append(value(entry.getValue()));
        }
        return json.append('}').toString();
    }

    private static String value(Object value) {
        if (value == null) {
            return "null";
        }
        if (value instanceof Number || value instanceof Boolean) {
            return String.valueOf(value);
        }
        if (value instanceof Iterable<?> iterable) {
            StringBuilder array = new StringBuilder("[");
            boolean first = true;
            for (Object item : iterable) {
                if (!first) {
                    array.append(',');
                }
                first = false;
                array.append(quote(String.valueOf(item)));
            }
            return array.append(']').toString();
        }
        return quote(String.valueOf(value));
    }

    private static String quote(String raw) {
        return '"' + raw.replace("\\", "\\\\").replace("\"", "\\\"") + '"';
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
