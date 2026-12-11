package br.com.vonex.common.security.service;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.Claim;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.RSAKeyProvider;

import java.util.Arrays;
import java.util.List;

/**
 * Confere o token do MCP: assinatura RS256 pela chave publica do JWKS, emissor, publico, validade e o
 * escopo do MCP. Quem chama decide o que fazer com a rota (ver {@link McpRouteAllowlist}).
 */
public class McpTokenVerifier {

    public static final String ALGORITHM = "RS256";

    private final JWTVerifier verifier;
    private final String scope;

    public McpTokenVerifier(RSAKeyProvider keyProvider, String issuer, String audience, String scope) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalStateException("security.mcp.issuer is required when security.mcp.enabled=true");
        }
        this.verifier = JWT.require(Algorithm.RSA256(keyProvider))
                .withIssuer(issuer)
                .withAudience(audience)
                .build();
        this.scope = scope;
    }

    public DecodedJWT verify(String token) {
        DecodedJWT jwt = verifier.verify(token);
        if (!hasScope(jwt.getClaim("scope"))) {
            throw new JWTVerificationException("MCP token without scope " + scope);
        }
        return jwt;
    }

    private boolean hasScope(Claim claim) {
        if (claim.isNull() || claim.isMissing()) {
            return false;
        }
        List<String> values = claim.asList(String.class);
        if (values == null) {
            String text = claim.asString();
            values = text == null ? List.of() : Arrays.asList(text.split(" "));
        }
        return values.contains(scope);
    }
}
