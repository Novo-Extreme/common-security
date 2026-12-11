package br.com.vonex.common.security.service;

import br.com.vonex.common.security.config.filter.SecurityFilter;
import br.com.vonex.common.security.dto.UserContext;
import br.com.vonex.common.security.exception.InvalidTokenException;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.RSAKeyProvider;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class McpTokenTest {

    private static final String SECRET = "test-secret-key-for-jwt-validation";
    private static final String ISSUER = "https://develop-xtreme.vonex.com.br/authentication";
    private static final String KID = "develop-2026-12";
    private static final KeyPair KEYS = rsaKeys();
    private static final KeyPair OTHER_KEYS = rsaKeys();

    private final RSAKeyProvider keyProvider = new StaticKeyProvider(KID, (RSAPublicKey) KEYS.getPublic());
    private final McpTokenVerifier verifier = new McpTokenVerifier(keyProvider, ISSUER, "xtreme-api", "mcp.comercial.read");
    private final JwtTokenValidator validator = new JwtTokenValidator(SECRET, verifier);
    private final McpRouteAllowlist allowlist = new McpRouteAllowlist(List.of(
            "GET /api/v1/customers", "POST /api/v1/customers/filter", "GET /api/v1/customers/*/accounts"));

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private static KeyPair rsaKeys() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static com.auth0.jwt.JWTCreator.Builder mcpClaims() {
        return JWT.create()
                .withKeyId(KID)
                .withIssuer(ISSUER)
                .withSubject("teste.vendedor2")
                .withAudience("https://develop-xtreme.vonex.com.br/comercial-mcp", "xtreme-api")
                .withExpiresAt(Date.from(Instant.now().plus(Duration.ofHours(12))))
                .withClaim("scope", List.of("mcp.comercial.read"))
                .withClaim("userId", 641L)
                .withClaim("login", "teste.vendedor2")
                .withClaim("name", "Teste Vendedor")
                .withClaim("roles", List.of("VENDEDOR"))
                .withClaim("permissions", List.of("REPORT_DAILY:READ"))
                .withClaim("organizationalContext", Map.of("portfolioIds", List.of(7, 9), "customerScoped", true));
    }

    private static String sign(com.auth0.jwt.JWTCreator.Builder builder, KeyPair keys) {
        return builder.sign(Algorithm.RSA256((RSAPublicKey) keys.getPublic(), (RSAPrivateKey) keys.getPrivate()));
    }

    private static String mcpToken() {
        return sign(mcpClaims(), KEYS);
    }

    private static String screenToken() {
        return JWT.create()
                .withIssuer("auth")
                .withClaim("userId", 641L)
                .withClaim("login", "teste.vendedor2")
                .withClaim("roles", List.of("VENDEDOR"))
                .sign(Algorithm.HMAC256(SECRET));
    }

    @Test
    void mcpToken_isValidatedAndKeepsOrganizationalContext() {
        UserContext ctx = validator.validateAndExtractContext(mcpToken());

        assertEquals(641L, ctx.getUserId());
        assertEquals("teste.vendedor2", ctx.getLogin());
        assertEquals(List.of("VENDEDOR"), ctx.getRoles());
        assertEquals(List.of(7L, 9L), ctx.getPortfolioIds());
        assertTrue(ctx.isCustomerScoped());
    }

    @Test
    void mcpToken_reportPermissionsAreIgnoredSoApiPermissionsComeFromRoles() {
        UserContext ctx = validator.validateAndExtractContext(mcpToken());

        assertTrue(ctx.getPermissions().isEmpty());
    }

    @Test
    void mcpToken_detectedByAlgorithm() {
        assertTrue(validator.isMcpToken(mcpToken()));
        assertFalse(validator.isMcpToken(screenToken()));
        assertFalse(validator.isMcpToken("not-a-jwt"));
    }

    @Test
    void screenToken_stillAcceptedWithMcpEnabled() {
        UserContext ctx = validator.validateAndExtractContext(screenToken());

        assertEquals(641L, ctx.getUserId());
    }

    @Test
    void mcpToken_refusedWhenMcpDisabled() {
        JwtTokenValidator disabled = new JwtTokenValidator(SECRET);

        assertThrows(InvalidTokenException.class, () -> disabled.validateAndExtractContext(mcpToken()));
    }

    @Test
    void mcpToken_wrongIssuerRefused() {
        String token = sign(mcpClaims().withIssuer("https://xtreme.vonex.com.br/authentication"), KEYS);

        assertThrows(InvalidTokenException.class, () -> validator.validateAndExtractContext(token));
    }

    @Test
    void mcpToken_wrongAudienceRefused() {
        String token = sign(mcpClaims().withAudience("https://develop-xtreme.vonex.com.br/comercial-mcp"), KEYS);

        assertThrows(InvalidTokenException.class, () -> validator.validateAndExtractContext(token));
    }

    @Test
    void mcpToken_withoutScopeRefused() {
        String token = sign(mcpClaims().withClaim("scope", List.of("openid")), KEYS);

        assertThrows(InvalidTokenException.class, () -> validator.validateAndExtractContext(token));
    }

    @Test
    void mcpToken_scopeAsSpaceSeparatedStringAccepted() {
        String token = sign(mcpClaims().withClaim("scope", "openid mcp.comercial.read"), KEYS);

        assertNotNull(validator.validateAndExtractContext(token));
    }

    @Test
    void mcpToken_expiredRefused() {
        String token = sign(mcpClaims().withExpiresAt(Date.from(Instant.now().minusSeconds(60))), KEYS);

        assertThrows(InvalidTokenException.class, () -> validator.validateAndExtractContext(token));
    }

    @Test
    void mcpToken_signedWithAnotherKeyRefused() {
        String token = sign(mcpClaims(), OTHER_KEYS);

        assertThrows(InvalidTokenException.class, () -> validator.validateAndExtractContext(token));
    }

    @Test
    void mcpToken_unknownKidRefused() {
        String token = sign(mcpClaims().withKeyId("homolog-2026-12"), KEYS);

        assertThrows(InvalidTokenException.class, () -> validator.validateAndExtractContext(token));
    }

    @Test
    void verifier_requiresIssuer() {
        assertThrows(IllegalStateException.class,
                () -> new McpTokenVerifier(keyProvider, " ", "xtreme-api", "mcp.comercial.read"));
    }

    @Test
    void allowlist_matchesMethodAndPath() {
        assertTrue(allowlist.allows("GET", "/api/v1/customers"));
        assertTrue(allowlist.allows("get", "/api/v1/customers/"));
        assertTrue(allowlist.allows("POST", "/api/v1/customers/filter"));
        assertTrue(allowlist.allows("GET", "/api/v1/customers/66303/accounts"));

        assertFalse(allowlist.allows("POST", "/api/v1/customers"));
        assertFalse(allowlist.allows("DELETE", "/api/v1/customers/66303/accounts"));
        assertFalse(allowlist.allows("GET", "/api/v1/customers/66303"));
        assertFalse(allowlist.allows("GET", "/api/v1/customers/66303/accounts/1"));
        assertFalse(allowlist.allows("GET", null));
    }

    @Test
    void allowlist_rootRouteMatchesWithAndWithoutSlash() {
        McpRouteAllowlist root = new McpRouteAllowlist(List.of("GET /"));

        assertTrue(root.allows("GET", "/"));
        assertTrue(root.allows("GET", ""));
        assertFalse(root.allows("GET", "/66303"));
    }

    @Test
    void allowlist_emptyAllowsNothing() {
        McpRouteAllowlist empty = new McpRouteAllowlist(null);

        assertFalse(empty.allows("GET", "/api/v1/customers"));
        assertEquals(0, empty.size());
    }

    @Test
    void allowlist_invalidEntryFailsAtStartup() {
        assertThrows(IllegalArgumentException.class, () -> new McpRouteAllowlist(List.of("/api/v1/customers")));
        assertThrows(IllegalArgumentException.class, () -> new McpRouteAllowlist(List.of("GET api/v1/customers")));
    }

    private static MockHttpServletRequest request(String method, String path, String token) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/customer" + path);
        request.setContextPath("/customer");
        request.setServletPath(path);
        request.addHeader("Authorization", "Bearer " + token);
        return request;
    }

    @Test
    void filter_mcpTokenOnAllowedRouteAuthenticates() throws Exception {
        SecurityFilter filter = new SecurityFilter(validator, allowlist);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request("GET", "/api/v1/customers", mcpToken()), new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        assertEquals("teste.vendedor2", SecurityContextHolder.getContext().getAuthentication().getName());
    }

    @Test
    void filter_mcpTokenOnOtherRouteIs403() throws Exception {
        SecurityFilter filter = new SecurityFilter(validator, allowlist);
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request("PUT", "/api/v1/customers/66303", mcpToken()), response, chain);

        assertEquals(403, response.getStatus());
        assertNull(chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void filter_mcpTokenWithoutAllowlistIs403() throws Exception {
        SecurityFilter filter = new SecurityFilter(validator);
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request("GET", "/api/v1/customers", mcpToken()), response, chain);

        assertEquals(403, response.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    void filter_screenTokenUnaffectedByAllowlist() throws Exception {
        SecurityFilter filter = new SecurityFilter(validator, allowlist);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request("PUT", "/api/v1/customers/66303", screenToken()), new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        assertEquals("teste.vendedor2", SecurityContextHolder.getContext().getAuthentication().getName());
    }

    @Test
    void filter_invalidMcpTokenContinuesUnauthenticated() throws Exception {
        SecurityFilter filter = new SecurityFilter(validator, allowlist);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request("GET", "/api/v1/customers", sign(mcpClaims(), OTHER_KEYS)),
                new MockHttpServletResponse(), chain);

        assertNotNull(chain.getRequest());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void jwks_loadsKeyByKidAndRateLimitsRefresh() throws Exception {
        RSAPublicKey publicKey = (RSAPublicKey) KEYS.getPublic();
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        String jwks = "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"" + KID + "\",\"n\":\""
                + encoder.encodeToString(unsigned(publicKey.getModulus().toByteArray())) + "\",\"e\":\""
                + encoder.encodeToString(publicKey.getPublicExponent().toByteArray()) + "\"}]}";
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks", exchange -> {
            hits.incrementAndGet();
            byte[] body = jwks.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String uri = "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks";
            McpJwksKeyProvider provider = new McpJwksKeyProvider(uri, Duration.ofMinutes(1), Duration.ofSeconds(5),
                    java.net.http.HttpClient.newHttpClient(), Clock.fixed(Instant.parse("2026-12-11T12:00:00Z"), ZoneOffset.UTC));

            assertEquals(publicKey.getModulus(), provider.getPublicKeyById(KID).getModulus());
            assertEquals(publicKey.getModulus(), provider.getPublicKeyById(KID).getModulus());
            assertNull(provider.getPublicKeyById("unknown"));
            assertNull(provider.getPublicKeyById("unknown"));
            assertEquals(1, hits.get());

            JwtTokenValidator jwksValidator = new JwtTokenValidator(SECRET,
                    new McpTokenVerifier(provider, ISSUER, "xtreme-api", "mcp.comercial.read"));
            assertEquals(641L, jwksValidator.validateAndExtractContext(mcpToken()).getUserId());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void jwks_unreachableReturnsNoKey() {
        McpJwksKeyProvider provider = new McpJwksKeyProvider("http://127.0.0.1:1/jwks",
                Duration.ofMinutes(1), Duration.ofSeconds(1));

        assertNull(provider.getPublicKeyById(KID));
    }

    private static byte[] unsigned(byte[] bytes) {
        return bytes[0] == 0 ? java.util.Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }

    private record StaticKeyProvider(String kid, RSAPublicKey key) implements RSAKeyProvider {
        @Override
        public RSAPublicKey getPublicKeyById(String keyId) {
            return kid.equals(keyId) ? key : null;
        }

        @Override
        public RSAPrivateKey getPrivateKey() {
            return null;
        }

        @Override
        public String getPrivateKeyId() {
            return null;
        }
    }
}
